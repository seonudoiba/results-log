//! Batch issuing from a CSV file (PRD §7.2, ISS-6).
//!
//! The header row names schema fields. Each row becomes one document; the results go to
//! `report.csv` (row, status, index, document number, error). Rows whose document number is
//! already logged in the ledger are skipped, so an interrupted batch can simply be run again.

use crate::ledger::Status;
use crate::{Action, IssueError, Issued, Issuer};
use futures::StreamExt;
use rl_entry::Claim;
use std::path::{Path, PathBuf};

/// Parses RFC 4180 CSV (quoted fields, doubled quotes, CRLF or LF). A UTF-8 BOM is ignored.
pub fn parse_csv(text: &str) -> Result<Vec<Vec<String>>, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    let mut line = 1;
    let mut any = false;
    while let Some(c) = chars.next() {
        any = true;
        if quoted {
            match c {
                '"' if chars.peek() == Some(&'"') => {
                    chars.next();
                    field.push('"');
                }
                '"' => quoted = false,
                '\n' => {
                    line += 1;
                    field.push('\n');
                }
                c => field.push(c),
            }
            continue;
        }
        match c {
            '"' if field.is_empty() => quoted = true,
            '"' => return Err(format!("line {line}: stray quote")),
            ',' => row.push(std::mem::take(&mut field)),
            '\r' if chars.peek() == Some(&'\n') => {}
            '\n' => {
                line += 1;
                row.push(std::mem::take(&mut field));
                rows.push(std::mem::take(&mut row));
                any = false;
            }
            c => field.push(c),
        }
    }
    if quoted {
        return Err("unterminated quoted field".into());
    }
    if any {
        row.push(field);
        rows.push(row);
    }
    rows.retain(|r| !(r.len() == 1 && r[0].trim().is_empty()));
    Ok(rows)
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// What to write per document.
#[derive(Clone, Debug)]
pub struct Outputs {
    pub pdf: bool,
    pub png: bool,
    pub svg: bool,
    pub txt: bool,
    /// Concurrent submissions.
    pub parallel: usize,
    /// Title of the generated PDF (e.g. the institution's name).
    pub heading: String,
}

impl Default for Outputs {
    fn default() -> Self {
        Self {
            pdf: true,
            png: false,
            svg: false,
            txt: false,
            parallel: 16,
            heading: String::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RowOutcome {
    Issued { index: u64 },
    Skipped { index: u64 },
    Failed(String),
    Pending(String),
}

#[derive(Debug)]
pub struct RowResult {
    /// 1-based data row (the header is row 0).
    pub row: usize,
    pub doc_number: String,
    pub outcome: RowOutcome,
}

/// File-name friendly version of a document number.
pub fn file_stem(doc_number: &str) -> String {
    let s: String = doc_number
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() { "document".into() } else { s }
}

/// A plain A4 PDF of the claims (the original the issued PDF's hash covers).
pub fn simple_pdf(heading: &str, claims: &crate::ClaimsBuilder) -> Vec<u8> {
    let s = claims.schema();
    let rows = claims.rows();
    rl_pdf::simple_document(&rl_pdf::SimpleDocument {
        heading,
        subheading: s.title.as_deref().unwrap_or(&s.name),
        rows: &rows,
        note: "Scan the code below to check this document against the public Results Log.",
    })
}

/// Issues one document as a PDF: draws the original, puts its hash in `pdf_sha256` (when the
/// schema has that field), issues, and stamps the code in. Returns the issued document and the
/// final PDF.
pub async fn issue_pdf(
    issuer: &Issuer,
    heading: &str,
    mut claims: crate::ClaimsBuilder,
    action: Action,
) -> Result<(Issued, Vec<u8>), IssueError> {
    let original = simple_pdf(heading, &claims);
    if claims.has_field("pdf_sha256") {
        let key = claims
            .schema()
            .fields
            .iter()
            .find(|f| f.name == "pdf_sha256")
            .map(|f| f.key)
            .expect("has field");
        claims.set_claim(key, Claim::Bytes(rl_pdf::sha256(&original).to_vec()));
    }
    let issued = issuer.issue(claims, action).await?;
    let pdf = issued.pdf(&original, None)?;
    Ok((issued, pdf))
}

/// Issues every row of `csv` as a document of `doc_type`, writing files into `out`.
pub async fn run(
    issuer: &Issuer,
    doc_type: u64,
    csv: &str,
    out: &Path,
    o: &Outputs,
) -> Result<Vec<RowResult>, IssueError> {
    let rows = parse_csv(csv).map_err(IssueError::Claims)?;
    let Some((header, data)) = rows.split_first() else {
        return Err(IssueError::Claims("the CSV file is empty".into()));
    };
    let header: Vec<String> = header.iter().map(|h| h.trim().to_string()).collect();
    let probe = issuer.claims(doc_type)?;
    for h in &header {
        if !probe.has_field(h) {
            return Err(IssueError::Claims(format!(
                "column {h:?} is not a field of {}",
                probe.schema().name
            )));
        }
    }
    std::fs::create_dir_all(out).map_err(|e| IssueError::Output(e.to_string()))?;
    let jobs = data.iter().enumerate().map(|(i, r)| {
        let header = &header;
        async move {
            let row = i + 1;
            let mut doc_number = String::new();
            let outcome =
                match issue_row(issuer, doc_type, header, r, out, o, &mut doc_number).await {
                    Ok(o) => o,
                    Err(IssueError::Pending(m)) => RowOutcome::Pending(m),
                    Err(e) => RowOutcome::Failed(e.to_string()),
                };
            RowResult {
                row,
                doc_number,
                outcome,
            }
        }
    });
    let mut results: Vec<RowResult> = futures::stream::iter(jobs)
        .buffer_unordered(o.parallel.max(1))
        .collect()
        .await;
    results.sort_by_key(|r| r.row);
    let mut report = String::from("row,status,index,doc_number,error\n");
    for r in &results {
        let (status, index, err) = match &r.outcome {
            RowOutcome::Issued { index } => ("issued", index.to_string(), String::new()),
            RowOutcome::Skipped { index } => ("already_issued", index.to_string(), String::new()),
            RowOutcome::Failed(e) => ("failed", String::new(), e.clone()),
            RowOutcome::Pending(e) => ("pending", String::new(), e.clone()),
        };
        report += &format!(
            "{},{status},{index},{},{}\n",
            r.row,
            csv_field(&r.doc_number),
            csv_field(&err)
        );
    }
    std::fs::write(out.join("report.csv"), report)
        .map_err(|e| IssueError::Output(e.to_string()))?;
    Ok(results)
}

async fn issue_row(
    issuer: &Issuer,
    doc_type: u64,
    header: &[String],
    r: &[String],
    out: &Path,
    o: &Outputs,
    doc_number: &mut String,
) -> Result<RowOutcome, IssueError> {
    if r.len() != header.len() {
        return Err(IssueError::Claims(format!(
            "{} values for {} columns",
            r.len(),
            header.len()
        )));
    }
    // Report the number even if the row fails below.
    if let Some(i) = header.iter().position(|h| h == "doc_number") {
        *doc_number = r[i].trim().to_string();
    }
    let mut claims = issuer.claims(doc_type)?;
    for (h, v) in header.iter().zip(r) {
        if !v.trim().is_empty() {
            claims.set(h, v)?;
        }
    }
    let (_, n) = claims.finish()?;
    *doc_number = n.clone();
    let done = issuer.ledger(|l| l.by_doc_number(&n))?;
    if let Some(i) = done
        .iter()
        .find(|d| d.status == Status::Logged)
        .and_then(|d| d.index)
    {
        return Ok(RowOutcome::Skipped { index: i });
    }
    let stem = file_stem(&n);
    let path = |ext: &str| -> PathBuf { out.join(format!("{stem}.{ext}")) };
    let write = |p: PathBuf, d: &[u8]| {
        std::fs::write(&p, d).map_err(|e| IssueError::Output(format!("{}: {e}", p.display())))
    };
    let issued = if o.pdf {
        let (issued, pdf) = issue_pdf(issuer, &o.heading, claims, Action::Issue).await?;
        write(path("pdf"), &pdf)?;
        issued
    } else {
        issuer.issue(claims, Action::Issue).await?
    };
    if o.png {
        write(path("png"), &issued.png(true, 1200)?)?;
    }
    if o.svg {
        write(path("svg"), issued.svg(true, 45.0)?.as_bytes())?;
    }
    if o.txt {
        write(path("txt"), issued.text(true)?.as_bytes())?;
    }
    Ok(RowOutcome::Issued {
        index: issued.index,
    })
}

#[cfg(test)]
mod tests {
    use super::parse_csv;

    #[test]
    fn csv() {
        let r = parse_csv("\u{feff}a,b,c\r\n1,\"x, \"\"y\"\"\",\n\"multi\nline\",2,3").unwrap();
        assert_eq!(
            r,
            vec![
                vec!["a", "b", "c"],
                vec!["1", "x, \"y\"", ""],
                vec!["multi\nline", "2", "3"]
            ]
        );
        assert!(parse_csv("a,\"b").is_err());
        assert_eq!(parse_csv("a\n\n").unwrap(), vec![vec!["a"]]);
    }
}
