//! PDF documents (technical documentation §14.3).
//!
//! [`embed`] stamps a QR code on a page and attaches the payload (`results-log.cbor`) as an
//! **incremental update**: the original file's bytes stay, unchanged, as a prefix of the result.
//! An issuer puts the SHA-256 of its original PDF in the claims (`pdf_sha256`), logs the
//! document, then embeds the payload.
//!
//! [`inspect`] finds the attachment and checks two things: that everything after the original
//! is exactly what [`embed`] writes for that original and payload (it re-embeds and compares
//! bytes, so any later edit, even another incremental update, is detected), and the hash of the
//! original, for the verifier to compare with the logged `pdf_sha256`. The output is
//! deterministic for this reason: no timestamps, fixed object numbers, integer geometry.
//!
//! [`simple_document`] writes a plain one-page PDF for issuers without their own template.

#![forbid(unsafe_code)]

use lopdf::{Dictionary, Document, Object, ObjectId, StringFormat};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

pub const ATTACHMENT: &str = "results-log.cbor";
const MM: f64 = 72.0 / 25.4;

/// Where and how the QR code is drawn. Lengths in micrometres from the page's lower-left
/// corner (integers, so they round-trip exactly through the PDF).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stamp {
    /// 0-based page index.
    pub page: u32,
    pub x_um: i64,
    pub y_um: i64,
    /// Width of the code including its quiet zone.
    pub size_um: i64,
    /// One line of ASCII under the code, e.g. "Verify at https://verify.example.org".
    pub caption: String,
}

impl Stamp {
    pub fn mm(page: u32, x: f32, y: f32, size: f32, caption: &str) -> Self {
        let um = |v: f32| (v as f64 * 1000.0).round() as i64;
        Self {
            page,
            x_um: um(x),
            y_um: um(y),
            size_um: um(size),
            caption: caption
                .chars()
                .filter(|c| c.is_ascii() && !c.is_ascii_control())
                .collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PdfError {
    Parse(String),
    Encrypted,
    Unsupported(String),
    Qr(String),
}

impl std::fmt::Display for PdfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PdfError::Parse(m) => write!(f, "cannot read the PDF: {m}"),
            PdfError::Encrypted => f.write_str("encrypted PDFs are not supported"),
            PdfError::Unsupported(m) => write!(f, "unsupported PDF: {m}"),
            PdfError::Qr(m) => write!(f, "QR code: {m}"),
        }
    }
}

impl std::error::Error for PdfError {}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

// ---------------------------------------------------------------------------------------------
// Serialising objects

fn fmt_num(v: f64) -> String {
    let s = format!("{v:.4}");
    let s = s.trim_end_matches('0').trim_end_matches('.');
    if s == "-0" { "0".into() } else { s.into() }
}

fn write_name(out: &mut Vec<u8>, n: &[u8]) {
    out.push(b'/');
    for &b in n {
        let regular = b.is_ascii_graphic() && !b"()<>[]{}/%#".contains(&b);
        if regular {
            out.push(b);
        } else {
            out.extend_from_slice(format!("#{b:02X}").as_bytes());
        }
    }
}

fn write_literal(out: &mut Vec<u8>, s: &[u8]) {
    out.push(b'(');
    for &b in s {
        match b {
            b'(' | b')' | b'\\' => {
                out.push(b'\\');
                out.push(b);
            }
            0x20..=0x7e => out.push(b),
            _ => out.extend_from_slice(format!("\\{b:03o}").as_bytes()),
        }
    }
    out.push(b')');
}

fn write_obj(out: &mut Vec<u8>, o: &Object) {
    match o {
        Object::Null => out.extend_from_slice(b"null"),
        Object::Boolean(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Object::Integer(i) => out.extend_from_slice(i.to_string().as_bytes()),
        Object::Real(r) => out.extend_from_slice(fmt_num(*r).as_bytes()),
        Object::Name(n) => write_name(out, n),
        Object::String(s, StringFormat::Literal) => write_literal(out, s),
        Object::String(s, StringFormat::Hexadecimal) => {
            out.push(b'<');
            for b in s {
                out.extend_from_slice(format!("{b:02X}").as_bytes());
            }
            out.push(b'>');
        }
        Object::Array(a) => {
            out.push(b'[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b' ');
                }
                write_obj(out, x);
            }
            out.push(b']');
        }
        Object::Dictionary(d) => write_dict(out, d),
        Object::Stream(s) => {
            let mut d = s.dict.clone();
            d.set("Length", Object::Integer(s.content.len() as i64));
            write_dict(out, &d);
            out.extend_from_slice(b"\nstream\n");
            out.extend_from_slice(&s.content);
            out.extend_from_slice(b"\nendstream");
        }
        Object::Reference((n, g)) => out.extend_from_slice(format!("{n} {g} R").as_bytes()),
    }
}

fn write_dict(out: &mut Vec<u8>, d: &Dictionary) {
    out.extend_from_slice(b"<<");
    for (k, v) in d.iter() {
        write_name(out, k);
        out.push(b' ');
        write_obj(out, v);
    }
    out.extend_from_slice(b">>");
}

fn name(s: &str) -> Object {
    Object::Name(s.as_bytes().to_vec())
}

fn text(s: &str) -> Object {
    Object::String(s.as_bytes().to_vec(), StringFormat::Literal)
}

fn dict(pairs: Vec<(&str, Object)>) -> Dictionary {
    let mut d = Dictionary::new();
    for (k, v) in pairs {
        d.set(k, v);
    }
    d
}

fn stream(d: Dictionary, content: Vec<u8>) -> Object {
    Object::Stream(lopdf::Stream::new(d, content))
}

// ---------------------------------------------------------------------------------------------
// Reading the original

fn parse_err(e: impl std::fmt::Display) -> PdfError {
    PdfError::Parse(e.to_string())
}

fn resolve<'a>(doc: &'a Document, o: &'a Object) -> Result<&'a Object, PdfError> {
    match o {
        Object::Reference(id) => doc.get_object(*id).map_err(parse_err),
        o => Ok(o),
    }
}

fn resolve_dict(doc: &Document, o: &Object) -> Result<Dictionary, PdfError> {
    match resolve(doc, o)? {
        Object::Dictionary(d) => Ok(d.clone()),
        _ => Err(PdfError::Parse("expected a dictionary".into())),
    }
}

/// A page attribute, following `/Parent` for inherited ones (`/Resources`, `/MediaBox`).
fn inherited(doc: &Document, page: &Dictionary, key: &[u8]) -> Result<Option<Object>, PdfError> {
    let mut d = page.clone();
    for _ in 0..32 {
        if let Ok(v) = d.get(key) {
            return Ok(Some(v.clone()));
        }
        match d.get(b"Parent") {
            Ok(p) => d = resolve_dict(doc, p)?,
            Err(_) => return Ok(None),
        }
    }
    Err(PdfError::Parse("page tree too deep".into()))
}

/// Offset of the last cross-reference section, from the file's tail.
fn startxref(pdf: &[u8]) -> Result<usize, PdfError> {
    let tail = &pdf[pdf.len().saturating_sub(1024)..];
    let pos = tail
        .windows(9)
        .rposition(|w| w == b"startxref")
        .ok_or_else(|| PdfError::Parse("no startxref".into()))?;
    let rest = std::str::from_utf8(&tail[pos + 9..]).map_err(parse_err)?;
    rest.split_whitespace()
        .next()
        .and_then(|n| n.parse().ok())
        .ok_or_else(|| PdfError::Parse("bad startxref".into()))
}

// ---------------------------------------------------------------------------------------------
// Embedding

fn stamp_content(payload_text: &str, s: &Stamp, origin: (f64, f64)) -> Result<Vec<u8>, PdfError> {
    let m = rl_qr::render::matrix(payload_text).map_err(PdfError::Qr)?;
    let n = m.width + 8;
    let size = s.size_um as f64 / 1000.0 * MM;
    let unit = size / n as f64;
    let x = origin.0 + s.x_um as f64 / 1000.0 * MM;
    let y = origin.1 + s.y_um as f64 / 1000.0 * MM;
    let mut c = String::new();
    // Restore the original content's graphics state (it was wrapped in q ... Q).
    c.push_str("Q\nq\n");
    let _ = writeln!(
        c,
        "{} 0 0 {} {} {} cm",
        fmt_num(unit),
        fmt_num(unit),
        fmt_num(x),
        fmt_num(y)
    );
    let _ = writeln!(c, "1 g 0 0 {n} {n} re f 0 g");
    for row in 0..m.width {
        let yy = n - 5 - row;
        let mut col = 0;
        while col < m.width {
            if m.dark(col, row) {
                let start = col;
                while col < m.width && m.dark(col, row) {
                    col += 1;
                }
                let _ = writeln!(c, "{} {yy} {} 1 re", start + 4, col - start);
            } else {
                col += 1;
            }
        }
    }
    c.push_str("f\nQ\n");
    if !s.caption.is_empty() {
        let mut lit = Vec::new();
        write_literal(&mut lit, s.caption.as_bytes());
        let _ = writeln!(
            c,
            "q 0 g BT /RLHelv 7 Tf {} {} Td {} Tj ET Q",
            fmt_num(x),
            fmt_num(y - 9.0),
            String::from_utf8_lossy(&lit)
        );
    }
    Ok(c.into_bytes())
}

/// Stamps `payload` (the bytes of an `rl_qr::Payload`) into `original` as an incremental
/// update. Deterministic: the same inputs always give the same bytes.
pub fn embed(original: &[u8], payload: &[u8], stamp: &Stamp) -> Result<Vec<u8>, PdfError> {
    let doc = Document::load_mem(original).map_err(parse_err)?;
    if doc.is_encrypted() {
        return Err(PdfError::Encrypted);
    }
    let payload_text = format!("{}{}", rl_qr::PREFIX, rl_qr::base45::encode(payload));
    let pages = doc.get_pages();
    let page_id: ObjectId = *pages
        .get(&(stamp.page + 1))
        .ok_or_else(|| PdfError::Unsupported(format!("no page {}", stamp.page + 1)))?;
    let mut page = doc.get_dictionary(page_id).map_err(parse_err)?.clone();
    let root_id = match doc.trailer.get(b"Root") {
        Ok(Object::Reference(id)) => *id,
        _ => return Err(PdfError::Parse("trailer has no /Root".into())),
    };
    let mut root = doc.get_dictionary(root_id).map_err(parse_err)?.clone();

    let next = doc
        .trailer
        .get(b"Size")
        .ok()
        .and_then(|o| match o {
            Object::Integer(i) => u32::try_from(*i).ok(),
            _ => None,
        })
        .unwrap_or(0)
        .max(doc.max_id + 1);
    let (q_id, stamp_id, ef_id, fs_id) = ((next, 0), (next + 1, 0), (next + 2, 0), (next + 3, 0));

    // Resources (possibly inherited or indirect) with our font added.
    let mut res = match inherited(&doc, &page, b"Resources")? {
        Some(o) => resolve_dict(&doc, &o)?,
        None => Dictionary::new(),
    };
    let mut fonts = match res.get(b"Font") {
        Ok(f) => resolve_dict(&doc, f)?,
        Err(_) => Dictionary::new(),
    };
    fonts.set(
        "RLHelv",
        Object::Dictionary(dict(vec![
            ("Type", name("Font")),
            ("Subtype", name("Type1")),
            ("BaseFont", name("Helvetica")),
            ("Encoding", name("WinAnsiEncoding")),
        ])),
    );
    res.set("Font", Object::Dictionary(fonts));
    page.set("Resources", Object::Dictionary(res));

    let media = inherited(&doc, &page, b"MediaBox")?;
    let origin = match media.as_ref().map(|m| resolve(&doc, m)).transpose()? {
        Some(Object::Array(a)) if a.len() == 4 => {
            let num = |o: &Object| match o {
                Object::Integer(i) => *i as f64,
                Object::Real(r) => *r,
                _ => 0.0,
            };
            (num(&a[0]), num(&a[1]))
        }
        _ => (0.0, 0.0),
    };

    let mut contents = vec![Object::Reference(q_id)];
    match page.get(b"Contents") {
        Ok(Object::Reference(r)) => match doc.get_object(*r).map_err(parse_err)? {
            Object::Array(a) => contents.extend(a.iter().cloned()),
            _ => contents.push(Object::Reference(*r)),
        },
        Ok(Object::Array(a)) => contents.extend(a.iter().cloned()),
        _ => {}
    }
    contents.push(Object::Reference(stamp_id));
    page.set("Contents", Object::Array(contents));

    let mut names = match root.get(b"Names") {
        Ok(n) => resolve_dict(&doc, n)?,
        Err(_) => Dictionary::new(),
    };
    if names.has(b"EmbeddedFiles") {
        return Err(PdfError::Unsupported(
            "the PDF already has attached files".into(),
        ));
    }
    names.set(
        "EmbeddedFiles",
        Object::Dictionary(dict(vec![(
            "Names",
            Object::Array(vec![text(ATTACHMENT), Object::Reference(fs_id)]),
        )])),
    );
    root.set("Names", Object::Dictionary(names));

    let filespec = dict(vec![
        ("Type", name("Filespec")),
        ("F", text(ATTACHMENT)),
        ("UF", text(ATTACHMENT)),
        ("Desc", text("Results Log verification payload")),
        (
            "EF",
            Object::Dictionary(dict(vec![
                ("F", Object::Reference(ef_id)),
                ("UF", Object::Reference(ef_id)),
            ])),
        ),
        ("RLOriginalLength", Object::Integer(original.len() as i64)),
        (
            "RLStamp",
            Object::Dictionary(dict(vec![
                ("Page", Object::Integer(stamp.page as i64)),
                ("X", Object::Integer(stamp.x_um)),
                ("Y", Object::Integer(stamp.y_um)),
                ("Size", Object::Integer(stamp.size_um)),
                ("Caption", text(&stamp.caption)),
            ])),
        ),
    ]);

    let objects: Vec<(ObjectId, Object)> = vec![
        (page_id, Object::Dictionary(page)),
        (root_id, Object::Dictionary(root)),
        (q_id, stream(Dictionary::new(), b"q\n".to_vec())),
        (
            stamp_id,
            stream(
                Dictionary::new(),
                stamp_content(&payload_text, stamp, origin)?,
            ),
        ),
        (
            ef_id,
            stream(
                dict(vec![
                    ("Type", name("EmbeddedFile")),
                    ("Subtype", name("application/cbor")),
                    (
                        "Params",
                        Object::Dictionary(dict(vec![(
                            "Size",
                            Object::Integer(payload.len() as i64),
                        )])),
                    ),
                ]),
                payload.to_vec(),
            ),
        ),
        (fs_id, Object::Dictionary(filespec)),
    ];

    let prev = startxref(original)?;
    let classic = original.get(prev..prev + 4) == Some(b"xref");
    let mut out = original.to_vec();
    out.push(b'\n');
    let mut offsets: Vec<(ObjectId, usize)> = Vec::new();
    for (id, o) in &objects {
        offsets.push((*id, out.len()));
        out.extend_from_slice(format!("{} {} obj\n", id.0, id.1).as_bytes());
        write_obj(&mut out, o);
        out.extend_from_slice(b"\nendobj\n");
    }
    let mut trailer = Dictionary::new();
    for k in [&b"Root"[..], b"Info", b"ID"] {
        if let Ok(v) = doc.trailer.get(k) {
            trailer.set(k.to_vec(), v.clone());
        }
    }
    trailer.set("Prev", Object::Integer(prev as i64));
    if classic {
        let size = next + 4;
        trailer.set("Size", Object::Integer(size as i64));
        let xref_at = out.len();
        out.extend_from_slice(b"xref\n");
        let mut sorted = offsets.clone();
        sorted.sort();
        let mut i = 0;
        while i < sorted.len() {
            let mut j = i;
            while j + 1 < sorted.len() && sorted[j + 1].0.0 == sorted[j].0.0 + 1 {
                j += 1;
            }
            out.extend_from_slice(format!("{} {}\n", sorted[i].0.0, j - i + 1).as_bytes());
            for (id, off) in &sorted[i..=j] {
                out.extend_from_slice(format!("{off:010} {:05} n \n", id.1).as_bytes());
            }
            i = j + 1;
        }
        out.extend_from_slice(b"trailer\n");
        write_dict(&mut out, &trailer);
        out.extend_from_slice(format!("\nstartxref\n{xref_at}\n%%EOF\n").as_bytes());
    } else {
        // The original uses a cross-reference stream: so does the update.
        let xs_id: ObjectId = (next + 4, 0);
        let xref_at = out.len();
        offsets.push((xs_id, xref_at));
        offsets.sort();
        let mut index = Vec::new();
        let mut data = Vec::new();
        let mut i = 0;
        while i < offsets.len() {
            let mut j = i;
            while j + 1 < offsets.len() && offsets[j + 1].0.0 == offsets[j].0.0 + 1 {
                j += 1;
            }
            index.push(Object::Integer(offsets[i].0.0 as i64));
            index.push(Object::Integer((j - i + 1) as i64));
            for (id, off) in &offsets[i..=j] {
                data.push(1u8);
                data.extend_from_slice(&(*off as u32).to_be_bytes());
                data.extend_from_slice(&id.1.to_be_bytes());
            }
            i = j + 1;
        }
        trailer.set("Type", name("XRef"));
        trailer.set("Size", Object::Integer(next as i64 + 5));
        trailer.set(
            "W",
            Object::Array(vec![
                Object::Integer(1),
                Object::Integer(4),
                Object::Integer(2),
            ]),
        );
        trailer.set("Index", Object::Array(index));
        out.extend_from_slice(format!("{} 0 obj\n", xs_id.0).as_bytes());
        write_obj(&mut out, &stream(trailer, data));
        out.extend_from_slice(b"\nendobj\n");
        out.extend_from_slice(format!("startxref\n{xref_at}\n%%EOF\n").as_bytes());
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Inspecting

/// What [`inspect`] found in a PDF.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Embedded {
    /// The payload bytes (decode with `rl_qr::Payload::from_bytes`).
    pub payload: Vec<u8>,
    pub stamp: Stamp,
    pub original_len: usize,
    /// SHA-256 of the original PDF (the file before the stamp): compare with `pdf_sha256`.
    pub original_sha256: [u8; 32],
    /// The file is exactly the original plus this stamp: nothing was changed after issue.
    pub intact: bool,
}

impl Embedded {
    /// The original PDF, as the issuer had it before embedding.
    pub fn original<'a>(&self, pdf: &'a [u8]) -> &'a [u8] {
        &pdf[..self.original_len]
    }
}

/// Finds the Results Log attachment. `Ok(None)` if the PDF has none.
pub fn inspect(pdf: &[u8]) -> Result<Option<Embedded>, PdfError> {
    let doc = Document::load_mem(pdf).map_err(parse_err)?;
    let root = match doc.trailer.get(b"Root") {
        Ok(r) => resolve_dict(&doc, r)?,
        Err(_) => return Err(PdfError::Parse("trailer has no /Root".into())),
    };
    let Ok(names) = root.get(b"Names") else {
        return Ok(None);
    };
    let names = resolve_dict(&doc, names)?;
    let Ok(ef) = names.get(b"EmbeddedFiles") else {
        return Ok(None);
    };
    let ef = resolve_dict(&doc, ef)?;
    let Ok(list) = ef.get(b"Names") else {
        return Ok(None);
    };
    let Object::Array(list) = resolve(&doc, list)? else {
        return Ok(None);
    };
    let fs = list
        .chunks(2)
        .find(|p| matches!(&p[0], Object::String(s, _) if s == ATTACHMENT.as_bytes()))
        .and_then(|p| p.get(1));
    let Some(fs) = fs else {
        return Ok(None);
    };
    let fs = resolve_dict(&doc, fs)?;
    let int = |d: &Dictionary, k: &[u8]| match d.get(k) {
        Ok(Object::Integer(i)) => Ok(*i),
        _ => Err(PdfError::Parse(format!(
            "attachment has no /{}",
            String::from_utf8_lossy(k)
        ))),
    };
    let original_len = usize::try_from(int(&fs, b"RLOriginalLength")?)
        .ok()
        .filter(|&l| l <= pdf.len())
        .ok_or_else(|| PdfError::Parse("bad /RLOriginalLength".into()))?;
    let st = match fs.get(b"RLStamp") {
        Ok(s) => resolve_dict(&doc, s)?,
        Err(_) => return Err(PdfError::Parse("attachment has no /RLStamp".into())),
    };
    let caption = match st.get(b"Caption") {
        Ok(Object::String(s, _)) => String::from_utf8_lossy(s).into_owned(),
        _ => String::new(),
    };
    let stamp = Stamp {
        page: u32::try_from(int(&st, b"Page")?).map_err(parse_err)?,
        x_um: int(&st, b"X")?,
        y_um: int(&st, b"Y")?,
        size_um: int(&st, b"Size")?,
        caption,
    };
    let efd = match fs.get(b"EF") {
        Ok(e) => resolve_dict(&doc, e)?,
        Err(_) => return Err(PdfError::Parse("attachment has no /EF".into())),
    };
    let payload = match efd.get(b"F").map(|o| resolve(&doc, o)) {
        Ok(Ok(Object::Stream(s))) => {
            if s.dict.has(b"Filter") {
                s.decompressed_content().map_err(parse_err)?
            } else {
                s.content.clone()
            }
        }
        _ => return Err(PdfError::Parse("attachment has no file stream".into())),
    };
    let original = &pdf[..original_len];
    let intact = embed(original, &payload, &stamp).is_ok_and(|e| e == pdf);
    Ok(Some(Embedded {
        payload,
        stamp,
        original_len,
        original_sha256: sha256(original),
        intact,
    }))
}

// ---------------------------------------------------------------------------------------------
// A plain document

/// A one-page A4 document: heading, rows of label and value, and a note. The bottom 75 mm are
/// left free for the stamp ([`Stamp::default_for_simple`]).
pub struct SimpleDocument<'a> {
    pub heading: &'a str,
    pub subheading: &'a str,
    pub rows: &'a [(String, String)],
    pub note: &'a str,
}

impl Stamp {
    /// Lower left of an A4 [`SimpleDocument`], 45 mm wide.
    pub fn default_for_simple(caption: &str) -> Self {
        Stamp::mm(0, 20.0, 22.0, 45.0, caption)
    }
}

/// Windows-1252 bytes for `s`, for the standard fonts. Characters it lacks are written without
/// their accents, or as `?`.
fn win_ansi(s: &str) -> Vec<u8> {
    const SPECIAL: [(char, u8); 11] = [
        ('€', 0x80),
        ('‘', 0x91),
        ('’', 0x92),
        ('“', 0x93),
        ('”', 0x94),
        ('–', 0x96),
        ('—', 0x97),
        ('Œ', 0x8c),
        ('œ', 0x9c),
        ('Š', 0x8a),
        ('š', 0x9a),
    ];
    let one = |c: char| -> Option<u8> {
        match c as u32 {
            0x20..=0x7e | 0xa0..=0xff => Some(c as u32 as u8),
            _ => SPECIAL.iter().find(|s| s.0 == c).map(|s| s.1),
        }
    };
    let mut out = Vec::new();
    for c in s.chars() {
        if let Some(b) = one(c) {
            out.push(b);
            continue;
        }
        // Combining marks (as in Yorùbá dots below) are dropped after their letter.
        if ('\u{300}'..='\u{36f}').contains(&c) || ('\u{1ab0}'..='\u{1aff}').contains(&c) {
            continue;
        }
        let mut base = None;
        unicode_normalization::char::decompose_canonical(c, |d| {
            base.get_or_insert(d);
        });
        out.push(base.and_then(one).unwrap_or(b'?'));
    }
    out
}

pub fn simple_document(d: &SimpleDocument<'_>) -> Vec<u8> {
    let mut c = Vec::new();
    let mut line = |font: &str, size: f64, x: f64, y: f64, s: &str, grey: bool| {
        c.extend_from_slice(
            format!(
                "BT {} g /{font} {} Tf {} {} Td ",
                if grey { "0.35" } else { "0" },
                fmt_num(size),
                fmt_num(x),
                fmt_num(y)
            )
            .as_bytes(),
        );
        write_literal(&mut c, &win_ansi(s));
        c.extend_from_slice(b" Tj ET\n");
    };
    let left = 20.0 * MM;
    let mut y = 842.0 - 30.0 * MM;
    line("F2", 20.0, left, y, d.heading, false);
    y -= 22.0;
    line("F1", 13.0, left, y, d.subheading, true);
    y -= 40.0;
    for (label, value) in d.rows {
        line("F1", 10.5, left, y, label, true);
        line("F2", 11.5, left + 45.0 * MM, y, value, false);
        y -= 21.0;
        if y < 80.0 * MM {
            break;
        }
    }
    if !d.note.is_empty() {
        line("F1", 9.0, left, 78.0 * MM, d.note, true);
    }
    let font = |base: &str| {
        Object::Dictionary(dict(vec![
            ("Type", name("Font")),
            ("Subtype", name("Type1")),
            ("BaseFont", name(base)),
            ("Encoding", name("WinAnsiEncoding")),
        ]))
    };
    let r = |n: u32| Object::Reference((n, 0));
    let objects = [
        Object::Dictionary(dict(vec![("Type", name("Catalog")), ("Pages", r(2))])),
        Object::Dictionary(dict(vec![
            ("Type", name("Pages")),
            ("Kids", Object::Array(vec![r(3)])),
            ("Count", Object::Integer(1)),
        ])),
        Object::Dictionary(dict(vec![
            ("Type", name("Page")),
            ("Parent", r(2)),
            (
                "MediaBox",
                Object::Array(vec![
                    Object::Integer(0),
                    Object::Integer(0),
                    Object::Integer(595),
                    Object::Integer(842),
                ]),
            ),
            (
                "Resources",
                Object::Dictionary(dict(vec![(
                    "Font",
                    Object::Dictionary(dict(vec![("F1", r(5)), ("F2", r(6))])),
                )])),
            ),
            ("Contents", r(4)),
        ])),
        stream(Dictionary::new(), c),
        font("Helvetica"),
        font("Helvetica-Bold"),
    ];
    let mut out = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n".to_vec();
    let mut offsets = Vec::new();
    for (i, o) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
        write_obj(&mut out, o);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref_at = out.len();
    out.extend_from_slice(
        format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes(),
    );
    for off in offsets {
        out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<</Size {} /Root 1 0 R>>\nstartxref\n{xref_at}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn win_ansi_keeps_latin_and_drops_other_marks() {
        assert_eq!(
            super::win_ansi("Adébáyọ̀ – Ọlá"),
            b"Ad\xe9b\xe1yo \x96 Ol\xe1"
        );
    }
}
