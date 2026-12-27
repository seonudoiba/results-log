//! Reports for people: the message shown by the apps, and JSON for the web and mobile wrappers.

use crate::schema::{Schemas, label};
use crate::{Details, PdfCheck, Problem, Report, Status, SupersessionCheck};
use rl_entry::{Claim, Kind, Reason};
use serde_json::{Value, json};

/// Unix seconds as `2026-07-14 10:30 UTC`.
pub fn fmt_time(t: u64) -> String {
    let days = (t / 86_400) as i64;
    let secs = t % 86_400;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        secs / 3600,
        secs / 60 % 60
    )
}

fn claim_text(c: &Claim) -> String {
    match c {
        Claim::Text(s) => s.clone(),
        Claim::Uint(n) => n.to_string(),
        Claim::Bytes(b) => b.iter().map(|x| format!("{x:02x}")).collect(),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn reason_text(r: Reason) -> &'static str {
    match r {
        Reason::Typo => "typing error",
        Reason::Regrade => "regrade",
        Reason::Withdrawn => "withdrawn",
        Reason::Fraud => "fraud",
        Reason::Other => "other",
    }
}

impl Details {
    pub fn issuer_name(&self) -> String {
        match &self.issuer {
            Some(i) => i
                .display_name
                .clone()
                .unwrap_or_else(|| i.legal_name.clone()),
            None => format!("unregistered issuer {}", hex(&self.issuer_id)),
        }
    }

    /// The claims as `(label, value)` in the schema's display order, or by key without one.
    pub fn labelled_claims(&self, schemas: Option<&Schemas>) -> Vec<(String, String)> {
        let schema = self
            .schema_sha256
            .and_then(|h| schemas.and_then(|s| s.get(&h)))
            .filter(|s| s.doc_type == self.doc_type);
        let keys: Vec<u64> = match schema {
            Some(s) => {
                let mut k = s.order();
                k.retain(|k| self.claims.get(*k).is_some());
                // Claims the schema does not name, after the named ones.
                k.extend(
                    self.claims
                        .iter()
                        .map(|c| c.0)
                        .filter(|c| s.field(*c).is_none()),
                );
                k
            }
            None => self.claims.iter().map(|c| c.0).collect(),
        };
        keys.into_iter()
            .filter_map(|k| {
                let v = self.claims.get(k)?;
                let name = schema
                    .and_then(|s| s.field(k))
                    .map(|f| label(&f.name))
                    .unwrap_or_else(|| format!("Field {k}"));
                Some((name, claim_text(&v)))
            })
            .collect()
    }
}

impl Report {
    pub fn headline(&self) -> &'static str {
        match self.status {
            Status::Valid => "VALID",
            Status::ValidOffline => "VALID OFFLINE",
            Status::KeyCompromised { .. } => "WARNING: ISSUER KEY COMPROMISED",
            Status::NeedsOnline => "CHECK ONLINE",
            Status::Superseded { .. } => "SUPERSEDED: A CORRECTED VERSION EXISTS",
            Status::Withdrawn { .. } => "WITHDRAWN BY THE ISSUER",
            Status::Invalid => "NOT VALID",
        }
    }

    /// One paragraph for the person checking.
    pub fn message(&self) -> String {
        let issuer = self
            .details
            .as_ref()
            .map_or_else(|| "the issuer".to_string(), Details::issuer_name);
        let newest = self.online.as_ref().and_then(|o| o.newest());
        let when = |t: u64| fmt_time(t)[..10].to_string();
        let mut m = match (&self.status, &self.problem) {
            (Status::Valid, _) => {
                let mut s = format!("Issued by {issuer} and recorded in the public log");
                if let Some(t) = self.logged_by {
                    s += &format!(" by {}", fmt_time(t));
                }
                s += ". Compare the details below with the paper: they must match exactly.";
                if let Some(t) = self.checked_as_of() {
                    s += &format!(
                        " Checked online against the log as of {}: it has not been corrected or withdrawn.",
                        fmt_time(t)
                    );
                }
                s
            }
            (Status::Superseded { by }, _) => {
                let mut s = format!(
                    "This document is genuine, but {issuer} has since replaced it with a corrected version (log entry {by}"
                );
                if let Some(n) = newest {
                    if let Some(r) = n.reason {
                        s += &format!(", {}", reason_text(r));
                    }
                    s += &format!(", issued {}", when(n.issued_at));
                }
                s += "). Do not rely on the details below: ask the holder for the corrected document.";
                s
            }
            (Status::Withdrawn { by, reason }, _) => {
                let mut s = format!("{issuer} has withdrawn this document");
                if let Some(n) = newest {
                    s += &format!(" (on {}", when(n.issued_at));
                    if let Some(r) = reason {
                        s += &format!(", reason: {}", reason_text(*r));
                    }
                    s += &format!(", log entry {by})");
                }
                s += ". Do not accept it, even though its code is genuine.";
                s
            }
            (Status::ValidOffline, _) => {
                let mut s = format!("Issued by {issuer} and recorded in the public log");
                if let Some(t) = self.logged_by {
                    s += &format!(" by {}", fmt_time(t));
                }
                s += ". Compare the details below with the paper: they must match exactly.";
                if let Some(t) = self.logged_by {
                    s += &format!(
                        " Checked offline against the log as of {}; go online to check for later corrections or withdrawal.",
                        fmt_time(t)
                    );
                }
                s
            }
            (Status::KeyCompromised { revoked_at }, _) => format!(
                "This document is in the public log, but it was signed with a key that {issuer} reported compromised on {}, for documents logged after it was stolen. It may not have been issued by {issuer}: contact them to confirm.",
                fmt_time(*revoked_at)
            ),
            (Status::NeedsOnline, _) => {
                "This code has no offline proof. Connect to the internet to check it.".to_string()
            }
            (Status::Invalid, Some(p)) => format!("Do not accept this document: {p}."),
            (Status::Invalid, None) => "Do not accept this document.".to_string(),
        };
        if let Some(o) = &self.online {
            if let Some(e) = &o.error {
                m += &format!(
                    " The online check could not be completed ({e}), so this is the offline result."
                );
            } else if let Some(x) = o.doubtful() {
                let what = if x.kind == Kind::Revocation {
                    "withdrawal"
                } else {
                    "correction"
                };
                let why = match x.check {
                    SupersessionCheck::KeyCompromised { .. } => {
                        "it was signed with a key the issuer reported compromised".to_string()
                    }
                    SupersessionCheck::Unverified(p) => {
                        format!("{p} in this verifier's registry copy")
                    }
                    SupersessionCheck::Verified => String::new(),
                };
                m += &format!(
                    " The log also lists a later {what} of this document (log entry {}) that could not be verified: {why}. Contact the issuer.",
                    x.index
                );
            }
        }
        if let Some(d) = &self.details
            && self.status != Status::Invalid
        {
            if d.kind == Kind::Correction {
                m += &format!(
                    " This document corrects an earlier one (log entry {}{}).",
                    d.supersedes.unwrap_or_default(),
                    d.reason
                        .map_or(String::new(), |r| format!(", {}", reason_text(r)))
                );
            }
            match self.pdf {
                Some(PdfCheck::Matches) => {
                    m += " The PDF file is exactly the one the issuer logged.";
                }
                Some(PdfCheck::NotLogged) => {
                    m += " The issuer did not log this PDF file's fingerprint, so only the details shown here are proven, not the rest of the file.";
                }
                None => {}
            }
            if d.historic {
                m += &format!(
                    " The issue date, {}, is stated by the issuer; the log recorded it later.",
                    &fmt_time(d.issued_at)[..10]
                );
            }
        }
        m
    }

    /// The report as JSON, for the web and mobile apps.
    pub fn to_json(&self, schemas: Option<&Schemas>) -> Value {
        let status = match self.status {
            Status::Valid => "valid",
            Status::ValidOffline => "valid_offline",
            Status::KeyCompromised { .. } => "key_compromised",
            Status::NeedsOnline => "needs_online",
            Status::Superseded { .. } => "superseded",
            Status::Withdrawn { .. } => "withdrawn",
            Status::Invalid => "invalid",
        };
        let online = self.online.as_ref().map(|o| {
            json!({
                "tree_size": o.tree_size,
                "as_of": o.as_of,
                "as_of_text": o.as_of.map(fmt_time),
                "error": o.error,
                "supersessions": o.supersessions.iter().map(|s| json!({
                    "index": s.index,
                    "kind": if s.kind == Kind::Revocation { "withdrawal" } else { "correction" },
                    "reason": s.reason.map(reason_text),
                    "issued_at": s.issued_at,
                    "issued_at_text": &fmt_time(s.issued_at)[..10],
                    "check": match s.check {
                        SupersessionCheck::Verified => "verified",
                        SupersessionCheck::KeyCompromised { .. } => "key_compromised",
                        SupersessionCheck::Unverified(_) => "unverified",
                    },
                })).collect::<Vec<_>>(),
            })
        });
        let problem_code = self.problem.as_ref().map(|p| match p {
            Problem::Unreadable(_) => "unreadable",
            Problem::UnknownLog => "unknown_log",
            Problem::Checkpoint(_) => "checkpoint",
            Problem::NotInLog => "not_in_log",
            Problem::Registry(_) => "registry",
            Problem::RegistryOutdated(_) => "registry_outdated",
            Problem::IssuedAfterLogging { .. } => "issued_after_logging",
            Problem::PdfAltered => "pdf_altered",
            Problem::PdfMismatch => "pdf_mismatch",
        });
        let time = |t: Option<u64>| t.map(fmt_time);
        let details = self.details.as_ref().map(|d| {
            let schema = d.schema_sha256.and_then(|h| schemas.and_then(|s| s.get(&h)));
            json!({
                "issuer": {
                    "id": hex(&d.issuer_id),
                    "name": d.issuer_name(),
                    "registered": d.issuer.is_some(),
                    "legal_name": d.issuer.as_ref().map(|i| &i.legal_name),
                    "country": d.issuer.as_ref().map(|i| &i.country),
                    "domain": d.issuer.as_ref().map(|i| &i.domain),
                    "accreditation": d.issuer.as_ref().and_then(|i| i.accreditation.as_ref()),
                },
                "document": {
                    "type": d.doc_type,
                    "schema": schema.map(|s| &s.name),
                    "title": schema.and_then(|s| s.title.as_ref()),
                    "kind": match d.kind { Kind::Document => "document", Kind::Correction => "correction", Kind::Revocation => "revocation" },
                    "supersedes": d.supersedes,
                    "reason": d.reason.map(reason_text),
                    "issued_at": d.issued_at,
                    "issued_at_text": &fmt_time(d.issued_at)[..10],
                    "historic": d.historic,
                    "log": d.log,
                    "index": d.index,
                },
                "claims": d.labelled_claims(schemas).into_iter()
                    .map(|(l, v)| json!({"label": l, "value": v}))
                    .collect::<Vec<_>>(),
            })
        });
        json!({
            "status": status,
            "headline": self.headline(),
            "message": self.message(),
            "problem": problem_code,
            "problem_text": self.problem.as_ref().map(|p| p.to_string()),
            "revoked_at": match self.status { Status::KeyCompromised { revoked_at } => Some(revoked_at), _ => None },
            "details": details,
            "checkpoint_size": self.checkpoint_size,
            "superseded_by": match self.status {
                Status::Superseded { by } | Status::Withdrawn { by, .. } => Some(by),
                _ => None,
            },
            "checked_as_of": self.checked_as_of(),
            "checked_as_of_text": time(self.checked_as_of()),
            "logged_by": self.logged_by,
            "logged_by_text": time(self.logged_by),
            "online": online,
            "registry_as_of": self.registry_as_of,
            "registry_as_of_text": time(self.registry_as_of),
            "pdf": self.pdf.map(|p| match p { PdfCheck::Matches => "matches", PdfCheck::NotLogged => "not_logged" }),
        })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn dates() {
        assert_eq!(super::fmt_time(0), "1970-01-01 00:00 UTC");
        assert_eq!(super::fmt_time(951_782_400), "2000-02-29 00:00 UTC");
        assert_eq!(super::fmt_time(1_784_000_000), "2026-07-14 03:33 UTC");
    }
}
