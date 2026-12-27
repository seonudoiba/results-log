//! The Results Log verifier (technical documentation §15): checks a scanned QR payload against a
//! trust policy and a registry snapshot, with no network access.
//!
//! `no_std` + `alloc` and free of I/O, so the same code runs in the CLI, the web page (WASM) and
//! the mobile app. The `std` feature adds trust policy files, schemas for display and JSON
//! reports; the `demo` feature builds a complete example (logs, registry, documents) for tests
//! and for trying the apps.
//!
//! What an offline check proves: the checkpoint is signed by the log and cosigned by enough
//! witnesses; the document's entry is in that tree; the issuer signed it with a key the registry
//! lists for it, active when the entry was logged. What it cannot know: corrections or
//! withdrawals logged after the checkpoint in the code, and registry changes after the snapshot.
//! The report says so ([`Report::checked_as_of`]). [`verify_online`] closes that gap with the
//! log's answer for the document's index (technical documentation §13, §15 step 10): the
//! latest checkpoint, proofs, and the entries that supersede it, each checked here, so the
//! online service can hide a correction (monitors catch that) but cannot invent one.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(feature = "demo")]
pub mod demo;
mod online;
#[cfg(feature = "std")]
mod report;
#[cfg(feature = "std")]
pub mod schema;
mod snapshot;

pub use online::{
    Online, OnlineStatus, ProvenEntry, Supersession, SupersessionCheck, online_url, verify_online,
};
#[cfg(feature = "std")]
pub use report::fmt_time;
pub use snapshot::RegistrySnapshot;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use rl_entry::{Claims, IssuerId, Kind, Reason};
use rl_note::{CheckpointPolicy, VerifiedCheckpoint};
use rl_qr::{Payload, QrError};
use rl_registry::{DocumentProblem, DocumentStatus};

/// How far `issued_at` may be after the log time (the sequencer's default `max_skew`).
pub const DEFAULT_MAX_SKEW: u64 = 86_400;

/// What a verifier trusts: logs with their witness quorums, which of them is the issuer
/// registry, and the registration authorities.
#[derive(Clone, Debug)]
pub struct Trust {
    pub logs: Vec<CheckpointPolicy>,
    pub registry_log: String,
    pub authorities: Vec<[u8; 32]>,
    pub max_skew: u64,
    /// `(origin, public API base URL)` for the logs that can be checked online.
    pub urls: Vec<(String, String)>,
}

impl Trust {
    /// Reads a trust policy file (see `rl_note::policy`); it must have a `[registry]` section.
    #[cfg(feature = "std")]
    pub fn from_toml(s: &str) -> Result<Self, String> {
        let p = rl_note::policy::TrustPolicy::from_toml(s)?;
        let r = p
            .registry()
            .ok_or("the trust policy has no [registry] section")?
            .clone();
        let urls = p
            .logs()
            .filter_map(|l| Some((l.origin.clone(), p.url(&l.origin)?.to_string())))
            .collect();
        Ok(Self {
            logs: p.logs().cloned().collect(),
            registry_log: r.origin,
            authorities: r.authorities,
            max_skew: DEFAULT_MAX_SKEW,
            urls,
        })
    }

    /// The public API base URL of a log, for online checks.
    pub fn url(&self, origin: &str) -> Option<&str> {
        self.urls
            .iter()
            .find(|u| u.0 == origin)
            .map(|u| u.1.as_str())
    }

    fn log_by_id(&self, id: u32) -> Option<&CheckpointPolicy> {
        self.logs.iter().find(|l| l.log_key.key_hash() == id)
    }

    fn registry_policy(&self) -> Option<&CheckpointPolicy> {
        self.logs.iter().find(|l| l.origin == self.registry_log)
    }
}

/// The verdict, most to least favourable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Genuine, checked online against the log's latest checkpoint: not corrected or withdrawn.
    Valid,
    /// Genuine, as of the checkpoint in the code and the registry snapshot.
    ValidOffline,
    /// Genuinely logged, but signed with a key the issuer reported compromised (at
    /// `revoked_at`) from a time at or before the entry was logged: the document may not be the
    /// issuer's.
    KeyCompromised {
        revoked_at: u64,
    },
    /// The code has no proof (an online-only code): it can only be checked online.
    NeedsOnline,
    /// Genuine, but the issuer has since logged a correction: `by` is the newest version.
    Superseded {
        by: u64,
    },
    /// Genuine, but the issuer has since withdrawn it (entry `by`).
    Withdrawn {
        by: u64,
        reason: Option<Reason>,
    },
    Invalid,
}

/// Why a document is [`Status::Invalid`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    /// Not a Results Log code, or damaged.
    Unreadable(QrError),
    /// The code names a log this verifier does not trust (or the registry log).
    UnknownLog,
    /// The checkpoint's signatures do not meet the trust policy.
    Checkpoint(String),
    /// The entry is not in the log: the claims or the entry were altered, or the proof is wrong.
    NotInLog,
    /// The entry fails a registry check.
    Registry(DocumentProblem),
    /// The issuer, key or document type is unknown, but the registry snapshot is older than the
    /// document's checkpoint: a newer snapshot may know it.
    RegistryOutdated(DocumentProblem),
    /// The issuer dated the document later than the log says it was logged.
    IssuedAfterLogging { issued_at: u64, logged_by: u64 },
    /// The PDF was changed after the code was embedded in it.
    PdfAltered,
    /// The PDF is not the one whose hash the issuer logged.
    PdfMismatch,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Problem::Unreadable(e) => write!(f, "{e}"),
            Problem::UnknownLog => f.write_str("the code is from a log this verifier does not trust"),
            Problem::Checkpoint(e) => write!(f, "the log checkpoint in the code is not trusted: {e}"),
            Problem::NotInLog => f.write_str(
                "the document does not match the log: its details were altered or the code is forged",
            ),
            Problem::Registry(p) => write!(f, "{p}"),
            Problem::RegistryOutdated(p) => write!(
                f,
                "{p} in this verifier's registry copy, which is older than the document; update the verifier and try again"
            ),
            Problem::IssuedAfterLogging { .. } => {
                f.write_str("the issue date is later than the date the log recorded the document")
            }
            Problem::PdfAltered => f.write_str(
                "the PDF file was changed after it was issued; ask the holder for the original file",
            ),
            Problem::PdfMismatch => f.write_str(
                "the PDF file is not the one the issuer logged, although its code is genuine",
            ),
        }
    }
}

/// The issuer as registered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuerInfo {
    pub legal_name: String,
    pub display_name: Option<String>,
    pub country: String,
    pub domain: String,
    pub accreditation: Option<String>,
}

/// What the code says, for the person checking to compare with the paper. Present whenever the
/// code could be read, even if invalid (then it must not be trusted).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Details {
    pub log: Option<String>,
    pub index: u64,
    pub kind: Kind,
    pub supersedes: Option<u64>,
    pub reason: Option<Reason>,
    pub issuer_id: IssuerId,
    pub issuer: Option<IssuerInfo>,
    pub doc_type: u64,
    /// The registered schema's SHA-256, to find field names for display.
    pub schema_sha256: Option<[u8; 32]>,
    pub historic: bool,
    /// As stated by the issuer.
    pub issued_at: u64,
    pub claims: Claims,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub status: Status,
    pub problem: Option<Problem>,
    pub details: Option<Details>,
    /// Tree size of the checkpoint in the code.
    pub checkpoint_size: Option<u64>,
    /// Earliest witness cosignature time: the entry was logged no later than this.
    pub logged_by: Option<u64>,
    /// Latest witness time of the registry snapshot.
    pub registry_as_of: Option<u64>,
    /// Set by [`Report::check_pdf`] when a PDF file was verified.
    pub pdf: Option<PdfCheck>,
    /// Set by [`verify_online`].
    pub online: Option<Online>,
}

/// What the verifier learned about a PDF file (from `rl_pdf::inspect`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PdfFacts {
    /// The file is exactly the original plus the embedded code.
    pub intact: bool,
    /// SHA-256 of the original, before the code was embedded.
    pub original_sha256: [u8; 32],
}

/// The PDF file's own check, when the code in it is genuine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PdfCheck {
    /// The file is the one whose hash the issuer logged.
    Matches,
    /// The issuer did not log the file's hash: only the details in the code are proven.
    NotLogged,
}

impl Report {
    fn invalid(p: Problem, details: Option<Details>) -> Self {
        Self {
            status: Status::Invalid,
            problem: Some(p),
            details,
            checkpoint_size: None,
            logged_by: None,
            registry_as_of: None,
            pdf: None,
            online: None,
        }
    }

    /// Adds the checks of a PDF file the code was taken from: unchanged since issue, and the
    /// same file whose hash (`pdf_sha256` in the schema) the issuer logged.
    #[cfg(feature = "std")]
    pub fn check_pdf(&mut self, facts: &PdfFacts, schemas: Option<&schema::Schemas>) {
        if self.status == Status::Invalid {
            return;
        }
        if !facts.intact {
            self.status = Status::Invalid;
            self.problem = Some(Problem::PdfAltered);
            return;
        }
        let logged = self.details.as_ref().and_then(|d| {
            let s = schemas?.get(&d.schema_sha256?)?;
            let f = s.fields.iter().find(|f| f.name == "pdf_sha256")?;
            match d.claims.get(f.key)? {
                rl_entry::Claim::Bytes(b) => Some(b),
                _ => None,
            }
        });
        match logged {
            Some(h) if h == facts.original_sha256 => self.pdf = Some(PdfCheck::Matches),
            Some(_) => {
                self.status = Status::Invalid;
                self.problem = Some(Problem::PdfMismatch);
            }
            None => self.pdf = Some(PdfCheck::NotLogged),
        }
    }

    /// The time up to which the result holds: corrections and withdrawals logged later are
    /// not known offline.
    pub fn checked_as_of(&self) -> Option<u64> {
        match &self.online {
            Some(o) if o.error.is_none() => o.as_of.or(self.logged_by),
            _ => self.logged_by,
        }
    }
}

fn details(p: &Payload, log: Option<&CheckpointPolicy>, reg: &RegistrySnapshot) -> Details {
    let b = &p.entry.body;
    let issuer = reg.registry().issuer(&b.issuer);
    let schema = issuer.and_then(|i| i.schemas.get(&b.doc_type));
    Details {
        log: log.map(|l| l.origin.clone()),
        index: p.index,
        kind: b.kind,
        supersedes: b.supersedes,
        reason: b.reason,
        issuer_id: b.issuer,
        issuer: issuer.map(|i| IssuerInfo {
            legal_name: i.legal_name.clone(),
            display_name: i.display_name.clone(),
            country: i.country.clone(),
            domain: i.domain.clone(),
            accreditation: i.accreditation.clone(),
        }),
        doc_type: b.doc_type,
        schema_sha256: schema.map(|s| s.schema_sha256),
        historic: schema.is_some_and(|s| s.historic()),
        issued_at: b.issued_at,
        claims: p.claims.clone(),
    }
}

/// Verifies scanned text offline (technical documentation §15, steps 1–9 and 11). `now` (Unix
/// seconds) is used only when the trust policy requires no witnesses.
pub fn verify(text: &str, trust: &Trust, registry: &RegistrySnapshot, now: u64) -> Report {
    verify_parts(text, trust, registry, now).0
}

/// What the offline check learned, for the online check to build on.
pub(crate) struct Parsed<'t> {
    pub p: Payload,
    pub log: &'t CheckpointPolicy,
    pub details: Details,
    /// The checkpoint in the code, if it has one.
    pub checkpoint: Option<VerifiedCheckpoint>,
}

pub(crate) fn verify_parts<'t>(
    text: &str,
    trust: &'t Trust,
    registry: &RegistrySnapshot,
    now: u64,
) -> (Report, Option<Parsed<'t>>) {
    // 1. Parse. The entry is rebuilt with the commitment recomputed from salt and claims (4–5).
    let p = match Payload::from_text(text) {
        Ok(p) => p,
        Err(e) => return (Report::invalid(Problem::Unreadable(e), None), None),
    };
    // 2. The log, by the key hash in the code. Registry entries are not documents.
    let log = trust
        .log_by_id(p.log_id)
        .filter(|l| l.origin != trust.registry_log);
    let d = details(&p, log, registry);
    let Some(log) = log else {
        return (Report::invalid(Problem::UnknownLog, Some(d)), None);
    };
    let Some(offline) = &p.offline else {
        let report = Report {
            status: Status::NeedsOnline,
            problem: None,
            details: Some(d.clone()),
            checkpoint_size: None,
            logged_by: None,
            registry_as_of: registry.as_of(),
            pdf: None,
            online: None,
        };
        let parsed = Parsed {
            p,
            log,
            details: d,
            checkpoint: None,
        };
        return (report, Some(parsed));
    };
    // 3. The checkpoint, rebuilt from the policy's names, must meet the policy.
    let note = p.checkpoint_note(log).expect("offline payload");
    let cp = match log.verify(&note) {
        Ok(v) => v,
        Err(e) => {
            return (
                Report::invalid(Problem::Checkpoint(e.to_string()), Some(d)),
                None,
            );
        }
    };
    let mut report = Report {
        status: Status::Invalid,
        problem: None,
        details: None,
        checkpoint_size: Some(cp.checkpoint.size),
        logged_by: cp.earliest_cosignature(),
        registry_as_of: registry.as_of(),
        pdf: None,
        online: None,
    };
    // 7. The entry (with the recomputed commitment) is in the tree.
    let leaf = p.leaf_hash();
    if rl_merkle::verify_inclusion(
        &leaf,
        p.index,
        cp.checkpoint.size,
        &offline.proof,
        &cp.checkpoint.root,
    )
    .is_err()
    {
        report.problem = Some(Problem::NotInLog);
        report.details = Some(d);
        return (report, None);
    }
    let t = report.logged_by.unwrap_or(now);
    check_entry(&mut report, &p, &d, registry, t, trust.max_skew);
    report.details = Some(d.clone());
    let parsed = Parsed {
        p,
        log,
        details: d,
        checkpoint: Some(cp),
    };
    (report, Some(parsed))
}

/// The status of an entry as the registry sees it at log time `t`.
pub(crate) fn entry_status(
    registry: &RegistrySnapshot,
    e: &rl_entry::Entry,
    t: u64,
) -> Result<DocumentStatus, DocumentProblem> {
    // The log time is at most `t`; a key retired after the issue date but before `t` is still
    // fine (retiring a key is routine, and the sequencer refused the entry if the key was
    // retired then).
    let reg = registry.registry();
    let result = reg.check_document(e, t);
    if result == Err(DocumentProblem::KeyRetired) {
        let earlier = reg.check_document(e, e.body.issued_at.min(t));
        if earlier == Ok(DocumentStatus::Valid) {
            return earlier;
        }
    }
    result
}

/// Steps 6, 8 and 9 for an entry known to be in the log by time `t`: sets the status (valid
/// offline, key compromised) or the problem.
pub(crate) fn check_entry(
    report: &mut Report,
    p: &Payload,
    d: &Details,
    registry: &RegistrySnapshot,
    t: u64,
    max_skew: u64,
) {
    // 6, 8. Issuer signature, key status at the log time, suspension, schema.
    match entry_status(registry, &p.entry, t) {
        Ok(DocumentStatus::Valid) => report.status = Status::ValidOffline,
        Ok(DocumentStatus::KeyCompromised { revoked_at }) => {
            report.status = Status::KeyCompromised { revoked_at }
        }
        Err(
            pr @ (DocumentProblem::UnknownIssuer
            | DocumentProblem::UnknownKey
            | DocumentProblem::UnknownDocType
            | DocumentProblem::KeyNotYetValid),
        ) if registry.as_of().is_none_or(|r| r < t) => {
            report.status = Status::Invalid;
            report.problem = Some(Problem::RegistryOutdated(pr))
        }
        Err(pr) => {
            report.status = Status::Invalid;
            report.problem = Some(Problem::Registry(pr))
        }
    }
    // 9. The issue date is plausible (historic documents are dated by the issuer alone).
    if report.problem.is_none() && !d.historic && p.entry.body.issued_at > t + max_skew {
        report.status = Status::Invalid;
        report.problem = Some(Problem::IssuedAfterLogging {
            issued_at: p.entry.body.issued_at,
            logged_by: t,
        });
    }
}
