//! Online verification (technical documentation §13, §15 step 10).
//!
//! The verifier asks the log's public API for the document's index
//! (`GET <url>/v1/supersessions/<index>?from=<size of the code's checkpoint>`, see
//! [`online_url`]) and gets an [`OnlineStatus`]: the latest cosigned checkpoint, an inclusion
//! proof for the document, a consistency proof from the code's checkpoint, and the entries that
//! supersede the document, newest last, each with its inclusion proof.
//!
//! Nothing in the answer is trusted: the checkpoint must meet the trust policy, the log must be
//! consistent with the checkpoint in the code, and each superseding entry must be in the log,
//! signed by the same issuer with a registered key and must supersede the one before it. So a
//! dishonest service can only leave supersessions out, which public monitors detect by
//! rebuilding the index from the log.
//!
//! Fetching is left to the caller (the CLI, the web page, the mobile app), so this stays free
//! of I/O.

use crate::{
    Parsed, Problem, RegistrySnapshot, Report, Status, Trust, check_entry, entry_status,
    verify_parts,
};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use rl_entry::{Entry, Kind, Reason};
use rl_merkle::{Hash, leaf_hash};
use rl_qr::Payload;
use rl_registry::{DocumentProblem, DocumentStatus};

/// An entry with its inclusion proof in the tree of the answer's checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvenEntry {
    pub index: u64,
    pub entry: Vec<u8>,
    pub inclusion_proof: Vec<Hash>,
}

/// The log's answer for one index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnlineStatus {
    pub index: u64,
    /// The latest cosigned checkpoint (signed note text).
    pub checkpoint: String,
    /// Of the entry at `index`, in the tree of `checkpoint`.
    pub inclusion_proof: Vec<Hash>,
    /// From the tree size the request gave as `from` to the size of `checkpoint`.
    pub consistency_proof: Vec<Hash>,
    /// The entries superseding `index`, in log order: the first supersedes `index`, each next
    /// one the one before it.
    pub supersessions: Vec<ProvenEntry>,
}

/// How far a superseding entry was checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SupersessionCheck {
    /// Signed by the issuer with a key valid when it was logged.
    Verified,
    /// Signed with a key the issuer reported compromised: it may not be the issuer's.
    KeyCompromised { revoked_at: u64 },
    /// Fails the registry check in this verifier's registry copy (perhaps an outdated copy).
    Unverified(DocumentProblem),
}

/// A later entry that supersedes the document (or the supersession before it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Supersession {
    pub index: u64,
    /// [`Kind::Correction`] or [`Kind::Revocation`] (a withdrawal).
    pub kind: Kind,
    pub reason: Option<Reason>,
    /// As stated by the issuer.
    pub issued_at: u64,
    pub check: SupersessionCheck,
}

/// What the online check found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Online {
    /// Size of the log's latest checkpoint (0 if the check failed).
    pub tree_size: u64,
    /// The latest witness time on that checkpoint: the log was at least this current.
    pub as_of: Option<u64>,
    /// The supersession chain, in log order. The status only follows the verified prefix.
    pub supersessions: Vec<Supersession>,
    /// Why the online check could not be completed (the offline result stands).
    pub error: Option<String>,
}

impl Online {
    fn failed(e: impl Into<String>) -> Self {
        Self {
            tree_size: 0,
            as_of: None,
            supersessions: Vec::new(),
            error: Some(e.into()),
        }
    }

    /// The newest verified supersession, if any.
    pub fn newest(&self) -> Option<&Supersession> {
        self.supersessions
            .iter()
            .take_while(|s| s.check == SupersessionCheck::Verified)
            .last()
    }

    /// The first supersession that could not be verified, if any.
    pub fn doubtful(&self) -> Option<&Supersession> {
        self.supersessions
            .iter()
            .find(|s| s.check != SupersessionCheck::Verified)
    }
}

/// Where to fetch the [`OnlineStatus`] for a scanned code, if the trust policy gives the log
/// a URL. Only the index (and the code's tree size) is sent.
pub fn online_url(text: &str, trust: &Trust) -> Option<String> {
    let p = Payload::from_text(text).ok()?;
    let log = trust
        .log_by_id(p.log_id)
        .filter(|l| l.origin != trust.registry_log)?;
    let base = trust.url(&log.origin)?;
    let mut u = format!("{base}/v1/supersessions/{}", p.index);
    if let Some(o) = &p.offline {
        u += &format!("?from={}", o.checkpoint.size);
    }
    Some(u)
}

/// Verifies a code offline, then with the log's online answer (or the error fetching it).
///
/// The online answer never turns an invalid code valid. It can show that a genuine document
/// was since corrected ([`Status::Superseded`]) or withdrawn ([`Status::Withdrawn`]), confirm
/// it is current ([`Status::Valid`]), or settle an online-only code. If the answer cannot be
/// used, [`Report::online`] carries the reason and the offline result stands.
pub fn verify_online(
    text: &str,
    trust: &Trust,
    registry: &RegistrySnapshot,
    now: u64,
    answer: Result<&OnlineStatus, &str>,
) -> Report {
    let (mut report, parsed) = verify_parts(text, trust, registry, now);
    let Some(parsed) = parsed else {
        return report;
    };
    if report.status == Status::Invalid {
        return report;
    }
    let s = match answer {
        Ok(s) => s,
        Err(e) => {
            report.online = Some(Online::failed(format!("could not reach the log: {e}")));
            return report;
        }
    };
    if let Err(e) = apply(&mut report, &parsed, s, trust, registry, now) {
        report.online = Some(Online::failed(e));
    }
    report
}

/// The latest time an entry can have been logged, given that the tree containing it was
/// cosigned at `cosigned`: the sequencer refuses non-historic entries dated more than
/// `max_skew` from its clock, so it was also logged by `issued_at + max_skew`.
fn logged_by(e: &Entry, cosigned: u64, historic: bool, max_skew: u64) -> u64 {
    if historic {
        cosigned
    } else {
        cosigned.min(e.body.issued_at.saturating_add(max_skew))
    }
}

fn apply(
    report: &mut Report,
    parsed: &Parsed<'_>,
    s: &OnlineStatus,
    trust: &Trust,
    registry: &RegistrySnapshot,
    now: u64,
) -> Result<(), String> {
    let p = &parsed.p;
    let latest = parsed
        .log
        .verify(&s.checkpoint)
        .map_err(|e| format!("the log's latest checkpoint is not trusted: {e}"))?;
    let (size, root) = (latest.checkpoint.size, latest.checkpoint.root);
    if s.index != p.index {
        return Err(format!(
            "the log answered for entry {} instead of {}",
            s.index, p.index
        ));
    }
    if p.index >= size {
        return Err(format!(
            "entry {} is not in the log's latest checkpoint (size {size})",
            p.index
        ));
    }
    if let Some(old) = &parsed.checkpoint {
        let o = &old.checkpoint;
        if o.size > size {
            return Err(format!(
                "the log's latest checkpoint (size {size}) is older than the one in the code (size {})",
                o.size
            ));
        }
        rl_merkle::verify_consistency(o.size, size, &s.consistency_proof, &o.root, &root).map_err(
            |_| {
                "THE LOG IS NOT CONSISTENT with the checkpoint in this code: it may have been \
                 forked or rewritten. Please report this to the log's witnesses."
                    .to_string()
            },
        )?;
    }
    if rl_merkle::verify_inclusion(&p.leaf_hash(), p.index, size, &s.inclusion_proof, &root)
        .is_err()
    {
        if parsed.checkpoint.is_some() {
            return Err("the log's inclusion proof for this entry does not verify".into());
        }
        // An online-only code: the latest checkpoint is all there is to check it against.
        report.status = Status::Invalid;
        report.problem = Some(Problem::NotInLog);
        report.checkpoint_size = Some(size);
        report.online = Some(Online {
            tree_size: size,
            as_of: latest.cosignatures.iter().map(|c| c.1).max(),
            supersessions: Vec::new(),
            error: None,
        });
        return Ok(());
    }
    let cosigned = latest.earliest_cosignature().unwrap_or(now);
    let as_of = latest.cosignatures.iter().map(|c| c.1).max();
    if parsed.checkpoint.is_none() {
        let t = logged_by(&p.entry, cosigned, parsed.details.historic, trust.max_skew);
        report.checkpoint_size = Some(size);
        report.logged_by = Some(t);
        check_entry(report, p, &parsed.details, registry, t, trust.max_skew);
        if report.status == Status::Invalid {
            return Ok(());
        }
    }

    // The supersession chain.
    let reg = registry.registry();
    let issuer = reg.issuer(&p.entry.body.issuer);
    let mut chain = Vec::new();
    let mut prev = p.index;
    for e in &s.supersessions {
        let bad = |m: &str| format!("the log's answer is wrong: entry {} {m}", e.index);
        if e.index <= prev || e.index >= size {
            return Err(bad("is out of order"));
        }
        rl_merkle::verify_inclusion(
            &leaf_hash(&e.entry),
            e.index,
            size,
            &e.inclusion_proof,
            &root,
        )
        .map_err(|_| bad("is not in the log"))?;
        let en = Entry::parse(&e.entry).map_err(|_| bad("is not a valid entry"))?;
        let b = &en.body;
        if b.supersedes != Some(prev) || b.issuer != p.entry.body.issuer || b.kind == Kind::Document
        {
            return Err(bad("does not supersede this document"));
        }
        if chain
            .last()
            .is_some_and(|c: &Supersession| c.kind == Kind::Revocation)
        {
            return Err(bad("supersedes a withdrawal"));
        }
        let historic = issuer
            .and_then(|i| i.schemas.get(&b.doc_type))
            .is_some_and(|s| s.historic());
        let t = logged_by(&en, cosigned, historic, trust.max_skew);
        let check = match entry_status(registry, &en, t) {
            Ok(DocumentStatus::Valid) => SupersessionCheck::Verified,
            Ok(DocumentStatus::KeyCompromised { revoked_at }) => {
                SupersessionCheck::KeyCompromised { revoked_at }
            }
            Err(pr) => SupersessionCheck::Unverified(pr),
        };
        chain.push(Supersession {
            index: e.index,
            kind: b.kind,
            reason: b.reason,
            issued_at: b.issued_at,
            check,
        });
        prev = e.index;
    }
    let online = Online {
        tree_size: size,
        as_of,
        supersessions: chain,
        error: None,
    };
    match online.newest() {
        Some(n) if n.kind == Kind::Revocation => {
            report.status = Status::Withdrawn {
                by: n.index,
                reason: n.reason,
            };
        }
        Some(n) => {
            if matches!(report.status, Status::ValidOffline) {
                report.status = Status::Superseded { by: n.index };
            }
        }
        None => {
            if report.status == Status::ValidOffline {
                report.status = Status::Valid;
            }
        }
    }
    report.online = Some(online);
    Ok(())
}

#[cfg(feature = "std")]
impl OnlineStatus {
    /// Parses the JSON the log's API returns:
    ///
    /// ```json
    /// {"index": 412, "tree_size": 1000, "checkpoint": "...",
    ///  "inclusion_proof": ["<base64>", ...], "consistency_proof": [...],
    ///  "supersessions": [{"index": 900, "entry": "<base64>", "inclusion_proof": [...]}]}
    /// ```
    pub fn from_json(s: &str) -> Result<Self, String> {
        use base64::Engine;
        use base64::engine::general_purpose::STANDARD as B64;
        use serde::Deserialize;

        #[derive(Deserialize)]
        struct J {
            index: u64,
            checkpoint: String,
            #[serde(default)]
            inclusion_proof: Vec<String>,
            #[serde(default)]
            consistency_proof: Vec<String>,
            #[serde(default)]
            supersessions: Vec<JE>,
        }
        #[derive(Deserialize)]
        struct JE {
            index: u64,
            entry: String,
            #[serde(default)]
            inclusion_proof: Vec<String>,
        }
        fn hashes(v: &[String]) -> Result<Vec<Hash>, String> {
            v.iter()
                .map(|h| {
                    B64.decode(h)
                        .ok()
                        .and_then(|b| b.try_into().ok())
                        .ok_or_else(|| "a proof hash is not 32 bytes of base64".to_string())
                })
                .collect()
        }
        let j: J = serde_json::from_str(s).map_err(|e| format!("the log's answer: {e}"))?;
        if j.supersessions.len() > 64 {
            return Err("the log's answer has too many supersessions".into());
        }
        Ok(Self {
            index: j.index,
            checkpoint: j.checkpoint,
            inclusion_proof: hashes(&j.inclusion_proof)?,
            consistency_proof: hashes(&j.consistency_proof)?,
            supersessions: j
                .supersessions
                .iter()
                .map(|e| {
                    Ok(ProvenEntry {
                        index: e.index,
                        entry: B64
                            .decode(&e.entry)
                            .map_err(|_| "a superseding entry is not base64".to_string())?,
                        inclusion_proof: hashes(&e.inclusion_proof)?,
                    })
                })
                .collect::<Result<_, String>>()?,
        })
    }

    /// The JSON form ([`OnlineStatus::from_json`]), as the log's API serves it.
    pub fn to_json(&self, tree_size: u64) -> String {
        use base64::Engine;
        use base64::engine::general_purpose::STANDARD as B64;
        let h = |v: &[Hash]| v.iter().map(|x| B64.encode(x)).collect::<Vec<_>>();
        serde_json::json!({
            "index": self.index,
            "tree_size": tree_size,
            "checkpoint": self.checkpoint,
            "inclusion_proof": h(&self.inclusion_proof),
            "consistency_proof": h(&self.consistency_proof),
            "supersessions": self.supersessions.iter().map(|e| serde_json::json!({
                "index": e.index,
                "entry": B64.encode(&e.entry),
                "inclusion_proof": h(&e.inclusion_proof),
            })).collect::<Vec<_>>(),
        })
        .to_string()
    }
}
