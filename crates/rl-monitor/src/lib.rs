//! The public monitor (technical documentation §16): anyone can run it, with no special access,
//! to check a document log and the issuer registry from their public files.
//!
//! Each run:
//! 1. reads the whole registry log, checks it against its cosigned checkpoint and against what
//!    the monitor saw before (no rollback, no fork), and rebuilds the registry. Registry changes
//!    for watched issuers (keys added or revoked, suspensions) become notices: the registry
//!    monitor;
//! 2. reads the document log's new entries, extends its copy of the tree's right edge with
//!    them and compares the root with the cosigned checkpoint, which proves the new tree extends
//!    the old one (consistency) and that the entries are the log's;
//! 3. checks every new entry as the log should have: well-formed, signed by a registered issuer
//!    key valid at log time, not dated after it was logged, and supersessions only of the same
//!    issuer's latest version. An entry the log should have refused raises an alarm;
//! 4. rebuilds the supersession index from the log and compares it with the operator's
//!    (`/v1/supersessions/<index>`): an index that hides a correction or withdrawal from
//!    verifiers raises an alarm.
//!
//! Everything a run finds is written in one transaction once the log's root checks out.

#![forbid(unsafe_code)]

pub mod db;

use db::{Alarm, Batch, Db, EntryMeta, LogState};
use rl_entry::{Entry, Kind};
use rl_merkle::{Hash, frontier_push, frontier_root, leaf_hash};
use rl_note::CheckpointPolicy;
use rl_registry::{Action, DocumentStatus, Registry, RegistryEntry};
use rl_sequencer::proofs::read_entries;
use rl_storage::Storage;
use rl_verify::OnlineStatus;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Entries read per step.
const CHUNK: u64 = 4096;
/// Failed comparisons with the operator's index before raising an alarm.
pub const MAX_COMPARE_ATTEMPTS: u32 = 10;

/// Current Unix time, injectable for tests.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

pub fn system_clock() -> Clock {
    Arc::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    })
}

#[derive(Debug)]
pub enum MonitorError {
    /// Could not fetch; try again later.
    Unavailable(String),
    /// A log contradicts its signature or what it showed before. Also recorded as an alarm.
    Misbehaving(String),
    Db(String),
}

impl std::fmt::Display for MonitorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MonitorError::Unavailable(m) => write!(f, "unavailable: {m}"),
            MonitorError::Misbehaving(m) => write!(f, "LOG MISBEHAVING: {m}"),
            MonitorError::Db(m) => write!(f, "monitor database: {m}"),
        }
    }
}

impl std::error::Error for MonitorError {}

impl From<rusqlite::Error> for MonitorError {
    fn from(e: rusqlite::Error) -> Self {
        MonitorError::Db(e.to_string())
    }
}

fn unavailable(e: impl std::fmt::Display) -> MonitorError {
    MonitorError::Unavailable(e.to_string())
}

fn io_error(e: std::io::Error) -> MonitorError {
    if e.kind() == std::io::ErrorKind::InvalidData {
        MonitorError::Misbehaving(e.to_string())
    } else {
        unavailable(e)
    }
}

/// What one run did.
#[derive(Debug, Default)]
pub struct Run {
    /// Document-log size before and after.
    pub from: u64,
    pub to: u64,
    /// Registry-log size after.
    pub registry_size: u64,
    /// Supersessions found in the new entries.
    pub supersessions: u64,
    /// Comparisons with the operator's index that agreed.
    pub compared: u64,
    pub alarms: Vec<Alarm>,
    pub notices: Vec<Alarm>,
}

pub struct Monitor<S> {
    docs: S,
    registry_files: S,
    doc_policy: CheckpointPolicy,
    reg_policy: CheckpointPolicy,
    authorities: Vec<[u8; 32]>,
    /// The operator's public API, to compare its supersession index with ours.
    api: Option<String>,
    watch: Vec<[u8; 8]>,
    max_skew: u64,
    clock: Clock,
    http: reqwest::Client,
}

pub struct MonitorConfig<S> {
    /// The document log's public files and trust.
    pub docs: S,
    pub doc_policy: CheckpointPolicy,
    /// The registry log's public files and trust, and the registration authorities.
    pub registry_files: S,
    pub reg_policy: CheckpointPolicy,
    pub authorities: Vec<[u8; 32]>,
    /// The document log's public API base URL, or `None` not to compare indices.
    pub api: Option<String>,
    /// Issuers whose registry changes become notices.
    pub watch: Vec<[u8; 8]>,
    /// The log's allowed difference between `issued_at` and its clock.
    pub max_skew: u64,
    pub timeout: Duration,
    pub clock: Clock,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn describe(a: &Action) -> String {
    match a {
        Action::Register { legal_name, .. } => format!("registered as {legal_name:?}"),
        Action::Update { .. } => "details updated".into(),
        Action::KeyAdd { key, valid_from } => format!(
            "signing key {} added, valid from {}",
            hex(&rl_entry::key_id(key)),
            rl_verify::fmt_time(*valid_from)
        ),
        Action::KeyRevoke {
            key,
            reason,
            effective_from,
        } => format!(
            "signing key {} revoked ({reason:?}) from {}",
            hex(key),
            rl_verify::fmt_time(*effective_from)
        ),
        Action::SchemaAdd { doc_type, url, .. } => {
            format!("document type {doc_type} added ({url})")
        }
        Action::Suspend { reason } => format!("SUSPENDED: {reason}"),
        Action::Reinstate { reason } => format!("reinstated: {reason}"),
    }
}

impl<S: Storage> Monitor<S> {
    pub fn new(c: MonitorConfig<S>) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .timeout(c.timeout)
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            docs: c.docs,
            registry_files: c.registry_files,
            doc_policy: c.doc_policy,
            reg_policy: c.reg_policy,
            authorities: c.authorities,
            api: c.api.map(|a| a.trim_end_matches('/').to_string()),
            watch: c.watch,
            max_skew: c.max_skew,
            clock: c.clock,
            http,
        })
    }

    async fn checkpoint(
        &self,
        files: &S,
        policy: &CheckpointPolicy,
    ) -> Result<(rl_note::VerifiedCheckpoint, String), MonitorError> {
        let raw = files
            .get("checkpoint")
            .await
            .map_err(unavailable)?
            .ok_or_else(|| unavailable(format!("{}: no checkpoint published", policy.origin)))?;
        let text = String::from_utf8(raw).map_err(|_| {
            MonitorError::Misbehaving(format!("{}: checkpoint is not UTF-8", policy.origin))
        })?;
        let cp = policy.verify(&text).map_err(|e| {
            MonitorError::Misbehaving(format!("{}: checkpoint: {e}", policy.origin))
        })?;
        Ok((cp, text))
    }

    /// One pass over both logs, then the comparison with the operator's index.
    pub async fn run(&self, db: &Mutex<Db>) -> Result<Run, MonitorError> {
        match self.run_inner(db).await {
            Err(MonitorError::Misbehaving(m)) => {
                db.lock().unwrap().add_alarm(&Alarm {
                    found_at: (self.clock)(),
                    index: None,
                    what: format!("LOG MISBEHAVING: {m}"),
                })?;
                Err(MonitorError::Misbehaving(m))
            }
            r => r,
        }
    }

    async fn run_inner(&self, db: &Mutex<Db>) -> Result<Run, MonitorError> {
        let now = (self.clock)();
        let mut batch = Batch::default();
        let (reg_state, doc_state) = {
            let d = db.lock().unwrap();
            (d.registry_state()?, d.log_state()?)
        };
        let (registry, reg_next) = self.read_registry(&reg_state, &mut batch, now).await?;
        let mut run = Run {
            from: doc_state.size,
            to: doc_state.size,
            registry_size: reg_next.size,
            ..Run::default()
        };
        if reg_next != reg_state {
            batch.registry = Some(reg_next);
        }

        let (cp, cp_text) = self.checkpoint(&self.docs, &self.doc_policy).await?;
        let c = &cp.checkpoint;
        let bad = MonitorError::Misbehaving;
        if c.size < doc_state.size {
            return Err(bad(format!(
                "document log went back from size {} to {}",
                doc_state.size, c.size
            )));
        }
        if c.size == doc_state.size && c.root != doc_state.root {
            return Err(bad(format!(
                "document log has two different roots for size {}",
                c.size
            )));
        }
        if c.size > doc_state.size {
            // Entries new in this checkpoint were logged by its earliest cosignature.
            let t = cp.earliest_cosignature().unwrap_or(now);
            let mut next = doc_state.clone();
            let mut overlay: HashMap<u64, EntryMeta> = HashMap::new();
            while next.size < c.size {
                let to = (next.size + CHUNK).min(c.size);
                let entries = read_entries(&self.docs, next.size, to, c.size)
                    .await
                    .map_err(io_error)?;
                let d = db.lock().unwrap();
                for data in &entries {
                    let i = next.size;
                    self.check_entry(&d, &registry, i, data, t, now, &mut overlay, &mut batch)?;
                    frontier_push(&mut next.frontier, next.size, leaf_hash(data));
                    next.size += 1;
                }
            }
            next.root = frontier_root(&next.frontier);
            if next.root != c.root {
                return Err(bad(format!(
                    "document log's entry bundles do not match its signed root at size {}",
                    c.size
                )));
            }
            run.to = next.size;
            run.supersessions = batch.supersessions.len() as u64;
            let mut entries: Vec<_> = overlay.into_iter().collect();
            entries.sort_by_key(|e| e.0);
            batch.entries = entries;
            batch.log = Some((next, cp_text));
        }
        run.alarms = batch.alarms.clone();
        run.notices = batch.notices.clone();
        db.lock().unwrap().commit(&batch)?;

        let (compared, alarms) = self.compare(db, now).await?;
        run.compared = compared;
        run.alarms.extend(alarms);
        Ok(run)
    }

    /// Reads the whole registry log (it is small) and checks it against the last state seen.
    async fn read_registry(
        &self,
        seen: &LogState,
        batch: &mut Batch,
        now: u64,
    ) -> Result<(Registry, LogState), MonitorError> {
        let bad = MonitorError::Misbehaving;
        let (cp, _) = self
            .checkpoint(&self.registry_files, &self.reg_policy)
            .await?;
        let c = &cp.checkpoint;
        if c.size < seen.size {
            return Err(bad(format!(
                "registry log went back from size {} to {}",
                seen.size, c.size
            )));
        }
        let entries = read_entries(&self.registry_files, 0, c.size, c.size)
            .await
            .map_err(io_error)?;
        let mut registry = Registry::new(self.authorities.clone());
        let mut st = LogState::empty();
        for (i, data) in entries.iter().enumerate() {
            let i = i as u64;
            frontier_push(&mut st.frontier, st.size, leaf_hash(data));
            st.size += 1;
            if st.size == seen.size && frontier_root(&st.frontier) != seen.root {
                return Err(bad(format!(
                    "registry log was rewritten: its first {} entries differ from those seen before",
                    seen.size
                )));
            }
            let applied = registry.apply(data);
            if i < seen.size {
                continue;
            }
            if let Err(e) = applied {
                batch.alarms.push(Alarm {
                    found_at: now,
                    index: Some(i),
                    what: format!(
                        "the registry log accepted entry {i}, which breaks the registry rules: {e}"
                    ),
                });
                continue;
            }
            if let Ok(e) = RegistryEntry::parse(data)
                && self.watch.contains(&e.body.issuer)
            {
                batch.notices.push(Alarm {
                    found_at: now,
                    index: Some(i),
                    what: format!(
                        "registry entry {i}: issuer {} {}",
                        hex(&e.body.issuer),
                        describe(&e.body.action)
                    ),
                });
            }
        }
        st.root = frontier_root(&st.frontier);
        if st.root != c.root {
            return Err(bad(format!(
                "registry log's entry bundles do not match its signed root at size {}",
                c.size
            )));
        }
        Ok((registry, st))
    }

    /// Checks one new document-log entry as the log should have before accepting it.
    #[allow(clippy::too_many_arguments)]
    fn check_entry(
        &self,
        db: &Db,
        registry: &Registry,
        i: u64,
        data: &[u8],
        t: u64,
        now: u64,
        overlay: &mut HashMap<u64, EntryMeta>,
        batch: &mut Batch,
    ) -> Result<(), MonitorError> {
        let mut found: Vec<String> = Vec::new();
        let e = match Entry::parse(data) {
            Ok(e) => e,
            Err(err) => {
                found.push(format!("is not a well-formed entry ({err})"));
                Self::raise(batch, i, now, found);
                return Ok(());
            }
        };
        let b = &e.body;
        let issuer = registry.issuer(&b.issuer);
        let historic = issuer
            .and_then(|x| x.schemas.get(&b.doc_type))
            .is_some_and(|s| s.historic());
        // The entry was logged by `t`, and (unless historic) within `max_skew` of its date:
        // valid at either time is valid (a key may have been retired, or the issuer suspended,
        // between logging and the checkpoint the monitor first sees it in).
        let status = registry.check_document(&e, t).or_else(|p| {
            registry
                .check_document(&e, b.issued_at.min(t))
                .map_err(|_| p)
        });
        match status {
            Err(p) => {
                // Not a genuine entry of the issuer: verifiers ignore it, so it supersedes
                // nothing and nothing can supersede it.
                found.push(format!(
                    "fails the registry check: {p} (issuer {}, key {})",
                    hex(&b.issuer),
                    hex(&b.key)
                ));
                Self::raise(batch, i, now, found);
                return Ok(());
            }
            Ok(DocumentStatus::KeyCompromised { revoked_at }) if self.watch.contains(&b.issuer) => {
                batch.notices.push(Alarm {
                    found_at: now,
                    index: Some(i),
                    what: format!(
                        "entry {i} of issuer {} is signed with key {}, reported compromised from {}",
                        hex(&b.issuer),
                        hex(&b.key),
                        rl_verify::fmt_time(revoked_at)
                    ),
                })
            }
            Ok(_) => {}
        }
        if !historic && b.issued_at > t.saturating_add(self.max_skew) {
            found.push(format!(
                "is dated {}, later than it was logged (by {})",
                rl_verify::fmt_time(b.issued_at),
                rl_verify::fmt_time(t)
            ));
        }
        if let Some(target) = b.supersedes {
            let tm = match overlay.get(&target) {
                Some(m) => Some(*m),
                None => db.entry(target)?,
            };
            let problem = match tm {
                _ if target >= i => {
                    Some(format!("supersedes entry {target}, which is not before it"))
                }
                None => Some(format!(
                    "supersedes entry {target}, which is not a valid entry"
                )),
                Some(m) if m.issuer != b.issuer => {
                    Some(format!("supersedes entry {target} of another issuer"))
                }
                Some(m) if m.kind == Kind::Revocation as u8 => {
                    Some(format!("supersedes entry {target}, a withdrawal"))
                }
                Some(EntryMeta {
                    superseded_by: Some(by),
                    ..
                }) => Some(format!(
                    "supersedes entry {target}, already superseded by entry {by}"
                )),
                Some(_) => None,
            };
            match (problem, tm) {
                (Some(p), _) => found.push(p),
                (None, Some(mut m)) => {
                    m.superseded_by = Some(i);
                    overlay.insert(target, m);
                    batch.supersessions.push((target, i, leaf_hash(data)));
                }
                (None, None) => unreachable!("checked above"),
            }
        }
        overlay.insert(
            i,
            EntryMeta {
                issuer: b.issuer,
                kind: b.kind as u8,
                superseded_by: None,
            },
        );
        Self::raise(batch, i, now, found);
        Ok(())
    }

    fn raise(batch: &mut Batch, i: u64, now: u64, found: Vec<String>) {
        for what in found {
            batch.alarms.push(Alarm {
                found_at: now,
                index: Some(i),
                what: format!("the log accepted entry {i}, which {what}"),
            });
        }
    }

    async fn fetch_status(&self, api: &str, target: u64) -> Result<OnlineStatus, String> {
        let url = format!("{api}/v1/supersessions/{target}");
        let r = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("{url}: {e}"))?;
        let status = r.status();
        let text = r.text().await.map_err(|e| format!("{url}: {e}"))?;
        if !status.is_success() {
            return Err(format!("{url}: HTTP {status}: {text}"));
        }
        OnlineStatus::from_json(&text)
    }

    /// Compares each new supersession with the operator's index. Returns the number that
    /// agreed and the alarms raised.
    async fn compare(&self, db: &Mutex<Db>, now: u64) -> Result<(u64, Vec<Alarm>), MonitorError> {
        let Some(api) = &self.api else {
            return Ok((0, Vec::new()));
        };
        let todo = db.lock().unwrap().to_compare()?;
        let mut agreed = 0;
        let mut alarms = Vec::new();
        for (target, attempts) in todo {
            let Some((by, leaf)) = db.lock().unwrap().superseded_by(target)? else {
                db.lock().unwrap().compared(target)?;
                continue;
            };
            let verdict = match self.fetch_status(api, target).await {
                Err(e) => Err(e),
                Ok(s) => self.judge(&s, target, by, &leaf),
            };
            let d = db.lock().unwrap();
            match verdict {
                Ok(true) => {
                    agreed += 1;
                    d.compared(target)?;
                }
                Ok(false) => {
                    let a = Alarm {
                        found_at: now,
                        index: Some(target),
                        what: format!(
                            "the operator's supersession index does not list entry {by} as superseding entry {target}: \
                             verifiers checking online are not told about this correction or withdrawal"
                        ),
                    };
                    d.add_alarm(&a)?;
                    alarms.push(a);
                    d.compared(target)?;
                }
                Err(e) if attempts + 1 >= MAX_COMPARE_ATTEMPTS => {
                    let a = Alarm {
                        found_at: now,
                        index: Some(target),
                        what: format!(
                            "the operator's supersession index for entry {target} could not be checked after {MAX_COMPARE_ATTEMPTS} attempts: {e}"
                        ),
                    };
                    d.add_alarm(&a)?;
                    alarms.push(a);
                    d.compared(target)?;
                }
                Err(e) => {
                    tracing::warn!(target, error = %e, "could not compare the supersession index; will retry");
                    d.compare_failed(target)?;
                }
            }
        }
        Ok((agreed, alarms))
    }

    /// `Ok(true)` if the operator's answer lists `by` (with leaf hash `leaf`) as the first
    /// entry superseding `target`, `Ok(false)` if it provably does not, `Err` if the answer
    /// cannot be judged (yet).
    fn judge(&self, s: &OnlineStatus, target: u64, by: u64, leaf: &Hash) -> Result<bool, String> {
        let cp = self
            .doc_policy
            .verify(&s.checkpoint)
            .map_err(|e| format!("answer's checkpoint is not trusted: {e}"))?;
        let c = &cp.checkpoint;
        if s.index != target {
            return Err(format!("answer is for entry {}", s.index));
        }
        if c.size <= by {
            return Err(format!(
                "answer's checkpoint (size {}) does not include entry {by} yet",
                c.size
            ));
        }
        Ok(s.supersessions.first().is_some_and(|f| {
            f.index == by
                && leaf_hash(&f.entry) == *leaf
                && rl_merkle::verify_inclusion(leaf, by, c.size, &f.inclusion_proof, &c.root)
                    .is_ok()
        }))
    }
}
