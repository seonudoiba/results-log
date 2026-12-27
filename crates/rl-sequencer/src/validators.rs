//! The validators for the two kinds of log (technical documentation §9.2, §12, §13).
//!
//! * [`DocumentValidator`]: for a document log. Checks entries against the issuer registry
//!   (followed from the registry log) and enforces the supersession rules.
//! * [`RegistryValidator`]: for the registry log itself. Applies the registry rules.

use crate::validate::{BatchCheck, EntryValidator, MetaView};
use rl_entry::{Entry, IssuerId, Kind};
use rl_registry::{DocumentStatus, Registry, RegistryEntry};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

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

/// Default allowed difference between `issued_at` (or a registry entry's time) and now.
pub const DEFAULT_MAX_SKEW: u64 = 24 * 3600;

// ---------------------------------------------------------------------------------------------
// Document log

/// What the document log remembers about each integrated entry, to check supersessions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DocMeta {
    issuer: IssuerId,
    kind: Kind,
    superseded_by: Option<u64>,
}

impl DocMeta {
    fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(17);
        v.extend_from_slice(&self.issuer);
        v.push(self.kind as u8);
        v.extend_from_slice(&self.superseded_by.unwrap_or(u64::MAX).to_be_bytes());
        v
    }

    fn decode(b: &[u8]) -> Option<Self> {
        if b.len() != 17 {
            return None;
        }
        let s = u64::from_be_bytes(b[9..17].try_into().unwrap());
        Some(Self {
            issuer: b[..8].try_into().unwrap(),
            kind: Kind::from_u64(b[8] as u64)?,
            superseded_by: (s != u64::MAX).then_some(s),
        })
    }
}

pub struct DocumentValidator {
    registry: Arc<RwLock<Registry>>,
    max_skew: u64,
    clock: Clock,
}

impl DocumentValidator {
    /// `registry` is kept current by a [`crate::follow::RegistryFollower`].
    pub fn new(registry: Arc<RwLock<Registry>>, max_skew: u64, clock: Clock) -> Self {
        Self {
            registry,
            max_skew,
            clock,
        }
    }

    /// Checks an entry against the registry now. Shared by precheck and integration, since a
    /// key may be revoked between the two.
    fn check_registry(&self, e: &Entry, now: u64) -> Result<(), String> {
        let reg = self.registry.read().unwrap();
        match reg.check_document(e, now) {
            Ok(DocumentStatus::Valid) => {}
            Ok(DocumentStatus::KeyCompromised { .. }) => {
                return Err("the signing key has been reported compromised".into());
            }
            Err(p) => return Err(p.to_string()),
        }
        let historic = reg
            .issuer(&e.body.issuer)
            .and_then(|i| i.schemas.get(&e.body.doc_type))
            .is_some_and(|s| s.historic());
        if !historic && e.body.issued_at.abs_diff(now) > self.max_skew {
            return Err(format!(
                "issued_at {} is more than {}s from the log's clock ({now}); use a historic document type for backlogs",
                e.body.issued_at, self.max_skew
            ));
        }
        Ok(())
    }
}

/// The principal an issuer's API token must carry: the issuer id in hex.
pub fn issuer_principal(id: &IssuerId) -> String {
    hex::encode(id)
}

/// The lookup key of the entries that supersede `index` (at most one, since only the newest
/// version of a document can be superseded).
pub fn supersession_key(index: u64) -> Vec<u8> {
    [&b"sup"[..], &index.to_be_bytes()].concat()
}

/// The lookup key of an issuer's entries with this document reference.
pub fn doc_ref_key(issuer: &IssuerId, doc_ref: &[u8; 16]) -> Vec<u8> {
    [&issuer[..], &doc_ref[..]].concat()
}

impl EntryValidator for DocumentValidator {
    fn lookup_keys(&self, entry: &[u8]) -> Vec<Vec<u8>> {
        let Ok(e) = Entry::parse(entry) else {
            return Vec::new();
        };
        let mut keys = vec![doc_ref_key(&e.body.issuer, &e.body.doc_ref)];
        if let Some(s) = e.body.supersedes {
            keys.push(supersession_key(s));
        }
        keys
    }

    fn precheck(&self, entry: &[u8], principal: &str) -> Result<(), String> {
        let e = Entry::parse(entry).map_err(|e| e.to_string())?;
        let want = issuer_principal(&e.body.issuer);
        if principal != want {
            return Err(format!(
                "authenticated as {principal:?}, but the entry is for issuer {want}"
            ));
        }
        self.check_registry(&e, (self.clock)())
    }

    fn begin_batch<'a>(&'a self, meta: &'a dyn MetaView) -> Box<dyn BatchCheck + 'a> {
        Box::new(DocBatch {
            v: self,
            view: meta,
            overlay: HashMap::new(),
            now: (self.clock)(),
        })
    }
}

struct DocBatch<'a> {
    v: &'a DocumentValidator,
    view: &'a dyn MetaView,
    /// Metadata changed earlier in this batch.
    overlay: HashMap<u64, DocMeta>,
    now: u64,
}

impl DocBatch<'_> {
    fn meta(&self, i: u64) -> Option<DocMeta> {
        self.overlay
            .get(&i)
            .copied()
            .or_else(|| self.view.meta(i).and_then(|b| DocMeta::decode(&b)))
    }
}

impl BatchCheck for DocBatch<'_> {
    fn check(&mut self, index: u64, entry: &[u8]) -> Result<Vec<(u64, Vec<u8>)>, String> {
        let e = Entry::parse(entry).map_err(|e| e.to_string())?;
        self.v.check_registry(&e, self.now)?;
        let mine = DocMeta {
            issuer: e.body.issuer,
            kind: e.body.kind,
            superseded_by: None,
        };
        let mut writes = vec![(index, mine)];
        if let Some(target) = e.body.supersedes {
            if target >= index {
                return Err(format!("supersedes {target}, which is not in the log"));
            }
            let mut t = self
                .meta(target)
                .ok_or_else(|| format!("supersedes {target}, which is not in the log"))?;
            if t.issuer != e.body.issuer {
                return Err(format!("entry {target} belongs to another issuer"));
            }
            if t.kind == Kind::Revocation {
                return Err(format!(
                    "entry {target} is a withdrawal and cannot be superseded"
                ));
            }
            if let Some(by) = t.superseded_by {
                let what = if self.meta(by).is_some_and(|m| m.kind == Kind::Revocation) {
                    "withdrawn; a withdrawn document cannot be corrected, only reissued"
                } else {
                    "already superseded; supersede the newest version instead"
                };
                return Err(format!("entry {target} was {what} (by entry {by})"));
            }
            t.superseded_by = Some(index);
            writes.push((target, t));
        }
        let mut out = Vec::with_capacity(writes.len());
        for (i, m) in writes {
            self.overlay.insert(i, m);
            out.push((i, m.encode()));
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------------------------
// Registry log

pub struct RegistryValidator {
    state: Arc<RwLock<Registry>>,
    max_skew: u64,
    clock: Clock,
}

impl RegistryValidator {
    /// `state` starts empty (with the authority keys); the sequencer replays the log into it.
    pub fn new(state: Arc<RwLock<Registry>>, max_skew: u64, clock: Clock) -> Self {
        Self {
            state,
            max_skew,
            clock,
        }
    }
}

impl EntryValidator for RegistryValidator {
    fn precheck(&self, entry: &[u8], _principal: &str) -> Result<(), String> {
        let e = RegistryEntry::parse(entry).map_err(|e| e.to_string())?;
        let now = (self.clock)();
        if e.body.time.abs_diff(now) > self.max_skew {
            return Err(format!(
                "entry time {} is more than {}s from the log's clock ({now})",
                e.body.time, self.max_skew
            ));
        }
        // Trial run against the current state, for an immediate answer.
        self.state
            .read()
            .unwrap()
            .clone()
            .apply(entry)
            .map_err(|e| e.to_string())
    }

    fn begin_batch<'a>(&'a self, _meta: &'a dyn MetaView) -> Box<dyn BatchCheck + 'a> {
        Box::new(RegBatch(self.state.read().unwrap().clone()))
    }

    fn committed(&self, index: u64, entry: &[u8]) {
        if let Err(e) = self.state.write().unwrap().apply(entry) {
            // Only possible for entries logged by an older, buggy sequencer. Followers skip
            // them the same way, so state stays consistent.
            tracing::warn!(index, error = %e, "registry entry in the log does not apply; skipped");
        }
    }

    fn needs_replay(&self) -> bool {
        true
    }
}

struct RegBatch(Registry);

impl BatchCheck for RegBatch {
    fn check(&mut self, _index: u64, entry: &[u8]) -> Result<Vec<(u64, Vec<u8>)>, String> {
        self.0.apply(entry).map_err(|e| e.to_string())?;
        Ok(Vec::new())
    }
}
