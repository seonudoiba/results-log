//! The issuer monitor (technical documentation §16, PRD MON-1).
//!
//! Reads the log's public files only: the cosigned checkpoint and the entry bundles. It
//! authenticates the entries by extending its own copy of the tree's right edge (the
//! "frontier") with them and comparing the root with the signed one, so a CDN or the operator
//! cannot hide an entry from it. Every entry with this issuer's id that the ledger does not
//! account for raises an alarm: someone else has the signing key.

use crate::ledger::{Alarm, Ledger, MonitorState};
use rl_entry::Entry;
use rl_merkle::{EMPTY_ROOT, Hash, HashReader, leaf_hash, node_hash, subtrees};
use rl_note::CheckpointPolicy;
use rl_sequencer::proofs::{read_entries, with_tiles};
use rl_storage::Storage;
use std::sync::Mutex;

/// Entries read per step.
const CHUNK: u64 = 4096;

#[derive(Debug)]
pub enum MonitorError {
    /// Try again later.
    Unavailable(String),
    /// The log contradicts itself or its signature: alert a human.
    Misbehaving(String),
    Ledger(String),
}

impl std::fmt::Display for MonitorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MonitorError::Unavailable(m) => write!(f, "log unavailable: {m}"),
            MonitorError::Misbehaving(m) => write!(f, "LOG MISBEHAVING: {m}"),
            MonitorError::Ledger(m) => write!(f, "ledger: {m}"),
        }
    }
}

impl std::error::Error for MonitorError {}

impl From<rusqlite::Error> for MonitorError {
    fn from(e: rusqlite::Error) -> Self {
        MonitorError::Ledger(e.to_string())
    }
}

/// One pass of the monitor.
#[derive(Debug, Default)]
pub struct Run {
    pub from: u64,
    pub to: u64,
    /// Entries of this issuer that the ledger accounts for.
    pub own: u64,
    pub alarms: Vec<Alarm>,
}

/// Appends a leaf to a frontier of a tree of `size` leaves.
pub fn frontier_push(frontier: &mut Vec<Hash>, size: u64, leaf: Hash) {
    let mut h = leaf;
    let mut s = size;
    while s & 1 == 1 {
        let left = frontier.pop().expect("frontier matches size");
        h = node_hash(&left, &h);
        s >>= 1;
    }
    frontier.push(h);
}

/// The root of the tree a frontier describes.
pub fn frontier_root(frontier: &[Hash]) -> Hash {
    let mut it = frontier.iter().rev();
    let Some(mut r) = it.next().copied() else {
        return EMPTY_ROOT;
    };
    for f in it {
        r = node_hash(f, &r);
    }
    r
}

pub struct Monitor<S> {
    storage: S,
    policy: CheckpointPolicy,
    issuer: [u8; 8],
    clock: crate::Clock,
}

fn unavailable(e: impl std::fmt::Display) -> MonitorError {
    MonitorError::Unavailable(e.to_string())
}

impl<S: Storage> Monitor<S> {
    pub fn new(storage: S, policy: CheckpointPolicy, issuer: [u8; 8], clock: crate::Clock) -> Self {
        Self {
            storage,
            policy,
            issuer,
            clock,
        }
    }

    async fn checkpoint(&self) -> Result<rl_note::Checkpoint, MonitorError> {
        let raw = self
            .storage
            .get("checkpoint")
            .await
            .map_err(unavailable)?
            .ok_or_else(|| unavailable("no checkpoint published"))?;
        let text = String::from_utf8(raw)
            .map_err(|_| MonitorError::Misbehaving("checkpoint is not UTF-8".into()))?;
        Ok(self
            .policy
            .verify(&text)
            .map_err(|e| MonitorError::Misbehaving(format!("checkpoint: {e}")))?
            .checkpoint)
    }

    /// Starts monitoring from the current checkpoint without reading earlier entries (for an
    /// issuer whose key is new, so nothing before now can be signed with it). The frontier
    /// comes from the hash tiles and is checked against the signed root.
    pub async fn start_from_now(&self, ledger: &Mutex<Ledger>) -> Result<u64, MonitorError> {
        let cp = self.checkpoint().await?;
        let ids = subtrees(0, cp.size);
        let frontier = with_tiles(&self.storage, cp.size, |r: &dyn HashReader| {
            Ok(r.read_hashes(&ids)?)
        })
        .await
        .map_err(unavailable)?;
        if frontier_root(&frontier) != cp.root {
            return Err(MonitorError::Misbehaving(
                "hash tiles do not match the signed root".into(),
            ));
        }
        let st = MonitorState {
            size: cp.size,
            root: cp.root,
            frontier,
        };
        ledger.lock().unwrap().save_monitor(&st, &[])?;
        Ok(cp.size)
    }

    /// Reads every entry since the last run. Progress and alarms are saved as it goes.
    pub async fn check(&self, ledger: &Mutex<Ledger>) -> Result<Run, MonitorError> {
        let cp = self.checkpoint().await?;
        let mut st = ledger
            .lock()
            .unwrap()
            .monitor_state()?
            .unwrap_or(MonitorState {
                size: 0,
                root: EMPTY_ROOT,
                frontier: Vec::new(),
            });
        let mut run = Run {
            from: st.size,
            to: st.size,
            ..Run::default()
        };
        if cp.size < st.size {
            return Err(MonitorError::Misbehaving(format!(
                "checkpoint went back from size {} to {}",
                st.size, cp.size
            )));
        }
        if cp.size == st.size {
            if cp.root != st.root {
                return Err(MonitorError::Misbehaving(format!(
                    "two different roots for size {}",
                    st.size
                )));
            }
            return Ok(run);
        }
        // Check entries chunk by chunk; the root can only be compared at the signed size, so
        // nothing is saved until the whole range checks out.
        let mut next = st.clone();
        let mut found: Vec<Alarm> = Vec::new();
        let mut own = 0;
        while next.size < cp.size {
            let to = (next.size + CHUNK).min(cp.size);
            let entries = read_entries(&self.storage, next.size, to, cp.size)
                .await
                .map_err(|e| {
                    if e.kind() == std::io::ErrorKind::InvalidData {
                        MonitorError::Misbehaving(e.to_string())
                    } else {
                        unavailable(e)
                    }
                })?;
            for (k, data) in entries.iter().enumerate() {
                let index = next.size + k as u64;
                let lh = leaf_hash(data);
                if let Some(a) = self.classify(ledger, index, &lh, data)? {
                    found.push(a);
                } else if Entry::parse(data).is_ok_and(|e| e.body.issuer == self.issuer) {
                    own += 1;
                }
            }
            for data in &entries {
                frontier_push(&mut next.frontier, next.size, leaf_hash(data));
                next.size += 1;
            }
        }
        next.root = frontier_root(&next.frontier);
        if next.root != cp.root {
            return Err(MonitorError::Misbehaving(format!(
                "entry bundles do not match the signed root at size {}",
                cp.size
            )));
        }
        ledger.lock().unwrap().save_monitor(&next, &found)?;
        st = next;
        run.to = st.size;
        run.own = own;
        run.alarms = found;
        Ok(run)
    }

    /// `Some(alarm)` if the entry at `index` is this issuer's but not in the ledger, or the
    /// ledger says another entry is at that index.
    fn classify(
        &self,
        ledger: &Mutex<Ledger>,
        index: u64,
        lh: &Hash,
        data: &[u8],
    ) -> Result<Option<Alarm>, MonitorError> {
        let l = ledger.lock().unwrap();
        let now = (self.clock)();
        if let Some(r) = l.by_index(index)?
            && r.leaf_hash != *lh
        {
            return Ok(Some(Alarm {
                index,
                leaf_hash: *lh,
                what: format!(
                    "the log has a different entry at index {index} than the one this issuer was told it got"
                ),
                found_at: now,
            }));
        }
        let Ok(e) = Entry::parse(data) else {
            return Ok(None);
        };
        if e.body.issuer != self.issuer {
            return Ok(None);
        }
        match l.by_leaf_hash(lh)? {
            Some(r) => {
                if r.index.is_none() {
                    // Submitted, then the answer was lost: now we know where it went.
                    l.logged(lh, index)?;
                }
                Ok(None)
            }
            None => Ok(Some(Alarm {
                index,
                leaf_hash: *lh,
                what: format!(
                    "entry {index} carries this issuer's id but was not issued from this ledger: \
                     key {}, document type {}, issued_at {}. If no one else issues for you, \
                     the signing key is compromised: revoke it now.",
                    hex::encode(e.body.key),
                    e.body.doc_type,
                    e.body.issued_at
                ),
                found_at: now,
            })),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rl_merkle::MemoryTree;

    #[test]
    fn frontier_matches_tree() {
        let mut t = MemoryTree::new();
        let mut f = Vec::new();
        assert_eq!(frontier_root(&f), t.root());
        for i in 0..300u32 {
            let lh = leaf_hash(&i.to_be_bytes());
            frontier_push(&mut f, t.size(), lh);
            t.push_leaf_hash(lh);
            assert_eq!(frontier_root(&f), t.root(), "size {}", t.size());
            assert_eq!(f.len(), t.size().count_ones() as usize);
        }
    }
}
