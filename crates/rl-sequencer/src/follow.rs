//! Following the registry log from its public files.
//!
//! The follower trusts nothing it fetches: it verifies the registry checkpoint's signature,
//! recomputes the tree root from the entry bundles and compares, and refuses a checkpoint that
//! goes backwards or disagrees with one it saw before (a fork). Only then does it apply the
//! new entries to the shared [`Registry`].

use crate::proofs::read_entries;
use rl_merkle::{Hash, MemoryTree};
use rl_note::CheckpointPolicy;
use rl_registry::Registry;
use rl_storage::Storage;
use std::sync::{Arc, RwLock};

pub struct RegistryFollower<S> {
    storage: S,
    policy: CheckpointPolicy,
    registry: Arc<RwLock<Registry>>,
    tree: MemoryTree,
    root: Hash,
}

#[derive(Debug)]
pub enum FollowError {
    /// Could not fetch; try again later.
    Unavailable(String),
    /// The registry log misbehaved (bad signature, rollback, fork, bundles not matching the
    /// root). Keep the old state and alert a human.
    Misbehaving(String),
}

impl std::fmt::Display for FollowError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FollowError::Unavailable(m) => write!(f, "registry unavailable: {m}"),
            FollowError::Misbehaving(m) => write!(f, "REGISTRY LOG MISBEHAVING: {m}"),
        }
    }
}

impl std::error::Error for FollowError {}

impl<S: Storage> RegistryFollower<S> {
    /// `registry` should be empty (with the authority keys); the follower fills it.
    pub fn new(storage: S, policy: CheckpointPolicy, registry: Arc<RwLock<Registry>>) -> Self {
        Self {
            storage,
            policy,
            registry,
            tree: MemoryTree::new(),
            root: rl_merkle::EMPTY_ROOT,
        }
    }

    pub fn size(&self) -> u64 {
        self.tree.size()
    }

    pub fn registry(&self) -> Arc<RwLock<Registry>> {
        self.registry.clone()
    }

    /// Fetches the latest registry checkpoint and applies new entries. Returns the new size.
    pub async fn refresh(&mut self) -> Result<u64, FollowError> {
        let bad = FollowError::Misbehaving;
        let raw = self
            .storage
            .get("checkpoint")
            .await
            .map_err(|e| FollowError::Unavailable(e.to_string()))?
            .ok_or_else(|| FollowError::Unavailable("no registry checkpoint published".into()))?;
        let text = String::from_utf8(raw).map_err(|_| bad("checkpoint is not UTF-8".into()))?;
        let cp = self
            .policy
            .verify(&text)
            .map_err(|e| bad(format!("checkpoint: {e}")))?
            .checkpoint;
        let old = self.tree.size();
        if cp.size < old {
            return Err(bad(format!(
                "checkpoint went back from size {old} to {}",
                cp.size
            )));
        }
        if cp.size == old {
            if cp.root != self.root {
                return Err(bad(format!("two different roots for size {old}")));
            }
            return Ok(old);
        }
        let entries = read_entries(&self.storage, old, cp.size, cp.size)
            .await
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::InvalidData {
                    bad(e.to_string())
                } else {
                    FollowError::Unavailable(e.to_string())
                }
            })?;
        let mut tree = self.tree.clone();
        for e in &entries {
            tree.push(e);
        }
        if tree.root() != cp.root {
            return Err(bad(format!(
                "entry bundles do not match the signed root at size {}",
                cp.size
            )));
        }
        {
            let mut reg = self.registry.write().unwrap();
            for (k, e) in entries.iter().enumerate() {
                if let Err(err) = reg.apply(e) {
                    tracing::warn!(index = old + k as u64, error = %err, "registry entry does not apply; skipped");
                }
            }
        }
        self.tree = tree;
        self.root = cp.root;
        Ok(cp.size)
    }

    /// Refreshes every `interval` forever, logging failures.
    pub async fn run(mut self, interval: std::time::Duration) {
        loop {
            tokio::time::sleep(interval).await;
            match self.refresh().await {
                Ok(size) => tracing::debug!(size, "registry refreshed"),
                Err(e @ FollowError::Misbehaving(_)) => {
                    tracing::error!(error = %e, "registry refresh")
                }
                Err(e) => tracing::warn!(error = %e, "registry refresh"),
            }
        }
    }
}
