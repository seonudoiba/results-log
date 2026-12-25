//! Registry snapshots: the registry log's entries with a cosigned checkpoint, so a verifier can
//! rebuild the issuer registry offline and know it is the one the log committed to.
//!
//! Format: deterministic CBOR `{0: signed checkpoint text, 1: entries}`, the entries each
//! prefixed by a big-endian `u16` length and concatenated.

use crate::Trust;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use rl_entry::cbor::{self, Fields, Map, Value};
use rl_merkle::MemoryTree;
use rl_note::VerifiedCheckpoint;
use rl_registry::Registry;

/// Largest snapshot accepted (bytes).
pub const MAX_SNAPSHOT: usize = 64 << 20;

#[derive(Clone, Debug)]
pub struct RegistrySnapshot {
    registry: Registry,
    checkpoint: Option<VerifiedCheckpoint>,
}

impl RegistrySnapshot {
    /// Encodes a snapshot from the registry log's checkpoint and all its entries, in order.
    pub fn encode(signed_checkpoint: &str, entries: &[Vec<u8>]) -> Result<Vec<u8>, String> {
        let mut bundle = Vec::new();
        for e in entries {
            let n = u16::try_from(e.len()).map_err(|_| "registry entry too large".to_string())?;
            bundle.extend_from_slice(&n.to_be_bytes());
            bundle.extend_from_slice(e);
        }
        let mut m = Map::new();
        m.insert(0, Value::Text(signed_checkpoint.into()));
        m.insert(1, Value::Bytes(bundle));
        Ok(cbor::encode_map(&m))
    }

    /// Checks the checkpoint against the trust policy and the entries against its root, then
    /// applies the entries. Entries that break registry rules are skipped, as every follower of
    /// the registry does.
    pub fn load(trust: &Trust, data: &[u8]) -> Result<Self, String> {
        if data.len() > MAX_SNAPSHOT {
            return Err("registry snapshot too large".into());
        }
        let policy = trust
            .registry_policy()
            .ok_or("the trust policy does not list the registry log")?;
        let mut f = Fields(cbor::decode_map(data).map_err(|e| format!("registry snapshot: {e}"))?);
        let text = f
            .text(0)
            .map_err(|e| format!("registry snapshot field {}: {}", e.0, e.1))?;
        let bundle = match f.0.remove(&1) {
            Some(Value::Bytes(b)) => b,
            _ => return Err("registry snapshot has no entries field".into()),
        };
        f.finish()
            .map_err(|e| format!("registry snapshot field {}: {}", e.0, e.1))?;
        let cp = policy
            .verify(&text)
            .map_err(|e| format!("registry snapshot checkpoint: {e}"))?;
        let mut tree = MemoryTree::new();
        let mut registry = Registry::new(trust.authorities.clone());
        let mut rest = &bundle[..];
        while !rest.is_empty() {
            if rest.len() < 2 {
                return Err("registry snapshot: truncated".into());
            }
            let n = u16::from_be_bytes([rest[0], rest[1]]) as usize;
            let e = rest.get(2..2 + n).ok_or("registry snapshot: truncated")?;
            tree.push(e);
            let _ = registry.apply(e);
            rest = &rest[2 + n..];
        }
        if tree.size() != cp.checkpoint.size || tree.root() != cp.checkpoint.root {
            return Err("registry snapshot entries do not match its signed checkpoint".into());
        }
        Ok(Self {
            registry,
            checkpoint: Some(cp),
        })
    }

    /// A snapshot with no registry: every document fails the registry check.
    pub fn empty(trust: &Trust) -> Self {
        Self {
            registry: Registry::new(trust.authorities.clone()),
            checkpoint: None,
        }
    }

    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    pub fn size(&self) -> u64 {
        self.checkpoint.as_ref().map_or(0, |c| c.checkpoint.size)
    }

    /// The latest witness time on the snapshot's checkpoint: the registry was at least this
    /// current. `None` for an empty snapshot or a registry log with no witnesses.
    pub fn as_of(&self) -> Option<u64> {
        self.checkpoint
            .as_ref()
            .and_then(|c| c.cosignatures.iter().map(|c| c.1).max())
    }
}
