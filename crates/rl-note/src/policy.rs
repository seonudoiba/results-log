//! Verifier trust policy files (technical documentation §11.3):
//!
//! ```toml
//! [log."results.example.org/log/1"]
//! key = "results.example.org/log/1+a1b2c3d4+AaBb..."
//! witnesses_required = 2
//! witnesses = [
//!   "witness.example.net/w1+e5f6a7b8+...",
//!   "witness.example.com/w2+c9d0e1f2+...",
//!   "witness.example.edu/w3+a3b4c5d6+...",
//! ]
//! ```

use crate::{Algorithm, CheckpointPolicy, Verifier};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::string::{String, ToString};
use std::vec::Vec;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    log: BTreeMap<String, LogEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LogEntry {
    key: String,
    witnesses_required: usize,
    #[serde(default)]
    witnesses: Vec<String>,
}

/// The logs a verifier trusts, with the witness quorum each needs.
#[derive(Clone, Debug)]
pub struct TrustPolicy {
    logs: BTreeMap<String, CheckpointPolicy>,
}

impl TrustPolicy {
    pub fn from_toml(s: &str) -> Result<Self, String> {
        let file: File = toml::from_str(s).map_err(|e| e.to_string())?;
        let mut logs = BTreeMap::new();
        for (origin, e) in file.log {
            let err = |m: String| format!("log {origin:?}: {m}");
            let log_key = Verifier::from_vkey(&e.key).map_err(|x| err(format!("key: {x}")))?;
            if log_key.name() != origin {
                return Err(err(format!(
                    "key is named {:?}, not the origin",
                    log_key.name()
                )));
            }
            if log_key.algorithm() != Algorithm::Ed25519 {
                return Err(err("log key must be an Ed25519 note key".into()));
            }
            let mut witnesses: Vec<Verifier> = Vec::new();
            for w in &e.witnesses {
                let v = Verifier::from_vkey(w).map_err(|x| err(format!("witness {w:?}: {x}")))?;
                if v.algorithm() != Algorithm::Cosignature {
                    return Err(err(format!(
                        "witness {} must be a cosignature key",
                        v.name()
                    )));
                }
                if witnesses.iter().any(|o| o.name() == v.name()) {
                    return Err(err(format!("witness {} listed twice", v.name())));
                }
                witnesses.push(v);
            }
            if e.witnesses_required > witnesses.len() {
                return Err(err(format!(
                    "witnesses_required = {} but only {} witnesses listed",
                    e.witnesses_required,
                    witnesses.len()
                )));
            }
            logs.insert(
                origin.clone(),
                CheckpointPolicy {
                    origin,
                    log_key,
                    witnesses,
                    witnesses_required: e.witnesses_required,
                },
            );
        }
        Ok(Self { logs })
    }

    pub fn log(&self, origin: &str) -> Option<&CheckpointPolicy> {
        self.logs.get(origin)
    }

    pub fn logs(&self) -> impl Iterator<Item = &CheckpointPolicy> {
        self.logs.values()
    }

    /// Verifies a cosigned checkpoint from any trusted log.
    pub fn verify(&self, signed: &str) -> Result<crate::VerifiedCheckpoint, String> {
        let note = crate::Note::parse(signed).map_err(|e| e.to_string())?;
        let cp = crate::Checkpoint::parse(&note.text).map_err(|e| e.to_string())?;
        let p = self
            .log(&cp.origin)
            .ok_or_else(|| format!("log {:?} is not in the trust policy", cp.origin))?;
        p.verify(signed).map_err(|e| e.to_string())
    }
}
