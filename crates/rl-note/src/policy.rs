//! Verifier trust policy files (technical documentation §11.3):
//!
//! ```toml
//! [log."results.example.org/log/1"]
//! key = "results.example.org/log/1+a1b2c3d4+AaBb..."
//! # Optional: where the log's public API is, for online checks (§13, §15).
//! url = "https://results.example.org/log/1"
//! witnesses_required = 2
//! witnesses = [
//!   "witness.example.net/w1+e5f6a7b8+...",
//!   "witness.example.com/w2+c9d0e1f2+...",
//!   "witness.example.edu/w3+a3b4c5d6+...",
//! ]
//!
//! # Optional: the issuer registry log (one of the logs above) and the registration
//! # authority keys (hex Ed25519) its entries must be signed with.
//! [registry]
//! log = "registry.example.org/log/1"
//! authority_keys = ["<64 hex digits>"]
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
    registry: Option<RegistryEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryEntry {
    log: String,
    authority_keys: Vec<String>,
}

/// Which trusted log is the issuer registry, and its registration authorities.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryTrust {
    pub origin: String,
    pub authorities: Vec<[u8; 32]>,
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = digit(b[2 * i])? << 4 | digit(b[2 * i + 1])?;
    }
    Some(out)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LogEntry {
    key: String,
    url: Option<String>,
    witnesses_required: usize,
    #[serde(default)]
    witnesses: Vec<String>,
}

/// The logs a verifier trusts, with the witness quorum each needs.
#[derive(Clone, Debug)]
pub struct TrustPolicy {
    logs: BTreeMap<String, CheckpointPolicy>,
    urls: BTreeMap<String, String>,
    registry: Option<RegistryTrust>,
}

impl TrustPolicy {
    pub fn from_toml(s: &str) -> Result<Self, String> {
        let file: File = toml::from_str(s).map_err(|e| e.to_string())?;
        let mut logs = BTreeMap::new();
        let mut urls = BTreeMap::new();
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
            if let Some(u) = e.url {
                if u.trim().is_empty() {
                    return Err(err("url is empty".into()));
                }
                urls.insert(origin.clone(), u.trim_end_matches('/').to_string());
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
        let registry = match file.registry {
            None => None,
            Some(r) => {
                if !logs.contains_key(&r.log) {
                    return Err(format!(
                        "[registry] log {:?} is not a [log] in this file",
                        r.log
                    ));
                }
                if r.authority_keys.is_empty() {
                    return Err("[registry] needs at least one authority key".into());
                }
                let authorities = r
                    .authority_keys
                    .iter()
                    .map(|k| {
                        hex32(k).ok_or_else(|| {
                            format!("[registry] authority key {k:?} is not 64 hex digits")
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                Some(RegistryTrust {
                    origin: r.log,
                    authorities,
                })
            }
        };
        Ok(Self {
            logs,
            urls,
            registry,
        })
    }

    pub fn registry(&self) -> Option<&RegistryTrust> {
        self.registry.as_ref()
    }

    pub fn log(&self, origin: &str) -> Option<&CheckpointPolicy> {
        self.logs.get(origin)
    }

    /// The log's public API base URL (no trailing slash), if the policy gives one.
    pub fn url(&self, origin: &str) -> Option<&str> {
        self.urls.get(origin).map(String::as_str)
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
