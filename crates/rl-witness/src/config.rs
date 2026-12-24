//! `rl-witness.toml`:
//!
//! ```toml
//! signing_key = "file:./witness.key"   # PRIVATE+KEY+... cosignature key from `rl-witness keygen`
//! db = "./witness.db"
//! listen = "0.0.0.0:8080"
//!
//! [[log]]
//! key = "results.example.org/log/1+a1b2c3d4+AaBb..."   # the log's verifier key; name = origin
//! ```

use serde::Deserialize;
use std::path::PathBuf;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub signing_key: String,
    pub db: PathBuf,
    pub listen: String,
    #[serde(default, rename = "log")]
    pub logs: Vec<LogEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogEntry {
    pub key: String,
}

impl Config {
    pub fn parse(s: &str) -> Result<Self, String> {
        toml::from_str(s).map_err(|e| e.to_string())
    }
}
