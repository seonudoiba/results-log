//! `rl-sequencer.toml` (technical documentation §20).

use serde::Deserialize;
use std::path::PathBuf;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub log: LogConfig,
    pub storage: StorageConfig,
    pub db: DbConfig,
    pub api: ApiSection,
    /// Issuer registry settings. Required for `role = "document"` and `role = "registry"`.
    pub registry: Option<RegistrySection>,
    /// Witnesses that must cosign each checkpoint before it is published.
    pub witnesses: Option<WitnessesSection>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessesSection {
    /// Cosignatures needed to publish a checkpoint.
    pub required: usize,
    #[serde(default = "d_witness_timeout")]
    pub timeout_ms: u64,
    pub list: Vec<WitnessConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessConfig {
    /// Base URL; requests go to `<url>/add-checkpoint`.
    pub url: String,
    /// The witness's cosignature verifier key (`name+hash+base64`).
    pub key: String,
}

/// What kind of log this sequencer runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Issued documents, checked against the issuer registry.
    Document,
    /// The issuer registry itself.
    Registry,
    /// Accepts any entry. Development only.
    Open,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrySection {
    /// Hex Ed25519 public keys of the registration authorities.
    pub authority_keys: Vec<String>,
    /// Document role: where the registry log's public files are (`file://` or `s3://`).
    pub url: Option<String>,
    /// Document role: the registry log's origin and verifier key (`name+hash+base64`).
    pub origin: Option<String>,
    pub vkey: Option<String>,
    #[serde(default = "d_refresh")]
    pub refresh_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenConfig {
    /// Hex SHA-256 of the bearer token (`rl-sequencer hash-token <token>`).
    pub sha256: String,
    /// Who the token authenticates. Document log: the issuer id in hex.
    pub principal: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogConfig {
    pub origin: String,
    /// `file:<path>` to a file holding a `PRIVATE+KEY+...` signer key string.
    pub signing_key: String,
    pub role: Role,
    /// Allowed difference between an entry's stated time and the sequencer's clock.
    #[serde(default = "d_skew")]
    pub max_skew_secs: u64,
    #[serde(default = "d_interval")]
    pub batch_interval_ms: u64,
    #[serde(default = "d_batch_max")]
    pub batch_max: usize,
    #[serde(default = "d_max_entry")]
    pub max_entry_size: usize,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    /// `file:///path` or `s3://bucket[/prefix]` (credentials and endpoint from the
    /// environment: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_ENDPOINT`, `AWS_REGION`).
    pub url: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbConfig {
    pub path: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiSection {
    pub listen: String,
    #[serde(default)]
    pub tokens: Vec<TokenConfig>,
    #[serde(default)]
    pub serve_static: bool,
    #[serde(default = "d_wait")]
    pub wait_timeout_ms: u64,
}

fn d_witness_timeout() -> u64 {
    10_000
}
fn d_skew() -> u64 {
    crate::validators::DEFAULT_MAX_SKEW
}
fn d_refresh() -> u64 {
    10_000
}
fn d_interval() -> u64 {
    1000
}
fn d_batch_max() -> usize {
    4096
}
fn d_max_entry() -> usize {
    1024
}
fn d_wait() -> u64 {
    30_000
}

impl Config {
    pub fn parse(s: &str) -> Result<Self, String> {
        toml::from_str(s).map_err(|e| e.to_string())
    }
}
