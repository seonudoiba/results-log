//! `issuer.toml`. Relative paths are relative to the file's directory.
//!
//! ```toml
//! schemas = ["transcript.v1.json"]  # schema files of the documents issued (top level)
//!
//! [issuer]
//! id = "4c43552d30303031"            # 16 hex digits, from the registration authority
//! signing_key = "file:issuer.key"    # from `rl-issuer keygen`; never leaves this machine
//! ref_key = "file:ref.key"           # HMAC key for document references
//! ledger = "ledger.db"               # local record of everything issued: back it up
//!
//! [log]
//! origin = "results.example.org/log/1"
//! api = "https://log.example.org"    # issuer API
//! token = "file:log.token"           # API token from the operator
//! public = "https://tiles.example.org"  # checkpoint and tiles, for the monitor
//! trust = "trust.toml"               # log and witness keys
//!
//! [qr]
//! caption = "Verify at https://verify.example.org"
//! cosignatures = 2
//!
//! [pdf]
//! heading = "Lagoon City University"   # on generated PDFs
//!
//! [serve]
//! listen = "127.0.0.1:7800"
//! token = "file:sidecar.token"       # optional: bearer token local callers must send
//! ```

use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub issuer: IssuerSection,
    pub log: LogSection,
    #[serde(default)]
    pub qr: QrSection,
    #[serde(default)]
    pub schemas: Vec<String>,
    #[serde(default)]
    pub serve: ServeSection,
    #[serde(default)]
    pub pdf: PdfSection,
    #[serde(skip)]
    pub dir: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerSection {
    pub id: String,
    pub signing_key: String,
    pub ref_key: String,
    pub ledger: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogSection {
    pub origin: String,
    pub api: String,
    pub token: String,
    pub public: Option<String>,
    pub trust: String,
    #[serde(default = "default_timeout")]
    pub timeout_ms: u64,
}

fn default_timeout() -> u64 {
    60_000
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QrSection {
    #[serde(default)]
    pub caption: String,
    #[serde(default = "default_cosigs")]
    pub cosignatures: usize,
}

fn default_cosigs() -> usize {
    2
}

impl Default for QrSection {
    fn default() -> Self {
        Self {
            caption: String::new(),
            cosignatures: default_cosigs(),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PdfSection {
    /// Heading of generated PDFs, normally the institution's name.
    #[serde(default)]
    pub heading: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServeSection {
    #[serde(default = "default_listen")]
    pub listen: String,
    pub token: Option<String>,
}

fn default_listen() -> String {
    "127.0.0.1:7800".into()
}

impl Default for ServeSection {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            token: None,
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut c: Config =
            toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        c.dir = path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        Ok(c)
    }

    pub fn path(&self, p: &str) -> PathBuf {
        let p = Path::new(p);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.dir.join(p)
        }
    }

    /// Reads a secret given as `file:PATH`, `env:VAR` or (for tokens only) inline text.
    pub fn secret(&self, spec: &str) -> Result<String, String> {
        if let Some(p) = spec.strip_prefix("file:") {
            let path = self.path(p);
            std::fs::read_to_string(&path)
                .map(|s| s.trim().to_string())
                .map_err(|e| format!("{}: {e}", path.display()))
        } else if let Some(v) = spec.strip_prefix("env:") {
            std::env::var(v).map_err(|_| format!("environment variable {v} is not set"))
        } else {
            Ok(spec.to_string())
        }
    }

    /// A 32-byte key in hex, from `file:` or `env:` (never inline).
    pub fn key32(&self, spec: &str) -> Result<[u8; 32], String> {
        if !spec.starts_with("file:") && !spec.starts_with("env:") {
            return Err("keys must be given as file:PATH or env:VAR".into());
        }
        hex::decode(self.secret(spec)?)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| format!("{spec}: expected 64 hex digits"))
    }

    pub fn issuer_id(&self) -> Result<[u8; 8], String> {
        hex::decode(&self.issuer.id)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| "issuer.id must be 16 hex digits".into())
    }
}
