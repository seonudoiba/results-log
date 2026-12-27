//! The log's issuer API (technical documentation §17.1).

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use rl_merkle::Hash;
use serde::Deserialize;
use std::time::Duration;

#[derive(Debug)]
pub enum ClientError {
    /// The log refused the entry; it will never be logged as it is.
    Rejected(String),
    /// Accepted but not yet in a published checkpoint (the wait timed out).
    Pending,
    /// Could not reach the log, or it answered something unexpected; the outcome is unknown.
    Unavailable(String),
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClientError::Rejected(m) => write!(f, "rejected by the log: {m}"),
            ClientError::Pending => f.write_str("accepted; not yet in a published checkpoint"),
            ClientError::Unavailable(m) => write!(f, "log unavailable: {m}"),
        }
    }
}

impl std::error::Error for ClientError {}

/// The log's answer for a logged entry: where it is and how to prove it.
#[derive(Clone, Debug)]
pub struct Bundle {
    pub index: u64,
    pub leaf_hash: Hash,
    pub tree_size: u64,
    pub inclusion_proof: Vec<Hash>,
    pub checkpoint: String,
}

#[derive(Deserialize)]
struct RawBundle {
    index: u64,
    leaf_hash: String,
    tree_size: u64,
    inclusion_proof: Vec<String>,
    checkpoint: String,
}

#[derive(Deserialize)]
struct RawEntries {
    entries: Vec<RawEntry>,
}

#[derive(Deserialize)]
struct RawEntry {
    index: u64,
    entry: String,
}

fn hash32(v: Vec<u8>) -> Option<Hash> {
    v.try_into().ok()
}

impl RawBundle {
    fn decode(self) -> Result<Bundle, String> {
        let leaf_hash = hex::decode(&self.leaf_hash)
            .ok()
            .and_then(hash32)
            .ok_or("bad leaf_hash")?;
        let inclusion_proof = self
            .inclusion_proof
            .iter()
            .map(|h| B64.decode(h).ok().and_then(hash32))
            .collect::<Option<Vec<_>>>()
            .ok_or("bad inclusion_proof")?;
        Ok(Bundle {
            index: self.index,
            leaf_hash,
            tree_size: self.tree_size,
            inclusion_proof,
            checkpoint: self.checkpoint,
        })
    }
}

#[derive(Clone)]
pub struct LogClient {
    base: String,
    token: String,
    http: reqwest::Client,
}

impl LogClient {
    pub fn new(base: &str, token: &str, timeout: Duration) -> Result<Self, String> {
        Ok(Self {
            base: base.trim_end_matches('/').to_string(),
            token: token.to_string(),
            http: reqwest::Client::builder()
                .timeout(timeout)
                .build()
                .map_err(|e| e.to_string())?,
        })
    }

    async fn call(&self, req: reqwest::RequestBuilder) -> Result<(u16, Vec<u8>), ClientError> {
        let r = req
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|e| ClientError::Unavailable(e.to_string()))?;
        let status = r.status().as_u16();
        let body = r
            .bytes()
            .await
            .map_err(|e| ClientError::Unavailable(e.to_string()))?;
        Ok((status, body.to_vec()))
    }

    fn error_text(body: &[u8]) -> String {
        serde_json::from_slice::<serde_json::Value>(body)
            .ok()
            .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(String::from))
            .unwrap_or_else(|| String::from_utf8_lossy(body).chars().take(300).collect())
    }

    fn bundle(body: &[u8]) -> Result<Bundle, ClientError> {
        serde_json::from_slice::<RawBundle>(body)
            .map_err(|e| ClientError::Unavailable(format!("bad response: {e}")))?
            .decode()
            .map_err(|e| ClientError::Unavailable(format!("bad response: {e}")))
    }

    /// Submits an entry and waits for it to be in a published, cosigned checkpoint.
    pub async fn add_entry(&self, entry: &[u8]) -> Result<Bundle, ClientError> {
        let (status, body) = self
            .call(
                self.http
                    .post(format!("{}/v1/add-entry?wait=true", self.base))
                    .header("content-type", "application/cbor")
                    .body(entry.to_vec()),
            )
            .await?;
        match status {
            200 => Self::bundle(&body),
            202 => Err(ClientError::Pending),
            400 | 413 | 422 => Err(ClientError::Rejected(Self::error_text(&body))),
            401 | 403 => Err(ClientError::Unavailable(format!(
                "not authorised: {}",
                Self::error_text(&body)
            ))),
            s => Err(ClientError::Unavailable(format!(
                "HTTP {s}: {}",
                Self::error_text(&body)
            ))),
        }
    }

    /// Where an entry is, by its leaf hash. `Ok(None)` if the log has never seen it.
    pub async fn lookup(&self, leaf_hash: &Hash) -> Result<Option<Bundle>, ClientError> {
        let (status, body) = self
            .call(self.http.get(format!(
                "{}/v1/lookup?leaf_hash={}",
                self.base,
                hex::encode(leaf_hash)
            )))
            .await?;
        match status {
            200 => Self::bundle(&body).map(Some),
            202 => Err(ClientError::Pending),
            404 => Ok(None),
            422 => Err(ClientError::Rejected(Self::error_text(&body))),
            s => Err(ClientError::Unavailable(format!(
                "HTTP {s}: {}",
                Self::error_text(&body)
            ))),
        }
    }

    /// This issuer's entries with a document reference (§17.1).
    pub async fn entries(&self, doc_ref: &[u8; 16]) -> Result<Vec<(u64, Vec<u8>)>, ClientError> {
        let (status, body) = self
            .call(self.http.get(format!(
                "{}/v1/entries?doc_ref={}",
                self.base,
                hex::encode(doc_ref)
            )))
            .await?;
        if status != 200 {
            return Err(ClientError::Unavailable(format!(
                "HTTP {status}: {}",
                Self::error_text(&body)
            )));
        }
        let raw: RawEntries = serde_json::from_slice(&body)
            .map_err(|e| ClientError::Unavailable(format!("bad response: {e}")))?;
        raw.entries
            .into_iter()
            .map(|e| {
                B64.decode(&e.entry)
                    .map(|b| (e.index, b))
                    .map_err(|_| ClientError::Unavailable("bad entry encoding".into()))
            })
            .collect()
    }
}
