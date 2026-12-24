//! The sequencer's witness client (technical documentation §9.1 steps 6–7, §11.1).
//!
//! For each new checkpoint, every witness is sent the log-signed checkpoint with a consistency
//! proof from the size that witness last cosigned. A `409` tells us the witness's real size;
//! we retry once from there. Each returned cosignature is verified before it is attached. The
//! checkpoint is published only with at least `required` cosignatures.

use futures::future::BoxFuture;
use rl_note::{Note, NoteSignature, Verifier};
use std::time::Duration;

/// A witness's answer to `add-checkpoint`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WitnessReply {
    /// The cosignature line(s).
    Cosigned(String),
    /// The witness is at this size.
    Conflict(u64),
}

/// How requests reach a witness.
pub trait WitnessTransport: Send + Sync + 'static {
    fn add_checkpoint(&self, body: String) -> BoxFuture<'_, Result<WitnessReply, String>>;
}

/// A witness reached over HTTP (`POST <url>/add-checkpoint`).
pub struct HttpWitness {
    url: String,
    client: reqwest::Client,
}

impl HttpWitness {
    pub fn new(base_url: &str, timeout: Duration) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            url: format!(
                "{}{}",
                base_url.trim_end_matches('/'),
                rl_witness::protocol::PATH
            ),
            client,
        })
    }
}

impl WitnessTransport for HttpWitness {
    fn add_checkpoint(&self, body: String) -> BoxFuture<'_, Result<WitnessReply, String>> {
        Box::pin(async move {
            let r = self
                .client
                .post(&self.url)
                .body(body)
                .send()
                .await
                .map_err(|e| e.to_string())?;
            let status = r.status();
            let text = r.text().await.map_err(|e| e.to_string())?;
            match status.as_u16() {
                200 => Ok(WitnessReply::Cosigned(text)),
                409 => text
                    .trim()
                    .parse()
                    .map(WitnessReply::Conflict)
                    .map_err(|_| format!("bad 409 body {text:?}")),
                _ => Err(format!("HTTP {status}: {}", text.trim())),
            }
        })
    }
}

pub struct WitnessSpec {
    /// Verifies the witness's cosignatures; its name identifies the witness.
    pub key: Verifier,
    pub transport: Box<dyn WitnessTransport>,
}

/// The witnesses a log uses, and how many cosignatures it needs to publish.
#[derive(Default)]
pub struct Witnesses {
    pub list: Vec<WitnessSpec>,
    pub required: usize,
}

impl Witnesses {
    pub fn none() -> Self {
        Self::default()
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.required > self.list.len() {
            return Err(format!(
                "{} witness cosignatures required but only {} witnesses configured",
                self.required,
                self.list.len()
            ));
        }
        for (i, w) in self.list.iter().enumerate() {
            if w.key.algorithm() != rl_note::Algorithm::Cosignature {
                return Err(format!(
                    "witness {} key is not a cosignature key",
                    w.key.name()
                ));
            }
            if self.list[..i].iter().any(|o| o.key.name() == w.key.name()) {
                return Err(format!("witness {} listed twice", w.key.name()));
            }
        }
        Ok(())
    }
}

/// Checks a witness's reply and extracts its cosignature over `text`.
pub fn verify_cosignature(
    text: &str,
    lines: &str,
    key: &Verifier,
) -> Result<NoteSignature, String> {
    let note =
        Note::parse(&format!("{text}\n{lines}")).map_err(|e| format!("bad cosignature: {e}"))?;
    let opened = note
        .open(std::slice::from_ref(key))
        .map_err(|e| format!("bad cosignature: {e}"))?;
    if !opened.verified.iter().any(|v| v.timestamp.is_some()) {
        return Err("reply has no timestamped cosignature".into());
    }
    note.signatures
        .into_iter()
        .find(|s| s.name == key.name() && s.key_hash == key.key_hash())
        .ok_or_else(|| "reply has no cosignature by this witness".into())
}
