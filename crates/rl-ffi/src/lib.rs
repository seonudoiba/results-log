//! The verifier for mobile apps, through uniffi. In Kotlin:
//!
//! ```kotlin
//! val verifier = Verifier(trustToml, registrySnapshot, schemasJson)
//! val reportJson = verifier.verify(scannedText, System.currentTimeMillis() / 1000)
//! // Online (later corrections and withdrawals): fetch verifier.onlineUrl(scannedText), then
//! val online = verifier.verifyOnline(scannedText, now, answerJson, null) // or (…, null, error)
//! ```
//!
//! The report is the same JSON the web verifier shows (`rl_verify::Report::to_json`), so the
//! apps share one presentation. Scanning is best done with the platform's scanner (ML Kit on
//! Android, Vision on iOS); [`scan_luma`] is a fallback.

use rl_verify::schema::Schemas;
use rl_verify::{OnlineStatus, RegistrySnapshot, Trust};
use std::sync::Arc;

uniffi::setup_scaffolding!();

#[derive(Debug, uniffi::Error)]
pub enum SetupError {
    /// The trust policy, registry snapshot or schemas are not valid.
    Invalid { message: String },
}

impl std::fmt::Display for SetupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SetupError::Invalid { message } => f.write_str(message),
        }
    }
}

impl std::error::Error for SetupError {}

fn invalid(message: String) -> SetupError {
    SetupError::Invalid { message }
}

#[derive(uniffi::Object)]
pub struct Verifier {
    trust: Trust,
    registry: RegistrySnapshot,
    schemas: Option<Schemas>,
}

#[uniffi::export]
impl Verifier {
    /// Fails if the trust policy or the registry snapshot does not check out.
    #[uniffi::constructor]
    pub fn new(
        trust_toml: String,
        registry_snapshot: Vec<u8>,
        schemas_json: Option<String>,
    ) -> Result<Arc<Self>, SetupError> {
        let trust =
            Trust::from_toml(&trust_toml).map_err(|e| invalid(format!("trust policy: {e}")))?;
        let registry = RegistrySnapshot::load(&trust, &registry_snapshot).map_err(invalid)?;
        let schemas = schemas_json
            .map(|s| Schemas::from_bundle(&s))
            .transpose()
            .map_err(invalid)?;
        Ok(Arc::new(Self {
            trust,
            registry,
            schemas,
        }))
    }

    /// Checks scanned text offline; returns the JSON report.
    pub fn verify(&self, text: String, now_seconds: u64) -> String {
        rl_verify::verify(&text, &self.trust, &self.registry, now_seconds)
            .to_json(self.schemas.as_ref())
            .to_string()
    }

    /// Where to fetch the log's online answer for this code, if the trust policy gives the log
    /// a URL (relative URLs are relative to where the trust policy came from).
    pub fn online_url(&self, text: String) -> Option<String> {
        rl_verify::online_url(&text, &self.trust)
    }

    /// Checks scanned text with the log's online answer (JSON), or the error fetching it;
    /// returns the JSON report.
    pub fn verify_online(
        &self,
        text: String,
        now_seconds: u64,
        answer_json: Option<String>,
        error: Option<String>,
    ) -> String {
        let answer = match answer_json {
            Some(j) => OnlineStatus::from_json(&j),
            None => Err(error.unwrap_or_else(|| "no answer".into())),
        };
        rl_verify::verify_online(
            &text,
            &self.trust,
            &self.registry,
            now_seconds,
            answer.as_ref().map_err(String::as_str),
        )
        .to_json(self.schemas.as_ref())
        .to_string()
    }

    /// When the registry copy was last current (Unix seconds), if known.
    pub fn registry_as_of(&self) -> Option<u64> {
        self.registry.as_of()
    }
}

/// Decodes a QR code from a greyscale image (one byte per pixel, row by row). Prefers a
/// Results Log code if there are several.
#[uniffi::export]
pub fn scan_luma(luma: Vec<u8>, width: u32, height: u32) -> Option<String> {
    let (w, h) = (width as usize, height as usize);
    if luma.len() < w * h {
        return None;
    }
    let mut img = rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| luma[y * w + x]);
    let codes: Vec<String> = img
        .detect_grids()
        .iter()
        .filter_map(|g| g.decode().ok().map(|d| d.1))
        .collect();
    codes
        .iter()
        .find(|c| c.starts_with("RL1:"))
        .or(codes.first())
        .cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_the_demo() {
        let d = rl_verify::demo::build();
        let v = Verifier::new(d.trust_toml.clone(), d.registry_snapshot.clone(), None).unwrap();
        for doc in &d.documents {
            let j: serde_json::Value =
                serde_json::from_str(&v.verify(doc.text.clone(), rl_verify::demo::TD + 1000))
                    .unwrap();
            assert_eq!(j["status"], doc.expect, "{}", doc.name);
        }
        for doc in &d.documents {
            let i = rl_qr::Payload::from_text(&doc.text).unwrap().index;
            let answer = d.online.iter().find(|o| o.0 == i).map(|o| o.1.clone());
            assert!(v.online_url(doc.text.clone()).is_some());
            let j: serde_json::Value = serde_json::from_str(&v.verify_online(
                doc.text.clone(),
                rl_verify::demo::TD + 1000,
                answer,
                None,
            ))
            .unwrap();
            assert_eq!(j["status"], doc.expect_online, "{}", doc.name);
        }
        assert!(Verifier::new("junk".into(), vec![], None).is_err());
    }
}
