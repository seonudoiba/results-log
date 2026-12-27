//! The verifier for the web page: `new Verifier(trustToml, registrySnapshot, schemasJson)`,
//! then `verifier.verify(scannedText, nowSeconds)` returns the JSON report (a string).
//!
//! Online checks (corrections, withdrawals): fetch `verifier.online_url(text)` (relative URLs
//! are relative to the trust policy) and pass the answer, or the error, to
//! `verifier.verify_document(text, now, pdf, answerJson, error)`. A PDF with an embedded code:
//! `pdf_code(bytes)` gives the code's text; pass the bytes to `verify_document` too, which also
//! checks the file was not changed since it was issued.

use rl_verify::schema::Schemas;
use rl_verify::{OnlineStatus, PdfFacts, RegistrySnapshot, Trust};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub struct Verifier {
    trust: Trust,
    registry: RegistrySnapshot,
    schemas: Option<Schemas>,
}

#[wasm_bindgen]
impl Verifier {
    /// Fails if the trust policy or the registry snapshot does not check out.
    #[wasm_bindgen(constructor)]
    pub fn new(
        trust_toml: &str,
        registry_snapshot: &[u8],
        schemas_json: Option<String>,
    ) -> Result<Verifier, JsError> {
        let trust = Trust::from_toml(trust_toml)
            .map_err(|e| JsError::new(&format!("trust policy: {e}")))?;
        let registry =
            RegistrySnapshot::load(&trust, registry_snapshot).map_err(|e| JsError::new(&e))?;
        let schemas = schemas_json
            .map(|s| Schemas::from_bundle(&s))
            .transpose()
            .map_err(|e| JsError::new(&e))?;
        Ok(Verifier {
            trust,
            registry,
            schemas,
        })
    }

    /// Checks scanned text offline; returns the report as JSON.
    pub fn verify(&self, text: &str, now_seconds: f64) -> String {
        rl_verify::verify(
            text,
            &self.trust,
            &self.registry,
            now_seconds.max(0.0) as u64,
        )
        .to_json(self.schemas.as_ref())
        .to_string()
    }

    /// Where to fetch the log's online answer for this code, if the trust policy gives the log
    /// a URL. Only the document's index (and its checkpoint's size) is in it.
    pub fn online_url(&self, text: &str) -> Option<String> {
        rl_verify::online_url(text, &self.trust)
    }

    /// Checks a code, with the log's online answer (JSON) or the error fetching it if an
    /// online check was attempted, and the PDF file it came from, if any. Returns the JSON
    /// report.
    pub fn verify_document(
        &self,
        text: &str,
        now_seconds: f64,
        pdf: Option<Vec<u8>>,
        online_json: Option<String>,
        online_error: Option<String>,
    ) -> String {
        let now = now_seconds.max(0.0) as u64;
        let answer = match (online_json, online_error) {
            (Some(j), _) => Some(OnlineStatus::from_json(&j)),
            (None, Some(e)) => Some(Err(e)),
            (None, None) => None,
        };
        let mut report = match &answer {
            Some(a) => rl_verify::verify_online(
                text,
                &self.trust,
                &self.registry,
                now,
                a.as_ref().map_err(String::as_str),
            ),
            None => rl_verify::verify(text, &self.trust, &self.registry, now),
        };
        if let Some(pdf) = pdf
            && let Ok(Some(e)) = rl_pdf::inspect(&pdf)
        {
            report.check_pdf(
                &PdfFacts {
                    intact: e.intact,
                    original_sha256: e.original_sha256,
                },
                self.schemas.as_ref(),
            );
        }
        report.to_json(self.schemas.as_ref()).to_string()
    }

    /// When the registry copy was last current (Unix seconds), if known.
    #[wasm_bindgen(getter)]
    pub fn registry_as_of(&self) -> Option<f64> {
        self.registry.as_of().map(|t| t as f64)
    }

    #[wasm_bindgen(getter)]
    pub fn registry_issuers(&self) -> u32 {
        self.registry.registry().issuers().count() as u32
    }
}

/// Finds and decodes QR codes in an RGBA image (a camera frame or photo), for browsers without
/// `BarcodeDetector`. Returns the first Results Log code, else the first code, else nothing.
#[wasm_bindgen]
pub fn scan_rgba(rgba: &[u8], width: u32, height: u32) -> Option<String> {
    let (w, h) = (width as usize, height as usize);
    if rgba.len() < w * h * 4 {
        return None;
    }
    let mut img = rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| {
        let i = (y * w + x) * 4;
        ((rgba[i] as u32 * 77 + rgba[i + 1] as u32 * 150 + rgba[i + 2] as u32 * 29) >> 8) as u8
    });
    let codes: Vec<String> = img
        .detect_grids()
        .iter()
        .filter_map(|g| g.decode().ok().map(|d| d.1))
        .collect();
    codes
        .iter()
        .find(|c| is_results_log_code(c))
        .or(codes.first())
        .cloned()
}

/// The code embedded in a PDF (technical documentation §14.3), as scanned text.
#[wasm_bindgen]
pub fn pdf_code(pdf: &[u8]) -> Result<String, JsError> {
    let e = rl_pdf::inspect(pdf)
        .map_err(|e| JsError::new(&e.to_string()))?
        .ok_or_else(|| {
            JsError::new("this PDF has no Results Log code attached: scan the printed code instead")
        })?;
    Ok(format!(
        "{}{}",
        rl_qr::PREFIX,
        rl_qr::base45::encode(&e.payload)
    ))
}

/// Whether text looks like a Results Log code (for the scanner to skip other QR codes).
#[wasm_bindgen]
pub fn is_results_log_code(text: &str) -> bool {
    text.trim_start().starts_with("RL1:")
}
