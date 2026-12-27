//! Reads the code embedded in a PDF (technical documentation §14.3) for the web verifier.
//!
//! This is a separate WebAssembly module from `rl-wasm` because the PDF parser is about as
//! large as the rest of the verifier: the page loads it only when someone opens a PDF.
//! `read_pdf(bytes)` gives the code's text plus what `Verifier.verify_document` needs to check
//! that the file was not changed after it was issued.

use wasm_bindgen::prelude::*;

/// What a PDF holds: its code, and whether the file is still the one that was issued.
#[wasm_bindgen]
pub struct PdfCode {
    code: String,
    intact: bool,
    original_sha256: Vec<u8>,
}

#[wasm_bindgen]
impl PdfCode {
    /// The code, as scanned text (`RL1:…`).
    #[wasm_bindgen(getter)]
    pub fn code(&self) -> String {
        self.code.clone()
    }

    /// The file is exactly the original plus the embedded code.
    #[wasm_bindgen(getter)]
    pub fn intact(&self) -> bool {
        self.intact
    }

    /// SHA-256 of the original PDF, before the code was embedded (32 bytes).
    #[wasm_bindgen(getter)]
    pub fn original_sha256(&self) -> Vec<u8> {
        self.original_sha256.clone()
    }
}

/// Reads the Results Log code embedded in a PDF.
#[wasm_bindgen]
pub fn read_pdf(pdf: &[u8]) -> Result<PdfCode, JsError> {
    let e = rl_pdf::inspect(pdf)
        .map_err(|e| JsError::new(&e.to_string()))?
        .ok_or_else(|| {
            JsError::new("this PDF has no Results Log code attached: scan the printed code instead")
        })?;
    Ok(PdfCode {
        code: format!("{}{}", rl_qr::PREFIX, rl_qr::base45::encode(&e.payload)),
        intact: e.intact,
        original_sha256: e.original_sha256.to_vec(),
    })
}
