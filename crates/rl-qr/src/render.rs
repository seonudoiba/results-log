//! Drawing payloads as QR codes (error correction M, technical documentation §14.2).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use qrcode::{Color, EcLevel, QrCode};

/// A QR code as a square grid of modules, `true` for dark.
pub struct Matrix {
    pub width: usize,
    pub modules: Vec<bool>,
    pub version: i16,
}

impl Matrix {
    pub fn dark(&self, x: usize, y: usize) -> bool {
        self.modules[y * self.width + x]
    }
}

/// Encodes `text` (normally `RL1:` + Base45, which fits QR alphanumeric mode).
pub fn matrix(text: &str) -> Result<Matrix, String> {
    let code = QrCode::with_error_correction_level(text.as_bytes(), EcLevel::M)
        .map_err(|e| alloc::format!("{e}"))?;
    let version = match code.version() {
        qrcode::Version::Normal(v) => v,
        qrcode::Version::Micro(v) => -v,
    };
    Ok(Matrix {
        width: code.width(),
        modules: code
            .to_colors()
            .into_iter()
            .map(|c| c == Color::Dark)
            .collect(),
        version,
    })
}

/// An SVG drawing with a 4-module quiet zone; `size_mm` sets the printed width.
pub fn svg(text: &str, size_mm: f32) -> Result<String, String> {
    let m = matrix(text)?;
    let n = m.width + 8;
    let mut s = String::new();
    let _ = write!(
        s,
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{size_mm}mm" height="{size_mm}mm" viewBox="0 0 {n} {n}" shape-rendering="crispEdges"><rect width="{n}" height="{n}" fill="#fff"/><path fill="#000" d=""##
    );
    for y in 0..m.width {
        let mut x = 0;
        while x < m.width {
            if m.dark(x, y) {
                let start = x;
                while x < m.width && m.dark(x, y) {
                    x += 1;
                }
                let _ = write!(
                    s,
                    "M{} {}h{}v1h-{}z",
                    start + 4,
                    y + 4,
                    x - start,
                    x - start
                );
            } else {
                x += 1;
            }
        }
    }
    s.push_str(r#""/></svg>"#);
    Ok(s)
}

/// A greyscale image (0 = black, 255 = white) with `scale` pixels per module and a 4-module
/// quiet zone, for printing or for decoder tests.
pub fn greyscale(m: &Matrix, scale: usize) -> (usize, Vec<u8>) {
    let side = (m.width + 8) * scale;
    let mut px = alloc::vec![255u8; side * side];
    for y in 0..m.width {
        for x in 0..m.width {
            if m.dark(x, y) {
                for dy in 0..scale {
                    let row = (y + 4) * scale + dy;
                    let start = row * side + (x + 4) * scale;
                    px[start..start + scale].fill(0);
                }
            }
        }
    }
    (side, px)
}
