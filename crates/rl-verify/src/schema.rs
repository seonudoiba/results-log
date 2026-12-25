//! Document schemas (technical documentation §8.1), for showing claims with field names.
//!
//! The registry records each schema's SHA-256, so a verifier can ship schema files it got from
//! anywhere and use only those whose hash the registry lists for the document's issuer and type.

use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

#[derive(Clone, Debug, Deserialize)]
pub struct Field {
    pub key: u64,
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    #[serde(default)]
    pub optional: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Schema {
    pub doc_type: u64,
    pub name: String,
    pub fields: Vec<Field>,
    #[serde(default)]
    pub display: Vec<String>,
    /// Optional human-readable title, e.g. "Academic transcript".
    #[serde(default)]
    pub title: Option<String>,
}

impl Schema {
    pub fn field(&self, key: u64) -> Option<&Field> {
        self.fields.iter().find(|f| f.key == key)
    }

    /// Field keys in display order: the `display` list, then any other fields by key.
    pub fn order(&self) -> Vec<u64> {
        let mut keys: Vec<u64> = self
            .display
            .iter()
            .filter_map(|n| self.fields.iter().find(|f| &f.name == n).map(|f| f.key))
            .collect();
        let mut rest: Vec<u64> = self
            .fields
            .iter()
            .map(|f| f.key)
            .filter(|k| !keys.contains(k))
            .collect();
        rest.sort_unstable();
        keys.extend(rest);
        keys
    }
}

/// `holder_name` → `Holder name`.
pub fn label(name: &str) -> String {
    let s = name.replace('_', " ");
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => s,
    }
}

/// Schema files indexed by the SHA-256 of their exact bytes.
#[derive(Clone, Debug, Default)]
pub struct Schemas(HashMap<[u8; 32], Schema>);

impl Schemas {
    /// Parses schema files (each the exact text whose hash is registered).
    pub fn from_files<S: AsRef<str>>(files: &[S]) -> Result<Self, String> {
        let mut m = HashMap::new();
        for f in files {
            let f = f.as_ref();
            let s: Schema = serde_json::from_str(f).map_err(|e| format!("schema: {e}"))?;
            m.insert(Sha256::digest(f.as_bytes()).into(), s);
        }
        Ok(Self(m))
    }

    /// Parses a bundle: a JSON array of schema file texts.
    pub fn from_bundle(json: &str) -> Result<Self, String> {
        let files: Vec<String> =
            serde_json::from_str(json).map_err(|e| format!("schema bundle: {e}"))?;
        Self::from_files(&files)
    }

    pub fn get(&self, sha256: &[u8; 32]) -> Option<&Schema> {
        self.0.get(sha256)
    }
}
