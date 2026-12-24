//! Signed notes (C2SP `signed-note`).
//!
//! ```text
//! <text, one or more lines, each ending in \n>
//! <blank line>
//! — <name> <base64(key hash ‖ signature)>
//! — ...
//! ```

use crate::key::{Signer, Verifier};
use crate::{Error, valid_name};
use alloc::string::String;
use alloc::vec::Vec;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use core::fmt;

/// Upper bound on a note's size, to bound parsing work.
pub const MAX_NOTE_SIZE: usize = 1 << 20;
/// Upper bound on the number of signatures on a note.
pub const MAX_SIGNATURES: usize = 100;

const SIG_PREFIX: &str = "\u{2014} ";

/// One signature line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteSignature {
    pub name: String,
    pub key_hash: u32,
    /// Signature bytes after the key hash.
    pub sig: Vec<u8>,
}

impl NoteSignature {
    fn line(&self) -> String {
        let mut raw = Vec::with_capacity(4 + self.sig.len());
        raw.extend_from_slice(&self.key_hash.to_be_bytes());
        raw.extend_from_slice(&self.sig);
        alloc::format!("{SIG_PREFIX}{} {}\n", self.name, B64.encode(raw))
    }
}

/// A note: text plus signatures, not yet verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Note {
    pub text: String,
    pub signatures: Vec<NoteSignature>,
}

fn check_text(text: &str) -> Result<(), Error> {
    if text.is_empty() || !text.ends_with('\n') {
        return Err(Error::BadNote("text must end with a newline"));
    }
    if text.chars().any(|c| c.is_control() && c != '\n') {
        return Err(Error::BadNote("control character in text"));
    }
    Ok(())
}

impl Note {
    /// Parses a signed note.
    pub fn parse(msg: &str) -> Result<Self, Error> {
        if msg.len() > MAX_NOTE_SIZE {
            return Err(Error::BadNote("note too large"));
        }
        let split = msg
            .rfind("\n\n")
            .ok_or(Error::BadNote("missing blank line"))?;
        let text = &msg[..split + 1];
        let sigs = &msg[split + 2..];
        check_text(text)?;
        if sigs.is_empty() || !sigs.ends_with('\n') {
            return Err(Error::BadNote("missing signatures"));
        }
        let mut signatures = Vec::new();
        for line in sigs[..sigs.len() - 1].split('\n') {
            if signatures.len() == MAX_SIGNATURES {
                return Err(Error::BadNote("too many signatures"));
            }
            let rest = line
                .strip_prefix(SIG_PREFIX)
                .ok_or(Error::BadNote("bad signature line"))?;
            let (name, b64) = rest
                .split_once(' ')
                .ok_or(Error::BadNote("bad signature line"))?;
            if !valid_name(name) {
                return Err(Error::BadNote("bad signer name"));
            }
            let raw = B64
                .decode(b64)
                .map_err(|_| Error::BadNote("bad signature base64"))?;
            if raw.len() < 5 {
                return Err(Error::BadNote("signature too short"));
            }
            signatures.push(NoteSignature {
                name: name.into(),
                key_hash: u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]),
                sig: raw[4..].to_vec(),
            });
        }
        Ok(Self {
            text: text.into(),
            signatures,
        })
    }

    /// Signs `text` with each signer. Cosigners use `timestamp`.
    pub fn sign(text: &str, signers: &[&Signer], timestamp: Option<u64>) -> Result<Self, Error> {
        check_text(text)?;
        let mut note = Self {
            text: text.into(),
            signatures: Vec::new(),
        };
        for s in signers {
            note.add_signature(s, timestamp)?;
        }
        Ok(note)
    }

    /// Adds one signature.
    pub fn add_signature(&mut self, s: &Signer, timestamp: Option<u64>) -> Result<(), Error> {
        let ts = match s.algorithm() {
            crate::Algorithm::Ed25519 => None,
            crate::Algorithm::Cosignature => timestamp,
        };
        let sig = s.sign(self.text.as_bytes(), ts)?;
        self.signatures.push(NoteSignature {
            name: s.name().into(),
            key_hash: s.key_hash(),
            sig,
        });
        Ok(())
    }

    /// Verifies the signatures by keys in `known`.
    ///
    /// Signatures by unknown keys are kept in [`OpenedNote::unverified`]. Fails if any
    /// signature by a known key is invalid or duplicated, or if none is found.
    pub fn open(&self, known: &[Verifier]) -> Result<OpenedNote, Error> {
        let mut verified: Vec<Verified> = Vec::new();
        let mut unverified = Vec::new();
        for s in &self.signatures {
            let Some(v) = known
                .iter()
                .find(|v| v.name() == s.name && v.key_hash() == s.key_hash)
            else {
                unverified.push(s.clone());
                continue;
            };
            if verified
                .iter()
                .any(|x| x.name == s.name && x.key_hash == s.key_hash)
            {
                return Err(Error::DuplicateSignature {
                    name: s.name.clone(),
                    key_hash: s.key_hash,
                });
            }
            let timestamp =
                v.verify(self.text.as_bytes(), &s.sig)
                    .map_err(|_| Error::InvalidSignature {
                        name: s.name.clone(),
                        key_hash: s.key_hash,
                    })?;
            verified.push(Verified {
                name: s.name.clone(),
                key_hash: s.key_hash,
                timestamp,
            });
        }
        if verified.is_empty() {
            return Err(Error::NoKnownSignature);
        }
        Ok(OpenedNote {
            text: self.text.clone(),
            verified,
            unverified,
        })
    }
}

impl fmt::Display for Note {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)?;
        f.write_str("\n")?;
        for s in &self.signatures {
            f.write_str(&s.line())?;
        }
        Ok(())
    }
}

/// A verified signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    pub name: String,
    pub key_hash: u32,
    /// Cosignature timestamp, if the key is a cosignature key.
    pub timestamp: Option<u64>,
}

/// A note whose known signatures all verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenedNote {
    pub text: String,
    pub verified: Vec<Verified>,
    pub unverified: Vec<NoteSignature>,
}
