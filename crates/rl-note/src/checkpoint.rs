//! Checkpoints (C2SP `tlog-checkpoint`) and cosigned-checkpoint policy.
//!
//! ```text
//! <origin>
//! <tree size, decimal>
//! <base64 root hash>
//! [extension lines]
//! ```

use crate::Error;
use crate::key::{Algorithm, Verifier};
use crate::note::Note;
use alloc::string::String;
use alloc::vec::Vec;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use rl_merkle::Hash;

/// A checkpoint body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub origin: String,
    pub size: u64,
    pub root: Hash,
    pub extensions: Vec<String>,
}

impl Checkpoint {
    pub fn new(origin: &str, size: u64, root: Hash) -> Self {
        Self {
            origin: origin.into(),
            size,
            root,
            extensions: Vec::new(),
        }
    }

    /// Parses a checkpoint body (the note text).
    pub fn parse(text: &str) -> Result<Self, Error> {
        let body = text
            .strip_suffix('\n')
            .ok_or(Error::BadCheckpoint("must end with a newline"))?;
        let mut lines = body.split('\n');
        let origin = lines
            .next()
            .filter(|l| !l.is_empty())
            .ok_or(Error::BadCheckpoint("origin"))?;
        let size = lines.next().ok_or(Error::BadCheckpoint("size"))?;
        if size.is_empty()
            || !size.bytes().all(|b| b.is_ascii_digit())
            || (size.len() > 1 && size.starts_with('0'))
        {
            return Err(Error::BadCheckpoint("size"));
        }
        let size: u64 = size.parse().map_err(|_| Error::BadCheckpoint("size"))?;
        let root = lines.next().ok_or(Error::BadCheckpoint("root"))?;
        let root: Hash = B64
            .decode(root)
            .ok()
            .and_then(|r| r.try_into().ok())
            .ok_or(Error::BadCheckpoint("root"))?;
        let mut extensions = Vec::new();
        for l in lines {
            if l.is_empty() {
                return Err(Error::BadCheckpoint("empty extension line"));
            }
            extensions.push(l.into());
        }
        if origin.chars().any(|c| c.is_control()) {
            return Err(Error::BadCheckpoint("origin"));
        }
        Ok(Self {
            origin: origin.into(),
            size,
            root,
            extensions,
        })
    }

    /// The note text.
    pub fn to_text(&self) -> String {
        let mut s = alloc::format!(
            "{}\n{}\n{}\n",
            self.origin,
            self.size,
            B64.encode(self.root)
        );
        for e in &self.extensions {
            s.push_str(e);
            s.push('\n');
        }
        s
    }
}

/// What a verifier needs to trust a checkpoint: the log's key and a quorum of witnesses.
#[derive(Clone, Debug)]
pub struct CheckpointPolicy {
    pub origin: String,
    pub log_key: Verifier,
    pub witnesses: Vec<Verifier>,
    pub witnesses_required: usize,
}

/// A checkpoint that satisfied a [`CheckpointPolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCheckpoint {
    pub checkpoint: Checkpoint,
    /// `(witness name, cosignature timestamp)` for each valid witness cosignature.
    pub cosignatures: Vec<(String, u64)>,
}

impl VerifiedCheckpoint {
    /// Earliest witness timestamp: an upper bound on when entries in this tree were logged.
    pub fn earliest_cosignature(&self) -> Option<u64> {
        self.cosignatures.iter().map(|c| c.1).min()
    }
}

impl CheckpointPolicy {
    /// Verifies a signed checkpoint note: the log signature, origin, and at least
    /// `witnesses_required` valid cosignatures from distinct configured witnesses.
    pub fn verify(&self, signed: &str) -> Result<VerifiedCheckpoint, Error> {
        let note = Note::parse(signed)?;
        let mut known = Vec::with_capacity(self.witnesses.len() + 1);
        known.push(self.log_key.clone());
        known.extend(self.witnesses.iter().cloned());
        let opened = note.open(&known)?;

        let log_signed = opened
            .verified
            .iter()
            .any(|v| v.name == self.log_key.name() && v.key_hash == self.log_key.key_hash());
        if !log_signed {
            return Err(Error::NoKnownSignature);
        }
        let checkpoint = Checkpoint::parse(&opened.text)?;
        if checkpoint.origin != self.origin {
            return Err(Error::WrongOrigin);
        }
        let mut cosignatures: Vec<(String, u64)> = Vec::new();
        for v in &opened.verified {
            let is_witness = self.witnesses.iter().any(|w| {
                w.name() == v.name
                    && w.key_hash() == v.key_hash
                    && w.algorithm() == Algorithm::Cosignature
            });
            if let (true, Some(ts)) = (is_witness, v.timestamp) {
                // Count each witness name once, even if it lists several keys.
                if !cosignatures.iter().any(|c| c.0 == v.name) {
                    cosignatures.push((v.name.clone(), ts));
                }
            }
        }
        if cosignatures.len() < self.witnesses_required {
            return Err(Error::NotEnoughCosignatures {
                required: self.witnesses_required,
                found: cosignatures.len(),
            });
        }
        Ok(VerifiedCheckpoint {
            checkpoint,
            cosignatures,
        })
    }
}
