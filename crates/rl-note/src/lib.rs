//! C2SP `signed-note`, `tlog-checkpoint` and `tlog-cosignature` for Results Log.
//!
//! * [`key`]: signer and verifier keys, in the C2SP key string formats.
//! * [`note`]: parsing, signing and opening signed notes.
//! * [`checkpoint`]: the checkpoint body, and verification of a cosigned checkpoint against a
//!   policy (log key plus a quorum of witnesses).

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod checkpoint;
pub mod key;
pub mod note;
#[cfg(feature = "policy")]
pub mod policy;

pub use checkpoint::{Checkpoint, CheckpointPolicy, VerifiedCheckpoint};
pub use key::{Algorithm, Signer, Verifier};
pub use note::{Note, NoteSignature, OpenedNote, Verified};

use alloc::string::String;
use core::fmt;

/// Errors from this crate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// A key string is malformed.
    BadKey(&'static str),
    /// A note is malformed.
    BadNote(&'static str),
    /// A checkpoint body is malformed.
    BadCheckpoint(&'static str),
    /// A signature from a known key did not verify.
    InvalidSignature { name: String, key_hash: u32 },
    /// No signature from any known key was found.
    NoKnownSignature,
    /// The same key signed twice.
    DuplicateSignature { name: String, key_hash: u32 },
    /// Fewer witness cosignatures than the policy requires.
    NotEnoughCosignatures { required: usize, found: usize },
    /// The checkpoint's origin differs from the policy's.
    WrongOrigin,
    /// The operating system's random source failed.
    Random,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::BadKey(m) => write!(f, "malformed key: {m}"),
            Error::BadNote(m) => write!(f, "malformed note: {m}"),
            Error::BadCheckpoint(m) => write!(f, "malformed checkpoint: {m}"),
            Error::InvalidSignature { name, key_hash } => {
                write!(f, "invalid signature by {name}+{key_hash:08x}")
            }
            Error::NoKnownSignature => f.write_str("no signature by a known key"),
            Error::DuplicateSignature { name, key_hash } => {
                write!(f, "duplicate signature by {name}+{key_hash:08x}")
            }
            Error::NotEnoughCosignatures { required, found } => {
                write!(f, "{found} witness cosignatures, {required} required")
            }
            Error::WrongOrigin => f.write_str("checkpoint origin does not match"),
            Error::Random => f.write_str("random source failed"),
        }
    }
}

impl core::error::Error for Error {}

/// Checks a key or signer name: non-empty, no whitespace, no `+`.
pub(crate) fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && !name
            .chars()
            .any(|c| c.is_whitespace() || c == '+' || c.is_control())
}
