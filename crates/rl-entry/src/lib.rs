//! Results Log entries (technical documentation §8): claims, commitments, document references,
//! and the signed entry that goes into the log.
//!
//! `no_std` + `alloc`, so the same code runs in the sequencer, the issuer SDK and the verifier.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod cbor;

use alloc::string::String;
use alloc::vec::Vec;
use cbor::{CborError, FieldError, Fields, Map, Value};
use core::fmt;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

/// Largest entry the log accepts.
pub const MAX_ENTRY_SIZE: usize = 1024;
/// Entry format version.
pub const VERSION: u64 = 1;

const COMMITMENT_DOMAIN: &[u8] = b"results-log/v1/commitment";
const ENTRY_DOMAIN: &[u8] = b"results-log/v1/entry";

pub type IssuerId = [u8; 8];
pub type KeyId = [u8; 4];

/// Key id: first 4 bytes of SHA-256 of the Ed25519 public key.
pub fn key_id(public: &[u8; 32]) -> KeyId {
    Sha256::digest(public)[..4].try_into().unwrap()
}

/// Verifies an Ed25519 signature strictly (rejects malleable and small-order encodings).
pub fn verify_strict(public: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    match VerifyingKey::from_bytes(public) {
        Ok(k) => k.verify_strict(msg, &Signature::from_bytes(sig)).is_ok(),
        Err(_) => false,
    }
}

/// Signs with an Ed25519 key given by its 32-byte seed.
pub fn sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    SigningKey::from_bytes(seed).sign(msg).to_bytes()
}

/// Public key for a 32-byte seed.
pub fn public_key(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// `domain ‖ 0x00 ‖ body`: the message an issuer or authority signs.
pub fn signed_message(domain: &[u8], body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(domain.len() + 1 + body.len());
    m.extend_from_slice(domain);
    m.push(0);
    m.extend_from_slice(body);
    m
}

// ---------------------------------------------------------------------------------------------
// Claims and commitment

/// A claim value. Decimals and dates are text (`"3.85"`, `"2026-07-14"`) so they encode exactly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Claim {
    Text(String),
    Uint(u64),
    Bytes(Vec<u8>),
}

/// The claims of a document: integer field keys from the schema to values.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Claims(Map);

impl Claims {
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets a field. Text is NFC-normalized so visually identical input gives identical claims.
    pub fn set(&mut self, key: u64, value: Claim) -> &mut Self {
        let v = match value {
            Claim::Text(s) => Value::Text(s.nfc().collect()),
            Claim::Uint(n) => Value::Uint(n),
            Claim::Bytes(b) => Value::Bytes(b),
        };
        self.0.insert(key, v);
        self
    }

    pub fn get(&self, key: u64) -> Option<Claim> {
        self.0.get(&key).and_then(|v| match v {
            Value::Text(s) => Some(Claim::Text(s.clone())),
            Value::Uint(n) => Some(Claim::Uint(*n)),
            Value::Bytes(b) => Some(Claim::Bytes(b.clone())),
            Value::Map(_) => None,
        })
    }

    pub fn iter(&self) -> impl Iterator<Item = (u64, Claim)> + '_ {
        self.0.keys().filter_map(|&k| self.get(k).map(|c| (k, c)))
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        cbor::encode_map(&self.0)
    }

    /// Decodes claims, rejecting non-canonical CBOR, nested maps and non-NFC text.
    pub fn from_cbor(data: &[u8]) -> Result<Self, EntryError> {
        let m = cbor::decode_map(data)?;
        for (&k, v) in &m {
            match v {
                Value::Map(_) => return Err(EntryError::Field(FieldError(k, "nested map"))),
                Value::Text(s) if !unicode_normalization::is_nfc(s) => {
                    return Err(EntryError::Field(FieldError(k, "text not NFC")));
                }
                _ => {}
            }
        }
        Ok(Self(m))
    }
}

/// `SHA-256("results-log/v1/commitment" ‖ 0x00 ‖ salt ‖ canonical_cbor(claims))`.
pub fn commitment(salt: &[u8; 16], claims: &Claims) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(COMMITMENT_DOMAIN);
    h.update([0u8]);
    h.update(salt);
    h.update(claims.to_cbor());
    h.finalize().into()
}

/// `HMAC-SHA-256(issuer_ref_key, doc_number)[0..16]`: lets an issuer find its entries by
/// document number without publishing the number.
pub fn doc_ref(issuer_ref_key: &[u8], doc_number: &str) -> [u8; 16] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(issuer_ref_key)
        .expect("HMAC takes any key length");
    mac.update(doc_number.nfc().collect::<String>().as_bytes());
    mac.finalize().into_bytes()[..16].try_into().unwrap()
}

// ---------------------------------------------------------------------------------------------
// Entry

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    Document = 1,
    Correction = 2,
    /// Withdrawal: supersedes a document without replacing it. Commitment is all zeros.
    Revocation = 3,
}

impl Kind {
    pub fn from_u64(n: u64) -> Option<Self> {
        match n {
            1 => Some(Kind::Document),
            2 => Some(Kind::Correction),
            3 => Some(Kind::Revocation),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reason {
    Typo = 1,
    Regrade = 2,
    Withdrawn = 3,
    Fraud = 4,
    Other = 5,
}

impl Reason {
    pub fn from_u64(n: u64) -> Option<Self> {
        match n {
            1 => Some(Reason::Typo),
            2 => Some(Reason::Regrade),
            3 => Some(Reason::Withdrawn),
            4 => Some(Reason::Fraud),
            5 => Some(Reason::Other),
            _ => None,
        }
    }
}

/// An entry's fields, before signing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryBody {
    pub kind: Kind,
    pub issuer: IssuerId,
    pub key: KeyId,
    pub doc_type: u64,
    pub issued_at: u64,
    pub commitment: [u8; 32],
    pub doc_ref: [u8; 16],
    pub supersedes: Option<u64>,
    pub reason: Option<Reason>,
}

/// A signed entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub body: EntryBody,
    pub sig: [u8; 64],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryError {
    Cbor(CborError),
    Field(FieldError),
    TooLarge(usize),
    Version(u64),
    /// Field combination not allowed for the kind (e.g. a document with `supersedes`).
    Shape(&'static str),
    BadSignature,
}

impl fmt::Display for EntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EntryError::Cbor(e) => write!(f, "{e}"),
            EntryError::Field(e) => write!(f, "{e}"),
            EntryError::TooLarge(n) => write!(f, "entry is {n} bytes; limit {MAX_ENTRY_SIZE}"),
            EntryError::Version(v) => write!(f, "unknown entry version {v}"),
            EntryError::Shape(m) => f.write_str(m),
            EntryError::BadSignature => f.write_str("issuer signature does not verify"),
        }
    }
}

impl core::error::Error for EntryError {}

impl From<CborError> for EntryError {
    fn from(e: CborError) -> Self {
        EntryError::Cbor(e)
    }
}
impl From<FieldError> for EntryError {
    fn from(e: FieldError) -> Self {
        EntryError::Field(e)
    }
}

impl EntryBody {
    fn check_shape(&self) -> Result<(), EntryError> {
        let zero = self.commitment == [0u8; 32];
        match self.kind {
            Kind::Document => {
                if self.supersedes.is_some() || self.reason.is_some() {
                    return Err(EntryError::Shape(
                        "a document entry has no supersedes or reason",
                    ));
                }
                if zero {
                    return Err(EntryError::Shape("a document entry needs a commitment"));
                }
            }
            Kind::Correction => {
                if self.supersedes.is_none() {
                    return Err(EntryError::Shape("a correction needs supersedes"));
                }
                if !matches!(
                    self.reason,
                    Some(Reason::Typo | Reason::Regrade | Reason::Other)
                ) {
                    return Err(EntryError::Shape(
                        "a correction's reason must be typo, regrade or other",
                    ));
                }
                if zero {
                    return Err(EntryError::Shape("a correction needs a commitment"));
                }
            }
            Kind::Revocation => {
                if self.supersedes.is_none() {
                    return Err(EntryError::Shape("a revocation needs supersedes"));
                }
                if !matches!(
                    self.reason,
                    Some(Reason::Withdrawn | Reason::Fraud | Reason::Other)
                ) {
                    return Err(EntryError::Shape(
                        "a revocation's reason must be withdrawn, fraud or other",
                    ));
                }
                if !zero {
                    return Err(EntryError::Shape(
                        "a revocation's commitment must be all zeros",
                    ));
                }
            }
        }
        Ok(())
    }

    fn to_map(&self) -> Map {
        let mut m = Map::new();
        m.insert(0, Value::Uint(VERSION));
        m.insert(1, Value::Uint(self.kind as u64));
        m.insert(2, Value::Bytes(self.issuer.to_vec()));
        m.insert(3, Value::Bytes(self.key.to_vec()));
        m.insert(4, Value::Uint(self.doc_type));
        m.insert(5, Value::Uint(self.issued_at));
        m.insert(6, Value::Bytes(self.commitment.to_vec()));
        m.insert(7, Value::Bytes(self.doc_ref.to_vec()));
        if let Some(s) = self.supersedes {
            m.insert(8, Value::Uint(s));
        }
        if let Some(r) = self.reason {
            m.insert(9, Value::Uint(r as u64));
        }
        m
    }

    /// The bytes the issuer signs.
    pub fn signed_message(&self) -> Vec<u8> {
        signed_message(ENTRY_DOMAIN, &cbor::encode_map(&self.to_map()))
    }

    /// Signs with the issuer key's 32-byte seed. Fails if the fields do not fit the kind or the
    /// seed does not match `key`.
    pub fn sign(self, seed: &[u8; 32]) -> Result<Entry, EntryError> {
        self.check_shape()?;
        if key_id(&public_key(seed)) != self.key {
            return Err(EntryError::Shape(
                "signing key does not match the entry's key id",
            ));
        }
        let sig = sign(seed, &self.signed_message());
        Ok(Entry { body: self, sig })
    }
}

impl Entry {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut m = self.body.to_map();
        m.insert(10, Value::Bytes(self.sig.to_vec()));
        cbor::encode_map(&m)
    }

    /// Parses an entry, checking canonical encoding, size, version and the kind's shape. Does
    /// **not** check the signature: use [`Entry::verify`] with the key from the registry.
    pub fn parse(data: &[u8]) -> Result<Self, EntryError> {
        if data.len() > MAX_ENTRY_SIZE {
            return Err(EntryError::TooLarge(data.len()));
        }
        let mut f = Fields(cbor::decode_map(data)?);
        let v = f.uint(0)?;
        if v != VERSION {
            return Err(EntryError::Version(v));
        }
        let kind = Kind::from_u64(f.uint(1)?).ok_or(FieldError(1, "unknown kind"))?;
        let body = EntryBody {
            kind,
            issuer: f.bytes(2)?,
            key: f.bytes(3)?,
            doc_type: f.uint(4)?,
            issued_at: f.uint(5)?,
            commitment: f.bytes(6)?,
            doc_ref: f.bytes(7)?,
            supersedes: f.opt_uint(8)?,
            reason: match f.opt_uint(9)? {
                None => None,
                Some(r) => Some(Reason::from_u64(r).ok_or(FieldError(9, "unknown reason"))?),
            },
        };
        let sig = f.bytes(10)?;
        f.finish()?;
        body.check_shape()?;
        Ok(Entry { body, sig })
    }

    /// Checks the issuer signature against `public`, and that `public` is the entry's key id.
    pub fn verify(&self, public: &[u8; 32]) -> Result<(), EntryError> {
        if key_id(public) != self.body.key
            || !verify_strict(public, &self.body.signed_message(), &self.sig)
        {
            return Err(EntryError::BadSignature);
        }
        Ok(())
    }
}
