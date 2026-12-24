//! Signer and verifier keys.
//!
//! Verifier key string: `<name>+<hex key hash>+<base64(alg ‖ public key)>`.
//! Signer key string: `PRIVATE+KEY+<name>+<hex key hash>+<base64(alg ‖ seed)>`.
//! Key hash: first 4 bytes (big-endian) of `SHA-256(name ‖ 0x0A ‖ alg ‖ public key)`.

use crate::{Error, valid_name};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

/// Signature algorithm byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Algorithm {
    /// Plain Ed25519 over the note text (signed-note).
    Ed25519 = 0x01,
    /// Timestamped Ed25519 cosignature (tlog-cosignature, `cosignature/v1`).
    Cosignature = 0x04,
}

impl Algorithm {
    fn from_byte(b: u8) -> Result<Self, Error> {
        match b {
            0x01 => Ok(Self::Ed25519),
            0x04 => Ok(Self::Cosignature),
            _ => Err(Error::BadKey("unknown algorithm")),
        }
    }
}

/// Computes a key hash.
pub fn key_hash(name: &str, alg: Algorithm, public: &[u8; 32]) -> u32 {
    let mut h = Sha256::new();
    h.update(name.as_bytes());
    h.update([0x0A, alg as u8]);
    h.update(public);
    let d: [u8; 32] = h.finalize().into();
    u32::from_be_bytes([d[0], d[1], d[2], d[3]])
}

/// The message a cosignature signs.
pub(crate) fn cosigned_message(timestamp: u64, text: &[u8]) -> Vec<u8> {
    let mut m = format!("cosignature/v1\ntime {timestamp}\n").into_bytes();
    m.extend_from_slice(text);
    m
}

/// A public key that verifies note signatures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verifier {
    name: String,
    key_hash: u32,
    alg: Algorithm,
    key: VerifyingKey,
}

impl Verifier {
    /// Builds a verifier from its parts.
    pub fn new(name: &str, alg: Algorithm, key: VerifyingKey) -> Result<Self, Error> {
        if !valid_name(name) {
            return Err(Error::BadKey("invalid name"));
        }
        Ok(Self {
            key_hash: key_hash(name, alg, key.as_bytes()),
            name: name.into(),
            alg,
            key,
        })
    }

    /// Parses a verifier key string.
    pub fn from_vkey(s: &str) -> Result<Self, Error> {
        let mut parts = s.splitn(3, '+');
        let (name, hash, key) = match (parts.next(), parts.next(), parts.next()) {
            (Some(n), Some(h), Some(k)) => (n, h, k),
            _ => return Err(Error::BadKey("expected name+hash+key")),
        };
        if hash.len() != 8 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::BadKey("bad key hash"));
        }
        let hash = u32::from_str_radix(hash, 16).map_err(|_| Error::BadKey("bad key hash"))?;
        let raw = B64.decode(key).map_err(|_| Error::BadKey("bad base64"))?;
        let (alg, pk) = raw.split_first().ok_or(Error::BadKey("empty key"))?;
        let alg = Algorithm::from_byte(*alg)?;
        let pk: &[u8; 32] = pk.try_into().map_err(|_| Error::BadKey("bad key length"))?;
        let key = VerifyingKey::from_bytes(pk).map_err(|_| Error::BadKey("invalid public key"))?;
        let v = Self::new(name, alg, key)?;
        if v.key_hash != hash {
            return Err(Error::BadKey("key hash does not match"));
        }
        Ok(v)
    }

    /// The verifier key string.
    pub fn to_vkey(&self) -> String {
        let mut raw = Vec::with_capacity(33);
        raw.push(self.alg as u8);
        raw.extend_from_slice(self.key.as_bytes());
        format!("{}+{:08x}+{}", self.name, self.key_hash, B64.encode(raw))
    }

    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn key_hash(&self) -> u32 {
        self.key_hash
    }
    pub fn algorithm(&self) -> Algorithm {
        self.alg
    }
    pub fn public_key(&self) -> &VerifyingKey {
        &self.key
    }

    /// Verifies `sig` (the bytes after the key hash) over `text`.
    /// Returns the cosignature timestamp for [`Algorithm::Cosignature`].
    pub fn verify(&self, text: &[u8], sig: &[u8]) -> Result<Option<u64>, BadSignature> {
        match self.alg {
            Algorithm::Ed25519 => {
                let s: &[u8; 64] = sig.try_into().map_err(|_| BadSignature)?;
                self.key
                    .verify_strict(text, &Signature::from_bytes(s))
                    .map(|_| None)
                    .map_err(|_| BadSignature)
            }
            Algorithm::Cosignature => {
                if sig.len() != 72 {
                    return Err(BadSignature);
                }
                let ts = u64::from_be_bytes(sig[..8].try_into().unwrap());
                let s: &[u8; 64] = sig[8..].try_into().unwrap();
                let msg = cosigned_message(ts, text);
                self.key
                    .verify_strict(&msg, &Signature::from_bytes(s))
                    .map(|_| Some(ts))
                    .map_err(|_| BadSignature)
            }
        }
    }
}

/// A signature that does not verify.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadSignature;

impl core::fmt::Display for BadSignature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("signature does not verify")
    }
}

impl core::error::Error for BadSignature {}

/// A private key that signs notes.
#[derive(Clone)]
pub struct Signer {
    name: String,
    key_hash: u32,
    alg: Algorithm,
    key: SigningKey,
}

impl core::fmt::Debug for Signer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Signer")
            .field("name", &self.name)
            .field("key_hash", &format_args!("{:08x}", self.key_hash))
            .field("alg", &self.alg)
            .finish_non_exhaustive()
    }
}

impl Signer {
    /// Builds a signer from a 32-byte Ed25519 seed.
    pub fn from_seed(name: &str, alg: Algorithm, seed: &[u8; 32]) -> Result<Self, Error> {
        if !valid_name(name) {
            return Err(Error::BadKey("invalid name"));
        }
        let key = SigningKey::from_bytes(seed);
        let key_hash = key_hash(name, alg, key.verifying_key().as_bytes());
        Ok(Self {
            name: name.into(),
            key_hash,
            alg,
            key,
        })
    }

    /// Generates a new key from the OS random source.
    #[cfg(feature = "std")]
    pub fn generate(name: &str, alg: Algorithm) -> Result<Self, Error> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|_| Error::Random)?;
        let s = Self::from_seed(name, alg, &seed);
        seed.fill(0);
        s
    }

    /// Parses a signer key string.
    pub fn from_skey(s: &str) -> Result<Self, Error> {
        let rest = s
            .strip_prefix("PRIVATE+KEY+")
            .ok_or(Error::BadKey("missing PRIVATE+KEY+"))?;
        let mut parts = rest.splitn(3, '+');
        let (name, hash, key) = match (parts.next(), parts.next(), parts.next()) {
            (Some(n), Some(h), Some(k)) => (n, h, k),
            _ => return Err(Error::BadKey("expected name+hash+key")),
        };
        if hash.len() != 8 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::BadKey("bad key hash"));
        }
        let hash = u32::from_str_radix(hash, 16).map_err(|_| Error::BadKey("bad key hash"))?;
        let raw = B64.decode(key).map_err(|_| Error::BadKey("bad base64"))?;
        let (alg, seed) = raw.split_first().ok_or(Error::BadKey("empty key"))?;
        let alg = Algorithm::from_byte(*alg)?;
        let seed: &[u8; 32] = seed
            .try_into()
            .map_err(|_| Error::BadKey("bad key length"))?;
        let s = Self::from_seed(name, alg, seed)?;
        if s.key_hash != hash {
            return Err(Error::BadKey("key hash does not match"));
        }
        Ok(s)
    }

    /// The signer key string. Treat it as a secret.
    pub fn to_skey(&self) -> String {
        let mut raw = Vec::with_capacity(33);
        raw.push(self.alg as u8);
        raw.extend_from_slice(&self.key.to_bytes());
        format!(
            "PRIVATE+KEY+{}+{:08x}+{}",
            self.name,
            self.key_hash,
            B64.encode(raw)
        )
    }

    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn key_hash(&self) -> u32 {
        self.key_hash
    }
    pub fn algorithm(&self) -> Algorithm {
        self.alg
    }

    /// The matching verifier.
    pub fn verifier(&self) -> Verifier {
        Verifier {
            name: self.name.clone(),
            key_hash: self.key_hash,
            alg: self.alg,
            key: self.key.verifying_key(),
        }
    }

    /// Signs `text`. For a cosignature key, `timestamp` (Unix seconds) is required.
    pub fn sign(&self, text: &[u8], timestamp: Option<u64>) -> Result<Vec<u8>, Error> {
        match (self.alg, timestamp) {
            (Algorithm::Ed25519, None) => Ok(self.key.sign(text).to_bytes().to_vec()),
            (Algorithm::Cosignature, Some(ts)) => {
                let sig = self.key.sign(&cosigned_message(ts, text));
                let mut out = Vec::with_capacity(72);
                out.extend_from_slice(&ts.to_be_bytes());
                out.extend_from_slice(&sig.to_bytes());
                Ok(out)
            }
            (Algorithm::Ed25519, Some(_)) => {
                Err(Error::BadKey("Ed25519 note keys take no timestamp"))
            }
            (Algorithm::Cosignature, None) => Err(Error::BadKey("cosignature needs a timestamp")),
        }
    }
}
