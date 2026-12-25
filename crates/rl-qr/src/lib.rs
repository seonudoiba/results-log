//! The QR payload (technical documentation §14): everything a verifier needs to check a document
//! offline, in a few hundred to ~1,400 bytes, as Base45 text prefixed with `RL1:`.
//!
//! The payload is a deterministic CBOR map:
//!
//! | Key | Field | Type |
//! |---|---|---|
//! | 0 | version and flags: `0x01` online, `0x11` offline (fields 7 and 8 present) | uint |
//! | 1 | log id: key hash of the log's checkpoint key | bytes(4) |
//! | 2 | leaf index | uint |
//! | 3 | salt | bytes(16) |
//! | 4 | claims | map |
//! | 5 | entry fields except version, commitment and signature (entry keys 1–5, 7–9) | map |
//! | 6 | issuer signature | bytes(64) |
//! | 7 | inclusion proof: the hashes concatenated | bytes(32·n) |
//! | 8 | checkpoint: `{0: size, 1: root, 2: log signature, 3: cosignatures}`, each cosignature 76 bytes (key hash ‖ timestamp ‖ signature) concatenated | map |
//!
//! The commitment and the leaf hash are not in the payload: the verifier recomputes them, so a
//! payload whose claims were altered no longer matches the issuer's signature or the log. The
//! checkpoint's origin and the signers' names are not in the payload either: they come from the
//! verifier's trust policy, found by the log id and key hashes, and the checkpoint note is
//! rebuilt from them before its signatures are checked.
//!
//! `no_std` + `alloc`; the `render` feature draws QR codes.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(feature = "render")]
extern crate std;

pub mod base45;
#[cfg(feature = "render")]
pub mod render;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use rl_entry::cbor::{self, CborError, FieldError, Fields, Map, Value};
use rl_entry::{Claims, Entry, EntryError, commitment};
use rl_merkle::Hash;
use rl_note::{Algorithm, Checkpoint, CheckpointPolicy, Note, NoteSignature};

pub const PREFIX: &str = "RL1:";
pub const VERSION: u64 = 1;
const OFFLINE: u64 = 0x10;

/// Longest text a QR code holds in alphanumeric mode (version 40, error correction L).
pub const MAX_TEXT: usize = 4296;
pub const MAX_PROOF: usize = 64;
pub const MAX_COSIGNATURES: usize = 16;
const COSIG_LEN: usize = 4 + 8 + 64;

/// A witness cosignature without its witness name (found by key hash in the trust policy).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactCosignature {
    pub key_hash: u32,
    pub timestamp: u64,
    pub sig: [u8; 64],
}

/// A signed checkpoint without its origin and signer names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactCheckpoint {
    pub size: u64,
    pub root: Hash,
    pub log_sig: [u8; 64],
    pub cosignatures: Vec<CompactCosignature>,
}

/// What makes a payload checkable offline: the inclusion proof and the checkpoint it leads to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offline {
    pub proof: Vec<Hash>,
    pub checkpoint: CompactCheckpoint,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payload {
    pub log_id: u32,
    pub index: u64,
    pub salt: [u8; 16],
    pub claims: Claims,
    /// The entry, with its commitment recomputed from `salt` and `claims`.
    pub entry: Entry,
    pub offline: Option<Offline>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QrError {
    NotResultsLog,
    Base45,
    TooLarge,
    Version(u64),
    Cbor(CborError),
    Field(u64, &'static str),
    Entry(EntryError),
    /// The claims and salt do not give the entry's commitment (building a payload).
    CommitmentMismatch,
    /// The checkpoint or proof given to [`Payload::with_proof`] is not usable.
    Checkpoint(String),
}

impl fmt::Display for QrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            QrError::NotResultsLog => write!(f, "not a Results Log code (no {PREFIX} prefix)"),
            QrError::Base45 => f.write_str("damaged code: bad Base45 text"),
            QrError::TooLarge => f.write_str("code is too large"),
            QrError::Version(v) => write!(f, "unsupported payload version {v:#x}"),
            QrError::Cbor(e) => write!(f, "damaged code: {e}"),
            QrError::Field(k, m) => write!(f, "damaged code: field {k}: {m}"),
            QrError::Entry(e) => write!(f, "bad entry: {e}"),
            QrError::CommitmentMismatch => {
                f.write_str("claims and salt do not match the entry's commitment")
            }
            QrError::Checkpoint(m) => write!(f, "checkpoint: {m}"),
        }
    }
}

impl core::error::Error for QrError {}

impl From<CborError> for QrError {
    fn from(e: CborError) -> Self {
        QrError::Cbor(e)
    }
}

impl From<FieldError> for QrError {
    fn from(e: FieldError) -> Self {
        QrError::Field(e.0, e.1)
    }
}

impl From<EntryError> for QrError {
    fn from(e: EntryError) -> Self {
        QrError::Entry(e)
    }
}

/// Entry map keys carried in payload field 5.
const ENTRY_KEYS: [u64; 8] = [1, 2, 3, 4, 5, 7, 8, 9];

fn concat<const N: usize>(items: impl Iterator<Item = [u8; N]>) -> Vec<u8> {
    items.flatten().collect()
}

impl Payload {
    /// A payload for an online check (no proof yet). Fails if `salt` and `claims` do not give
    /// the entry's commitment.
    pub fn new(
        log: &CheckpointPolicy,
        index: u64,
        salt: [u8; 16],
        claims: Claims,
        entry: Entry,
    ) -> Result<Self, QrError> {
        if commitment(&salt, &claims) != entry.body.commitment {
            return Err(QrError::CommitmentMismatch);
        }
        Ok(Self {
            log_id: log.log_key.key_hash(),
            index,
            salt,
            claims,
            entry,
            offline: None,
        })
    }

    /// Adds the inclusion proof and a compact copy of `signed_checkpoint`, keeping the log
    /// signature and `cosignatures` witness cosignatures from `log`'s witnesses. Checks the
    /// checkpoint against `log` and the proof against the checkpoint first, so a payload that
    /// would not verify is never printed.
    pub fn with_proof(
        mut self,
        log: &CheckpointPolicy,
        proof: Vec<Hash>,
        signed_checkpoint: &str,
        cosignatures: usize,
    ) -> Result<Self, QrError> {
        let bad = |m: &str| QrError::Checkpoint(m.to_string());
        if log.log_key.key_hash() != self.log_id {
            return Err(bad("checkpoint is from a different log"));
        }
        let verified = log
            .verify(signed_checkpoint)
            .map_err(|e| QrError::Checkpoint(e.to_string()))?;
        let cp = verified.checkpoint;
        if !cp.extensions.is_empty() {
            return Err(bad("checkpoints with extension lines cannot be compacted"));
        }
        rl_merkle::verify_inclusion(&self.leaf_hash(), self.index, cp.size, &proof, &cp.root)
            .map_err(|e| QrError::Checkpoint(alloc::format!("inclusion proof: {e}")))?;
        if proof.len() > MAX_PROOF || cosignatures > MAX_COSIGNATURES {
            return Err(QrError::TooLarge);
        }
        let note =
            Note::parse(signed_checkpoint).map_err(|e| QrError::Checkpoint(e.to_string()))?;
        let signed_by = |s: &NoteSignature, v: &rl_note::Verifier| {
            s.name == v.name() && s.key_hash == v.key_hash()
        };
        let log_sig = note
            .signatures
            .iter()
            .find(|s| signed_by(s, &log.log_key))
            .and_then(|s| <[u8; 64]>::try_from(&s.sig[..]).ok())
            .ok_or_else(|| bad("no log signature"))?;
        let mut cosigs: Vec<CompactCosignature> = Vec::new();
        for w in &log.witnesses {
            if cosigs.len() == cosignatures {
                break;
            }
            let found = note.signatures.iter().find(|s| {
                signed_by(s, w) && w.algorithm() == Algorithm::Cosignature && s.sig.len() == 72
            });
            // Only keep cosignatures that verified (the policy check above may have needed
            // fewer than are present).
            if let Some(s) = found
                && verified.cosignatures.iter().any(|c| c.0 == w.name())
            {
                cosigs.push(CompactCosignature {
                    key_hash: s.key_hash,
                    timestamp: u64::from_be_bytes(s.sig[..8].try_into().unwrap()),
                    sig: s.sig[8..].try_into().unwrap(),
                });
            }
        }
        if cosigs.len() < cosignatures.min(log.witnesses.len()) {
            return Err(bad("checkpoint has fewer cosignatures than asked for"));
        }
        self.offline = Some(Offline {
            proof,
            checkpoint: CompactCheckpoint {
                size: cp.size,
                root: cp.root,
                log_sig,
                cosignatures: cosigs,
            },
        });
        Ok(self)
    }

    /// The leaf hash of the entry in the log.
    pub fn leaf_hash(&self) -> Hash {
        rl_merkle::leaf_hash(&self.entry.to_bytes())
    }

    /// Rebuilds the signed checkpoint note for checking against `log` (the log with this
    /// payload's log id). Cosignatures whose key hash is not one of `log`'s witnesses are left
    /// out. `None` for online payloads.
    pub fn checkpoint_note(&self, log: &CheckpointPolicy) -> Option<String> {
        let c = &self.offline.as_ref()?.checkpoint;
        let text = Checkpoint::new(&log.origin, c.size, c.root).to_text();
        let mut signatures = alloc::vec![NoteSignature {
            name: log.log_key.name().into(),
            key_hash: self.log_id,
            sig: c.log_sig.to_vec(),
        }];
        for cs in &c.cosignatures {
            if let Some(w) = log.witnesses.iter().find(|w| w.key_hash() == cs.key_hash) {
                let mut sig = cs.timestamp.to_be_bytes().to_vec();
                sig.extend_from_slice(&cs.sig);
                signatures.push(NoteSignature {
                    name: w.name().into(),
                    key_hash: cs.key_hash,
                    sig,
                });
            }
        }
        Some(Note { text, signatures }.to_string())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut m = Map::new();
        let flags = VERSION | if self.offline.is_some() { OFFLINE } else { 0 };
        m.insert(0, Value::Uint(flags));
        m.insert(1, Value::Bytes(self.log_id.to_be_bytes().to_vec()));
        m.insert(2, Value::Uint(self.index));
        m.insert(3, Value::Bytes(self.salt.to_vec()));
        let claims = cbor::decode_map(&self.claims.to_cbor()).expect("claims encode canonically");
        m.insert(4, Value::Map(claims));
        let mut fields =
            cbor::decode_map(&self.entry.to_bytes()).expect("entry encodes canonically");
        fields.retain(|k, _| ENTRY_KEYS.contains(k));
        m.insert(5, Value::Map(fields));
        m.insert(6, Value::Bytes(self.entry.sig.to_vec()));
        if let Some(o) = &self.offline {
            m.insert(7, Value::Bytes(concat(o.proof.iter().copied())));
            let c = &o.checkpoint;
            let mut cm = Map::new();
            cm.insert(0, Value::Uint(c.size));
            cm.insert(1, Value::Bytes(c.root.to_vec()));
            cm.insert(2, Value::Bytes(c.log_sig.to_vec()));
            let mut cs = Vec::with_capacity(c.cosignatures.len() * COSIG_LEN);
            for s in &c.cosignatures {
                cs.extend_from_slice(&s.key_hash.to_be_bytes());
                cs.extend_from_slice(&s.timestamp.to_be_bytes());
                cs.extend_from_slice(&s.sig);
            }
            cm.insert(3, Value::Bytes(cs));
            m.insert(8, Value::Map(cm));
        }
        cbor::encode_map(&m)
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self, QrError> {
        if data.len() > MAX_TEXT {
            return Err(QrError::TooLarge);
        }
        let mut f = Fields(cbor::decode_map(data)?);
        let flags = f.uint(0)?;
        let offline = match flags {
            x if x == VERSION => false,
            x if x == VERSION | OFFLINE => true,
            x => return Err(QrError::Version(x)),
        };
        let log_id = u32::from_be_bytes(f.bytes(1)?);
        let index = f.uint(2)?;
        let salt: [u8; 16] = f.bytes(3)?;
        let claims = match f.0.remove(&4) {
            Some(Value::Map(m)) => Claims::from_cbor(&cbor::encode_map(&m))?,
            _ => return Err(QrError::Field(4, "missing or not a map")),
        };
        let mut entry = match f.0.remove(&5) {
            Some(Value::Map(m)) => m,
            _ => return Err(QrError::Field(5, "missing or not a map")),
        };
        if entry.keys().any(|k| !ENTRY_KEYS.contains(k)) {
            return Err(QrError::Field(5, "unexpected entry field"));
        }
        entry.insert(0, Value::Uint(rl_entry::VERSION));
        entry.insert(6, Value::Bytes(commitment(&salt, &claims).to_vec()));
        let sig: [u8; 64] = f.bytes(6)?;
        entry.insert(10, Value::Bytes(sig.to_vec()));
        let entry = Entry::parse(&cbor::encode_map(&entry))?;
        let offline = if offline {
            let proof = match f.0.remove(&7) {
                Some(Value::Bytes(b)) if b.len() % 32 == 0 && b.len() / 32 <= MAX_PROOF => {
                    b.as_chunks::<32>().0.to_vec()
                }
                _ => return Err(QrError::Field(7, "bad inclusion proof")),
            };
            let mut c = match f.0.remove(&8) {
                Some(Value::Map(m)) => Fields(m),
                _ => return Err(QrError::Field(8, "missing or not a map")),
            };
            let in8 = |e: FieldError| QrError::Field(8, e.1);
            let size = c.uint(0).map_err(in8)?;
            let root = c.bytes(1).map_err(in8)?;
            let log_sig = c.bytes(2).map_err(in8)?;
            let cosignatures = match c.0.remove(&3) {
                Some(Value::Bytes(b))
                    if b.len() % COSIG_LEN == 0 && b.len() / COSIG_LEN <= MAX_COSIGNATURES =>
                {
                    b.as_chunks::<COSIG_LEN>()
                        .0
                        .iter()
                        .map(|r| CompactCosignature {
                            key_hash: u32::from_be_bytes(r[..4].try_into().unwrap()),
                            timestamp: u64::from_be_bytes(r[4..12].try_into().unwrap()),
                            sig: r[12..].try_into().unwrap(),
                        })
                        .collect()
                }
                _ => return Err(QrError::Field(8, "bad cosignatures")),
            };
            c.finish().map_err(in8)?;
            Some(Offline {
                proof,
                checkpoint: CompactCheckpoint {
                    size,
                    root,
                    log_sig,
                    cosignatures,
                },
            })
        } else {
            None
        };
        f.finish()?;
        Ok(Self {
            log_id,
            index,
            salt,
            claims,
            entry,
            offline,
        })
    }

    /// `RL1:` followed by the Base45 payload: the text to put in the QR code.
    pub fn to_text(&self) -> String {
        let mut s = String::from(PREFIX);
        s.push_str(&base45::encode(&self.to_bytes()));
        s
    }

    /// Parses scanned text. Surrounding whitespace is ignored.
    pub fn from_text(text: &str) -> Result<Self, QrError> {
        let text = text.trim();
        if text.len() > MAX_TEXT {
            return Err(QrError::TooLarge);
        }
        let b45 = text.strip_prefix(PREFIX).ok_or(QrError::NotResultsLog)?;
        Self::from_bytes(&base45::decode(b45).ok_or(QrError::Base45)?)
    }
}
