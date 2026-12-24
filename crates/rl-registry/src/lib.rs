//! The issuer registry (technical documentation §12): a second log whose entries register
//! issuers, add and revoke their keys, register document schemas, and suspend issuers.
//!
//! [`Registry`] is the state you get by applying registry entries in log order. The registry
//! sequencer, the document sequencer and every verifier apply the same rules, so they all reach
//! the same state. An entry that breaks a rule changes nothing ([`Registry::apply`] returns an
//! error), which keeps followers deterministic even if a bad entry were ever logged.
//!
//! Every entry is signed by a registration authority key. `issuer.register`, `key.add` and
//! `key.revoke` are also signed by a key of the issuer, so the authority alone cannot give an
//! issuer a key.
//!
//! `no_std` + `alloc`, for use in the verifier.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use rl_entry::cbor::{self, FieldError, Fields, Map, Value};
use rl_entry::{Entry, IssuerId, KeyId, key_id, signed_message, verify_strict};

pub const VERSION: u64 = 1;
const AUTHORITY_DOMAIN: &[u8] = b"results-log/v1/registry";
const ISSUER_DOMAIN: &[u8] = b"results-log/v1/registry-issuer";
/// Largest registry entry accepted.
pub const MAX_REGISTRY_ENTRY_SIZE: usize = 2048;

/// Schema flag: documents of this type may be logged long after issue (historic backlog), so
/// the sequencer does not apply the `issued_at` skew check.
pub const FLAG_HISTORIC: u64 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevokeReason {
    /// Key taken out of use. Takes effect no earlier than the revocation itself.
    Retired = 1,
    /// Key leaked. `effective_from` may be in the past; entries logged since then are flagged.
    Compromised = 2,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Register {
        legal_name: String,
        /// ISO 3166-1 alpha-2.
        country: String,
        domain: String,
        category: u64,
        accreditation: Option<String>,
        key: [u8; 32],
        valid_from: u64,
    },
    Update {
        display_name: Option<String>,
        domain: Option<String>,
        logo_sha256: Option<[u8; 32]>,
    },
    KeyAdd {
        key: [u8; 32],
        valid_from: u64,
    },
    KeyRevoke {
        key: KeyId,
        reason: RevokeReason,
        effective_from: u64,
    },
    SchemaAdd {
        doc_type: u64,
        schema_sha256: [u8; 32],
        url: String,
        flags: u64,
    },
    Suspend {
        reason: String,
    },
    Reinstate {
        reason: String,
    },
}

impl Action {
    fn kind(&self) -> u64 {
        match self {
            Action::Register { .. } => 1,
            Action::Update { .. } => 2,
            Action::KeyAdd { .. } => 3,
            Action::KeyRevoke { .. } => 4,
            Action::SchemaAdd { .. } => 5,
            Action::Suspend { .. } => 6,
            Action::Reinstate { .. } => 7,
        }
    }

    /// Whether this action must also be signed by the issuer.
    pub fn needs_issuer_signature(&self) -> bool {
        matches!(
            self,
            Action::Register { .. } | Action::KeyAdd { .. } | Action::KeyRevoke { .. }
        )
    }
}

/// A registry entry before signing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryBody {
    pub issuer: IssuerId,
    /// When the authority made the change (Unix seconds).
    pub time: u64,
    pub action: Action,
    /// Key id of the authority key that signs.
    pub authority_key: KeyId,
    /// Key id of the issuer key that co-signs, for actions that need it.
    pub issuer_key: Option<KeyId>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryEntry {
    pub body: RegistryBody,
    pub authority_sig: [u8; 64],
    pub issuer_sig: Option<[u8; 64]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryError {
    Cbor(cbor::CborError),
    Field(FieldError),
    TooLarge(usize),
    Version(u64),
    UnknownKind(u64),
    /// The entry breaks a registry rule; the message says which.
    Rule(&'static str),
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegistryError::Cbor(e) => write!(f, "{e}"),
            RegistryError::Field(e) => write!(f, "{e}"),
            RegistryError::TooLarge(n) => write!(
                f,
                "registry entry is {n} bytes; limit {MAX_REGISTRY_ENTRY_SIZE}"
            ),
            RegistryError::Version(v) => write!(f, "unknown registry entry version {v}"),
            RegistryError::UnknownKind(k) => write!(f, "unknown registry entry kind {k}"),
            RegistryError::Rule(m) => f.write_str(m),
        }
    }
}

impl core::error::Error for RegistryError {}

impl From<cbor::CborError> for RegistryError {
    fn from(e: cbor::CborError) -> Self {
        RegistryError::Cbor(e)
    }
}
impl From<FieldError> for RegistryError {
    fn from(e: FieldError) -> Self {
        RegistryError::Field(e)
    }
}

fn rule(m: &'static str) -> RegistryError {
    RegistryError::Rule(m)
}

impl RegistryBody {
    fn to_map(&self) -> Map {
        let mut m = Map::new();
        m.insert(0, Value::Uint(VERSION));
        m.insert(1, Value::Uint(self.action.kind()));
        m.insert(2, Value::Bytes(self.issuer.to_vec()));
        m.insert(3, Value::Uint(self.time));
        let text = |s: &String| Value::Text(s.clone());
        match &self.action {
            Action::Register {
                legal_name,
                country,
                domain,
                category,
                accreditation,
                key,
                valid_from,
            } => {
                m.insert(10, text(legal_name));
                m.insert(11, text(country));
                m.insert(12, text(domain));
                m.insert(13, Value::Uint(*category));
                if let Some(a) = accreditation {
                    m.insert(14, text(a));
                }
                m.insert(15, Value::Bytes(key.to_vec()));
                m.insert(16, Value::Uint(*valid_from));
            }
            Action::Update {
                display_name,
                domain,
                logo_sha256,
            } => {
                if let Some(d) = domain {
                    m.insert(12, text(d));
                }
                if let Some(n) = display_name {
                    m.insert(17, text(n));
                }
                if let Some(l) = logo_sha256 {
                    m.insert(18, Value::Bytes(l.to_vec()));
                }
            }
            Action::KeyAdd { key, valid_from } => {
                m.insert(15, Value::Bytes(key.to_vec()));
                m.insert(16, Value::Uint(*valid_from));
            }
            Action::KeyRevoke {
                key,
                reason,
                effective_from,
            } => {
                m.insert(19, Value::Bytes(key.to_vec()));
                m.insert(21, Value::Uint(*reason as u64));
                m.insert(22, Value::Uint(*effective_from));
            }
            Action::SchemaAdd {
                doc_type,
                schema_sha256,
                url,
                flags,
            } => {
                m.insert(23, Value::Uint(*doc_type));
                m.insert(24, Value::Bytes(schema_sha256.to_vec()));
                m.insert(25, text(url));
                m.insert(26, Value::Uint(*flags));
            }
            Action::Suspend { reason } | Action::Reinstate { reason } => {
                m.insert(27, text(reason));
            }
        }
        m.insert(29, Value::Bytes(self.authority_key.to_vec()));
        if let Some(k) = self.issuer_key {
            m.insert(31, Value::Bytes(k.to_vec()));
        }
        m
    }

    fn body_bytes(&self) -> Vec<u8> {
        cbor::encode_map(&self.to_map())
    }

    /// What the registration authority signs.
    pub fn authority_message(&self) -> Vec<u8> {
        signed_message(AUTHORITY_DOMAIN, &self.body_bytes())
    }

    /// What the issuer signs, for actions that need it.
    pub fn issuer_message(&self) -> Vec<u8> {
        signed_message(ISSUER_DOMAIN, &self.body_bytes())
    }

    fn check_shape(&self) -> Result<(), RegistryError> {
        if self.action.needs_issuer_signature() != self.issuer_key.is_some() {
            return Err(rule(if self.issuer_key.is_some() {
                "this action takes no issuer signature"
            } else {
                "this action needs an issuer signature"
            }));
        }
        if let Action::Register { key, .. } = &self.action
            && self.issuer_key != Some(key_id(key))
        {
            return Err(rule(
                "issuer.register must be signed by the key it registers",
            ));
        }
        Ok(())
    }

    /// Signs with both seeds, for tests and single-operator setups. In production the issuer
    /// signs [`RegistryBody::issuer_message`] on its own machine and the authority uses
    /// [`RegistryEntry::assemble`].
    pub fn sign(
        self,
        authority_seed: &[u8; 32],
        issuer_seed: Option<&[u8; 32]>,
    ) -> Result<RegistryEntry, RegistryError> {
        let issuer_sig = issuer_seed.map(|s| rl_entry::sign(s, &self.issuer_message()));
        let authority_sig = rl_entry::sign(authority_seed, &self.authority_message());
        RegistryEntry::assemble(self, authority_sig, issuer_sig)
    }
}

impl RegistryEntry {
    pub fn assemble(
        body: RegistryBody,
        authority_sig: [u8; 64],
        issuer_sig: Option<[u8; 64]>,
    ) -> Result<Self, RegistryError> {
        body.check_shape()?;
        if body.issuer_key.is_some() != issuer_sig.is_some() {
            return Err(rule("issuer signature present iff an issuer key id is"));
        }
        Ok(Self {
            body,
            authority_sig,
            issuer_sig,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut m = self.body.to_map();
        m.insert(30, Value::Bytes(self.authority_sig.to_vec()));
        if let Some(s) = self.issuer_sig {
            m.insert(32, Value::Bytes(s.to_vec()));
        }
        cbor::encode_map(&m)
    }

    /// Parses a registry entry (canonical CBOR, known version and kind, no unknown fields).
    /// Signatures and rules are checked by [`Registry::apply`].
    pub fn parse(data: &[u8]) -> Result<Self, RegistryError> {
        if data.len() > MAX_REGISTRY_ENTRY_SIZE {
            return Err(RegistryError::TooLarge(data.len()));
        }
        let mut f = Fields(cbor::decode_map(data)?);
        let v = f.uint(0)?;
        if v != VERSION {
            return Err(RegistryError::Version(v));
        }
        let kind = f.uint(1)?;
        let issuer = f.bytes(2)?;
        let time = f.uint(3)?;
        let action = match kind {
            1 => Action::Register {
                legal_name: f.text(10)?,
                country: f.text(11)?,
                domain: f.text(12)?,
                category: f.uint(13)?,
                accreditation: f.opt_text(14)?,
                key: f.bytes(15)?,
                valid_from: f.uint(16)?,
            },
            2 => Action::Update {
                domain: f.opt_text(12)?,
                display_name: f.opt_text(17)?,
                logo_sha256: f.opt_bytes(18)?,
            },
            3 => Action::KeyAdd {
                key: f.bytes(15)?,
                valid_from: f.uint(16)?,
            },
            4 => Action::KeyRevoke {
                key: f.bytes(19)?,
                reason: match f.uint(21)? {
                    1 => RevokeReason::Retired,
                    2 => RevokeReason::Compromised,
                    _ => return Err(FieldError(21, "unknown revocation reason").into()),
                },
                effective_from: f.uint(22)?,
            },
            5 => Action::SchemaAdd {
                doc_type: f.uint(23)?,
                schema_sha256: f.bytes(24)?,
                url: f.text(25)?,
                flags: f.uint(26)?,
            },
            6 => Action::Suspend {
                reason: f.text(27)?,
            },
            7 => Action::Reinstate {
                reason: f.text(27)?,
            },
            k => return Err(RegistryError::UnknownKind(k)),
        };
        let body = RegistryBody {
            issuer,
            time,
            action,
            authority_key: f.bytes(29)?,
            issuer_key: f.opt_bytes(31)?,
        };
        let authority_sig = f.bytes(30)?;
        let issuer_sig = f.opt_bytes(32)?;
        f.finish()?;
        Self::assemble(body, authority_sig, issuer_sig)
    }
}

// ---------------------------------------------------------------------------------------------
// State

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revocation {
    pub reason: RevokeReason,
    /// When the revocation was made (the registry entry's time).
    pub revoked_at: u64,
    pub effective_from: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRecord {
    pub id: KeyId,
    pub public: [u8; 32],
    pub valid_from: u64,
    pub revocation: Option<Revocation>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Schema {
    pub schema_sha256: [u8; 32],
    pub url: String,
    pub flags: u64,
    pub added_at: u64,
}

impl Schema {
    pub fn historic(&self) -> bool {
        self.flags & FLAG_HISTORIC != 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Issuer {
    pub id: IssuerId,
    pub legal_name: String,
    pub display_name: Option<String>,
    pub country: String,
    pub domain: String,
    pub category: u64,
    pub accreditation: Option<String>,
    pub logo_sha256: Option<[u8; 32]>,
    pub registered_at: u64,
    pub keys: Vec<KeyRecord>,
    pub schemas: BTreeMap<u64, Schema>,
    /// Suspension periods `[from, to)`; the last may be open.
    pub suspensions: Vec<(u64, Option<u64>)>,
}

impl Issuer {
    pub fn key(&self, id: &KeyId) -> Option<&KeyRecord> {
        self.keys.iter().find(|k| &k.id == id)
    }

    pub fn suspended_at(&self, t: u64) -> bool {
        self.suspensions
            .iter()
            .any(|&(from, to)| from <= t && to.is_none_or(|to| t < to))
    }

    pub fn currently_suspended(&self) -> bool {
        self.suspensions.last().is_some_and(|s| s.1.is_none())
    }
}

/// Status of an issuer key at a point in time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyStatus {
    UnknownIssuer,
    UnknownKey,
    /// Before the key's `valid_from`.
    NotYetValid,
    Active,
    /// Retired at or before this time.
    Retired,
    /// Reported compromised with `effective_from` at or before this time.
    Compromised {
        revoked_at: u64,
    },
}

/// How a document entry stands against the registry at its log time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DocumentStatus {
    Valid,
    /// Signed with a key later reported compromised from before this entry's log time:
    /// "issued with a key reported compromised".
    KeyCompromised {
        revoked_at: u64,
    },
}

/// Why a document entry is not valid against the registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DocumentProblem {
    UnknownIssuer,
    UnknownKey,
    KeyNotYetValid,
    KeyRetired,
    BadSignature,
    IssuerSuspended,
    UnknownDocType,
}

impl fmt::Display for DocumentProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            DocumentProblem::UnknownIssuer => "issuer is not in the registry",
            DocumentProblem::UnknownKey => "key is not registered for this issuer",
            DocumentProblem::KeyNotYetValid => "key is not yet valid",
            DocumentProblem::KeyRetired => "key was retired",
            DocumentProblem::BadSignature => "issuer signature does not verify",
            DocumentProblem::IssuerSuspended => "issuer is suspended",
            DocumentProblem::UnknownDocType => "document type is not registered for this issuer",
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registry {
    authorities: Vec<[u8; 32]>,
    issuers: BTreeMap<IssuerId, Issuer>,
    last_time: u64,
    applied: u64,
}

impl Registry {
    /// An empty registry trusting these registration authority public keys.
    pub fn new(authorities: Vec<[u8; 32]>) -> Self {
        Self {
            authorities,
            issuers: BTreeMap::new(),
            last_time: 0,
            applied: 0,
        }
    }

    pub fn issuer(&self, id: &IssuerId) -> Option<&Issuer> {
        self.issuers.get(id)
    }

    pub fn issuers(&self) -> impl Iterator<Item = &Issuer> {
        self.issuers.values()
    }

    /// Number of entries applied (valid ones).
    pub fn applied(&self) -> u64 {
        self.applied
    }

    fn authority(&self, id: &KeyId) -> Option<&[u8; 32]> {
        self.authorities.iter().find(|k| &key_id(k) == id)
    }

    /// Status of an issuer's key at time `t`.
    pub fn key_status(&self, issuer: &IssuerId, key: &KeyId, t: u64) -> KeyStatus {
        let Some(i) = self.issuers.get(issuer) else {
            return KeyStatus::UnknownIssuer;
        };
        let Some(k) = i.key(key) else {
            return KeyStatus::UnknownKey;
        };
        key_status(k, t)
    }

    /// Checks a document entry against the registry at log time `t`: signature, key status,
    /// suspension and schema.
    pub fn check_document(&self, e: &Entry, t: u64) -> Result<DocumentStatus, DocumentProblem> {
        let i = self
            .issuers
            .get(&e.body.issuer)
            .ok_or(DocumentProblem::UnknownIssuer)?;
        let k = i.key(&e.body.key).ok_or(DocumentProblem::UnknownKey)?;
        e.verify(&k.public)
            .map_err(|_| DocumentProblem::BadSignature)?;
        if i.suspended_at(t) {
            return Err(DocumentProblem::IssuerSuspended);
        }
        if !i.schemas.contains_key(&e.body.doc_type) {
            return Err(DocumentProblem::UnknownDocType);
        }
        match key_status(k, t) {
            KeyStatus::Active => Ok(DocumentStatus::Valid),
            KeyStatus::Compromised { revoked_at } => {
                Ok(DocumentStatus::KeyCompromised { revoked_at })
            }
            KeyStatus::NotYetValid => Err(DocumentProblem::KeyNotYetValid),
            KeyStatus::Retired => Err(DocumentProblem::KeyRetired),
            KeyStatus::UnknownIssuer => Err(DocumentProblem::UnknownIssuer),
            KeyStatus::UnknownKey => Err(DocumentProblem::UnknownKey),
        }
    }

    /// Applies one registry entry (in log order). On error the registry is unchanged.
    pub fn apply(&mut self, data: &[u8]) -> Result<(), RegistryError> {
        let e = RegistryEntry::parse(data)?;
        let b = &e.body;
        let auth = self
            .authority(&b.authority_key)
            .ok_or(rule("unknown registration authority key"))?;
        if !verify_strict(auth, &b.authority_message(), &e.authority_sig) {
            return Err(rule("authority signature does not verify"));
        }
        if b.time < self.last_time {
            return Err(rule(
                "registry entry time is earlier than the previous entry",
            ));
        }
        let t = b.time;

        // Issuer co-signature: for register, by the new key; for key ops, by an issuer key.
        if let (Some(kid), Some(sig)) = (b.issuer_key, e.issuer_sig) {
            let public = match &b.action {
                Action::Register { key, .. } => *key,
                Action::KeyAdd { .. } => {
                    let i = self.issuers.get(&b.issuer).ok_or(rule("unknown issuer"))?;
                    let k = i
                        .key(&kid)
                        .ok_or(rule("co-signing key is not the issuer's"))?;
                    if key_status(k, t) != KeyStatus::Active {
                        return Err(rule("key.add must be co-signed by a key active now"));
                    }
                    k.public
                }
                Action::KeyRevoke { .. } => {
                    let i = self.issuers.get(&b.issuer).ok_or(rule("unknown issuer"))?;
                    let k = i
                        .key(&kid)
                        .ok_or(rule("co-signing key is not the issuer's"))?;
                    // Any key not already revoked may sign, including the key being revoked:
                    // an issuer whose only key leaked must still be able to revoke it.
                    if k.revocation.is_some() {
                        return Err(rule("key.revoke co-signed by an already revoked key"));
                    }
                    k.public
                }
                _ => unreachable!("check_shape"),
            };
            if !verify_strict(&public, &b.issuer_message(), &sig) {
                return Err(rule("issuer signature does not verify"));
            }
        }

        match &b.action {
            Action::Register {
                legal_name,
                country,
                domain,
                category,
                accreditation,
                key,
                valid_from,
            } => {
                if self.issuers.contains_key(&b.issuer) {
                    return Err(rule("issuer id already registered"));
                }
                if country.len() != 2 || !country.bytes().all(|c| c.is_ascii_uppercase()) {
                    return Err(rule("country must be an ISO 3166-1 alpha-2 code"));
                }
                if *valid_from < t {
                    return Err(rule("a key's valid_from cannot be before the entry"));
                }
                self.issuers.insert(
                    b.issuer,
                    Issuer {
                        id: b.issuer,
                        legal_name: legal_name.clone(),
                        display_name: None,
                        country: country.clone(),
                        domain: domain.clone(),
                        category: *category,
                        accreditation: accreditation.clone(),
                        logo_sha256: None,
                        registered_at: t,
                        keys: alloc::vec![KeyRecord {
                            id: key_id(key),
                            public: *key,
                            valid_from: *valid_from,
                            revocation: None
                        }],
                        schemas: BTreeMap::new(),
                        suspensions: Vec::new(),
                    },
                );
            }
            action => {
                let i = self
                    .issuers
                    .get_mut(&b.issuer)
                    .ok_or(rule("unknown issuer"))?;
                match action {
                    Action::Register { .. } => unreachable!(),
                    Action::Update {
                        display_name,
                        domain,
                        logo_sha256,
                    } => {
                        if display_name.is_none() && domain.is_none() && logo_sha256.is_none() {
                            return Err(rule("issuer.update changes nothing"));
                        }
                        if let Some(n) = display_name {
                            i.display_name = Some(n.clone());
                        }
                        if let Some(d) = domain {
                            i.domain = d.clone();
                        }
                        if let Some(l) = logo_sha256 {
                            i.logo_sha256 = Some(*l);
                        }
                    }
                    Action::KeyAdd { key, valid_from } => {
                        let id = key_id(key);
                        if i.key(&id).is_some() {
                            return Err(rule("key id already registered for this issuer"));
                        }
                        if *valid_from < t {
                            return Err(rule("a key's valid_from cannot be before the entry"));
                        }
                        i.keys.push(KeyRecord {
                            id,
                            public: *key,
                            valid_from: *valid_from,
                            revocation: None,
                        });
                    }
                    Action::KeyRevoke {
                        key,
                        reason,
                        effective_from,
                    } => {
                        let k = i
                            .keys
                            .iter_mut()
                            .find(|k| &k.id == key)
                            .ok_or(rule("unknown key"))?;
                        if k.revocation.is_some() {
                            return Err(rule("key already revoked"));
                        }
                        match reason {
                            RevokeReason::Retired if *effective_from < t => {
                                return Err(rule("a retirement cannot take effect in the past"));
                            }
                            RevokeReason::Compromised if *effective_from > t => {
                                return Err(rule("a compromise cannot take effect in the future"));
                            }
                            _ => {}
                        }
                        k.revocation = Some(Revocation {
                            reason: *reason,
                            revoked_at: t,
                            effective_from: *effective_from,
                        });
                    }
                    Action::SchemaAdd {
                        doc_type,
                        schema_sha256,
                        url,
                        flags,
                    } => {
                        if i.schemas.contains_key(doc_type) {
                            return Err(rule("doc_type already registered for this issuer"));
                        }
                        if flags & !FLAG_HISTORIC != 0 {
                            return Err(rule("unknown schema flags"));
                        }
                        i.schemas.insert(
                            *doc_type,
                            Schema {
                                schema_sha256: *schema_sha256,
                                url: url.clone(),
                                flags: *flags,
                                added_at: t,
                            },
                        );
                    }
                    Action::Suspend { .. } => {
                        if i.currently_suspended() {
                            return Err(rule("issuer already suspended"));
                        }
                        i.suspensions.push((t, None));
                    }
                    Action::Reinstate { .. } => match i.suspensions.last_mut() {
                        Some(s) if s.1.is_none() => s.1 = Some(t),
                        _ => return Err(rule("issuer is not suspended")),
                    },
                }
            }
        }
        self.last_time = t;
        self.applied += 1;
        Ok(())
    }
}

fn key_status(k: &KeyRecord, t: u64) -> KeyStatus {
    if t < k.valid_from {
        return KeyStatus::NotYetValid;
    }
    match &k.revocation {
        Some(r) if t >= r.effective_from => match r.reason {
            RevokeReason::Retired => KeyStatus::Retired,
            RevokeReason::Compromised => KeyStatus::Compromised {
                revoked_at: r.revoked_at,
            },
        },
        _ => KeyStatus::Active,
    }
}
