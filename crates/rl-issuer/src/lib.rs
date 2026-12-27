//! The issuer SDK (technical documentation §17.4, PRD ISS-1 to ISS-9).
//!
//! ```no_run
//! # async fn run() -> Result<(), rl_issuer::IssueError> {
//! use rl_issuer::{Action, Issuer};
//! let issuer = Issuer::load("issuer.toml".as_ref())?;
//! let mut claims = issuer.claims(3)?;                  // doc_type 3 = transcript.v1
//! claims.set("holder_name", "Toluwalope Adebayo")?
//!     .set("programme", "BSc Computer Science")?
//!     .set("cgpa", "4.62")?
//!     .set("date_awarded", "2027-07-14")?
//!     .set("doc_number", "TR/2027/0042")?;
//! let issued = issuer.issue(claims, Action::Issue).await?;  // salt, commit, sign, submit, wait
//! let png = issued.png(true, 1200)?;                   // offline code; or .svg(), .text()
//! # Ok(()) }
//! ```
//!
//! Everything submitted is recorded in the local [`ledger`] first, which the [`monitor`] uses
//! to tell the issuer's own entries from entries made with a stolen key.

#![forbid(unsafe_code)]

pub mod batch;
pub mod client;
pub mod config;
pub mod ledger;
pub mod monitor;
pub mod serve;

use client::{Bundle, ClientError, LogClient};
use config::{Config, QrSection};
use ledger::{Ledger, Record, Status};
use rl_entry::{
    Claim, Claims, Entry, EntryBody, Kind, Reason, commitment, doc_ref, key_id, public_key,
};
use rl_merkle::{Hash, leaf_hash};
use rl_note::CheckpointPolicy;
use rl_note::policy::TrustPolicy;
use rl_qr::Payload;
use rl_verify::schema::Schema;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub use rl_pdf::Stamp;

pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

pub fn system_clock() -> Clock {
    Arc::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    })
}

#[derive(Debug)]
pub enum IssueError {
    Config(String),
    /// Claims do not fit the schema.
    Claims(String),
    /// The log refused the entry (recorded as rejected in the ledger).
    Rejected(String),
    /// The entry was recorded and sent but its outcome is not known yet; run `recover` later.
    /// The ledger keeps it, so it is never mistaken for an entry made with a stolen key.
    Pending(String),
    /// The log answered with a proof or checkpoint that does not verify. Stop and investigate.
    BadLogResponse(String),
    Ledger(String),
    Output(String),
}

impl std::fmt::Display for IssueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IssueError::Config(m) => write!(f, "configuration: {m}"),
            IssueError::Claims(m) => write!(f, "claims: {m}"),
            IssueError::Rejected(m) => write!(f, "rejected by the log: {m}"),
            IssueError::Pending(m) => write!(
                f,
                "submitted, outcome not known yet ({m}); run `rl-issuer recover` later"
            ),
            IssueError::BadLogResponse(m) => write!(f, "THE LOG'S RESPONSE DOES NOT VERIFY: {m}"),
            IssueError::Ledger(m) => write!(f, "ledger: {m}"),
            IssueError::Output(m) => write!(f, "output: {m}"),
        }
    }
}

impl std::error::Error for IssueError {}

impl From<rusqlite::Error> for IssueError {
    fn from(e: rusqlite::Error) -> Self {
        IssueError::Ledger(e.to_string())
    }
}

/// A schema file, as registered: its bytes' hash must be the one in the registry.
#[derive(Clone, Debug)]
pub struct LoadedSchema {
    pub schema: Schema,
    pub sha256: [u8; 32],
    pub text: String,
}

impl LoadedSchema {
    pub fn parse(text: &str) -> Result<Self, String> {
        let schema: Schema = serde_json::from_str(text).map_err(|e| e.to_string())?;
        Ok(Self {
            schema,
            sha256: Sha256::digest(text.as_bytes()).into(),
            text: text.to_string(),
        })
    }
}

/// Claims being built for one document type, checked against its schema.
#[derive(Clone, Debug)]
pub struct ClaimsBuilder {
    schema: Schema,
    claims: Claims,
    doc_number: Option<String>,
}

fn is_decimal(s: &str) -> bool {
    let s = s.strip_prefix('-').unwrap_or(s);
    let (int, frac) = s.split_once('.').unwrap_or((s, "1"));
    !int.is_empty()
        && !frac.is_empty()
        && int.bytes().all(|b| b.is_ascii_digit())
        && frac.bytes().all(|b| b.is_ascii_digit())
}

fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let num = |r: std::ops::Range<usize>| s.get(r).and_then(|x| x.parse::<u32>().ok());
    let (Some(y), Some(m), Some(d)) = (num(0..4), num(5..7), num(8..10)) else {
        return false;
    };
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    (1..=12).contains(&m) && d >= 1 && d <= days[m as usize - 1]
}

impl ClaimsBuilder {
    pub fn new(schema: Schema) -> Self {
        Self {
            schema,
            claims: Claims::new(),
            doc_number: None,
        }
    }

    pub fn schema(&self) -> &Schema {
        &self.schema
    }

    /// Sets a field by its schema name, parsing `value` by the field's type (`text`,
    /// `decimal` as written, `date` as YYYY-MM-DD, `uint`, `bytes32` as 64 hex digits).
    pub fn set(&mut self, name: &str, value: &str) -> Result<&mut Self, IssueError> {
        let f = self
            .schema
            .fields
            .iter()
            .find(|f| f.name == name)
            .ok_or_else(|| {
                IssueError::Claims(format!("{} has no field {name:?}", self.schema.name))
            })?;
        let value = value.trim();
        let bad = |what: &str| IssueError::Claims(format!("{name}: {value:?} is not {what}"));
        let claim = match f.ty.as_str() {
            "text" => {
                if value.is_empty() {
                    return Err(bad("a non-empty text"));
                }
                Claim::Text(value.to_string())
            }
            "decimal" if is_decimal(value) => Claim::Text(value.to_string()),
            "decimal" => return Err(bad("a decimal number like 4.62")),
            "date" if is_date(value) => Claim::Text(value.to_string()),
            "date" => return Err(bad("a date like 2027-07-14")),
            "uint" => Claim::Uint(value.parse().map_err(|_| bad("a whole number"))?),
            "bytes32" => Claim::Bytes(
                hex::decode(value)
                    .ok()
                    .filter(|b| b.len() == 32)
                    .ok_or_else(|| bad("64 hex digits"))?,
            ),
            t => return Err(IssueError::Claims(format!("{name}: unknown type {t:?}"))),
        };
        if name == "doc_number" {
            self.doc_number = Some(value.to_string());
        }
        self.claims.set(f.key, claim);
        Ok(self)
    }

    /// Sets a field by key, without type checks.
    pub fn set_claim(&mut self, key: u64, value: Claim) -> &mut Self {
        self.claims.set(key, value);
        self
    }

    /// The document number for `doc_ref`, when the schema has no `doc_number` field.
    pub fn doc_number(&mut self, n: &str) -> &mut Self {
        self.doc_number = Some(n.trim().to_string());
        self
    }

    pub fn has_field(&self, name: &str) -> bool {
        self.schema.fields.iter().any(|f| f.name == name)
    }

    /// Checks every required field is present.
    pub fn finish(&self) -> Result<(Claims, String), IssueError> {
        let missing: Vec<&str> = self
            .schema
            .fields
            .iter()
            .filter(|f| !f.optional && self.claims.get(f.key).is_none())
            .map(|f| f.name.as_str())
            .collect();
        if !missing.is_empty() {
            return Err(IssueError::Claims(format!(
                "missing {}",
                missing.join(", ")
            )));
        }
        let n = self
            .doc_number
            .clone()
            .filter(|n| !n.is_empty())
            .ok_or_else(|| IssueError::Claims("no document number".into()))?;
        Ok((self.claims.clone(), n))
    }

    /// Rows of (label, value) in display order, for a printed document.
    pub fn rows(&self) -> Vec<(String, String)> {
        self.schema
            .order()
            .into_iter()
            .filter_map(|k| {
                let f = self.schema.field(k)?;
                if f.ty == "bytes32" {
                    return None;
                }
                let v = match self.claims.get(k)? {
                    Claim::Text(s) => s,
                    Claim::Uint(n) => n.to_string(),
                    Claim::Bytes(b) => hex::encode(b),
                };
                Some((rl_verify::schema::label(&f.name), v))
            })
            .collect()
    }
}

/// What an entry does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Issue,
    /// A corrected document replacing the one at `supersedes`.
    Correct {
        supersedes: u64,
        reason: Reason,
    },
    /// Withdraws the document at `supersedes`.
    Withdraw {
        supersedes: u64,
        reason: Reason,
    },
}

/// Pieces to build an [`Issuer`] from (for embedding the SDK; [`Issuer::load`] reads them from
/// `issuer.toml`).
pub struct Parts {
    pub issuer_id: [u8; 8],
    pub signing_seed: [u8; 32],
    pub ref_key: Vec<u8>,
    pub log: CheckpointPolicy,
    pub client: LogClient,
    pub ledger: Ledger,
    pub schemas: Vec<LoadedSchema>,
    pub qr: QrSection,
    pub clock: Clock,
}

pub struct Issuer {
    id: [u8; 8],
    seed: [u8; 32],
    pub public_key: [u8; 32],
    ref_key: Vec<u8>,
    policy: CheckpointPolicy,
    client: LogClient,
    ledger: Mutex<Ledger>,
    schemas: BTreeMap<u64, LoadedSchema>,
    qr: QrSection,
    clock: Clock,
}

/// A logged document: everything needed to print it and to prove it.
#[derive(Clone, Debug)]
pub struct Issued {
    pub index: u64,
    pub leaf_hash: Hash,
    pub salt: [u8; 16],
    pub claims: Claims,
    pub entry: Entry,
    pub bundle: Bundle,
    policy: CheckpointPolicy,
    cosignatures: usize,
    caption: String,
}

impl Issued {
    /// The QR payload; `offline` adds the inclusion proof and cosigned checkpoint.
    pub fn payload(&self, offline: bool) -> Result<Payload, IssueError> {
        let p = Payload::new(
            &self.policy,
            self.index,
            self.salt,
            self.claims.clone(),
            self.entry.clone(),
        )
        .map_err(|e| IssueError::Output(e.to_string()))?;
        if !offline {
            return Ok(p);
        }
        p.with_proof(
            &self.policy,
            self.bundle.inclusion_proof.clone(),
            &self.bundle.checkpoint,
            self.cosignatures,
        )
        .map_err(|e| IssueError::Output(e.to_string()))
    }

    pub fn text(&self, offline: bool) -> Result<String, IssueError> {
        Ok(self.payload(offline)?.to_text())
    }

    pub fn svg(&self, offline: bool, size_mm: f32) -> Result<String, IssueError> {
        rl_qr::render::svg(&self.text(offline)?, size_mm).map_err(IssueError::Output)
    }

    /// A PNG at least `min_px` pixels wide (whole pixels per module, 4-module quiet zone).
    pub fn png(&self, offline: bool, min_px: u32) -> Result<Vec<u8>, IssueError> {
        png(&self.text(offline)?, min_px)
    }

    /// Stamps the offline code into `original` (whose SHA-256 should be in the claims as
    /// `pdf_sha256`, if the schema has that field).
    pub fn pdf(&self, original: &[u8], stamp: Option<Stamp>) -> Result<Vec<u8>, IssueError> {
        let stamp = stamp.unwrap_or_else(|| Stamp::default_for_simple(&self.caption));
        rl_pdf::embed(original, &self.payload(true)?.to_bytes(), &stamp)
            .map_err(|e| IssueError::Output(e.to_string()))
    }
}

/// Draws `text` as a QR code PNG.
pub fn png(text: &str, min_px: u32) -> Result<Vec<u8>, IssueError> {
    let m = rl_qr::render::matrix(text).map_err(IssueError::Output)?;
    let side = m.width as u32 + 8;
    let scale = min_px.div_ceil(side).max(1);
    let (px_side, px) = rl_qr::render::greyscale(&m, scale as usize);
    let img = image::GrayImage::from_raw(px_side as u32, px_side as u32, px)
        .ok_or_else(|| IssueError::Output("bad image size".into()))?;
    let mut out = std::io::Cursor::new(Vec::new());
    img.write_to(&mut out, image::ImageFormat::Png)
        .map_err(|e| IssueError::Output(e.to_string()))?;
    Ok(out.into_inner())
}

/// A new issuer's secrets, generated on its own machine (PRD ISS-3).
pub struct NewKeys {
    pub signing_seed: [u8; 32],
    pub ref_key: [u8; 32],
    /// The only part sent to the registration authority.
    pub public_key: [u8; 32],
}

/// Generates a signing key and a document reference key from the OS random source.
pub fn generate_keys() -> Result<NewKeys, String> {
    let mut signing_seed = [0u8; 32];
    let mut ref_key = [0u8; 32];
    getrandom::fill(&mut signing_seed).map_err(|e| e.to_string())?;
    getrandom::fill(&mut ref_key).map_err(|e| e.to_string())?;
    Ok(NewKeys {
        public_key: public_key(&signing_seed),
        signing_seed,
        ref_key,
    })
}

impl Issuer {
    pub fn new(p: Parts) -> Self {
        Self {
            id: p.issuer_id,
            public_key: public_key(&p.signing_seed),
            seed: p.signing_seed,
            ref_key: p.ref_key,
            policy: p.log,
            client: p.client,
            ledger: Mutex::new(p.ledger),
            schemas: p
                .schemas
                .into_iter()
                .map(|s| (s.schema.doc_type, s))
                .collect(),
            qr: p.qr,
            clock: p.clock,
        }
    }

    pub fn load(path: &std::path::Path) -> Result<Self, IssueError> {
        let c = Config::load(path).map_err(IssueError::Config)?;
        Self::from_config(&c)
    }

    pub fn from_config(c: &Config) -> Result<Self, IssueError> {
        let cfg = IssueError::Config;
        let trust_path = c.path(&c.log.trust);
        let trust = TrustPolicy::from_toml(
            &std::fs::read_to_string(&trust_path)
                .map_err(|e| cfg(format!("{}: {e}", trust_path.display())))?,
        )
        .map_err(cfg)?;
        let log = trust
            .log(&c.log.origin)
            .ok_or_else(|| cfg(format!("trust policy has no log {:?}", c.log.origin)))?
            .clone();
        let mut schemas = Vec::new();
        for s in &c.schemas {
            let p = c.path(s);
            let text =
                std::fs::read_to_string(&p).map_err(|e| cfg(format!("{}: {e}", p.display())))?;
            schemas.push(
                LoadedSchema::parse(&text).map_err(|e| cfg(format!("{}: {e}", p.display())))?,
            );
        }
        let client = LogClient::new(
            &c.log.api,
            &c.secret(&c.log.token).map_err(cfg)?,
            Duration::from_millis(c.log.timeout_ms),
        )
        .map_err(cfg)?;
        let ledger_path = c.path(&c.issuer.ledger);
        let ledger = Ledger::open(&ledger_path)
            .map_err(|e| cfg(format!("{}: {e}", ledger_path.display())))?;
        Ok(Self::new(Parts {
            issuer_id: c.issuer_id().map_err(cfg)?,
            signing_seed: c.key32(&c.issuer.signing_key).map_err(cfg)?,
            ref_key: c.key32(&c.issuer.ref_key).map_err(cfg)?.to_vec(),
            log,
            client,
            ledger,
            schemas,
            qr: c.qr.clone(),
            clock: system_clock(),
        }))
    }

    pub fn id(&self) -> [u8; 8] {
        self.id
    }

    pub fn key_id(&self) -> [u8; 4] {
        key_id(&self.public_key)
    }

    pub fn log_policy(&self) -> &CheckpointPolicy {
        &self.policy
    }

    pub fn now(&self) -> u64 {
        (self.clock)()
    }

    pub fn schemas(&self) -> impl Iterator<Item = &LoadedSchema> {
        self.schemas.values()
    }

    pub fn schema(&self, doc_type: u64) -> Result<&LoadedSchema, IssueError> {
        self.schemas.get(&doc_type).ok_or_else(|| {
            IssueError::Claims(format!("no schema configured for document type {doc_type}"))
        })
    }

    /// Starts claims for a document type.
    pub fn claims(&self, doc_type: u64) -> Result<ClaimsBuilder, IssueError> {
        Ok(ClaimsBuilder::new(self.schema(doc_type)?.schema.clone()))
    }

    /// Runs `f` with the ledger.
    pub fn ledger<T>(&self, f: impl FnOnce(&mut Ledger) -> T) -> T {
        f(&mut self.ledger.lock().unwrap())
    }

    pub fn doc_ref(&self, doc_number: &str) -> [u8; 16] {
        doc_ref(&self.ref_key, doc_number)
    }

    /// Issues, corrects or withdraws a document. Waits until the entry is in a cosigned
    /// checkpoint and the log's proof verifies.
    pub async fn issue(&self, claims: ClaimsBuilder, action: Action) -> Result<Issued, IssueError> {
        let (doc_type, claims, doc_number) = match action {
            Action::Withdraw { supersedes, .. } => {
                // A withdrawal carries no claims; it keeps the document's type and number.
                let old = self.own(supersedes)?;
                let e = Entry::parse(&old.entry).map_err(|e| IssueError::Ledger(e.to_string()))?;
                (e.body.doc_type, Claims::new(), old.doc_number)
            }
            _ => {
                let (c, n) = claims.finish()?;
                (claims.schema.doc_type, c, n)
            }
        };
        self.issue_raw(doc_type, claims, &doc_number, action, None)
            .await
    }

    /// Withdraws a document (no claims needed).
    pub async fn withdraw(&self, index: u64, reason: Reason) -> Result<Issued, IssueError> {
        let old = self.own(index)?;
        let e = Entry::parse(&old.entry).map_err(|e| IssueError::Ledger(e.to_string()))?;
        self.issue_raw(
            e.body.doc_type,
            Claims::new(),
            &old.doc_number,
            Action::Withdraw {
                supersedes: index,
                reason,
            },
            None,
        )
        .await
    }

    fn own(&self, index: u64) -> Result<Record, IssueError> {
        let r = self.ledger(|l| l.by_index(index))?.ok_or_else(|| {
            IssueError::Claims(format!("entry {index} is not in this issuer's ledger"))
        })?;
        Ok(r)
    }

    /// Checks `index` is this issuer's logged document and not already corrected or withdrawn
    /// (the log enforces this too; checking first gives a clearer error and no wasted entry).
    fn supersedable(&self, index: u64) -> Result<(), IssueError> {
        let r = self.own(index)?;
        if r.status != Status::Logged {
            return Err(IssueError::Claims(format!("entry {index} is not logged")));
        }
        let target = Entry::parse(&r.entry).map_err(|e| IssueError::Ledger(e.to_string()))?;
        if target.body.kind == Kind::Revocation {
            return Err(IssueError::Claims(format!(
                "entry {index} is a withdrawal and cannot be superseded"
            )));
        }
        for other in self.ledger(|l| l.by_doc_number(&r.doc_number))? {
            if other.status == Status::Rejected {
                continue;
            }
            if Entry::parse(&other.entry).is_ok_and(|e| e.body.supersedes == Some(index)) {
                let by = other
                    .index
                    .map_or("a pending entry".to_string(), |i| format!("entry {i}"));
                return Err(IssueError::Claims(format!(
                    "entry {index} was already superseded by {by}; supersede the newest version instead"
                )));
            }
        }
        Ok(())
    }

    /// Issues with explicit fields. `issued_at` defaults to now (a past date is a historic,
    /// backlog document, shown as "issue date stated by the issuer").
    pub async fn issue_raw(
        &self,
        doc_type: u64,
        claims: Claims,
        doc_number: &str,
        action: Action,
        issued_at: Option<u64>,
    ) -> Result<Issued, IssueError> {
        let (kind, supersedes, reason) = match action {
            Action::Issue => (Kind::Document, None, None),
            Action::Correct { supersedes, reason } => {
                self.supersedable(supersedes)?;
                (Kind::Correction, Some(supersedes), Some(reason))
            }
            Action::Withdraw { supersedes, reason } => {
                self.supersedable(supersedes)?;
                (Kind::Revocation, Some(supersedes), Some(reason))
            }
        };
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt).map_err(|e| IssueError::Output(e.to_string()))?;
        let now = self.now();
        let entry = EntryBody {
            kind,
            issuer: self.id,
            key: self.key_id(),
            doc_type,
            issued_at: issued_at.unwrap_or(now),
            // A withdrawal commits to nothing (§8.3).
            commitment: if kind == Kind::Revocation {
                [0; 32]
            } else {
                commitment(&salt, &claims)
            },
            doc_ref: self.doc_ref(doc_number),
            supersedes,
            reason,
        }
        .sign(&self.seed)
        .map_err(|e| IssueError::Output(e.to_string()))?;
        let bytes = entry.to_bytes();
        let lh = leaf_hash(&bytes);
        self.ledger(|l| l.begin(&lh, &bytes, &salt, &claims.to_cbor(), doc_number, now))?;
        let bundle = self.submit(&lh, &bytes).await?;
        self.finish(lh, salt, claims, entry, bundle)
    }

    async fn submit(&self, lh: &Hash, bytes: &[u8]) -> Result<Bundle, IssueError> {
        match self.client.add_entry(bytes).await {
            Ok(b) => Ok(b),
            Err(ClientError::Rejected(m)) => {
                self.ledger(|l| l.rejected(lh, &m))?;
                Err(IssueError::Rejected(m))
            }
            Err(ClientError::Pending) => {
                // Accepted; poll until it is in a published checkpoint.
                for _ in 0..30 {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    match self.client.lookup(lh).await {
                        Ok(Some(b)) => return Ok(b),
                        Err(ClientError::Rejected(m)) => {
                            self.ledger(|l| l.rejected(lh, &m))?;
                            return Err(IssueError::Rejected(m));
                        }
                        _ => {}
                    }
                }
                Err(IssueError::Pending("not yet in a checkpoint".into()))
            }
            Err(e) => Err(IssueError::Pending(e.to_string())),
        }
    }

    fn finish(
        &self,
        lh: Hash,
        salt: [u8; 16],
        claims: Claims,
        entry: Entry,
        bundle: Bundle,
    ) -> Result<Issued, IssueError> {
        if bundle.leaf_hash != lh {
            return Err(IssueError::BadLogResponse(
                "the log returned another entry's leaf hash".into(),
            ));
        }
        let issued = Issued {
            index: bundle.index,
            leaf_hash: lh,
            salt,
            claims,
            entry,
            bundle,
            policy: self.policy.clone(),
            cosignatures: self.qr.cosignatures,
            caption: self.qr.caption.clone(),
        };
        // The checkpoint must meet the trust policy (log key and witness quorum) and the
        // entry must be in it.
        let bad = |m: String| IssueError::BadLogResponse(m);
        let cp = self
            .policy
            .verify(&issued.bundle.checkpoint)
            .map_err(|e| bad(format!("checkpoint: {e}")))?
            .checkpoint;
        if cp.size != issued.bundle.tree_size {
            return Err(bad("the proof is not for the checkpoint's tree size".into()));
        }
        rl_merkle::verify_inclusion(
            &lh,
            issued.index,
            cp.size,
            &issued.bundle.inclusion_proof,
            &cp.root,
        )
        .map_err(|e| bad(format!("inclusion proof: {e}")))?;
        if issued.entry.body.kind != Kind::Revocation {
            // And the code built from it must be well formed (and fit in a QR code).
            issued.payload(true).map_err(|e| bad(e.to_string()))?;
        }
        self.ledger(|l| l.logged(&lh, issued.index))?;
        Ok(issued)
    }

    /// A logged document from the ledger, with a fresh proof from the log (to reprint a code
    /// against a newer checkpoint).
    pub async fn reprint(&self, index: u64) -> Result<Issued, IssueError> {
        let r = self.own(index)?;
        let entry = Entry::parse(&r.entry).map_err(|e| IssueError::Ledger(e.to_string()))?;
        let claims = Claims::from_cbor(&r.claims).map_err(|e| IssueError::Ledger(e.to_string()))?;
        let bundle = match self.client.lookup(&r.leaf_hash).await {
            Ok(Some(b)) => b,
            Ok(None) => {
                return Err(IssueError::BadLogResponse(format!(
                    "entry {index} is not in the log"
                )));
            }
            Err(e) => return Err(IssueError::Pending(e.to_string())),
        };
        self.finish(r.leaf_hash, r.salt, claims, entry, bundle)
    }

    /// Settles entries left `submitting` by a crash or a network failure: resubmits each (the
    /// log ignores duplicates) and records the outcome. Returns (logged, rejected, still pending).
    pub async fn recover(&self) -> Result<(usize, usize, usize), IssueError> {
        let pending = self.ledger(|l| l.with_status(Status::Submitting))?;
        let (mut ok, mut rejected, mut still) = (0, 0, 0);
        for r in pending {
            match self.client.add_entry(&r.entry).await {
                Ok(b) if b.leaf_hash == r.leaf_hash => {
                    self.ledger(|l| l.logged(&r.leaf_hash, b.index))?;
                    ok += 1;
                }
                Err(ClientError::Rejected(m)) => {
                    self.ledger(|l| l.rejected(&r.leaf_hash, &m))?;
                    rejected += 1;
                }
                _ => still += 1,
            }
        }
        Ok((ok, rejected, still))
    }

    /// Runs the monitor once over this issuer's ledger.
    pub async fn run_monitor<S: rl_storage::Storage>(
        &self,
        m: &monitor::Monitor<S>,
    ) -> Result<monitor::Run, monitor::MonitorError> {
        m.check(&self.ledger).await
    }

    /// Starts the monitor at the log's current size (for a new key).
    pub async fn start_monitor_from_now<S: rl_storage::Storage>(
        &self,
        m: &monitor::Monitor<S>,
    ) -> Result<u64, monitor::MonitorError> {
        m.start_from_now(&self.ledger).await
    }

    /// This issuer's entries for a document number, from the log (§17.1), each with its
    /// ledger record if there is one.
    pub async fn lookup(
        &self,
        doc_number: &str,
    ) -> Result<Vec<(u64, Entry, Option<Record>)>, IssueError> {
        let found = self
            .client
            .entries(&self.doc_ref(doc_number))
            .await
            .map_err(|e| IssueError::Pending(e.to_string()))?;
        let mut out = Vec::new();
        for (i, bytes) in found {
            let e = Entry::parse(&bytes).map_err(|e| IssueError::BadLogResponse(e.to_string()))?;
            let rec = self.ledger(|l| l.by_leaf_hash(&leaf_hash(&bytes)))?;
            out.push((i, e, rec));
        }
        Ok(out)
    }
}
