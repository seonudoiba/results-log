//! The sequencer: the log's single writer.
//!
//! Per batch, in this order (technical documentation §9.3):
//! 1. take pending entries in arrival order and append them to a copy of the edge;
//! 2. write the new tiles and entry bundles to storage;
//! 3. in one SQLite transaction, remove them from the pending pool, record their indices and
//!    the new `(size, root)` (refusing if another root was ever recorded for that size);
//! 4. sign and publish the checkpoint.
//!
//! A crash before step 3 leaves the entries pending; the next batch rewrites the same tiles
//! with the same contents. A crash after step 3 is repaired by republishing the checkpoint.

use crate::db::{BatchOutcome, CommitError, Db, State};
use crate::edge::Edge;
use crate::proofs::{read_entries, with_tiles};
pub use crate::validate::{AcceptAll, BatchCheck, EntryValidator, MetaView};
use crate::witnesses::{WitnessReply, WitnessSpec, Witnesses, verify_cosignature};
use futures::StreamExt;
use rl_merkle::{EMPTY_ROOT, Hash, leaf_hash, tree_hash};
use rl_note::{Checkpoint, Note, Signer, Verifier};
use rl_storage::{CachePolicy, Storage};
use rl_tiles::new_tiles;
use std::collections::HashSet;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, watch};

impl MetaView for Db {
    fn meta(&self, index: u64) -> Option<Vec<u8>> {
        // A database error here fails closed: the validator sees "no such entry".
        Db::meta(self, index).ok().flatten()
    }
}

#[derive(Clone, Debug)]
pub struct SequencerConfig {
    pub origin: String,
    pub batch_interval: Duration,
    pub batch_max: usize,
    pub max_entry_size: usize,
}

impl SequencerConfig {
    pub fn new(origin: &str) -> Self {
        Self {
            origin: origin.into(),
            batch_interval: Duration::from_secs(1),
            batch_max: 4096,
            max_entry_size: 1024,
        }
    }
}

/// The latest published checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Published {
    pub size: u64,
    pub root: Hash,
    pub checkpoint: String,
}

#[derive(Debug)]
pub enum Error {
    /// The entry was rejected.
    Rejected(String),
    Db(rusqlite::Error),
    Storage(std::io::Error),
    Proof(String),
    /// Not enough witnesses cosigned; the checkpoint was not published. Retried next batch.
    Witness(String),
    /// Local and published state disagree, or a second root would be signed for a size.
    /// The sequencer must stop and a human must investigate.
    Fatal(String),
    Shutdown,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Rejected(m) => write!(f, "entry rejected: {m}"),
            Error::Db(e) => write!(f, "database: {e}"),
            Error::Storage(e) => write!(f, "storage: {e}"),
            Error::Proof(e) => write!(f, "proof: {e}"),
            Error::Fatal(m) => write!(f, "FATAL: {m}"),
            Error::Witness(m) => write!(f, "witnesses: {m}"),
            Error::Shutdown => f.write_str("sequencer shut down"),
        }
    }
}

impl std::error::Error for Error {}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::Db(e)
    }
}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Storage(e)
    }
}

/// Outcome of a submission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Submitted {
    /// Already in the log at this index.
    Integrated(u64),
    /// In the pending pool (or already was).
    Pending,
}

struct Inner<S> {
    cfg: SequencerConfig,
    storage: S,
    signer: Signer,
    verifier: Verifier,
    validator: Box<dyn EntryValidator>,
    witnesses: Witnesses,
    db: Mutex<Db>,
    edge: tokio::sync::Mutex<Edge>,
    published: watch::Sender<Published>,
    wake: Notify,
}

/// A handle to the sequencer. Cheap to clone.
pub struct Sequencer<S> {
    inner: Arc<Inner<S>>,
}

impl<S> Clone for Sequencer<S> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl<S: Storage> Sequencer<S> {
    /// Opens the sequencer, checking local state against storage and repairing an
    /// unpublished checkpoint. Refuses to start if they disagree.
    pub async fn open(
        cfg: SequencerConfig,
        db: Db,
        storage: S,
        signer: Signer,
        validator: Box<dyn EntryValidator>,
    ) -> Result<Self, Error> {
        Self::open_with_witnesses(cfg, db, storage, signer, validator, Witnesses::none()).await
    }

    /// Like [`Sequencer::open`], publishing only checkpoints cosigned by enough `witnesses`.
    pub async fn open_with_witnesses(
        cfg: SequencerConfig,
        db: Db,
        storage: S,
        signer: Signer,
        validator: Box<dyn EntryValidator>,
        witnesses: Witnesses,
    ) -> Result<Self, Error> {
        witnesses.validate().map_err(Error::Fatal)?;
        if signer.name() != cfg.origin {
            return Err(Error::Fatal(format!(
                "signing key is for {:?}, log origin is {:?}",
                signer.name(),
                cfg.origin
            )));
        }
        db.init_state(&EMPTY_ROOT)?;
        let state = db.state()?.expect("state row exists");
        let edge = Edge::load(&storage, state.size).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::InvalidData {
                Error::Fatal(format!("tiles in storage are inconsistent: {e}"))
            } else {
                Error::Storage(e)
            }
        })?;
        let root = tree_hash(&edge, state.size).map_err(|e| Error::Fatal(e.to_string()))?;
        if root != state.root {
            return Err(Error::Fatal(format!(
                "tiles in storage give a different root at size {} than the database",
                state.size
            )));
        }
        if validator.needs_replay() && state.size > 0 {
            let entries = read_entries(&storage, 0, state.size, state.size)
                .await
                .map_err(|e| Error::Fatal(format!("replaying the log for the validator: {e}")))?;
            for (i, e) in entries.iter().enumerate() {
                validator.committed(i as u64, e);
            }
        }
        let verifier = signer.verifier();
        let remote_raw = storage.get("checkpoint").await?;
        let remote = match &remote_raw {
            Some(b) => Some(read_own_checkpoint(b, &verifier, &cfg.origin)?),
            None => None,
        };
        match &remote {
            Some(c) if c.size > state.size => {
                return Err(Error::Fatal(format!(
                    "published checkpoint (size {}) is ahead of the database (size {}); wrong database?",
                    c.size, state.size
                )));
            }
            Some(c) if c.size == state.size && c.root != state.root => {
                return Err(Error::Fatal(format!(
                    "published root at size {} differs from database",
                    c.size
                )));
            }
            Some(c) if c.size < state.size => {
                // Crash after commit, before publish. The published tree must be a prefix.
                let r = with_tiles(&storage, c.size, |rd| tree_hash(rd, c.size))
                    .await
                    .map_err(Error::Proof)?;
                if r != c.root {
                    return Err(Error::Fatal(format!(
                        "published checkpoint at size {} is not a prefix of the log",
                        c.size
                    )));
                }
                if db.signed_root(c.size)?.is_some_and(|r| r != c.root) {
                    return Err(Error::Fatal(format!(
                        "published root at size {} was never recorded",
                        c.size
                    )));
                }
            }
            _ => {}
        }
        let initial = Published {
            size: remote.as_ref().map_or(0, |c| c.size),
            root: remote.as_ref().map_or(EMPTY_ROOT, |c| c.root),
            checkpoint: remote_raw
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default(),
        };
        let (published, _) = watch::channel(initial);
        let seq = Self {
            inner: Arc::new(Inner {
                cfg,
                storage,
                signer,
                verifier,
                validator,
                witnesses,
                db: Mutex::new(db),
                edge: tokio::sync::Mutex::new(edge),
                published,
                wake: Notify::new(),
            }),
        };
        // Publish (or republish) the checkpoint for the current state. If the witnesses are
        // unreachable, start anyway: the batch loop retries.
        match seq.publish(&state).await {
            Ok(()) => {}
            Err(Error::Witness(e)) => tracing::warn!(error = %e, "could not publish at startup"),
            Err(e) => return Err(e),
        }
        Ok(seq)
    }

    pub fn origin(&self) -> &str {
        &self.inner.cfg.origin
    }

    pub fn verifier(&self) -> &Verifier {
        &self.inner.verifier
    }

    pub fn storage(&self) -> &S {
        &self.inner.storage
    }

    pub fn config(&self) -> &SequencerConfig {
        &self.inner.cfg
    }

    /// The latest published checkpoint.
    pub fn latest(&self) -> Published {
        self.inner.published.borrow().clone()
    }

    /// Validates an entry from an authenticated `principal` and adds it to the pending pool.
    pub fn submit(&self, entry: &[u8], principal: &str) -> Result<(Submitted, Hash), Error> {
        let cfg = &self.inner.cfg;
        if entry.is_empty() || entry.len() > cfg.max_entry_size {
            return Err(Error::Rejected(format!(
                "entry size must be 1..={} bytes",
                cfg.max_entry_size
            )));
        }
        self.inner
            .validator
            .precheck(entry, principal)
            .map_err(Error::Rejected)?;
        let lh = leaf_hash(entry);
        let db = self.inner.db.lock().unwrap();
        if let Some(i) = db.integrated_index(&lh)? {
            return Ok((Submitted::Integrated(i), lh));
        }
        db.add_pending(&lh, entry, now())?;
        if db.pending_count()? >= cfg.batch_max as u64 {
            self.inner.wake.notify_one();
        }
        Ok((Submitted::Pending, lh))
    }

    /// Index of an integrated entry, by leaf hash.
    pub fn lookup(&self, leaf_hash: &Hash) -> Result<Option<u64>, Error> {
        Ok(self.inner.db.lock().unwrap().integrated_index(leaf_hash)?)
    }

    /// Why an entry was rejected at integration, if it was.
    pub fn rejected_reason(&self, leaf_hash: &Hash) -> Result<Option<String>, Error> {
        Ok(self.inner.db.lock().unwrap().rejected_reason(leaf_hash)?)
    }

    /// Waits until the entry with `leaf_hash` is in a published checkpoint.
    pub async fn wait_published(&self, leaf_hash: &Hash) -> Result<(u64, Published), Error> {
        let mut rx = self.inner.published.subscribe();
        loop {
            let p = rx.borrow_and_update().clone();
            if let Some(i) = self.lookup(leaf_hash)?
                && i < p.size
            {
                return Ok((i, p));
            }
            if let Some(r) = self.inner.db.lock().unwrap().rejected_reason(leaf_hash)? {
                return Err(Error::Rejected(r));
            }
            rx.changed().await.map_err(|_| Error::Shutdown)?;
        }
    }

    /// Integrates one batch. Returns the number of new entries.
    pub async fn integrate_once(&self) -> Result<usize, Error> {
        let inner = &*self.inner;
        let mut edge = inner.edge.lock().await;

        // Repair a checkpoint that was committed but not published.
        if self.latest().size < edge.size() {
            let state = inner.db.lock().unwrap().state()?.expect("state");
            self.publish(&state).await?;
        }

        let batch = inner.db.lock().unwrap().pending(inner.cfg.batch_max)?;
        if batch.is_empty() {
            return Ok(0);
        }
        let old = edge.size();
        let mut next = edge.clone();
        let mut out = BatchOutcome::default();
        let mut entries = Vec::new();
        let mut seen = HashSet::new();
        {
            let db = inner.db.lock().unwrap();
            let mut checker = inner.validator.begin_batch(&*db);
            for row in batch {
                out.done.push(row.id);
                if !seen.insert(row.leaf_hash) || db.integrated_index(&row.leaf_hash)?.is_some() {
                    continue; // duplicate of an entry already in the log
                }
                match checker.check(next.size(), &row.entry) {
                    Ok(meta) => {
                        out.meta.extend(meta);
                        let i = next.push(row.entry.clone());
                        out.integrated.push((row.leaf_hash, i));
                        if let Some(k) = inner.validator.lookup_key(&row.entry) {
                            out.keys.push((k, i));
                        }
                        entries.push(row.entry);
                    }
                    Err(reason) => {
                        tracing::info!(leaf_hash = %hex::encode(row.leaf_hash), %reason, "entry rejected at integration");
                        out.rejected.push((row.leaf_hash, reason));
                    }
                }
            }
        }
        let new = next.size();
        if new == old {
            inner.db.lock().unwrap().drop_pending(&out)?;
            // Wake waiters so rejected submitters hear about it.
            inner.published.send_modify(|_| {});
            return Ok(0);
        }

        // Write tiles and bundles.
        let mut writes = Vec::new();
        for t in new_tiles(old, new) {
            let policy = if t.is_full() {
                CachePolicy::Immutable
            } else {
                CachePolicy::Short
            };
            let data = next.tile_data(t).map_err(|e| Error::Fatal(e.0))?;
            writes.push((t.path(), data, policy));
            if t.level == 0 {
                let data = next.bundle_data(t).map_err(|e| Error::Fatal(e.0))?;
                writes.push((t.entries_path(), data, policy));
            }
        }
        let storage = &inner.storage;
        let mut results = futures::stream::iter(writes)
            .map(|(p, d, c)| async move { storage.put(&p, d, c).await })
            .buffer_unordered(16);
        while let Some(r) = results.next().await {
            r?;
        }

        let root = tree_hash(&next, new).map_err(|e| Error::Fatal(e.to_string()))?;
        match inner.db.lock().unwrap().commit_batch(&out, new, &root) {
            Ok(()) => {}
            Err(CommitError::Db(e)) => return Err(e.into()),
            Err(CommitError::RootConflict { size }) => {
                return Err(Error::Fatal(format!(
                    "refusing to record a second root for size {size}"
                )));
            }
        }
        for (k, e) in entries.iter().enumerate() {
            inner.validator.committed(old + k as u64, e);
        }
        next.trim();
        *edge = next;
        let state = State {
            size: new,
            root,
            checkpoint: None,
        };
        self.publish(&state).await?;
        tracing::info!(
            size = new,
            added = out.integrated.len(),
            rejected = out.rejected.len(),
            "integrated batch"
        );
        Ok(out.integrated.len())
    }

    /// Signs and publishes the checkpoint for `state`.
    async fn publish(&self, state: &State) -> Result<(), Error> {
        let inner = &*self.inner;
        // Belt and braces: never sign a root that was not recorded for this size.
        let recorded = inner.db.lock().unwrap().signed_root(state.size)?;
        if state.size > 0 && recorded != Some(state.root) {
            return Err(Error::Fatal(format!(
                "root for size {} not recorded before signing",
                state.size
            )));
        }
        let text = Checkpoint::new(&inner.cfg.origin, state.size, state.root).to_text();
        // Ed25519 is deterministic: re-signing the same checkpoint gives the same note.
        let mut note =
            Note::sign(&text, &[&inner.signer], None).map_err(|e| Error::Fatal(e.to_string()))?;
        if !inner.witnesses.list.is_empty() {
            let log_signed = note.to_string();
            let results = futures::future::join_all(
                inner
                    .witnesses
                    .list
                    .iter()
                    .map(|w| self.cosign(w, &text, &log_signed, state.size)),
            )
            .await;
            let mut failures = Vec::new();
            for (w, r) in inner.witnesses.list.iter().zip(results) {
                match r {
                    Ok(sig) => note.signatures.push(sig),
                    Err(e) => {
                        tracing::warn!(witness = %w.key.name(), error = %e, "no cosignature");
                        failures.push(format!("{}: {e}", w.key.name()));
                    }
                }
            }
            let got = note.signatures.len() - 1;
            if got < inner.witnesses.required {
                return Err(Error::Witness(format!(
                    "{got} of {} required cosignatures for size {} ({})",
                    inner.witnesses.required,
                    state.size,
                    failures.join("; ")
                )));
            }
        }
        let signed = note.to_string();
        inner
            .storage
            .put(
                "checkpoint",
                signed.clone().into_bytes(),
                CachePolicy::Short,
            )
            .await?;
        inner
            .db
            .lock()
            .unwrap()
            .set_checkpoint(state.size, &signed)?;
        inner.published.send_replace(Published {
            size: state.size,
            root: state.root,
            checkpoint: signed,
        });
        Ok(())
    }

    /// Gets one witness's cosignature for the checkpoint of `size`.
    async fn cosign(
        &self,
        w: &WitnessSpec,
        text: &str,
        log_signed: &str,
        size: u64,
    ) -> Result<rl_note::NoteSignature, String> {
        let name = w.key.name();
        let known = self
            .inner
            .db
            .lock()
            .unwrap()
            .witness_size(name)
            .map_err(|e| e.to_string())?;
        let mut old = known.unwrap_or(0).min(size);
        for attempt in 0..2 {
            let proof = with_tiles(&self.inner.storage, size, |r| {
                rl_merkle::consistency_proof(r, old, size)
            })
            .await?;
            let body = rl_witness::protocol::AddCheckpoint {
                old,
                proof,
                checkpoint: log_signed.to_string(),
            }
            .encode();
            match w.transport.add_checkpoint(body).await? {
                WitnessReply::Cosigned(lines) => {
                    let sig = verify_cosignature(text, &lines, &w.key)?;
                    self.inner
                        .db
                        .lock()
                        .unwrap()
                        .set_witness_size(name, size)
                        .map_err(|e| e.to_string())?;
                    return Ok(sig);
                }
                WitnessReply::Conflict(theirs) if theirs > size => {
                    let m = format!(
                        "witness has cosigned size {theirs}, larger than ours ({size}): this log was \
                         rolled back or forked, or the witness follows another log with our name"
                    );
                    tracing::error!(witness = %name, "{m}");
                    return Err(m);
                }
                WitnessReply::Conflict(theirs) if attempt == 0 && theirs != old => old = theirs,
                WitnessReply::Conflict(theirs) => {
                    return Err(format!("witness keeps reporting size {theirs}"));
                }
            }
        }
        unreachable!("loop returns")
    }

    /// Runs the batching loop until a fatal error.
    pub async fn run(&self) -> Error {
        loop {
            tokio::select! {
                _ = tokio::time::sleep(self.inner.cfg.batch_interval) => {}
                _ = self.inner.wake.notified() => {}
            }
            match self.integrate_once().await {
                Ok(_) => {}
                Err(e @ Error::Fatal(_)) => {
                    tracing::error!(error = %e, "sequencer stopping");
                    return e;
                }
                Err(e) => tracing::warn!(error = %e, "batch failed; will retry"),
            }
        }
    }

    /// Inclusion proof for `index` in the published tree of `size`.
    /// Published entries with this lookup key (see [`EntryValidator::lookup_key`]): their
    /// indices and bytes.
    pub async fn find(&self, key: &[u8]) -> Result<Vec<(u64, Vec<u8>)>, Error> {
        let size = self.latest().size;
        let found: Vec<u64> = self.inner.db.lock().unwrap().find(key)?;
        let mut out = Vec::new();
        for i in found.into_iter().filter(|&i| i < size) {
            let mut e = crate::proofs::read_entries(self.storage(), i, i + 1, size).await?;
            out.push((i, e.pop().expect("one entry")));
        }
        Ok(out)
    }

    pub async fn inclusion_proof(&self, index: u64, size: u64) -> Result<Vec<Hash>, Error> {
        if size > self.latest().size {
            return Err(Error::Proof(format!(
                "size {size} is beyond the published tree"
            )));
        }
        with_tiles(&self.inner.storage, size, |r| {
            rl_merkle::inclusion_proof(r, index, size)
        })
        .await
        .map_err(Error::Proof)
    }

    /// Consistency proof between two published tree sizes.
    pub async fn consistency_proof(&self, old: u64, new: u64) -> Result<Vec<Hash>, Error> {
        if new > self.latest().size {
            return Err(Error::Proof(format!(
                "size {new} is beyond the published tree"
            )));
        }
        with_tiles(&self.inner.storage, new, |r| {
            rl_merkle::consistency_proof(r, old, new)
        })
        .await
        .map_err(Error::Proof)
    }
}

fn read_own_checkpoint(bytes: &[u8], v: &Verifier, origin: &str) -> Result<Checkpoint, Error> {
    let s = std::str::from_utf8(bytes)
        .map_err(|_| Error::Fatal("published checkpoint is not UTF-8".into()))?;
    let opened = Note::parse(s)
        .and_then(|n| n.open(std::slice::from_ref(v)))
        .map_err(|e| {
            Error::Fatal(format!(
                "published checkpoint does not verify with our key: {e}"
            ))
        })?;
    let c = Checkpoint::parse(&opened.text).map_err(|e| Error::Fatal(e.to_string()))?;
    if c.origin != origin {
        return Err(Error::Fatal(
            "published checkpoint has another origin".into(),
        ));
    }
    Ok(c)
}
