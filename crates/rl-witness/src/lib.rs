//! A C2SP `tlog-witness` (technical documentation §11).
//!
//! The witness remembers, per log, the last checkpoint it cosigned. It cosigns a new
//! checkpoint only if the log signed it and a consistency proof shows it extends that last
//! checkpoint. So a log that forks its history cannot get cosignatures for both branches from
//! an honest witness, and a verifier that requires cosignatures from several witnesses is never
//! shown a forked tree.

#![forbid(unsafe_code)]

pub mod config;
pub mod protocol;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use protocol::AddCheckpoint;
use rl_merkle::{Hash, verify_consistency};
use rl_note::{Checkpoint, Note, Signer, Verifier};
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Current Unix time, injectable for tests.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

pub fn system_clock() -> Clock {
    Arc::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    })
}

/// Why the witness did not cosign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// 400: malformed request, or old size larger than the checkpoint.
    BadRequest(String),
    /// 403: the checkpoint is not signed by the configured log key.
    BadLogSignature,
    /// 404: the witness does not witness this log.
    UnknownLog(String),
    /// 409: `old` is not the size the witness has; carries the witness's size.
    Conflict(u64),
    /// 422: the consistency proof does not show the checkpoint extends what the witness has.
    /// Either a bug or a fork.
    BadProof(String),
    /// 500
    Internal(String),
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::BadRequest(m) => write!(f, "bad request: {m}"),
            Refusal::BadLogSignature => f.write_str("checkpoint not signed by the log key"),
            Refusal::UnknownLog(o) => write!(f, "unknown log {o:?}"),
            Refusal::Conflict(n) => write!(f, "witness is at size {n}"),
            Refusal::BadProof(m) => write!(f, "consistency proof rejected: {m}"),
            Refusal::Internal(m) => write!(f, "internal error: {m}"),
        }
    }
}

impl std::error::Error for Refusal {}

impl Refusal {
    pub fn status(&self) -> StatusCode {
        match self {
            Refusal::BadRequest(_) => StatusCode::BAD_REQUEST,
            Refusal::BadLogSignature => StatusCode::FORBIDDEN,
            Refusal::UnknownLog(_) => StatusCode::NOT_FOUND,
            Refusal::Conflict(_) => StatusCode::CONFLICT,
            Refusal::BadProof(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Refusal::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

/// The witness's state: the last cosigned `(size, root)` per log origin, and evidence of
/// refused checkpoints that contradict it.
pub struct WitnessDb {
    conn: Connection,
}

impl WitnessDb {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        Self::init(Connection::open(path)?)
    }

    pub fn open_in_memory() -> rusqlite::Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> rusqlite::Result<Self> {
        conn.pragma_update(None, "locking_mode", "EXCLUSIVE")?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS logs (
                 origin     TEXT PRIMARY KEY,
                 size       INTEGER NOT NULL,
                 root       BLOB NOT NULL,
                 updated_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS evidence (
                 id          INTEGER PRIMARY KEY AUTOINCREMENT,
                 origin      TEXT NOT NULL,
                 received_at INTEGER NOT NULL,
                 reason      TEXT NOT NULL,
                 request     TEXT NOT NULL
             );",
        )?;
        Ok(Self { conn })
    }

    pub fn latest(&self, origin: &str) -> rusqlite::Result<Option<(u64, Hash)>> {
        self.conn
            .query_row(
                "SELECT size, root FROM logs WHERE origin = ?1",
                params![origin],
                |r| {
                    let root: Vec<u8> = r.get(1)?;
                    Ok((
                        r.get::<_, i64>(0)? as u64,
                        root.try_into().unwrap_or([0u8; 32]),
                    ))
                },
            )
            .optional()
    }

    /// Moves `origin` from `old` to `(size, root)`. Durable when it returns.
    fn advance(
        &mut self,
        origin: &str,
        old: Option<(u64, Hash)>,
        size: u64,
        root: &Hash,
        now: u64,
    ) -> rusqlite::Result<bool> {
        let tx = self.conn.transaction()?;
        let current: Option<(i64, Vec<u8>)> = tx
            .query_row(
                "SELECT size, root FROM logs WHERE origin = ?1",
                params![origin],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let current = current.map(|(s, r)| (s as u64, r));
        let expected = old.map(|(s, r)| (s, r.to_vec()));
        if current != expected {
            return Ok(false);
        }
        tx.execute(
            "INSERT INTO logs (origin, size, root, updated_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(origin) DO UPDATE SET size = ?2, root = ?3, updated_at = ?4",
            params![origin, size as i64, &root[..], now as i64],
        )?;
        tx.commit()?;
        Ok(true)
    }

    fn record_evidence(
        &self,
        origin: &str,
        now: u64,
        reason: &str,
        request: &str,
    ) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO evidence (origin, received_at, reason, request) VALUES (?1, ?2, ?3, ?4)",
            params![origin, now as i64, reason, request],
        )?;
        Ok(())
    }

    /// Refused checkpoints that contradicted the witnessed history: `(origin, reason)`.
    pub fn evidence(&self) -> rusqlite::Result<Vec<(String, String)>> {
        let mut st = self
            .conn
            .prepare("SELECT origin, reason FROM evidence ORDER BY id")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect()
    }
}

pub struct Witness {
    signer: Signer,
    logs: HashMap<String, Verifier>,
    db: Mutex<WitnessDb>,
    clock: Clock,
}

impl Witness {
    /// `signer` must be a cosignature (`cosignature/v1`) key. `logs` are the log verifier keys,
    /// whose names are the log origins.
    pub fn new(
        signer: Signer,
        logs: Vec<Verifier>,
        db: WitnessDb,
        clock: Clock,
    ) -> Result<Self, String> {
        if signer.algorithm() != rl_note::Algorithm::Cosignature {
            return Err("the witness key must be a cosignature key".into());
        }
        let mut map = HashMap::new();
        for v in logs {
            if map.insert(v.name().to_string(), v).is_some() {
                return Err("a log is configured twice".into());
            }
        }
        Ok(Self {
            signer,
            logs: map,
            db: Mutex::new(db),
            clock,
        })
    }

    pub fn name(&self) -> &str {
        self.signer.name()
    }

    pub fn verifier(&self) -> Verifier {
        self.signer.verifier()
    }

    pub fn db(&self) -> std::sync::MutexGuard<'_, WitnessDb> {
        self.db.lock().unwrap()
    }

    /// Handles an `add-checkpoint` request body. On success returns the cosignature line(s).
    pub fn add_checkpoint(&self, body: &str) -> Result<String, Refusal> {
        let req = AddCheckpoint::parse(body).map_err(Refusal::BadRequest)?;
        let note = Note::parse(&req.checkpoint).map_err(|e| Refusal::BadRequest(e.to_string()))?;
        let cp = Checkpoint::parse(&note.text).map_err(|e| Refusal::BadRequest(e.to_string()))?;
        let key = self
            .logs
            .get(&cp.origin)
            .ok_or_else(|| Refusal::UnknownLog(cp.origin.clone()))?;
        let opened = note
            .open(std::slice::from_ref(key))
            .map_err(|_| Refusal::BadLogSignature)?;
        if opened.verified.is_empty() {
            return Err(Refusal::BadLogSignature);
        }
        if req.old > cp.size {
            return Err(Refusal::BadRequest(format!(
                "old size {} is larger than the checkpoint ({})",
                req.old, cp.size
            )));
        }
        let now = (self.clock)();
        let mut db = self.db.lock().unwrap();
        let internal = |e: rusqlite::Error| Refusal::Internal(e.to_string());
        let current = db.latest(&cp.origin).map_err(internal)?;
        let (have_size, have_root) = current.unwrap_or((0, rl_merkle::EMPTY_ROOT));
        if req.old != have_size {
            return Err(Refusal::Conflict(have_size));
        }
        if let Err(e) = verify_consistency(req.old, cp.size, &req.proof, &have_root, &cp.root) {
            // A validly signed checkpoint that does not extend what we cosigned: a fork, unless
            // the log has a bug. Keep the evidence.
            let reason = format!(
                "size {} does not extend cosigned size {have_size}: {e}",
                cp.size
            );
            tracing::error!(origin = %cp.origin, %reason, "refusing checkpoint: possible fork");
            db.record_evidence(&cp.origin, now, &reason, body)
                .map_err(internal)?;
            return Err(Refusal::BadProof(reason));
        }
        if !db
            .advance(&cp.origin, current, cp.size, &cp.root, now)
            .map_err(internal)?
        {
            let size = db.latest(&cp.origin).map_err(internal)?.map_or(0, |s| s.0);
            return Err(Refusal::Conflict(size));
        }
        drop(db);
        // Cosign only the checkpoint text, after the new state is durable.
        let mut cosigned = Note {
            text: note.text.clone(),
            signatures: Vec::new(),
        };
        cosigned
            .add_signature(&self.signer, Some(now))
            .map_err(|e| Refusal::Internal(e.to_string()))?;
        let full = cosigned.to_string();
        // `to_string` is text, blank line, signature lines: return just the lines.
        Ok(full[note.text.len() + 1..].to_string())
    }
}

/// The HTTP interface: `POST /add-checkpoint`.
pub fn router(w: Arc<Witness>) -> Router {
    Router::new()
        .route(protocol::PATH, post(add_checkpoint))
        .route("/healthz", axum::routing::get(|| async { "ok" }))
        .layer(axum::extract::DefaultBodyLimit::max(protocol::MAX_BODY))
        .with_state(w)
}

async fn add_checkpoint(State(w): State<Arc<Witness>>, body: Bytes) -> Response {
    let Ok(body) = std::str::from_utf8(&body) else {
        return (StatusCode::BAD_REQUEST, "body is not UTF-8").into_response();
    };
    let body = body.to_string();
    // SQLite and signing are blocking.
    let r = tokio::task::spawn_blocking(move || w.add_checkpoint(&body)).await;
    match r {
        Ok(Ok(lines)) => {
            ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], lines).into_response()
        }
        Ok(Err(Refusal::Conflict(size))) => (
            StatusCode::CONFLICT,
            [(header::CONTENT_TYPE, protocol::SIZE_CONTENT_TYPE)],
            format!("{size}\n"),
        )
            .into_response(),
        Ok(Err(e)) => {
            if matches!(e, Refusal::Internal(_)) {
                tracing::error!(error = %e, "add-checkpoint failed");
            }
            (e.status(), e.to_string()).into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}
