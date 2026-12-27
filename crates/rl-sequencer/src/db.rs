//! Sequencer state in SQLite: pending pool, integrated-entry index, tree state, and every
//! `(size, root)` ever signed.

use rl_merkle::Hash;
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;

pub use rusqlite::Error as DbError;

pub struct Db {
    conn: Connection,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub size: u64,
    pub root: Hash,
    /// The signed checkpoint for `size`, once published.
    pub checkpoint: Option<String>,
}

pub struct PendingRow {
    pub id: i64,
    pub leaf_hash: Hash,
    pub entry: Vec<u8>,
}

/// Result of recording a new tree state.
#[derive(Debug)]
pub enum CommitError {
    Db(DbError),
    /// A different root was already signed for this size. Never sign; stop and page a human.
    RootConflict {
        size: u64,
    },
}

impl From<DbError> for CommitError {
    fn from(e: DbError) -> Self {
        CommitError::Db(e)
    }
}

/// What happened to one batch of pending rows.
#[derive(Debug, Default)]
pub struct BatchOutcome {
    /// Pending row ids processed (integrated, duplicate or rejected).
    pub done: Vec<i64>,
    pub integrated: Vec<(Hash, u64)>,
    /// Validator metadata to store, by index.
    pub meta: Vec<(u64, Vec<u8>)>,
    pub rejected: Vec<(Hash, String)>,
    /// Lookup keys of integrated entries.
    pub keys: Vec<(Vec<u8>, u64)>,
}

fn finish_pending(tx: &rusqlite::Transaction<'_>, b: &BatchOutcome) -> rusqlite::Result<()> {
    let mut del = tx.prepare_cached("DELETE FROM pending WHERE id = ?1")?;
    for id in &b.done {
        del.execute(params![id])?;
    }
    let mut rej =
        tx.prepare_cached("INSERT OR REPLACE INTO rejected (leaf_hash, reason) VALUES (?1, ?2)")?;
    for (h, r) in &b.rejected {
        rej.execute(params![&h[..], r])?;
    }
    Ok(())
}

fn hash_from(v: Vec<u8>) -> rusqlite::Result<Hash> {
    v.try_into().map_err(|_| {
        rusqlite::Error::InvalidColumnType(0, "hash".into(), rusqlite::types::Type::Blob)
    })
}

impl Db {
    /// Opens (creating if needed) the database and takes an exclusive lock on it, so only one
    /// sequencer can use it.
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> rusqlite::Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> rusqlite::Result<Self> {
        conn.pragma_update(None, "locking_mode", "EXCLUSIVE")?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        // Submissions are written with NORMAL: durable against a process crash, and made durable
        // against power loss by the next FULL commit (fsync of the WAL covers earlier frames).
        // Every state change that leads to signing goes through `durably` (FULL).
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.busy_timeout(std::time::Duration::from_millis(0))?;
        conn.execute_batch(
            "BEGIN EXCLUSIVE;
             CREATE TABLE IF NOT EXISTS pending (
                 id          INTEGER PRIMARY KEY AUTOINCREMENT,
                 leaf_hash   BLOB NOT NULL UNIQUE,
                 entry       BLOB NOT NULL,
                 received_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS integrated (
                 leaf_hash BLOB PRIMARY KEY,
                 idx       INTEGER NOT NULL
             ) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS state (
                 id         INTEGER PRIMARY KEY CHECK (id = 0),
                 size       INTEGER NOT NULL,
                 root       BLOB NOT NULL,
                 checkpoint TEXT
             );
             CREATE TABLE IF NOT EXISTS signed_roots (
                 size INTEGER PRIMARY KEY,
                 root BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS meta (
                 idx  INTEGER PRIMARY KEY,
                 data BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS lookup (
                 key BLOB NOT NULL,
                 idx INTEGER NOT NULL,
                 PRIMARY KEY (key, idx)
             ) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS witness_state (
                 witness TEXT PRIMARY KEY,
                 size    INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS rejected (
                 leaf_hash BLOB PRIMARY KEY,
                 reason    TEXT NOT NULL
             ) WITHOUT ROWID;
             COMMIT;",
        )?;
        Ok(Self { conn })
    }

    pub fn state(&self) -> rusqlite::Result<Option<State>> {
        self.conn
            .query_row(
                "SELECT size, root, checkpoint FROM state WHERE id = 0",
                [],
                |r| {
                    Ok(State {
                        size: r.get::<_, i64>(0)? as u64,
                        root: hash_from(r.get(1)?)?,
                        checkpoint: r.get(2)?,
                    })
                },
            )
            .optional()
    }

    pub fn init_state(&self, root: &Hash) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO state (id, size, root) VALUES (0, 0, ?1)",
            params![&root[..]],
        )?;
        Ok(())
    }

    /// Indices of entries with this lookup key, in order.
    pub fn find(&self, key: &[u8]) -> rusqlite::Result<Vec<u64>> {
        let mut q = self
            .conn
            .prepare_cached("SELECT idx FROM lookup WHERE key = ?1 ORDER BY idx")?;
        q.query_map(params![key], |r| r.get::<_, i64>(0).map(|i| i as u64))?
            .collect()
    }

    pub fn integrated_index(&self, leaf_hash: &Hash) -> rusqlite::Result<Option<u64>> {
        self.conn
            .query_row(
                "SELECT idx FROM integrated WHERE leaf_hash = ?1",
                params![&leaf_hash[..]],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map(|o| o.map(|i| i as u64))
    }

    /// Adds an entry to the pending pool. Returns false if it was already pending.
    pub fn add_pending(&self, leaf_hash: &Hash, entry: &[u8], now: u64) -> rusqlite::Result<bool> {
        let tx = self.conn.unchecked_transaction()?;
        // A resubmission gets a fresh chance (the registry may have changed).
        tx.prepare_cached("DELETE FROM rejected WHERE leaf_hash = ?1")?
            .execute(params![&leaf_hash[..]])?;
        let n = tx
            .prepare_cached(
                "INSERT OR IGNORE INTO pending (leaf_hash, entry, received_at) VALUES (?1, ?2, ?3)",
            )?
            .execute(params![&leaf_hash[..], entry, now as i64])?;
        tx.commit()?;
        Ok(n == 1)
    }

    pub fn pending_count(&self) -> rusqlite::Result<u64> {
        self.conn
            .query_row("SELECT COUNT(*) FROM pending", [], |r| r.get::<_, i64>(0))
            .map(|n| n as u64)
    }

    /// The oldest `limit` pending entries, in arrival order.
    pub fn pending(&self, limit: usize) -> rusqlite::Result<Vec<PendingRow>> {
        let mut st = self
            .conn
            .prepare_cached("SELECT id, leaf_hash, entry FROM pending ORDER BY id LIMIT ?1")?;
        let rows = st.query_map(params![limit as i64], |r| {
            Ok(PendingRow {
                id: r.get(0)?,
                leaf_hash: hash_from(r.get(1)?)?,
                entry: r.get(2)?,
            })
        })?;
        rows.collect()
    }

    /// Atomically: removes `done` from the pending pool, records `integrated`, and moves the
    /// tree to `(size, root)`. Refuses if a different root was ever recorded for `size`.
    pub fn commit_batch(
        &mut self,
        b: &BatchOutcome,
        size: u64,
        root: &Hash,
    ) -> Result<(), CommitError> {
        self.durably(|db| db.commit_batch_inner(b, size, root))
    }

    /// Runs `f` with `synchronous = FULL`, so its commit is fsynced before returning, then
    /// goes back to NORMAL.
    fn durably<T, E: From<rusqlite::Error>>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, E>,
    ) -> Result<T, E> {
        self.conn.pragma_update(None, "synchronous", "FULL")?;
        let r = f(self);
        self.conn.pragma_update(None, "synchronous", "NORMAL")?;
        r
    }

    fn commit_batch_inner(
        &mut self,
        b: &BatchOutcome,
        size: u64,
        root: &Hash,
    ) -> Result<(), CommitError> {
        let tx = self.conn.transaction()?;
        let prior: Option<Vec<u8>> = tx
            .query_row(
                "SELECT root FROM signed_roots WHERE size = ?1",
                params![size as i64],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(p) = prior
            && p.as_slice() != root.as_slice()
        {
            return Err(CommitError::RootConflict { size });
        }
        {
            let mut ins =
                tx.prepare_cached("INSERT INTO integrated (leaf_hash, idx) VALUES (?1, ?2)")?;
            for (h, i) in &b.integrated {
                ins.execute(params![&h[..], *i as i64])?;
            }
            let mut meta =
                tx.prepare_cached("INSERT OR REPLACE INTO meta (idx, data) VALUES (?1, ?2)")?;
            for (i, d) in &b.meta {
                meta.execute(params![*i as i64, d])?;
            }
            let mut keys =
                tx.prepare_cached("INSERT OR IGNORE INTO lookup (key, idx) VALUES (?1, ?2)")?;
            for (k, i) in &b.keys {
                keys.execute(params![k, *i as i64])?;
            }
        }
        finish_pending(&tx, b)?;
        tx.execute(
            "INSERT OR IGNORE INTO signed_roots (size, root) VALUES (?1, ?2)",
            params![size as i64, &root[..]],
        )?;
        tx.execute(
            "UPDATE state SET size = ?1, root = ?2, checkpoint = NULL WHERE id = 0",
            params![size as i64, &root[..]],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Removes processed pending rows (duplicates and rejections) when nothing was integrated.
    pub fn drop_pending(&mut self, b: &BatchOutcome) -> rusqlite::Result<()> {
        self.durably(|db| db.drop_pending_inner(b))
    }

    fn drop_pending_inner(&mut self, b: &BatchOutcome) -> rusqlite::Result<()> {
        let tx = self.conn.transaction()?;
        finish_pending(&tx, b)?;
        tx.commit()
    }

    /// Validator metadata stored for an integrated index.
    pub fn meta(&self, idx: u64) -> rusqlite::Result<Option<Vec<u8>>> {
        self.conn
            .query_row(
                "SELECT data FROM meta WHERE idx = ?1",
                params![idx as i64],
                |r| r.get(0),
            )
            .optional()
    }

    /// Why a pending entry was rejected at integration, if it was.
    pub fn rejected_reason(&self, leaf_hash: &Hash) -> rusqlite::Result<Option<String>> {
        self.conn
            .query_row(
                "SELECT reason FROM rejected WHERE leaf_hash = ?1",
                params![&leaf_hash[..]],
                |r| r.get(0),
            )
            .optional()
    }

    /// The root recorded as signed for `size`, if any.
    pub fn signed_root(&self, size: u64) -> rusqlite::Result<Option<Hash>> {
        self.conn
            .query_row(
                "SELECT root FROM signed_roots WHERE size = ?1",
                params![size as i64],
                |r| hash_from(r.get(0)?),
            )
            .optional()
    }

    /// The size a witness last cosigned for us, if known.
    pub fn witness_size(&self, witness: &str) -> rusqlite::Result<Option<u64>> {
        self.conn
            .query_row(
                "SELECT size FROM witness_state WHERE witness = ?1",
                params![witness],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map(|o| o.map(|n| n as u64))
    }

    pub fn set_witness_size(&self, witness: &str, size: u64) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO witness_state (witness, size) VALUES (?1, ?2)
             ON CONFLICT(witness) DO UPDATE SET size = ?2",
            params![witness, size as i64],
        )?;
        Ok(())
    }

    pub fn set_checkpoint(&self, size: u64, checkpoint: &str) -> rusqlite::Result<()> {
        self.conn.execute(
            "UPDATE state SET checkpoint = ?2 WHERE id = 0 AND size = ?1",
            params![size as i64, checkpoint],
        )?;
        Ok(())
    }
}
