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
        conn.pragma_update(None, "synchronous", "FULL")?;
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
        let n = self.conn.execute(
            "INSERT OR IGNORE INTO pending (leaf_hash, entry, received_at) VALUES (?1, ?2, ?3)",
            params![&leaf_hash[..], entry, now as i64],
        )?;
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
        done: &[i64],
        integrated: &[(Hash, u64)],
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
            let mut del = tx.prepare_cached("DELETE FROM pending WHERE id = ?1")?;
            for id in done {
                del.execute(params![id])?;
            }
            let mut ins =
                tx.prepare_cached("INSERT INTO integrated (leaf_hash, idx) VALUES (?1, ?2)")?;
            for (h, i) in integrated {
                ins.execute(params![&h[..], *i as i64])?;
            }
        }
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

    /// Removes pending rows that turned out to be duplicates of integrated entries.
    pub fn drop_pending(&mut self, ids: &[i64]) -> rusqlite::Result<()> {
        let tx = self.conn.transaction()?;
        {
            let mut del = tx.prepare_cached("DELETE FROM pending WHERE id = ?1")?;
            for id in ids {
                del.execute(params![id])?;
            }
        }
        tx.commit()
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

    pub fn set_checkpoint(&self, size: u64, checkpoint: &str) -> rusqlite::Result<()> {
        self.conn.execute(
            "UPDATE state SET checkpoint = ?2 WHERE id = 0 AND size = ?1",
            params![size as i64, checkpoint],
        )?;
        Ok(())
    }
}
