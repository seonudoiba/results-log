//! The issuer's local record of everything it submitted (PRD ISS-7).
//!
//! A row is written, durably, *before* the entry is sent to the log, so a crash between sending
//! and recording can never make the monitor mistake the issuer's own entry for a stolen key's.
//! The salt and claims are kept so codes can be reprinted and documents corrected; deleting a
//! row's salt makes the entry unlinkable to the person (right to erasure).

use rl_merkle::Hash;
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Written before submission; not yet confirmed in the log.
    Submitting,
    Logged,
    Rejected,
}

impl Status {
    fn as_str(self) -> &'static str {
        match self {
            Status::Submitting => "submitting",
            Status::Logged => "logged",
            Status::Rejected => "rejected",
        }
    }
    fn parse(s: &str) -> Status {
        match s {
            "logged" => Status::Logged,
            "rejected" => Status::Rejected,
            _ => Status::Submitting,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Record {
    pub leaf_hash: Hash,
    pub index: Option<u64>,
    pub entry: Vec<u8>,
    pub salt: [u8; 16],
    pub claims: Vec<u8>,
    pub doc_number: String,
    pub created_at: u64,
    pub status: Status,
    pub error: Option<String>,
}

/// An entry with the issuer's id that the ledger does not account for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Alarm {
    pub index: u64,
    pub leaf_hash: Hash,
    pub what: String,
    pub found_at: u64,
}

/// Where the monitor got to: the tree size, root and the hashes of the complete subtrees
/// left of `size` (enough to extend the tree without the earlier entries).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MonitorState {
    pub size: u64,
    pub root: Hash,
    pub frontier: Vec<Hash>,
}

pub struct Ledger {
    conn: Connection,
}

fn hash(v: Vec<u8>) -> rusqlite::Result<Hash> {
    v.try_into().map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Blob, "bad hash".into())
    })
}

fn row_to_record(r: &rusqlite::Row<'_>) -> rusqlite::Result<Record> {
    let salt: Vec<u8> = r.get(3)?;
    Ok(Record {
        leaf_hash: hash(r.get(0)?)?,
        index: r.get::<_, Option<i64>>(1)?.map(|i| i as u64),
        entry: r.get(2)?,
        salt: salt.try_into().map_err(|_| {
            rusqlite::Error::FromSqlConversionFailure(
                3,
                rusqlite::types::Type::Blob,
                "bad salt".into(),
            )
        })?,
        claims: r.get(4)?,
        doc_number: r.get(5)?,
        created_at: r.get::<_, i64>(6)? as u64,
        status: Status::parse(&r.get::<_, String>(7)?),
        error: r.get(8)?,
    })
}

const COLS: &str = "leaf_hash, idx, entry, salt, claims, doc_number, created_at, status, error";

impl Ledger {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        Self::init(Connection::open(path)?)
    }

    pub fn open_in_memory() -> rusqlite::Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> rusqlite::Result<Self> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS documents (
                 leaf_hash  BLOB PRIMARY KEY,
                 idx        INTEGER UNIQUE,
                 entry      BLOB NOT NULL,
                 salt       BLOB NOT NULL,
                 claims     BLOB NOT NULL,
                 doc_number TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 status     TEXT NOT NULL,
                 error      TEXT
             ) WITHOUT ROWID;
             CREATE INDEX IF NOT EXISTS documents_number ON documents (doc_number);
             CREATE TABLE IF NOT EXISTS monitor (
                 id       INTEGER PRIMARY KEY CHECK (id = 0),
                 size     INTEGER NOT NULL,
                 root     BLOB NOT NULL,
                 frontier BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS alarms (
                 idx       INTEGER PRIMARY KEY,
                 leaf_hash BLOB NOT NULL,
                 what      TEXT NOT NULL,
                 found_at  INTEGER NOT NULL
             );",
        )?;
        Ok(Self { conn })
    }

    /// Records an entry about to be submitted. Durable when this returns.
    pub fn begin(
        &self,
        leaf_hash: &Hash,
        entry: &[u8],
        salt: &[u8; 16],
        claims: &[u8],
        doc_number: &str,
        now: u64,
    ) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO documents (leaf_hash, entry, salt, claims, doc_number, created_at, status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'submitting')",
            params![&leaf_hash[..], entry, &salt[..], claims, doc_number, now as i64],
        )?;
        Ok(())
    }

    pub fn logged(&self, leaf_hash: &Hash, index: u64) -> rusqlite::Result<()> {
        self.conn.execute(
            "UPDATE documents SET idx = ?2, status = 'logged', error = NULL WHERE leaf_hash = ?1",
            params![&leaf_hash[..], index as i64],
        )?;
        Ok(())
    }

    pub fn rejected(&self, leaf_hash: &Hash, reason: &str) -> rusqlite::Result<()> {
        self.conn.execute(
            "UPDATE documents SET status = 'rejected', error = ?2 WHERE leaf_hash = ?1",
            params![&leaf_hash[..], reason],
        )?;
        Ok(())
    }

    pub fn by_leaf_hash(&self, h: &Hash) -> rusqlite::Result<Option<Record>> {
        self.conn
            .query_row(
                &format!("SELECT {COLS} FROM documents WHERE leaf_hash = ?1"),
                params![&h[..]],
                row_to_record,
            )
            .optional()
    }

    pub fn by_index(&self, index: u64) -> rusqlite::Result<Option<Record>> {
        self.conn
            .query_row(
                &format!("SELECT {COLS} FROM documents WHERE idx = ?1"),
                params![index as i64],
                row_to_record,
            )
            .optional()
    }

    /// Every record for a document number, oldest first.
    pub fn by_doc_number(&self, n: &str) -> rusqlite::Result<Vec<Record>> {
        let mut q = self.conn.prepare_cached(&format!(
            "SELECT {COLS} FROM documents WHERE doc_number = ?1 ORDER BY created_at, idx"
        ))?;
        q.query_map(params![n], row_to_record)?.collect()
    }

    pub fn with_status(&self, s: Status) -> rusqlite::Result<Vec<Record>> {
        let mut q = self.conn.prepare_cached(&format!(
            "SELECT {COLS} FROM documents WHERE status = ?1 ORDER BY created_at"
        ))?;
        q.query_map(params![s.as_str()], row_to_record)?.collect()
    }

    pub fn count(&self, s: Status) -> rusqlite::Result<u64> {
        self.conn.query_row(
            "SELECT COUNT(*) FROM documents WHERE status = ?1",
            params![s.as_str()],
            |r| r.get::<_, i64>(0).map(|n| n as u64),
        )
    }

    /// Removes the salt and claims of a logged document (erasure). The entry stays in the log
    /// and in the ledger, so the monitor still recognises it.
    pub fn erase(&self, index: u64) -> rusqlite::Result<bool> {
        Ok(self.conn.execute(
            "UPDATE documents SET salt = zeroblob(16), claims = X'A0' WHERE idx = ?1",
            params![index as i64],
        )? == 1)
    }

    pub fn monitor_state(&self) -> rusqlite::Result<Option<MonitorState>> {
        self.conn
            .query_row(
                "SELECT size, root, frontier FROM monitor WHERE id = 0",
                [],
                |r| {
                    let f: Vec<u8> = r.get(2)?;
                    Ok(MonitorState {
                        size: r.get::<_, i64>(0)? as u64,
                        root: hash(r.get(1)?)?,
                        frontier: f
                            .as_chunks::<32>().0.to_vec(),
                    })
                },
            )
            .optional()
    }

    /// Saves the monitor's progress together with the alarms found on the way, atomically.
    pub fn save_monitor(&mut self, st: &MonitorState, alarms: &[Alarm]) -> rusqlite::Result<()> {
        let tx = self.conn.transaction()?;
        for a in alarms {
            tx.execute(
                "INSERT OR REPLACE INTO alarms (idx, leaf_hash, what, found_at) VALUES (?1, ?2, ?3, ?4)",
                params![a.index as i64, &a.leaf_hash[..], a.what, a.found_at as i64],
            )?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO monitor (id, size, root, frontier) VALUES (0, ?1, ?2, ?3)",
            params![st.size as i64, &st.root[..], st.frontier.concat()],
        )?;
        tx.commit()
    }

    pub fn alarms(&self) -> rusqlite::Result<Vec<Alarm>> {
        let mut q = self
            .conn
            .prepare_cached("SELECT idx, leaf_hash, what, found_at FROM alarms ORDER BY idx")?;
        q.query_map([], |r| {
            Ok(Alarm {
                index: r.get::<_, i64>(0)? as u64,
                leaf_hash: hash(r.get(1)?)?,
                what: r.get(2)?,
                found_at: r.get::<_, i64>(3)? as u64,
            })
        })?
        .collect()
    }
}
