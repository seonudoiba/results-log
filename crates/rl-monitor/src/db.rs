//! The public monitor's state: how far it has read each log, its own copy of the supersession
//! index, the comparisons with the operator's index still to make, alarms and notices.

use rl_merkle::Hash;
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;

/// How far a log has been read and checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogState {
    pub size: u64,
    pub root: Hash,
    /// See [`rl_merkle::frontier_push`].
    pub frontier: Vec<Hash>,
}

impl LogState {
    pub fn empty() -> Self {
        Self {
            size: 0,
            root: rl_merkle::EMPTY_ROOT,
            frontier: Vec::new(),
        }
    }
}

/// What the monitor remembers about a document-log entry, to check supersessions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntryMeta {
    pub issuer: [u8; 8],
    /// 1 document, 2 correction, 3 withdrawal.
    pub kind: u8,
    pub superseded_by: Option<u64>,
}

/// Something a human must look at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Alarm {
    pub found_at: u64,
    /// The entry concerned, if one.
    pub index: Option<u64>,
    pub what: String,
}

/// Everything one run found, written in one transaction once the log's root checks out.
#[derive(Debug, Default)]
pub struct Batch {
    pub log: Option<(LogState, String)>,
    pub registry: Option<LogState>,
    pub entries: Vec<(u64, EntryMeta)>,
    /// `(target, by, leaf hash of by)`.
    pub supersessions: Vec<(u64, u64, Hash)>,
    pub alarms: Vec<Alarm>,
    pub notices: Vec<Alarm>,
}

pub struct Db {
    conn: Connection,
}

fn state_blob(s: &LogState) -> Vec<u8> {
    let mut v = Vec::with_capacity(40 + 32 * s.frontier.len());
    v.extend_from_slice(&s.size.to_be_bytes());
    v.extend_from_slice(&s.root);
    for f in &s.frontier {
        v.extend_from_slice(f);
    }
    v
}

fn parse_state(b: &[u8]) -> Option<LogState> {
    if b.len() < 40 || !(b.len() - 40).is_multiple_of(32) {
        return None;
    }
    let size = u64::from_be_bytes(b[..8].try_into().ok()?);
    let root = b[8..40].try_into().ok()?;
    let (chunks, _) = b[40..].as_chunks::<32>();
    let frontier: Vec<Hash> = chunks.to_vec();
    (frontier.len() == size.count_ones() as usize).then_some(LogState {
        size,
        root,
        frontier,
    })
}

impl Db {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        Self::init(Connection::open(path)?)
    }

    pub fn open_in_memory() -> rusqlite::Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> rusqlite::Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             CREATE TABLE IF NOT EXISTS state (name TEXT PRIMARY KEY, value BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS entries (
                 idx INTEGER PRIMARY KEY, issuer BLOB NOT NULL, kind INTEGER NOT NULL,
                 superseded_by INTEGER);
             CREATE TABLE IF NOT EXISTS supersessions (
                 target INTEGER PRIMARY KEY, by INTEGER NOT NULL, by_leaf BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS compare (
                 target INTEGER PRIMARY KEY, attempts INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE IF NOT EXISTS alarms (
                 id INTEGER PRIMARY KEY, found_at INTEGER NOT NULL, idx INTEGER, what TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS notices (
                 id INTEGER PRIMARY KEY, found_at INTEGER NOT NULL, idx INTEGER, what TEXT NOT NULL);",
        )?;
        Ok(Self { conn })
    }

    fn state(&self, name: &str) -> rusqlite::Result<Option<Vec<u8>>> {
        self.conn
            .query_row("SELECT value FROM state WHERE name = ?1", [name], |r| {
                r.get(0)
            })
            .optional()
    }

    pub fn log_state(&self) -> rusqlite::Result<LogState> {
        Ok(self
            .state("log")?
            .and_then(|b| parse_state(&b))
            .unwrap_or_else(LogState::empty))
    }

    pub fn registry_state(&self) -> rusqlite::Result<LogState> {
        Ok(self
            .state("registry")?
            .and_then(|b| parse_state(&b))
            .unwrap_or_else(LogState::empty))
    }

    /// The last document-log checkpoint checked (signed note text).
    pub fn checkpoint(&self) -> rusqlite::Result<Option<String>> {
        Ok(self
            .state("checkpoint")?
            .and_then(|b| String::from_utf8(b).ok()))
    }

    pub fn entry(&self, index: u64) -> rusqlite::Result<Option<EntryMeta>> {
        self.conn
            .query_row(
                "SELECT issuer, kind, superseded_by FROM entries WHERE idx = ?1",
                [index as i64],
                |r| {
                    let issuer: Vec<u8> = r.get(0)?;
                    let by: Option<i64> = r.get(2)?;
                    Ok(EntryMeta {
                        issuer: issuer.try_into().unwrap_or_default(),
                        kind: r.get(1)?,
                        superseded_by: by.map(|b| b as u64),
                    })
                },
            )
            .optional()
    }

    /// The entry superseding `target` per the monitor's own index, with its leaf hash.
    pub fn superseded_by(&self, target: u64) -> rusqlite::Result<Option<(u64, Hash)>> {
        self.conn
            .query_row(
                "SELECT by, by_leaf FROM supersessions WHERE target = ?1",
                [target as i64],
                |r| {
                    let b: Vec<u8> = r.get(1)?;
                    Ok((r.get::<_, i64>(0)? as u64, b.try_into().unwrap_or_default()))
                },
            )
            .optional()
    }

    /// The chain of entries superseding `index`, in order.
    pub fn chain(&self, index: u64) -> rusqlite::Result<Vec<u64>> {
        let mut out = Vec::new();
        let mut cur = index;
        while let Some((by, _)) = self.superseded_by(cur)? {
            out.push(by);
            cur = by;
        }
        Ok(out)
    }

    pub fn supersession_count(&self) -> rusqlite::Result<u64> {
        self.conn
            .query_row("SELECT COUNT(*) FROM supersessions", [], |r| {
                r.get::<_, i64>(0)
            })
            .map(|n| n as u64)
    }

    /// Superseded indices still to compare with the operator's index, with failed attempts.
    pub fn to_compare(&self) -> rusqlite::Result<Vec<(u64, u32)>> {
        let mut st = self
            .conn
            .prepare("SELECT target, attempts FROM compare ORDER BY target")?;
        st.query_map([], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)))?
            .collect()
    }

    pub fn compared(&self, target: u64) -> rusqlite::Result<()> {
        self.conn
            .execute("DELETE FROM compare WHERE target = ?1", [target as i64])?;
        Ok(())
    }

    pub fn compare_failed(&self, target: u64) -> rusqlite::Result<()> {
        self.conn.execute(
            "UPDATE compare SET attempts = attempts + 1 WHERE target = ?1",
            [target as i64],
        )?;
        Ok(())
    }

    /// Queues every known supersession for comparison again (a full audit of the index).
    pub fn queue_all(&self) -> rusqlite::Result<u64> {
        let n = self.conn.execute(
            "INSERT OR IGNORE INTO compare (target) SELECT target FROM supersessions",
            [],
        )?;
        Ok(n as u64)
    }

    pub fn add_alarm(&self, a: &Alarm) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO alarms (found_at, idx, what) VALUES (?1, ?2, ?3)",
            params![a.found_at as i64, a.index.map(|i| i as i64), a.what],
        )?;
        Ok(())
    }

    fn list(&self, table: &str) -> rusqlite::Result<Vec<Alarm>> {
        let mut st = self.conn.prepare(&format!(
            "SELECT found_at, idx, what FROM {table} ORDER BY id"
        ))?;
        st.query_map([], |r| {
            Ok(Alarm {
                found_at: r.get::<_, i64>(0)? as u64,
                index: r.get::<_, Option<i64>>(1)?.map(|i| i as u64),
                what: r.get(2)?,
            })
        })?
        .collect()
    }

    pub fn alarms(&self) -> rusqlite::Result<Vec<Alarm>> {
        self.list("alarms")
    }

    pub fn notices(&self) -> rusqlite::Result<Vec<Alarm>> {
        self.list("notices")
    }

    /// Writes a run's findings atomically.
    pub fn commit(&mut self, b: &Batch) -> rusqlite::Result<()> {
        let tx = self.conn.transaction()?;
        {
            let mut put = tx.prepare_cached(
                "INSERT INTO state (name, value) VALUES (?1, ?2)
                 ON CONFLICT(name) DO UPDATE SET value = excluded.value",
            )?;
            if let Some((s, cp)) = &b.log {
                put.execute(params!["log", state_blob(s)])?;
                put.execute(params!["checkpoint", cp.as_bytes()])?;
            }
            if let Some(s) = &b.registry {
                put.execute(params!["registry", state_blob(s)])?;
            }
            let mut ent = tx.prepare_cached(
                "INSERT OR REPLACE INTO entries (idx, issuer, kind, superseded_by) VALUES (?1, ?2, ?3, ?4)",
            )?;
            for (i, m) in &b.entries {
                ent.execute(params![
                    *i as i64,
                    &m.issuer[..],
                    m.kind,
                    m.superseded_by.map(|s| s as i64)
                ])?;
            }
            let mut sup = tx.prepare_cached(
                "INSERT OR REPLACE INTO supersessions (target, by, by_leaf) VALUES (?1, ?2, ?3)",
            )?;
            let mut cmp =
                tx.prepare_cached("INSERT OR IGNORE INTO compare (target) VALUES (?1)")?;
            for (t, by, leaf) in &b.supersessions {
                sup.execute(params![*t as i64, *by as i64, &leaf[..]])?;
                cmp.execute([*t as i64])?;
            }
            for (table, list) in [("alarms", &b.alarms), ("notices", &b.notices)] {
                let mut ins = tx.prepare_cached(&format!(
                    "INSERT INTO {table} (found_at, idx, what) VALUES (?1, ?2, ?3)"
                ))?;
                for a in list {
                    ins.execute(params![
                        a.found_at as i64,
                        a.index.map(|i| i as i64),
                        a.what
                    ])?;
                }
            }
        }
        tx.commit()
    }
}
