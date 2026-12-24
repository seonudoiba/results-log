//! Proofs built from the tiles in storage.
//!
//! Proof construction in `rl_merkle` is synchronous; storage is async. We first run the proof
//! against a recording reader to learn which stored hashes it needs, fetch those tiles, then
//! run it again over the fetched tiles.

use rl_merkle::{Hash, HashReader, NodeId, ReadError};
use rl_storage::Storage;
use rl_tiles::{TILE_WIDTH, Tile, TileFetcher, TileHashReader, tile_for_node};
use std::cell::RefCell;
use std::collections::BTreeMap;

#[derive(Default)]
struct Recorder(RefCell<Vec<NodeId>>);

impl HashReader for Recorder {
    fn read_hashes(&self, ids: &[NodeId]) -> Result<Vec<Hash>, ReadError> {
        self.0.borrow_mut().extend_from_slice(ids);
        Ok(vec![[0u8; 32]; ids.len()])
    }
}

struct Fetched(BTreeMap<Tile, Vec<u8>>);

impl TileFetcher for &Fetched {
    fn fetch_tiles(&self, tiles: &[Tile]) -> Result<Vec<Vec<u8>>, ReadError> {
        tiles
            .iter()
            .map(|t| {
                self.0
                    .get(t)
                    .cloned()
                    .ok_or_else(|| ReadError(format!("tile {t} not fetched")))
            })
            .collect()
    }
}

/// Reads a tile at the width it has in a tree of some size. A partial tile may have been
/// superseded by a wider one, or by the full tile, so fall back to those and truncate.
pub async fn fetch_tile<S: Storage>(storage: &S, t: Tile) -> std::io::Result<Vec<u8>> {
    if let Some(d) = storage.get(&t.path()).await? {
        return Ok(d);
    }
    let full = Tile {
        width: TILE_WIDTH as u16,
        ..t
    };
    if let Some(d) = storage.get(&full.path()).await?
        && d.len() >= t.width as usize * 32
    {
        return Ok(d[..t.width as usize * 32].to_vec());
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        format!("tile {t} not in storage"),
    ))
}

/// Runs `f` (a proof or root computation) over the tiles in storage for a tree of `size`.
pub async fn with_tiles<S, T, F>(storage: &S, size: u64, f: F) -> Result<T, String>
where
    S: Storage,
    F: Fn(&dyn HashReader) -> Result<T, rl_merkle::Error>,
{
    let rec = Recorder::default();
    f(&rec).map_err(|e| e.to_string())?;
    let mut tiles: Vec<Tile> = Vec::new();
    for id in rec.0.into_inner() {
        let t =
            tile_for_node(id, size).ok_or_else(|| format!("no tile for {id:?} at size {size}"))?;
        if !tiles.contains(&t) {
            tiles.push(t);
        }
    }
    let mut fetched = BTreeMap::new();
    for t in tiles {
        fetched.insert(t, fetch_tile(storage, t).await.map_err(|e| e.to_string())?);
    }
    let fetched = Fetched(fetched);
    let reader = TileHashReader::new(size, &fetched);
    f(&reader).map_err(|e| e.to_string())
}

/// Reads entries `[from, to)` of a tree of `size` from the entry bundles in storage.
///
/// Bundles are not authenticated here: callers must check the entries against a signed root
/// (as [`crate::follow`] does), or trust their own storage (as the sequencer does on replay).
pub async fn read_entries<S: Storage>(
    storage: &S,
    from: u64,
    to: u64,
    size: u64,
) -> std::io::Result<Vec<Vec<u8>>> {
    let bad = |m: String| std::io::Error::new(std::io::ErrorKind::InvalidData, m);
    let mut out = Vec::with_capacity(to.saturating_sub(from) as usize);
    if from >= to {
        return Ok(out);
    }
    if to > size {
        return Err(bad(format!(
            "entries up to {to} requested from a tree of {size}"
        )));
    }
    for n in from / TILE_WIDTH..=(to - 1) / TILE_WIDTH {
        let t = rl_tiles::tile_at(0, n, size).expect("bundle within size");
        let data = match storage.get(&t.entries_path()).await? {
            Some(d) => rl_tiles::decode_entry_bundle(t, &d),
            None => {
                // The partial bundle may have been superseded by a wider or full one.
                let full = Tile {
                    width: TILE_WIDTH as u16,
                    ..t
                };
                let d = storage.get(&full.entries_path()).await?.ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        format!("entry bundle {} not in storage", t.entries_path()),
                    )
                })?;
                let mut all = Vec::new();
                let mut rest = &d[..];
                while rest.len() >= 2 && all.len() < t.width as usize {
                    let len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
                    if rest.len() < 2 + len {
                        break;
                    }
                    all.push(rest[2..2 + len].to_vec());
                    rest = &rest[2 + len..];
                }
                if all.len() == t.width as usize {
                    Ok(all)
                } else {
                    Err(ReadError(format!(
                        "bundle {} too short",
                        full.entries_path()
                    )))
                }
            }
        }
        .map_err(|e| bad(e.0))?;
        let base = n * TILE_WIDTH;
        for (j, e) in data.into_iter().enumerate() {
            let i = base + j as u64;
            if i >= from && i < to {
                out.push(e);
            }
        }
    }
    Ok(out)
}
