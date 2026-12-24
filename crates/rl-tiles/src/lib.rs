//! C2SP `tlog-tiles`: tile coordinates and paths, tile and entry-bundle encoding, which tiles
//! change when the tree grows, and a [`HashReader`] that builds proofs from tiles.
//!
//! A hash tile at tile level `L` and index `N` holds up to 256 consecutive stored hashes at
//! Merkle level `8·L`, starting at hash index `256·N`. Full tiles never change. The right edge of
//! each level is a partial tile of width `W < 256`, published at `<path>.p/<W>`.
//!
//! **Tiles are untrusted input.** [`TileHashReader`] does not authenticate them; callers must
//! verify every proof built from fetched tiles against a signed root hash (which
//! `rl_merkle::verify_inclusion` / `verify_consistency` do).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cell::RefCell;
use core::fmt;
use rl_merkle::{Hash, HashReader, NodeId, ReadError, node_hash};

/// Merkle levels per tile level.
pub const TILE_HEIGHT: u8 = 8;
/// Hashes (or entries) in a full tile.
pub const TILE_WIDTH: u64 = 1 << TILE_HEIGHT;
/// Largest entry an entry bundle can hold.
pub const MAX_ENTRY_SIZE: usize = u16::MAX as usize;

/// A hash tile or entry bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tile {
    /// Tile level (Merkle level `8·level`). Ignored for entry bundles, which are always 0.
    pub level: u8,
    pub index: u64,
    /// Number of hashes, 1–256. 256 means a full tile.
    pub width: u16,
}

impl Tile {
    pub fn is_full(&self) -> bool {
        self.width as u64 == TILE_WIDTH
    }

    /// Path of this hash tile, e.g. `tile/0/x001/x234/067.p/12`.
    pub fn path(&self) -> String {
        format!("tile/{}/{}", self.level, self.suffix())
    }

    /// Path of the entry bundle with this index and width, e.g. `tile/entries/005`.
    pub fn entries_path(&self) -> String {
        format!("tile/entries/{}", self.suffix())
    }

    fn suffix(&self) -> String {
        let mut s = format_index(self.index);
        if !self.is_full() {
            s.push_str(&format!(".p/{}", self.width));
        }
        s
    }

    /// Parses a hash-tile or entry-bundle path. Returns the tile and whether it is an entry
    /// bundle.
    pub fn parse_path(path: &str) -> Result<(Tile, bool), PathError> {
        let rest = path.strip_prefix("tile/").ok_or(PathError)?;
        let (level, entries, rest) = if let Some(r) = rest.strip_prefix("entries/") {
            (0u8, true, r)
        } else {
            let (l, r) = rest.split_once('/').ok_or(PathError)?;
            (
                parse_decimal(l).filter(|&l| l <= 7).ok_or(PathError)? as u8,
                false,
                r,
            )
        };
        let (idx, width) = match rest.split_once(".p/") {
            Some((i, w)) => {
                let w = parse_decimal(w)
                    .filter(|&w| (1..TILE_WIDTH).contains(&w))
                    .ok_or(PathError)?;
                (i, w as u16)
            }
            None => (rest, TILE_WIDTH as u16),
        };
        let index = parse_index(idx).ok_or(PathError)?;
        Ok((
            Tile {
                level,
                index,
                width,
            },
            entries,
        ))
    }

    /// Stored hashes in this tile, left to right.
    pub fn node_ids(&self) -> impl Iterator<Item = NodeId> + '_ {
        let base = self.index * TILE_WIDTH;
        (0..self.width as u64).map(move |j| NodeId::new(self.level * TILE_HEIGHT, base + j))
    }
}

impl fmt::Display for Tile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.path())
    }
}

/// A path that is not a valid tile path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathError;

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid tile path")
    }
}

impl core::error::Error for PathError {}

/// Formats a tile index as 3-digit groups, `x`-prefixed on all but the last: `1234067` →
/// `x001/x234/067`.
pub fn format_index(mut n: u64) -> String {
    let mut groups = Vec::new();
    loop {
        groups.push(n % 1000);
        n /= 1000;
        if n == 0 {
            break;
        }
    }
    let mut s = String::new();
    for (i, g) in groups.iter().rev().enumerate() {
        if i + 1 < groups.len() {
            s.push_str(&format!("x{g:03}/"));
        } else {
            s.push_str(&format!("{g:03}"));
        }
    }
    s
}

fn parse_index(s: &str) -> Option<u64> {
    let parts: Vec<&str> = s.split('/').collect();
    let mut n: u64 = 0;
    for (i, p) in parts.iter().enumerate() {
        let last = i + 1 == parts.len();
        let digits = if last { *p } else { p.strip_prefix('x')? };
        if digits.len() != 3 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        // Canonical form: no leading zero group.
        if i == 0 && !last && digits == "000" {
            return None;
        }
        n = n.checked_mul(1000)?.checked_add(digits.parse().ok()?)?;
    }
    Some(n)
}

fn parse_decimal(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

/// Number of stored hashes at tile level `level` in a tree of `size`.
fn stored_at(level: u8, size: u64) -> u64 {
    let shift = level as u32 * TILE_HEIGHT as u32;
    if shift >= 64 { 0 } else { size >> shift }
}

/// The tile at `level`/`index` as it exists in a tree of `size`, if any.
pub fn tile_at(level: u8, index: u64, size: u64) -> Option<Tile> {
    let count = stored_at(level, size);
    let start = index.checked_mul(TILE_WIDTH)?;
    if start >= count {
        return None;
    }
    let width = (count - start).min(TILE_WIDTH) as u16;
    Some(Tile {
        level,
        index,
        width,
    })
}

/// The tile holding the stored hashes needed for node `id` in a tree of `size`.
pub fn tile_for_node(id: NodeId, size: u64) -> Option<Tile> {
    let level = id.level / TILE_HEIGHT;
    let k = id.level % TILE_HEIGHT;
    let first = id.index << k;
    tile_at(level, first / TILE_WIDTH, size)
}

/// Hash tiles that exist at `new` but not (with the same width) at `old`, lowest level first.
/// These are exactly the files to write when the tree grows from `old` to `new`.
pub fn new_tiles(old: u64, new: u64) -> Vec<Tile> {
    let mut out = Vec::new();
    if new <= old {
        return out;
    }
    let mut level = 0u8;
    loop {
        let count_new = stored_at(level, new);
        if count_new == 0 {
            break;
        }
        let count_old = stored_at(level, old);
        if count_new > count_old {
            for index in count_old / TILE_WIDTH..=(count_new - 1) / TILE_WIDTH {
                out.push(tile_at(level, index, new).expect("in range"));
            }
        }
        level += 1;
    }
    out
}

/// Entry bundles to write when the tree grows from `old` to `new`.
pub fn new_entry_bundles(old: u64, new: u64) -> Vec<Tile> {
    new_tiles(old, new)
        .into_iter()
        .filter(|t| t.level == 0)
        .collect()
}

/// Encodes hashes as tile data.
pub fn encode_hash_tile(hashes: &[Hash]) -> Vec<u8> {
    hashes.concat()
}

/// Decodes tile data, checking it holds exactly `tile.width` hashes.
pub fn decode_hash_tile(tile: Tile, data: &[u8]) -> Result<Vec<Hash>, ReadError> {
    if data.len() != tile.width as usize * 32 {
        return Err(ReadError(format!(
            "tile {tile}: {} bytes, want {}",
            data.len(),
            tile.width as usize * 32
        )));
    }
    Ok(data
        .chunks_exact(32)
        .map(|c| c.try_into().unwrap())
        .collect())
}

/// Builds the data of `tile` from a reader that has every hash in it.
pub fn read_tile_data<R: HashReader + ?Sized>(r: &R, tile: Tile) -> Result<Vec<u8>, ReadError> {
    let ids: Vec<NodeId> = tile.node_ids().collect();
    Ok(encode_hash_tile(&r.read_hashes(&ids)?))
}

/// Encodes entries as an entry bundle: each entry prefixed by its length as big-endian `u16`.
pub fn encode_entry_bundle<E: AsRef<[u8]>>(entries: &[E]) -> Result<Vec<u8>, EntryTooLarge> {
    let mut out = Vec::new();
    for e in entries {
        let e = e.as_ref();
        if e.len() > MAX_ENTRY_SIZE {
            return Err(EntryTooLarge(e.len()));
        }
        out.extend_from_slice(&(e.len() as u16).to_be_bytes());
        out.extend_from_slice(e);
    }
    Ok(out)
}

/// Decodes an entry bundle, checking it holds exactly `tile.width` entries.
pub fn decode_entry_bundle(tile: Tile, mut data: &[u8]) -> Result<Vec<Vec<u8>>, ReadError> {
    let mut out = Vec::with_capacity(tile.width as usize);
    while !data.is_empty() {
        if data.len() < 2 {
            return Err(ReadError(format!(
                "entry bundle {}: truncated length",
                tile.index
            )));
        }
        let n = u16::from_be_bytes([data[0], data[1]]) as usize;
        data = &data[2..];
        if data.len() < n {
            return Err(ReadError(format!(
                "entry bundle {}: truncated entry",
                tile.index
            )));
        }
        out.push(data[..n].to_vec());
        data = &data[n..];
    }
    if out.len() != tile.width as usize {
        return Err(ReadError(format!(
            "entry bundle {}: {} entries, want {}",
            tile.index,
            out.len(),
            tile.width
        )));
    }
    Ok(out)
}

/// An entry larger than [`MAX_ENTRY_SIZE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntryTooLarge(pub usize);

impl fmt::Display for EntryTooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "entry of {} bytes exceeds {MAX_ENTRY_SIZE}", self.0)
    }
}

impl core::error::Error for EntryTooLarge {}

/// Fetches tile data (from object storage, HTTP, a local directory, ...).
pub trait TileFetcher {
    /// Returns the bytes of each tile, in order.
    fn fetch_tiles(&self, tiles: &[Tile]) -> Result<Vec<Vec<u8>>, ReadError>;
}

/// Hash of a complete subtree from its `2^k` leftmost-level hashes.
fn complete_hash(hashes: &[Hash]) -> Hash {
    debug_assert!(hashes.len().is_power_of_two());
    let mut level: Vec<Hash> = hashes.to_vec();
    while level.len() > 1 {
        level = level
            .chunks_exact(2)
            .map(|p| node_hash(&p[0], &p[1]))
            .collect();
    }
    level[0]
}

/// A [`HashReader`] over tiles for a tree of a fixed size. Caches fetched tiles.
///
/// Tiles are **not authenticated**; verify the resulting proofs against a signed root.
pub struct TileHashReader<F> {
    size: u64,
    fetcher: F,
    cache: RefCell<BTreeMap<Tile, Vec<Hash>>>,
}

impl<F: TileFetcher> TileHashReader<F> {
    pub fn new(size: u64, fetcher: F) -> Self {
        Self {
            size,
            fetcher,
            cache: RefCell::new(BTreeMap::new()),
        }
    }

    pub fn size(&self) -> u64 {
        self.size
    }
}

impl<F: TileFetcher> HashReader for TileHashReader<F> {
    fn read_hashes(&self, ids: &[NodeId]) -> Result<Vec<Hash>, ReadError> {
        // Work out which tiles we need and fetch the missing ones in one call.
        let mut plan = Vec::with_capacity(ids.len());
        let mut missing = Vec::new();
        for &id in ids {
            if id.end() > self.size {
                return Err(ReadError(format!(
                    "node {id:?} is not complete in a tree of {}",
                    self.size
                )));
            }
            let tile = tile_for_node(id, self.size)
                .ok_or_else(|| ReadError(format!("no tile for {id:?}")))?;
            if !self.cache.borrow().contains_key(&tile) && !missing.contains(&tile) {
                missing.push(tile);
            }
            plan.push((id, tile));
        }
        if !missing.is_empty() {
            let data = self.fetcher.fetch_tiles(&missing)?;
            if data.len() != missing.len() {
                return Err(ReadError(
                    "fetcher returned wrong number of tiles".to_string(),
                ));
            }
            let mut cache = self.cache.borrow_mut();
            for (t, d) in missing.into_iter().zip(data) {
                cache.insert(t, decode_hash_tile(t, &d)?);
            }
        }
        let cache = self.cache.borrow();
        plan.into_iter()
            .map(|(id, tile)| {
                let hashes = &cache[&tile];
                let k = id.level % TILE_HEIGHT;
                let start = ((id.index << k) - tile.index * TILE_WIDTH) as usize;
                let end = start + (1usize << k);
                let span = hashes
                    .get(start..end)
                    .ok_or_else(|| ReadError(format!("tile {tile} too narrow for {id:?}")))?;
                Ok(complete_hash(span))
            })
            .collect()
    }
}
