//! The right edge of the tree: the partial tile at each tile level, plus the partial entry
//! bundle. This is all the sequencer needs in memory to append entries, compute the new root
//! and write the new tiles.

use rl_merkle::{Hash, HashReader, NodeId, ReadError, leaf_hash, node_hash};
use rl_storage::Storage;
use rl_tiles::{TILE_HEIGHT, TILE_WIDTH, Tile, decode_entry_bundle, decode_hash_tile, tile_at};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Edge {
    size: u64,
    /// `levels[L]`: stored hashes at Merkle level `8·L`, from index `bases[L]` on.
    levels: Vec<Vec<Hash>>,
    bases: Vec<u64>,
    /// Entries from index `entries_base` on.
    entries: Vec<Vec<u8>>,
    entries_base: u64,
}

fn complete_hash(hashes: &[Hash]) -> Hash {
    let mut level = hashes.to_vec();
    while level.len() > 1 {
        level = level
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[l, r]| node_hash(l, r))
            .collect();
    }
    level[0]
}

impl Edge {
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Appends an entry; returns its index.
    pub fn push(&mut self, entry: Vec<u8>) -> u64 {
        let index = self.size;
        let mut h = leaf_hash(&entry);
        self.entries.push(entry);
        self.size += 1;
        let mut l = 0;
        loop {
            if self.levels.len() == l {
                self.levels.push(Vec::new());
                self.bases.push(0);
            }
            self.levels[l].push(h);
            let count = self.bases[l] + self.levels[l].len() as u64;
            if !count.is_multiple_of(TILE_WIDTH) {
                break;
            }
            // A tile at this level just filled: its root is the next stored hash one level up.
            let n = self.levels[l].len();
            h = complete_hash(&self.levels[l][n - TILE_WIDTH as usize..]);
            l += 1;
        }
        index
    }

    /// Drops full tiles from memory, keeping only each level's partial tile.
    pub fn trim(&mut self) {
        for (l, hashes) in self.levels.iter_mut().enumerate() {
            let count = self.bases[l] + hashes.len() as u64;
            let keep_from = count / TILE_WIDTH * TILE_WIDTH;
            hashes.drain(..(keep_from - self.bases[l]) as usize);
            self.bases[l] = keep_from;
        }
        let keep_from = self.size / TILE_WIDTH * TILE_WIDTH;
        self.entries
            .drain(..(keep_from - self.entries_base) as usize);
        self.entries_base = keep_from;
    }

    fn hashes(&self, tile: Tile) -> Result<&[Hash], ReadError> {
        let l = tile.level as usize;
        let start = tile.index * TILE_WIDTH;
        let (base, v) = match (self.bases.get(l), self.levels.get(l)) {
            (Some(b), Some(v)) => (*b, v),
            _ => return Err(ReadError(format!("edge has no level {l}"))),
        };
        if start < base {
            return Err(ReadError(format!("tile {tile} no longer in memory")));
        }
        let from = (start - base) as usize;
        v.get(from..from + tile.width as usize)
            .ok_or_else(|| ReadError(format!("tile {tile} not in edge")))
    }

    /// Data of a hash tile held in memory.
    pub fn tile_data(&self, tile: Tile) -> Result<Vec<u8>, ReadError> {
        Ok(self.hashes(tile)?.concat())
    }

    /// Data of an entry bundle held in memory.
    pub fn bundle_data(&self, tile: Tile) -> Result<Vec<u8>, ReadError> {
        let start = tile.index * TILE_WIDTH;
        if start < self.entries_base {
            return Err(ReadError(format!(
                "bundle {} no longer in memory",
                tile.index
            )));
        }
        let from = (start - self.entries_base) as usize;
        let e = self
            .entries
            .get(from..from + tile.width as usize)
            .ok_or_else(|| ReadError(format!("bundle {} not in edge", tile.index)))?;
        rl_tiles::encode_entry_bundle(e).map_err(|e| ReadError(e.to_string()))
    }

    /// Rebuilds the edge of a tree of `size` from the partial tiles in storage.
    pub async fn load<S: Storage>(storage: &S, size: u64) -> std::io::Result<Self> {
        let bad = |m: String| std::io::Error::new(std::io::ErrorKind::InvalidData, m);
        let mut edge = Edge {
            size,
            ..Default::default()
        };
        let mut level = 0u8;
        loop {
            let count = if (level as u32) * (TILE_HEIGHT as u32) >= 64 {
                0
            } else {
                size >> (level as u32 * TILE_HEIGHT as u32)
            };
            if count == 0 {
                break;
            }
            let base = count / TILE_WIDTH * TILE_WIDTH;
            let hashes = match tile_at(level, count / TILE_WIDTH, size) {
                Some(t) => {
                    let data = storage
                        .get(&t.path())
                        .await?
                        .ok_or_else(|| bad(format!("missing {t} needed to resume")))?;
                    decode_hash_tile(t, &data).map_err(|e| bad(e.0))?
                }
                None => Vec::new(),
            };
            edge.levels.push(hashes);
            edge.bases.push(base);
            level += 1;
        }
        edge.entries_base = size / TILE_WIDTH * TILE_WIDTH;
        if let Some(t) = tile_at(0, size / TILE_WIDTH, size) {
            let data = storage
                .get(&t.entries_path())
                .await?
                .ok_or_else(|| bad(format!("missing {} needed to resume", t.entries_path())))?;
            edge.entries = decode_entry_bundle(t, &data).map_err(|e| bad(e.0))?;
            for (i, e) in edge.entries.iter().enumerate() {
                if leaf_hash(e) != edge.levels[0][i] {
                    return Err(bad(format!("entry bundle {} does not match tile", t.index)));
                }
            }
        }
        Ok(edge)
    }
}

impl HashReader for Edge {
    fn read_hashes(&self, ids: &[NodeId]) -> Result<Vec<Hash>, ReadError> {
        ids.iter()
            .map(|id| {
                let l = (id.level / TILE_HEIGHT) as usize;
                let k = id.level % TILE_HEIGHT;
                let start = id.index << k;
                let base = *self
                    .bases
                    .get(l)
                    .ok_or_else(|| ReadError(format!("no level for {id:?}")))?;
                if start < base {
                    return Err(ReadError(format!("{id:?} no longer in memory")));
                }
                let from = (start - base) as usize;
                let span = self.levels[l]
                    .get(from..from + (1usize << k))
                    .ok_or_else(|| ReadError(format!("{id:?} not in edge")))?;
                Ok(complete_hash(span))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rl_merkle::{MemoryTree, tree_hash};
    use rl_storage::{CachePolicy, MemStorage};
    use rl_tiles::new_tiles;

    #[tokio::test]
    async fn edge_matches_memory_tree_and_reloads() {
        let storage = MemStorage::new();
        let mut edge = Edge::default();
        let mut tree = MemoryTree::new();
        let mut step = 1u64;
        while edge.size() < 70_000 {
            let old = edge.size();
            for i in old..old + step {
                let e = i.to_be_bytes().to_vec();
                tree.push(&e);
                edge.push(e);
            }
            let new = edge.size();
            assert_eq!(tree_hash(&edge, new).unwrap(), tree.root(), "size {new}");
            for t in new_tiles(old, new) {
                let data = edge.tile_data(t).unwrap();
                assert_eq!(data, rl_tiles::read_tile_data(&tree, t).unwrap());
                storage
                    .put(&t.path(), data, CachePolicy::Short)
                    .await
                    .unwrap();
                if t.level == 0 {
                    storage
                        .put(
                            &t.entries_path(),
                            edge.bundle_data(t).unwrap(),
                            CachePolicy::Short,
                        )
                        .await
                        .unwrap();
                }
            }
            edge.trim();
            let loaded = Edge::load(&storage, new).await.unwrap();
            assert_eq!(loaded, edge, "reload at {new}");
            step = step * 13 % 997 + 1;
        }
    }
}
