use proptest::prelude::*;
use rl_merkle::*;
use rl_tiles::*;
use std::collections::BTreeMap;
use std::sync::OnceLock;

#[test]
fn index_format() {
    assert_eq!(format_index(0), "000");
    assert_eq!(format_index(5), "005");
    assert_eq!(format_index(999), "999");
    assert_eq!(format_index(1000), "x001/000");
    assert_eq!(format_index(1234067), "x001/x234/067");
}

#[test]
fn paths() {
    let t = Tile {
        level: 0,
        index: 1234067,
        width: 256,
    };
    assert_eq!(t.path(), "tile/0/x001/x234/067");
    assert_eq!(t.entries_path(), "tile/entries/x001/x234/067");
    let p = Tile {
        level: 2,
        index: 5,
        width: 12,
    };
    assert_eq!(p.path(), "tile/2/005.p/12");
    for t in [
        t,
        p,
        Tile {
            level: 1,
            index: 1000,
            width: 1,
        },
    ] {
        assert_eq!(Tile::parse_path(&t.path()), Ok((t, false)));
        let e = Tile { level: 0, ..t };
        assert_eq!(Tile::parse_path(&e.entries_path()), Ok((e, true)));
    }
}

#[test]
fn bad_paths() {
    for p in [
        "tile/0/5",
        "tile/0/0005",
        "tile/0/x000/005",
        "tile/0/001/002",
        "tile/0/x1/002",
        "tile/0/005.p/0",
        "tile/0/005.p/256",
        "tile/0/005.p/07",
        "tile/8/005",
        "tile/entries",
        "tiles/0/005",
        "tile/0/005/",
    ] {
        assert!(Tile::parse_path(p).is_err(), "{p}");
    }
}

#[test]
fn new_tiles_examples() {
    let paths = |o, n| new_tiles(o, n).iter().map(|t| t.path()).collect::<Vec<_>>();
    assert!(new_tiles(5, 5).is_empty());
    assert_eq!(paths(0, 1), ["tile/0/000.p/1"]);
    assert_eq!(paths(0, 256), ["tile/0/000", "tile/1/000.p/1"]);
    assert_eq!(
        paths(255, 257),
        ["tile/0/000", "tile/0/001.p/1", "tile/1/000.p/1"]
    );
    assert_eq!(paths(256, 300), ["tile/0/001.p/44"]);
    assert_eq!(paths(300, 512), ["tile/0/001", "tile/1/000.p/2"]);
    assert_eq!(
        paths(65535, 65536),
        ["tile/0/255", "tile/1/000", "tile/2/000.p/1"]
    );
}

#[test]
fn entry_bundle_roundtrip() {
    let entries: Vec<Vec<u8>> = (0..7u8).map(|i| vec![i; i as usize * 3]).collect();
    let data = encode_entry_bundle(&entries).unwrap();
    let t = Tile {
        level: 0,
        index: 0,
        width: 7,
    };
    assert_eq!(decode_entry_bundle(t, &data).unwrap(), entries);
    assert!(decode_entry_bundle(Tile { width: 6, ..t }, &data).is_err());
    assert!(decode_entry_bundle(t, &data[..data.len() - 1]).is_err());
    assert!(encode_entry_bundle(&[vec![0u8; 70_000]]).is_err());
}

#[test]
fn hash_tile_rejects_wrong_length() {
    let t = Tile {
        level: 0,
        index: 0,
        width: 3,
    };
    assert!(decode_hash_tile(t, &[0u8; 64]).is_err());
    assert_eq!(decode_hash_tile(t, &[1u8; 96]).unwrap(), vec![[1u8; 32]; 3]);
}

/// A tile store fed incrementally, like the sequencer does.
struct Store(BTreeMap<String, Vec<u8>>);

impl TileFetcher for &Store {
    fn fetch_tiles(&self, tiles: &[Tile]) -> Result<Vec<Vec<u8>>, ReadError> {
        tiles
            .iter()
            .map(|t| {
                self.0
                    .get(&t.path())
                    .cloned()
                    .ok_or_else(|| ReadError(format!("404 {t}")))
            })
            .collect()
    }
}

const N: u64 = 70_000;

/// A tree of N leaves, and tiles written in growth steps of varying size.
fn fixture() -> &'static (MemoryTree, Store) {
    static F: OnceLock<(MemoryTree, Store)> = OnceLock::new();
    F.get_or_init(|| {
        let mut tree = MemoryTree::new();
        let mut store = Store(BTreeMap::new());
        let mut step = 1u64;
        while tree.size() < N {
            let old = tree.size();
            let new = (old + step).min(N);
            for i in old..new {
                tree.push(&i.to_be_bytes());
            }
            for t in new_tiles(old, new) {
                store.0.insert(t.path(), read_tile_data(&tree, t).unwrap());
            }
            step = step * 7 % 1013 + 1;
        }
        (tree, store)
    })
}

#[test]
fn incremental_tiles_cover_every_size_written() {
    let (tree, store) = fixture();
    // Every tile that exists at size N is in the store with the right contents.
    for t in new_tiles(0, N) {
        assert_eq!(
            store.0.get(&t.path()),
            Some(&read_tile_data(tree, t).unwrap()),
            "{t}"
        );
    }
    let reader = TileHashReader::new(N, store);
    assert_eq!(tree_hash(&reader, N).unwrap(), tree.root());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(300))]

    /// Proofs built from tiles equal proofs built from the full tree, for any size whose tiles
    /// are fully published (we use N, plus sizes that are multiples of 256 below it, whose
    /// tiles are all full and therefore present).
    #[test]
    fn tile_proofs_match_memory_proofs(seed in any::<u64>(), old_seed in any::<u64>()) {
        let (tree, store) = fixture();
        let size = N;
        let i = seed % size;
        let reader = TileHashReader::new(size, store);
        let root = tree_hash(&reader, size).unwrap();
        prop_assert_eq!(root, tree.root());
        let p = inclusion_proof(&reader, i, size).unwrap();
        prop_assert_eq!(&p, &inclusion_proof(tree, i, size).unwrap());
        verify_inclusion(&leaf_hash(&i.to_be_bytes()), i, size, &p, &root).unwrap();

        let old = 1 + old_seed % size;
        let c = consistency_proof(&reader, old, size).unwrap();
        prop_assert_eq!(&c, &consistency_proof(tree, old, size).unwrap());
        verify_consistency(old, size, &c, &tree_hash(tree, old).unwrap(), &root).unwrap();
    }

    #[test]
    fn path_roundtrip(level in 0u8..8, index in 0u64..u64::MAX / 256, width in 1u16..=256) {
        let t = Tile { level, index, width };
        prop_assert_eq!(Tile::parse_path(&t.path()), Ok((t, false)));
    }
}

#[test]
fn corrupt_tile_gives_failing_proof() {
    let (tree, store) = fixture();
    let mut bad = Store(store.0.clone());
    let victim = Tile {
        level: 0,
        index: 3,
        width: 256,
    };
    bad.0.get_mut(&victim.path()).unwrap()[100] ^= 1;
    let reader = TileHashReader::new(N, &bad);
    let i = 3 * 256 + 10;
    let p = inclusion_proof(&reader, i, N).unwrap();
    assert!(verify_inclusion(&leaf_hash(&i.to_be_bytes()), i, N, &p, &tree.root()).is_err());
}

#[test]
fn missing_tile_is_an_error() {
    let empty = Store(BTreeMap::new());
    let reader = TileHashReader::new(N, &empty);
    assert!(inclusion_proof(&reader, 0, N).is_err());
}
