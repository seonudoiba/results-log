use proptest::prelude::*;
use rl_merkle::*;

/// The 8 leaves used by the Certificate Transparency test suites.
fn ct_leaves() -> Vec<Vec<u8>> {
    [
        "",
        "00",
        "10",
        "2021",
        "3031",
        "40414243",
        "5051525354555657",
        "606162636465666768696a6b6c6d6e6f",
    ]
    .iter()
    .map(|h| hex::decode(h).unwrap())
    .collect()
}

const CT_ROOTS: [&str; 8] = [
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
];

// ---- Reference implementation, written directly from RFC 6962 §2.1 ----

fn ref_mth(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        0 => EMPTY_ROOT,
        1 => leaves[0],
        n => {
            let k = largest_pow2_lt(n);
            node_hash(&ref_mth(&leaves[..k]), &ref_mth(&leaves[k..]))
        }
    }
}

fn largest_pow2_lt(n: usize) -> usize {
    let mut k = 1;
    while k * 2 < n {
        k *= 2;
    }
    k
}

fn ref_path(m: usize, leaves: &[Hash]) -> Vec<Hash> {
    let n = leaves.len();
    if n <= 1 {
        return vec![];
    }
    let k = largest_pow2_lt(n);
    if m < k {
        let mut p = ref_path(m, &leaves[..k]);
        p.push(ref_mth(&leaves[k..]));
        p
    } else {
        let mut p = ref_path(m - k, &leaves[k..]);
        p.push(ref_mth(&leaves[..k]));
        p
    }
}

fn ref_subproof(m: usize, leaves: &[Hash], b: bool) -> Vec<Hash> {
    let n = leaves.len();
    if m == n {
        return if b { vec![] } else { vec![ref_mth(leaves)] };
    }
    let k = largest_pow2_lt(n);
    if m <= k {
        let mut p = ref_subproof(m, &leaves[..k], b);
        p.push(ref_mth(&leaves[k..]));
        p
    } else {
        let mut p = ref_subproof(m - k, &leaves[k..], false);
        p.push(ref_mth(&leaves[..k]));
        p
    }
}

fn build(n: u64) -> (MemoryTree, Vec<Hash>) {
    let mut t = MemoryTree::new();
    let mut hs = Vec::new();
    for i in 0..n {
        let h = leaf_hash(&i.to_be_bytes());
        t.push_leaf_hash(h);
        hs.push(h);
    }
    (t, hs)
}

// ---- Vectors ----

#[test]
fn empty_root() {
    assert_eq!(MemoryTree::new().root(), EMPTY_ROOT);
}

#[test]
fn ct_vector_roots() {
    let mut t = MemoryTree::new();
    for (i, leaf) in ct_leaves().iter().enumerate() {
        t.push(leaf);
        assert_eq!(hex::encode(t.root()), CT_ROOTS[i], "root at size {}", i + 1);
    }
}

#[test]
fn ct_vector_reference_agrees() {
    let hs: Vec<Hash> = ct_leaves().iter().map(|l| leaf_hash(l)).collect();
    for n in 1..=8 {
        assert_eq!(hex::encode(ref_mth(&hs[..n])), CT_ROOTS[n - 1]);
    }
}

// ---- Exhaustive small trees ----

#[test]
fn exhaustive_small() {
    let (t, hs) = build(70);
    for size in 1..=70u64 {
        let root = tree_hash(&t, size).unwrap();
        assert_eq!(root, ref_mth(&hs[..size as usize]));
        for i in 0..size {
            let p = inclusion_proof(&t, i, size).unwrap();
            assert_eq!(
                p,
                ref_path(i as usize, &hs[..size as usize]),
                "path {i}/{size}"
            );
            assert_eq!(p.len(), inclusion_proof_len(i, size));
            verify_inclusion(&hs[i as usize], i, size, &p, &root).unwrap();
        }
        for old in 1..=size {
            let p = consistency_proof(&t, old, size).unwrap();
            if old < size {
                assert_eq!(p, ref_subproof(old as usize, &hs[..size as usize], true));
            }
            let old_root = tree_hash(&t, old).unwrap();
            verify_consistency(old, size, &p, &old_root, &root)
                .unwrap_or_else(|e| panic!("consistency {old}->{size}: {e}"));
        }
    }
}

#[test]
fn rejects_out_of_range() {
    let (t, hs) = build(5);
    assert_eq!(inclusion_proof(&t, 5, 5), Err(Error::OutOfRange));
    assert_eq!(consistency_proof(&t, 6, 5), Err(Error::OutOfRange));
    let root = t.root();
    assert_eq!(
        verify_inclusion(&hs[0], 5, 5, &[], &root),
        Err(Error::OutOfRange)
    );
}

#[test]
fn rejects_wrong_lengths() {
    let (t, hs) = build(13);
    let root = t.root();
    let mut p = inclusion_proof(&t, 6, 13).unwrap();
    p.push([0; 32]);
    assert!(verify_inclusion(&hs[6], 6, 13, &p, &root).is_err());
    p.truncate(p.len() - 2);
    assert!(verify_inclusion(&hs[6], 6, 13, &p, &root).is_err());

    let old_root = tree_hash(&t, 5).unwrap();
    let mut c = consistency_proof(&t, 5, 13).unwrap();
    c.push([0; 32]);
    assert!(verify_consistency(5, 13, &c, &old_root, &root).is_err());
    assert!(verify_consistency(5, 13, &[], &old_root, &root).is_err());
}

#[test]
fn single_leaf_tree() {
    let (t, hs) = build(1);
    assert!(inclusion_proof(&t, 0, 1).unwrap().is_empty());
    verify_inclusion(&hs[0], 0, 1, &[], &t.root()).unwrap();
}

#[test]
fn subtrees_cover_range_exactly() {
    for lo in 0..64u64 {
        for hi in lo + 1..=80 {
            let s = subtrees(lo, hi);
            let mut at = lo;
            for id in s {
                assert_eq!(id.start(), at);
                at = id.end();
            }
            assert_eq!(at, hi);
        }
    }
}

// ---- Property tests on bigger trees ----

fn shared_tree() -> &'static (MemoryTree, Vec<Hash>) {
    use std::sync::OnceLock;
    static T: OnceLock<(MemoryTree, Vec<Hash>)> = OnceLock::new();
    T.get_or_init(|| build(1 << 17))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    #[test]
    fn inclusion_verifies_and_bitflips_fail(
        size in 1u64..(1 << 17),
        idx_seed in any::<u64>(),
        flip in any::<(usize, u8)>(),
    ) {
        let (t, hs) = shared_tree();
        let i = idx_seed % size;
        let root = tree_hash(t, size).unwrap();
        let p = inclusion_proof(t, i, size).unwrap();
        prop_assert!(verify_inclusion(&hs[i as usize], i, size, &p, &root).is_ok());

        // Flip one bit in the leaf, the root or a proof hash.
        let bit = 1u8 << (flip.1 % 8);
        let mut leaf = hs[i as usize];
        leaf[flip.0 % 32] ^= bit;
        prop_assert!(verify_inclusion(&leaf, i, size, &p, &root).is_err());
        let mut bad_root = root;
        bad_root[flip.0 % 32] ^= bit;
        prop_assert!(verify_inclusion(&hs[i as usize], i, size, &p, &bad_root).is_err());
        if !p.is_empty() {
            let mut q = p.clone();
            let j = flip.0 % q.len();
            q[j][flip.0 % 32] ^= bit;
            prop_assert!(verify_inclusion(&hs[i as usize], i, size, &q, &root).is_err());
        }
        // Wrong index fails (unless it happens to be the same leaf position).
        if size > 1 {
            let other = (i + 1) % size;
            prop_assert!(verify_inclusion(&hs[i as usize], other, size, &p, &root).is_err());
        }
    }

    #[test]
    fn consistency_verifies_and_bitflips_fail(
        a in 1u64..(1 << 17),
        b in 1u64..(1 << 17),
        flip in any::<(usize, u8)>(),
    ) {
        let (t, _) = shared_tree();
        let (old, new) = if a <= b { (a, b) } else { (b, a) };
        let old_root = tree_hash(t, old).unwrap();
        let new_root = tree_hash(t, new).unwrap();
        let p = consistency_proof(t, old, new).unwrap();
        prop_assert!(verify_consistency(old, new, &p, &old_root, &new_root).is_ok());

        let bit = 1u8 << (flip.1 % 8);
        if old < new {
            let mut bad = old_root;
            bad[flip.0 % 32] ^= bit;
            prop_assert!(verify_consistency(old, new, &p, &bad, &new_root).is_err());
            let mut bad = new_root;
            bad[flip.0 % 32] ^= bit;
            prop_assert!(verify_consistency(old, new, &p, &old_root, &bad).is_err());
            if !p.is_empty() {
                let mut q = p.clone();
                let j = flip.0 % q.len();
                q[j][flip.0 % 32] ^= bit;
                prop_assert!(verify_consistency(old, new, &q, &old_root, &new_root).is_err());
            }
        }
    }
}
