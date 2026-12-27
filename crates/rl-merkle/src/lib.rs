//! RFC 6962 / RFC 9162 Merkle tree hashing, tree math, and inclusion and consistency proofs.
//!
//! The tree is addressed by **stored hashes**: the hash of a *complete* subtree is identified by a
//! [`NodeId`] `(level, index)` and covers leaves `index·2^level .. (index+1)·2^level`. Level 0 holds
//! leaf hashes. Proof construction reads stored hashes through a [`HashReader`], so the same code
//! works over an in-memory tree ([`MemoryTree`]), a database, or static tiles.
//!
//! Proof verification needs no reader and no I/O.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt;
use sha2::{Digest, Sha256};

/// A SHA-256 hash.
pub type Hash = [u8; 32];

/// Hash of the empty tree: `SHA-256("")`.
pub const EMPTY_ROOT: Hash = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];

/// `SHA-256(0x00 ‖ data)`.
pub fn leaf_hash(data: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(data);
    h.finalize().into()
}

/// `SHA-256(0x01 ‖ left ‖ right)`.
pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// A complete subtree: `level` (height, 0 = leaf) and `index` among subtrees of that level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId {
    pub level: u8,
    pub index: u64,
}

impl NodeId {
    pub const fn new(level: u8, index: u64) -> Self {
        Self { level, index }
    }
    /// First leaf covered.
    pub const fn start(&self) -> u64 {
        self.index << self.level
    }
    /// One past the last leaf covered.
    pub const fn end(&self) -> u64 {
        (self.index + 1) << self.level
    }
}

/// Errors from proof construction or verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The index or size is out of range for the tree.
    OutOfRange,
    /// The proof has the wrong number of hashes.
    WrongProofLength,
    /// The proof does not lead to the expected root.
    RootMismatch,
    /// The hash reader could not supply a hash.
    Read(ReadError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::OutOfRange => f.write_str("index or tree size out of range"),
            Error::WrongProofLength => f.write_str("proof has the wrong length"),
            Error::RootMismatch => f.write_str("proof does not match the root hash"),
            Error::Read(e) => write!(f, "reading stored hash: {e}"),
        }
    }
}

impl core::error::Error for Error {}

/// A failure to read stored hashes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadError(pub alloc::string::String);

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<ReadError> for Error {
    fn from(e: ReadError) -> Self {
        Error::Read(e)
    }
}

/// A source of stored (complete-subtree) hashes.
pub trait HashReader {
    /// Returns the hashes for `ids`, in the same order. Every id is a complete subtree of the
    /// tree being read.
    fn read_hashes(&self, ids: &[NodeId]) -> Result<Vec<Hash>, ReadError>;
}

impl<R: HashReader + ?Sized> HashReader for &R {
    fn read_hashes(&self, ids: &[NodeId]) -> Result<Vec<Hash>, ReadError> {
        (**self).read_hashes(ids)
    }
}

/// Largest power of two strictly less than `n` (`n ≥ 2`).
fn split_point(n: u64) -> u64 {
    debug_assert!(n >= 2);
    1u64 << (63 - (n - 1).leading_zeros())
}

/// Decomposes the leaf range `lo..hi` into maximal complete subtrees, left to right.
///
/// Valid for ranges that arise in RFC 6962 recursion (and for any `lo..hi`); the subtrees are
/// aligned, so each is a stored hash.
pub fn subtrees(mut lo: u64, hi: u64) -> Vec<NodeId> {
    let mut out = Vec::new();
    while lo < hi {
        // Largest aligned block starting at lo that fits in lo..hi.
        let align = if lo == 0 { 63 } else { lo.trailing_zeros() };
        let fit = 63 - (hi - lo).leading_zeros();
        let level = align.min(fit) as u8;
        out.push(NodeId::new(level, lo >> level));
        lo += 1u64 << level;
    }
    out
}

/// Hash of the leaf range `lo..hi` (RFC 6962 MTH), from stored hashes.
pub fn range_hash<R: HashReader + ?Sized>(r: &R, lo: u64, hi: u64) -> Result<Hash, Error> {
    if lo >= hi {
        return Err(Error::OutOfRange);
    }
    let ids = subtrees(lo, hi);
    let hashes = r.read_hashes(&ids)?;
    if hashes.len() != ids.len() {
        return Err(Error::Read(ReadError(
            "reader returned wrong number of hashes".into(),
        )));
    }
    Ok(fold_right(&hashes))
}

/// Combines subtree hashes listed left to right into one range hash.
fn fold_right(hashes: &[Hash]) -> Hash {
    let mut it = hashes.iter().rev();
    let mut acc = *it.next().expect("non-empty");
    for h in it {
        acc = node_hash(h, &acc);
    }
    acc
}

/// Root hash of a tree of `size` leaves.
pub fn tree_hash<R: HashReader + ?Sized>(r: &R, size: u64) -> Result<Hash, Error> {
    if size == 0 {
        return Ok(EMPTY_ROOT);
    }
    range_hash(r, 0, size)
}

/// Inclusion proof for leaf `index` in a tree of `size` leaves (RFC 6962 §2.1.1 PATH).
pub fn inclusion_proof<R: HashReader + ?Sized>(
    r: &R,
    index: u64,
    size: u64,
) -> Result<Vec<Hash>, Error> {
    if index >= size {
        return Err(Error::OutOfRange);
    }
    // Collect ranges bottom-up (RFC appends sibling after the recursive part).
    let mut ranges = Vec::new();
    let (mut lo, mut hi, mut m) = (0u64, size, index);
    while hi - lo > 1 {
        let k = split_point(hi - lo);
        if m < k {
            ranges.push((lo + k, hi));
            hi = lo + k;
        } else {
            ranges.push((lo, lo + k));
            lo += k;
            m -= k;
        }
    }
    ranges.reverse();
    hashes_for_ranges(r, &ranges)
}

/// Consistency proof from a tree of `old` leaves to one of `new` leaves (RFC 6962 §2.1.2).
/// Empty when `old == 0` or `old == new`.
pub fn consistency_proof<R: HashReader + ?Sized>(
    r: &R,
    old: u64,
    new: u64,
) -> Result<Vec<Hash>, Error> {
    if old > new {
        return Err(Error::OutOfRange);
    }
    if old == 0 || old == new {
        return Ok(Vec::new());
    }
    let mut ranges = Vec::new();
    let (mut lo, mut hi, mut m, mut b) = (0u64, new, old, true);
    loop {
        let n = hi - lo;
        if m == n {
            if !b {
                ranges.push((lo, hi));
            }
            break;
        }
        let k = split_point(n);
        if m <= k {
            ranges.push((lo + k, hi));
            hi = lo + k;
        } else {
            ranges.push((lo, lo + k));
            lo += k;
            m -= k;
            b = false;
        }
    }
    ranges.reverse();
    hashes_for_ranges(r, &ranges)
}

/// Reads all ranges in one call to the reader.
fn hashes_for_ranges<R: HashReader + ?Sized>(
    r: &R,
    ranges: &[(u64, u64)],
) -> Result<Vec<Hash>, Error> {
    let mut ids = Vec::new();
    let mut counts = Vec::with_capacity(ranges.len());
    for &(lo, hi) in ranges {
        let s = subtrees(lo, hi);
        counts.push(s.len());
        ids.extend(s);
    }
    let hashes = r.read_hashes(&ids)?;
    if hashes.len() != ids.len() {
        return Err(Error::Read(ReadError(
            "reader returned wrong number of hashes".into(),
        )));
    }
    let mut out = Vec::with_capacity(ranges.len());
    let mut at = 0;
    for c in counts {
        out.push(fold_right(&hashes[at..at + c]));
        at += c;
    }
    Ok(out)
}

/// Length of an inclusion proof for `index` in a tree of `size`.
pub fn inclusion_proof_len(index: u64, size: u64) -> usize {
    let (mut lo, mut hi, mut m, mut n) = (0u64, size, index, 0);
    while hi - lo > 1 {
        let k = split_point(hi - lo);
        if m < k {
            hi = lo + k;
        } else {
            lo += k;
            m -= k;
        }
        n += 1;
    }
    n
}

/// Verifies an inclusion proof (RFC 9162 §2.1.3.2).
pub fn verify_inclusion(
    leaf: &Hash,
    index: u64,
    size: u64,
    proof: &[Hash],
    root: &Hash,
) -> Result<(), Error> {
    if index >= size {
        return Err(Error::OutOfRange);
    }
    let (mut f, mut s) = (index, size - 1);
    let mut r = *leaf;
    for p in proof {
        if s == 0 {
            return Err(Error::WrongProofLength);
        }
        if f & 1 == 1 || f == s {
            r = node_hash(p, &r);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            r = node_hash(&r, p);
        }
        f >>= 1;
        s >>= 1;
    }
    if s != 0 {
        return Err(Error::WrongProofLength);
    }
    if &r != root {
        return Err(Error::RootMismatch);
    }
    Ok(())
}

/// Verifies a consistency proof between `(old, old_root)` and `(new, new_root)` (RFC 9162 §2.1.4.2).
pub fn verify_consistency(
    old: u64,
    new: u64,
    proof: &[Hash],
    old_root: &Hash,
    new_root: &Hash,
) -> Result<(), Error> {
    if old > new {
        return Err(Error::OutOfRange);
    }
    if old == new {
        if !proof.is_empty() {
            return Err(Error::WrongProofLength);
        }
        return if old_root == new_root {
            Ok(())
        } else {
            Err(Error::RootMismatch)
        };
    }
    if old == 0 {
        // Every tree extends the empty tree.
        return if proof.is_empty() {
            Ok(())
        } else {
            Err(Error::WrongProofLength)
        };
    }
    if proof.is_empty() {
        return Err(Error::WrongProofLength);
    }
    let (first, rest): (Hash, &[Hash]) = if old.is_power_of_two() {
        (*old_root, proof)
    } else {
        (proof[0], &proof[1..])
    };
    let (mut f, mut s) = (old - 1, new - 1);
    while f & 1 == 1 {
        f >>= 1;
        s >>= 1;
    }
    let (mut fr, mut sr) = (first, first);
    for c in rest {
        if s == 0 {
            return Err(Error::WrongProofLength);
        }
        if f & 1 == 1 || f == s {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            sr = node_hash(&sr, c);
        }
        f >>= 1;
        s >>= 1;
    }
    if s != 0 {
        return Err(Error::WrongProofLength);
    }
    if &fr != old_root || &sr != new_root {
        return Err(Error::RootMismatch);
    }
    Ok(())
}

/// Appends a leaf hash to a tree's frontier: the hashes of its complete subtrees, largest
/// first (what [`subtrees`]`(0, size)` names). `size` is the tree size before the leaf.
///
/// A monitor keeps only the frontier, extends it with every entry it reads, and compares
/// [`frontier_root`] with the signed root: that proves the entries are the log's and that the
/// new tree extends the old one.
pub fn frontier_push(frontier: &mut Vec<Hash>, size: u64, leaf: Hash) {
    let mut h = leaf;
    let mut s = size;
    while s & 1 == 1 {
        let left = frontier.pop().expect("frontier matches size");
        h = node_hash(&left, &h);
        s >>= 1;
    }
    frontier.push(h);
}

/// The root of the tree a frontier describes.
pub fn frontier_root(frontier: &[Hash]) -> Hash {
    let mut it = frontier.iter().rev();
    let Some(mut r) = it.next().copied() else {
        return EMPTY_ROOT;
    };
    for f in it {
        r = node_hash(f, &r);
    }
    r
}

/// An append-only in-memory tree that keeps every stored hash.
///
/// Useful for tests and as the sequencer's working copy of the right edge.
#[derive(Clone, Debug, Default)]
pub struct MemoryTree {
    /// `levels[l][i]` = hash of complete subtree `(l, i)`.
    levels: Vec<Vec<Hash>>,
}

impl MemoryTree {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of leaves.
    pub fn size(&self) -> u64 {
        self.levels.first().map_or(0, |l| l.len() as u64)
    }

    /// Appends a leaf hash and returns its index.
    pub fn push_leaf_hash(&mut self, h: Hash) -> u64 {
        if self.levels.is_empty() {
            self.levels.push(Vec::new());
        }
        self.levels[0].push(h);
        let index = self.levels[0].len() as u64 - 1;
        let mut l = 0;
        while self.levels[l].len().is_multiple_of(2) {
            let n = self.levels[l].len();
            let parent = node_hash(&self.levels[l][n - 2], &self.levels[l][n - 1]);
            if self.levels.len() == l + 1 {
                self.levels.push(Vec::new());
            }
            self.levels[l + 1].push(parent);
            l += 1;
        }
        index
    }

    /// Appends a leaf (hashing it) and returns its index.
    pub fn push(&mut self, data: &[u8]) -> u64 {
        self.push_leaf_hash(leaf_hash(data))
    }

    /// Root of the tree at its current size.
    pub fn root(&self) -> Hash {
        tree_hash(self, self.size()).expect("memory tree has every hash")
    }

    /// Stored hash `id`, if present.
    pub fn get(&self, id: NodeId) -> Option<Hash> {
        self.levels
            .get(id.level as usize)?
            .get(id.index as usize)
            .copied()
    }

    /// All stored hashes at `level`.
    pub fn level(&self, level: u8) -> &[Hash] {
        self.levels
            .get(level as usize)
            .map_or(&[], |v| v.as_slice())
    }
}

impl HashReader for MemoryTree {
    fn read_hashes(&self, ids: &[NodeId]) -> Result<Vec<Hash>, ReadError> {
        ids.iter()
            .map(|&id| {
                self.get(id)
                    .ok_or_else(|| ReadError(alloc::format!("missing hash {id:?}")))
            })
            .collect()
    }
}
