use rl_merkle::{MemoryTree, leaf_hash, verify_consistency, verify_inclusion};
use rl_note::{Algorithm, CheckpointPolicy, Signer};
use rl_sequencer::db::Db;
use rl_sequencer::{AcceptAll, Error, Sequencer, SequencerConfig, Submitted};
use rl_storage::{MemStorage, Storage};
use rl_tiles::new_tiles;
use std::path::Path;
use std::sync::Arc;

const ORIGIN: &str = "test.example/log/1";
// Fixed key so restarts use the same signer.
const SEED: [u8; 32] = [42u8; 32];

fn signer() -> Signer {
    Signer::from_seed(ORIGIN, Algorithm::Ed25519, &SEED).unwrap()
}

fn cfg(batch_max: usize) -> SequencerConfig {
    SequencerConfig {
        batch_max,
        ..SequencerConfig::new(ORIGIN)
    }
}

fn entry(i: u64) -> Vec<u8> {
    format!("entry {i}").into_bytes()
}

async fn open(
    db: &Path,
    storage: &Arc<MemStorage>,
    batch_max: usize,
) -> Result<Sequencer<Arc<MemStorage>>, Error> {
    Sequencer::open(
        cfg(batch_max),
        Db::open(db).unwrap(),
        storage.clone(),
        signer(),
        Box::new(AcceptAll),
    )
    .await
}

fn policy() -> CheckpointPolicy {
    CheckpointPolicy {
        origin: ORIGIN.into(),
        log_key: signer().verifier(),
        witnesses: vec![],
        witnesses_required: 0,
    }
}

/// Checks storage holds exactly the log a reference tree of `n` entries would produce.
async fn assert_log_matches(storage: &MemStorage, n: u64) {
    let mut tree = MemoryTree::new();
    for i in 0..n {
        tree.push(&entry(i));
    }
    let cp = String::from_utf8(storage.get("checkpoint").await.unwrap().unwrap()).unwrap();
    let v = policy().verify(&cp).unwrap();
    assert_eq!(v.checkpoint.size, n);
    assert_eq!(v.checkpoint.root, tree.root());
    for t in new_tiles(0, n) {
        let want = rl_tiles::read_tile_data(&tree, t).unwrap();
        assert_eq!(storage.get(&t.path()).await.unwrap(), Some(want), "{t}");
        if t.level != 0 {
            continue;
        }
        let bundle = storage.get(&t.entries_path()).await.unwrap().unwrap();
        let entries = rl_tiles::decode_entry_bundle(t, &bundle).unwrap();
        for (j, e) in entries.iter().enumerate() {
            assert_eq!(e, &entry(t.index * 256 + j as u64));
        }
    }
}

#[tokio::test]
async fn integrates_and_proves() {
    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(MemStorage::new());
    let seq = open(&dir.path().join("db"), &storage, 4096).await.unwrap();
    assert_eq!(seq.latest().size, 0);

    for i in 0..1000 {
        assert_eq!(seq.submit(&entry(i), "test").unwrap().0, Submitted::Pending);
    }
    assert_eq!(seq.integrate_once().await.unwrap(), 1000);
    let p = seq.latest();
    assert_eq!(p.size, 1000);
    policy().verify(&p.checkpoint).unwrap();
    assert_log_matches(&storage, 1000).await;

    for i in [0u64, 1, 255, 256, 511, 999] {
        let proof = seq.inclusion_proof(i, 1000).await.unwrap();
        verify_inclusion(&leaf_hash(&entry(i)), i, 1000, &proof, &p.root).unwrap();
    }

    // Grow, then prove consistency between the two published sizes.
    for i in 1000..1300 {
        seq.submit(&entry(i), "test").unwrap();
    }
    seq.integrate_once().await.unwrap();
    let q = seq.latest();
    let c = seq.consistency_proof(1000, 1300).await.unwrap();
    verify_consistency(1000, 1300, &c, &p.root, &q.root).unwrap();
    // A proof against the old size still works after the partial tiles were superseded.
    let proof = seq.inclusion_proof(999, 1000).await.unwrap();
    verify_inclusion(&leaf_hash(&entry(999)), 999, 1000, &proof, &p.root).unwrap();
}

#[tokio::test]
async fn dedups_entries() {
    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(MemStorage::new());
    let seq = open(&dir.path().join("db"), &storage, 4096).await.unwrap();
    seq.submit(&entry(0), "test").unwrap();
    seq.submit(&entry(0), "test").unwrap();
    seq.submit(&entry(1), "test").unwrap();
    assert_eq!(seq.integrate_once().await.unwrap(), 2);
    assert_eq!(
        seq.submit(&entry(0), "test").unwrap().0,
        Submitted::Integrated(0)
    );
    assert_eq!(
        seq.submit(&entry(1), "test").unwrap().0,
        Submitted::Integrated(1)
    );
    assert_eq!(seq.integrate_once().await.unwrap(), 0);
    assert_eq!(seq.latest().size, 2);
}

#[tokio::test]
async fn rejects_bad_sizes() {
    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(MemStorage::new());
    let seq = open(&dir.path().join("db"), &storage, 4096).await.unwrap();
    assert!(matches!(seq.submit(b"", "test"), Err(Error::Rejected(_))));
    assert!(matches!(
        seq.submit(&[0u8; 1025], "test"),
        Err(Error::Rejected(_))
    ));
}

#[tokio::test]
async fn batch_max_is_respected() {
    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(MemStorage::new());
    let seq = open(&dir.path().join("db"), &storage, 100).await.unwrap();
    for i in 0..250 {
        seq.submit(&entry(i), "test").unwrap();
    }
    assert_eq!(seq.integrate_once().await.unwrap(), 100);
    assert_eq!(seq.integrate_once().await.unwrap(), 100);
    assert_eq!(seq.integrate_once().await.unwrap(), 50);
    assert_log_matches(&storage, 250).await;
}

/// Kill the sequencer at every storage write of a batch, restart, and check the log is
/// identical to one that never crashed.
#[tokio::test]
async fn crash_at_every_write_then_recover() {
    // Learn how many writes the batch makes (tiles + bundles + checkpoint).
    let writes = {
        let dir = tempfile::tempdir().unwrap();
        let storage = Arc::new(MemStorage::new());
        let seq = open(&dir.path().join("db"), &storage, 4096).await.unwrap();
        for i in 0..300 {
            seq.submit(&entry(i), "test").unwrap();
        }
        seq.integrate_once().await.unwrap();
        let before = storage.put_count();
        for i in 300..900 {
            seq.submit(&entry(i), "test").unwrap();
        }
        seq.integrate_once().await.unwrap();
        storage.put_count() - before
    };
    assert!(writes >= 6, "{writes}");

    for fail_at in 0..writes {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("db");
        let storage = Arc::new(MemStorage::new());
        {
            let seq = open(&db, &storage, 4096).await.unwrap();
            for i in 0..300 {
                seq.submit(&entry(i), "test").unwrap();
            }
            seq.integrate_once().await.unwrap();
            for i in 300..900 {
                seq.submit(&entry(i), "test").unwrap();
            }
            storage.fail_after(fail_at);
            assert!(seq.integrate_once().await.is_err(), "fail_at {fail_at}");
            // "Crash": drop the sequencer without any cleanup.
        }
        storage.heal();
        let seq = open(&db, &storage, 4096)
            .await
            .unwrap_or_else(|e| panic!("restart after failing write {fail_at}: {e}"));
        while seq.integrate_once().await.unwrap() > 0 {}
        assert_eq!(seq.latest().size, 900, "fail_at {fail_at}");
        assert_log_matches(&storage, 900).await;
    }
}

#[tokio::test]
async fn refuses_wrong_database() {
    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(MemStorage::new());
    {
        let seq = open(&dir.path().join("db1"), &storage, 4096).await.unwrap();
        for i in 0..10 {
            seq.submit(&entry(i), "test").unwrap();
        }
        seq.integrate_once().await.unwrap();
    }
    // A fresh database against a storage that already holds a log.
    match open(&dir.path().join("db2"), &storage, 4096).await {
        Err(Error::Fatal(m)) => assert!(m.contains("ahead"), "{m}"),
        other => panic!("expected Fatal, got {:?}", other.map(|_| ())),
    }
}

#[tokio::test]
async fn refuses_tampered_tiles() {
    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(MemStorage::new());
    let db = dir.path().join("db");
    {
        let seq = open(&db, &storage, 4096).await.unwrap();
        for i in 0..10 {
            seq.submit(&entry(i), "test").unwrap();
        }
        seq.integrate_once().await.unwrap();
    }
    let mut tile = storage.get("tile/0/000.p/10").await.unwrap().unwrap();
    tile[0] ^= 1;
    storage
        .put("tile/0/000.p/10", tile, rl_storage::CachePolicy::Short)
        .await
        .unwrap();
    assert!(matches!(
        open(&db, &storage, 4096).await,
        Err(Error::Fatal(_))
    ));
}

#[tokio::test]
async fn refuses_wrong_key() {
    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(MemStorage::new());
    let other = Signer::from_seed("other.example/log", Algorithm::Ed25519, &SEED).unwrap();
    let r = Sequencer::open(
        cfg(10),
        Db::open(&dir.path().join("db")).unwrap(),
        storage,
        other,
        Box::new(AcceptAll),
    )
    .await;
    assert!(matches!(r, Err(Error::Fatal(_))));
}

#[test]
fn database_is_exclusive() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let _a = Db::open(&path).unwrap();
    assert!(
        Db::open(&path).is_err(),
        "a second sequencer must not open the same database"
    );
}
