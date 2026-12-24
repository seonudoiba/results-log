use rl_merkle::{MemoryTree, consistency_proof, tree_hash};
use rl_note::{Algorithm, Checkpoint, CheckpointPolicy, Note, Signer};
use rl_witness::protocol::AddCheckpoint;
use rl_witness::{Refusal, Witness, WitnessDb};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const ORIGIN: &str = "log.test/1";

fn log_signer() -> Signer {
    Signer::from_seed(ORIGIN, Algorithm::Ed25519, &[1u8; 32]).unwrap()
}

fn witness_with(db: WitnessDb) -> Witness {
    let s = Signer::from_seed("witness.test/w1", Algorithm::Cosignature, &[2u8; 32]).unwrap();
    let now = Arc::new(AtomicU64::new(1_780_000_000));
    Witness::new(
        s,
        vec![log_signer().verifier()],
        db,
        Arc::new(move || now.fetch_add(1, Ordering::SeqCst)),
    )
    .unwrap()
}

fn witness() -> Witness {
    witness_with(WitnessDb::open_in_memory().unwrap())
}

/// A tree whose leaves are `prefix ‖ i`.
fn tree(n: u64, prefix: &str) -> MemoryTree {
    let mut t = MemoryTree::new();
    for i in 0..n {
        t.push(format!("{prefix}{i}").as_bytes());
    }
    t
}

fn signed(t: &MemoryTree, signer: &Signer) -> String {
    let text = Checkpoint::new(ORIGIN, t.size(), t.root()).to_text();
    Note::sign(&text, &[signer], None).unwrap().to_string()
}

fn request(t: &MemoryTree, old: u64) -> String {
    AddCheckpoint {
        old,
        proof: consistency_proof(t, old, t.size()).unwrap(),
        checkpoint: signed(t, &log_signer()),
    }
    .encode()
}

fn policy(w: &Witness) -> CheckpointPolicy {
    CheckpointPolicy {
        origin: ORIGIN.into(),
        log_key: log_signer().verifier(),
        witnesses: vec![w.verifier()],
        witnesses_required: 1,
    }
}

/// Appends the witness's cosignature lines to the log-signed checkpoint and verifies it.
fn cosigned(t: &MemoryTree, lines: &str) -> String {
    format!("{}{lines}", signed(t, &log_signer()))
}

#[test]
fn cosigns_a_growing_log() {
    let w = witness();
    let t10 = tree(10, "a");
    let lines = w.add_checkpoint(&request(&t10, 0)).unwrap();
    assert!(lines.starts_with("\u{2014} witness.test/w1 "), "{lines}");
    let v = policy(&w).verify(&cosigned(&t10, &lines)).unwrap();
    assert_eq!(v.checkpoint.size, 10);
    assert_eq!(v.cosignatures.len(), 1);

    for n in [11, 300, 1000, 1000] {
        let t = tree(n, "a");
        let have = w.db().latest(ORIGIN).unwrap().unwrap().0;
        let lines = w.add_checkpoint(&request(&t, have)).unwrap();
        policy(&w).verify(&cosigned(&t, &lines)).unwrap();
    }
    assert_eq!(
        w.db().latest(ORIGIN).unwrap().unwrap(),
        (1000, tree(1000, "a").root())
    );
}

#[test]
fn wrong_old_size_gets_conflict_with_current_size() {
    let w = witness();
    let t = tree(10, "a");
    w.add_checkpoint(&request(&t, 0)).unwrap();
    let t20 = tree(20, "a");
    assert_eq!(
        w.add_checkpoint(&request(&t20, 0)),
        Err(Refusal::Conflict(10))
    );
    assert_eq!(
        w.add_checkpoint(&request(&t20, 5)),
        Err(Refusal::Conflict(10))
    );
    w.add_checkpoint(&request(&t20, 10)).unwrap();
}

#[test]
fn forked_log_is_refused() {
    let w = witness();
    // The witness has cosigned the honest tree at size 100.
    let honest = tree(100, "a");
    w.add_checkpoint(&request(&honest, 0)).unwrap();

    // Fork 1: same size, different root (an entry rewritten).
    let mut forked = tree(99, "a");
    forked.push(b"rewritten");
    assert!(matches!(
        w.add_checkpoint(&request(&forked, 100)),
        Err(Refusal::BadProof(_))
    ));

    // Fork 2: a longer tree that rewrites history; its own proof from 100 is valid for *its*
    // tree, but not from the root the witness cosigned.
    let mut evil = tree(50, "a");
    for i in 0..100 {
        evil.push(format!("evil{i}").as_bytes());
    }
    assert!(matches!(
        w.add_checkpoint(&request(&evil, 100)),
        Err(Refusal::BadProof(_))
    ));

    // Fork 3: claim the witness has never seen the log.
    assert_eq!(
        w.add_checkpoint(&request(&evil, 0)),
        Err(Refusal::Conflict(100))
    );

    // Fork 4: going back to a smaller tree.
    let smaller = tree(40, "a");
    assert_eq!(
        w.add_checkpoint(&request(&smaller, 40)),
        Err(Refusal::Conflict(100))
    );
    let back = AddCheckpoint {
        old: 100,
        proof: vec![],
        checkpoint: signed(&smaller, &log_signer()),
    };
    assert!(matches!(
        w.add_checkpoint(&back.encode()),
        Err(Refusal::BadRequest(_))
    ));

    // State unchanged, evidence kept, and the honest log can carry on.
    assert_eq!(
        w.db().latest(ORIGIN).unwrap().unwrap(),
        (100, honest.root())
    );
    assert_eq!(w.db().evidence().unwrap().len(), 2);
    w.add_checkpoint(&request(&tree(150, "a"), 100)).unwrap();
}

#[test]
fn proof_from_wrong_tree_is_refused() {
    let w = witness();
    w.add_checkpoint(&request(&tree(10, "a"), 0)).unwrap();
    let t = tree(20, "a");
    let mut req = AddCheckpoint::parse(&request(&t, 10)).unwrap();
    req.proof[0][0] ^= 1;
    assert!(matches!(
        w.add_checkpoint(&req.encode()),
        Err(Refusal::BadProof(_))
    ));
    req.proof.pop();
    assert!(matches!(
        w.add_checkpoint(&req.encode()),
        Err(Refusal::BadProof(_))
    ));
}

#[test]
fn signature_and_origin_checks() {
    let w = witness();
    let t = tree(5, "a");
    let impostor = Signer::from_seed(ORIGIN, Algorithm::Ed25519, &[9u8; 32]).unwrap();
    let req = AddCheckpoint {
        old: 0,
        proof: vec![],
        checkpoint: signed(&t, &impostor),
    };
    assert_eq!(
        w.add_checkpoint(&req.encode()),
        Err(Refusal::BadLogSignature)
    );

    let other = Signer::from_seed("other.test/1", Algorithm::Ed25519, &[1u8; 32]).unwrap();
    let text = Checkpoint::new("other.test/1", 5, t.root()).to_text();
    let req = AddCheckpoint {
        old: 0,
        proof: vec![],
        checkpoint: Note::sign(&text, &[&other], None).unwrap().to_string(),
    };
    assert!(matches!(
        w.add_checkpoint(&req.encode()),
        Err(Refusal::UnknownLog(_))
    ));

    assert!(matches!(
        w.add_checkpoint("garbage"),
        Err(Refusal::BadRequest(_))
    ));
    assert!(w.db().latest(ORIGIN).unwrap().is_none());
}

#[test]
fn state_survives_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("w.db");
    {
        let w = witness_with(WitnessDb::open(&path).unwrap());
        w.add_checkpoint(&request(&tree(30, "a"), 0)).unwrap();
    }
    let w = witness_with(WitnessDb::open(&path).unwrap());
    assert_eq!(
        w.add_checkpoint(&request(&tree(40, "b"), 0)),
        Err(Refusal::Conflict(30))
    );
    let _ = tree_hash(&tree(1, "a"), 1);
}

#[tokio::test]
async fn http_interface() {
    let w = Arc::new(witness());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/add-checkpoint", listener.local_addr().unwrap());
    tokio::spawn(axum::serve(listener, rl_witness::router(w.clone())).into_future());
    let c = reqwest::Client::new();
    let t = tree(10, "a");
    let r = c.post(&url).body(request(&t, 0)).send().await.unwrap();
    assert_eq!(r.status(), 200);
    policy(&w)
        .verify(&cosigned(&t, &r.text().await.unwrap()))
        .unwrap();
    let r = c
        .post(&url)
        .body(request(&tree(12, "a"), 3))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 409);
    assert_eq!(r.headers()["content-type"], "text/x.tlog.size");
    assert_eq!(r.text().await.unwrap(), "10\n");
    let mut forked = tree(9, "a");
    forked.push(b"x");
    assert_eq!(
        c.post(&url)
            .body(request(&forked, 10))
            .send()
            .await
            .unwrap()
            .status(),
        422
    );
    assert_eq!(
        c.post(&url)
            .body("old 0\n\nnot a note")
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
}
