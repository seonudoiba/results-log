//! M3: two witnesses cosign; a forked log is refused.

use futures::future::BoxFuture;
use rl_merkle::leaf_hash;
use rl_note::policy::TrustPolicy;
use rl_note::{Algorithm, Signer};
use rl_sequencer::db::Db;
use rl_sequencer::witnesses::{
    HttpWitness, WitnessReply, WitnessSpec, WitnessTransport, Witnesses,
};
use rl_sequencer::{AcceptAll, Error, Sequencer, SequencerConfig};
use rl_storage::MemStorage;
use rl_witness::{Refusal, Witness, WitnessDb};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const ORIGIN: &str = "docs.test/1";

fn log_signer() -> Signer {
    Signer::from_seed(ORIGIN, Algorithm::Ed25519, &[7u8; 32]).unwrap()
}

fn witness_signer(i: u8) -> Signer {
    Signer::from_seed(
        &format!("w{i}.test"),
        Algorithm::Cosignature,
        &[100 + i; 32],
    )
    .unwrap()
}

fn new_witness(i: u8) -> Arc<Witness> {
    let now = Arc::new(AtomicU64::new(1_780_000_000));
    Arc::new(
        Witness::new(
            witness_signer(i),
            vec![log_signer().verifier()],
            WitnessDb::open_in_memory().unwrap(),
            Arc::new(move || now.fetch_add(1, Ordering::SeqCst)),
        )
        .unwrap(),
    )
}

/// An in-process witness that can be taken down or replaced (to simulate lost state).
#[derive(Clone)]
struct Local {
    w: Arc<Mutex<Arc<Witness>>>,
    up: Arc<AtomicBool>,
}

impl Local {
    fn new(i: u8) -> Self {
        Self {
            w: Arc::new(Mutex::new(new_witness(i))),
            up: Arc::new(AtomicBool::new(true)),
        }
    }
    fn set_up(&self, up: bool) {
        self.up.store(up, Ordering::SeqCst);
    }
}

impl WitnessTransport for Local {
    fn add_checkpoint(&self, body: String) -> BoxFuture<'_, Result<WitnessReply, String>> {
        Box::pin(async move {
            if !self.up.load(Ordering::SeqCst) {
                return Err("connection refused".into());
            }
            let w = self.w.lock().unwrap().clone();
            match w.add_checkpoint(&body) {
                Ok(lines) => Ok(WitnessReply::Cosigned(lines)),
                Err(Refusal::Conflict(n)) => Ok(WitnessReply::Conflict(n)),
                Err(e) => Err(e.to_string()),
            }
        })
    }
}

fn witnesses(locals: &[Local], required: usize) -> Witnesses {
    Witnesses {
        list: locals
            .iter()
            .enumerate()
            .map(|(i, l)| WitnessSpec {
                key: witness_signer(i as u8 + 1).verifier(),
                transport: Box::new(l.clone()),
            })
            .collect(),
        required,
    }
}

fn policy(required: usize) -> TrustPolicy {
    let ws: Vec<String> = (1..=3)
        .map(|i| format!("{:?}", witness_signer(i).verifier().to_vkey()))
        .collect();
    TrustPolicy::from_toml(&format!(
        "[log.\"{ORIGIN}\"]\nkey = {:?}\nwitnesses_required = {required}\nwitnesses = [{}]\n",
        log_signer().verifier().to_vkey(),
        ws.join(", ")
    ))
    .unwrap()
}

async fn open(
    dir: &std::path::Path,
    name: &str,
    storage: Arc<MemStorage>,
    w: Witnesses,
) -> Sequencer<Arc<MemStorage>> {
    Sequencer::open_with_witnesses(
        SequencerConfig::new(ORIGIN),
        Db::open(&dir.join(name)).unwrap(),
        storage,
        log_signer(),
        Box::new(AcceptAll),
        w,
    )
    .await
    .unwrap()
}

async fn add(
    seq: &Sequencer<Arc<MemStorage>>,
    from: u64,
    to: u64,
    tag: &str,
) -> Result<usize, Error> {
    for i in from..to {
        seq.submit(format!("{tag}{i}").as_bytes(), "t").unwrap();
    }
    seq.integrate_once().await
}

#[tokio::test]
async fn checkpoints_are_cosigned_and_meet_the_policy() {
    let dir = tempfile::tempdir().unwrap();
    let ws: Vec<Local> = (1..=3).map(Local::new).collect();
    let seq = open(
        dir.path(),
        "db",
        Arc::new(MemStorage::new()),
        witnesses(&ws, 2),
    )
    .await;
    add(&seq, 0, 10, "e").await.unwrap();
    let p = seq.latest();
    let v = policy(2).verify(&p.checkpoint).unwrap();
    assert_eq!(v.checkpoint.size, 10);
    assert_eq!(v.cosignatures.len(), 3);
    // A checkpoint with only the log's signature does not satisfy the policy.
    let bare = rl_note::Note::sign(
        &rl_note::Checkpoint::new(ORIGIN, 10, p.root).to_text(),
        &[&log_signer()],
        None,
    )
    .unwrap()
    .to_string();
    assert!(policy(2).verify(&bare).is_err());

    // One witness down: still two cosignatures.
    ws[2].set_up(false);
    add(&seq, 10, 20, "e").await.unwrap();
    let v = policy(2).verify(&seq.latest().checkpoint).unwrap();
    assert_eq!((v.checkpoint.size, v.cosignatures.len()), (20, 2));

    // Two down: nothing is published, and waiters keep waiting.
    ws[1].set_up(false);
    let r = add(&seq, 20, 30, "e").await;
    assert!(matches!(r, Err(Error::Witness(_))), "{r:?}");
    assert_eq!(seq.latest().size, 20);
    let lh = leaf_hash(b"e25");
    assert!(
        tokio::time::timeout(Duration::from_millis(200), seq.wait_published(&lh))
            .await
            .is_err()
    );

    // Back up: the next batch publishes the committed tree, and the lagging witness catches up
    // from the size it last cosigned (a 409 tells the sequencer where to start).
    ws[1].set_up(true);
    ws[2].set_up(true);
    add(&seq, 30, 31, "e").await.unwrap();
    let v = policy(3).verify(&seq.latest().checkpoint).unwrap();
    assert_eq!(v.checkpoint.size, 31);
    assert!(seq.wait_published(&lh).await.is_ok());
}

#[tokio::test]
async fn witness_that_lost_its_state_is_resynced() {
    let dir = tempfile::tempdir().unwrap();
    let ws: Vec<Local> = (1..=3).map(Local::new).collect();
    let seq = open(
        dir.path(),
        "db",
        Arc::new(MemStorage::new()),
        witnesses(&ws, 3),
    )
    .await;
    add(&seq, 0, 300, "e").await.unwrap();
    // Witness 1 is rebuilt from scratch: it answers 409 with size 0.
    *ws[0].w.lock().unwrap() = new_witness(1);
    add(&seq, 300, 310, "e").await.unwrap();
    assert_eq!(
        policy(3)
            .verify(&seq.latest().checkpoint)
            .unwrap()
            .checkpoint
            .size,
        310
    );
}

#[tokio::test]
async fn a_forked_log_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let ws: Vec<Local> = (1..=3).map(Local::new).collect();
    let honest = open(
        dir.path(),
        "honest",
        Arc::new(MemStorage::new()),
        witnesses(&ws, 2),
    )
    .await;
    add(&honest, 0, 50, "e").await.unwrap();
    let honest_cp = honest.latest();

    // The operator (holding the same log key) runs a second sequencer with a different
    // history, to show some users a different tree. It can sign, but no witness cosigns.
    let fork_storage = Arc::new(MemStorage::new());
    let fork = open(dir.path(), "fork", fork_storage.clone(), witnesses(&ws, 2)).await;
    // Even the empty-tree checkpoint is refused: the witnesses already hold size 50.
    assert_eq!(fork.latest().size, 0);
    for (from, to) in [(0, 50), (50, 80)] {
        let r = add(&fork, from, to, "forged").await;
        assert!(matches!(r, Err(Error::Witness(_))), "{r:?}");
    }
    // Nothing the fork could publish satisfies the policy.
    assert!(policy(2).verify(&fork.latest().checkpoint).is_err());
    if let Some(raw) = rl_storage::Storage::get(&*fork_storage, "checkpoint")
        .await
        .unwrap()
    {
        assert!(policy(1).verify(&String::from_utf8(raw).unwrap()).is_err());
    }
    // Every witness recorded evidence, and still follows the honest log.
    for l in &ws {
        let w = l.w.lock().unwrap().clone();
        assert!(!w.db().evidence().unwrap().is_empty());
        assert_eq!(
            w.db().latest(ORIGIN).unwrap().unwrap(),
            (50, honest_cp.root)
        );
    }
    add(&honest, 50, 60, "e").await.unwrap();
    assert_eq!(
        policy(3)
            .verify(&honest.latest().checkpoint)
            .unwrap()
            .checkpoint
            .size,
        60
    );
}

#[tokio::test]
async fn over_http() {
    let dir = tempfile::tempdir().unwrap();
    let mut list = Vec::new();
    for i in 1..=2u8 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(axum::serve(listener, rl_witness::router(new_witness(i))).into_future());
        list.push(WitnessSpec {
            key: witness_signer(i).verifier(),
            transport: Box::new(HttpWitness::new(&url, Duration::from_secs(5)).unwrap()),
        });
    }
    let seq = open(
        dir.path(),
        "db",
        Arc::new(MemStorage::new()),
        Witnesses { list, required: 2 },
    )
    .await;
    add(&seq, 0, 5, "e").await.unwrap();
    add(&seq, 5, 600, "e").await.unwrap();
    let v = policy(2).verify(&seq.latest().checkpoint).unwrap();
    assert_eq!((v.checkpoint.size, v.cosignatures.len()), (600, 2));
}

#[test]
fn policy_file_is_validated() {
    let key = log_signer().verifier().to_vkey();
    let w = witness_signer(1).verifier().to_vkey();
    let bad = [
        format!("[log.\"{ORIGIN}\"]\nkey = {key:?}\nwitnesses_required = 2\nwitnesses = [{w:?}]\n"),
        format!("[log.\"other\"]\nkey = {key:?}\nwitnesses_required = 0\n"),
        format!(
            "[log.\"{ORIGIN}\"]\nkey = {key:?}\nwitnesses_required = 1\nwitnesses = [{key:?}]\n"
        ),
        format!(
            "[log.\"{ORIGIN}\"]\nkey = {key:?}\nwitnesses_required = 1\nwitnesses = [{w:?}, {w:?}]\n"
        ),
        format!(
            "[log.\"{ORIGIN}\"]\nkey = {key:?}\nwitnesses_required = 1\nwitnesses = [{w:?}]\nextra = 1\n"
        ),
    ];
    for b in bad {
        assert!(TrustPolicy::from_toml(&b).is_err(), "{b}");
    }
}
