//! M2: a registry log and a document log working together.

use rl_entry::{EntryBody, Kind, Reason, key_id, public_key};
use rl_note::{Algorithm, CheckpointPolicy, Signer};
use rl_registry::{Action, DocumentStatus, Registry, RegistryBody, RevokeReason};
use rl_sequencer::db::Db;
use rl_sequencer::follow::{FollowError, RegistryFollower};
use rl_sequencer::validators::{Clock, DocumentValidator, RegistryValidator, issuer_principal};
use rl_sequencer::{Error, Sequencer, SequencerConfig};
use rl_storage::{CachePolicy, MemStorage, Storage};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

const AUTH: [u8; 32] = [1u8; 32];
const K1: [u8; 32] = [11u8; 32];
const K2: [u8; 32] = [12u8; 32];
const ISSUER: [u8; 8] = *b"UNILAG01";
const OTHER: [u8; 8] = *b"OAU00001";
const T0: u64 = 1_780_000_000;
const REG_ORIGIN: &str = "registry.test/1";
const DOC_ORIGIN: &str = "docs.test/1";
const TRANSCRIPT: u64 = 3;
const HISTORIC: u64 = 4;

type Seq = Sequencer<Arc<MemStorage>>;

struct World {
    now: Arc<AtomicU64>,
    reg_storage: Arc<MemStorage>,
    reg_seq: Seq,
    doc_seq: Seq,
    follower: RegistryFollower<Arc<MemStorage>>,
    registry: Arc<RwLock<Registry>>,
    dir: tempfile::TempDir,
}

fn reg_signer() -> Signer {
    Signer::from_seed(REG_ORIGIN, Algorithm::Ed25519, &[50u8; 32]).unwrap()
}

fn reg_policy() -> CheckpointPolicy {
    CheckpointPolicy {
        origin: REG_ORIGIN.into(),
        log_key: reg_signer().verifier(),
        witnesses: vec![],
        witnesses_required: 0,
    }
}

fn clock(now: &Arc<AtomicU64>) -> Clock {
    let n = now.clone();
    Arc::new(move || n.load(Ordering::SeqCst))
}

fn authorities() -> Vec<[u8; 32]> {
    vec![public_key(&AUTH)]
}

async fn open_registry_seq(
    dir: &std::path::Path,
    storage: &Arc<MemStorage>,
    now: &Arc<AtomicU64>,
) -> Result<Seq, Error> {
    let state = Arc::new(RwLock::new(Registry::new(authorities())));
    let v = RegistryValidator::new(state, 3600, clock(now));
    let cfg = SequencerConfig {
        max_entry_size: 2048,
        ..SequencerConfig::new(REG_ORIGIN)
    };
    Sequencer::open(
        cfg,
        Db::open(&dir.join("reg.db")).unwrap(),
        storage.clone(),
        reg_signer(),
        Box::new(v),
    )
    .await
}

impl World {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let now = Arc::new(AtomicU64::new(T0));
        let reg_storage = Arc::new(MemStorage::new());
        let reg_seq = open_registry_seq(dir.path(), &reg_storage, &now)
            .await
            .unwrap();
        let registry = Arc::new(RwLock::new(Registry::new(authorities())));
        let follower = RegistryFollower::new(reg_storage.clone(), reg_policy(), registry.clone());
        let doc_signer = Signer::from_seed(DOC_ORIGIN, Algorithm::Ed25519, &[51u8; 32]).unwrap();
        let v = DocumentValidator::new(registry.clone(), 24 * 3600, clock(&now));
        let doc_seq = Sequencer::open(
            SequencerConfig::new(DOC_ORIGIN),
            Db::open(&dir.path().join("doc.db")).unwrap(),
            Arc::new(MemStorage::new()),
            doc_signer,
            Box::new(v),
        )
        .await
        .unwrap();
        let mut w = World {
            now,
            reg_storage,
            reg_seq,
            doc_seq,
            follower,
            registry,
            dir,
        };
        w.reg(register(ISSUER, K1, T0)).await.unwrap();
        w.reg(schema(ISSUER, TRANSCRIPT, 0, T0)).await.unwrap();
        w.reg(schema(ISSUER, HISTORIC, rl_registry::FLAG_HISTORIC, T0))
            .await
            .unwrap();
        w
    }

    fn t(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }

    fn advance(&self, secs: u64) {
        self.now.fetch_add(secs, Ordering::SeqCst);
    }

    /// Submits a registry entry, integrates it and lets the document log's follower see it.
    async fn reg(&mut self, entry: Vec<u8>) -> Result<(), Error> {
        self.reg_seq.submit(&entry, "authority")?;
        assert_eq!(self.reg_seq.integrate_once().await?, 1);
        self.follower.refresh().await.unwrap();
        Ok(())
    }

    /// Submits a document entry and integrates it; returns its index.
    async fn doc(&self, entry: Vec<u8>) -> Result<u64, Error> {
        let issuer = rl_entry::Entry::parse(&entry).unwrap().body.issuer;
        let (_, lh) = self.doc_seq.submit(&entry, &issuer_principal(&issuer))?;
        self.doc_seq.integrate_once().await?;
        tokio::time::timeout(Duration::from_secs(5), self.doc_seq.wait_published(&lh))
            .await
            .expect("wait_published returned")
            .map(|(i, _)| i)
    }
}

fn reg_body(
    issuer: [u8; 8],
    time: u64,
    action: Action,
    issuer_seed: Option<[u8; 32]>,
) -> RegistryBody {
    RegistryBody {
        issuer,
        time,
        action,
        authority_key: key_id(&public_key(&AUTH)),
        issuer_key: issuer_seed.map(|s| key_id(&public_key(&s))),
    }
}

fn reg_entry(issuer: [u8; 8], time: u64, action: Action, issuer_seed: Option<[u8; 32]>) -> Vec<u8> {
    reg_body(issuer, time, action, issuer_seed)
        .sign(&AUTH, issuer_seed.as_ref())
        .unwrap()
        .to_bytes()
}

fn register(issuer: [u8; 8], key: [u8; 32], t: u64) -> Vec<u8> {
    reg_entry(
        issuer,
        t,
        Action::Register {
            legal_name: "University of Lagos".into(),
            country: "NG".into(),
            domain: "unilag.edu.ng".into(),
            category: 1,
            accreditation: None,
            key: public_key(&key),
            valid_from: t,
        },
        Some(key),
    )
}

fn schema(issuer: [u8; 8], doc_type: u64, flags: u64, t: u64) -> Vec<u8> {
    reg_entry(
        issuer,
        t,
        Action::SchemaAdd {
            doc_type,
            schema_sha256: [3u8; 32],
            url: "https://example.org/s.json".into(),
            flags,
        },
        None,
    )
}

fn revoke(
    key: [u8; 32],
    reason: RevokeReason,
    effective_from: u64,
    t: u64,
    signer: [u8; 32],
) -> Vec<u8> {
    reg_entry(
        ISSUER,
        t,
        Action::KeyRevoke {
            key: key_id(&public_key(&key)),
            reason,
            effective_from,
        },
        Some(signer),
    )
}

fn body(issuer: [u8; 8], seed: [u8; 32], issued_at: u64, n: u8) -> EntryBody {
    EntryBody {
        kind: Kind::Document,
        issuer,
        key: key_id(&public_key(&seed)),
        doc_type: TRANSCRIPT,
        issued_at,
        commitment: [n.max(1); 32],
        doc_ref: [n; 16],
        supersedes: None,
        reason: None,
    }
}

fn doc(seed: [u8; 32], issued_at: u64, n: u8) -> Vec<u8> {
    body(ISSUER, seed, issued_at, n)
        .sign(&seed)
        .unwrap()
        .to_bytes()
}

fn correction(seed: [u8; 32], t: u64, n: u8, of: u64) -> Vec<u8> {
    let mut b = body(ISSUER, seed, t, n);
    b.kind = Kind::Correction;
    b.supersedes = Some(of);
    b.reason = Some(Reason::Typo);
    b.sign(&seed).unwrap().to_bytes()
}

fn withdrawal(seed: [u8; 32], t: u64, n: u8, of: u64) -> Vec<u8> {
    let mut b = body(ISSUER, seed, t, n);
    b.kind = Kind::Revocation;
    b.supersedes = Some(of);
    b.reason = Some(Reason::Fraud);
    b.commitment = [0; 32];
    b.sign(&seed).unwrap().to_bytes()
}

fn rejected(r: Result<u64, Error>) -> String {
    match r {
        Err(Error::Rejected(m)) => m,
        other => panic!("expected rejection, got {other:?}"),
    }
}

#[tokio::test]
async fn documents_are_checked_against_the_registry() {
    let w = World::new().await;
    let t = w.t();
    assert_eq!(w.doc(doc(K1, t, 1)).await.unwrap(), 0);

    // Unknown key, unknown doc type, unknown issuer.
    assert!(rejected(w.doc(doc(K2, t, 2)).await).contains("key is not registered"));
    let mut b = body(ISSUER, K1, t, 3);
    b.doc_type = 99;
    assert!(rejected(w.doc(b.sign(&K1).unwrap().to_bytes()).await).contains("document type"));
    assert!(
        rejected(
            w.doc(body(OTHER, K1, t, 4).sign(&K1).unwrap().to_bytes())
                .await
        )
        .contains("not in the registry")
    );

    // Clock skew, except for historic document types.
    assert!(rejected(w.doc(doc(K1, t - 2 * 86400, 5)).await).contains("issued_at"));
    let mut b = body(ISSUER, K1, t - 5 * 365 * 86400, 6);
    b.doc_type = HISTORIC;
    w.doc(b.sign(&K1).unwrap().to_bytes()).await.unwrap();

    // Garbage and forged signatures.
    assert!(
        w.doc_seq
            .submit(b"not cbor", &issuer_principal(&ISSUER))
            .is_err()
    );
    let mut forged = rl_entry::Entry::parse(&doc(K1, t, 7)).unwrap();
    forged.body.commitment[0] ^= 1;
    assert!(rejected(w.doc(forged.to_bytes()).await).contains("signature"));
}

#[tokio::test]
async fn token_must_match_the_issuer() {
    let w = World::new().await;
    let e = doc(K1, w.t(), 1);
    match w.doc_seq.submit(&e, &issuer_principal(&OTHER)) {
        Err(Error::Rejected(m)) => assert!(m.contains("authenticated as")),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn retired_key_is_rejected_after_retirement() {
    let mut w = World::new().await;
    let t = w.t();
    w.reg(reg_entry(
        ISSUER,
        t,
        Action::KeyAdd {
            key: public_key(&K2),
            valid_from: t,
        },
        Some(K1),
    ))
    .await
    .unwrap();
    w.doc(doc(K1, t, 1)).await.unwrap();
    w.reg(revoke(K1, RevokeReason::Retired, t + 60, t, K2))
        .await
        .unwrap();
    w.doc(doc(K1, t, 2)).await.unwrap();
    w.advance(60);
    let t = w.t();
    assert!(rejected(w.doc(doc(K1, t, 3)).await).contains("retired"));
    w.doc(doc(K2, t, 4)).await.unwrap();
}

#[tokio::test]
async fn key_revoked_between_submit_and_integration_is_rejected() {
    let mut w = World::new().await;
    let t = w.t();
    let e = doc(K1, t, 1);
    let (_, lh) = w.doc_seq.submit(&e, &issuer_principal(&ISSUER)).unwrap();
    // The key is reported compromised before the batch runs.
    w.reg(revoke(K1, RevokeReason::Compromised, t, t, K1))
        .await
        .unwrap();
    assert_eq!(w.doc_seq.integrate_once().await.unwrap(), 0);
    match w.doc_seq.wait_published(&lh).await {
        Err(Error::Rejected(m)) => assert!(m.contains("compromised"), "{m}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(w.doc_seq.latest().size, 0);
}

#[tokio::test]
async fn compromise_flags_entries_already_logged() {
    let mut w = World::new().await;
    let t0 = w.t();
    w.doc(doc(K1, t0, 1)).await.unwrap(); // logged at t0
    w.advance(600);
    w.doc(doc(K1, w.t(), 2)).await.unwrap(); // logged at t0+600
    w.advance(600);
    // Leak discovered now; the issuer believes it happened at t0+300.
    w.reg(revoke(K1, RevokeReason::Compromised, t0 + 300, w.t(), K1))
        .await
        .unwrap();
    {
        let reg = w.registry.read().unwrap();
        let e1 = rl_entry::Entry::parse(&doc(K1, t0, 1)).unwrap();
        let e2 = rl_entry::Entry::parse(&doc(K1, t0 + 600, 2)).unwrap();
        assert_eq!(reg.check_document(&e1, t0), Ok(DocumentStatus::Valid));
        assert_eq!(
            reg.check_document(&e2, t0 + 600),
            Ok(DocumentStatus::KeyCompromised {
                revoked_at: t0 + 1200
            })
        );
    }
    // And no new entries with that key.
    assert!(rejected(w.doc(doc(K1, w.t(), 3)).await).contains("compromised"));
}

#[tokio::test]
async fn supersession_rules() {
    let mut w = World::new().await;
    w.reg(register(OTHER, K2, w.t())).await.unwrap();
    w.reg(schema(OTHER, TRANSCRIPT, 0, w.t())).await.unwrap();
    let t = w.t();
    let a = w.doc(doc(K1, t, 1)).await.unwrap();
    let theirs = w
        .doc(body(OTHER, K2, t, 2).sign(&K2).unwrap().to_bytes())
        .await
        .unwrap();

    let c1 = w.doc(correction(K1, t, 3, a)).await.unwrap();
    assert!(rejected(w.doc(correction(K1, t, 4, a)).await).contains("already superseded"));
    let c2 = w.doc(correction(K1, t, 5, c1)).await.unwrap();
    assert!(rejected(w.doc(correction(K1, t, 6, theirs)).await).contains("another issuer"));
    assert!(rejected(w.doc(correction(K1, t, 7, 1000)).await).contains("not in the log"));

    let wd = w.doc(withdrawal(K1, t, 8, c2)).await.unwrap();
    assert!(rejected(w.doc(correction(K1, t, 9, c2)).await).contains("withdrawn"));
    assert!(rejected(w.doc(correction(K1, t, 10, wd)).await).contains("cannot be superseded"));

    // The supersession index: one link per entry, rejected entries left out.
    let by = |i: u64| {
        let s = &w.doc_seq;
        async move {
            s.find(&rl_sequencer::validators::supersession_key(i))
                .await
                .unwrap()
                .into_iter()
                .map(|(j, _)| j)
                .collect::<Vec<_>>()
        }
    };
    assert_eq!(by(a).await, [c1]);
    assert_eq!(by(c1).await, [c2]);
    assert_eq!(by(c2).await, [wd]);
    assert!(by(wd).await.is_empty());
    assert!(by(theirs).await.is_empty());
}

#[tokio::test]
async fn conflicting_corrections_in_one_batch() {
    let w = World::new().await;
    let t = w.t();
    let a = w.doc(doc(K1, t, 1)).await.unwrap();
    let p = issuer_principal(&ISSUER);
    let (_, h1) = w.doc_seq.submit(&correction(K1, t, 2, a), &p).unwrap();
    let (_, h2) = w.doc_seq.submit(&correction(K1, t, 3, a), &p).unwrap();
    assert_eq!(w.doc_seq.integrate_once().await.unwrap(), 1);
    assert!(w.doc_seq.wait_published(&h1).await.is_ok());
    assert!(matches!(
        w.doc_seq.wait_published(&h2).await,
        Err(Error::Rejected(_))
    ));
}

#[tokio::test]
async fn rejected_entry_can_be_resubmitted_once_valid() {
    let mut w = World::new().await;
    let t = w.t();
    let mut b = body(ISSUER, K1, t, 1);
    b.doc_type = 7;
    let e = b.sign(&K1).unwrap().to_bytes();
    let p = issuer_principal(&ISSUER);
    assert!(w.doc_seq.submit(&e, &p).is_err());
    w.reg(schema(ISSUER, 7, 0, t)).await.unwrap();
    w.doc(e).await.unwrap();
}

#[tokio::test]
async fn registry_log_enforces_rules_and_survives_restart() {
    let w = World::new().await;
    let t = w.t();
    // Authority alone cannot add a key (co-signed by the new key, not an existing one).
    let bad = reg_entry(
        ISSUER,
        t,
        Action::KeyAdd {
            key: public_key(&K2),
            valid_from: t,
        },
        Some(K2),
    );
    assert!(matches!(
        w.reg_seq.submit(&bad, "authority"),
        Err(Error::Rejected(_))
    ));
    // Stale time.
    assert!(
        w.reg_seq
            .submit(&schema(ISSUER, 9, 0, t - 7200), "authority")
            .is_err()
    );

    // Restart the registry sequencer: state is rebuilt from the log, so rules still apply.
    let size = w.reg_seq.latest().size;
    let World {
        now,
        reg_storage,
        reg_seq,
        doc_seq,
        follower,
        registry,
        dir,
    } = w;
    drop(reg_seq);
    let reg_seq = open_registry_seq(dir.path(), &reg_storage, &now)
        .await
        .unwrap();
    let mut w = World {
        now,
        reg_storage,
        reg_seq,
        doc_seq,
        follower,
        registry,
        dir,
    };
    assert_eq!(w.reg_seq.latest().size, size);
    assert!(
        w.reg_seq
            .submit(&register(ISSUER, K1, t), "authority")
            .is_err(),
        "issuer already registered"
    );
    w.reg(reg_entry(
        ISSUER,
        t,
        Action::KeyAdd {
            key: public_key(&K2),
            valid_from: t,
        },
        Some(K1),
    ))
    .await
    .unwrap();
}

#[tokio::test]
async fn follower_refuses_a_misbehaving_registry() {
    let w = World::new().await;
    let size = w.reg_seq.latest().size;
    // Tampered entry bundle: a fresh follower recomputes the root and refuses.
    let path = rl_tiles::Tile {
        level: 0,
        index: 0,
        width: size as u16,
    }
    .entries_path();
    let mut bundle = w.reg_storage.get(&path).await.unwrap().unwrap();
    let orig = bundle.clone();
    let last = bundle.len() - 1;
    bundle[last] ^= 1;
    w.reg_storage
        .put(&path, bundle, CachePolicy::Short)
        .await
        .unwrap();
    let fresh = Arc::new(RwLock::new(Registry::new(authorities())));
    let mut f = RegistryFollower::new(w.reg_storage.clone(), reg_policy(), fresh.clone());
    assert!(matches!(
        f.refresh().await,
        Err(FollowError::Misbehaving(_))
    ));
    assert_eq!(
        fresh.read().unwrap().applied(),
        0,
        "nothing applied from a bad bundle"
    );
    w.reg_storage
        .put(&path, orig, CachePolicy::Short)
        .await
        .unwrap();
    f.refresh().await.unwrap();

    // A checkpoint signed by another key is refused.
    let forger = Signer::from_seed(REG_ORIGIN, Algorithm::Ed25519, &[66u8; 32]).unwrap();
    let text = rl_note::Checkpoint::new(REG_ORIGIN, size, [0u8; 32]).to_text();
    let forged = rl_note::Note::sign(&text, &[&forger], None)
        .unwrap()
        .to_string();
    w.reg_storage
        .put("checkpoint", forged.into_bytes(), CachePolicy::Short)
        .await
        .unwrap();
    assert!(matches!(
        f.refresh().await,
        Err(FollowError::Misbehaving(_))
    ));

    // A validly signed but older checkpoint (rollback) is refused.
    let signer = reg_signer();
    let text = rl_note::Checkpoint::new(REG_ORIGIN, 1, [0u8; 32]).to_text();
    let old = rl_note::Note::sign(&text, &[&signer], None)
        .unwrap()
        .to_string();
    w.reg_storage
        .put("checkpoint", old.into_bytes(), CachePolicy::Short)
        .await
        .unwrap();
    match f.refresh().await {
        Err(FollowError::Misbehaving(m)) => assert!(m.contains("went back"), "{m}"),
        other => panic!("{other:?}"),
    }
}
