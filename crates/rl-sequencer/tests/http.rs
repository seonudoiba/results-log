use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use rl_merkle::{Hash, leaf_hash, verify_inclusion};
use rl_note::{Algorithm, CheckpointPolicy, Signer};
use rl_sequencer::api::{self, ApiConfig};
use rl_sequencer::db::Db;
use rl_sequencer::{AcceptAll, Sequencer, SequencerConfig};
use rl_storage::MemStorage;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

const ORIGIN: &str = "test.example/log/1";
const TOKEN: &str = "issuer-token-1";

async fn start() -> (String, Signer, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let signer = Signer::from_seed(ORIGIN, Algorithm::Ed25519, &[7u8; 32]).unwrap();
    let cfg = SequencerConfig {
        batch_interval: Duration::from_millis(50),
        ..SequencerConfig::new(ORIGIN)
    };
    let seq = Sequencer::open(
        cfg,
        Db::open(&dir.path().join("db")).unwrap(),
        Arc::new(MemStorage::new()),
        signer.clone(),
        Box::new(AcceptAll),
    )
    .await
    .unwrap();
    let app = api::router(
        seq.clone(),
        ApiConfig {
            tokens: HashMap::from([(api::hash_token(TOKEN), "issuer-1".to_string())]),
            serve_static: true,
            wait_timeout: Duration::from_secs(10),
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    tokio::spawn(async move { seq.run().await });
    (url, signer, dir)
}

fn hashes(v: &serde_json::Value) -> Vec<Hash> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| B64.decode(s.as_str().unwrap()).unwrap().try_into().unwrap())
        .collect()
}

#[tokio::test]
async fn add_entry_returns_verifiable_bundle() {
    let (url, signer, _dir) = start().await;
    let client = reqwest::Client::new();
    let policy = CheckpointPolicy {
        origin: ORIGIN.into(),
        log_key: signer.verifier(),
        witnesses: vec![],
        witnesses_required: 0,
    };

    let mut tasks = Vec::new();
    for i in 0..20u32 {
        let client = client.clone();
        let url = url.clone();
        tasks.push(tokio::spawn(async move {
            let entry = format!("doc {i}").into_bytes();
            let r = client
                .post(format!("{url}/v1/add-entry?wait=true"))
                .bearer_auth(TOKEN)
                .body(entry.clone())
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 200);
            (entry, r.json::<serde_json::Value>().await.unwrap())
        }));
    }
    let mut indices = HashSet::new();
    for t in tasks {
        let (entry, body) = t.await.unwrap();
        let cp = policy.verify(body["checkpoint"].as_str().unwrap()).unwrap();
        let index = body["index"].as_u64().unwrap();
        let proof = hashes(&body["inclusion_proof"]);
        verify_inclusion(
            &leaf_hash(&entry),
            index,
            cp.checkpoint.size,
            &proof,
            &cp.checkpoint.root,
        )
        .unwrap();
        assert!(indices.insert(index));
    }
    assert_eq!(indices.len(), 20);

    // Static files and dynamic proofs.
    let cp = client
        .get(format!("{url}/checkpoint"))
        .send()
        .await
        .unwrap();
    assert_eq!(cp.status(), 200);
    assert_eq!(cp.headers()["cache-control"], "public, max-age=5");
    let cp = policy.verify(&cp.text().await.unwrap()).unwrap();
    assert_eq!(cp.checkpoint.size, 20);
    let r = client
        .get(format!("{url}/v1/proof?index=3&size=20"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    // Resubmitting returns the same index immediately.
    let r = client
        .post(format!("{url}/v1/add-entry"))
        .bearer_auth(TOKEN)
        .body("doc 5")
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = r.json().await.unwrap();
    let lh = hex::encode(leaf_hash(b"doc 5"));
    assert_eq!(body["leaf_hash"], lh);
    let r = client
        .get(format!("{url}/v1/lookup?leaf_hash={lh}"))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
}

#[tokio::test]
async fn auth_and_validation() {
    let (url, _, _dir) = start().await;
    let client = reqwest::Client::new();
    let r = client
        .post(format!("{url}/v1/add-entry"))
        .body("x")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    let r = client
        .post(format!("{url}/v1/add-entry"))
        .bearer_auth("wrong")
        .body("x")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    let r = client
        .post(format!("{url}/v1/add-entry"))
        .bearer_auth(TOKEN)
        .body(vec![0u8; 2000])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    let r = client
        .post(format!("{url}/v1/add-entry?wait=false"))
        .bearer_auth(TOKEN)
        .body("later")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 202);
    let r = client
        .get(format!("{url}/v1/proof?index=0&size=999"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    let r = client
        .get(format!("{url}/tile/../../etc/passwd"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
}
