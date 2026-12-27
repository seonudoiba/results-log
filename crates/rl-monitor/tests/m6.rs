//! M6 acceptance: "a correction is shown as superseding on the verifier".
//!
//! A registry log and a document log (two witnesses, registry-checked) over HTTP; an issuer
//! issues, corrects and withdraws through the SDK; the verifier checks the codes online with
//! the log's `/v1/supersessions` answer. The public monitor rebuilds the supersession index
//! from the log, agrees with the operator's, notices the watched issuer's registry entries,
//! and raises alarms for an index that hides supersessions and for a log that accepts entries
//! it should refuse.

use axum::extract::Path as AxPath;
use axum::routing::get;
use futures::future::BoxFuture;
use rl_entry::{EntryBody, Kind, Reason, key_id, public_key};
use rl_issuer::{Action, Issuer};
use rl_monitor::db::Db;
use rl_monitor::{Monitor, MonitorConfig, system_clock};
use rl_note::policy::TrustPolicy;
use rl_note::{Algorithm, Signer};
use rl_registry::{Action as RegAction, Registry, RegistryBody};
use rl_sequencer::api::{ApiConfig, hash_token};
use rl_sequencer::db::Db as SeqDb;
use rl_sequencer::follow::RegistryFollower;
use rl_sequencer::proofs::read_entries;
use rl_sequencer::validators::{DocumentValidator, RegistryValidator};
use rl_sequencer::witnesses::{WitnessReply, WitnessSpec, WitnessTransport, Witnesses};
use rl_sequencer::{AcceptAll, EntryValidator, Sequencer, SequencerConfig};
use rl_storage::{MemStorage, PublicFiles, Storage};
use rl_verify::schema::Schemas;
use rl_verify::{OnlineStatus, RegistrySnapshot, Status, Trust, online_url, verify_online};
use rl_witness::{Refusal, Witness, WitnessDb};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

const DOC_ORIGIN: &str = "results.m6.test/log/1";
const REG_ORIGIN: &str = "registry.m6.test/log/1";
const ISSUER: [u8; 8] = *b"M6UNIV01";
const ISSUER_SEED: [u8; 32] = [61; 32];
const AUTH: [u8; 32] = [62; 32];
const TOKEN: &str = "m6-issuer-token";

const SCHEMA: &str = r#"{
  "doc_type": 3,
  "name": "transcript.v1",
  "title": "Degree result",
  "fields": [
    {"key": 1, "name": "holder_name", "type": "text"},
    {"key": 5, "name": "class", "type": "text"},
    {"key": 8, "name": "doc_number", "type": "text"}
  ],
  "display": ["holder_name", "class", "doc_number"]
}
"#;

fn now() -> u64 {
    (system_clock())()
}

fn doc_signer() -> Signer {
    Signer::from_seed(DOC_ORIGIN, Algorithm::Ed25519, &[63; 32]).unwrap()
}

fn reg_signer() -> Signer {
    Signer::from_seed(REG_ORIGIN, Algorithm::Ed25519, &[64; 32]).unwrap()
}

fn witness_signer(i: u8) -> Signer {
    Signer::from_seed(
        &format!("w{i}.m6.test"),
        Algorithm::Cosignature,
        &[70 + i; 32],
    )
    .unwrap()
}

struct Local(Arc<Witness>);

impl WitnessTransport for Local {
    fn add_checkpoint(&self, body: String) -> BoxFuture<'_, Result<WitnessReply, String>> {
        Box::pin(async move {
            match self.0.add_checkpoint(&body) {
                Ok(lines) => Ok(WitnessReply::Cosigned(lines)),
                Err(Refusal::Conflict(n)) => Ok(WitnessReply::Conflict(n)),
                Err(e) => Err(e.to_string()),
            }
        })
    }
}

/// Two fresh witnesses for the document log.
fn witnesses() -> Witnesses {
    Witnesses {
        list: (1..=2)
            .map(|i| WitnessSpec {
                key: witness_signer(i).verifier(),
                transport: Box::new(Local(Arc::new(
                    Witness::new(
                        witness_signer(i),
                        vec![doc_signer().verifier()],
                        WitnessDb::open_in_memory().unwrap(),
                        Arc::new(now),
                    )
                    .unwrap(),
                ))),
            })
            .collect(),
        required: 2,
    }
}

fn reg_entry(t: u64, action: RegAction, issuer_key: Option<&[u8; 32]>) -> Vec<u8> {
    RegistryBody {
        issuer: ISSUER,
        time: t,
        action,
        authority_key: key_id(&public_key(&AUTH)),
        issuer_key: issuer_key.map(|s| key_id(&public_key(s))),
    }
    .sign(&AUTH, issuer_key)
    .unwrap()
    .to_bytes()
}

fn trust_toml(doc_url: &str) -> String {
    let ws: Vec<String> = (1..=2)
        .map(|i| format!("{:?}", witness_signer(i).verifier().to_vkey()))
        .collect();
    format!(
        "[log.\"{DOC_ORIGIN}\"]\nkey = {:?}\nurl = \"{doc_url}\"\nwitnesses_required = 2\nwitnesses = [{}]\n\n\
         [log.\"{REG_ORIGIN}\"]\nkey = {:?}\nwitnesses_required = 0\n\n\
         [registry]\nlog = \"{REG_ORIGIN}\"\nauthority_keys = [\"{}\"]\n",
        doc_signer().verifier().to_vkey(),
        ws.join(", "),
        reg_signer().verifier().to_vkey(),
        hex::encode(public_key(&AUTH))
    )
}

async fn serve(app: axum::Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(axum::serve(listener, app).into_future());
    url
}

fn api(tokens: HashMap<[u8; 32], String>) -> ApiConfig {
    ApiConfig {
        tokens,
        serve_static: true,
        wait_timeout: Duration::from_secs(20),
    }
}

/// A document log over HTTP with the given validator.
async fn doc_log(
    dir: &std::path::Path,
    name: &str,
    validator: Box<dyn EntryValidator>,
) -> (Sequencer<Arc<MemStorage>>, String) {
    let seq = Sequencer::open_with_witnesses(
        SequencerConfig {
            batch_interval: Duration::from_millis(50),
            ..SequencerConfig::new(DOC_ORIGIN)
        },
        SeqDb::open(&dir.join(format!("{name}.db"))).unwrap(),
        Arc::new(MemStorage::new()),
        doc_signer(),
        validator,
        witnesses(),
    )
    .await
    .unwrap();
    let runner = seq.clone();
    tokio::spawn(async move { runner.run().await });
    let tokens = HashMap::from([(hash_token(TOKEN), hex::encode(ISSUER))]);
    let url = serve(rl_sequencer::api::router(seq.clone(), api(tokens))).await;
    (seq, url)
}

struct World {
    dir: tempfile::TempDir,
    reg_url: String,
    reg_storage: Arc<MemStorage>,
    doc_url: String,
    trust_toml: String,
}

async fn world() -> World {
    let dir = tempfile::tempdir().unwrap();
    // The registry log: the issuer and its schema.
    let reg_storage = Arc::new(MemStorage::new());
    let reg_seq = Sequencer::open(
        SequencerConfig {
            max_entry_size: 2048,
            ..SequencerConfig::new(REG_ORIGIN)
        },
        SeqDb::open(&dir.path().join("reg.db")).unwrap(),
        reg_storage.clone(),
        reg_signer(),
        Box::new(RegistryValidator::new(
            Arc::new(RwLock::new(Registry::new(vec![public_key(&AUTH)]))),
            3600,
            Arc::new(now),
        )),
    )
    .await
    .unwrap();
    let t0 = now() - 1000;
    for e in [
        reg_entry(
            t0,
            RegAction::Register {
                legal_name: "M6 University".into(),
                country: "NG".into(),
                domain: "m6.test".into(),
                category: 1,
                accreditation: None,
                key: public_key(&ISSUER_SEED),
                valid_from: t0,
            },
            Some(&ISSUER_SEED),
        ),
        reg_entry(
            t0,
            RegAction::SchemaAdd {
                doc_type: 3,
                schema_sha256: sha256(SCHEMA.as_bytes()),
                url: "https://m6.test/transcript.v1.json".into(),
                flags: 0,
            },
            None,
        ),
    ] {
        reg_seq.submit(&e, "authority").unwrap();
        reg_seq.integrate_once().await.unwrap();
    }
    let reg_url = serve(rl_sequencer::api::router(reg_seq, api(HashMap::new()))).await;

    // The document log follows the registry from its public files.
    let registry = Arc::new(RwLock::new(Registry::new(vec![public_key(&AUTH)])));
    let reg_policy = TrustPolicy::from_toml(&trust_toml("x"))
        .unwrap()
        .log(REG_ORIGIN)
        .unwrap()
        .clone();
    let mut follower = RegistryFollower::new(
        PublicFiles::open(&reg_url, Duration::from_secs(5)).unwrap(),
        reg_policy,
        registry.clone(),
    );
    assert_eq!(follower.refresh().await.unwrap(), 2);
    let (_, doc_url) = doc_log(
        dir.path(),
        "doc",
        Box::new(DocumentValidator::new(registry, 3600, Arc::new(now))),
    )
    .await;

    // The issuer's files.
    let trust_toml = trust_toml(&doc_url);
    let d = dir.path();
    let w = |name: &str, text: &str| std::fs::write(d.join(name), text).unwrap();
    w("issuer.key", &hex::encode(ISSUER_SEED));
    w("ref.key", &hex::encode([65u8; 32]));
    w("log.token", TOKEN);
    w("trust.toml", &trust_toml);
    w("transcript.v1.json", SCHEMA);
    w(
        "issuer.toml",
        &format!(
            "schemas = [\"transcript.v1.json\"]\n\n\
             [issuer]\nid = \"{}\"\nsigning_key = \"file:issuer.key\"\nref_key = \"file:ref.key\"\nledger = \"ledger.db\"\n\n\
             [log]\norigin = \"{DOC_ORIGIN}\"\napi = \"{doc_url}\"\ntoken = \"file:log.token\"\npublic = \"{doc_url}\"\ntrust = \"trust.toml\"\n\n\
             [qr]\ncaption = \"Verify at https://verify.m6.test\"\n",
            hex::encode(ISSUER)
        ),
    );
    World {
        dir,
        reg_url,
        reg_storage,
        doc_url,
        trust_toml,
    }
}

fn sha256(b: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(b).into()
}

impl World {
    fn trust(&self) -> Trust {
        Trust::from_toml(&self.trust_toml).unwrap()
    }

    /// The registry snapshot a verifier would download.
    async fn snapshot(&self) -> RegistrySnapshot {
        let cp =
            String::from_utf8(self.reg_storage.get("checkpoint").await.unwrap().unwrap()).unwrap();
        let size: u64 = cp.lines().nth(1).unwrap().parse().unwrap();
        let entries = read_entries(&self.reg_storage, 0, size, size)
            .await
            .unwrap();
        RegistrySnapshot::load(
            &self.trust(),
            &RegistrySnapshot::encode(&cp, &entries).unwrap(),
        )
        .unwrap()
    }

    /// Checks a code online as the apps do: fetch `online_url`, then `verify_online`.
    async fn check_online(&self, text: &str) -> rl_verify::Report {
        let trust = self.trust();
        let url = online_url(text, &trust).expect("the trust policy has the log's url");
        let body = reqwest::get(&url).await.unwrap().text().await.unwrap();
        let answer = OnlineStatus::from_json(&body).unwrap();
        verify_online(text, &trust, &self.snapshot().await, now(), Ok(&answer))
    }

    fn monitor(&self, docs: &str, api: Option<String>) -> Monitor<PublicFiles> {
        let p = TrustPolicy::from_toml(&self.trust_toml).unwrap();
        let open = |u: &str| PublicFiles::open(u, Duration::from_secs(10)).unwrap();
        Monitor::new(MonitorConfig {
            docs: open(docs),
            doc_policy: p.log(DOC_ORIGIN).unwrap().clone(),
            registry_files: open(&self.reg_url),
            reg_policy: p.log(REG_ORIGIN).unwrap().clone(),
            authorities: vec![public_key(&AUTH)],
            api,
            watch: vec![ISSUER],
            max_skew: rl_verify::DEFAULT_MAX_SKEW,
            timeout: Duration::from_secs(10),
            clock: system_clock(),
        })
        .unwrap()
    }
}

fn claims(issuer: &Issuer, name: &str, class: &str, number: &str) -> rl_issuer::ClaimsBuilder {
    let mut c = issuer.claims(3).unwrap();
    c.set("holder_name", name)
        .unwrap()
        .set("class", class)
        .unwrap()
        .set("doc_number", number)
        .unwrap();
    c
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_correction_is_shown_as_superseding_on_the_verifier() {
    let w = world().await;
    let issuer = Issuer::load(&w.dir.path().join("issuer.toml")).unwrap();
    let schemas = Schemas::from_files(&[SCHEMA]).unwrap();

    // Issue a result, then correct it (regrade); issue another and withdraw it.
    let first = issuer
        .issue(
            claims(&issuer, "Ngozi Eze", "Second Class Upper", "M6/0001"),
            Action::Issue,
        )
        .await
        .unwrap();
    let text = first.text(true).unwrap();
    let r = w.check_online(&text).await;
    assert_eq!(r.status, Status::Valid, "{}", r.message());

    let fixed = issuer
        .issue(
            claims(&issuer, "Ngozi Eze", "First Class", "M6/0001"),
            Action::Correct {
                supersedes: first.index,
                reason: Reason::Regrade,
            },
        )
        .await
        .unwrap();
    let other = issuer
        .issue(
            claims(&issuer, "Kunle Bada", "Pass", "M6/0002"),
            Action::Issue,
        )
        .await
        .unwrap();
    let wd = issuer.withdraw(other.index, Reason::Fraud).await.unwrap();

    // The acceptance: the old paper, its code checked offline against an older checkpoint,
    // now shows as superseded by the correction.
    let r = w.check_online(&text).await;
    assert_eq!(
        r.status,
        Status::Superseded { by: fixed.index },
        "{}",
        r.message()
    );
    let j = r.to_json(Some(&schemas));
    assert_eq!(j["status"], "superseded");
    assert_eq!(j["online"]["supersessions"][0]["reason"], "regrade");
    assert!(r.message().contains("corrected version"), "{}", r.message());
    println!("{}\n  {}", r.headline(), r.message());
    // Its online-only code too.
    let r = w.check_online(&first.text(false).unwrap()).await;
    assert_eq!(r.status, Status::Superseded { by: fixed.index });
    // The correction itself is current.
    let r = w.check_online(&fixed.text(true).unwrap()).await;
    assert_eq!(r.status, Status::Valid, "{}", r.message());
    // The withdrawn one.
    let r = w.check_online(&other.text(true).unwrap()).await;
    assert_eq!(
        r.status,
        Status::Withdrawn {
            by: wd.index,
            reason: Some(Reason::Fraud)
        }
    );
    // Offline, the old code still says valid as of its checkpoint, and says to go online.
    let offline = rl_verify::verify(&text, &w.trust(), &w.snapshot().await, now());
    assert_eq!(offline.status, Status::ValidOffline);
    assert!(offline.message().contains("go online"));

    // --- The public monitor rebuilds the index and agrees with the operator's. --------------
    let m = w.monitor(&w.doc_url, Some(w.doc_url.clone()));
    let db = Mutex::new(Db::open_in_memory().unwrap());
    let run = m.run(&db).await.unwrap();
    assert!(run.alarms.is_empty(), "{:?}", run.alarms);
    assert_eq!(run.to, wd.index + 1);
    assert_eq!(run.supersessions, 2);
    assert_eq!(run.compared, 2);
    assert_eq!(run.registry_size, 2);
    assert_eq!(run.notices.len(), 2, "{:?}", run.notices); // registered, schema added
    assert_eq!(
        db.lock().unwrap().chain(first.index).unwrap(),
        [fixed.index]
    );
    assert_eq!(db.lock().unwrap().chain(other.index).unwrap(), [wd.index]);
    // Nothing new: a quiet run.
    let again = m.run(&db).await.unwrap();
    assert!(again.alarms.is_empty() && again.notices.is_empty());
    assert_eq!((again.from, again.to, again.compared), (run.to, run.to, 0));
    // A correction of the correction extends the chain, in the index and on the verifier.
    let fixed2 = issuer
        .issue(
            claims(&issuer, "Ngozi Eze", "First Class", "M6/0001"),
            Action::Correct {
                supersedes: fixed.index,
                reason: Reason::Typo,
            },
        )
        .await
        .unwrap();
    let r = w.check_online(&text).await;
    assert_eq!(r.status, Status::Superseded { by: fixed2.index });
    assert_eq!(r.online.as_ref().unwrap().supersessions.len(), 2);
    let run = m.run(&db).await.unwrap();
    assert!(run.alarms.is_empty(), "{:?}", run.alarms);
    assert_eq!((run.supersessions, run.compared), (1, 1));
    assert_eq!(
        db.lock().unwrap().chain(first.index).unwrap(),
        [fixed.index, fixed2.index]
    );

    // --- An operator whose index hides supersessions is caught. -----------------------------
    let real = w.doc_url.clone();
    let hiding = serve(axum::Router::new().route(
        "/v1/supersessions/{index}",
        get(move |AxPath(i): AxPath<u64>| {
            let real = real.clone();
            async move {
                let body = reqwest::get(format!("{real}/v1/supersessions/{i}"))
                    .await
                    .unwrap()
                    .text()
                    .await
                    .unwrap();
                let mut j: serde_json::Value = serde_json::from_str(&body).unwrap();
                j["supersessions"] = serde_json::json!([]);
                axum::Json(j)
            }
        }),
    ))
    .await;
    let m = w.monitor(&w.doc_url, Some(hiding));
    let db = Mutex::new(Db::open_in_memory().unwrap());
    let run = m.run(&db).await.unwrap();
    assert_eq!(run.alarms.len(), 3, "{:?}", run.alarms);
    assert!(
        run.alarms
            .iter()
            .all(|a| a.what.contains("does not list entry")),
        "{:?}",
        run.alarms
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_monitor_catches_a_log_that_accepts_bad_entries() {
    let w = world().await;
    // A log run with no checks at all (same name and key, its own witnesses).
    let (rogue, url) = doc_log(w.dir.path(), "rogue", Box::new(AcceptAll)).await;
    let p = hex::encode(ISSUER);
    let body_at = |key_seed: &[u8; 32], n: u8, supersedes: Option<u64>, issued_at: u64| {
        EntryBody {
            kind: if supersedes.is_some() {
                Kind::Correction
            } else {
                Kind::Document
            },
            issuer: ISSUER,
            key: key_id(&public_key(key_seed)),
            doc_type: 3,
            issued_at,
            commitment: [n; 32],
            doc_ref: [n; 16],
            supersedes,
            reason: supersedes.map(|_| Reason::Typo),
        }
        .sign(key_seed)
        .unwrap()
        .to_bytes()
    };
    let body = |key_seed: &[u8; 32], n: u8, supersedes: Option<u64>| {
        body_at(key_seed, n, supersedes, now())
    };
    let entries = vec![
        body(&ISSUER_SEED, 1, None),                         // 0: fine
        body(&[99; 32], 2, Some(0)),                         // 1: unknown key
        b"not an entry at all".to_vec(),                     // 2: malformed
        body(&ISSUER_SEED, 3, Some(0)),                      // 3: fine, supersedes 0
        body(&ISSUER_SEED, 4, Some(0)),                      // 4: 0 is already superseded
        body_at(&ISSUER_SEED, 5, None, now() + 10 * 86_400), // 5: dated in the future
    ];
    for e in &entries {
        rogue.submit(e, &p).unwrap();
        rogue.integrate_once().await.unwrap();
    }
    let m = w.monitor(&url, None);
    let db = Mutex::new(Db::open_in_memory().unwrap());
    let run = m.run(&db).await.unwrap();
    let found: Vec<(Option<u64>, &str)> = run
        .alarms
        .iter()
        .map(|a| (a.index, a.what.as_str()))
        .collect();
    println!("{found:#?}");
    assert_eq!(run.alarms.len(), 4, "{found:#?}");
    assert!(found[0].0 == Some(1) && found[0].1.contains("registry check"));
    assert!(found[1].0 == Some(2) && found[1].1.contains("not a well-formed entry"));
    assert!(found[2].0 == Some(4) && found[2].1.contains("already superseded by entry 3"));
    assert!(found[3].0 == Some(5) && found[3].1.contains("later than it was logged"));
    assert_eq!(db.lock().unwrap().chain(0).unwrap(), [3]);

    // Then the log is replaced by another one with the same name and key: a fork.
    let (fork, url2) = doc_log(w.dir.path(), "fork", Box::new(AcceptAll)).await;
    fork.submit(&entries[0], &p).unwrap();
    fork.integrate_once().await.unwrap();
    let m2 = w.monitor(&url2, None);
    let err = m2.run(&db).await.unwrap_err();
    assert!(err.to_string().contains("went back"), "{err}");
    assert!(
        db.lock()
            .unwrap()
            .alarms()
            .unwrap()
            .iter()
            .any(|a| a.what.contains("MISBEHAVING"))
    );
}
