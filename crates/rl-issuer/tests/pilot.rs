//! M5 acceptance: "a pilot issuer issues documents from its own system".
//!
//! A real document log (sequencer + two witnesses, registry-checked) over HTTP; an issuer
//! configured from `issuer.toml` issues single documents, PDFs, a CSV batch, a correction and
//! a withdrawal; the sidecar issues for "another language"; every code verifies with the
//! offline verifier; the monitor stays quiet for the issuer's own entries and raises an alarm
//! for an entry made with a stolen key.

use futures::future::BoxFuture;
use rl_entry::{EntryBody, Kind, Reason, commitment, doc_ref, key_id, public_key};
use rl_issuer::batch::{self, Outputs, RowOutcome};
use rl_issuer::ledger::Status;
use rl_issuer::monitor::Monitor;
use rl_issuer::serve::{Sidecar, router};
use rl_issuer::{Action, Issuer, system_clock};
use rl_merkle::{MemoryTree, leaf_hash};
use rl_note::{Algorithm, Checkpoint, Note, Signer};
use rl_registry::{Action as RegAction, Registry, RegistryBody};
use rl_sequencer::api::{ApiConfig, hash_token};
use rl_sequencer::db::Db;
use rl_sequencer::validators::DocumentValidator;
use rl_sequencer::witnesses::{WitnessReply, WitnessSpec, WitnessTransport, Witnesses};
use rl_sequencer::{Sequencer, SequencerConfig};
use rl_storage::{HttpStorage, MemStorage};
use rl_verify::schema::Schemas;
use rl_verify::{RegistrySnapshot, Status as VStatus, Trust, verify};
use rl_witness::{Refusal, Witness, WitnessDb};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

const DOC_ORIGIN: &str = "results.pilot.test/log/1";
const REG_ORIGIN: &str = "registry.pilot.test/log/1";
const ISSUER: [u8; 8] = *b"PILOT001";
const ISSUER_SEED: [u8; 32] = [21; 32];
const AUTH: [u8; 32] = [22; 32];
const TOKEN: &str = "pilot-issuer-token";

const SCHEMA: &str = r#"{
  "doc_type": 3,
  "name": "transcript.v1",
  "title": "Degree result",
  "fields": [
    {"key": 1, "name": "holder_name", "type": "text"},
    {"key": 3, "name": "programme", "type": "text"},
    {"key": 5, "name": "class", "type": "text"},
    {"key": 6, "name": "cgpa", "type": "decimal"},
    {"key": 7, "name": "date_awarded", "type": "date"},
    {"key": 8, "name": "doc_number", "type": "text"},
    {"key": 9, "name": "pdf_sha256", "type": "bytes32", "optional": true}
  ],
  "display": ["holder_name", "programme", "class", "cgpa", "date_awarded", "doc_number"]
}
"#;

fn now() -> u64 {
    (system_clock())()
}

fn doc_signer() -> Signer {
    Signer::from_seed(DOC_ORIGIN, Algorithm::Ed25519, &[23; 32]).unwrap()
}

fn reg_signer() -> Signer {
    Signer::from_seed(REG_ORIGIN, Algorithm::Ed25519, &[24; 32]).unwrap()
}

fn witness_signer(i: u8) -> Signer {
    Signer::from_seed(
        &format!("w{i}.pilot.test"),
        Algorithm::Cosignature,
        &[30 + i; 32],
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

fn registry_entries(t: u64) -> Vec<Vec<u8>> {
    let schema_sha: [u8; 32] = rl_pdf::sha256(SCHEMA.as_bytes());
    let e = |action, issuer_key: Option<&[u8; 32]>| {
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
    };
    vec![
        e(
            RegAction::Register {
                legal_name: "Pilot University".into(),
                country: "NG".into(),
                domain: "pilot.test".into(),
                category: 1,
                accreditation: None,
                key: public_key(&ISSUER_SEED),
                valid_from: t,
            },
            Some(&ISSUER_SEED),
        ),
        e(
            RegAction::SchemaAdd {
                doc_type: 3,
                schema_sha256: schema_sha,
                url: "https://pilot.test/transcript.v1.json".into(),
                flags: 0,
            },
            None,
        ),
    ]
}

fn trust_toml() -> String {
    let ws: Vec<String> = (1..=2)
        .map(|i| format!("{:?}", witness_signer(i).verifier().to_vkey()))
        .collect();
    let ws = ws.join(", ");
    format!(
        "[log.\"{DOC_ORIGIN}\"]\nkey = {:?}\nwitnesses_required = 2\nwitnesses = [{ws}]\n\n\
         [log.\"{REG_ORIGIN}\"]\nkey = {:?}\nwitnesses_required = 2\nwitnesses = [{ws}]\n\n\
         [registry]\nlog = \"{REG_ORIGIN}\"\nauthority_keys = [\"{}\"]\n",
        doc_signer().verifier().to_vkey(),
        reg_signer().verifier().to_vkey(),
        hex::encode(public_key(&AUTH))
    )
}

/// A registry snapshot as a verifier would download it.
fn snapshot(trust: &Trust, entries: &[Vec<u8>]) -> RegistrySnapshot {
    let mut tree = MemoryTree::new();
    for e in entries {
        tree.push(e);
    }
    let text = Checkpoint::new(REG_ORIGIN, tree.size(), tree.root()).to_text();
    let mut note = Note::sign(&text, &[&reg_signer()], None).unwrap();
    for i in 1..=2 {
        note.add_signature(&witness_signer(i), Some(now())).unwrap();
    }
    RegistrySnapshot::load(
        trust,
        &RegistrySnapshot::encode(&note.to_string(), entries).unwrap(),
    )
    .unwrap()
}

struct World {
    _dir: tempfile::TempDir,
    config: std::path::PathBuf,
    url: String,
    seq: Sequencer<Arc<MemStorage>>,
    trust: Trust,
    snapshot: RegistrySnapshot,
    schemas: Schemas,
}

async fn world() -> World {
    let dir = tempfile::tempdir().unwrap();
    let t0 = now() - 1000;
    let reg = registry_entries(t0);
    let mut registry = Registry::new(vec![public_key(&AUTH)]);
    for e in &reg {
        registry.apply(e).unwrap();
    }
    let registry = Arc::new(RwLock::new(registry));
    let witnesses = Witnesses {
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
    };
    let seq = Sequencer::open_with_witnesses(
        SequencerConfig {
            batch_interval: Duration::from_millis(50),
            ..SequencerConfig::new(DOC_ORIGIN)
        },
        Db::open(&dir.path().join("log.db")).unwrap(),
        Arc::new(MemStorage::new()),
        doc_signer(),
        Box::new(DocumentValidator::new(registry, 3600, Arc::new(now))),
        witnesses,
    )
    .await
    .unwrap();
    let runner = seq.clone();
    tokio::spawn(async move { runner.run().await });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let api = ApiConfig {
        tokens: HashMap::from([(hash_token(TOKEN), hex::encode(ISSUER))]),
        serve_static: true,
        wait_timeout: Duration::from_secs(20),
    };
    tokio::spawn(axum::serve(listener, rl_sequencer::api::router(seq.clone(), api)).into_future());

    // The issuer's own files, as `rl-issuer keygen` and the operator would give them.
    let d = dir.path();
    let w = |name: &str, text: &str| std::fs::write(d.join(name), text).unwrap();
    w("issuer.key", &hex::encode(ISSUER_SEED));
    w("ref.key", &hex::encode([25u8; 32]));
    w("log.token", TOKEN);
    w("trust.toml", &trust_toml());
    w("transcript.v1.json", SCHEMA);
    w(
        "issuer.toml",
        &format!(
            "schemas = [\"transcript.v1.json\"]\n\n\
             [issuer]\nid = \"{}\"\nsigning_key = \"file:issuer.key\"\nref_key = \"file:ref.key\"\nledger = \"ledger.db\"\n\n\
             [log]\norigin = \"{DOC_ORIGIN}\"\napi = \"{url}\"\ntoken = \"file:log.token\"\npublic = \"{url}\"\ntrust = \"trust.toml\"\n\n\
             [qr]\ncaption = \"Verify at https://verify.pilot.test\"\n\n\
             [pdf]\nheading = \"Pilot University\"\n",
            hex::encode(ISSUER)
        ),
    );
    let trust = Trust::from_toml(&trust_toml()).unwrap();
    let snapshot = snapshot(&trust, &reg);
    World {
        config: d.join("issuer.toml"),
        _dir: dir,
        url,
        seq,
        trust,
        snapshot,
        schemas: Schemas::from_files(&[SCHEMA]).unwrap(),
    }
}

impl World {
    fn check(&self, text: &str) -> rl_verify::Report {
        verify(text, &self.trust, &self.snapshot, now())
    }

    fn monitor(&self) -> Monitor<HttpStorage> {
        let policy = rl_note::policy::TrustPolicy::from_toml(&trust_toml())
            .unwrap()
            .log(DOC_ORIGIN)
            .unwrap()
            .clone();
        Monitor::new(
            HttpStorage::new(&self.url, Duration::from_secs(10)).unwrap(),
            policy,
            ISSUER,
            system_clock(),
        )
    }
}

fn claims(issuer: &Issuer, name: &str, number: &str) -> rl_issuer::ClaimsBuilder {
    let mut c = issuer.claims(3).unwrap();
    c.set("holder_name", name)
        .unwrap()
        .set("programme", "BSc Computer Science")
        .unwrap()
        .set("class", "First Class")
        .unwrap()
        .set("cgpa", "4.62")
        .unwrap()
        .set("date_awarded", "2027-07-14")
        .unwrap()
        .set("doc_number", number)
        .unwrap();
    c
}

fn claim_value(r: &rl_verify::Report, schemas: &Schemas, label: &str) -> Option<String> {
    r.details
        .as_ref()?
        .labelled_claims(Some(schemas))
        .into_iter()
        .find(|(l, _)| l == label)
        .map(|(_, v)| v)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pilot_issuer_issues_from_its_own_system() {
    let w = world().await;
    let issuer = Issuer::load(&w.config).unwrap();

    // --- One document, as a PDF with the code stamped in. -----------------------------------
    let (doc, pdf) = batch::issue_pdf(
        &issuer,
        "Pilot University",
        claims(&issuer, "Tolúwalọpẹ́ Adébáyọ̀", "TR/2027/0042"),
        Action::Issue,
    )
    .await
    .unwrap();
    let r = w.check(&doc.text(true).unwrap());
    assert_eq!(r.status, VStatus::ValidOffline, "{:?}", r.problem);
    assert_eq!(
        claim_value(&r, &w.schemas, "Holder name").as_deref(),
        Some("Tolúwalọpẹ́ Adébáyọ̀")
    );
    assert_eq!(
        r.details.as_ref().unwrap().issuer_name(),
        "Pilot University"
    );
    // The PDF carries the payload, is unchanged since issue, and its original's hash is the
    // logged `pdf_sha256`.
    let e = rl_pdf::inspect(&pdf).unwrap().expect("embedded payload");
    assert!(e.intact);
    assert_eq!(e.payload, doc.payload(true).unwrap().to_bytes());
    assert_eq!(
        claim_value(&r, &w.schemas, "Pdf sha256"),
        Some(hex::encode(e.original_sha256))
    );
    // The online code is small and needs the network.
    let online = doc.text(false).unwrap();
    assert!(online.len() < 600, "online code is {} chars", online.len());
    assert_eq!(w.check(&online).status, VStatus::NeedsOnline);
    assert!(
        issuer
            .ledger(|l| l.by_index(doc.index))
            .unwrap()
            .unwrap()
            .status
            == Status::Logged
    );

    // Claims are checked against the schema before anything is signed.
    let mut bad = issuer.claims(3).unwrap();
    assert!(bad.set("cgpa", "four").is_err());
    assert!(bad.set("date_awarded", "2027-02-30").is_err());
    assert!(bad.set("nickname", "x").is_err());
    assert!(issuer.issue(bad, Action::Issue).await.is_err());

    // --- A CSV batch: one bad row is reported, the rest issued; a rerun skips them. ---------
    let csv = "holder_name,programme,class,cgpa,date_awarded,doc_number\n\
               Ada Obi,BSc Physics,Second Class Upper,3.91,2027-07-14,TR/2027/0100\n\
               \"Bello, Musa\",BSc Physics,First Class,4.70,2027-07-14,TR/2027/0101\n\
               Chioma Eze,BSc Physics,Third Class,2.10,14/07/2027,TR/2027/0102\n\
               Dayo Ade,BSc Physics,Pass,1.80,2027-07-14,TR/2027/0103\n";
    let out = w.config.parent().unwrap().join("out");
    let o = Outputs {
        pdf: true,
        png: true,
        parallel: 4,
        heading: "Pilot University".into(),
        ..Outputs::default()
    };
    let res = batch::run(&issuer, 3, csv, &out, &o).await.unwrap();
    let issued: Vec<u64> = res
        .iter()
        .filter_map(|r| match r.outcome {
            RowOutcome::Issued { index } => Some(index),
            _ => None,
        })
        .collect();
    assert_eq!(issued.len(), 3, "{res:?}");
    assert!(matches!(&res[2].outcome, RowOutcome::Failed(e) if e.contains("date")));
    let report = std::fs::read_to_string(out.join("report.csv")).unwrap();
    assert!(report.contains("3,failed,,TR/2027/0102,"), "{report}");
    for stem in ["TR_2027_0100", "TR_2027_0101", "TR_2027_0103"] {
        let pdf = std::fs::read(out.join(format!("{stem}.pdf"))).unwrap();
        let e = rl_pdf::inspect(&pdf).unwrap().unwrap();
        assert!(e.intact);
        let text = rl_qr::Payload::from_bytes(&e.payload).unwrap().to_text();
        assert_eq!(w.check(&text).status, VStatus::ValidOffline);
        assert!(out.join(format!("{stem}.png")).exists());
    }
    let again = batch::run(&issuer, 3, csv, &out, &o).await.unwrap();
    assert_eq!(
        again
            .iter()
            .filter(|r| matches!(r.outcome, RowOutcome::Skipped { .. }))
            .count(),
        3
    );

    // --- A correction and a withdrawal. -----------------------------------------------------
    let mut fixed = claims(&issuer, "Tolúwalọpẹ́ Adébáyọ̀", "TR/2027/0042");
    fixed.set("cgpa", "4.65").unwrap();
    let corr = issuer
        .issue(
            fixed,
            Action::Correct {
                supersedes: doc.index,
                reason: Reason::Regrade,
            },
        )
        .await
        .unwrap();
    let r = w.check(&corr.text(true).unwrap());
    assert_eq!(r.status, VStatus::ValidOffline);
    assert_eq!(r.details.as_ref().unwrap().supersedes, Some(doc.index));
    assert!(r.message().contains("corrects an earlier one"));
    let wd = issuer.withdraw(issued[2], Reason::Withdrawn).await.unwrap();
    assert_eq!(wd.entry.body.kind, Kind::Revocation);
    // Not someone else's document, and not twice.
    assert!(issuer.withdraw(99_999, Reason::Withdrawn).await.is_err());
    assert!(issuer.withdraw(issued[2], Reason::Withdrawn).await.is_err());

    // --- Look up by document number (from the log, §17.1). ----------------------------------
    let found = issuer.lookup("TR/2027/0042").await.unwrap();
    let idx: Vec<u64> = found.iter().map(|f| f.0).collect();
    assert_eq!(idx, vec![doc.index, corr.index]);
    assert!(found.iter().all(|f| f.2.is_some()));

    // --- Reprint against the newest checkpoint. ---------------------------------------------
    let re = issuer.reprint(doc.index).await.unwrap();
    assert!(re.bundle.tree_size > doc.bundle.tree_size);
    assert_eq!(
        w.check(&re.text(true).unwrap()).status,
        VStatus::ValidOffline
    );

    // --- Crash between "recorded" and "logged": recover settles it. -------------------------
    let salt = [9u8; 16];
    let c = claims(&issuer, "Efe Ojo", "TR/2027/0200")
        .finish()
        .unwrap()
        .0;
    let entry = EntryBody {
        kind: Kind::Document,
        issuer: ISSUER,
        key: key_id(&public_key(&ISSUER_SEED)),
        doc_type: 3,
        issued_at: now(),
        commitment: commitment(&salt, &c),
        doc_ref: issuer.doc_ref("TR/2027/0200"),
        supersedes: None,
        reason: None,
    }
    .sign(&ISSUER_SEED)
    .unwrap()
    .to_bytes();
    let lh = leaf_hash(&entry);
    issuer
        .ledger(|l| l.begin(&lh, &entry, &salt, &c.to_cbor(), "TR/2027/0200", now()))
        .unwrap();
    // (The process "died" after sending: the log has it, the ledger says "submitting".)
    w.seq.submit(&entry, &hex::encode(ISSUER)).unwrap();
    assert_eq!(issuer.recover().await.unwrap(), (1, 0, 0));
    assert_eq!(issuer.ledger(|l| l.count(Status::Submitting)).unwrap(), 0);

    // --- The sidecar, as a PHP or Node system would call it. --------------------------------
    let side_issuer = Issuer::load(&w.config).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let side = format!("http://{}", listener.local_addr().unwrap());
    let sc = Arc::new(Sidecar {
        issuer: side_issuer,
        token_sha256: Some(hash_token("local-secret")),
        monitor: Some(w.monitor()),
        heading: "Pilot University".into(),
    });
    tokio::spawn(axum::serve(listener, router(sc)).into_future());
    let http = reqwest::Client::new();
    let body = serde_json::json!({
        "doc_type": 3,
        "claims": {
            "holder_name": "Femi Kuti", "programme": "BA Music", "class": "First Class",
            "cgpa": 4.9, "date_awarded": "2027-07-14", "doc_number": "TR/2027/0300"
        },
        "outputs": ["text", "text_online", "pdf", "png"]
    });
    let unauth = http
        .post(format!("{side}/v1/issue"))
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status().as_u16(), 401);
    let resp: serde_json::Value = http
        .post(format!("{side}/v1/issue"))
        .bearer_auth("local-secret")
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let text = resp["text"].as_str().expect("text output");
    assert_eq!(w.check(text).status, VStatus::ValidOffline, "{resp}");
    assert!(resp["pdf"].as_str().is_some() && resp["png"].as_str().is_some());
    let bad: serde_json::Value = http
        .post(format!("{side}/v1/issue"))
        .bearer_auth("local-secret")
        .header("content-type", "application/json")
        .body(serde_json::json!({"doc_type": 3, "claims": {"holder_name": "X"}}).to_string())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(bad["error"].as_str().unwrap().contains("missing"), "{bad}");

    // --- The monitor: quiet for our own entries... ------------------------------------------
    let m = w.monitor();
    let run = issuer.run_monitor(&m).await.unwrap();
    assert!(run.alarms.is_empty(), "{:?}", run.alarms);
    let logged = issuer.ledger(|l| l.count(Status::Logged)).unwrap();
    assert_eq!(run.own, logged, "every entry of ours is in the ledger");
    assert_eq!(run.to, w.seq.latest().size);

    // ...and an alarm for an entry made with a stolen key.
    let mut stolen_salt = [0u8; 16];
    stolen_salt[0] = 1;
    let forged = EntryBody {
        kind: Kind::Document,
        issuer: ISSUER,
        key: key_id(&public_key(&ISSUER_SEED)),
        doc_type: 3,
        issued_at: now(),
        commitment: commitment(&stolen_salt, &c),
        doc_ref: doc_ref(b"whatever", "FAKE/1"),
        supersedes: None,
        reason: None,
    }
    .sign(&ISSUER_SEED)
    .unwrap()
    .to_bytes();
    w.seq.submit(&forged, &hex::encode(ISSUER)).unwrap();
    let (forged_at, _) = w.seq.wait_published(&leaf_hash(&forged)).await.unwrap();
    let run = issuer.run_monitor(&m).await.unwrap();
    assert_eq!(run.alarms.len(), 1);
    assert_eq!(run.alarms[0].index, forged_at);
    assert!(run.alarms[0].what.contains("compromised"));
    assert_eq!(issuer.ledger(|l| l.alarms()).unwrap().len(), 1);
    // Nothing new: nothing raised again.
    assert!(issuer.run_monitor(&m).await.unwrap().alarms.is_empty());

    // A second monitor starting "from now" reads no history and checks the tiles' frontier.
    let fresh = Issuer::new(rl_issuer::Parts {
        issuer_id: ISSUER,
        signing_seed: ISSUER_SEED,
        ref_key: vec![25; 32],
        log: m_policy(),
        client: rl_issuer::client::LogClient::new(&w.url, TOKEN, Duration::from_secs(10)).unwrap(),
        ledger: rl_issuer::ledger::Ledger::open_in_memory().unwrap(),
        schemas: vec![rl_issuer::LoadedSchema::parse(SCHEMA).unwrap()],
        qr: Default::default(),
        clock: system_clock(),
    });
    let size = fresh.start_monitor_from_now(&m).await.unwrap();
    assert_eq!(size, w.seq.latest().size);
    let run = fresh.run_monitor(&m).await.unwrap();
    assert_eq!((run.from, run.to, run.alarms.len()), (size, size, 0));
}

fn m_policy() -> rl_note::CheckpointPolicy {
    rl_note::policy::TrustPolicy::from_toml(&trust_toml())
        .unwrap()
        .log(DOC_ORIGIN)
        .unwrap()
        .clone()
}
