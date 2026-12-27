//! A complete, deterministic example: a registry log, a document log, three witnesses, a trust
//! policy, a registry snapshot, a schema, and QR codes for documents in every state. Used by
//! the tests and by `rl demo`, so the apps can be tried without running any servers.
//!
//! Every key here is derived from a public, fixed seed: never use them for anything real.

use crate::{OnlineStatus, ProvenEntry, RegistrySnapshot};
use rl_entry::{Claim, Claims, Entry, EntryBody, Kind, Reason, commitment, key_id, public_key};
use rl_merkle::{Hash, MemoryTree, inclusion_proof};
use rl_note::{Algorithm, Checkpoint, CheckpointPolicy, Note, Signer};
use rl_qr::Payload;
use rl_registry::{Action, RegistryBody, RevokeReason};
use sha2::{Digest, Sha256};

pub const DOC_ORIGIN: &str = "results.demo.example/log/1";
pub const REGISTRY_ORIGIN: &str = "registry.demo.example/log/1";
pub const ISSUER: [u8; 8] = *b"LCU-0001";

const AUTH: [u8; 32] = [1; 32];
const K1: [u8; 32] = [11; 32];
const K2: [u8; 32] = [12; 32];
/// Registry set up.
const TR: u64 = 1_780_000_000;
/// Documents issued (2026-07-14).
pub const TD: u64 = 1_784_000_000;

pub const SCHEMA: &str = r#"{
  "doc_type": 3,
  "name": "transcript.v1",
  "title": "Degree result",
  "fields": [
    {"key": 1, "name": "holder_name", "type": "text"},
    {"key": 2, "name": "holder_ref", "type": "text"},
    {"key": 3, "name": "programme", "type": "text"},
    {"key": 4, "name": "award", "type": "text"},
    {"key": 5, "name": "class", "type": "text"},
    {"key": 6, "name": "cgpa", "type": "decimal"},
    {"key": 7, "name": "date_awarded", "type": "date"},
    {"key": 8, "name": "doc_number", "type": "text"}
  ],
  "display": ["holder_name", "programme", "award", "class", "cgpa", "date_awarded", "doc_number"]
}
"#;

pub struct DemoDocument {
    /// File-name friendly.
    pub name: &'static str,
    pub description: &'static str,
    /// What `rl_verify::verify` should say: `valid_offline`, `key_compromised`, `invalid` or
    /// `needs_online` (as in the JSON report).
    pub expect: &'static str,
    /// What `rl_verify::verify_online` should say with the log's answer from [`Demo::online`].
    pub expect_online: &'static str,
    /// The text to put in the QR code.
    pub text: String,
    /// What is printed on the paper, label and value.
    pub printed: Vec<(&'static str, String)>,
}

pub struct Demo {
    pub trust_toml: String,
    pub registry_snapshot: Vec<u8>,
    /// Schema file texts.
    pub schemas: Vec<String>,
    pub documents: Vec<DemoDocument>,
    /// The log's online answer (JSON) for each document index, as `(index, json)`. The demo
    /// trust policy gives the document log the relative URL `online`, so these are served
    /// from `online/v1/supersessions/<index>`.
    pub online: Vec<(u64, String)>,
}

impl Demo {
    /// The log's online answer for an index, parsed.
    pub fn online_status(&self, index: u64) -> Option<OnlineStatus> {
        let j = &self.online.iter().find(|o| o.0 == index)?.1;
        OnlineStatus::from_json(j).ok()
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn log_signer(origin: &str, seed: u8) -> Signer {
    Signer::from_seed(origin, Algorithm::Ed25519, &[seed; 32]).unwrap()
}

fn witnesses() -> Vec<Signer> {
    (1..=3)
        .map(|i| {
            Signer::from_seed(
                &format!("witness{i}.demo.example"),
                Algorithm::Cosignature,
                &[40 + i; 32],
            )
            .unwrap()
        })
        .collect()
}

fn policy(signer: &Signer) -> CheckpointPolicy {
    CheckpointPolicy {
        origin: signer.name().into(),
        log_key: signer.verifier(),
        witnesses: witnesses().iter().map(Signer::verifier).collect(),
        witnesses_required: 2,
    }
}

/// Signs and cosigns (by all three witnesses, at `t`, `t+1`, `t+2`) the checkpoint of `tree`.
fn checkpoint(signer: &Signer, tree: &MemoryTree, t: u64) -> String {
    let text = Checkpoint::new(signer.name(), tree.size(), tree.root()).to_text();
    let mut note = Note::sign(&text, &[signer], None).unwrap();
    for (i, w) in witnesses().iter().enumerate() {
        note.add_signature(w, Some(t + i as u64)).unwrap();
    }
    note.to_string()
}

fn registry_entry(time: u64, action: Action, issuer_seed: Option<&[u8; 32]>) -> Vec<u8> {
    RegistryBody {
        issuer: ISSUER,
        time,
        action,
        authority_key: key_id(&public_key(&AUTH)),
        issuer_key: issuer_seed.map(|s| key_id(&public_key(s))),
    }
    .sign(&AUTH, issuer_seed)
    .unwrap()
    .to_bytes()
}

fn claims(name: &str, class: &str, number: &str) -> Claims {
    let mut c = Claims::new();
    c.set(1, Claim::Text(name.into()))
        .set(2, Claim::Text("LCU/CSC/2022/0187".into()))
        .set(3, Claim::Text("Computer Science".into()))
        .set(4, Claim::Text("Bachelor of Science".into()))
        .set(5, Claim::Text(class.into()))
        .set(6, Claim::Text("4.52".into()))
        .set(7, Claim::Text("2026-07-10".into()))
        .set(8, Claim::Text(number.into()));
    c
}

fn printed(c: &Claims) -> Vec<(&'static str, String)> {
    const LABELS: [&str; 8] = [
        "Holder name",
        "Holder ref",
        "Programme",
        "Award",
        "Class",
        "Cgpa",
        "Date awarded",
        "Doc number",
    ];
    (1..=8)
        .filter_map(|k| match c.get(k) {
            Some(Claim::Text(s)) => Some((LABELS[k as usize - 1], s)),
            _ => None,
        })
        .collect()
}

struct Doc {
    entry: Entry,
    claims: Claims,
    salt: [u8; 16],
}

fn doc(seed: &[u8; 32], salt: u8, c: Claims, issued_at: u64, fix: Option<(u64, Reason)>) -> Doc {
    let salt = [salt; 16];
    let entry = EntryBody {
        kind: if fix.is_some() {
            Kind::Correction
        } else {
            Kind::Document
        },
        issuer: ISSUER,
        key: key_id(&public_key(seed)),
        doc_type: 3,
        issued_at,
        commitment: commitment(&salt, &c),
        doc_ref: rl_entry::doc_ref(b"demo ref key", "LCU/2026/BSC/00187"),
        supersedes: fix.map(|f| f.0),
        reason: fix.map(|f| f.1),
    }
    .sign(seed)
    .unwrap();
    Doc {
        entry,
        claims: c,
        salt,
    }
}

pub fn build() -> Demo {
    let reg_signer = log_signer(REGISTRY_ORIGIN, 21);
    let doc_signer = log_signer(DOC_ORIGIN, 22);

    // The registry: the issuer with key K1 and the transcript schema; a second key K2 that the
    // issuer later reports compromised from TD.
    let schema_sha: [u8; 32] = Sha256::digest(SCHEMA.as_bytes()).into();
    let reg_entries = vec![
        registry_entry(
            TR,
            Action::Register {
                legal_name: "Lagoon City University (demo)".into(),
                country: "NG".into(),
                domain: "lagooncity.example".into(),
                category: 1,
                accreditation: Some("DEMO/0001".into()),
                key: public_key(&K1),
                valid_from: TR,
            },
            Some(&K1),
        ),
        registry_entry(
            TR,
            Action::SchemaAdd {
                doc_type: 3,
                schema_sha256: schema_sha,
                url: "https://lagooncity.example/schemas/transcript.v1.json".into(),
                flags: 0,
            },
            None,
        ),
        registry_entry(
            TR + 100,
            Action::KeyAdd {
                key: public_key(&K2),
                valid_from: TR + 100,
            },
            Some(&K1),
        ),
        registry_entry(
            TD + 5_000,
            Action::KeyRevoke {
                key: key_id(&public_key(&K2)),
                reason: RevokeReason::Compromised,
                effective_from: TD,
            },
            Some(&K1),
        ),
    ];
    let mut reg_tree = MemoryTree::new();
    for e in &reg_entries {
        reg_tree.push(e);
    }
    let registry_snapshot = RegistrySnapshot::encode(
        &checkpoint(&reg_signer, &reg_tree, TD + 6_000),
        &reg_entries,
    )
    .unwrap();

    // The document log: 1,000 entries, ours among them.
    let genuine = doc(
        &K1,
        1,
        claims(
            "Chidinma Grace Okafor",
            "Second Class Upper",
            "LCU/2026/BSC/00187",
        ),
        TD,
        None,
    );
    let stolen_key = doc(
        &K2,
        2,
        claims("Emeka Johnson Bello", "First Class", "LCU/2026/BSC/00999"),
        TD + 10,
        None,
    );
    let corrected = doc(
        &K1,
        3,
        claims("Chidinma Grace Okafor", "First Class", "LCU/2026/BSC/00187"),
        TD + 50,
        Some((412, Reason::Regrade)),
    );
    let withdrawn = doc(
        &K1,
        4,
        claims(
            "Tunde Adewale Martins",
            "Second Class Lower",
            "LCU/2026/BSC/00342",
        ),
        TD + 20,
        None,
    );
    // The withdrawal of `withdrawn` (found to be obtained by fraud): no new document.
    let withdrawal = EntryBody {
        kind: Kind::Revocation,
        issuer: ISSUER,
        key: key_id(&public_key(&K1)),
        doc_type: 3,
        issued_at: TD + 60,
        commitment: [0; 32],
        doc_ref: rl_entry::doc_ref(b"demo ref key", "LCU/2026/BSC/00342"),
        supersedes: Some(500),
        reason: Some(Reason::Fraud),
    }
    .sign(&K1)
    .unwrap();
    let placed = [
        (412u64, &genuine),
        (413, &stolen_key),
        (500, &withdrawn),
        (900, &corrected),
    ];
    let mut tree = MemoryTree::new();
    for i in 0..1000u64 {
        match placed.iter().find(|p| p.0 == i) {
            Some((_, d)) => tree.push(&d.entry.to_bytes()),
            None if i == 950 => tree.push(&withdrawal.to_bytes()),
            None => tree.push(format!("another document {i}").as_bytes()),
        };
    }
    let entry_at = |i: u64| -> Vec<u8> {
        if i == 950 {
            return withdrawal.to_bytes();
        }
        placed.iter().find(|p| p.0 == i).unwrap().1.entry.to_bytes()
    };
    let cp = checkpoint(&doc_signer, &tree, TD + 100);
    let doc_policy = policy(&doc_signer);
    let payload = |index: u64, d: &Doc| -> Payload {
        let proof: Vec<Hash> = inclusion_proof(&tree, index, tree.size()).unwrap();
        Payload::new(
            &doc_policy,
            index,
            d.salt,
            d.claims.clone(),
            d.entry.clone(),
        )
        .unwrap()
        .with_proof(&doc_policy, proof, &cp, 2)
        .unwrap()
    };

    // The log's answers: 412 was corrected by 900, 500 withdrawn by 950.
    let proven = |i: u64| ProvenEntry {
        index: i,
        entry: entry_at(i),
        inclusion_proof: inclusion_proof(&tree, i, tree.size()).unwrap(),
    };
    let answers: Vec<(u64, String)> = [
        (412u64, Some(900u64)),
        (413, None),
        (500, Some(950)),
        (900, None),
    ]
    .into_iter()
    .map(|(i, by)| {
        let st = OnlineStatus {
            index: i,
            checkpoint: cp.clone(),
            inclusion_proof: inclusion_proof(&tree, i, tree.size()).unwrap(),
            consistency_proof: Vec::new(),
            supersessions: by.into_iter().map(proven).collect(),
        };
        (i, st.to_json(tree.size()))
    })
    .collect();

    let genuine_p = payload(412, &genuine);
    let mut altered = genuine_p.clone();
    altered.claims.set(5, Claim::Text("First Class".into()));
    let mut online = genuine_p.clone();
    online.offline = None;
    let mut altered_printed = printed(&genuine.claims);
    altered_printed[4].1 = "First Class".into();

    let documents = vec![
        DemoDocument {
            name: "genuine",
            description: "A genuine degree result, later corrected (regrade): online it shows as superseded.",
            expect: "valid_offline",
            expect_online: "superseded",
            text: genuine_p.to_text(),
            printed: printed(&genuine.claims),
        },
        DemoDocument {
            name: "altered",
            description: "The genuine result with the class of degree changed from Second Class Upper to First Class, on the paper and in the code.",
            expect: "invalid",
            expect_online: "invalid",
            text: altered.to_text(),
            printed: altered_printed,
        },
        DemoDocument {
            name: "compromised-key",
            description: "Logged, but signed with a key the university later reported stolen.",
            expect: "key_compromised",
            expect_online: "key_compromised",
            text: payload(413, &stolen_key).to_text(),
            printed: printed(&stolen_key.claims),
        },
        DemoDocument {
            name: "correction",
            description: "A corrected result (regrade) that replaces the genuine one.",
            expect: "valid_offline",
            expect_online: "valid",
            text: payload(900, &corrected).to_text(),
            printed: printed(&corrected.claims),
        },
        DemoDocument {
            name: "online-only",
            description: "The genuine result with a small code that has no offline proof (online: superseded, like the genuine one).",
            expect: "needs_online",
            expect_online: "superseded",
            text: online.to_text(),
            printed: printed(&genuine.claims),
        },
        DemoDocument {
            name: "withdrawn",
            description: "A genuine result the university later withdrew (obtained by fraud): valid offline, withdrawn online.",
            expect: "valid_offline",
            expect_online: "withdrawn",
            text: payload(500, &withdrawn).to_text(),
            printed: printed(&withdrawn.claims),
        },
    ];

    let vkeys = |s: &Signer| s.verifier().to_vkey();
    let ws: Vec<String> = witnesses()
        .iter()
        .map(|w| format!("  {:?},", vkeys(w)))
        .collect();
    let ws = ws.join("\n");
    let trust_toml = format!(
        "# Demo trust policy: these keys come from public seeds. Never trust them for real documents.\n\n\
         [log.\"{DOC_ORIGIN}\"]\nkey = {:?}\n# The demo's online answers are files next to this policy.\nurl = \"online\"\nwitnesses_required = 2\nwitnesses = [\n{ws}\n]\n\n\
         [log.\"{REGISTRY_ORIGIN}\"]\nkey = {:?}\nwitnesses_required = 2\nwitnesses = [\n{ws}\n]\n\n\
         [registry]\nlog = \"{REGISTRY_ORIGIN}\"\nauthority_keys = [\"{}\"]\n",
        vkeys(&doc_signer),
        vkeys(&reg_signer),
        hex(&public_key(&AUTH)),
    );
    Demo {
        trust_toml,
        registry_snapshot,
        schemas: vec![SCHEMA.into()],
        documents,
        online: answers,
    }
}
