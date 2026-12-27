//! Online verification against the demo log's answers (technical documentation §13, §15).

use rl_merkle::MemoryTree;
use rl_note::{Algorithm, Checkpoint, Note, Signer};
use rl_qr::Payload;
use rl_verify::demo::{self, Demo};
use rl_verify::schema::Schemas;
use rl_verify::{
    OnlineStatus, RegistrySnapshot, Status, SupersessionCheck, Trust, online_url, verify_online,
};

fn setup() -> (Demo, Trust, RegistrySnapshot, Schemas) {
    let d = demo::build();
    let trust = Trust::from_toml(&d.trust_toml).unwrap();
    let snap = RegistrySnapshot::load(&trust, &d.registry_snapshot).unwrap();
    let schemas = Schemas::from_files(&d.schemas).unwrap();
    (d, trust, snap, schemas)
}

const NOW: u64 = demo::TD + 86_400 * 30;

fn doc<'a>(d: &'a Demo, name: &str) -> &'a str {
    &d.documents.iter().find(|x| x.name == name).unwrap().text
}

fn answer(d: &Demo, text: &str) -> OnlineStatus {
    let i = Payload::from_text(text).unwrap().index;
    d.online_status(i).unwrap()
}

#[test]
fn every_demo_document_gets_the_expected_online_verdict() {
    let (d, trust, snap, schemas) = setup();
    for doc in &d.documents {
        let a = answer(&d, &doc.text);
        let r = verify_online(&doc.text, &trust, &snap, NOW, Ok(&a));
        let j = r.to_json(Some(&schemas));
        assert_eq!(j["status"], doc.expect_online, "{}: {j:#}", doc.name);
        if r.status != Status::Invalid {
            assert!(j["online"]["error"].is_null(), "{}: {j:#}", doc.name);
        }
        println!("{}: {}\n  {}", doc.name, r.headline(), r.message());
    }
}

#[test]
fn a_corrected_document_shows_the_correction() {
    let (d, trust, snap, schemas) = setup();
    let text = doc(&d, "genuine");
    let r = verify_online(text, &trust, &snap, NOW, Ok(&answer(&d, text)));
    assert_eq!(r.status, Status::Superseded { by: 900 });
    let o = r.online.as_ref().unwrap();
    assert_eq!(o.tree_size, 1000);
    assert_eq!(o.as_of, Some(demo::TD + 102));
    assert_eq!(o.supersessions.len(), 1);
    assert_eq!(o.supersessions[0].check, SupersessionCheck::Verified);
    assert_eq!(r.headline(), "SUPERSEDED: A CORRECTED VERSION EXISTS");
    assert!(
        r.message().contains("log entry 900, regrade"),
        "{}",
        r.message()
    );
    let j = r.to_json(Some(&schemas));
    assert_eq!(j["superseded_by"], 900);
    assert_eq!(j["online"]["supersessions"][0]["kind"], "correction");
    // The details are still shown, to compare with the paper.
    assert!(r.details.is_some());

    let w = doc(&d, "withdrawn");
    let r = verify_online(w, &trust, &snap, NOW, Ok(&answer(&d, w)));
    assert_eq!(
        r.status,
        Status::Withdrawn {
            by: 950,
            reason: Some(rl_entry::Reason::Fraud)
        }
    );
    assert!(r.message().contains("withdrawn"), "{}", r.message());
}

#[test]
fn online_url_names_the_index_and_the_codes_tree_size() {
    let (d, trust, _, _) = setup();
    assert_eq!(
        online_url(doc(&d, "genuine"), &trust).as_deref(),
        Some("online/v1/supersessions/412?from=1000")
    );
    assert_eq!(
        online_url(doc(&d, "online-only"), &trust).as_deref(),
        Some("online/v1/supersessions/412")
    );
    assert_eq!(online_url("RL1:junk", &trust), None);
}

#[test]
fn an_unreachable_log_leaves_the_offline_result() {
    let (d, trust, snap, _) = setup();
    let text = doc(&d, "genuine");
    let r = verify_online(text, &trust, &snap, NOW, Err("timed out"));
    assert_eq!(r.status, Status::ValidOffline);
    assert!(r.online.as_ref().unwrap().error.is_some());
    assert!(
        r.message().contains("could not be completed"),
        "{}",
        r.message()
    );
    let r = verify_online(doc(&d, "online-only"), &trust, &snap, NOW, Err("offline"));
    assert_eq!(r.status, Status::NeedsOnline);
}

#[test]
fn a_dishonest_answer_cannot_invent_or_move_a_supersession() {
    let (d, trust, snap, _) = setup();
    let text = doc(&d, "compromised-key");
    // Claim that 413 was corrected by 900 (which corrects 412).
    let mut a = answer(&d, text);
    a.supersessions = answer(&d, doc(&d, "genuine")).supersessions;
    let r = verify_online(text, &trust, &snap, NOW, Ok(&a));
    assert!(matches!(r.status, Status::KeyCompromised { .. }));
    let e = r.online.unwrap().error.unwrap();
    assert!(e.contains("does not supersede"), "{e}");

    // A superseding entry with a bad proof.
    let g = doc(&d, "genuine");
    let mut a = answer(&d, g);
    a.supersessions[0].inclusion_proof[0][0] ^= 1;
    let r = verify_online(g, &trust, &snap, NOW, Ok(&a));
    assert_eq!(r.status, Status::ValidOffline);
    assert!(r.online.unwrap().error.unwrap().contains("not in the log"));

    // A changed entry.
    let mut a = answer(&d, g);
    a.supersessions[0].entry[5] ^= 1;
    let r = verify_online(g, &trust, &snap, NOW, Ok(&a));
    assert_eq!(r.status, Status::ValidOffline);

    // An answer for another index.
    let a = answer(&d, doc(&d, "withdrawn"));
    let r = verify_online(g, &trust, &snap, NOW, Ok(&a));
    assert_eq!(r.status, Status::ValidOffline);
    assert!(
        r.online
            .unwrap()
            .error
            .unwrap()
            .contains("answered for entry 500")
    );
}

#[test]
fn an_untrusted_or_inconsistent_checkpoint_is_refused() {
    let (d, trust, snap, _) = setup();
    let g = doc(&d, "genuine");
    let mut a = answer(&d, g);
    a.checkpoint = a.checkpoint.replacen("1000", "1001", 1);
    let r = verify_online(g, &trust, &snap, NOW, Ok(&a));
    assert_eq!(r.status, Status::ValidOffline);
    assert!(r.online.unwrap().error.unwrap().contains("not trusted"));

    // A properly signed checkpoint of another tree (the log key and witnesses forked the log).
    let signer = Signer::from_seed(demo::DOC_ORIGIN, Algorithm::Ed25519, &[22; 32]).unwrap();
    let mut tree = MemoryTree::new();
    for i in 0..1200u32 {
        tree.push(&i.to_be_bytes());
    }
    let text = Checkpoint::new(demo::DOC_ORIGIN, tree.size(), tree.root()).to_text();
    let mut note = Note::sign(&text, &[&signer], None).unwrap();
    for i in 1..=3u8 {
        let w = Signer::from_seed(
            &format!("witness{i}.demo.example"),
            Algorithm::Cosignature,
            &[40 + i; 32],
        )
        .unwrap();
        note.add_signature(&w, Some(demo::TD + 500)).unwrap();
    }
    let mut a = answer(&d, g);
    a.checkpoint = note.to_string();
    a.consistency_proof = vec![[7; 32]; 3];
    let r = verify_online(g, &trust, &snap, NOW, Ok(&a));
    assert_eq!(r.status, Status::ValidOffline);
    assert!(r.online.unwrap().error.unwrap().contains("NOT CONSISTENT"));

    // The online-only code has nothing to be consistent with, so it is checked against that
    // tree alone, where it is not.
    let o = doc(&d, "online-only");
    let r = verify_online(o, &trust, &snap, NOW, Ok(&a));
    assert_eq!(r.status, Status::Invalid);
    assert_eq!(r.problem, Some(rl_verify::Problem::NotInLog));
}

#[test]
fn json_round_trip() {
    let (d, _, _, _) = setup();
    for (i, j) in &d.online {
        let s = OnlineStatus::from_json(j).unwrap();
        assert_eq!(s.index, *i);
        assert_eq!(OnlineStatus::from_json(&s.to_json(1000)).unwrap(), s);
    }
    assert!(OnlineStatus::from_json("{}").is_err());
}
