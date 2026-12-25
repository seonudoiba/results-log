use rl_verify::demo::{self, Demo};
use rl_verify::schema::Schemas;
use rl_verify::{Problem, RegistrySnapshot, Status, Trust, verify};

fn setup() -> (Demo, Trust, RegistrySnapshot, Schemas) {
    let d = demo::build();
    let trust = Trust::from_toml(&d.trust_toml).unwrap();
    let snap = RegistrySnapshot::load(&trust, &d.registry_snapshot).unwrap();
    let schemas = Schemas::from_files(&d.schemas).unwrap();
    (d, trust, snap, schemas)
}

const NOW: u64 = demo::TD + 86_400 * 30;

#[test]
fn every_demo_document_gets_the_expected_verdict() {
    let (d, trust, snap, schemas) = setup();
    assert_eq!(snap.size(), 4);
    for doc in &d.documents {
        let r = verify(&doc.text, &trust, &snap, NOW);
        let j = r.to_json(Some(&schemas));
        assert_eq!(j["status"], doc.expect, "{}: {j:#}", doc.name);
        println!(
            "{}: {} ({} chars)\n  {}",
            doc.name,
            r.headline(),
            doc.text.len(),
            r.message()
        );
    }
}

#[test]
fn genuine_document_shows_the_issuer_and_claims_in_schema_order() {
    let (d, trust, snap, schemas) = setup();
    let r = verify(&d.documents[0].text, &trust, &snap, NOW);
    assert_eq!(r.status, Status::ValidOffline);
    assert_eq!(r.logged_by, Some(demo::TD + 100));
    assert_eq!(r.checkpoint_size, Some(1000));
    let det = r.details.as_ref().unwrap();
    assert_eq!(det.issuer_name(), "Lagoon City University (demo)");
    let claims = det.labelled_claims(Some(&schemas));
    let labels: Vec<&str> = claims.iter().map(|c| c.0.as_str()).collect();
    assert_eq!(
        labels,
        [
            "Holder name",
            "Programme",
            "Award",
            "Class",
            "Cgpa",
            "Date awarded",
            "Doc number",
            "Holder ref"
        ]
    );
    assert_eq!(claims[3].1, "Second Class Upper");
    // What is printed on the paper is what the verifier shows.
    for (label, value) in &d.documents[0].printed {
        assert!(
            claims.iter().any(|c| c.0 == *label && &c.1 == value),
            "{label}"
        );
    }
    // Without schemas, fields are shown by number.
    assert_eq!(det.labelled_claims(None)[0].0, "Field 1");
    assert!(
        r.message()
            .contains("go online to check for later corrections")
    );
}

#[test]
fn altered_document_is_not_in_the_log() {
    let (d, trust, snap, _) = setup();
    let r = verify(&d.documents[1].text, &trust, &snap, NOW);
    assert_eq!(
        (r.status, r.problem),
        (Status::Invalid, Some(Problem::NotInLog))
    );
}

#[test]
fn compromised_key_is_flagged() {
    let (d, trust, snap, _) = setup();
    let r = verify(&d.documents[2].text, &trust, &snap, NOW);
    assert_eq!(
        r.status,
        Status::KeyCompromised {
            revoked_at: demo::TD + 5_000
        }
    );
    // With a registry snapshot from before the revocation it would pass: offline checks are
    // only as current as the snapshot, which the report states.
    assert_eq!(r.registry_as_of, Some(demo::TD + 6_002));
}

#[test]
fn correction_says_what_it_corrects() {
    let (d, trust, snap, _) = setup();
    let r = verify(&d.documents[3].text, &trust, &snap, NOW);
    assert_eq!(r.status, Status::ValidOffline);
    assert!(
        r.message()
            .contains("corrects an earlier one (log entry 412, regrade)"),
        "{}",
        r.message()
    );
}

#[test]
fn untrusted_or_damaged_inputs_are_invalid() {
    let (d, trust, snap, _) = setup();
    for text in ["", "hello", "RL1:", "RL1:%%%"] {
        let r = verify(text, &trust, &snap, NOW);
        assert!(matches!(r.problem, Some(Problem::Unreadable(_))), "{text}");
    }
    // A verifier that trusts other logs.
    let other = d
        .trust_toml
        .replace("results.demo.example/log/1", "results.other.example/log/1");
    assert!(
        Trust::from_toml(&other).is_err(),
        "key name must match origin"
    );
    let mut t2 = trust.clone();
    t2.logs.retain(|l| l.origin != demo::DOC_ORIGIN);
    let r = verify(&d.documents[0].text, &t2, &snap, NOW);
    assert_eq!(r.problem, Some(Problem::UnknownLog));
    // A policy that needs three cosignatures: the code carries two.
    let mut t3 = trust.clone();
    t3.logs.iter_mut().for_each(|l| l.witnesses_required = 3);
    assert!(matches!(
        verify(&d.documents[0].text, &t3, &snap, NOW).problem,
        Some(Problem::Checkpoint(_))
    ));
    // An empty registry: the issuer is unknown, and the registry copy is older than the document.
    let r = verify(
        &d.documents[0].text,
        &trust,
        &RegistrySnapshot::empty(&trust),
        NOW,
    );
    assert!(
        matches!(r.problem, Some(Problem::RegistryOutdated(_))),
        "{r:?}"
    );
}

#[test]
fn registry_snapshot_must_match_its_checkpoint() {
    let (d, trust, _, _) = setup();
    let mut bad = d.registry_snapshot.clone();
    let n = bad.len();
    bad[n - 5] ^= 1;
    assert!(RegistrySnapshot::load(&trust, &bad).is_err());
    assert!(RegistrySnapshot::load(&trust, &bad[..n - 1]).is_err());
}

#[test]
fn demo_is_deterministic() {
    let (a, b) = (demo::build(), demo::build());
    assert_eq!(a.trust_toml, b.trust_toml);
    assert_eq!(a.registry_snapshot, b.registry_snapshot);
    assert_eq!(a.documents[0].text, b.documents[0].text);
}

#[test]
fn trust_policy_registry_section_is_checked() {
    let d = demo::build();
    assert!(Trust::from_toml(&d.trust_toml).is_ok());
    let missing_log = d.trust_toml.replace(
        "log = \"registry.demo.example/log/1\"",
        "log = \"nowhere/1\"",
    );
    assert!(
        Trust::from_toml(&missing_log)
            .unwrap_err()
            .contains("not a [log]")
    );
    let bad_hex = d
        .trust_toml
        .replace("authority_keys = [\"", "authority_keys = [\"zz");
    assert!(Trust::from_toml(&bad_hex).is_err());
    let no_section = d.trust_toml[..d.trust_toml.find("[registry]").unwrap()].to_string();
    assert!(
        Trust::from_toml(&no_section)
            .unwrap_err()
            .contains("no [registry]")
    );
}
