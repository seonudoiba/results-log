use rl_note::*;

// Example from the Go reference implementation (golang.org/x/mod/sumdb/note docs).
const GO_SKEY: &str =
    "PRIVATE+KEY+PeterNeumann+c74f20a3+AYEKFALVFGyNhPJEMzD1QIDr+Y7hfZx09iUvxdXHKDFz";
const GO_VKEY: &str = "PeterNeumann+c74f20a3+ARpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TW";
const GO_TEXT: &str = "If you think cryptography is the answer to your problem,\n\
                       then you don't know what your problem is.\n";
const GO_SIG_LINE: &str = "\u{2014} PeterNeumann x08go/ZJkuBS9UG/SffcvIAQxVBtiFupLLr8pAcElZInNIuGUgYN1FFYC2pZSNXgKvqfqdngotpRZb6KE6RyyBwJnAM=\n";

#[test]
fn go_vector_keys() {
    let v = Verifier::from_vkey(GO_VKEY).unwrap();
    assert_eq!(v.key_hash(), 0xc74f20a3);
    assert_eq!(v.to_vkey(), GO_VKEY);
    let s = Signer::from_skey(GO_SKEY).unwrap();
    assert_eq!(s.to_skey(), GO_SKEY);
    assert_eq!(s.verifier(), v);
}

#[test]
fn go_vector_signature() {
    let s = Signer::from_skey(GO_SKEY).unwrap();
    let note = Note::sign(GO_TEXT, &[&s], None).unwrap();
    let expected = format!("{GO_TEXT}\n{GO_SIG_LINE}");
    assert_eq!(note.to_string(), expected);

    let parsed = Note::parse(&expected).unwrap();
    let opened = parsed
        .open(&[Verifier::from_vkey(GO_VKEY).unwrap()])
        .unwrap();
    assert_eq!(opened.text, GO_TEXT);
    assert_eq!(opened.verified.len(), 1);
}

#[test]
fn rejects_bad_keys() {
    // Wrong hash.
    assert!(
        Verifier::from_vkey("PeterNeumann+c74f20a4+ARpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TW")
            .is_err()
    );
    // Name changed, hash no longer matches.
    assert!(
        Verifier::from_vkey("PeterNeuman+c74f20a3+ARpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TW")
            .is_err()
    );
    assert!(Verifier::from_vkey("nonsense").is_err());
    assert!(Signer::from_skey(GO_VKEY).is_err());
}

#[test]
fn tampered_text_fails() {
    let s = Signer::from_skey(GO_SKEY).unwrap();
    let signed = Note::sign(GO_TEXT, &[&s], None).unwrap().to_string();
    let tampered = signed.replacen("cryptography", "cryptograph!", 1);
    let note = Note::parse(&tampered).unwrap();
    assert!(matches!(
        note.open(&[s.verifier()]),
        Err(Error::InvalidSignature { .. })
    ));
}

#[test]
fn unknown_keys_are_kept_not_fatal() {
    let a = Signer::generate("a.example/log", Algorithm::Ed25519).unwrap();
    let b = Signer::generate("b.example/log", Algorithm::Ed25519).unwrap();
    let note = Note::sign("hello\n", &[&a, &b], None).unwrap();
    let opened = Note::parse(&note.to_string())
        .unwrap()
        .open(&[a.verifier()])
        .unwrap();
    assert_eq!(opened.verified.len(), 1);
    assert_eq!(opened.unverified.len(), 1);
    assert_eq!(
        Note::parse(&note.to_string()).unwrap().open(&[]),
        Err(Error::NoKnownSignature)
    );
}

#[test]
fn duplicate_signature_rejected() {
    let a = Signer::generate("a.example/log", Algorithm::Ed25519).unwrap();
    let note = Note::sign("hello\n", &[&a, &a], None).unwrap();
    assert!(matches!(
        Note::parse(&note.to_string())
            .unwrap()
            .open(&[a.verifier()]),
        Err(Error::DuplicateSignature { .. })
    ));
}

#[test]
fn malformed_notes() {
    for bad in [
        "",
        "no blank line\n",
        "text\n\n",
        "text\n\n\u{2014} name\n",
        "text\n\n- name AAAAAAA=\n",
        "text\n\n\u{2014} name !!!\n",
        "text\n\n\u{2014} name AAAA\n", // too short
        "te\rxt\n\n\u{2014} name AAAAAAA=\n",
        "text\n\n\u{2014} na+me AAAAAAA=\n",
    ] {
        assert!(Note::parse(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn checkpoint_roundtrip() {
    let mut c = Checkpoint::new("results.example.org/log/1", 1048576, [7u8; 32]);
    assert_eq!(Checkpoint::parse(&c.to_text()).unwrap(), c);
    c.extensions.push("ext line".into());
    assert_eq!(Checkpoint::parse(&c.to_text()).unwrap(), c);
    for bad in [
        "origin\n1\nAAAA\n",
        "origin\n01\nBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=\n",
        "origin\n-1\nBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=\n",
        "\n1\nBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=\n",
        "origin\n1\nBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=",
        "origin\n1\nBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=\n\n",
    ] {
        assert!(Checkpoint::parse(bad).is_err(), "{bad:?}");
    }
}

struct Setup {
    log: Signer,
    w: Vec<Signer>,
    policy: CheckpointPolicy,
}

fn setup(required: usize) -> Setup {
    let origin = "results.example.org/log/1";
    let log = Signer::generate(origin, Algorithm::Ed25519).unwrap();
    let w: Vec<Signer> = (1..=3)
        .map(|i| Signer::generate(&format!("witness{i}.example"), Algorithm::Cosignature).unwrap())
        .collect();
    let policy = CheckpointPolicy {
        origin: origin.into(),
        log_key: log.verifier(),
        witnesses: w.iter().map(|s| s.verifier()).collect(),
        witnesses_required: required,
    };
    Setup { log, w, policy }
}

#[test]
fn cosigned_checkpoint_policy() {
    let s = setup(2);
    let text = Checkpoint::new(&s.policy.origin, 42, [9u8; 32]).to_text();
    let mut note = Note::sign(&text, &[&s.log], None).unwrap();
    assert!(matches!(
        s.policy.verify(&note.to_string()),
        Err(Error::NotEnoughCosignatures {
            required: 2,
            found: 0
        })
    ));
    note.add_signature(&s.w[0], Some(1_800_000_000)).unwrap();
    assert!(s.policy.verify(&note.to_string()).is_err());
    note.add_signature(&s.w[2], Some(1_800_000_005)).unwrap();
    let v = s.policy.verify(&note.to_string()).unwrap();
    assert_eq!(v.checkpoint.size, 42);
    assert_eq!(v.cosignatures.len(), 2);
    assert_eq!(v.earliest_cosignature(), Some(1_800_000_000));
}

#[test]
fn cosignature_timestamp_is_signed() {
    let s = setup(1);
    let text = Checkpoint::new(&s.policy.origin, 1, [1u8; 32]).to_text();
    let mut note = Note::sign(&text, &[&s.log], None).unwrap();
    note.add_signature(&s.w[0], Some(1_800_000_000)).unwrap();
    // Change the timestamp inside the cosignature: must fail.
    note.signatures[1].sig[7] ^= 1;
    assert!(matches!(
        s.policy.verify(&note.to_string()),
        Err(Error::InvalidSignature { .. })
    ));
}

#[test]
fn checkpoint_without_log_signature_rejected() {
    let s = setup(1);
    let text = Checkpoint::new(&s.policy.origin, 1, [1u8; 32]).to_text();
    let mut note = Note::sign(&text, &[], None).unwrap();
    note.add_signature(&s.w[0], Some(1)).unwrap();
    assert_eq!(
        s.policy.verify(&note.to_string()),
        Err(Error::NoKnownSignature)
    );
}

#[test]
fn wrong_origin_rejected() {
    let s = setup(0);
    let text = Checkpoint::new("other.example/log", 1, [1u8; 32]).to_text();
    let note = Note::sign(&text, &[&s.log], None).unwrap();
    assert_eq!(s.policy.verify(&note.to_string()), Err(Error::WrongOrigin));
}

#[test]
fn ed25519_key_cannot_pose_as_witness() {
    // A witness entry in the policy must be a cosignature key; a plain note signature with the
    // same name does not count, because the key hash includes the algorithm byte.
    let s = setup(1);
    let text = Checkpoint::new(&s.policy.origin, 1, [1u8; 32]).to_text();
    let fake = Signer::generate(s.w[0].name(), Algorithm::Ed25519).unwrap();
    let note = Note::sign(&text, &[&s.log, &fake], None).unwrap();
    assert!(matches!(
        s.policy.verify(&note.to_string()),
        Err(Error::NotEnoughCosignatures { .. })
    ));
}
