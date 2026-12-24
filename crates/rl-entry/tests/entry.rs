use proptest::prelude::*;
use rl_entry::*;

const SEED: [u8; 32] = [9u8; 32];

fn body() -> EntryBody {
    EntryBody {
        kind: Kind::Document,
        issuer: *b"UNILAG01",
        key: key_id(&public_key(&SEED)),
        doc_type: 3,
        issued_at: 1_780_000_000,
        commitment: [7u8; 32],
        doc_ref: [5u8; 16],
        supersedes: None,
        reason: None,
    }
}

#[test]
fn roundtrip_and_verify() {
    let e = body().sign(&SEED).unwrap();
    let bytes = e.to_bytes();
    assert!(bytes.len() < 200, "{} bytes", bytes.len());
    let p = Entry::parse(&bytes).unwrap();
    assert_eq!(p, e);
    assert_eq!(p.to_bytes(), bytes);
    p.verify(&public_key(&SEED)).unwrap();
    assert_eq!(
        p.verify(&public_key(&[1u8; 32])),
        Err(EntryError::BadSignature)
    );
}

#[test]
fn any_changed_field_breaks_signature() {
    let e = body().sign(&SEED).unwrap();
    let pk = public_key(&SEED);
    let mut variants = Vec::new();
    let mut b = e.clone();
    b.body.doc_type = 4;
    variants.push(b);
    let mut b = e.clone();
    b.body.issued_at += 1;
    variants.push(b);
    let mut b = e.clone();
    b.body.commitment[0] ^= 1;
    variants.push(b);
    let mut b = e.clone();
    b.body.issuer[0] ^= 1;
    variants.push(b);
    let mut b = e.clone();
    b.body.doc_ref[15] ^= 1;
    variants.push(b);
    for v in variants {
        assert_eq!(
            Entry::parse(&v.to_bytes()).unwrap().verify(&pk),
            Err(EntryError::BadSignature)
        );
    }
}

#[test]
fn shapes() {
    let mut b = body();
    b.supersedes = Some(1);
    assert!(matches!(b.clone().sign(&SEED), Err(EntryError::Shape(_))));
    b.kind = Kind::Correction;
    assert!(
        matches!(b.clone().sign(&SEED), Err(EntryError::Shape(_))),
        "correction needs a reason"
    );
    b.reason = Some(Reason::Typo);
    b.clone().sign(&SEED).unwrap();
    b.reason = Some(Reason::Fraud);
    assert!(matches!(b.clone().sign(&SEED), Err(EntryError::Shape(_))));
    b.kind = Kind::Revocation;
    assert!(
        matches!(b.clone().sign(&SEED), Err(EntryError::Shape(_))),
        "revocation needs zero commitment"
    );
    b.commitment = [0; 32];
    b.clone().sign(&SEED).unwrap();
    // Wrong signing key for the key id.
    assert!(matches!(body().sign(&[1u8; 32]), Err(EntryError::Shape(_))));
}

#[test]
fn rejects_unknown_fields_versions_and_size() {
    let e = body().sign(&SEED).unwrap();
    let mut m = rl_entry::cbor::decode_map(&e.to_bytes()).unwrap();
    m.insert(11, cbor::Value::Uint(0));
    assert!(matches!(
        Entry::parse(&cbor::encode_map(&m)),
        Err(EntryError::Field(_))
    ));
    m.remove(&11);
    m.insert(0, cbor::Value::Uint(2));
    assert_eq!(
        Entry::parse(&cbor::encode_map(&m)),
        Err(EntryError::Version(2))
    );
    assert!(matches!(
        Entry::parse(&[0u8; 1025]),
        Err(EntryError::TooLarge(1025))
    ));
}

#[test]
fn commitment_hides_and_binds() {
    let mut c = Claims::new();
    c.set(1, Claim::Text("Adaeze Okafor".into()))
        .set(5, Claim::Text("First Class".into()))
        .set(6, Claim::Text("4.72".into()));
    let a = commitment(&[1u8; 16], &c);
    assert_ne!(a, commitment(&[2u8; 16], &c), "salt changes the commitment");
    let mut d = c.clone();
    d.set(6, Claim::Text("4.73".into()));
    assert_ne!(a, commitment(&[1u8; 16], &d));
    // Encoding round trip.
    assert_eq!(Claims::from_cbor(&c.to_cbor()).unwrap(), c);
}

#[test]
fn nfc_normalization() {
    let composed = "Ifeoma Nwach\u{00e9}";
    let decomposed = "Ifeoma Nwache\u{0301}";
    let mut a = Claims::new();
    a.set(1, Claim::Text(composed.into()));
    let mut b = Claims::new();
    b.set(1, Claim::Text(decomposed.into()));
    assert_eq!(a, b);
    assert_eq!(commitment(&[0; 16], &a), commitment(&[0; 16], &b));
    // Non-NFC text in received claims is rejected.
    let mut m = cbor::Map::new();
    m.insert(1, cbor::Value::Text(decomposed.into()));
    assert!(Claims::from_cbor(&cbor::encode_map(&m)).is_err());
    assert_eq!(doc_ref(b"k", composed), doc_ref(b"k", decomposed));
    assert_ne!(doc_ref(b"k", "A1"), doc_ref(b"other", "A1"));
}

#[test]
fn hmac_vector() {
    // RFC 4231 test case 2, truncated to 16 bytes.
    let r = doc_ref(b"Jefe", "what do ya want for nothing?");
    assert_eq!(hex::encode(r), "5bdcc146bf60754e6a042426089575c7");
}

proptest! {
    #[test]
    fn parse_never_panics(data in proptest::collection::vec(any::<u8>(), 0..300)) {
        let _ = Entry::parse(&data);
        let _ = Claims::from_cbor(&data);
    }

    #[test]
    fn decoded_values_reencode_identically(data in proptest::collection::vec(any::<u8>(), 0..64)) {
        if let Ok(v) = cbor::decode(&data) {
            prop_assert_eq!(cbor::encode(&v), data);
        }
    }

    #[test]
    fn roundtrip_any_body(doc_type in any::<u64>(), issued_at in any::<u64>(), c in any::<[u8; 32]>(),
                          r in any::<[u8; 16]>(), sup in any::<u64>(), corr in any::<bool>()) {
        prop_assume!(c != [0; 32]);
        let mut b = body();
        b.doc_type = doc_type;
        b.issued_at = issued_at;
        b.commitment = c;
        b.doc_ref = r;
        if corr {
            b.kind = Kind::Correction;
            b.supersedes = Some(sup);
            b.reason = Some(Reason::Regrade);
        }
        let e = b.sign(&SEED).unwrap();
        let p = Entry::parse(&e.to_bytes()).unwrap();
        prop_assert_eq!(&p, &e);
        p.verify(&public_key(&SEED)).unwrap();
    }
}
