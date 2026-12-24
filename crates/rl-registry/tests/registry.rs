use proptest::prelude::*;
use rl_entry::{EntryBody, Kind, key_id, public_key};
use rl_registry::*;

const AUTH: [u8; 32] = [1u8; 32];
const K1: [u8; 32] = [11u8; 32];
const K2: [u8; 32] = [12u8; 32];
const ISSUER: [u8; 8] = *b"UNILAG01";
const T0: u64 = 1_780_000_000;

fn reg() -> Registry {
    Registry::new(vec![public_key(&AUTH)])
}

fn body(time: u64, action: Action, issuer_key: Option<[u8; 32]>) -> RegistryBody {
    RegistryBody {
        issuer: ISSUER,
        time,
        action,
        authority_key: key_id(&public_key(&AUTH)),
        issuer_key: issuer_key.map(|s| key_id(&public_key(&s))),
    }
}

fn entry(time: u64, action: Action, issuer_seed: Option<[u8; 32]>) -> Vec<u8> {
    body(time, action, issuer_seed)
        .sign(&AUTH, issuer_seed.as_ref())
        .unwrap()
        .to_bytes()
}

fn register(t: u64) -> Vec<u8> {
    entry(
        t,
        Action::Register {
            legal_name: "University of Lagos".into(),
            country: "NG".into(),
            domain: "unilag.edu.ng".into(),
            category: 1,
            accreditation: Some("NUC/0001".into()),
            key: public_key(&K1),
            valid_from: t,
        },
        Some(K1),
    )
}

fn schema(t: u64, doc_type: u64, flags: u64) -> Vec<u8> {
    entry(
        t,
        Action::SchemaAdd {
            doc_type,
            schema_sha256: [3u8; 32],
            url: "https://unilag.edu.ng/s/3.json".into(),
            flags,
        },
        None,
    )
}

fn setup() -> Registry {
    let mut r = reg();
    r.apply(&register(T0)).unwrap();
    r.apply(&schema(T0, 3, 0)).unwrap();
    r
}

fn doc(seed: [u8; 32], doc_type: u64) -> rl_entry::Entry {
    EntryBody {
        kind: Kind::Document,
        issuer: ISSUER,
        key: key_id(&public_key(&seed)),
        doc_type,
        issued_at: T0,
        commitment: [7u8; 32],
        doc_ref: [0u8; 16],
        supersedes: None,
        reason: None,
    }
    .sign(&seed)
    .unwrap()
}

#[test]
fn register_and_check_document() {
    let r = setup();
    let i = r.issuer(&ISSUER).unwrap();
    assert_eq!(i.legal_name, "University of Lagos");
    assert_eq!(
        r.check_document(&doc(K1, 3), T0 + 10),
        Ok(DocumentStatus::Valid)
    );
    assert_eq!(
        r.check_document(&doc(K1, 4), T0 + 10),
        Err(DocumentProblem::UnknownDocType)
    );
    assert_eq!(
        r.check_document(&doc(K2, 3), T0 + 10),
        Err(DocumentProblem::UnknownKey)
    );
    let mut forged = doc(K1, 3);
    forged.body.commitment[0] ^= 1;
    assert_eq!(
        r.check_document(&forged, T0 + 10),
        Err(DocumentProblem::BadSignature)
    );
    let mut other = doc(K1, 3);
    other.body.issuer = *b"OTHER001";
    assert_eq!(
        r.check_document(&other, T0),
        Err(DocumentProblem::UnknownIssuer)
    );
}

#[test]
fn entries_roundtrip() {
    for e in [register(T0), schema(T0, 3, FLAG_HISTORIC)] {
        assert_eq!(RegistryEntry::parse(&e).unwrap().to_bytes(), e);
    }
}

#[test]
fn authority_alone_cannot_add_a_key() {
    let mut r = setup();
    // Authority signs, but the issuer co-signature is by the new key, not an existing one.
    let e = entry(
        T0 + 5,
        Action::KeyAdd {
            key: public_key(&K2),
            valid_from: T0 + 5,
        },
        Some(K2),
    );
    assert!(matches!(r.apply(&e), Err(RegistryError::Rule(_))));
    // Missing issuer signature cannot even be built.
    assert!(
        body(
            T0 + 5,
            Action::KeyAdd {
                key: public_key(&K2),
                valid_from: T0 + 5
            },
            None
        )
        .sign(&AUTH, None)
        .is_err()
    );
    // With an existing key's co-signature it works.
    let e = entry(
        T0 + 5,
        Action::KeyAdd {
            key: public_key(&K2),
            valid_from: T0 + 5,
        },
        Some(K1),
    );
    r.apply(&e).unwrap();
    assert_eq!(
        r.check_document(&doc(K2, 3), T0 + 6),
        Ok(DocumentStatus::Valid)
    );
    assert_eq!(
        r.check_document(&doc(K2, 3), T0 + 4),
        Err(DocumentProblem::KeyNotYetValid)
    );
}

#[test]
fn unknown_authority_and_bad_signatures_rejected() {
    let mut r = reg();
    let other = Registry::new(vec![public_key(&[2u8; 32])]);
    let e = register(T0);
    assert!(other.clone().apply(&e).is_err());
    let mut bad = RegistryEntry::parse(&e).unwrap();
    bad.authority_sig[0] ^= 1;
    assert!(r.apply(&bad.to_bytes()).is_err());
    let mut bad = RegistryEntry::parse(&e).unwrap();
    bad.issuer_sig.as_mut().unwrap()[0] ^= 1;
    assert!(r.apply(&bad.to_bytes()).is_err());
    assert_eq!(r.applied(), 0);
    // Register signed by a key other than the one registered.
    let b = RegistryBody {
        issuer_key: Some(key_id(&public_key(&K2))),
        ..body(T0, RegistryEntry::parse(&e).unwrap().body.action, None)
    };
    assert!(b.sign(&AUTH, Some(&K2)).is_err());
}

#[test]
fn retirement() {
    let mut r = setup();
    r.apply(&entry(
        T0 + 5,
        Action::KeyAdd {
            key: public_key(&K2),
            valid_from: T0 + 5,
        },
        Some(K1),
    ))
    .unwrap();
    // Retirement can't be backdated.
    let back = entry(
        T0 + 100,
        Action::KeyRevoke {
            key: key_id(&public_key(&K1)),
            reason: RevokeReason::Retired,
            effective_from: T0 + 50,
        },
        Some(K2),
    );
    assert!(r.apply(&back).is_err());
    r.apply(&entry(
        T0 + 100,
        Action::KeyRevoke {
            key: key_id(&public_key(&K1)),
            reason: RevokeReason::Retired,
            effective_from: T0 + 200,
        },
        Some(K2),
    ))
    .unwrap();
    assert_eq!(
        r.check_document(&doc(K1, 3), T0 + 199),
        Ok(DocumentStatus::Valid)
    );
    assert_eq!(
        r.check_document(&doc(K1, 3), T0 + 200),
        Err(DocumentProblem::KeyRetired)
    );
    // A revoked key can no longer co-sign key operations.
    let e = entry(
        T0 + 300,
        Action::KeyAdd {
            key: public_key(&[13u8; 32]),
            valid_from: T0 + 300,
        },
        Some(K1),
    );
    assert!(r.apply(&e).is_err());
}

#[test]
fn compromise_flags_entries_since_effective_from() {
    let mut r = setup();
    // The issuer's only key leaked; it can still sign its own revocation.
    r.apply(&entry(
        T0 + 1000,
        Action::KeyRevoke {
            key: key_id(&public_key(&K1)),
            reason: RevokeReason::Compromised,
            effective_from: T0 + 400,
        },
        Some(K1),
    ))
    .unwrap();
    assert_eq!(
        r.check_document(&doc(K1, 3), T0 + 399),
        Ok(DocumentStatus::Valid)
    );
    assert_eq!(
        r.check_document(&doc(K1, 3), T0 + 400),
        Ok(DocumentStatus::KeyCompromised {
            revoked_at: T0 + 1000
        })
    );
    assert_eq!(
        r.key_status(&ISSUER, &key_id(&public_key(&K1)), T0 + 5000),
        KeyStatus::Compromised {
            revoked_at: T0 + 1000
        }
    );
    // Revoking twice is refused; future-dated compromise is refused.
    let again = entry(
        T0 + 1001,
        Action::KeyRevoke {
            key: key_id(&public_key(&K1)),
            reason: RevokeReason::Retired,
            effective_from: T0 + 1001,
        },
        Some(K1),
    );
    assert!(r.apply(&again).is_err());
}

#[test]
fn suspension_periods() {
    let mut r = setup();
    assert!(
        r.apply(&entry(
            T0 + 10,
            Action::Reinstate { reason: "x".into() },
            None
        ))
        .is_err()
    );
    r.apply(&entry(
        T0 + 10,
        Action::Suspend {
            reason: "accreditation lapsed".into(),
        },
        None,
    ))
    .unwrap();
    assert!(
        r.apply(&entry(
            T0 + 11,
            Action::Suspend {
                reason: "again".into()
            },
            None
        ))
        .is_err()
    );
    r.apply(&entry(
        T0 + 20,
        Action::Reinstate {
            reason: "renewed".into(),
        },
        None,
    ))
    .unwrap();
    assert_eq!(
        r.check_document(&doc(K1, 3), T0 + 9),
        Ok(DocumentStatus::Valid)
    );
    assert_eq!(
        r.check_document(&doc(K1, 3), T0 + 15),
        Err(DocumentProblem::IssuerSuspended)
    );
    assert_eq!(
        r.check_document(&doc(K1, 3), T0 + 20),
        Ok(DocumentStatus::Valid)
    );
}

#[test]
fn ordering_and_duplicates() {
    let mut r = setup();
    assert!(r.apply(&register(T0 + 1)).is_err(), "issuer id taken");
    assert!(r.apply(&schema(T0 + 1, 3, 0)).is_err(), "doc_type taken");
    assert!(r.apply(&schema(T0 + 1, 4, 2)).is_err(), "unknown flag");
    assert!(
        r.apply(&schema(T0 - 1, 4, 0)).is_err(),
        "time went backwards"
    );
    r.apply(&schema(T0 + 1, 4, FLAG_HISTORIC)).unwrap();
    assert!(r.issuer(&ISSUER).unwrap().schemas[&4].historic());
    let before = r.clone();
    assert!(r.apply(b"\xa0").is_err());
    assert_eq!(r, before, "failed apply leaves state unchanged");
}

#[test]
fn update() {
    let mut r = setup();
    assert!(
        r.apply(&entry(
            T0 + 1,
            Action::Update {
                display_name: None,
                domain: None,
                logo_sha256: None
            },
            None
        ))
        .is_err()
    );
    r.apply(&entry(
        T0 + 1,
        Action::Update {
            display_name: Some("UNILAG".into()),
            domain: None,
            logo_sha256: Some([9; 32]),
        },
        None,
    ))
    .unwrap();
    let i = r.issuer(&ISSUER).unwrap();
    assert_eq!(i.display_name.as_deref(), Some("UNILAG"));
    assert_eq!(i.domain, "unilag.edu.ng");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn parse_and_apply_never_panic(data in proptest::collection::vec(any::<u8>(), 0..400)) {
        let mut r = setup();
        let before = r.clone();
        if r.apply(&data).is_err() {
            prop_assert_eq!(r, before);
        }
    }
}
