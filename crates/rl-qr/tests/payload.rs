use proptest::prelude::*;
use rl_entry::{Claim, Claims, EntryBody, Kind, commitment, key_id, public_key};
use rl_merkle::{Hash, MemoryTree, inclusion_proof};
use rl_note::{Algorithm, Checkpoint, CheckpointPolicy, Note, Signer};
use rl_qr::{CompactCheckpoint, CompactCosignature, Offline, Payload, QrError};

const ORIGIN: &str = "docs.test/1";

struct World {
    policy: CheckpointPolicy,
    payload: Payload,
    proof: Vec<Hash>,
    note: String,
}

fn signer() -> Signer {
    Signer::from_seed(ORIGIN, Algorithm::Ed25519, &[1; 32]).unwrap()
}

fn witnesses() -> Vec<Signer> {
    (0..3)
        .map(|i| {
            Signer::from_seed(&format!("w{i}.test"), Algorithm::Cosignature, &[10 + i; 32]).unwrap()
        })
        .collect()
}

fn claims(name: &str) -> Claims {
    let mut c = Claims::new();
    c.set(1, Claim::Text(name.into()))
        .set(3, Claim::Text("BSc Computer Science".into()))
        .set(5, Claim::Text("First Class".into()))
        .set(6, Claim::Text("4.71".into()))
        .set(7, Claim::Text("2026-07-14".into()))
        .set(8, Claim::Text("UNI/2026/00042".into()));
    c
}

/// A log of `size` entries with our document at `index`, its checkpoint cosigned by all three
/// witnesses.
fn world(size: u64, index: u64) -> World {
    let seed = [7u8; 32];
    let salt = [9u8; 16];
    let c = claims("Adaeze Okonkwo-Bello");
    let entry = EntryBody {
        kind: Kind::Document,
        issuer: *b"UNILAG01",
        key: key_id(&public_key(&seed)),
        doc_type: 3,
        issued_at: 1_784_000_000,
        commitment: commitment(&salt, &c),
        doc_ref: [5; 16],
        supersedes: None,
        reason: None,
    }
    .sign(&seed)
    .unwrap();
    let mut tree = MemoryTree::new();
    for i in 0..size {
        if i == index {
            tree.push(&entry.to_bytes());
        } else {
            tree.push(format!("filler {i}").as_bytes());
        }
    }
    let text = Checkpoint::new(ORIGIN, size, tree.root()).to_text();
    let mut note = Note::sign(&text, &[&signer()], None).unwrap();
    for (i, w) in witnesses().iter().enumerate() {
        note.add_signature(w, Some(1_784_000_100 + i as u64))
            .unwrap();
    }
    let policy = CheckpointPolicy {
        origin: ORIGIN.into(),
        log_key: signer().verifier(),
        witnesses: witnesses().iter().map(Signer::verifier).collect(),
        witnesses_required: 2,
    };
    let payload = Payload::new(&policy, index, salt, c, entry).unwrap();
    World {
        proof: inclusion_proof(&tree, index, size).unwrap(),
        note: note.to_string(),
        policy,
        payload,
    }
}

#[test]
fn offline_payload_roundtrips_and_rebuilds_a_valid_checkpoint() {
    let w = world(1000, 637);
    let online = w.payload.clone();
    let p = w
        .payload
        .with_proof(&w.policy, w.proof.clone(), &w.note, 2)
        .unwrap();
    let text = p.to_text();
    assert!(text.starts_with("RL1:"));
    let back = Payload::from_text(&text).unwrap();
    assert_eq!(back, p);
    assert_eq!(back.to_text(), text);
    let cosigs = &back.offline.as_ref().unwrap().checkpoint.cosignatures;
    assert_eq!(cosigs.len(), 2);

    // The rebuilt note satisfies the policy, and the proof leads to its root.
    let v = w
        .policy
        .verify(&back.checkpoint_note(&w.policy).unwrap())
        .unwrap();
    assert_eq!(v.checkpoint.size, 1000);
    let o = back.offline.as_ref().unwrap();
    rl_merkle::verify_inclusion(&back.leaf_hash(), 637, 1000, &o.proof, &v.checkpoint.root)
        .unwrap();

    // Online payloads round-trip and carry no checkpoint.
    let t = online.to_text();
    let b = Payload::from_text(&t).unwrap();
    assert_eq!(b, online);
    assert!(b.checkpoint_note(&w.policy).is_none());
    println!(
        "online {} chars, offline (1000 entries) {} chars",
        t.len(),
        text.len()
    );
}

#[test]
fn building_refuses_what_would_not_verify() {
    let w = world(100, 5);
    // Claims that do not match the commitment.
    let e = w.payload.entry.clone();
    assert_eq!(
        Payload::new(&w.policy, 5, w.payload.salt, claims("Someone Else"), e),
        Err(QrError::CommitmentMismatch)
    );
    // A proof for another index.
    let mut wrong = w.payload.clone();
    wrong.index = 6;
    assert!(matches!(
        wrong.with_proof(&w.policy, w.proof.clone(), &w.note, 2),
        Err(QrError::Checkpoint(_))
    ));
    // A checkpoint without enough cosignatures for the policy.
    let bare = Note::sign(&Note::parse(&w.note).unwrap().text, &[&signer()], None)
        .unwrap()
        .to_string();
    assert!(matches!(
        w.payload
            .clone()
            .with_proof(&w.policy, w.proof.clone(), &bare, 2),
        Err(QrError::Checkpoint(_))
    ));
}

#[test]
fn altered_claims_change_the_leaf() {
    let w = world(100, 5);
    let p = w
        .payload
        .with_proof(&w.policy, w.proof.clone(), &w.note, 2)
        .unwrap();
    let mut forged = p.clone();
    forged.claims = claims("Someone Else");
    // Re-encoding recomputes the commitment, which no longer matches the signature or the log.
    let back = Payload::from_text(&forged.to_text()).unwrap();
    assert_ne!(back.leaf_hash(), p.leaf_hash());
    assert!(back.entry.verify(&public_key(&[7; 32])).is_err());
}

#[test]
fn rejects_damaged_or_foreign_codes() {
    let w = world(100, 5);
    let text = w
        .payload
        .with_proof(&w.policy, w.proof, &w.note, 2)
        .unwrap()
        .to_text();
    assert_eq!(
        Payload::from_text("https://example.com"),
        Err(QrError::NotResultsLog)
    );
    assert_eq!(Payload::from_text("RL1:abc"), Err(QrError::Base45));
    assert!(Payload::from_text(&text[..text.len() - 3]).is_err());
    assert!(Payload::from_text(&format!("{text}00")).is_err());
    // Unknown version.
    let mut b = rl_qr::base45::decode(&text[4..]).unwrap();
    assert_eq!(b[1..3], [0x00, 0x11]);
    b[2] = 0x12;
    assert_eq!(Payload::from_bytes(&b), Err(QrError::Version(0x12)));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]
    #[test]
    fn decoder_never_panics(data in proptest::collection::vec(any::<u8>(), 0..600)) {
        let _ = Payload::from_bytes(&data);
        let _ = Payload::from_text(&format!("RL1:{}", rl_qr::base45::encode(&data)));
    }

    #[test]
    fn single_byte_corruption_is_never_silently_accepted_as_the_same_document(pos in 0usize..2000, bit in 0u8..8) {
        let w = world(64, 9);
        let p = w.payload.with_proof(&w.policy, w.proof, &w.note, 2).unwrap();
        let mut b = p.to_bytes();
        let pos = pos % b.len();
        b[pos] ^= 1 << bit;
        if let Ok(q) = Payload::from_bytes(&b) {
            prop_assert_ne!(q, p);
        }
    }
}

/// The largest payload the design expects: a 16 M-entry log (24 proof hashes), two
/// cosignatures, and long claims.
fn largest() -> Payload {
    let w = world(8, 3);
    let mut c = claims("Oluwadamilare Chukwuemeka Adeyemi-Nwachukwu");
    c.set(
        3,
        Claim::Text("Bachelor of Engineering (Electrical and Electronics Engineering)".into()),
    );
    let mut entry = w.payload.entry.clone();
    entry.body.commitment = commitment(&w.payload.salt, &c);
    let mut p = w.payload.clone();
    p.claims = c;
    p.entry = entry;
    p.index = 16_000_000 - 1;
    p.offline = Some(Offline {
        proof: (0..24u8).map(|i| [i; 32]).collect(),
        checkpoint: CompactCheckpoint {
            size: 16_000_000,
            root: [1; 32],
            log_sig: [2; 64],
            cosignatures: (0..2)
                .map(|i| CompactCosignature {
                    key_hash: i,
                    timestamp: 1_784_000_000,
                    sig: [3; 64],
                })
                .collect(),
        },
    });
    p
}

#[test]
fn largest_payload_fits_the_planned_qr_size() {
    let text = largest().to_text();
    let m = rl_qr::render::matrix(&text).unwrap();
    println!(
        "largest payload: {} bytes, {} chars, QR version {}",
        largest().to_bytes().len(),
        text.len(),
        m.version
    );
    assert!(text.len() < 2200, "{}", text.len());
    assert!(m.version <= 33, "version {}", m.version);
    assert!(rl_qr::render::svg(&text, 40.0).unwrap().starts_with("<svg"));
}

/// Renders `text`, damages the image the way printing and scanning does (rotation, scaling,
/// blur, low contrast, noise), and decodes it with an independent QR decoder.
#[allow(clippy::too_many_arguments)]
fn scan(
    text: &str,
    px_per: usize,
    deg: f32,
    shrink: f32,
    blur: bool,
    lo: f32,
    gain: f32,
    amp: u32,
) -> Option<String> {
    let m = rl_qr::render::matrix(text).unwrap();
    let (side, px) = rl_qr::render::greyscale(&m, px_per);
    let at = |x: f32, y: f32| -> f32 {
        if x < 0.0 || y < 0.0 || x >= (side - 1) as f32 || y >= (side - 1) as f32 {
            return 255.0;
        }
        let (x0, y0) = (x as usize, y as usize);
        let (fx, fy) = (x - x0 as f32, y - y0 as f32);
        let p = |x: usize, y: usize| px[y * side + x] as f32;
        p(x0, y0) * (1.0 - fx) * (1.0 - fy)
            + p(x0 + 1, y0) * fx * (1.0 - fy)
            + p(x0, y0 + 1) * (1.0 - fx) * fy
            + p(x0 + 1, y0 + 1) * fx * fy
    };
    let out = side + 120;
    let (sin, cos) = (deg.to_radians().sin(), deg.to_radians().cos());
    let c = side as f32 / 2.0;
    let mut img = vec![0f32; out * out];
    for y in 0..out {
        for x in 0..out {
            // Rotate by 8° and shrink to 92%, about the centre.
            let (dx, dy) = (x as f32 - out as f32 / 2.0, y as f32 - out as f32 / 2.0);
            let sx = (cos * dx + sin * dy) / shrink + c;
            let sy = (-sin * dx + cos * dy) / shrink + c;
            img[y * out + x] = at(sx, sy);
        }
    }
    let mut seed = 0x2545_f491u32;
    let mut noise = || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        (seed % (2 * amp + 1)) as f32 - amp as f32
    };
    let pixel = |x: usize, y: usize| -> f32 {
        // 3×3 blur.
        let mut s = 0.0;
        for dy in 0..3 {
            for dx in 0..3 {
                let (xx, yy) = ((x + dx).clamp(1, out) - 1, (y + dy).clamp(1, out) - 1);
                s += img[yy * out + xx];
            }
        }
        s / 9.0
    };
    let mut damaged = vec![0u8; out * out];
    for y in 0..out {
        for x in 0..out {
            // Grey paper and grey ink.
            let v = lo + if blur { pixel(x, y) } else { img[y * out + x] } * gain + noise();
            damaged[y * out + x] = v.clamp(0.0, 255.0) as u8;
        }
    }
    let mut prepared =
        rqrr::PreparedImage::prepare_from_greyscale(out, out, |x, y| damaged[y * out + x]);
    let grids = prepared.detect_grids();
    grids.first().and_then(|g| g.decode().ok()).map(|d| d.1)
}

#[test]
fn online_code_survives_a_simulated_print_and_scan() {
    let mut p = largest();
    p.offline = None;
    let text = p.to_text();
    assert_eq!(
        scan(&text, 6, 8.0, 0.92, true, 50.0, 0.65, 30).as_deref(),
        Some(text.as_str())
    );
}

/// rqrr (a port of quirc) fits a large code's grid from its finder patterns and one alignment
/// pattern, so it fails on rotated version-31 codes, and on most combinations of damage, that
/// phone scanners (ZXing, ML Kit) read. We check the largest code against each kind of damage
/// separately here; rotation is covered
/// by the online code above and by scanning printed codes with a phone.
#[test]
fn largest_code_survives_each_kind_of_damage() {
    let text = largest().to_text();
    for (blur, lo, gain, noise) in [
        (true, 0.0, 1.0, 0),
        (false, 50.0, 0.65, 0),
        (false, 0.0, 1.0, 30),
    ] {
        assert_eq!(
            scan(&text, 6, 0.0, 1.0, blur, lo, gain, noise).as_deref(),
            Some(text.as_str())
        );
    }
    assert_eq!(
        scan(&text, 10, 0.0, 0.92, false, 0.0, 1.0, 0).as_deref(),
        Some(text.as_str())
    );
    assert_eq!(Payload::from_text(&text).unwrap(), largest());
}
