//! M1 acceptance: 1,000 entries/s sustained. Opt-in, since it measures the machine:
//! `cargo test --release -p rl-sequencer --test throughput -- --ignored --nocapture`

use rl_note::{Algorithm, Signer};
use rl_sequencer::db::Db;
use rl_sequencer::{AcceptAll, Sequencer, SequencerConfig};
use rl_storage::FsStorage;
use std::time::Instant;

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn sustained_throughput_on_disk() {
    const N: u64 = 20_000;
    let dir = tempfile::tempdir().unwrap();
    let origin = "bench.example/log";
    let seq = Sequencer::open(
        SequencerConfig::new(origin),
        Db::open(&dir.path().join("db")).unwrap(),
        FsStorage::new(dir.path().join("public")),
        Signer::from_seed(origin, Algorithm::Ed25519, &[3u8; 32]).unwrap(),
        Box::new(AcceptAll),
    )
    .await
    .unwrap();
    let start = Instant::now();
    let mut submitted = 0u64;
    let (mut t_submit, mut t_integrate) = (0f64, 0f64);
    while submitted < N {
        let t = Instant::now();
        // Submit one batch's worth, then integrate, as the 1 s batch loop would.
        for _ in 0..4096.min(N - submitted) {
            // ~160 bytes, the size of a real entry.
            let mut e = vec![0u8; 160];
            e[..8].copy_from_slice(&submitted.to_be_bytes());
            seq.submit(&e, "bench").unwrap();
            submitted += 1;
        }
        t_submit += t.elapsed().as_secs_f64();
        let t = Instant::now();
        seq.integrate_once().await.unwrap();
        t_integrate += t.elapsed().as_secs_f64();
    }
    println!("submit {t_submit:.2}s, integrate {t_integrate:.2}s");
    let secs = start.elapsed().as_secs_f64();
    let rate = N as f64 / secs;
    println!("{N} entries in {secs:.2}s: {rate:.0} entries/s (submit + integrate + fsync'd tiles)");
    assert_eq!(seq.latest().size, N);
    assert!(
        rate >= 1000.0,
        "{rate:.0} entries/s is below the 1,000/s target"
    );
}
