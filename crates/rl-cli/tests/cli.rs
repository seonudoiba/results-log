use std::path::Path;
use std::process::{Command, Output};

fn rl(args: &[&str], dir: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rl"))
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap()
}

#[test]
fn demo_documents_verify_from_text_and_images() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    assert!(rl(&["demo", "out"], d).status.success());
    let data = d.join("out");
    for (name, code) in [
        ("genuine", 0),
        ("altered", 1),
        ("compromised-key", 2),
        ("correction", 0),
        ("online-only", 3),
        ("withdrawn", 0),
    ] {
        // From the text file.
        let o = rl(&["verify", "--data", "out", &format!("out/{name}.txt")], d);
        let stdout = String::from_utf8_lossy(&o.stdout);
        assert_eq!(
            o.status.code(),
            Some(code),
            "{name}: {stdout}{}",
            String::from_utf8_lossy(&o.stderr)
        );
        // From the PNG the demo drew.
        let o = rl(
            &[
                "verify",
                "--data",
                "out",
                "--json",
                &format!("out/{name}.png"),
            ],
            d,
        );
        assert_eq!(
            o.status.code(),
            Some(code),
            "{name} png: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        assert!(j["headline"].is_string());
        if name == "genuine" {
            assert!(stdout.contains("VALID OFFLINE"));
            assert!(stdout.contains("Second Class Upper"));
            assert_eq!(j["details"]["claims"][0]["label"], "Holder name");
        }
        assert!(data.join(format!("{name}.html")).exists());
    }
}

#[test]
fn qr_and_registry_snapshot_commands() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    assert!(rl(&["demo", "."], d).status.success());
    let text = std::fs::read_to_string(d.join("genuine.txt")).unwrap();
    assert!(rl(&["qr", &text, "g.svg"], d).status.success());
    assert!(
        std::fs::read_to_string(d.join("g.svg"))
            .unwrap()
            .starts_with("<svg")
    );
    assert!(rl(&["qr", "genuine.txt", "g.png"], d).status.success());
    assert_eq!(rl(&["verify", "g.png"], d).status.code(), Some(0));
    assert_eq!(rl(&["qr", "RL1:junk", "x.svg"], d).status.code(), Some(4));
    // Bad setup is a usage error, not a verdict.
    assert_eq!(
        rl(&["verify", "--trust", "missing.toml", "genuine.txt"], d)
            .status
            .code(),
        Some(4)
    );
    // registry-snapshot refuses a directory with no registry log.
    assert_eq!(
        rl(
            &[
                "registry-snapshot",
                &format!("file://{}", d.display()),
                "--trust",
                "trust.toml",
                "r.snap"
            ],
            d
        )
        .status
        .code(),
        Some(4)
    );
}

#[test]
fn pdf_documents_verify_and_edits_are_caught() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    assert!(rl(&["demo", "."], d).status.success());
    for (name, code) in [("genuine", 0), ("altered", 1), ("compromised-key", 2)] {
        let o = rl(&["verify", "--json", &format!("{name}.pdf")], d);
        assert_eq!(
            o.status.code(),
            Some(code),
            "{name}.pdf: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
    let o = rl(&["verify", "--json", "genuine.pdf"], d);
    let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    // The demo schema logs no PDF hash: the code is proven, the rest of the file is not.
    assert_eq!(j["pdf"], "not_logged");

    // Any change to the file after issue makes it invalid, even with a genuine code inside.
    let mut pdf = std::fs::read(d.join("genuine.pdf")).unwrap();
    pdf.extend_from_slice(b"\n% an edit appended later\n");
    std::fs::write(d.join("edited.pdf"), &pdf).unwrap();
    let o = rl(&["verify", "--json", "edited.pdf"], d);
    assert_eq!(o.status.code(), Some(1));
    let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(j["problem"], "pdf_altered");

    // A PDF without a code is a usage error with a hint.
    std::fs::write(d.join("plain.pdf"), rl_pdf_plain()).unwrap();
    let o = rl(&["verify", "plain.pdf"], d);
    assert_eq!(o.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&o.stderr).contains("no Results Log code"));
}

fn rl_pdf_plain() -> Vec<u8> {
    rl_pdf::simple_document(&rl_pdf::SimpleDocument {
        heading: "Plain",
        subheading: "",
        rows: &[],
        note: "",
    })
}

#[test]
fn demo_documents_verify_online() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    assert!(rl(&["demo", "out"], d).status.success());
    // The demo trust policy points the log's url at the answers `rl demo` wrote.
    for (name, code, headline) in [
        ("genuine", 5, "SUPERSEDED"),
        ("altered", 1, "NOT VALID"),
        ("compromised-key", 2, "KEY COMPROMISED"),
        ("correction", 0, "VALID"),
        ("online-only", 5, "SUPERSEDED"),
        ("withdrawn", 6, "WITHDRAWN"),
    ] {
        let o = rl(
            &[
                "verify",
                "--data",
                "out",
                "--online",
                &format!("out/{name}.txt"),
            ],
            d,
        );
        let stdout = String::from_utf8_lossy(&o.stdout);
        assert_eq!(
            o.status.code(),
            Some(code),
            "{name}: {stdout}{}",
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(stdout.contains(headline), "{name}: {stdout}");
        if name == "genuine" {
            assert!(stdout.contains("entry 900"), "{stdout}");
        }
    }
    // An unreachable log: the offline result stands, and says the online check failed.
    let o = rl(
        &[
            "verify",
            "--data",
            "out",
            "--online-url",
            "http://127.0.0.1:9",
            "out/genuine.txt",
        ],
        d,
    );
    let stdout = String::from_utf8_lossy(&o.stdout);
    assert_eq!(o.status.code(), Some(0), "{stdout}");
    assert!(stdout.contains("VALID OFFLINE") && stdout.contains("could not be completed"));
}
