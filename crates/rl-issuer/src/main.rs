//! `rl-issuer`: issue Results Log documents from the command line, or run the sidecar.

use rl_entry::Kind;
use rl_issuer::batch::{self, Outputs, RowOutcome};
use rl_issuer::config::Config;
use rl_issuer::ledger::Status;
use rl_issuer::monitor::Monitor;
use rl_issuer::serve::{Sidecar, reason, router};
use rl_issuer::{Action, Issued, Issuer, system_clock};
use rl_storage::HttpStorage;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

const USAGE: &str = "\
rl-issuer: issue documents into the Results Log

  rl-issuer keygen [--dir DIR]
      Generates the signing key (issuer.key) and document reference key (ref.key) on this
      machine and prints the public key to send to the registration authority.

  rl-issuer issue    [--config FILE] [--doc-type N] --set NAME=VALUE ... [--out FILE]
  rl-issuer correct  [--config FILE] --index N --reason R --set NAME=VALUE ... [--out FILE]
  rl-issuer withdraw [--config FILE] --index N --reason R
      --out FILE.pdf / .png / .svg / .txt (default: print the code's text).
      Reasons: typo, regrade, withdrawn, fraud, other.

  rl-issuer batch [--config FILE] [--doc-type N] --csv FILE --out DIR
                  [--png] [--svg] [--txt] [--no-pdf] [--parallel N]
      One document per CSV row (header = field names); writes DIR/report.csv.

  rl-issuer lookup  [--config FILE] --doc-number X      this issuer's entries for a number
  rl-issuer reprint [--config FILE] --index N --out FILE    a logged document, fresh proof
  rl-issuer recover [--config FILE]       settle submissions interrupted by a crash
  rl-issuer status  [--config FILE]       ledger counts and monitor alarms
  rl-issuer monitor [--config FILE] [--once] [--from-now] [--interval SECS]
      Alarms (exit code 2) on entries with this issuer's id that it did not submit.
  rl-issuer serve   [--config FILE]       run the local HTTP sidecar

The default config file is ./issuer.toml.
";

struct Args {
    rest: Vec<String>,
}

impl Args {
    fn flag(&mut self, name: &str) -> bool {
        if let Some(i) = self.rest.iter().position(|a| a == name) {
            self.rest.remove(i);
            true
        } else {
            false
        }
    }
    fn opt(&mut self, name: &str) -> Result<Option<String>, String> {
        match self.rest.iter().position(|a| a == name) {
            Some(i) if i + 1 < self.rest.len() => {
                let v = self.rest.remove(i + 1);
                self.rest.remove(i);
                Ok(Some(v))
            }
            Some(_) => Err(format!("{name} needs a value")),
            None => Ok(None),
        }
    }
    fn all(&mut self, name: &str) -> Result<Vec<String>, String> {
        let mut v = Vec::new();
        while let Some(x) = self.opt(name)? {
            v.push(x);
        }
        Ok(v)
    }
    fn num(&mut self, name: &str) -> Result<Option<u64>, String> {
        self.opt(name)?
            .map(|v| v.parse().map_err(|_| format!("{name}: not a number")))
            .transpose()
    }
    fn done(&self) -> Result<(), String> {
        match self.rest.first() {
            Some(a) => Err(format!("unexpected argument {a:?}")),
            None => Ok(()),
        }
    }
}

fn config(a: &mut Args) -> Result<Config, String> {
    let p = a.opt("--config")?.unwrap_or_else(|| "issuer.toml".into());
    Config::load(Path::new(&p))
}

fn doc_type(a: &mut Args, issuer: &Issuer) -> Result<u64, String> {
    if let Some(t) = a.num("--doc-type")? {
        return Ok(t);
    }
    let types: Vec<u64> = issuer.schemas().map(|s| s.schema.doc_type).collect();
    match types.as_slice() {
        [t] => Ok(*t),
        [] => Err("no schemas configured in issuer.toml".into()),
        _ => Err(format!(
            "several document types configured {types:?}: give --doc-type"
        )),
    }
}

fn write_out(issued: &Issued, out: Option<&str>, pdf: Option<&[u8]>) -> Result<(), String> {
    let Some(out) = out else {
        println!("{}", issued.text(true).map_err(|e| e.to_string())?);
        return Ok(());
    };
    let e = |x: rl_issuer::IssueError| x.to_string();
    let data: Vec<u8> = match Path::new(out).extension().and_then(|x| x.to_str()) {
        Some("pdf") => pdf
            .map(<[u8]>::to_vec)
            .ok_or("PDF output is only available when issuing")?,
        Some("png") => issued.png(true, 1200).map_err(e)?,
        Some("svg") => issued.svg(true, 45.0).map_err(e)?.into_bytes(),
        Some("txt") => issued.text(true).map_err(e)?.into_bytes(),
        _ => return Err(format!("{out}: use .pdf, .png, .svg or .txt")),
    };
    std::fs::write(out, data).map_err(|e| format!("{out}: {e}"))
}

fn summary(issued: &Issued) {
    let b = &issued.entry.body;
    let what = match b.kind {
        Kind::Document => "document".to_string(),
        Kind::Correction => format!("correction of entry {}", b.supersedes.unwrap_or_default()),
        Kind::Revocation => format!("withdrawal of entry {}", b.supersedes.unwrap_or_default()),
    };
    eprintln!(
        "logged {what} at index {} (tree size {})",
        issued.index, issued.bundle.tree_size
    );
}

fn monitor_for(c: &Config, issuer: &Issuer) -> Result<Monitor<HttpStorage>, String> {
    let public = c
        .log
        .public
        .as_deref()
        .ok_or("set log.public (the log's checkpoint and tile URL) in issuer.toml")?;
    let storage = HttpStorage::new(public, Duration::from_millis(c.log.timeout_ms))
        .map_err(|e| e.to_string())?;
    Ok(Monitor::new(
        storage,
        issuer.log_policy().clone(),
        issuer.id(),
        system_clock(),
    ))
}

fn keygen(a: &mut Args) -> Result<ExitCode, String> {
    let dir = PathBuf::from(a.opt("--dir")?.unwrap_or_else(|| ".".into()));
    a.done()?;
    let (k, r) = (dir.join("issuer.key"), dir.join("ref.key"));
    for p in [&k, &r] {
        if p.exists() {
            return Err(format!(
                "{} already exists: refusing to overwrite a key",
                p.display()
            ));
        }
    }
    let keys = rl_issuer::generate_keys()?;
    let (seed, rk, public) = (keys.signing_seed, keys.ref_key, keys.public_key);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    std::fs::write(&k, hex::encode(seed) + "\n").map_err(|e| e.to_string())?;
    std::fs::write(&r, hex::encode(rk) + "\n").map_err(|e| e.to_string())?;
    println!("public key: {}", hex::encode(public));
    println!("key id:     {}", hex::encode(rl_entry::key_id(&public)));
    eprintln!(
        "\nWrote {} and {}. Keep both secret and back them up offline; send only the public key\n\
         to the registration authority. Losing ref.key means document numbers can no longer\n\
         be looked up; losing issuer.key means registering a new key.",
        k.display(),
        r.display()
    );
    Ok(ExitCode::SUCCESS)
}

fn set_claims(
    issuer: &Issuer,
    doc_type: u64,
    sets: &[String],
) -> Result<rl_issuer::ClaimsBuilder, String> {
    let mut b = issuer.claims(doc_type).map_err(|e| e.to_string())?;
    for s in sets {
        let (k, v) = s
            .split_once('=')
            .ok_or_else(|| format!("--set {s:?}: use NAME=VALUE"))?;
        b.set(k.trim(), v).map_err(|e| e.to_string())?;
    }
    Ok(b)
}

async fn run(cmd: &str, a: &mut Args) -> Result<ExitCode, String> {
    if cmd == "keygen" {
        return keygen(a);
    }
    let c = config(a)?;
    let issuer = Issuer::from_config(&c).map_err(|e| e.to_string())?;
    let err = |e: rl_issuer::IssueError| e.to_string();
    match cmd {
        "issue" | "correct" => {
            let action = if cmd == "correct" {
                Action::Correct {
                    supersedes: a.num("--index")?.ok_or("--index is required")?,
                    reason: reason(&a.opt("--reason")?.ok_or("--reason is required")?)?,
                }
            } else {
                Action::Issue
            };
            let t = doc_type(a, &issuer)?;
            let sets = a.all("--set")?;
            let out = a.opt("--out")?;
            a.done()?;
            let claims = set_claims(&issuer, t, &sets)?;
            if out.as_deref().is_some_and(|o| o.ends_with(".pdf")) {
                let (issued, pdf) = batch::issue_pdf(&issuer, &c.pdf.heading, claims, action)
                    .await
                    .map_err(err)?;
                summary(&issued);
                write_out(&issued, out.as_deref(), Some(&pdf))?;
            } else {
                let issued = issuer.issue(claims, action).await.map_err(err)?;
                summary(&issued);
                write_out(&issued, out.as_deref(), None)?;
            }
        }
        "withdraw" => {
            let index = a.num("--index")?.ok_or("--index is required")?;
            let r = reason(&a.opt("--reason")?.ok_or("--reason is required")?)?;
            a.done()?;
            let issued = issuer.withdraw(index, r).await.map_err(err)?;
            summary(&issued);
        }
        "batch" => {
            let t = doc_type(a, &issuer)?;
            let csv = a.opt("--csv")?.ok_or("--csv is required")?;
            let out = PathBuf::from(a.opt("--out")?.ok_or("--out is required")?);
            let o = Outputs {
                pdf: !a.flag("--no-pdf"),
                png: a.flag("--png"),
                svg: a.flag("--svg"),
                txt: a.flag("--txt"),
                parallel: a.num("--parallel")?.unwrap_or(16) as usize,
                heading: c.pdf.heading.clone(),
            };
            a.done()?;
            let text = std::fs::read_to_string(&csv).map_err(|e| format!("{csv}: {e}"))?;
            let results = batch::run(&issuer, t, &text, &out, &o).await.map_err(err)?;
            let count =
                |f: fn(&RowOutcome) -> bool| results.iter().filter(|r| f(&r.outcome)).count();
            let issued = count(|o| matches!(o, RowOutcome::Issued { .. }));
            let skipped = count(|o| matches!(o, RowOutcome::Skipped { .. }));
            let failed = count(|o| matches!(o, RowOutcome::Failed(_)));
            let pending = count(|o| matches!(o, RowOutcome::Pending(_)));
            for r in &results {
                if let RowOutcome::Failed(e) | RowOutcome::Pending(e) = &r.outcome {
                    eprintln!("row {}: {e}", r.row);
                }
            }
            println!(
                "{issued} issued, {skipped} already issued, {failed} failed, {pending} pending; see {}",
                out.join("report.csv").display()
            );
            if failed + pending > 0 {
                return Ok(ExitCode::from(1));
            }
        }
        "lookup" => {
            let n = a.opt("--doc-number")?.ok_or("--doc-number is required")?;
            a.done()?;
            let found = issuer.lookup(&n).await.map_err(err)?;
            if found.is_empty() {
                println!("no entries for {n:?}");
            }
            for (i, e, rec) in found {
                let b = &e.body;
                println!(
                    "{i}\t{}\tissued_at {}\t{}{}",
                    match b.kind {
                        Kind::Document => "document",
                        Kind::Correction => "correction",
                        Kind::Revocation => "withdrawal",
                    },
                    b.issued_at,
                    b.supersedes
                        .map_or(String::new(), |s| format!("supersedes {s}\t")),
                    if rec.is_some() {
                        "in ledger"
                    } else {
                        "NOT IN LEDGER"
                    }
                );
            }
        }
        "reprint" => {
            let index = a.num("--index")?.ok_or("--index is required")?;
            let out = a.opt("--out")?;
            a.done()?;
            let issued = issuer.reprint(index).await.map_err(err)?;
            write_out(&issued, out.as_deref(), None)?;
        }
        "recover" => {
            a.done()?;
            let (ok, rej, still) = issuer.recover().await.map_err(err)?;
            println!("{ok} confirmed in the log, {rej} rejected, {still} still unknown");
            if still > 0 {
                return Ok(ExitCode::from(1));
            }
        }
        "status" => {
            a.done()?;
            let (logged, sub, rej, alarms, mon) = issuer
                .ledger(|l| -> rusqlite_result::R {
                    Ok((
                        l.count(Status::Logged)?,
                        l.count(Status::Submitting)?,
                        l.count(Status::Rejected)?,
                        l.alarms()?,
                        l.monitor_state()?,
                    ))
                })
                .map_err(|e| e.to_string())?;
            println!(
                "issuer {}  key {}",
                hex::encode(issuer.id()),
                hex::encode(issuer.key_id())
            );
            println!("ledger: {logged} logged, {sub} awaiting confirmation, {rej} rejected");
            match mon {
                Some(m) => println!("monitor: checked up to tree size {}", m.size),
                None => println!("monitor: never run"),
            }
            for al in &alarms {
                println!("ALARM: {}", al.what);
            }
            if !alarms.is_empty() {
                return Ok(ExitCode::from(2));
            }
        }
        "monitor" => {
            let once = a.flag("--once");
            let from_now = a.flag("--from-now");
            let interval = a.num("--interval")?.unwrap_or(60);
            a.done()?;
            let m = monitor_for(&c, &issuer)?;
            if from_now {
                if issuer
                    .ledger(|l| l.monitor_state())
                    .map_err(|e| e.to_string())?
                    .is_some()
                {
                    return Err(
                        "the monitor has already started; --from-now would skip entries".into(),
                    );
                }
                let size = issuer
                    .start_monitor_from_now(&m)
                    .await
                    .map_err(|e| e.to_string())?;
                eprintln!("monitoring from tree size {size}");
            }
            loop {
                match issuer.run_monitor(&m).await {
                    Ok(r) => {
                        if r.to > r.from {
                            eprintln!(
                                "checked entries {}..{}: {} of ours, {} alarms",
                                r.from,
                                r.to,
                                r.own,
                                r.alarms.len()
                            );
                        }
                        for al in &r.alarms {
                            println!("ALARM: {}", al.what);
                        }
                        if once {
                            return Ok(if r.alarms.is_empty() {
                                ExitCode::SUCCESS
                            } else {
                                ExitCode::from(2)
                            });
                        }
                    }
                    Err(e @ rl_issuer::monitor::MonitorError::Misbehaving(_)) => {
                        println!("ALARM: {e}");
                        if once {
                            return Ok(ExitCode::from(2));
                        }
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        if once {
                            return Ok(ExitCode::from(1));
                        }
                    }
                }
                tokio::time::sleep(Duration::from_secs(interval)).await;
            }
        }
        "serve" => {
            a.done()?;
            let token_sha256 = match &c.serve.token {
                Some(t) => Some(rl_sequencer::api::hash_token(&c.secret(t)?)),
                None => None,
            };
            let monitor = c
                .log
                .public
                .is_some()
                .then(|| monitor_for(&c, &issuer))
                .transpose()?;
            let listener = tokio::net::TcpListener::bind(&c.serve.listen)
                .await
                .map_err(|e| format!("{}: {e}", c.serve.listen))?;
            let (n, _, _) = issuer.recover().await.unwrap_or((0, 0, 0));
            if n > 0 {
                eprintln!("recovered {n} interrupted submissions");
            }
            eprintln!("rl-issuer sidecar listening on http://{}", c.serve.listen);
            let s = Arc::new(Sidecar {
                issuer,
                token_sha256,
                monitor,
                heading: c.pdf.heading.clone(),
            });
            axum::serve(listener, router(s))
                .await
                .map_err(|e| e.to_string())?;
        }
        _ => return Err(format!("unknown command {cmd:?}\n\n{USAGE}")),
    }
    Ok(ExitCode::SUCCESS)
}

mod rusqlite_result {
    use rl_issuer::ledger::{Alarm, MonitorState};
    pub type R = Result<(u64, u64, u64, Vec<Alarm>, Option<MonitorState>), rl_issuer::IssueError>;
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "rl_issuer=info".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" || args[0] == "help" {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let cmd = args.remove(0);
    let mut a = Args { rest: args };
    match run(&cmd, &mut a).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("rl-issuer {cmd}: {e}");
            ExitCode::from(4)
        }
    }
}
