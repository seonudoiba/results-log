//! `rl-monitor`: the public monitor (technical documentation §16).

use rl_monitor::db::{Alarm, Db};
use rl_monitor::{Monitor, MonitorConfig, MonitorError, Run, system_clock};
use rl_note::policy::TrustPolicy;
use rl_storage::PublicFiles;
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Mutex;
use std::time::Duration;

const USAGE: &str = "\
usage: rl-monitor [--config FILE] COMMAND
  run [--once] [--interval SECS] [--audit-index]
      Check the logs now, then every SECS seconds (default 300) unless --once.
      --audit-index compares every known supersession with the operator's index again.
  status            How far the logs have been checked.
  alarms            Every alarm and notice raised so far.
  supersessions N   The entries superseding entry N, from the monitor's own index.
FILE defaults to rl-monitor.toml. Exit status: 0 fine, 1 a log could not be read,
2 alarms (new ones for run, any for status and alarms), 4 usage or setup error.";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    /// The trust policy: both logs, with witnesses, and the registration authorities.
    trust: PathBuf,
    #[serde(default = "default_state")]
    state: PathBuf,
    #[serde(default = "default_timeout")]
    timeout_ms: u64,
    log: LogConfig,
    registry: RegistryConfig,
    #[serde(default)]
    watch: Watch,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LogConfig {
    origin: String,
    /// Where `checkpoint` and `tile/` are: https://... or a local directory.
    files: String,
    /// The public API to compare the supersession index with. Defaults to the trust
    /// policy's url for the log; "" not to compare.
    api: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryConfig {
    files: String,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Watch {
    /// Issuer ids (16 hex digits) whose registry changes are reported as notices.
    #[serde(default)]
    issuers: Vec<String>,
}

fn default_state() -> PathBuf {
    "monitor.db".into()
}

fn default_timeout() -> u64 {
    10_000
}

struct Setup {
    monitor: Monitor<PublicFiles>,
    db: Mutex<Db>,
}

fn setup(config: &Path) -> Result<Setup, String> {
    let text = std::fs::read_to_string(config)
        .map_err(|e| format!("reading {}: {e}", config.display()))?;
    let c: Config = toml::from_str(&text).map_err(|e| format!("{}: {e}", config.display()))?;
    let dir = config.parent().unwrap_or(Path::new("."));
    let rel = |p: &Path| {
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            dir.join(p)
        }
    };
    let trust_path = rel(&c.trust);
    let trust = TrustPolicy::from_toml(
        &std::fs::read_to_string(&trust_path)
            .map_err(|e| format!("reading {}: {e}", trust_path.display()))?,
    )
    .map_err(|e| format!("{}: {e}", trust_path.display()))?;
    let doc_policy = trust
        .log(&c.log.origin)
        .ok_or_else(|| format!("log {:?} is not in the trust policy", c.log.origin))?
        .clone();
    let reg = trust
        .registry()
        .ok_or("the trust policy has no [registry] section")?;
    let reg_policy = trust
        .log(&reg.origin)
        .expect("checked by the policy")
        .clone();
    let api = match c.log.api {
        Some(a) if a.is_empty() => None,
        Some(a) => Some(a),
        None => trust.url(&c.log.origin).map(str::to_string),
    };
    let watch = c
        .watch
        .issuers
        .iter()
        .map(|h| {
            let b: Vec<u8> = (0..h.len())
                .step_by(2)
                .filter_map(|i| u8::from_str_radix(h.get(i..i + 2)?, 16).ok())
                .collect();
            <[u8; 8]>::try_from(b)
                .ok()
                .filter(|_| h.len() == 16)
                .ok_or_else(|| format!("watch: issuer {h:?} is not 16 hex digits"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let timeout = Duration::from_millis(c.timeout_ms);
    let local = |s: &str| {
        if s.starts_with("http://") || s.starts_with("https://") {
            s.to_string()
        } else {
            rel(Path::new(s.strip_prefix("file://").unwrap_or(s)))
                .to_string_lossy()
                .into_owned()
        }
    };
    let open = |s: &str| PublicFiles::open(&local(s), timeout).map_err(|e| e.to_string());
    let monitor = Monitor::new(MonitorConfig {
        docs: open(&c.log.files)?,
        doc_policy,
        registry_files: open(&c.registry.files)?,
        reg_policy,
        authorities: reg.authorities.clone(),
        api,
        watch,
        max_skew: rl_verify::DEFAULT_MAX_SKEW,
        timeout,
        clock: system_clock(),
    })?;
    let state = rel(&c.state);
    let db = Db::open(&state).map_err(|e| format!("opening {}: {e}", state.display()))?;
    Ok(Setup {
        monitor,
        db: Mutex::new(db),
    })
}

fn print_alarm(kind: &str, a: &Alarm) {
    println!("{kind} {}  {}", rl_verify::fmt_time(a.found_at), a.what);
}

fn report(r: &Run) {
    println!(
        "document log checked up to {} ({} new entries, {} supersessions); registry {} entries; {} index comparisons agreed",
        r.to,
        r.to - r.from,
        r.supersessions,
        r.registry_size,
        r.compared
    );
    for n in &r.notices {
        print_alarm("NOTICE", n);
    }
    for a in &r.alarms {
        print_alarm("ALARM ", a);
    }
}

async fn run(s: &Setup, args: &[String]) -> Result<ExitCode, String> {
    let mut once = false;
    let mut audit = false;
    let mut interval = 300u64;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--once" => once = true,
            "--audit-index" => audit = true,
            "--interval" => {
                interval = it
                    .next()
                    .and_then(|v| v.parse().ok())
                    .filter(|&v| v > 0)
                    .ok_or("--interval needs a number of seconds")?
            }
            x => return Err(format!("unknown option {x:?}")),
        }
    }
    if audit {
        let n =
            s.db.lock()
                .unwrap()
                .queue_all()
                .map_err(|e| e.to_string())?;
        eprintln!("queued {n} supersessions to compare with the operator's index");
    }
    loop {
        let r = s.monitor.run(&s.db).await;
        let code = match &r {
            Ok(r) => {
                report(r);
                if r.alarms.is_empty() { 0 } else { 2 }
            }
            Err(e @ MonitorError::Misbehaving(_)) => {
                println!("ALARM  {e}");
                2
            }
            Err(e) => {
                eprintln!("error: {e}");
                1
            }
        };
        if once {
            return Ok(ExitCode::from(code));
        }
        tokio::time::sleep(Duration::from_secs(interval)).await;
    }
}

fn status(s: &Setup) -> Result<ExitCode, String> {
    let d = s.db.lock().unwrap();
    let e = |e: rusqlite::Error| e.to_string();
    let log = d.log_state().map_err(e)?;
    let reg = d.registry_state().map_err(e)?;
    println!("document log checked up to size {}", log.size);
    println!("registry log checked up to size {}", reg.size);
    println!(
        "supersessions indexed: {}; awaiting comparison with the operator: {}",
        d.supersession_count().map_err(e)?,
        d.to_compare().map_err(e)?.len()
    );
    let alarms = d.alarms().map_err(e)?;
    println!("alarms: {}", alarms.len());
    Ok(ExitCode::from(if alarms.is_empty() { 0 } else { 2 }))
}

fn alarms(s: &Setup) -> Result<ExitCode, String> {
    let d = s.db.lock().unwrap();
    let e = |e: rusqlite::Error| e.to_string();
    for n in d.notices().map_err(e)? {
        print_alarm("NOTICE", &n);
    }
    let alarms = d.alarms().map_err(e)?;
    for a in &alarms {
        print_alarm("ALARM ", a);
    }
    Ok(ExitCode::from(if alarms.is_empty() { 0 } else { 2 }))
}

fn supersessions(s: &Setup, args: &[String]) -> Result<ExitCode, String> {
    let [n] = args else {
        return Err("supersessions takes an entry index".into());
    };
    let n: u64 = n.parse().map_err(|_| "the index must be a number")?;
    let chain = s.db.lock().unwrap().chain(n).map_err(|e| e.to_string())?;
    if chain.is_empty() {
        println!("entry {n} is not superseded (as of the monitor's last run)");
    } else {
        let list: Vec<String> = chain.iter().map(u64::to_string).collect();
        println!("entry {n} is superseded by {}", list.join(" -> "));
    }
    Ok(ExitCode::SUCCESS)
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "rl_monitor=info".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut config = PathBuf::from("rl-monitor.toml");
    if args.first().map(String::as_str) == Some("--config") {
        if args.len() < 2 {
            eprintln!("{USAGE}");
            return ExitCode::from(4);
        }
        config = args[1].clone().into();
        args.drain(..2);
    }
    let Some(cmd) = args.first().cloned() else {
        eprintln!("{USAGE}");
        return ExitCode::from(4);
    };
    if matches!(cmd.as_str(), "-h" | "--help" | "help") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let s = match setup(&config) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(4);
        }
    };
    let rest = &args[1..];
    let r = match cmd.as_str() {
        "run" => run(&s, rest).await,
        "status" => status(&s),
        "alarms" => alarms(&s),
        "supersessions" => supersessions(&s, rest),
        _ => Err(USAGE.into()),
    };
    match r {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(4)
        }
    }
}
