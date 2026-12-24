//! `rl-sequencer`: run the log.
//!
//! ```text
//! rl-sequencer keygen <origin> <key-file>   generate a log signing key (prints the public key)
//! rl-sequencer hash-token <token>           print the SHA-256 for an [[api.tokens]] entry
//! rl-sequencer serve <config.toml>          run the sequencer and API
//! ```

use rl_note::{Algorithm, CheckpointPolicy, Signer, Verifier};
use rl_registry::Registry;
use rl_sequencer::api::{self, ApiConfig};
use rl_sequencer::config::{Config, RegistrySection, Role};
use rl_sequencer::db::Db;
use rl_sequencer::follow::RegistryFollower;
use rl_sequencer::validators::{DocumentValidator, RegistryValidator, system_clock};
use rl_sequencer::witnesses::{HttpWitness, WitnessSpec, Witnesses};
use rl_sequencer::{AcceptAll, EntryValidator, Sequencer, SequencerConfig};
use rl_storage::{CachePolicy, FsStorage, Storage};
use std::collections::HashMap;
use std::process::ExitCode;
use std::sync::{Arc, RwLock};
use std::time::Duration;

/// Either backend, chosen by the configured URL.
enum AnyStorage {
    Fs(FsStorage),
    #[cfg(feature = "s3")]
    S3(rl_storage::ObjectStorage),
}

impl Storage for AnyStorage {
    async fn put(&self, path: &str, data: Vec<u8>, cache: CachePolicy) -> std::io::Result<()> {
        match self {
            AnyStorage::Fs(s) => s.put(path, data, cache).await,
            #[cfg(feature = "s3")]
            AnyStorage::S3(s) => s.put(path, data, cache).await,
        }
    }
    async fn get(&self, path: &str) -> std::io::Result<Option<Vec<u8>>> {
        match self {
            AnyStorage::Fs(s) => s.get(path).await,
            #[cfg(feature = "s3")]
            AnyStorage::S3(s) => s.get(path).await,
        }
    }
}

fn open_storage(url: &str) -> Result<AnyStorage, String> {
    if let Some(p) = url.strip_prefix("file://") {
        return Ok(AnyStorage::Fs(FsStorage::new(p)));
    }
    #[cfg(feature = "s3")]
    if let Some(rest) = url.strip_prefix("s3://") {
        let (bucket, prefix) = rest.split_once('/').unwrap_or((rest, ""));
        return rl_storage::ObjectStorage::s3_from_env(bucket, prefix)
            .map(AnyStorage::S3)
            .map_err(|e| e.to_string());
    }
    Err(format!(
        "unsupported storage url {url:?} (file:// always; s3:// needs the `s3` feature)"
    ))
}

fn authority_keys(r: &RegistrySection) -> Result<Vec<[u8; 32]>, String> {
    let keys = r
        .authority_keys
        .iter()
        .map(|k| {
            hex::decode(k)
                .ok()
                .and_then(|v| v.try_into().ok())
                .ok_or_else(|| format!("bad authority key {k:?}: want 64 hex digits"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if keys.is_empty() {
        return Err("[registry] authority_keys is empty".into());
    }
    Ok(keys)
}

fn read_signer(spec: &str) -> Result<Signer, String> {
    let path = spec
        .strip_prefix("file:")
        .ok_or("signing_key must be file:<path>")?;
    let s = std::fs::read_to_string(path).map_err(|e| format!("reading {path}: {e}"))?;
    Signer::from_skey(s.trim()).map_err(|e| e.to_string())
}

async fn serve(config_path: &str) -> Result<(), String> {
    let text =
        std::fs::read_to_string(config_path).map_err(|e| format!("reading {config_path}: {e}"))?;
    let cfg = Config::parse(&text)?;
    let signer = read_signer(&cfg.log.signing_key)?;
    let storage = open_storage(&cfg.storage.url)?;
    let db = Db::open(&cfg.db.path)
        .map_err(|e| format!("opening database (is another sequencer running?): {e}"))?;
    let seq_cfg = SequencerConfig {
        origin: cfg.log.origin.clone(),
        batch_interval: Duration::from_millis(cfg.log.batch_interval_ms),
        batch_max: cfg.log.batch_max,
        max_entry_size: cfg.log.max_entry_size,
    };
    let clock = system_clock();
    let mut follower_task = None;
    let validator: Box<dyn EntryValidator> = match cfg.log.role {
        Role::Open => {
            tracing::warn!("role = \"open\": accepting any entry (development only)");
            Box::new(AcceptAll)
        }
        Role::Registry => {
            let r = cfg
                .registry
                .as_ref()
                .ok_or("role = \"registry\" needs a [registry] section")?;
            let state = Arc::new(RwLock::new(Registry::new(authority_keys(r)?)));
            Box::new(RegistryValidator::new(state, cfg.log.max_skew_secs, clock))
        }
        Role::Document => {
            let r = cfg
                .registry
                .as_ref()
                .ok_or("role = \"document\" needs a [registry] section")?;
            let (url, origin, vkey) = match (&r.url, &r.origin, &r.vkey) {
                (Some(u), Some(o), Some(v)) => (u, o, v),
                _ => return Err("[registry] needs url, origin and vkey for a document log".into()),
            };
            let policy = CheckpointPolicy {
                origin: origin.clone(),
                log_key: Verifier::from_vkey(vkey).map_err(|e| format!("registry vkey: {e}"))?,
                witnesses: vec![],
                witnesses_required: 0,
            };
            let state = Arc::new(RwLock::new(Registry::new(authority_keys(r)?)));
            let mut follower = RegistryFollower::new(open_storage(url)?, policy, state.clone());
            let size = follower.refresh().await.map_err(|e| e.to_string())?;
            tracing::info!(size, "registry loaded");
            follower_task = Some(follower.run(Duration::from_millis(r.refresh_ms)));
            Box::new(DocumentValidator::new(state, cfg.log.max_skew_secs, clock))
        }
    };
    let mut witnesses = Witnesses::none();
    if let Some(w) = &cfg.witnesses {
        witnesses.required = w.required;
        for c in &w.list {
            let key =
                Verifier::from_vkey(&c.key).map_err(|e| format!("witness key {:?}: {e}", c.key))?;
            let transport = HttpWitness::new(&c.url, Duration::from_millis(w.timeout_ms))?;
            witnesses.list.push(WitnessSpec {
                key,
                transport: Box::new(transport),
            });
        }
    } else {
        tracing::warn!("no [witnesses] configured: checkpoints are published without cosignatures");
    }
    let seq = Sequencer::open_with_witnesses(seq_cfg, db, storage, signer, validator, witnesses)
        .await
        .map_err(|e| e.to_string())?;
    if let Some(f) = follower_task {
        tokio::spawn(f);
    }
    let mut tokens = HashMap::new();
    for t in &cfg.api.tokens {
        let h: [u8; 32] = hex::decode(&t.sha256)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| format!("bad token sha256 {:?}", t.sha256))?;
        tokens.insert(h, t.principal.clone());
    }
    if tokens.is_empty() {
        tracing::warn!("no [[api.tokens]] configured: nobody can submit entries");
    }
    let app = api::router(
        seq.clone(),
        ApiConfig {
            tokens,
            serve_static: cfg.api.serve_static,
            wait_timeout: Duration::from_millis(cfg.api.wait_timeout_ms),
        },
    );
    let listener = tokio::net::TcpListener::bind(&cfg.api.listen)
        .await
        .map_err(|e| format!("binding {}: {e}", cfg.api.listen))?;
    tracing::info!(origin = %cfg.log.origin, listen = %cfg.api.listen, vkey = %seq.verifier().to_vkey(), "sequencer started");
    let runner = seq.clone();
    tokio::select! {
        e = runner.run() => Err(e.to_string()),
        r = axum::serve(listener, app) => r.map_err(|e| e.to_string()),
        _ = tokio::signal::ctrl_c() => { tracing::info!("shutting down"); Ok(()) }
    }
}

fn keygen(origin: &str, path: &str) -> Result<(), String> {
    if std::path::Path::new(path).exists() {
        return Err(format!(
            "{path} already exists; refusing to overwrite a key"
        ));
    }
    let s = Signer::generate(origin, Algorithm::Ed25519).map_err(|e| e.to_string())?;
    std::fs::write(path, s.to_skey() + "\n").map_err(|e| format!("writing {path}: {e}"))?;
    println!("{}", s.verifier().to_vkey());
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args: Vec<String> = std::env::args().collect();
    let r = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        [_, "keygen", origin, path] => keygen(origin, path),
        [_, "hash-token", token] => {
            println!("{}", hex::encode(api::hash_token(token)));
            Ok(())
        }
        [_, "serve", config] => serve(config).await,
        _ => Err("usage: rl-sequencer keygen <origin> <key-file> | hash-token <token> | serve <config.toml>".into()),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
