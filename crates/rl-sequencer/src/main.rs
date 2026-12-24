//! `rl-sequencer`: run the log.
//!
//! ```text
//! rl-sequencer keygen <origin> <key-file>   generate a log signing key (prints the public key)
//! rl-sequencer hash-token <token>           print the SHA-256 to put in api.token_sha256
//! rl-sequencer serve <config.toml>          run the sequencer and API
//! ```

use rl_note::{Algorithm, Signer};
use rl_sequencer::api::{self, ApiConfig};
use rl_sequencer::config::Config;
use rl_sequencer::db::Db;
use rl_sequencer::{AcceptAll, Sequencer, SequencerConfig};
use rl_storage::{CachePolicy, FsStorage, Storage};
use std::collections::HashSet;
use std::process::ExitCode;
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
    let seq = Sequencer::open(seq_cfg, db, storage, signer, Box::new(AcceptAll))
        .await
        .map_err(|e| e.to_string())?;
    let mut token_hashes = HashSet::new();
    for t in &cfg.api.token_sha256 {
        let h: [u8; 32] = hex::decode(t)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| format!("bad token_sha256 {t:?}"))?;
        token_hashes.insert(h);
    }
    if token_hashes.is_empty() {
        tracing::warn!("no api.token_sha256 configured: nobody can submit entries");
    }
    let app = api::router(
        seq.clone(),
        ApiConfig {
            token_hashes,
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
