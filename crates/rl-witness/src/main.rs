//! `rl-witness`: cosign checkpoints of the logs it is configured to witness.
//!
//! ```text
//! rl-witness keygen <name> <key-file>   generate a cosignature key (prints the verifier key)
//! rl-witness serve <config.toml>        run the witness
//! ```

use rl_note::{Algorithm, Signer, Verifier};
use rl_witness::config::Config;
use rl_witness::{Witness, WitnessDb, router, system_clock};
use std::process::ExitCode;
use std::sync::Arc;

fn keygen(name: &str, path: &str) -> Result<(), String> {
    if std::path::Path::new(path).exists() {
        return Err(format!(
            "{path} already exists; refusing to overwrite a key"
        ));
    }
    let s = Signer::generate(name, Algorithm::Cosignature).map_err(|e| e.to_string())?;
    std::fs::write(path, s.to_skey() + "\n").map_err(|e| format!("writing {path}: {e}"))?;
    println!("{}", s.verifier().to_vkey());
    Ok(())
}

async fn serve(config_path: &str) -> Result<(), String> {
    let text =
        std::fs::read_to_string(config_path).map_err(|e| format!("reading {config_path}: {e}"))?;
    let cfg = Config::parse(&text)?;
    let key_path = cfg
        .signing_key
        .strip_prefix("file:")
        .ok_or("signing_key must be file:<path>")?;
    let skey = std::fs::read_to_string(key_path).map_err(|e| format!("reading {key_path}: {e}"))?;
    let signer = Signer::from_skey(skey.trim()).map_err(|e| e.to_string())?;
    let logs = cfg
        .logs
        .iter()
        .map(|l| Verifier::from_vkey(&l.key).map_err(|e| format!("log key {:?}: {e}", l.key)))
        .collect::<Result<Vec<_>, _>>()?;
    if logs.is_empty() {
        tracing::warn!("no [[log]] configured: every request will get 404");
    }
    let db = WitnessDb::open(&cfg.db).map_err(|e| {
        format!(
            "opening {} (another witness running?): {e}",
            cfg.db.display()
        )
    })?;
    let w = Arc::new(Witness::new(signer, logs, db, system_clock())?);
    let listener = tokio::net::TcpListener::bind(&cfg.listen)
        .await
        .map_err(|e| format!("binding {}: {e}", cfg.listen))?;
    tracing::info!(name = %w.name(), vkey = %w.verifier().to_vkey(), listen = %cfg.listen, "witness started");
    tokio::select! {
        r = axum::serve(listener, router(w)) => r.map_err(|e| e.to_string()),
        _ = tokio::signal::ctrl_c() => Ok(()),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args: Vec<String> = std::env::args().collect();
    let r = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [_, "keygen", name, path] => keygen(name, path),
        [_, "serve", config] => serve(config).await,
        _ => Err("usage: rl-witness keygen <name> <key-file> | serve <config.toml>".into()),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
