//! Issuer API (authenticated) and public dynamic API (technical documentation §17).

use crate::sequencer::{Error, Published, Sequencer, Submitted};
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use rl_merkle::{Hash, leaf_hash};
use rl_storage::Storage;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

pub struct ApiConfig {
    /// SHA-256 hashes of accepted bearer tokens.
    /// SHA-256 of each accepted bearer token, mapped to the principal it authenticates
    /// (for a document log: the issuer id in hex).
    pub tokens: HashMap<[u8; 32], String>,
    /// Also serve the log's static files (for development; production uses a CDN).
    pub serve_static: bool,
    /// How long `wait=true` submissions wait for a checkpoint.
    pub wait_timeout: Duration,
}

struct AppState<S> {
    seq: Sequencer<S>,
    cfg: ApiConfig,
}

pub fn router<S: Storage>(seq: Sequencer<S>, cfg: ApiConfig) -> Router {
    let serve_static = cfg.serve_static;
    let state = Arc::new(AppState { seq, cfg });
    let mut r = Router::new()
        .route("/v1/add-entry", post(add_entry::<S>))
        .route("/v1/lookup", get(lookup::<S>))
        .route("/v1/proof", get(proof::<S>))
        .route("/v1/entries", get(entries::<S>))
        .route("/v1/consistency", get(consistency::<S>))
        .route("/v1/supersessions/{index}", get(supersessions::<S>))
        .route("/healthz", get(|| async { "ok" }));
    if serve_static {
        r = r
            .route("/checkpoint", get(static_checkpoint::<S>))
            .route("/tile/{*rest}", get(static_tile::<S>));
    }
    r.with_state(state)
}

/// SHA-256 of a bearer token, as stored in configuration.
pub fn hash_token(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

impl From<Error> for ApiError {
    fn from(e: Error) -> Self {
        let code = match &e {
            Error::Rejected(_) => StatusCode::BAD_REQUEST,
            Error::Proof(_) => StatusCode::BAD_REQUEST,
            Error::Shutdown => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        if code == StatusCode::INTERNAL_SERVER_ERROR {
            tracing::error!(error = %e, "request failed");
            return ApiError(code, "internal error".into());
        }
        ApiError(code, e.to_string())
    }
}

fn authorize<S>(st: &AppState<S>, headers: &HeaderMap) -> Result<String, ApiError> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(|| ApiError(StatusCode::UNAUTHORIZED, "missing bearer token".into()))?;
    st.cfg
        .tokens
        .get(&hash_token(token))
        .cloned()
        .ok_or_else(|| ApiError(StatusCode::UNAUTHORIZED, "unknown token".into()))
}

fn b64_hashes(hs: &[Hash]) -> Vec<String> {
    hs.iter().map(|h| B64.encode(h)).collect()
}

#[derive(Deserialize)]
struct AddParams {
    #[serde(default = "yes")]
    wait: bool,
}

fn yes() -> bool {
    true
}

#[derive(Serialize)]
pub struct AddResponse {
    pub index: u64,
    pub leaf_hash: String,
    pub tree_size: u64,
    pub inclusion_proof: Vec<String>,
    pub checkpoint: String,
}

async fn add_entry<S: Storage>(
    State(st): State<Arc<AppState<S>>>,
    headers: HeaderMap,
    Query(p): Query<AddParams>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let principal = authorize(&st, &headers)?;
    let (outcome, lh) = st.seq.submit(&body, &principal)?;
    if !p.wait && outcome == Submitted::Pending {
        return Ok((
            StatusCode::ACCEPTED,
            Json(serde_json::json!({ "leaf_hash": hex::encode(lh) })),
        )
            .into_response());
    }
    let (index, published) = tokio::time::timeout(st.cfg.wait_timeout, st.seq.wait_published(&lh))
        .await
        .map_err(|_| {
            ApiError(
                StatusCode::ACCEPTED,
                format!("still pending; look up leaf_hash {}", hex::encode(lh)),
            )
        })??;
    Ok(Json(proof_bundle(&st.seq, index, &lh, published).await?).into_response())
}

async fn proof_bundle<S: Storage>(
    seq: &Sequencer<S>,
    index: u64,
    lh: &Hash,
    p: Published,
) -> Result<AddResponse, ApiError> {
    let proof = seq.inclusion_proof(index, p.size).await?;
    // Never hand out a proof we have not checked.
    rl_merkle::verify_inclusion(lh, index, p.size, &proof, &p.root).map_err(|e| {
        ApiError::from(Error::Fatal(format!(
            "self-check of inclusion proof failed: {e}"
        )))
    })?;
    Ok(AddResponse {
        index,
        leaf_hash: hex::encode(lh),
        tree_size: p.size,
        inclusion_proof: b64_hashes(&proof),
        checkpoint: p.checkpoint,
    })
}

#[derive(Deserialize)]
struct EntriesParams {
    doc_ref: String,
}

/// The caller's own entries with this document reference (issuer id from the token's
/// principal, so an issuer only ever sees its own).
async fn entries<S: Storage>(
    State(st): State<Arc<AppState<S>>>,
    headers: HeaderMap,
    Query(q): Query<EntriesParams>,
) -> Result<Response, ApiError> {
    let principal = authorize(&st, &headers)?;
    let bad = |m: &str| ApiError(StatusCode::BAD_REQUEST, m.into());
    let issuer = hex::decode(&principal).map_err(|_| bad("this token is not an issuer's"))?;
    let doc_ref = hex::decode(&q.doc_ref)
        .ok()
        .filter(|d| d.len() == 16)
        .ok_or_else(|| bad("doc_ref must be 32 hex digits"))?;
    let found = st.seq.find(&[issuer, doc_ref].concat()).await?;
    let list: Vec<_> = found
        .into_iter()
        .map(|(i, e)| serde_json::json!({ "index": i, "entry": B64.encode(e) }))
        .collect();
    Ok(Json(serde_json::json!({ "entries": list })).into_response())
}

#[derive(Deserialize)]
struct LookupParams {
    leaf_hash: String,
}

async fn lookup<S: Storage>(
    State(st): State<Arc<AppState<S>>>,
    headers: HeaderMap,
    Query(q): Query<LookupParams>,
) -> Result<Response, ApiError> {
    authorize(&st, &headers)?;
    let lh: Hash = hex::decode(&q.leaf_hash)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| {
            ApiError(
                StatusCode::BAD_REQUEST,
                "leaf_hash must be 64 hex digits".into(),
            )
        })?;
    let p = st.seq.latest();
    match st.seq.lookup(&lh)? {
        Some(i) if i < p.size => Ok(Json(proof_bundle(&st.seq, i, &lh, p).await?).into_response()),
        Some(_) => Err(ApiError(
            StatusCode::ACCEPTED,
            "integrated; checkpoint not yet published".into(),
        )),
        None => match st.seq.rejected_reason(&lh)? {
            Some(r) => Err(ApiError(
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("entry rejected: {r}"),
            )),
            None => Err(ApiError(StatusCode::NOT_FOUND, "not in the log".into())),
        },
    }
}

#[derive(Deserialize)]
struct ProofParams {
    index: u64,
    size: u64,
}

async fn proof<S: Storage>(
    State(st): State<Arc<AppState<S>>>,
    Query(q): Query<ProofParams>,
) -> Result<Response, ApiError> {
    let proof = st.seq.inclusion_proof(q.index, q.size).await?;
    Ok(Json(serde_json::json!({ "index": q.index, "tree_size": q.size, "inclusion_proof": b64_hashes(&proof) }))
        .into_response())
}

/// The longest supersession chain returned (a document corrected this many times is absurd).
const MAX_CHAIN: usize = 64;

#[derive(Deserialize)]
struct SupersessionParams {
    /// The tree size of the verifier's checkpoint, for a consistency proof to the latest.
    from: Option<u64>,
}

/// Public: what a verifier needs to check a document online (technical documentation §13,
/// §15 step 10, §17.3). For the latest checkpoint: the entry's inclusion proof, a consistency
/// proof from `from`, and the chain of entries superseding it, each with its inclusion proof.
/// Verifiers check all of it (`rl_verify::verify_online`).
async fn supersessions<S: Storage>(
    State(st): State<Arc<AppState<S>>>,
    Path(index): Path<u64>,
    Query(q): Query<SupersessionParams>,
) -> Result<Response, ApiError> {
    let p = st.seq.latest();
    if index >= p.size {
        return Err(ApiError(StatusCode::NOT_FOUND, "not in the log".into()));
    }
    let from = q.from.unwrap_or(0);
    if from > p.size {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            format!("from = {from} is beyond the published tree ({})", p.size),
        ));
    }
    let consistency = if from == 0 || from == p.size {
        Vec::new()
    } else {
        st.seq.consistency_proof(from, p.size).await?
    };
    let inclusion = st.seq.inclusion_proof(index, p.size).await?;
    let mut chain = Vec::new();
    let mut cur = index;
    while chain.len() < MAX_CHAIN {
        let found = st
            .seq
            .find(&crate::validators::supersession_key(cur))
            .await?;
        let Some((i, e)) = found.into_iter().find(|(i, _)| *i < p.size) else {
            break;
        };
        let proof = st.seq.inclusion_proof(i, p.size).await?;
        chain.push(serde_json::json!({
            "index": i,
            "entry": B64.encode(&e),
            "inclusion_proof": b64_hashes(&proof),
        }));
        cur = i;
    }
    let body = serde_json::json!({
        "index": index,
        "tree_size": p.size,
        "checkpoint": p.checkpoint,
        "inclusion_proof": b64_hashes(&inclusion),
        "consistency_proof": b64_hashes(&consistency),
        "supersessions": chain,
    });
    Ok((
        [
            (header::CACHE_CONTROL, "public, max-age=10"),
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
        ],
        Json(body),
    )
        .into_response())
}

#[derive(Deserialize)]
struct ConsistencyParams {
    from: u64,
    to: u64,
}

async fn consistency<S: Storage>(
    State(st): State<Arc<AppState<S>>>,
    Query(q): Query<ConsistencyParams>,
) -> Result<Response, ApiError> {
    let proof = st.seq.consistency_proof(q.from, q.to).await?;
    Ok(Json(
        serde_json::json!({ "from": q.from, "to": q.to, "consistency_proof": b64_hashes(&proof) }),
    )
    .into_response())
}

async fn serve_file<S: Storage>(st: &AppState<S>, path: &str) -> Result<Response, ApiError> {
    let data = st
        .seq
        .storage()
        .get(path)
        .await
        .map_err(|_| ApiError(StatusCode::NOT_FOUND, "not found".into()))?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "not found".into()))?;
    let full = rl_tiles::Tile::parse_path(path).is_ok_and(|(t, _)| t.is_full());
    let cache = if full {
        rl_storage::CachePolicy::Immutable
    } else {
        rl_storage::CachePolicy::Short
    };
    let ctype = if path == "checkpoint" {
        "text/plain; charset=utf-8"
    } else {
        "application/octet-stream"
    };
    Ok((
        [
            (header::CACHE_CONTROL, cache.header()),
            (header::CONTENT_TYPE, ctype),
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
        ],
        data,
    )
        .into_response())
}

async fn static_checkpoint<S: Storage>(
    State(st): State<Arc<AppState<S>>>,
) -> Result<Response, ApiError> {
    serve_file(&st, "checkpoint").await
}

async fn static_tile<S: Storage>(
    State(st): State<Arc<AppState<S>>>,
    Path(rest): Path<String>,
) -> Result<Response, ApiError> {
    let path = format!("tile/{rest}");
    rl_tiles::Tile::parse_path(&path)
        .map_err(|_| ApiError(StatusCode::NOT_FOUND, "not found".into()))?;
    serve_file(&st, &path).await
}

/// Leaf hash of an entry, hex-encoded (for clients and logs).
pub fn leaf_hash_hex(entry: &[u8]) -> String {
    hex::encode(leaf_hash(entry))
}
