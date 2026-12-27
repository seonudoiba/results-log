//! The sidecar (`rl-issuer serve`, PRD ISS-2): a local HTTP API so systems in any language can
//! issue documents while the signing key stays in this process.
//!
//! | Method and path | Body / query | Returns |
//! |---|---|---|
//! | `POST /v1/issue` | `{doc_type, claims: {name: value}, outputs?}` | the issued document |
//! | `POST /v1/correct` | `{supersedes, reason, doc_type, claims, outputs?}` | the correction |
//! | `POST /v1/withdraw` | `{supersedes, reason}` | the withdrawal |
//! | `GET /v1/documents?doc_number=` | | this issuer's entries for the number |
//! | `GET /v1/documents/{index}` | `?outputs=png,pdf` | a logged document, with a fresh proof |
//! | `POST /v1/monitor` | | runs the monitor once |
//!
//! `outputs` lists any of `text`, `text_online`, `svg`, `png`, `pdf` (binary ones in base64);
//! the default is `text`. Bind to localhost, and set `serve.token` if other users share the host.

use crate::monitor::Monitor;
use crate::{Action, ClaimsBuilder, IssueError, Issued, Issuer, batch};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use rl_entry::{Kind, Reason};
use rl_storage::HttpStorage;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;

pub struct Sidecar {
    pub issuer: Issuer,
    /// SHA-256 of the bearer token local callers must send, if any.
    pub token_sha256: Option<[u8; 32]>,
    pub monitor: Option<Monitor<HttpStorage>>,
    /// Heading of generated PDFs.
    pub heading: String,
}

struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<IssueError> for ApiError {
    fn from(e: IssueError) -> Self {
        let code = match &e {
            IssueError::Claims(_) => StatusCode::BAD_REQUEST,
            IssueError::Rejected(_) => StatusCode::UNPROCESSABLE_ENTITY,
            IssueError::Pending(_) => StatusCode::ACCEPTED,
            IssueError::BadLogResponse(_) => StatusCode::BAD_GATEWAY,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        ApiError(code, e.to_string())
    }
}

pub fn reason(s: &str) -> Result<Reason, String> {
    Ok(match s {
        "typo" => Reason::Typo,
        "regrade" => Reason::Regrade,
        "withdrawn" => Reason::Withdrawn,
        "fraud" => Reason::Fraud,
        "other" => Reason::Other,
        _ => {
            return Err(format!(
                "reason must be typo, regrade, withdrawn, fraud or other, not {s:?}"
            ));
        }
    })
}

fn kind_name(k: Kind) -> &'static str {
    match k {
        Kind::Document => "document",
        Kind::Correction => "correction",
        Kind::Revocation => "withdrawal",
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueBody {
    doc_type: u64,
    claims: BTreeMap<String, Value>,
    #[serde(default)]
    outputs: Vec<String>,
    #[serde(default)]
    supersedes: Option<u64>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WithdrawBody {
    supersedes: u64,
    reason: String,
}

fn check_auth(s: &Sidecar, h: &HeaderMap) -> Result<(), ApiError> {
    let Some(want) = s.token_sha256 else {
        return Ok(());
    };
    let got = h
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|t| rl_sequencer::api::hash_token(t.trim()));
    if got == Some(want) {
        Ok(())
    } else {
        Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "missing or wrong token".into(),
        ))
    }
}

fn builder(
    s: &Sidecar,
    doc_type: u64,
    claims: &BTreeMap<String, Value>,
) -> Result<ClaimsBuilder, ApiError> {
    let mut b = s.issuer.claims(doc_type)?;
    for (k, v) in claims {
        let text = match v {
            Value::String(t) => t.clone(),
            Value::Number(n) => n.to_string(),
            _ => {
                return Err(ApiError(
                    StatusCode::BAD_REQUEST,
                    format!("claim {k}: give a string or number"),
                ));
            }
        };
        b.set(k, &text)?;
    }
    Ok(b)
}

fn describe(issued: &Issued, outputs: &[String], pdf: Option<&[u8]>) -> Result<Value, ApiError> {
    let b = &issued.entry.body;
    let mut v = json!({
        "index": issued.index,
        "leaf_hash": hex::encode(issued.leaf_hash),
        "kind": kind_name(b.kind),
        "doc_type": b.doc_type,
        "issued_at": b.issued_at,
        "supersedes": b.supersedes,
        "tree_size": issued.bundle.tree_size,
    });
    let outs: Vec<&str> = if outputs.is_empty() {
        vec!["text"]
    } else {
        outputs.iter().map(String::as_str).collect()
    };
    for o in outs {
        let val = match o {
            "text" => json!(issued.text(true)?),
            "text_online" => json!(issued.text(false)?),
            "svg" => json!(issued.svg(true, 45.0)?),
            "png" => json!(B64.encode(issued.png(true, 1200)?)),
            "pdf" => match pdf {
                Some(p) => json!(B64.encode(p)),
                None => {
                    return Err(ApiError(
                        StatusCode::BAD_REQUEST,
                        "pdf output is only available when issuing".into(),
                    ));
                }
            },
            _ => {
                return Err(ApiError(
                    StatusCode::BAD_REQUEST,
                    format!("unknown output {o:?}"),
                ));
            }
        };
        v[o] = val;
    }
    Ok(v)
}

async fn issue_common(s: &Sidecar, b: IssueBody, action: Action) -> Result<Value, ApiError> {
    let claims = builder(s, b.doc_type, &b.claims)?;
    if b.outputs.iter().any(|o| o == "pdf") {
        let (issued, pdf) = batch::issue_pdf(&s.issuer, &s.heading, claims, action).await?;
        describe(&issued, &b.outputs, Some(&pdf))
    } else {
        let issued = s.issuer.issue(claims, action).await?;
        describe(&issued, &b.outputs, None)
    }
}

async fn issue(
    State(s): State<Arc<Sidecar>>,
    h: HeaderMap,
    Json(b): Json<IssueBody>,
) -> Result<Json<Value>, ApiError> {
    check_auth(&s, &h)?;
    if b.supersedes.is_some() || b.reason.is_some() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "use /v1/correct to supersede a document".into(),
        ));
    }
    Ok(Json(issue_common(&s, b, Action::Issue).await?))
}

async fn correct(
    State(s): State<Arc<Sidecar>>,
    h: HeaderMap,
    Json(b): Json<IssueBody>,
) -> Result<Json<Value>, ApiError> {
    check_auth(&s, &h)?;
    let bad = |m: &str| ApiError(StatusCode::BAD_REQUEST, m.into());
    let supersedes = b.supersedes.ok_or_else(|| bad("supersedes is required"))?;
    let reason = reason(
        b.reason
            .as_deref()
            .ok_or_else(|| bad("reason is required"))?,
    )
    .map_err(|e| bad(&e))?;
    Ok(Json(
        issue_common(&s, b, Action::Correct { supersedes, reason }).await?,
    ))
}

async fn withdraw(
    State(s): State<Arc<Sidecar>>,
    h: HeaderMap,
    Json(b): Json<WithdrawBody>,
) -> Result<Json<Value>, ApiError> {
    check_auth(&s, &h)?;
    let r = reason(&b.reason).map_err(|e| ApiError(StatusCode::BAD_REQUEST, e))?;
    let issued = s.issuer.withdraw(b.supersedes, r).await?;
    Ok(Json(describe(&issued, &["text_online".into()], None)?))
}

#[derive(Deserialize)]
struct LookupQuery {
    doc_number: String,
}

async fn documents(
    State(s): State<Arc<Sidecar>>,
    h: HeaderMap,
    Query(q): Query<LookupQuery>,
) -> Result<Json<Value>, ApiError> {
    check_auth(&s, &h)?;
    let found = s.issuer.lookup(&q.doc_number).await?;
    let list: Vec<Value> = found
        .into_iter()
        .map(|(i, e, rec)| {
            json!({
                "index": i,
                "kind": kind_name(e.body.kind),
                "doc_type": e.body.doc_type,
                "issued_at": e.body.issued_at,
                "supersedes": e.body.supersedes,
                "in_ledger": rec.is_some(),
            })
        })
        .collect();
    Ok(Json(json!({ "doc_number": q.doc_number, "entries": list })))
}

#[derive(Deserialize)]
struct OutputsQuery {
    #[serde(default)]
    outputs: Option<String>,
}

async fn document(
    State(s): State<Arc<Sidecar>>,
    h: HeaderMap,
    Path(index): Path<u64>,
    Query(q): Query<OutputsQuery>,
) -> Result<Json<Value>, ApiError> {
    check_auth(&s, &h)?;
    let issued = s.issuer.reprint(index).await?;
    let outs: Vec<String> = q
        .outputs
        .map(|o| o.split(',').map(|x| x.trim().to_string()).collect())
        .unwrap_or_default();
    Ok(Json(describe(&issued, &outs, None)?))
}

async fn monitor(State(s): State<Arc<Sidecar>>, h: HeaderMap) -> Result<Json<Value>, ApiError> {
    check_auth(&s, &h)?;
    let Some(m) = &s.monitor else {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            "set log.public in issuer.toml to enable the monitor".into(),
        ));
    };
    let run = s
        .issuer
        .run_monitor(m)
        .await
        .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e.to_string()))?;
    Ok(Json(json!({
        "from": run.from,
        "to": run.to,
        "own_entries": run.own,
        "alarms": run.alarms.iter().map(|a| json!({"index": a.index, "what": a.what})).collect::<Vec<_>>(),
    })))
}

pub fn router(s: Arc<Sidecar>) -> Router {
    Router::new()
        .route("/v1/issue", post(issue))
        .route("/v1/correct", post(correct))
        .route("/v1/withdraw", post(withdraw))
        .route("/v1/documents", get(documents))
        .route("/v1/documents/{index}", get(document))
        .route("/v1/monitor", post(monitor))
        .route("/healthz", get(|| async { "ok" }))
        .with_state(s)
}
