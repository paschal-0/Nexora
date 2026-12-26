//! `nexora explorer`: a public block explorer.
//!
//! `GET /` serves a single-page explorer; the page reads the chain through
//! `POST /api/{method}` (a JSON array of parameters in the body), which this
//! service forwards to a node's RPC. Only read methods are forwarded, so the
//! node's RPC can stay private while the explorer faces the internet.

use super::client::RpcClient;
use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;

/// Methods the explorer may call, and how many parameters each takes.
const READ_METHODS: &[(&str, usize)] = &[
    ("nexora_head", 0),
    ("nexora_getBlockByHeight", 1),
    ("nexora_getBlockByHash", 1),
    ("nexora_getTransaction", 1),
    ("nexora_getAccount", 1),
    ("nexora_getValidators", 0),
    ("nexora_getAnchors", 0),
    // First page only: the explorer forwards no paging objects.
    ("nexora_getTransactionsByAddress", 1),
    ("nexora_suggestFee", 0),
];

/// The parameters to forward for `method`, or why the request is refused.
fn check_request(method: &str, params: Value) -> Result<Vec<Value>, String> {
    let Some(&(_, arity)) = READ_METHODS.iter().find(|(m, _)| *m == method) else {
        return Err(format!("{method} is not available here"));
    };
    let params = match params {
        Value::Null => Vec::new(),
        Value::Array(params) => params,
        _ => return Err("parameters must be a JSON array".into()),
    };
    if params.len() != arity {
        return Err(format!("{method} takes {arity} parameter(s)"));
    }
    // Heights are numbers, everything else short strings: keep requests small.
    for param in &params {
        let ok = match param {
            Value::Number(n) => n.is_u64(),
            Value::String(s) => s.len() <= 130,
            _ => false,
        };
        if !ok {
            return Err("bad parameter".into());
        }
    }
    Ok(params)
}

async fn api(
    State(client): State<Arc<RpcClient>>,
    Path(method): Path<String>,
    body: Option<Json<Value>>,
) -> Response {
    let params = body.map(|Json(v)| v).unwrap_or(Value::Null);
    let params = match check_request(&method, params) {
        Ok(params) => params,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };
    match client.call(&method, params).await {
        Ok(result) => Json(json!({ "result": result })).into_response(),
        // Lookups of unknown blocks come back as RPC errors: pass them on as
        // data so the page can say "not found".
        Err(e) => Json(json!({ "error": e })).into_response(),
    }
}

async fn page() -> Response {
    (
        [(header::CACHE_CONTROL, "no-cache")],
        Html(include_str!("explorer.html")),
    )
        .into_response()
}

pub fn router(rpc: &str) -> Result<Router, String> {
    let client = Arc::new(RpcClient::new(rpc)?);
    Ok(Router::new()
        .route("/", get(page))
        .route("/api/{method}", post(api))
        .with_state(client))
}

/// Serve the explorer on `listen` until the process ends.
pub async fn serve(listen: SocketAddr, rpc: &str) -> Result<(), String> {
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(|e| format!("cannot listen on {listen}: {e}"))?;
    serve_on(listener, rpc).await
}

/// Serve the explorer on an already bound listener.
pub async fn serve_on(listener: tokio::net::TcpListener, rpc: &str) -> Result<(), String> {
    let app = router(rpc)?;
    let listen = listener.local_addr().map_err(|e| e.to_string())?;
    log::info!("explorer for {rpc} on http://{listen}");
    axum::serve(listener, app).await.map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_read_methods_with_small_params_pass() {
        assert_eq!(check_request("nexora_head", Value::Null), Ok(vec![]));
        assert_eq!(
            check_request("nexora_getBlockByHeight", json!([5])),
            Ok(vec![json!(5)])
        );
        assert!(check_request("nexora_sendTransaction", json!([{}])).is_err());
        assert!(check_request("nexora_getSnapshotChunk", json!([1, 0])).is_err());
        assert!(check_request("nexora_getBlockByHeight", json!([])).is_err());
        assert!(check_request("nexora_getBlockByHeight", json!([-1])).is_err());
        assert!(check_request("nexora_getAccount", json!(["x".repeat(500)])).is_err());
        assert!(check_request("nexora_getAccount", json!({"a": 1})).is_err());
    }
}
