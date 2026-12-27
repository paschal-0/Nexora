//! `nexora explorer`: a public block explorer.
//!
//! `GET /` serves a single-page explorer; the page reads the chain through
//! `POST /api/{method}` (a JSON array of parameters in the body), which this
//! service forwards to a node's RPC. Only read methods are forwarded, so the
//! node's RPC can stay private while the explorer faces the internet.
//!
//! The explorer reaches the node from its own address (usually loopback,
//! which the node's RPC limits exempt), so it limits its own clients:
//! [`ExplorerLimits::calls_per_second`] per client IP. Behind a reverse
//! proxy, set `trust_proxy` so the client IP is read from
//! `X-Forwarded-For`.

use super::client::RpcClient;
use super::faucet::client_ip;
use super::rpc_limits::RateLimiter;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

/// How hard the explorer may be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExplorerLimits {
    /// API calls per second per client IP (bursts of twice that); 0
    /// disables. Loopback clients are exempt.
    pub calls_per_second: u32,
    /// Read the client IP from `X-Forwarded-For` (behind a reverse proxy).
    pub trust_proxy: bool,
}

impl Default for ExplorerLimits {
    fn default() -> Self {
        ExplorerLimits {
            calls_per_second: 20,
            trust_proxy: false,
        }
    }
}

struct Explorer {
    client: RpcClient,
    limiter: RateLimiter,
    trust_proxy: bool,
}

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
    State(explorer): State<Arc<Explorer>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(method): Path<String>,
    body: Option<Json<Value>>,
) -> Response {
    let ip = client_ip(&headers, peer, explorer.trust_proxy);
    if !explorer.limiter.take(ip, 1, Instant::now()) {
        let error = json!({ "error": "too many requests; slow down" });
        return (StatusCode::TOO_MANY_REQUESTS, Json(error)).into_response();
    }
    let client = &explorer.client;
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

pub fn router(rpc: &str, limits: ExplorerLimits) -> Result<Router, String> {
    let explorer = Arc::new(Explorer {
        client: RpcClient::new(rpc)?,
        limiter: RateLimiter::new(limits.calls_per_second, true),
        trust_proxy: limits.trust_proxy,
    });
    Ok(Router::new()
        .route("/", get(page))
        .route("/api/{method}", post(api))
        .with_state(explorer))
}

/// Serve the explorer on `listen` until the process ends.
pub async fn serve(listen: SocketAddr, rpc: &str, limits: ExplorerLimits) -> Result<(), String> {
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(|e| format!("cannot listen on {listen}: {e}"))?;
    serve_on(listener, rpc, limits).await
}

/// Serve the explorer on an already bound listener.
pub async fn serve_on(
    listener: tokio::net::TcpListener,
    rpc: &str,
    limits: ExplorerLimits,
) -> Result<(), String> {
    let app = router(rpc, limits)?;
    let listen = listener.local_addr().map_err(|e| e.to_string())?;
    log::info!("explorer for {rpc} on http://{listen}");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_client_past_its_rate_is_turned_away() {
        use axum::body::Body;
        use tower::ServiceExt;

        let limits = ExplorerLimits {
            calls_per_second: 1,
            trust_proxy: false,
        };
        // A method the explorer refuses: an allowed call is answered at
        // once (400), so the test does not depend on a node or on timing.
        let app = router("http://127.0.0.1:9", limits).unwrap();
        let call = |from: [u8; 4]| {
            let mut request = axum::http::Request::post("/api/nexora_sendTransaction")
                .body(Body::empty())
                .unwrap();
            request
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::from((from, 40_000))));
            app.clone().oneshot(request)
        };
        let client = [203, 0, 113, 7];
        for _ in 0..2 {
            assert_eq!(
                call(client).await.unwrap().status(),
                StatusCode::BAD_REQUEST
            );
        }
        assert_eq!(
            call(client).await.unwrap().status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        // Others are not affected.
        assert_eq!(
            call([203, 0, 113, 8]).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );
    }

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
