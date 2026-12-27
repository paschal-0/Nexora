//! `nexora faucet`: a web page that hands out testnet NXR.
//!
//! `GET /` serves a form; `POST /api/claim` with `{"address": "0x…"}` sends
//! `amount` from the faucet account and returns the transaction hash. Each
//! address, and each client IP, may claim once per `cooldown`; at most
//! `max_per_hour` claims go out in total, so a drained-by-bots faucet refills
//! by itself. Behind a reverse proxy, pass `trust_proxy` so the client IP is
//! read from `X-Forwarded-For`.
//!
//! Claims are sent one at a time with locally tracked nonces, so concurrent
//! claims never collide on a nonce while earlier ones are still pending.

use super::client::RpcClient;
use super::format::{format_nxr, parse_address};
use crate::crypto::{Address, PrivateKey};
use crate::types::cluster::ClusterId;
use crate::types::transaction::TransactionBuilder;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

pub struct FaucetConfig {
    pub key: PrivateKey,
    pub rpc: String,
    /// Base units per claim.
    pub amount: u128,
    pub cooldown: Duration,
    pub max_per_hour: usize,
    pub cluster: ClusterId,
    pub trust_proxy: bool,
}

struct Limits {
    by_address: HashMap<Address, Instant>,
    by_ip: HashMap<IpAddr, Instant>,
    recent: Vec<Instant>,
    /// The nonce after the last transaction we sent.
    next_nonce: u64,
}

struct Faucet {
    config: FaucetConfig,
    client: RpcClient,
    address: Address,
    limits: Mutex<Limits>,
}

#[derive(Deserialize)]
struct ClaimRequest {
    address: String,
}

#[derive(Serialize)]
struct ClaimResponse {
    tx_hash: String,
    amount: String,
}

#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

fn error(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ErrorResponse { error: msg.into() })).into_response()
}

/// The client's address: the peer, or with `trust_proxy` the first
/// `X-Forwarded-For` entry a reverse proxy set.
pub(crate) fn client_ip(headers: &HeaderMap, peer: SocketAddr, trust_proxy: bool) -> IpAddr {
    if trust_proxy {
        let forwarded = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .and_then(|ip| ip.trim().parse().ok());
        if let Some(ip) = forwarded {
            return ip;
        }
    }
    peer.ip()
}

impl Faucet {
    async fn claim(&self, to: Address, ip: IpAddr) -> Result<String, Response> {
        let mut limits = self.limits.lock().await;
        let now = Instant::now();
        let cooldown = self.config.cooldown;
        limits
            .by_address
            .retain(|_, t| now.duration_since(*t) < cooldown);
        limits
            .by_ip
            .retain(|_, t| now.duration_since(*t) < cooldown);
        limits
            .recent
            .retain(|t| now.duration_since(*t) < Duration::from_secs(3600));
        if to == self.address {
            return Err(error(StatusCode::BAD_REQUEST, "that is the faucet itself"));
        }
        if limits.by_address.contains_key(&to) || limits.by_ip.contains_key(&ip) {
            return Err(error(
                StatusCode::TOO_MANY_REQUESTS,
                format!(
                    "one claim per address and per IP every {} hours",
                    cooldown.as_secs().div_ceil(3600)
                ),
            ));
        }
        if limits.recent.len() >= self.config.max_per_hour {
            return Err(error(
                StatusCode::TOO_MANY_REQUESTS,
                "the faucet is busy; try again within the hour",
            ));
        }

        let head = self
            .client
            .head()
            .await
            .map_err(|e| error(StatusCode::BAD_GATEWAY, e))?;
        let account_nonce = self
            .client
            .next_nonce(&self.address)
            .await
            .map_err(|e| error(StatusCode::BAD_GATEWAY, e))?;
        let nonce = limits.next_nonce.max(account_nonce);
        let gas_price = self.client.gas_price(&head).await;
        let tx = TransactionBuilder::new(nonce, self.config.cluster)
            .chain_id(head.chain_id)
            .to(to)
            .value(self.config.amount)
            .gas_price(gas_price)
            .sign(&self.config.key);
        let hash = self.client.send(&tx).await.map_err(|e| {
            log::warn!("faucet claim for {to} failed: {e}");
            error(
                StatusCode::BAD_GATEWAY,
                "the node refused the transfer; try later",
            )
        })?;
        limits.next_nonce = nonce + 1;
        limits.by_address.insert(to, now);
        limits.by_ip.insert(ip, now);
        limits.recent.push(now);
        log::info!(
            "faucet sent {} to {to}: {hash}",
            format_nxr(self.config.amount)
        );
        Ok(hash)
    }
}

async fn claim(
    State(faucet): State<Arc<Faucet>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<ClaimRequest>,
) -> Response {
    let Ok(to) = parse_address(&request.address) else {
        return error(
            StatusCode::BAD_REQUEST,
            "not an address (0x + 40 hex digits)",
        );
    };
    let ip = client_ip(&headers, peer, faucet.config.trust_proxy);
    match faucet.claim(to, ip).await {
        Ok(tx_hash) => Json(ClaimResponse {
            tx_hash,
            amount: format_nxr(faucet.config.amount),
        })
        .into_response(),
        Err(response) => response,
    }
}

async fn page(State(faucet): State<Arc<Faucet>>) -> Html<String> {
    Html(
        include_str!("faucet.html")
            .replace("{{AMOUNT}}", &format_nxr(faucet.config.amount))
            .replace(
                "{{COOLDOWN}}",
                &faucet.config.cooldown.as_secs().div_ceil(3600).to_string(),
            ),
    )
}

pub fn router(config: FaucetConfig) -> Result<Router, String> {
    let client = RpcClient::new(&config.rpc)?;
    let address = Address::from_public_key(&config.key.public_key());
    let faucet = Arc::new(Faucet {
        config,
        client,
        address,
        limits: Mutex::new(Limits {
            by_address: HashMap::new(),
            by_ip: HashMap::new(),
            recent: Vec::new(),
            next_nonce: 0,
        }),
    });
    Ok(Router::new()
        .route("/", get(page))
        .route("/api/claim", post(claim))
        .with_state(faucet))
}

/// Serve the faucet on `listen` until the process ends.
pub async fn serve(listen: SocketAddr, config: FaucetConfig) -> Result<(), String> {
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(|e| format!("cannot listen on {listen}: {e}"))?;
    serve_on(listener, config).await
}

/// Serve the faucet on an already bound listener.
pub async fn serve_on(
    listener: tokio::net::TcpListener,
    config: FaucetConfig,
) -> Result<(), String> {
    let address = Address::from_public_key(&config.key.public_key());
    let app = router(config)?;
    let listen = listener.local_addr().map_err(|e| e.to_string())?;
    log::info!("faucet {address} on http://{listen}");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .map_err(|e| e.to_string())
}
