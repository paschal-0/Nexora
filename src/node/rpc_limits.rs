//! Limits for a JSON-RPC endpoint that faces the internet.
//!
//! - Open TCP connections, in total and per client IP, so idle keep-alive
//!   and WebSocket connections cannot starve everyone else.
//! - Calls per second per client IP (a token bucket with a burst of twice
//!   the rate), counted per call: every entry of a batch and every
//!   WebSocket message.
//! - Request body size, batch length and subscriptions per connection,
//!   enforced by the server itself.
//!
//! Loopback clients (a faucet or explorer on the same host) are exempt from
//! the per-IP limits. Behind a reverse proxy every request comes from the
//! proxy's address, so rate-limit at the proxy and pass `--rpc-rate-limit 0`.

use jsonrpsee::server::middleware::rpc::{
    Batch, MethodResponse, Notification, Request, RpcServiceT,
};
use jsonrpsee::types::{ErrorObject, Extensions, Id};
use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// JSON-RPC error code for a refused call (as other chains use it).
pub const LIMIT_EXCEEDED: i32 = -32005;

/// What an RPC endpoint allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpcLimits {
    /// Open TCP connections in total.
    pub max_connections: u32,
    /// Open TCP connections per client IP.
    pub max_connections_per_ip: u32,
    /// Calls per second per client IP; 0 turns the limit off.
    pub calls_per_second: u32,
    /// Largest request body, in bytes.
    pub max_request_bytes: u32,
    /// Most calls in one batch.
    pub max_batch: u32,
    /// Most subscriptions on one WebSocket connection.
    pub max_subscriptions: u32,
    /// Whether loopback clients skip the per-IP limits.
    pub exempt_loopback: bool,
}

impl Default for RpcLimits {
    fn default() -> Self {
        RpcLimits {
            max_connections: 100,
            max_connections_per_ip: 16,
            calls_per_second: 50,
            max_request_bytes: 1024 * 1024,
            max_batch: 32,
            max_subscriptions: 32,
            exempt_loopback: true,
        }
    }
}

/// The client address of a request, put in its extensions by the accept
/// loop so the rate limiter can see it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientIp(pub IpAddr);

/// Whether per-client limits apply to `ip`.
fn is_limited(ip: IpAddr, exempt_loopback: bool) -> bool {
    !(exempt_loopback && ip.is_loopback())
}

/// Token buckets per client IP.
pub struct RateLimiter {
    per_second: u32,
    exempt_loopback: bool,
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
}

struct Bucket {
    tokens: f64,
    at: Instant,
}

/// Buckets kept before idle ones are dropped.
const MAX_BUCKETS: usize = 10_000;

impl RateLimiter {
    pub fn new(per_second: u32, exempt_loopback: bool) -> Self {
        RateLimiter {
            per_second,
            exempt_loopback,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn capacity(&self) -> f64 {
        f64::from(self.per_second) * 2.0
    }

    /// Spend `calls` tokens of `ip`'s bucket, if it holds that many.
    pub fn take(&self, ip: IpAddr, calls: u32, now: Instant) -> bool {
        if self.per_second == 0 || !is_limited(ip, self.exempt_loopback) {
            return true;
        }
        let capacity = self.capacity();
        let rate = f64::from(self.per_second);
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if buckets.len() >= MAX_BUCKETS && !buckets.contains_key(&ip) {
            // A full bucket is the same as none: drop those.
            buckets
                .retain(|_, b| b.tokens + now.duration_since(b.at).as_secs_f64() * rate < capacity);
        }
        let bucket = buckets.entry(ip).or_insert(Bucket {
            tokens: capacity,
            at: now,
        });
        let elapsed = now.saturating_duration_since(bucket.at).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * rate).min(capacity);
        bucket.at = now;
        let cost = f64::from(calls);
        if bucket.tokens >= cost {
            bucket.tokens -= cost;
            true
        } else {
            false
        }
    }
}

/// Open TCP connections, in total and per client IP.
pub struct ConnectionCounter {
    max_total: u32,
    max_per_ip: u32,
    exempt_loopback: bool,
    open: Mutex<(u32, HashMap<IpAddr, u32>)>,
}

impl ConnectionCounter {
    pub fn new(max_total: u32, max_per_ip: u32, exempt_loopback: bool) -> Self {
        ConnectionCounter {
            max_total,
            max_per_ip,
            exempt_loopback,
            open: Mutex::new((0, HashMap::new())),
        }
    }

    /// Admit a connection from `ip`, or refuse it. A permit is released
    /// when it is dropped.
    pub fn admit(self: &Arc<Self>, ip: IpAddr) -> Option<ConnectionPermit> {
        let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        if open.0 >= self.max_total {
            return None;
        }
        if is_limited(ip, self.exempt_loopback) {
            let per_ip = open.1.entry(ip).or_insert(0);
            if *per_ip >= self.max_per_ip {
                return None;
            }
            *per_ip += 1;
        }
        open.0 += 1;
        Some(ConnectionPermit {
            counter: self.clone(),
            ip,
        })
    }

    fn release(&self, ip: IpAddr) {
        let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        open.0 = open.0.saturating_sub(1);
        if let Some(per_ip) = open.1.get_mut(&ip) {
            *per_ip -= 1;
            if *per_ip == 0 {
                open.1.remove(&ip);
            }
        }
    }
}

/// One open connection; releases its slot when dropped.
pub struct ConnectionPermit {
    counter: Arc<ConnectionCounter>,
    ip: IpAddr,
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        self.counter.release(self.ip);
    }
}

/// RPC middleware refusing calls past a client's rate.
#[derive(Clone)]
pub struct RateLimit<S> {
    inner: S,
    limiter: Arc<RateLimiter>,
}

impl<S> RateLimit<S> {
    pub fn new(inner: S, limiter: Arc<RateLimiter>) -> Self {
        RateLimit { inner, limiter }
    }

    fn allowed(&self, extensions: &Extensions, calls: u32) -> bool {
        match extensions.get::<ClientIp>() {
            Some(ClientIp(ip)) => self.limiter.take(*ip, calls, Instant::now()),
            None => true,
        }
    }
}

fn limit_error(per_second: u32) -> ErrorObject<'static> {
    ErrorObject::owned(
        LIMIT_EXCEEDED,
        format!("rate limit exceeded: at most {per_second} calls per second per client"),
        None::<()>,
    )
}

impl<S> RpcServiceT for RateLimit<S>
where
    S: RpcServiceT<
            MethodResponse = MethodResponse,
            BatchResponse = MethodResponse,
            NotificationResponse = MethodResponse,
        > + Send
        + Sync
        + Clone
        + 'static,
{
    type MethodResponse = MethodResponse;
    type NotificationResponse = MethodResponse;
    type BatchResponse = MethodResponse;

    fn call<'a>(&self, request: Request<'a>) -> impl Future<Output = MethodResponse> + Send + 'a {
        let allowed = self.allowed(request.extensions(), 1);
        let per_second = self.limiter.per_second;
        let inner = self.inner.clone();
        async move {
            if allowed {
                inner.call(request).await
            } else {
                MethodResponse::error(request.id, limit_error(per_second))
            }
        }
    }

    fn batch<'a>(&self, mut batch: Batch<'a>) -> impl Future<Output = MethodResponse> + Send + 'a {
        let calls = u32::try_from(batch.len()).unwrap_or(u32::MAX);
        let allowed = self.allowed(batch.extensions(), calls);
        let per_second = self.limiter.per_second;
        let inner = self.inner.clone();
        async move {
            if allowed {
                inner.batch(batch).await
            } else {
                MethodResponse::error(Id::Null, limit_error(per_second))
            }
        }
    }

    fn notification<'a>(
        &self,
        notification: Notification<'a>,
    ) -> impl Future<Output = MethodResponse> + Send + 'a {
        let allowed = self.allowed(notification.extensions(), 1);
        let inner = self.inner.clone();
        async move {
            if allowed {
                inner.notification(notification).await
            } else {
                MethodResponse::notification()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([203, 0, 113, last])
    }

    #[test]
    fn a_client_gets_a_burst_then_its_rate() {
        let limiter = RateLimiter::new(10, true);
        let start = Instant::now();
        // A burst of twice the rate.
        assert!(limiter.take(ip(1), 20, start));
        assert!(!limiter.take(ip(1), 1, start));
        // Another client is not affected.
        assert!(limiter.take(ip(2), 5, start));
        // Refilled at the rate.
        let later = start + Duration::from_millis(500);
        assert!(limiter.take(ip(1), 5, later));
        assert!(!limiter.take(ip(1), 1, later));
        // Loopback and a zero rate are never limited.
        assert!(limiter.take(IpAddr::from([127, 0, 0, 1]), 1_000, start));
        assert!(RateLimiter::new(0, true).take(ip(1), 1_000, start));
        let strict = RateLimiter::new(1, false);
        assert!(strict.take(IpAddr::from([127, 0, 0, 1]), 2, start));
        assert!(!strict.take(IpAddr::from([127, 0, 0, 1]), 1, start));
    }

    #[test]
    fn connections_are_capped_in_total_and_per_ip() {
        let counter = Arc::new(ConnectionCounter::new(3, 2, true));
        let a1 = counter.admit(ip(1)).unwrap();
        let _a2 = counter.admit(ip(1)).unwrap();
        assert!(counter.admit(ip(1)).is_none(), "third from one IP");
        let _b = counter.admit(ip(2)).unwrap();
        assert!(counter.admit(ip(3)).is_none(), "over the total");
        drop(a1);
        assert!(counter.admit(ip(1)).is_some(), "a slot freed on drop");
        // Loopback skips the per-IP cap, not the total.
        let counter = Arc::new(ConnectionCounter::new(3, 1, true));
        let local = IpAddr::from([127, 0, 0, 1]);
        let _held: Vec<_> = (0..3).map(|_| counter.admit(local).unwrap()).collect();
        assert!(counter.admit(local).is_none());
    }
}
