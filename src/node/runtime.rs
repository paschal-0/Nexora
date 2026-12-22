//! Shared runtime pieces: the chain handle and the wall clock.

use crate::chain::Blockchain;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// The chain, shared between consensus, the network and the RPC server.
pub type SharedChain<S> = Arc<Mutex<Blockchain<S>>>;

/// Wall-clock time in Unix milliseconds.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
