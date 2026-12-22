//! # Nexora Blockchain
//!
//! A Layer-1 blockchain powered by **Proof of Regional Activity (PoRA)** consensus.
//!
//! ## Architecture
//!
//! - `crypto`     â€” Hashing, signatures, VRF primitives
//! - `types`      â€” Core data structures (Block, Transaction, Account, etc.)
//! - `consensus`  â€” PoRA slot scheduler, activity scoring, BFT finality
//! - `state`      â€” World state management (Merkle Patricia Trie)
//! - `mempool`    â€” Transaction pool with cluster-aware routing
//! - `network`    â€” P2P networking (libp2p)
//! - `execution`  â€” Transaction processing and state transitions
//! - `api`        â€” JSON-RPC server
//! - `config`     â€” Chain and node configuration

pub mod chain;
pub mod config;
pub mod consensus;
pub mod crypto;
pub mod encoding;
pub mod execution;
pub mod genesis;
pub mod mempool;
pub mod state;
pub mod storage;
pub mod types;
pub mod validators;

fn main() {
    env_logger::init();
    log::info!("Nexora node starting...");
    println!("ðŸŒ Nexora â€” Proof of Regional Activity Blockchain");
    println!("   Version: {}", env!("CARGO_PKG_VERSION"));
}
