//! # Nexora
//!
//! A Layer-1 blockchain powered by **Proof of Regional Activity (PoRA)** consensus.
//!
//! ## Architecture
//!
//! - `crypto`     — Hashing, signatures, Merkle trees, address derivation
//! - `encoding`   — Canonical, domain-separated encoding for consensus bytes
//! - `types`      — Core data structures (Block, Transaction, Account, etc.)
//! - `consensus`  — Activity scoring, randomness beacon, slot scheduling, BFT finality
//! - `state`      — World state
//! - `mempool`    — Transaction pool with cluster-aware ordering
//! - `execution`  — Transaction processing and state transitions
//! - `chain`      — Block production, validation and import
//! - `storage`    — In-memory, redb and RocksDB persistence
//! - `validators` — Validator set and lifecycle
//! - `staking`    — Staking calls: register, add stake, unbond, unjail
//! - `genesis`    — Genesis configuration
//! - `node`       — Genesis files, block producer loop, JSON-RPC API
//! - `config`     — Chain configuration

pub mod attestation;
pub mod chain;
pub mod config;
pub mod consensus;
pub mod crypto;
pub mod economics;
pub mod encoding;
pub mod execution;
#[doc(hidden)]
pub mod fuzzing;
pub mod genesis;
pub mod light;
pub mod mempool;
pub mod node;
pub mod protocol;
pub mod signer;
pub mod smt;
pub mod snapshot;
pub mod staking;
pub mod state;
pub mod storage;
pub mod types;
pub mod validators;
