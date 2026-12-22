//! The Nexora node: genesis files, the slot-driven block producer, and the
//! JSON-RPC API.
//!
//! Single-process for now. With one validator, the node commits its own
//! blocks. With several, it needs the P3 network to collect precommits from
//! the others.

pub mod dev;
pub mod format;
pub mod genesis_file;
pub mod rpc;
mod runtime;

pub use genesis_file::GenesisFile;
pub use runtime::{now_ms, Node, SharedChain, TickOutcome};
