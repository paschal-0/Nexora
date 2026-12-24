//! Core blockchain data structures.
//!
//! Defines Block, Transaction, Account, and all PoRA-specific types.

pub mod account;
pub mod activity;
pub mod block;
pub mod cluster;
pub mod evidence;
pub mod transaction;
pub mod validator;

pub use account::Account;
pub use activity::ActivityProof;
pub use block::{Block, BlockHeader};
pub use cluster::{ClusterId, RegionCluster};
pub use transaction::SignedTransaction;
pub use validator::{ValidatorId, ValidatorInfo, ValidatorStatus};
