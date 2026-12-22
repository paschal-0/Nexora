//! PoRA Consensus Engine for Nexora.
//!
//! Implements:
//! - Activity score computation (per epoch, from chain data)
//! - Epoch randomness beacon
//! - Weighted slot scheduling
//! - BFT finality voting

pub mod beacon;
pub mod finality;
pub mod scoring;
pub mod slot;

pub use beacon::RandomnessBeacon;
pub use finality::{verify_commit, FinalityRound, Vote, VoteType};
pub use scoring::ActivityScorer;
pub use slot::SlotScheduler;
