//! PoRA Consensus Engine for Nexora.
//!
//! Implements:
//! - Activity score computation (per epoch, from chain data)
//! - Epoch randomness beacon
//! - Weighted slot scheduling
//! - BFT finality voting
//! - Tendermint consensus as a pure state machine (`machine`)
//! - A deterministic network simulator for it (`sim`)

pub mod beacon;
pub mod finality;
pub mod machine;
pub mod scoring;
pub mod sim;
pub mod slot;

pub use beacon::RandomnessBeacon;
pub use finality::{verify_commit, FinalityRound, Vote, VoteType};
pub use machine::{
    Action, ConsensusConfig, ConsensusState, Event, Message, Proposal, ProposerSchedule, SignGate,
    StakeWeightedSchedule, VoterSet,
};
pub use scoring::ActivityScorer;
pub use slot::SlotScheduler;
