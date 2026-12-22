//! Validator types and lifecycle for PoRA.

use crate::crypto::{Address, PublicKey};
use crate::types::cluster::ClusterId;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Unique identifier for a validator (same as their address).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ValidatorId(pub Address);

impl ValidatorId {
    pub fn from_address(addr: Address) -> Self {
        ValidatorId(addr)
    }
}

impl fmt::Display for ValidatorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Validator lifecycle status.
///
/// ```text
/// PENDING → BONDED → ACTIVE → BONDED (re-enters pool)
///              ↓                   ↓
///          UNBONDING            JAILED
///              ↓                   ↓
///          UNBONDED             BONDED (after unjail)
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValidatorStatus {
    /// Registered but not yet bonded.
    Pending,
    /// Bonded (staked) and eligible for selection.
    Bonded,
    /// Currently producing/voting on blocks.
    Active,
    /// In the process of unbonding (21-day cooldown).
    Unbonding {
        /// Timestamp (unix ms) when unbonding completes.
        completion_time: u64,
    },
    /// Fully unbonded, stake returned.
    Unbonded,
    /// Jailed due to misbehavior.
    Jailed {
        /// Timestamp (unix ms) when jail sentence ends.
        release_time: u64,
        /// Reason for jailing.
        reason: SlashReason,
    },
}

/// Reasons a validator can be slashed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlashReason {
    /// Signed two different blocks at the same height.
    DoubleSign,
    /// Missed too many consecutive slots.
    Downtime,
    /// Submitted a fraudulent activity proof.
    InvalidActivityProof,
    /// Deliberately excluded valid transactions.
    TransactionCensoring,
}

impl SlashReason {
    /// Penalty in basis points of stake (e.g., 500 = 5%).
    pub fn penalty_bps(&self) -> u64 {
        match self {
            SlashReason::DoubleSign => 500,
            SlashReason::Downtime => 10,
            SlashReason::InvalidActivityProof => 200,
            SlashReason::TransactionCensoring => 100,
        }
    }

    /// Amount of stake to burn for this offense.
    pub fn penalty_amount(&self, stake: u128) -> u128 {
        (stake * self.penalty_bps() as u128) / 10_000
    }

    /// Jail duration in milliseconds.
    pub fn jail_duration_ms(&self) -> u64 {
        match self {
            SlashReason::DoubleSign => 7 * 24 * 60 * 60 * 1000, // 7 days
            SlashReason::Downtime => 24 * 60 * 60 * 1000,       // 1 day
            SlashReason::InvalidActivityProof => 3 * 24 * 60 * 60 * 1000, // 3 days
            SlashReason::TransactionCensoring => 2 * 24 * 60 * 60 * 1000, // 2 days
        }
    }
}

/// Full information about a registered validator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorInfo {
    /// Validator's unique ID (derived from address).
    pub id: ValidatorId,

    /// Ed25519 public key for consensus signing.
    pub public_key: PublicKey,

    /// The regional cluster this validator belongs to.
    pub cluster_id: ClusterId,

    /// Amount of NXR tokens staked (in smallest unit).
    pub stake: u128,

    /// Current lifecycle status.
    pub status: ValidatorStatus,

    /// Cumulative uptime score (0..10000 = 0%..100%, basis points).
    pub uptime_score: u32,

    /// Number of blocks successfully produced.
    pub blocks_produced: u64,

    /// Number of slots this validator was selected but missed.
    pub slots_missed: u64,

    /// Reputation score (0..10000 basis points, starts at 5000).
    pub reputation: u32,

    /// Timestamp of registration (unix ms).
    pub registered_at: u64,
}

impl ValidatorInfo {
    /// Minimum stake required to become a validator (1,000 NXR in base units).
    pub const MIN_STAKE: u128 = 1_000_000_000_000; // 1000 NXR with 9 decimals

    /// Unbonding period in milliseconds (21 days).
    pub const UNBONDING_PERIOD_MS: u64 = 21 * 24 * 60 * 60 * 1000;

    /// Create a new validator in Pending status.
    pub fn new(
        public_key: PublicKey,
        cluster_id: ClusterId,
        stake: u128,
        registered_at: u64,
    ) -> Self {
        let address = Address::from_public_key(&public_key);
        ValidatorInfo {
            id: ValidatorId::from_address(address),
            public_key,
            cluster_id,
            stake,
            status: ValidatorStatus::Pending,
            uptime_score: 10_000, // starts at 100%
            blocks_produced: 0,
            slots_missed: 0,
            reputation: 5_000, // starts at 50%
            registered_at,
        }
    }

    /// Whether this validator is eligible to produce or vote on blocks.
    pub fn is_eligible(&self) -> bool {
        matches!(
            self.status,
            ValidatorStatus::Bonded | ValidatorStatus::Active
        ) && self.stake >= Self::MIN_STAKE
    }

    /// Composite weight for VRF-weighted selection inside a cluster.
    ///
    /// `Weight = stake_weight * uptime_factor * reputation_factor`
    pub fn selection_weight(&self) -> u128 {
        let uptime_factor = self.uptime_score as u128; // 0..10000
        let rep_factor = self.reputation as u128; // 0..10000

        // Normalize: stake * (uptime/10000) * (reputation/10000)
        // To avoid floating-point, we compute: stake * uptime * reputation / 100_000_000
        (self.stake * uptime_factor * rep_factor) / 100_000_000
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::PrivateKey;

    fn make_test_validator(stake: u128) -> ValidatorInfo {
        let sk = PrivateKey::generate();
        let pk = sk.public_key();
        let mut v = ValidatorInfo::new(pk, ClusterId::AFRICA, stake, 1000);
        v.status = ValidatorStatus::Bonded;
        v
    }

    #[test]
    fn test_validator_creation() {
        let v = make_test_validator(ValidatorInfo::MIN_STAKE);
        assert!(v.is_eligible());
        assert_eq!(v.uptime_score, 10_000);
        assert_eq!(v.reputation, 5_000);
    }

    #[test]
    fn test_validator_insufficient_stake() {
        let v = make_test_validator(100); // way below minimum
        assert!(!v.is_eligible());
    }

    #[test]
    fn test_validator_jailed_not_eligible() {
        let mut v = make_test_validator(ValidatorInfo::MIN_STAKE);
        v.status = ValidatorStatus::Jailed {
            release_time: u64::MAX,
            reason: SlashReason::DoubleSign,
        };
        assert!(!v.is_eligible());
    }

    #[test]
    fn test_selection_weight() {
        let v = make_test_validator(ValidatorInfo::MIN_STAKE);
        let weight = v.selection_weight();
        // stake=1_000_000_000_000, uptime=10000, rep=5000
        // weight = 1_000_000_000_000 * 10000 * 5000 / 100_000_000
        //        = 500_000_000_000
        assert_eq!(weight, 500_000_000_000);
    }

    #[test]
    fn test_selection_weight_zero_reputation() {
        let mut v = make_test_validator(ValidatorInfo::MIN_STAKE);
        v.reputation = 0;
        assert_eq!(v.selection_weight(), 0);
    }

    #[test]
    fn test_slash_penalties() {
        assert_eq!(SlashReason::DoubleSign.penalty_bps(), 500);
        assert_eq!(SlashReason::Downtime.penalty_bps(), 10);
        assert_eq!(
            SlashReason::DoubleSign.penalty_amount(ValidatorInfo::MIN_STAKE),
            ValidatorInfo::MIN_STAKE / 20
        );
        assert!(
            SlashReason::DoubleSign.jail_duration_ms() > SlashReason::Downtime.jail_duration_ms()
        );
    }
}
