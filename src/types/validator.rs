//! Validator types and lifecycle for PoRA.

use crate::crypto::{Address, PublicKey, VrfPublicKey};
use crate::types::cluster::ClusterId;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Unique identifier for a validator: the address of its consensus key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ValidatorId(pub Address);

impl ValidatorId {
    pub fn from_address(addr: Address) -> Self {
        ValidatorId(addr)
    }

    pub fn of(key: &PublicKey) -> Self {
        ValidatorId(Address::from_public_key(key))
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
///            register                   epoch boundary
///  (none) ───────────► PENDING ───────────────────────► BONDED
///                                                     │   ▲
///                         unbond, then epoch boundary │   │ unjail, then
///                                                     ▼   │ epoch boundary
///  UNBONDED ◄──────────────────────────── UNBONDING   JAILED ◄── slashed
///         stake refunded once the unbonding
///         period (in epochs) has passed
/// ```
///
/// Every change except slashing takes effect at an epoch boundary, so the
/// validator set is fixed for the whole of an epoch. Periods are counted in
/// epochs, which every node derives from slots, never from wall-clock time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValidatorStatus {
    /// Registered; becomes `Bonded` at the next epoch boundary.
    Pending,
    /// Staked and eligible for selection and voting.
    Bonded,
    /// Reserved for a future active-set cap; treated like `Bonded`.
    Active,
    /// Leaving: no longer eligible; stake returns at `completion_epoch`.
    Unbonding { completion_epoch: u64 },
    /// Gone; stake refunded to the operator.
    Unbonded,
    /// Slashed for misbehaviour; may unjail from `release_epoch`.
    Jailed {
        release_epoch: u64,
        reason: SlashReason,
    },
}

/// A change the operator asked for, applied at the next epoch boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PendingChange {
    Exit,
    Unjail,
}

/// Reasons a validator can be slashed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlashReason {
    /// Signed two different votes or proposals for the same height and round.
    DoubleSign,
    /// Missed too many of its leader slots in a row.
    Downtime,
    /// Signed a block whose activity proof contradicts the chain's scores.
    InvalidActivityProof,
    /// Deliberately excluded valid transactions. (Not yet detected.)
    TransactionCensoring,
    /// Failed region attestation for too many epochs in a row: not in the
    /// cluster it claims.
    FalseRegionClaim,
}

impl SlashReason {
    /// Penalty in basis points of stake (e.g., 500 = 5%).
    pub fn penalty_bps(&self) -> u64 {
        match self {
            SlashReason::DoubleSign => 500,
            SlashReason::Downtime => 10,
            SlashReason::InvalidActivityProof => 200,
            SlashReason::TransactionCensoring => 100,
            SlashReason::FalseRegionClaim => 300,
        }
    }

    /// Amount of stake to burn for this offense.
    pub fn penalty_amount(&self, stake: u128) -> u128 {
        (stake * self.penalty_bps() as u128) / 10_000
    }

    /// Jail duration in milliseconds; converted to epochs when applied.
    pub fn jail_duration_ms(&self) -> u64 {
        match self {
            SlashReason::DoubleSign => 7 * 24 * 60 * 60 * 1000, // 7 days
            SlashReason::Downtime => 24 * 60 * 60 * 1000,       // 1 day
            SlashReason::InvalidActivityProof => 3 * 24 * 60 * 60 * 1000, // 3 days
            SlashReason::TransactionCensoring => 2 * 24 * 60 * 60 * 1000, // 2 days
            SlashReason::FalseRegionClaim => 7 * 24 * 60 * 60 * 1000, // 7 days
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            SlashReason::DoubleSign => "double_sign",
            SlashReason::Downtime => "downtime",
            SlashReason::InvalidActivityProof => "invalid_activity_proof",
            SlashReason::TransactionCensoring => "transaction_censoring",
            SlashReason::FalseRegionClaim => "false_region_claim",
        }
    }
}

/// Full information about a registered validator.
///
/// Two separate identities: the **consensus key** (`public_key`, plus the VRF
/// key derived from the same seed) lives hot on the node and signs blocks
/// and votes; the **operator** is an ordinary account, kept cold, that owns
/// the stake, receives the rewards and is the only one who can unbond or
/// unjail. Compromising a node therefore never exposes the stake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorInfo {
    /// Address of the consensus key.
    pub id: ValidatorId,

    /// Ed25519 consensus key: signs blocks and votes.
    pub public_key: PublicKey,

    /// sr25519 key that proves slot VRF outputs.
    pub vrf_public_key: VrfPublicKey,

    /// Account that owns the stake and receives rewards.
    pub operator: Address,

    /// The regional cluster this validator belongs to.
    pub cluster_id: ClusterId,

    /// NXR staked (in smallest unit).
    pub stake: u128,

    /// Current lifecycle status.
    pub status: ValidatorStatus,

    /// Change requested by the operator, applied at the next epoch boundary.
    pub pending: Option<PendingChange>,

    /// Uptime score (0..10000 = 0%..100%, basis points).
    pub uptime_score: u32,

    /// Blocks this validator produced.
    pub blocks_produced: u64,

    /// Leader slots it was selected for but no block came from.
    pub slots_missed: u64,

    /// Leader slots missed since its last block; jailed at the threshold.
    pub consecutive_missed: u64,

    /// Reputation score (0..10000 basis points, starts at 5000).
    pub reputation: u32,

    /// Unix ms of registration (informational).
    pub registered_at: u64,

    /// Where it answers region-attestation challenges (UDP `host:port`).
    pub attest_endpoint: Option<String>,

    /// Region attestation epochs failed in a row.
    pub failed_attestations: u32,

    /// The network (ASN) anchors last saw it in; 0 if unknown.
    pub asn: u32,

    /// Sitting out this epoch because too many of its cluster's validators
    /// share its ASN.
    pub asn_capped: bool,
}

impl ValidatorInfo {
    /// Minimum stake required to become a validator (1,000 NXR with 9 decimals).
    pub const MIN_STAKE: u128 = 1_000_000_000_000;

    /// Create a new validator in Pending status.
    pub fn new(
        public_key: PublicKey,
        vrf_public_key: VrfPublicKey,
        operator: Address,
        cluster_id: ClusterId,
        stake: u128,
        registered_at: u64,
    ) -> Self {
        ValidatorInfo {
            id: ValidatorId::of(&public_key),
            public_key,
            vrf_public_key,
            operator,
            cluster_id,
            stake,
            status: ValidatorStatus::Pending,
            pending: None,
            uptime_score: 10_000, // starts at 100%
            blocks_produced: 0,
            slots_missed: 0,
            consecutive_missed: 0,
            reputation: 5_000, // starts at 50%
            registered_at,
            attest_endpoint: None,
            failed_attestations: 0,
            asn: 0,
            asn_capped: false,
        }
    }

    /// A Pending validator whose consensus and VRF keys come from `key` and
    /// whose operator is `key`'s own address (dev and test setups).
    pub fn from_key(
        key: &crate::crypto::PrivateKey,
        cluster_id: ClusterId,
        stake: u128,
        registered_at: u64,
    ) -> Self {
        let public_key = key.public_key();
        Self::new(
            public_key,
            key.vrf_key().public_key(),
            Address::from_public_key(&public_key),
            cluster_id,
            stake,
            registered_at,
        )
    }

    /// Whether this validator is eligible to produce or vote on blocks.
    pub fn is_eligible(&self) -> bool {
        matches!(
            self.status,
            ValidatorStatus::Bonded | ValidatorStatus::Active
        ) && self.stake >= Self::MIN_STAKE
            && !self.asn_capped
    }

    pub fn is_jailed(&self) -> bool {
        matches!(self.status, ValidatorStatus::Jailed { .. })
    }

    /// Composite weight for VRF-weighted selection inside a cluster.
    ///
    /// `Weight = stake_weight * uptime_factor * reputation_factor`
    pub fn selection_weight(&self) -> u128 {
        let uptime_factor = self.uptime_score as u128; // 0..10000
        let rep_factor = self.reputation as u128; // 0..10000

        // stake * (uptime/10000) * (reputation/10000), without floating point.
        (self.stake * uptime_factor * rep_factor) / 100_000_000
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::PrivateKey;

    fn make_test_validator(stake: u128) -> ValidatorInfo {
        let sk = PrivateKey::generate();
        let mut v = ValidatorInfo::new(
            sk.public_key(),
            sk.vrf_key().public_key(),
            Address::ZERO,
            ClusterId::AFRICA,
            stake,
            1000,
        );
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
            release_epoch: u64::MAX,
            reason: SlashReason::DoubleSign,
        };
        assert!(!v.is_eligible());
        assert!(v.is_jailed());
    }

    #[test]
    fn test_selection_weight() {
        let v = make_test_validator(ValidatorInfo::MIN_STAKE);
        // stake=1_000_000_000_000, uptime=10000, rep=5000
        // weight = 1_000_000_000_000 * 10000 * 5000 / 100_000_000
        assert_eq!(v.selection_weight(), 500_000_000_000);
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
