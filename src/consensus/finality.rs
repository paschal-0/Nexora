//! In-process BFT finality: signed votes, quorum accounting, commit checks.
//!
//! Networking will deliver these votes later. This module provides the
//! deterministic vote accounting the chain relies on: votes are signed over
//! canonical, chain-bound bytes; quorum is measured in voting power; and a
//! `CommitInfo` carried in a block can be verified independently.
//!
//! This is vote bookkeeping, not yet the full Tendermint state machine (locking,
//! rounds, timeouts). That is roadmap P2.

use crate::crypto::hash::Hash;
use crate::crypto::keys::{PrivateKey, PublicKey, Signature};
use crate::encoding::{domain, Encoder};
use crate::types::block::{CommitInfo, CommitSignature};
use crate::types::validator::ValidatorId;
use crate::validators::ValidatorSet;
use std::collections::{HashMap, HashSet};

/// BFT vote phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum VoteType {
    Prevote,
    Precommit,
}

impl VoteType {
    pub fn tag(self) -> u8 {
        match self {
            VoteType::Prevote => 1,
            VoteType::Precommit => 2,
        }
    }
}

/// Canonical bytes a validator signs for a vote. Bound to the chain id, so a
/// vote cast on testnet is worthless on mainnet.
pub fn vote_sign_bytes(
    chain_id: &str,
    vote_type: VoteType,
    height: u64,
    round: u32,
    block_hash: &Hash,
    timestamp: u64,
) -> Vec<u8> {
    let mut e = Encoder::new(domain::VOTE);
    e.str(chain_id)
        .u8(vote_type.tag())
        .u64(height)
        .u32(round)
        .hash(block_hash)
        .u64(timestamp);
    e.finish()
}

/// A signed BFT vote.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Vote {
    pub vote_type: VoteType,
    pub height: u64,
    pub round: u32,
    pub block_hash: Hash,
    pub validator: ValidatorId,
    pub signature: Signature,
    pub timestamp: u64,
}

impl Vote {
    /// Create and sign a vote. The validator id is derived from the key.
    pub fn sign(
        key: &PrivateKey,
        chain_id: &str,
        vote_type: VoteType,
        height: u64,
        round: u32,
        block_hash: Hash,
        timestamp: u64,
    ) -> Vote {
        let validator =
            ValidatorId::from_address(crate::crypto::Address::from_public_key(&key.public_key()));
        let bytes = vote_sign_bytes(chain_id, vote_type, height, round, &block_hash, timestamp);
        Vote {
            vote_type,
            height,
            round,
            block_hash,
            validator,
            signature: key.sign(&bytes),
            timestamp,
        }
    }

    pub fn sign_bytes(&self, chain_id: &str) -> Vec<u8> {
        vote_sign_bytes(
            chain_id,
            self.vote_type,
            self.height,
            self.round,
            &self.block_hash,
            self.timestamp,
        )
    }
}

/// Snapshot of the voters for one round: public key and voting power.
fn voter_snapshot(validators: &ValidatorSet) -> HashMap<ValidatorId, (PublicKey, u128)> {
    validators
        .eligible()
        .into_iter()
        .map(|v| (v.id, (v.public_key, v.stake)))
        .collect()
}

/// `signed * 3 > total * 2`, the strict BFT "more than two thirds" threshold.
fn exceeds_two_thirds(signed: u128, total: u128) -> bool {
    total > 0 && signed.saturating_mul(3) > total.saturating_mul(2)
}

/// State for one height/round.
#[derive(Debug, Clone)]
pub struct FinalityRound {
    chain_id: String,
    height: u64,
    round: u32,
    voters: HashMap<ValidatorId, (PublicKey, u128)>,
    prevotes: HashMap<ValidatorId, Vote>,
    precommits: HashMap<ValidatorId, Vote>,
}

impl FinalityRound {
    pub fn new(
        chain_id: impl Into<String>,
        height: u64,
        round: u32,
        validators: &ValidatorSet,
    ) -> Self {
        FinalityRound {
            chain_id: chain_id.into(),
            height,
            round,
            voters: voter_snapshot(validators),
            prevotes: HashMap::new(),
            precommits: HashMap::new(),
        }
    }

    pub fn submit_vote(&mut self, vote: Vote) -> Result<Option<CommitInfo>, String> {
        if vote.height != self.height || vote.round != self.round {
            return Err("Vote height or round does not match finality round".to_string());
        }
        let Some((public_key, _)) = self.voters.get(&vote.validator) else {
            return Err("Vote signer is not in validator set".to_string());
        };
        if !public_key.verify(&vote.sign_bytes(&self.chain_id), &vote.signature) {
            return Err("Vote signature is invalid".to_string());
        }

        match vote.vote_type {
            VoteType::Prevote => {
                Self::insert_vote(&mut self.prevotes, vote)?;
                Ok(None)
            }
            VoteType::Precommit => {
                let block_hash = vote.block_hash;
                Self::insert_vote(&mut self.precommits, vote)?;
                if self.has_quorum(VoteType::Precommit, block_hash) {
                    Ok(Some(self.commit_info(block_hash)))
                } else {
                    Ok(None)
                }
            }
        }
    }

    pub fn has_quorum(&self, vote_type: VoteType, block_hash: Hash) -> bool {
        let votes = match vote_type {
            VoteType::Prevote => &self.prevotes,
            VoteType::Precommit => &self.precommits,
        };

        let total_power: u128 = self.voters.values().map(|(_, power)| power).sum();
        let signed_power: u128 = votes
            .values()
            .filter(|vote| vote.block_hash == block_hash)
            .filter_map(|vote| self.voters.get(&vote.validator))
            .map(|(_, power)| power)
            .sum();
        exceeds_two_thirds(signed_power, total_power)
    }

    pub fn commit_info(&self, block_hash: Hash) -> CommitInfo {
        let mut signatures: Vec<CommitSignature> = self
            .precommits
            .values()
            .filter(|vote| vote.block_hash == block_hash)
            .map(|vote| CommitSignature {
                validator: vote.validator,
                signature: vote.signature,
                timestamp: vote.timestamp,
            })
            .collect();
        signatures.sort_by_key(|sig| sig.validator);

        CommitInfo {
            height: self.height,
            round: self.round,
            block_hash,
            signatures,
        }
    }

    fn insert_vote(votes: &mut HashMap<ValidatorId, Vote>, vote: Vote) -> Result<(), String> {
        if let Some(existing) = votes.get(&vote.validator) {
            if existing.block_hash == vote.block_hash {
                return Err("Duplicate vote".to_string());
            }
            // Equivocation. Turning this into slashing evidence is P5.
            return Err("Conflicting vote from validator".to_string());
        }

        votes.insert(vote.validator, vote);
        Ok(())
    }
}

/// Verify that `commit` proves more than ⅔ of `validators`' voting power
/// precommitted `commit.block_hash` at `commit.height` on `chain_id`.
///
/// Rejects unknown signers, duplicate signers and any invalid signature: a
/// commit carried in a block must be entirely valid, not merely sufficient.
pub fn verify_commit(
    commit: &CommitInfo,
    chain_id: &str,
    validators: &ValidatorSet,
) -> Result<(), String> {
    verify_commit_with(commit, chain_id, &voter_snapshot(validators))
}

/// [`verify_commit`] against voters given as keys and voting power.
pub fn verify_commit_with(
    commit: &CommitInfo,
    chain_id: &str,
    voters: &HashMap<ValidatorId, (PublicKey, u128)>,
) -> Result<(), String> {
    let total_power: u128 = voters.values().map(|(_, power)| power).sum();

    let mut seen = HashSet::new();
    let mut signed_power = 0u128;
    for sig in &commit.signatures {
        if !seen.insert(sig.validator) {
            return Err("Commit contains duplicate signer".to_string());
        }
        let Some((public_key, power)) = voters.get(&sig.validator) else {
            return Err("Commit signer is not in validator set".to_string());
        };
        let bytes = vote_sign_bytes(
            chain_id,
            VoteType::Precommit,
            commit.height,
            commit.round,
            &commit.block_hash,
            sig.timestamp,
        );
        if !public_key.verify(&bytes, &sig.signature) {
            return Err("Commit contains invalid signature".to_string());
        }
        signed_power += power;
    }

    if !exceeds_two_thirds(signed_power, total_power) {
        return Err("Commit lacks two-thirds voting power".to_string());
    }
    Ok(())
}

/// The voting power, among `voters`, of the commit's valid precommits.
/// Signers outside `voters`, repeats and bad signatures count for nothing:
/// this measures how much of a *different* set (one a light client
/// trusts) stands behind a commit, not whether the commit is valid.
pub fn signed_power(
    commit: &CommitInfo,
    chain_id: &str,
    voters: &HashMap<ValidatorId, (PublicKey, u128)>,
) -> u128 {
    let mut seen = HashSet::new();
    commit
        .signatures
        .iter()
        .filter(|sig| seen.insert(sig.validator))
        .filter_map(|sig| {
            let (public_key, power) = voters.get(&sig.validator)?;
            let bytes = vote_sign_bytes(
                chain_id,
                VoteType::Precommit,
                commit.height,
                commit.round,
                &commit.block_hash,
                sig.timestamp,
            );
            public_key.verify(&bytes, &sig.signature).then_some(*power)
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::cluster::ClusterId;
    use crate::types::validator::ValidatorInfo;

    const CHAIN: &str = "nexora-dev";

    /// Validators with the given stakes (each at least MIN_STAKE).
    fn validator_set(stakes: &[u128]) -> (ValidatorSet, Vec<PrivateKey>) {
        let mut set = ValidatorSet::new();
        let mut keys = Vec::new();
        for &stake in stakes {
            let key = PrivateKey::generate();
            let id = set
                .register(ValidatorInfo::from_key(&key, ClusterId::AFRICA, stake, 0))
                .unwrap();
            set.bond(id).unwrap();
            keys.push(key);
        }
        (set, keys)
    }

    fn precommit(key: &PrivateKey, block_hash: Hash) -> Vote {
        Vote::sign(key, CHAIN, VoteType::Precommit, 1, 0, block_hash, 1_000)
    }

    #[test]
    fn test_precommit_quorum_creates_commit() {
        let s = ValidatorInfo::MIN_STAKE;
        let (set, keys) = validator_set(&[s, s, s]);
        let block_hash = Hash::compute(b"block");
        let mut round = FinalityRound::new(CHAIN, 1, 0, &set);

        assert!(round
            .submit_vote(precommit(&keys[0], block_hash))
            .unwrap()
            .is_none());
        // 2 of 3 equal validators is exactly ⅔, not more than ⅔.
        assert!(round
            .submit_vote(precommit(&keys[1], block_hash))
            .unwrap()
            .is_none());
        let commit = round
            .submit_vote(precommit(&keys[2], block_hash))
            .unwrap()
            .unwrap();

        assert_eq!(commit.height, 1);
        assert_eq!(commit.block_hash, block_hash);
        assert_eq!(commit.signatures.len(), 3);
        verify_commit(&commit, CHAIN, &set).unwrap();
    }

    #[test]
    fn test_reject_conflicting_vote() {
        let s = ValidatorInfo::MIN_STAKE;
        let (set, keys) = validator_set(&[s, s]);
        let mut round = FinalityRound::new(CHAIN, 1, 0, &set);

        let prevote = |hash| Vote::sign(&keys[0], CHAIN, VoteType::Prevote, 1, 0, hash, 1_000);
        round.submit_vote(prevote(Hash::compute(b"a"))).unwrap();
        assert!(round
            .submit_vote(prevote(Hash::compute(b"b")))
            .unwrap_err()
            .contains("Conflicting"));
    }

    #[test]
    fn test_reject_forged_vote_signature() {
        let s = ValidatorInfo::MIN_STAKE;
        let (set, keys) = validator_set(&[s, s]);
        let mut round = FinalityRound::new(CHAIN, 1, 0, &set);

        let mut vote = precommit(&keys[0], Hash::compute(b"block"));
        vote.signature = Signature::zero();
        assert!(round.submit_vote(vote).unwrap_err().contains("signature"));
    }

    #[test]
    fn test_vote_from_other_chain_rejected() {
        let s = ValidatorInfo::MIN_STAKE;
        let (set, keys) = validator_set(&[s]);
        let mut round = FinalityRound::new(CHAIN, 1, 0, &set);

        let vote = Vote::sign(
            &keys[0],
            "nexora-mainnet-1",
            VoteType::Precommit,
            1,
            0,
            Hash::compute(b"block"),
            1_000,
        );
        assert!(round.submit_vote(vote).is_err());
    }

    #[test]
    fn test_voting_power_quorum() {
        let s = ValidatorInfo::MIN_STAKE;
        let (set, keys) = validator_set(&[s * 7, s * 2, s]);
        let mut round = FinalityRound::new(CHAIN, 1, 0, &set);

        assert!(round
            .submit_vote(precommit(&keys[0], Hash::compute(b"block")))
            .unwrap()
            .is_some());
    }

    #[test]
    fn test_verify_commit_rejects_insufficient_power_and_bad_sigs() {
        let s = ValidatorInfo::MIN_STAKE;
        let (set, keys) = validator_set(&[s, s, s]);
        let block_hash = Hash::compute(b"block");
        let mut round = FinalityRound::new(CHAIN, 1, 0, &set);
        for key in &keys {
            round.submit_vote(precommit(key, block_hash)).unwrap();
        }
        let commit = round.commit_info(block_hash);

        let mut short = commit.clone();
        short.signatures.truncate(2);
        assert!(verify_commit(&short, CHAIN, &set)
            .unwrap_err()
            .contains("two-thirds"));

        let mut forged = commit.clone();
        forged.signatures[0].signature = Signature::zero();
        assert!(verify_commit(&forged, CHAIN, &set).is_err());

        let mut duplicated = commit.clone();
        duplicated.signatures.push(commit.signatures[0].clone());
        assert!(verify_commit(&duplicated, CHAIN, &set)
            .unwrap_err()
            .contains("duplicate"));

        let mut wrong_block = commit;
        wrong_block.block_hash = Hash::compute(b"other");
        assert!(verify_commit(&wrong_block, CHAIN, &set).is_err());
    }
}
