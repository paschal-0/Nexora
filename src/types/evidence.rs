//! Misbehaviour evidence carried in blocks.
//!
//! Each piece of evidence is self-proving: it holds the offender's own
//! signatures, so any node can check it without trusting whoever reported it.
//! A block commits to its evidence through `BlockHeader::evidence_root`.
//!
//! - **Double vote / double proposal**: two signed messages for the same
//!   height, round (and vote type) naming different blocks. The consensus
//!   state machine reports these as `Equivocation`.
//! - **Invalid activity proof**: a block header, signed by its producer,
//!   whose committed cluster scores contradict the scores every node
//!   recomputes. It can only be judged while those scores are current, so
//!   it is accepted only within the same epoch (see `chain.rs`).

use crate::consensus::machine::{Equivocation, Proposal};
use crate::consensus::Vote;
use crate::crypto::hash::merkle_root;
use crate::crypto::Hash;
use crate::encoding::{domain, Encoder};
use crate::types::block::BlockHeader;
use crate::types::validator::{SlashReason, ValidatorId};
use crate::validators::ValidatorSet;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Evidence {
    DoubleVote { first: Vote, second: Vote },
    DoubleProposal { first: Proposal, second: Proposal },
    InvalidActivityProof { header: Box<BlockHeader> },
}

impl From<Equivocation> for Evidence {
    fn from(e: Equivocation) -> Self {
        match e {
            Equivocation::Vote { first, second } => Evidence::DoubleVote { first, second },
            Equivocation::Proposal { first, second } => Evidence::DoubleProposal { first, second },
        }
    }
}

impl Evidence {
    pub fn offender(&self) -> ValidatorId {
        match self {
            Evidence::DoubleVote { first, .. } => first.validator,
            Evidence::DoubleProposal { first, .. } => first.proposer,
            Evidence::InvalidActivityProof { header } => header.producer,
        }
    }

    /// The height the offence concerns.
    pub fn height(&self) -> u64 {
        match self {
            Evidence::DoubleVote { first, .. } => first.height,
            Evidence::DoubleProposal { first, .. } => first.height,
            Evidence::InvalidActivityProof { header } => header.height,
        }
    }

    pub fn reason(&self) -> SlashReason {
        match self {
            Evidence::DoubleVote { .. } | Evidence::DoubleProposal { .. } => {
                SlashReason::DoubleSign
            }
            Evidence::InvalidActivityProof { .. } => SlashReason::InvalidActivityProof,
        }
    }

    /// Identifies the offence, not this particular proof of it: two
    /// different pairs of conflicting votes for the same height, round and
    /// type are the same offence and are punished once.
    pub fn offence_key(&self) -> Hash {
        let mut e = Encoder::new(domain::EVIDENCE);
        e.str("offence").fixed(&self.offender().0 .0);
        match self {
            Evidence::DoubleVote { first, .. } => {
                e.u8(0)
                    .u64(first.height)
                    .u32(first.round)
                    .u8(first.vote_type.tag());
            }
            Evidence::DoubleProposal { first, .. } => {
                e.u8(1).u64(first.height).u32(first.round);
            }
            Evidence::InvalidActivityProof { header } => {
                e.u8(2).u64(header.height);
            }
        }
        e.digest()
    }

    /// Canonical hash, a leaf of the block's evidence root.
    pub fn hash(&self) -> Hash {
        let mut e = Encoder::new(domain::EVIDENCE);
        match self {
            Evidence::DoubleVote { first, second } => {
                e.u8(0);
                for v in [first, second] {
                    e.u8(v.vote_type.tag())
                        .u64(v.height)
                        .u32(v.round)
                        .hash(&v.block_hash)
                        .fixed(&v.validator.0 .0)
                        .u64(v.timestamp)
                        .fixed(&v.signature.to_bytes());
                }
            }
            Evidence::DoubleProposal { first, second } => {
                e.u8(1);
                for p in [first, second] {
                    e.u64(p.height).u32(p.round).hash(&p.block_hash);
                    match p.pol_round {
                        Some(r) => e.bool(true).u32(r),
                        None => e.bool(false),
                    };
                    e.fixed(&p.proposer.0 .0)
                        .u64(p.timestamp)
                        .fixed(&p.signature.to_bytes());
                }
            }
            Evidence::InvalidActivityProof { header } => {
                e.u8(2)
                    .hash(&header.hash())
                    .fixed(&header.signature.to_bytes());
            }
        }
        e.digest()
    }

    /// Check a double-sign proof: two validly signed messages from a
    /// registered validator, same height and round (and vote type),
    /// different blocks. Activity-proof evidence needs the chain's scores
    /// and is checked by `Blockchain`.
    pub fn verify_double_sign(
        &self,
        chain_id: &str,
        validators: &ValidatorSet,
    ) -> Result<(), String> {
        let offender = validators
            .get(&self.offender())
            .ok_or_else(|| "evidence names an unknown validator".to_string())?;
        let key = offender.public_key;
        match self {
            Evidence::DoubleVote { first, second } => {
                if first.validator != second.validator
                    || first.vote_type != second.vote_type
                    || first.height != second.height
                    || first.round != second.round
                {
                    return Err("votes are not for the same height, round and type".into());
                }
                if first.block_hash == second.block_hash {
                    return Err("votes agree; that is not equivocation".into());
                }
                for v in [first, second] {
                    if !key.verify(&v.sign_bytes(chain_id), &v.signature) {
                        return Err("evidence vote signature is invalid".into());
                    }
                }
                Ok(())
            }
            Evidence::DoubleProposal { first, second } => {
                if first.proposer != second.proposer
                    || first.height != second.height
                    || first.round != second.round
                {
                    return Err("proposals are not for the same height and round".into());
                }
                if first.block_hash == second.block_hash {
                    return Err("proposals agree; that is not equivocation".into());
                }
                for p in [first, second] {
                    if !key.verify(&p.sign_bytes(chain_id), &p.signature) {
                        return Err("evidence proposal signature is invalid".into());
                    }
                }
                Ok(())
            }
            Evidence::InvalidActivityProof { .. } => {
                Err("activity-proof evidence is checked against chain state".into())
            }
        }
    }
}

/// Merkle root of a block's evidence (`Hash::ZERO` for none).
pub fn evidence_root(evidence: &[Evidence]) -> Hash {
    if evidence.is_empty() {
        return Hash::ZERO;
    }
    merkle_root(&evidence.iter().map(Evidence::hash).collect::<Vec<_>>())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::VoteType;
    use crate::crypto::{Address, PrivateKey};
    use crate::types::cluster::ClusterId;
    use crate::types::validator::ValidatorInfo;

    const CHAIN: &str = "nexora-test";

    fn setup() -> (PrivateKey, ValidatorSet) {
        let key = PrivateKey::from_bytes(&[5; 32]);
        let mut set = ValidatorSet::new();
        let id = set
            .register(ValidatorInfo::new(
                key.public_key(),
                key.vrf_key().public_key(),
                Address::ZERO,
                ClusterId::ASIA,
                ValidatorInfo::MIN_STAKE,
                0,
            ))
            .unwrap();
        set.bond(id).unwrap();
        (key, set)
    }

    fn vote(key: &PrivateKey, block: &[u8], round: u32) -> Vote {
        Vote::sign(
            key,
            CHAIN,
            VoteType::Prevote,
            7,
            round,
            Hash::compute(block),
            1,
        )
    }

    #[test]
    fn conflicting_votes_are_evidence() {
        let (key, set) = setup();
        let ev = Evidence::DoubleVote {
            first: vote(&key, b"a", 0),
            second: vote(&key, b"b", 0),
        };
        ev.verify_double_sign(CHAIN, &set).unwrap();
        assert_eq!(ev.reason(), SlashReason::DoubleSign);
        assert_eq!(ev.height(), 7);
        assert!(ev.verify_double_sign("other-chain", &set).is_err());
    }

    #[test]
    fn non_conflicting_or_forged_votes_are_not() {
        let (key, set) = setup();
        let same = Evidence::DoubleVote {
            first: vote(&key, b"a", 0),
            second: vote(&key, b"a", 0),
        };
        assert!(same.verify_double_sign(CHAIN, &set).is_err());
        let rounds = Evidence::DoubleVote {
            first: vote(&key, b"a", 0),
            second: vote(&key, b"b", 1),
        };
        assert!(rounds.verify_double_sign(CHAIN, &set).is_err());
        let mut forged = vote(&key, b"b", 0);
        forged.signature = vote(&key, b"c", 0).signature;
        let forged = Evidence::DoubleVote {
            first: vote(&key, b"a", 0),
            second: forged,
        };
        assert!(forged.verify_double_sign(CHAIN, &set).is_err());
        let stranger = PrivateKey::from_bytes(&[6; 32]);
        let unknown = Evidence::DoubleVote {
            first: vote(&stranger, b"a", 0),
            second: vote(&stranger, b"b", 0),
        };
        assert!(unknown.verify_double_sign(CHAIN, &set).is_err());
    }

    #[test]
    fn one_offence_has_one_key_however_it_is_proven() {
        let (key, _) = setup();
        let a = Evidence::DoubleVote {
            first: vote(&key, b"a", 0),
            second: vote(&key, b"b", 0),
        };
        let b = Evidence::DoubleVote {
            first: vote(&key, b"a", 0),
            second: vote(&key, b"c", 0),
        };
        assert_eq!(a.offence_key(), b.offence_key());
        assert_ne!(a.hash(), b.hash());
        assert_ne!(evidence_root(std::slice::from_ref(&a)), evidence_root(&[b]));
        assert_eq!(evidence_root(&[]), Hash::ZERO);
    }
}
