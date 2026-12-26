//! Everything signed with a validator's consensus key goes through a
//! [`Signer`]: votes and proposals, block headers, the slot VRF proof, and
//! answers to region anchors' challenges.
//!
//! A [`LocalSigner`] holds the key in the node's process. A remote signer
//! (`crate::node::remote_signer`) keeps it in a separate process, on another
//! machine if need be, so the internet-facing node never holds the key.
//!
//! Requests are typed: the signer builds the bytes it signs itself, from
//! the fields it is given, so whoever talks to it can never get arbitrary
//! bytes signed. Votes and proposals pass the double-sign guard
//! ([`SignGuard`]) on the signer's side, where the key is.
//!
//! What a signer does not check is block content: a header's activity proof
//! is only right or wrong against the chain's state, which the signer does
//! not have. It trusts its node for that, as it does for which block to
//! vote for.

use crate::chain::vrf_input;
use crate::consensus::machine::proposal_sign_bytes;
use crate::consensus::{finality::vote_sign_bytes, VoteType};
use crate::crypto::{Hash, PrivateKey, PublicKey, Signature, VrfSecretKey};
use crate::node::signguard::{SignGuard, Step};
use crate::types::block::BlockHeader;
use crate::types::validator::ValidatorId;
use serde::{Deserialize, Serialize};
use std::sync::Mutex;

/// Something to sign with the consensus key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignRequest {
    Proposal {
        height: u64,
        round: u32,
        block_hash: Hash,
        pol_round: Option<u32>,
        timestamp: u64,
    },
    Vote {
        vote_type: VoteType,
        height: u64,
        round: u32,
        block_hash: Hash,
        timestamp: u64,
    },
    /// A block header we produced (its signature field is ignored).
    Header(Box<BlockHeader>),
    /// The VRF proof that we lead `slot`.
    Vrf { slot: u64, randomness: Hash },
    /// The answer to a region anchor's challenge.
    Attestation {
        anchor: PublicKey,
        epoch: u64,
        nonce: [u8; 32],
    },
}

impl SignRequest {
    /// Where this request falls in the consensus order, for votes and
    /// proposals (which the double-sign guard tracks).
    fn position(&self) -> Option<(u64, u32, Step, Hash)> {
        match self {
            SignRequest::Proposal {
                height,
                round,
                block_hash,
                ..
            } => Some((*height, *round, Step::Propose, *block_hash)),
            SignRequest::Vote {
                vote_type,
                height,
                round,
                block_hash,
                ..
            } => Some((*height, *round, Step::from(*vote_type), *block_hash)),
            _ => None,
        }
    }
}

/// What a signer returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Signed {
    Signature(Signature),
    Vrf { output: Hash, proof: Vec<u8> },
}

/// What the node saw that the double-sign guard must know about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Observation {
    /// A vote under our key arrived from the network.
    OwnVote {
        height: u64,
        round: u32,
        vote_type: VoteType,
        block_hash: Hash,
    },
    /// A block was finalized; `signed_by_us` says whether its commit
    /// carries our precommit.
    Finalized {
        height: u64,
        round: u32,
        block_hash: Hash,
        signed_by_us: bool,
    },
    /// Watching for another instance of the key is pointless (the network
    /// is at genesis, or nothing finalizes without us): sign at once.
    SkipWatch,
    /// Nothing new: just report the status.
    Status,
}

/// The double-sign guard's state, after an observation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardStatus {
    /// Signing is held back (watching, or halted).
    pub paused: bool,
    /// Still waiting for blocks before the first signature.
    pub watching: bool,
    /// Set when the observation showed another instance of the key at
    /// work.
    pub alert: Option<String>,
}

/// Signs with one validator's consensus key.
pub trait Signer: Send + Sync {
    fn public_key(&self) -> PublicKey;

    /// Sign `request`, or say why not (the double-sign guard refused, or a
    /// remote signer cannot be reached).
    fn sign(&self, request: &SignRequest) -> Result<Signed, String>;

    /// Tell the double-sign guard what the node saw.
    fn observe(&self, observation: &Observation) -> Result<GuardStatus, String>;

    fn validator_id(&self) -> ValidatorId {
        ValidatorId::of(&self.public_key())
    }

    /// `sign`, for requests answered with a signature.
    fn signature(&self, request: &SignRequest) -> Result<Signature, String> {
        match self.sign(request)? {
            Signed::Signature(signature) => Ok(signature),
            Signed::Vrf { .. } => Err("signer answered with a VRF proof".to_string()),
        }
    }

    /// `sign` for a VRF request.
    fn vrf(&self, slot: u64, randomness: Hash) -> Result<(Hash, Vec<u8>), String> {
        match self.sign(&SignRequest::Vrf { slot, randomness })? {
            Signed::Vrf { output, proof } => Ok((output, proof)),
            Signed::Signature(_) => Err("signer answered with a signature".to_string()),
        }
    }
}

/// A signer holding the key in this process.
pub struct LocalSigner {
    key: PrivateKey,
    vrf: VrfSecretKey,
    chain_id: String,
    guard: Option<Mutex<SignGuard>>,
}

impl LocalSigner {
    /// Votes and proposals pass `guard` before they are signed.
    pub fn new(key: PrivateKey, chain_id: &str, guard: SignGuard) -> Self {
        LocalSigner {
            vrf: key.vrf_key(),
            key,
            chain_id: chain_id.to_string(),
            guard: Some(Mutex::new(guard)),
        }
    }

    /// With an in-memory guard: refuses only what this process itself
    /// signed differently before.
    pub fn in_memory(key: PrivateKey, chain_id: &str) -> Self {
        let guard = SignGuard::in_memory(ValidatorId::of(&key.public_key()));
        Self::new(key, chain_id, guard)
    }

    /// No double-sign guard at all: for tools and tests that sign on
    /// purpose (building blocks, simulating equivocation).
    pub fn unguarded(key: PrivateKey, chain_id: &str) -> Self {
        LocalSigner {
            vrf: key.vrf_key(),
            key,
            chain_id: chain_id.to_string(),
            guard: None,
        }
    }

    pub fn chain_id(&self) -> &str {
        &self.chain_id
    }

    /// Prove we hold the key on a signer link (`crate::node::remote_signer`):
    /// `message` is built there, under its own domain, from the link's
    /// handshake hash, so it can never be mistaken for anything consensus
    /// signs.
    pub(crate) fn sign_link_auth(&self, message: &[u8]) -> Signature {
        self.key.sign(message)
    }

    fn guard(&self) -> Option<std::sync::MutexGuard<'_, SignGuard>> {
        self.guard
            .as_ref()
            .map(|g| g.lock().unwrap_or_else(|e| e.into_inner()))
    }

    fn status(&self, alert: Option<String>) -> GuardStatus {
        let guard = self.guard();
        GuardStatus {
            paused: guard.as_ref().is_some_and(|g| g.paused()),
            watching: guard.as_ref().is_some_and(|g| g.watching()),
            alert,
        }
    }
}

impl Signer for LocalSigner {
    fn public_key(&self) -> PublicKey {
        self.key.public_key()
    }

    fn sign(&self, request: &SignRequest) -> Result<Signed, String> {
        if let (Some((height, round, step, hash)), Some(mut guard)) =
            (request.position(), self.guard())
        {
            guard.approve(height, round, step, hash)?;
        }
        let chain_id = &self.chain_id;
        let bytes = match request {
            SignRequest::Proposal {
                height,
                round,
                block_hash,
                pol_round,
                timestamp,
            } => proposal_sign_bytes(
                chain_id, *height, *round, block_hash, *pol_round, *timestamp,
            ),
            SignRequest::Vote {
                vote_type,
                height,
                round,
                block_hash,
                timestamp,
            } => vote_sign_bytes(
                chain_id, *vote_type, *height, *round, block_hash, *timestamp,
            ),
            SignRequest::Header(header) => {
                if header.chain_id != *chain_id {
                    return Err(format!("header is for chain {}", header.chain_id));
                }
                if header.producer != self.validator_id() {
                    return Err("header names another producer".to_string());
                }
                header.signable_bytes()
            }
            SignRequest::Vrf { slot, randomness } => {
                let (output, proof) = self.vrf.prove(&vrf_input(chain_id, *slot, randomness));
                return Ok(Signed::Vrf { output, proof });
            }
            SignRequest::Attestation {
                anchor,
                epoch,
                nonce,
            } => crate::attestation::challenge_message(chain_id, anchor, *epoch, nonce),
        };
        Ok(Signed::Signature(self.key.sign(&bytes)))
    }

    fn observe(&self, observation: &Observation) -> Result<GuardStatus, String> {
        let alert = match (observation, self.guard()) {
            (_, None) => None,
            (
                Observation::OwnVote {
                    height,
                    round,
                    vote_type,
                    block_hash,
                },
                Some(mut guard),
            ) => guard.observe(*height, *round, Step::from(*vote_type), *block_hash),
            (
                Observation::Finalized {
                    height,
                    round,
                    block_hash,
                    signed_by_us,
                },
                Some(mut guard),
            ) => guard.finalized_block(*height, *round, *block_hash, *signed_by_us),
            (Observation::SkipWatch, Some(mut guard)) => {
                guard.skip_watch();
                None
            }
            (Observation::Status, Some(_)) => None,
        };
        Ok(self.status(alert))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::Vote;

    const CHAIN: &str = "nexora-test";

    fn key() -> PrivateKey {
        PrivateKey::from_bytes(&[5; 32])
    }

    fn vote(height: u64, block: u8) -> SignRequest {
        SignRequest::Vote {
            vote_type: VoteType::Prevote,
            height,
            round: 0,
            block_hash: Hash([block; 32]),
            timestamp: 7,
        }
    }

    #[test]
    fn signatures_match_what_the_key_signs_directly() {
        let signer = LocalSigner::in_memory(key(), CHAIN);
        let signature = signer.signature(&vote(3, 1)).unwrap();
        let direct = Vote::sign(&key(), CHAIN, VoteType::Prevote, 3, 0, Hash([1; 32]), 7);
        assert_eq!(signature, direct.signature);

        let (output, proof) = signer.vrf(9, Hash([2; 32])).unwrap();
        let input = vrf_input(CHAIN, 9, &Hash([2; 32]));
        assert_eq!(
            key().vrf_key().public_key().verify(&input, &proof),
            Some(output)
        );
    }

    #[test]
    fn the_guard_refuses_a_conflicting_vote_but_not_an_unguarded_signer() {
        let signer = LocalSigner::in_memory(key(), CHAIN);
        signer.sign(&vote(3, 1)).unwrap();
        assert!(
            signer.sign(&vote(3, 2)).is_err(),
            "a second block at the same step"
        );
        assert!(
            signer.sign(&vote(3, 1)).is_ok(),
            "the same vote again is fine"
        );

        let tool = LocalSigner::unguarded(key(), CHAIN);
        tool.sign(&vote(3, 1)).unwrap();
        assert!(tool.sign(&vote(3, 2)).is_ok());
    }

    #[test]
    fn a_header_for_another_chain_or_producer_is_refused() {
        let signer = LocalSigner::in_memory(key(), CHAIN);
        let mut header = crate::storage::conformance::genesis_block().header;
        header.producer = signer.validator_id();
        header.chain_id = "elsewhere".to_string();
        assert!(signer
            .sign(&SignRequest::Header(Box::new(header.clone())))
            .is_err());
        header.chain_id = CHAIN.to_string();
        header.producer = ValidatorId::of(&PrivateKey::from_bytes(&[6; 32]).public_key());
        assert!(signer.sign(&SignRequest::Header(Box::new(header))).is_err());
    }
}
