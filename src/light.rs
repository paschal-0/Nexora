//! Verifiable account reads, for clients that do not follow the chain.
//!
//! A node answers `nexora_getAccountProof` with an [`AccountProof`]: a
//! finalized block's header (the tip's, or a recent one's while the node
//! keeps its state), the commit that finalized it, the keys and
//! stakes of the validators who voted on it, the account, and its path in
//! the state tree. [`AccountProof::verify`] checks that:
//!
//! 1. the voters are the ones the client trusts ([`voters_commitment`]
//!    equals a hash it got elsewhere: a second node, an explorer, a
//!    published checkpoint);
//! 2. the commit carries more than two thirds of their stake, for this
//!    header, on this chain;
//! 3. the path leads from the account (or its absence) to the header's
//!    `state_root`.
//!
//! The voter commitment changes only when the eligible set or a stake
//! changes (at an epoch boundary, or on a slash), so a client can keep one
//! for a while. A node cannot then lie about a balance without forging
//! signatures from more than two thirds of the stake.
//!
//! **Following the validators.** A client that stays online keeps a
//! [`TrustedState`] and moves it to the tip with [`LightBlock`]s
//! (`nexora_getLightBlock`). A light block carries the full set that voted
//! on the tip, which the header's `consensus_root` commits to, so the
//! client learns the new voters from the header itself. Moving from the
//! trusted block to:
//!
//! - **the next block**: exact. The trusted header committed to the set
//!   that votes next, and the new block's voters must be that set.
//! - **a later block**: validators the client trusts holding more than a
//!   third of their stake must have signed the new block's commit. Fewer
//!   than a third of any set is assumed faulty, so at least one honest
//!   validator vouches for it. This holds only while their stake is still
//!   bonded and slashable, so a trusted state expires after a trusting
//!   period shorter than the unbonding period; after that, anchor anew.
//!
//! Light blocks are served for the tip only, so a client keeps up by
//! updating at least once per trusting period, and more often while the
//! set changes quickly.

use crate::consensus::finality::{signed_power, verify_commit_with};
use crate::crypto::keys::PublicKey;
use crate::crypto::{Address, Hash};
use crate::encoding::{domain, Encoder};
use crate::smt::SmtProof;
use crate::state::{account_leaf_hash, state_key};
use crate::types::account::Account;
use crate::types::block::{BlockHeader, CommitInfo};
use crate::types::validator::ValidatorId;
use crate::validators::ValidatorSet;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// A validator as a light client needs it: who, its key, its voting power.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Voter {
    pub id: ValidatorId,
    pub public_key: PublicKey,
    pub stake: u128,
}

/// The eligible members of `set`, sorted by id.
pub fn voters_of(set: &ValidatorSet) -> Vec<Voter> {
    let mut voters: Vec<Voter> = set
        .eligible()
        .into_iter()
        .map(|v| Voter {
            id: v.id,
            public_key: v.public_key,
            stake: v.stake,
        })
        .collect();
    voters.sort_by_key(|v| v.id.0 .0);
    voters
}

/// A hash of `voters` (in the order [`voters_of`] gives) for clients to
/// compare against a trusted one.
pub fn voters_commitment(voters: &[Voter]) -> Hash {
    let mut e = Encoder::new(domain::VOTERS);
    e.u32(voters.len() as u32);
    for v in voters {
        e.fixed(&v.id.0 .0)
            .fixed(&v.public_key.to_bytes())
            .u128(v.stake);
    }
    e.digest()
}

/// An account read a client can check (see the module docs).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccountProof {
    pub header: BlockHeader,
    pub commit: CommitInfo,
    pub voters: Vec<Voter>,
    pub address: Address,
    /// `None` when the address holds no account.
    pub account: Option<Account>,
    pub proof: SmtProof,
}

impl AccountProof {
    /// Check the proof against the voters the client trusts, and return the
    /// account (an empty one when the address holds none).
    pub fn verify(&self, chain_id: &str, trusted_voters: &Hash) -> Result<Account, String> {
        if voters_commitment(&self.voters) != *trusted_voters {
            return Err("the proof's validators are not the ones you trust".to_string());
        }
        if self.header.chain_id != chain_id {
            return Err(format!(
                "the proof is for chain '{}', not '{chain_id}'",
                self.header.chain_id
            ));
        }
        if self.commit.height != self.header.height || self.commit.block_hash != self.header.hash()
        {
            return Err("the commit is not for the proof's block".to_string());
        }
        let voters: HashMap<ValidatorId, (PublicKey, u128)> = self
            .voters
            .iter()
            .map(|v| (v.id, (v.public_key, v.stake)))
            .collect();
        verify_commit_with(&self.commit, chain_id, &voters)
            .map_err(|err| format!("the block is not finalized by those validators: {err}"))?;
        let value = self
            .account
            .as_ref()
            .map(|account| account_leaf_hash(&self.address, account));
        if !self.proof.verify(
            &self.header.state_root,
            &state_key(&self.address),
            value.as_ref(),
        ) {
            return Err("the account does not match the block's state root".to_string());
        }
        Ok(self.account.clone().unwrap_or_else(Account::empty))
    }
}

/// How far ahead of the client's clock a header's time may be.
pub const MAX_CLOCK_DRIFT_MS: u64 = 10_000;

fn voter_map(voters: &[Voter]) -> HashMap<ValidatorId, (PublicKey, u128)> {
    voters
        .iter()
        .map(|v| (v.id, (v.public_key, v.stake)))
        .collect()
}

/// What a node serves for a light client to move its trust to the tip.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LightBlock {
    pub header: BlockHeader,
    pub commit: CommitInfo,
    /// The whole set that voted on `header`; its eligible members are the
    /// voters.
    pub voters: ValidatorSet,
    /// The rest of what `header.consensus_root` commits to: the set after
    /// the block (which votes on the next one), the scorer, the beacon and
    /// the NXR burned so far.
    pub next_validators: Hash,
    pub scorer: Hash,
    pub beacon: Hash,
    pub total_burned: u128,
}

impl LightBlock {
    pub fn height(&self) -> u64 {
        self.header.height
    }

    /// Encode for the wire (bincode).
    pub fn encode(&self) -> Vec<u8> {
        bincode::serialize(self).expect("a light block serializes")
    }

    /// Decode untrusted bytes. Decoding never reads or allocates past
    /// `bytes`, and refuses anything left over.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        use bincode::Options;
        bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(bytes.len() as u64)
            .reject_trailing_bytes()
            .deserialize(bytes)
            .map_err(|err| format!("not a light block: {err}"))
    }

    /// Check the block on its own terms and return its voters: the voter
    /// set is the one the header commits to, and the commit carries more
    /// than two thirds of it. Says nothing yet about whether to trust
    /// those voters (see [`TrustedState::update`]).
    pub fn verify(&self, chain_id: &str) -> Result<Vec<Voter>, String> {
        if self.header.chain_id != chain_id {
            return Err(format!(
                "the block is for chain '{}', not '{chain_id}'",
                self.header.chain_id
            ));
        }
        if self.commit.height != self.header.height || self.commit.block_hash != self.header.hash()
        {
            return Err("the commit is not for the block".to_string());
        }
        let root = crate::snapshot::consensus_root_of(
            &self.next_validators,
            &self.scorer,
            &self.beacon,
            self.total_burned,
            &self.voters.commitment(),
        );
        if root != self.header.consensus_root {
            return Err("the validator set is not the one the block commits to".to_string());
        }
        let voters = voters_of(&self.voters);
        verify_commit_with(&self.commit, chain_id, &voter_map(&voters))
            .map_err(|err| format!("the block is not finalized by its validators: {err}"))?;
        Ok(voters)
    }
}

/// How [`TrustedState::update`] moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Update {
    /// Already at that block.
    Unchanged,
    /// To the next block, checked exactly.
    Next,
    /// Past `skipped` blocks, on the word of the validators trusted before.
    Skipped { skipped: u64 },
}

/// What a light client trusts: one finalized block and its voters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedState {
    pub chain_id: String,
    pub height: u64,
    pub block_hash: Hash,
    /// The trusted header's timestamp, Unix ms.
    pub time_ms: u64,
    pub voters: Vec<Voter>,
    /// Commitment to the set that votes on the next block.
    pub next_validators: Hash,
}

impl TrustedState {
    /// Start trusting `block`, whose voters the client knows from
    /// elsewhere by their commitment (`voters_commitment` from a second
    /// node, an explorer or a published checkpoint).
    pub fn anchor(
        block: &LightBlock,
        chain_id: &str,
        trusted_voters: &Hash,
    ) -> Result<Self, String> {
        let voters = block.verify(chain_id)?;
        if voters_commitment(&voters) != *trusted_voters {
            return Err("the block's validators are not the ones you trust".to_string());
        }
        Ok(Self::at(block, voters))
    }

    fn at(block: &LightBlock, voters: Vec<Voter>) -> Self {
        TrustedState {
            chain_id: block.header.chain_id.clone(),
            height: block.header.height,
            block_hash: block.header.hash(),
            time_ms: block.header.timestamp,
            voters,
            next_validators: block.next_validators,
        }
    }

    /// Commitment to the trusted voters, as [`AccountProof::verify`] takes.
    pub fn voters_commitment(&self) -> Hash {
        voters_commitment(&self.voters)
    }

    /// Has the trusted state outlived `trusting_period_ms` at `now_ms`?
    pub fn expired(&self, now_ms: u64, trusting_period_ms: u64) -> bool {
        now_ms > self.time_ms.saturating_add(trusting_period_ms)
    }

    /// Move trust to `block` (see the module docs). On error nothing
    /// changes.
    pub fn update(
        &mut self,
        block: &LightBlock,
        now_ms: u64,
        trusting_period_ms: u64,
    ) -> Result<Update, String> {
        let header = &block.header;
        if header.height < self.height {
            return Err(format!(
                "the block (height {}) is older than the one you trust ({})",
                header.height, self.height
            ));
        }
        if header.height == self.height {
            return if header.hash() == self.block_hash {
                Ok(Update::Unchanged)
            } else {
                Err(format!(
                    "a different block at trusted height {}: the node follows another \
                     chain, or its validators signed two blocks",
                    self.height
                ))
            };
        }
        if self.expired(now_ms, trusting_period_ms) {
            return Err(
                "the trusted block is older than the trusting period: the validators \
                 you trust may have unbonded since, so anchor anew"
                    .to_string(),
            );
        }
        if header.timestamp <= self.time_ms {
            return Err("the block is not later than the one you trust".to_string());
        }
        if header.timestamp > now_ms.saturating_add(MAX_CLOCK_DRIFT_MS) {
            return Err("the block is from the future (check your clock)".to_string());
        }
        let voters = block.verify(&self.chain_id)?;
        let update = if header.height == self.height + 1 {
            if header.parent_hash != self.block_hash {
                return Err("the block does not follow the one you trust".to_string());
            }
            if block.voters.commitment() != self.next_validators {
                return Err(
                    "the block's validators are not the ones the trusted block named".to_string(),
                );
            }
            Update::Next
        } else {
            let trusted = voter_map(&self.voters);
            let total: u128 = trusted.values().map(|(_, stake)| stake).sum();
            let vouching = signed_power(&block.commit, &self.chain_id, &trusted);
            if vouching.saturating_mul(3) <= total {
                return Err(
                    "too few of the validators you trust signed the block: update more \
                     often, or anchor anew"
                        .to_string(),
                );
            }
            Update::Skipped {
                skipped: header.height - self.height - 1,
            }
        };
        *self = Self::at(block, voters);
        Ok(update)
    }
}
