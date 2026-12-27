//! Verifiable account reads, for clients that do not follow the chain.
//!
//! A node answers `nexora_getAccountProof` with an [`AccountProof`]: the
//! finalized tip's header, the commit that finalized it, the keys and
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

use crate::consensus::finality::verify_commit_with;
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
