//! Slot-driven block production.
//!
//! [`Node::tick`] does one slot's work at a given wall-clock time and returns
//! what happened. It contains all the logic and no I/O beyond the chain's own
//! storage, so tests drive it with synthetic timestamps. [`Node::run`] is a
//! thin loop that calls `tick` at each slot boundary.

use crate::chain::Blockchain;
use crate::consensus::{FinalityRound, Vote, VoteType};
use crate::crypto::{Address, PrivateKey};
use crate::storage::Storage;
use crate::types::validator::ValidatorId;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The chain, shared between the producer loop and the RPC server.
pub type SharedChain<S> = Arc<Mutex<Blockchain<S>>>;

/// Wall-clock time in Unix milliseconds.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// What one tick did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TickOutcome {
    /// Genesis time has not arrived yet.
    BeforeGenesis,
    /// This slot already has a block.
    SlotAlreadyFilled { slot: u64 },
    /// The tip still lacks a commit and this node cannot supply a quorum
    /// alone. Multi-validator chains need the P3 network.
    AwaitingCommit { height: u64 },
    /// Another validator owns this slot.
    NotOurSlot { slot: u64, producer: ValidatorId },
    /// No eligible producer exists.
    NoEligibleProducer { slot: u64 },
    /// This node produced and imported a block.
    Produced { height: u64, slot: u64, txs: usize },
}

pub struct Node<S: Storage> {
    chain: SharedChain<S>,
    key: Option<PrivateKey>,
}

impl<S: Storage> Node<S> {
    /// `key` is this node's validator key, or `None` for a non-validating node.
    pub fn new(chain: Blockchain<S>, key: Option<PrivateKey>) -> Self {
        Node {
            chain: Arc::new(Mutex::new(chain)),
            key,
        }
    }

    /// Shared handle to the chain, for the RPC server.
    pub fn chain(&self) -> SharedChain<S> {
        Arc::clone(&self.chain)
    }

    fn lock(&self) -> MutexGuard<'_, Blockchain<S>> {
        self.chain
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn validator_id(&self) -> Option<ValidatorId> {
        self.key
            .as_ref()
            .map(|k| ValidatorId::from_address(Address::from_public_key(&k.public_key())))
    }

    /// Do one slot's work at time `now_ms`:
    /// 1. If the tip lacks a commit and we are a validator, precommit it.
    ///    That only completes the commit if our stake alone exceeds ⅔.
    /// 2. If we lead the current slot, produce and import a block.
    pub fn tick(&self, now_ms: u64) -> Result<TickOutcome, String> {
        let mut chain = self.lock();
        let Some(slot) = chain.slot_at(now_ms) else {
            return Ok(TickOutcome::BeforeGenesis);
        };

        if chain.height() > 0 && chain.tip_commit().is_none() {
            let height = chain.height();
            let committed = match &self.key {
                Some(key)
                    if chain
                        .validators
                        .get(&self.validator_id().unwrap())
                        .is_some() =>
                {
                    // Single-process stand-in for the P2 consensus state
                    // machine: one round, our own vote only.
                    let chain_id = chain.config.chain_id.clone();
                    let vote = Vote::sign(
                        key,
                        &chain_id,
                        VoteType::Precommit,
                        height,
                        0,
                        chain.tip().hash(),
                        now_ms,
                    );
                    let mut round = FinalityRound::new(chain_id, height, 0, &chain.validators);
                    match round.submit_vote(vote)? {
                        Some(commit) => {
                            chain.record_commit(commit)?;
                            true
                        }
                        None => false,
                    }
                }
                _ => false,
            };
            if !committed {
                return Ok(TickOutcome::AwaitingCommit { height });
            }
        }

        if slot <= chain.tip().header.slot {
            return Ok(TickOutcome::SlotAlreadyFilled { slot });
        }
        let Some((_, producer)) = chain.expected_producer(slot) else {
            return Ok(TickOutcome::NoEligibleProducer { slot });
        };
        let key = match &self.key {
            Some(key) if self.validator_id() == Some(producer) => key,
            _ => return Ok(TickOutcome::NotOurSlot { slot, producer }),
        };

        let block = chain.produce_next_block(key, now_ms)?;
        let height = block.header.height;
        let txs = block.transactions.len();
        chain.import_block(block, now_ms)?;
        Ok(TickOutcome::Produced { height, slot, txs })
    }

    /// Tick at every slot boundary until `shutdown` resolves.
    pub async fn run(&self, shutdown: impl Future<Output = ()>) {
        tokio::pin!(shutdown);
        loop {
            let now = now_ms();
            match self.tick(now) {
                Ok(TickOutcome::Produced { height, slot, txs }) => {
                    log::info!("produced block #{height} (slot {slot}, {txs} txs)")
                }
                Ok(TickOutcome::AwaitingCommit { height }) => {
                    log::warn!("block #{height} awaits a commit this node cannot complete alone")
                }
                Ok(outcome) => log::debug!("tick: {outcome:?}"),
                Err(err) => log::error!("tick failed: {err}"),
            }

            let next_slot_start = {
                let chain = self.lock();
                let next_slot = chain.slot_at(now).map_or(0, |slot| slot + 1);
                chain.slot_start(next_slot)
            };
            let wait = next_slot_start.saturating_sub(now_ms()).max(1);
            tokio::select! {
                _ = &mut shutdown => break,
                _ = tokio::time::sleep(Duration::from_millis(wait)) => {}
            }
        }
    }
}
