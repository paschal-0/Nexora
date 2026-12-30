//! Single-process blockchain kernel.
//!
//! Owns state, blocks, mempool, validators, deterministic producer
//! selection, transaction execution, block validation, slashing and finality
//! bookkeeping. The consensus driver (`node::consensus`) runs on top of it.
//!
//! ## Slots
//!
//! Slots are leader-election ticks: round `r` of the next height is led by
//! the PoRA leader of slot `tip.slot + 1 + r`. A block names its slot; its
//! timestamp only has to be after its parent's.
//!
//! ## Epochs
//!
//! `epoch = slot / slots_per_epoch`. Crossing into a new epoch, applied by
//! the first block of that epoch:
//! - closes the previous epoch's activity into scores ([`ActivityScorer`]);
//! - rolls the randomness beacon ([`RandomnessBeacon`]);
//! - judges the closing epoch's region claims, slashing validators that kept
//!   failing attestation ([`crate::attestation`]);
//! - applies pending validator-set changes (registrations, exits, unjails)
//!   and refunds completed unbondings ([`ValidatorSet::apply_epoch_transition`]).
//!
//! ## Producer eligibility
//!
//! A slot's leader is drawn from its seed (cluster by activity with the 5%
//! floor, then validator by stake). The producer proves its slot with an
//! sr25519 VRF over the slot input; the output feeds the beacon.
//!
//! ## Accountability
//!
//! Blocks carry evidence of misbehaviour (double votes, double proposals,
//! false activity proofs), which burns stake and jails the offender at once.
//! Every block also checks who precommitted its parent: a validator missing
//! from `max_consecutive_missed_slots` commits in a row is slashed for
//! downtime.
//!
//! ## Finality
//!
//! A block at height `h >= 2` must carry, as `last_commit`, a BFT commit
//! proving more than ⅔ of voting power precommitted block `h - 1`. Collected
//! commits are submitted through [`Blockchain::record_commit`].

use crate::config::ChainConfig;
use crate::consensus::finality::vote_sign_bytes;
use crate::consensus::{
    verify_commit, ActivityScorer, RandomnessBeacon, SlotScheduler, Vote, VoteType,
};
use crate::crypto::hash::{merkle_root, Hash};
use crate::crypto::keys::{PrivateKey, Signature};
use crate::crypto::Address;
use crate::economics;
use crate::encoding::{domain, Encoder};
use crate::execution::{ExecutionEngine, TransactionReceipt};
use crate::genesis::GenesisConfig;
use crate::mempool::Mempool;
use crate::protocol::{self, Feature};
use crate::signer::{LocalSigner, SignRequest, Signer};
use crate::snapshot::{self, Snapshot, SnapshotStream, SnapshotTail};
use crate::staking::{self, staking_address, StakingContext};
use crate::state::WorldState;
use crate::storage::{ChainMetadata, InMemoryStorage, Storage};
use crate::types::account::Account;
use crate::types::activity::ActivityProof;
use crate::types::block::{
    commit_hash, evidence_root, Block, BlockHeader, CommitInfo, CommitSignature, Evidence, VrfProof,
};
use crate::types::cluster::ClusterId;
use crate::types::transaction::SignedTransaction;
use crate::types::validator::{SlashReason, ValidatorId, ValidatorInfo};
use crate::validators::ValidatorSet;

/// Most evidence one block carries.
pub const MAX_EVIDENCE_PER_BLOCK: usize = 16;

/// Skipped leader slots one block records; older ones in a longer gap go
/// unrecorded. Bounds the work a block with a far-future slot can cause.
pub const MAX_LIVENESS_SLOTS: u64 = 64;

/// Evidence held for inclusion, at most.
const MAX_EVIDENCE_POOL: usize = 256;

/// Bytes the slot VRF is evaluated on.
pub fn vrf_input(chain_id: &str, slot: u64, epoch_randomness: &Hash) -> Vec<u8> {
    let mut e = Encoder::new(domain::VRF_INPUT);
    e.str(chain_id).u64(slot).hash(epoch_randomness);
    e.finish()
}

/// Consensus inputs for one slot, after any pending epoch transition.
struct SlotView {
    epoch: u64,
    scorer: ActivityScorer,
    beacon: RandomnessBeacon,
    slot_seed: Hash,
    /// The validator set in effect for the slot's epoch.
    validators: ValidatorSet,
    /// Stake returned to operators by the epoch transition, if any.
    refunds: Vec<(Address, u128)>,
    /// Stake burned by the epoch transition (false region claims).
    burned: u128,
}

/// Result of executing a block on top of the tip.
struct BlockExecution {
    state: WorldState,
    receipts: Vec<TransactionReceipt>,
    burned: u128,
    scorer: ActivityScorer,
    validators: ValidatorSet,
    /// Gas used by the successful transactions.
    gas_used: u64,
}

/// Everything `apply_block` needs, computed once during validation.
struct GenesisParts {
    /// The genesis accounts as the state holds them, in address order.
    accounts: Vec<(Address, Account)>,
    validators: ValidatorSet,
    scorer: ActivityScorer,
    block: Block,
    beacon: RandomnessBeacon,
}

struct ValidatedBlock {
    execution: BlockExecution,
    beacon: RandomnessBeacon,
}

/// A running Nexora chain backed by a storage implementation.
pub struct Blockchain<S: Storage = InMemoryStorage> {
    pub config: ChainConfig,
    pub state: WorldState,
    pub mempool: Mempool,
    /// The validator set after the tip: it votes on the next height.
    pub validators: ValidatorSet,
    storage: S,
    tip_block: Block,
    genesis_timestamp: u64,
    scorer: ActivityScorer,
    beacon: RandomnessBeacon,
    total_burned: u128,
    finalized_height: u64,
    tip_commit: Option<CommitInfo>,
    /// The set that voted on the tip (see `ChainMetadata::tip_voters`).
    tip_voters: ValidatorSet,
    /// Misbehaviour evidence waiting to be included in a block we produce.
    evidence_pool: Vec<Evidence>,
    /// Recent finalized states, oldest first, for proofs below the tip.
    history: std::collections::VecDeque<FinalizedState>,
    /// How many finalized states below the tip `history` keeps.
    state_history: usize,
}

/// Finalized states kept below the tip by default, for account proofs at
/// recent heights. About a minute of blocks.
pub const DEFAULT_STATE_HISTORY: usize = 64;

/// A finalized block's state, as an account proof at its height needs it.
/// The state is a view: for a durable store it holds only what later
/// blocks overwrote, in memory, until it is dropped.
struct FinalizedState {
    header: BlockHeader,
    commit: CommitInfo,
    voters: Vec<crate::light::Voter>,
    state: WorldState,
}

impl Blockchain<InMemoryStorage> {
    pub fn new(config: ChainConfig, genesis: GenesisConfig) -> Result<Self, String> {
        Self::bootstrap(config, genesis, InMemoryStorage::new())
    }
}

impl<S: Storage> Blockchain<S> {
    pub fn bootstrap(
        config: ChainConfig,
        genesis: GenesisConfig,
        mut storage: S,
    ) -> Result<Self, String> {
        if config.chain_id != genesis.chain_id {
            return Err("Config chain_id does not match genesis chain_id".to_string());
        }
        if config.slot_duration_ms == 0 || config.slots_per_epoch == 0 {
            return Err("Slot duration and slots per epoch must be non-zero".to_string());
        }
        economics::check(&config)?;
        protocol::check_schedule(&config)?;
        if storage.is_initialized() {
            return Err("Storage is already initialized".to_string());
        }
        let GenesisParts {
            accounts,
            validators,
            scorer,
            block: genesis_block,
            beacon,
        } = Self::genesis_parts(&config, genesis)?;
        // Written in batches by durable stores: a large genesis is never
        // held as a tree.
        let state = storage.import_state(&mut accounts.into_iter().map(Ok))?;
        debug_assert_eq!(state.state_root(), genesis_block.header.state_root);

        let metadata = ChainMetadata {
            chain_id: config.chain_id.clone(),
            tip_height: 0,
            tip_hash: genesis_block.hash(),
            state_root: state.state_root(),
            beacon: beacon.clone(),
            total_burned: 0,
            finalized_height: 0,
            tip_commit: None,
            tip_voters: validators.clone(),
        };
        storage
            .commit_chain_snapshot(
                genesis_block.clone(),
                Vec::new(),
                state.clone(),
                validators.clone(),
                scorer.clone(),
                metadata,
            )
            .map_err(|err| err.to_string())?;
        let state = storage.committed_state(state);

        Ok(Blockchain {
            mempool: Mempool::new(config.max_txs_per_block * 10),
            config,
            state,
            tip_voters: validators.clone(),
            validators,
            storage,
            genesis_timestamp: genesis_block.header.timestamp,
            tip_block: genesis_block,
            scorer,
            beacon,
            total_burned: 0,
            finalized_height: 0,
            tip_commit: None,
            evidence_pool: Vec::new(),
            history: std::collections::VecDeque::new(),
            state_history: DEFAULT_STATE_HISTORY,
        })
    }

    /// Start a chain from a snapshot instead of replaying it from genesis.
    /// `trusted` is the hash of the snapshot's block, from a source the
    /// operator trusts (see [`crate::snapshot`]). The new store holds the
    /// genesis block and the snapshot block; the blocks between are not
    /// fetched, so this node cannot serve them to peers.
    pub fn restore(
        config: ChainConfig,
        genesis: GenesisConfig,
        storage: S,
        snapshot: Snapshot,
        trusted: Hash,
    ) -> Result<Self, String> {
        if config.chain_id != genesis.chain_id {
            return Err("Config chain_id does not match genesis chain_id".to_string());
        }
        if storage.is_initialized() {
            return Err("Storage is already initialized".to_string());
        }
        protocol::check_schedule(&config)?;
        snapshot.verify(&config.chain_id, trusted)?;
        let genesis_block = Self::genesis_parts(&config, genesis)?.block;
        if snapshot.block.header.timestamp <= genesis_block.header.timestamp {
            return Err("Snapshot block is not after genesis".to_string());
        }

        let Snapshot {
            block,
            state,
            validators,
            scorer,
            beacon,
            total_burned,
            voters,
        } = snapshot;
        let tail = SnapshotTail {
            validators,
            scorer,
            beacon,
            total_burned,
            voters,
        };
        Self::restored(config, storage, genesis_block, block, state, tail)
    }

    /// [`Self::restore`] from a snapshot as downloaded, without decoding it
    /// into memory: the accounts go to the store in batches as they are
    /// read, and only their leaf hashes are kept to check the root. The
    /// snapshot block is checked against `trusted` before any account is
    /// read. If the snapshot turns out bad the imported accounts are wiped
    /// and the store stays uninitialized.
    pub fn restore_encoded(
        config: ChainConfig,
        genesis: GenesisConfig,
        mut storage: S,
        bytes: &[u8],
        trusted: Hash,
    ) -> Result<Self, String> {
        if config.chain_id != genesis.chain_id {
            return Err("Config chain_id does not match genesis chain_id".to_string());
        }
        if storage.is_initialized() {
            return Err("Storage is already initialized".to_string());
        }
        protocol::check_schedule(&config)?;
        let mut stream = SnapshotStream::open(bytes, &config.chain_id, trusted)?;
        let genesis_block = Self::genesis_parts(&config, genesis)?.block;
        if stream.block.header.timestamp <= genesis_block.header.timestamp {
            return Err("Snapshot block is not after genesis".to_string());
        }

        let imported = storage.import_state(&mut stream).and_then(|state| {
            let (block, tail) = stream.finish()?;
            snapshot::verify_state_root(&block, state.state_root())?;
            Ok((block, state, tail))
        });
        match imported {
            Ok((block, state, tail)) => {
                Self::restored(config, storage, genesis_block, block, state, tail)
            }
            Err(err) => {
                // Leave nothing of a bad snapshot behind.
                if let Err(wipe) = storage.save_state(WorldState::new()) {
                    log::warn!("could not wipe the accounts of a bad snapshot: {wipe}");
                }
                Err(err)
            }
        }
    }

    /// Store a verified snapshot's chain on top of the genesis block.
    fn restored(
        config: ChainConfig,
        mut storage: S,
        genesis_block: Block,
        block: Block,
        state: WorldState,
        tail: SnapshotTail,
    ) -> Result<Self, String> {
        let SnapshotTail {
            validators,
            mut scorer,
            beacon,
            total_burned,
            voters,
        } = tail;
        scorer.set_config(config.clone());
        // The checkpoint is trusted, so it counts as final.
        let height = block.header.height;
        let metadata = ChainMetadata {
            chain_id: config.chain_id.clone(),
            tip_height: height,
            tip_hash: block.hash(),
            state_root: state.state_root(),
            beacon: beacon.clone(),
            total_burned,
            finalized_height: height,
            tip_commit: None,
            tip_voters: voters.clone(),
        };
        storage
            .put_block(genesis_block.clone())
            .map_err(|err| err.to_string())?;
        storage
            .commit_chain_snapshot(
                block.clone(),
                Vec::new(),
                state.clone(),
                validators.clone(),
                scorer.clone(),
                metadata,
            )
            .map_err(|err| err.to_string())?;
        let state = storage.committed_state(state);

        Ok(Blockchain {
            mempool: Mempool::new(config.max_txs_per_block * 10),
            config,
            state,
            validators,
            storage,
            tip_block: block,
            genesis_timestamp: genesis_block.header.timestamp,
            scorer,
            beacon,
            total_burned,
            finalized_height: height,
            tip_commit: None,
            tip_voters: voters,
            evidence_pool: Vec::new(),
            history: std::collections::VecDeque::new(),
            state_history: DEFAULT_STATE_HISTORY,
        })
    }

    /// The chain as of the tip. O(1) in the number of accounts; encoding the
    /// result is what costs.
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            block: self.tip_block.clone(),
            state: self.state.clone(),
            validators: self.validators.clone(),
            scorer: self.scorer.clone(),
            beacon: self.beacon.clone(),
            total_burned: self.total_burned,
            voters: self.tip_voters.clone(),
        }
    }

    /// The genesis state, validator set, scorer, block and beacon.
    fn genesis_parts(config: &ChainConfig, genesis: GenesisConfig) -> Result<GenesisParts, String> {
        // As `WorldState::with_genesis_accounts` would hold them: a later
        // entry for an address replaces an earlier one, and empty accounts
        // are not kept.
        let mut balances = std::collections::BTreeMap::new();
        for account in &genesis.accounts {
            balances.insert(account.address, account.balance);
        }
        let accounts: Vec<(Address, Account)> = balances
            .into_iter()
            .filter(|(_, balance)| *balance > 0)
            .map(|(address, balance)| (address, Account::new(balance)))
            .collect();
        let state_root = crate::state::disk::root_of(accounts.iter().map(|(a, acc)| (a, acc)));

        let mut validators = ValidatorSet::new();
        for validator in genesis.validators {
            let mut info = ValidatorInfo::new(
                validator.public_key,
                validator.vrf_public_key,
                validator.operator,
                validator.cluster_id,
                validator.stake,
                genesis.timestamp,
            );
            if let Some(endpoint) = validator.attest_endpoint {
                staking::check_endpoint(&endpoint)?;
                info.attest_endpoint = Some(endpoint);
            }
            let id = validators.register(info)?;
            validators.bond(id)?;
        }
        for anchor in genesis.anchors {
            if anchor.cluster_id.0 >= config.max_clusters {
                return Err(format!(
                    "Anchor {} is in a cluster that does not exist",
                    anchor.name
                ));
            }
            validators.attestation.add_anchor(anchor)?;
        }

        let active_clusters = Self::active_clusters_from(&validators);
        let scorer = ActivityScorer::new(config.clone(), &active_clusters);
        let proof = ActivityProof::new(0, scorer.scores().to_vec(), Hash::ZERO);
        let mut genesis_block = Block::genesis(&genesis.chain_id, genesis.timestamp, proof);
        genesis_block.header.state_root = state_root;
        genesis_block.header.base_fee = config.min_base_fee;
        let beacon = RandomnessBeacon::new(&genesis_block.hash());
        Ok(GenesisParts {
            accounts,
            validators,
            scorer,
            block: genesis_block,
            beacon,
        })
    }

    pub fn open(config: ChainConfig, storage: S) -> Result<Self, String> {
        if !storage.is_initialized() {
            return Err("Storage is not initialized".to_string());
        }

        let metadata = storage.load_metadata().map_err(|err| err.to_string())?;
        if metadata.chain_id != config.chain_id {
            return Err("Stored chain_id does not match config chain_id".to_string());
        }
        protocol::check_schedule(&config)?;

        let (tip_height, tip_hash) = storage
            .canonical_tip()
            .map_err(|err| err.to_string())?
            .ok_or_else(|| "Storage has no canonical tip".to_string())?;
        if tip_height != metadata.tip_height || tip_hash != metadata.tip_hash {
            return Err("Storage metadata does not match canonical tip".to_string());
        }

        let tip_block = storage
            .get_block_by_hash(tip_hash)
            .map_err(|err| err.to_string())?
            .ok_or_else(|| "Canonical tip block is missing".to_string())?;
        if tip_block.header.height != tip_height {
            return Err("Canonical tip height does not match stored block".to_string());
        }
        let genesis_timestamp = storage
            .get_block_by_height(0)
            .map_err(|err| err.to_string())?
            .ok_or_else(|| "Genesis block is missing".to_string())?
            .header
            .timestamp;

        let state = storage.load_state().map_err(|err| err.to_string())?;
        if state.state_root() != metadata.state_root {
            return Err("Stored state root does not match metadata".to_string());
        }

        Ok(Blockchain {
            mempool: Mempool::new(config.max_txs_per_block * 10),
            config: config.clone(),
            state,
            validators: storage.load_validators().map_err(|err| err.to_string())?,
            scorer: {
                let mut scorer = storage
                    .load_activity_scorer()
                    .map_err(|err| err.to_string())?;
                scorer.set_config(config.clone());
                scorer
            },
            storage,
            tip_block,
            genesis_timestamp,
            beacon: metadata.beacon,
            total_burned: metadata.total_burned,
            finalized_height: metadata.finalized_height,
            tip_commit: metadata.tip_commit,
            tip_voters: metadata.tip_voters,
            evidence_pool: Vec::new(),
            history: std::collections::VecDeque::new(),
            state_history: DEFAULT_STATE_HISTORY,
        })
    }

    pub fn height(&self) -> u64 {
        self.tip().header.height
    }

    pub fn tip(&self) -> &Block {
        &self.tip_block
    }

    /// Highest height proven final by a verified commit.
    pub fn finalized_height(&self) -> u64 {
        self.finalized_height
    }

    /// Verified commit for the tip, if one has been recorded.
    pub fn tip_commit(&self) -> Option<&CommitInfo> {
        self.tip_commit.as_ref()
    }

    /// The validator set that voted on the tip.
    pub fn tip_voters(&self) -> &ValidatorSet {
        &self.tip_voters
    }

    /// The epoch the tip is in.
    pub fn epoch(&self) -> u64 {
        self.tip().header.slot / self.config.slots_per_epoch
    }

    /// The slot containing `timestamp_ms`, or `None` before genesis.
    pub fn slot_at(&self, timestamp_ms: u64) -> Option<u64> {
        timestamp_ms
            .checked_sub(self.genesis_timestamp)
            .map(|elapsed| elapsed / self.config.slot_duration_ms)
    }

    /// First millisecond of `slot`.
    pub fn slot_start(&self, slot: u64) -> u64 {
        self.genesis_timestamp
            .saturating_add(slot.saturating_mul(self.config.slot_duration_ms))
    }

    pub fn block_by_height(&self, height: u64) -> Result<Option<Block>, String> {
        self.storage
            .get_block_by_height(height)
            .map_err(|err| err.to_string())
    }

    pub fn block_by_hash(&self, hash: Hash) -> Result<Option<Block>, String> {
        self.storage
            .get_block_by_hash(hash)
            .map_err(|err| err.to_string())
    }

    pub fn receipts_by_height(
        &self,
        height: u64,
    ) -> Result<Option<Vec<TransactionReceipt>>, String> {
        self.storage
            .get_receipts_by_height(height)
            .map_err(|err| err.to_string())
    }

    /// An included transaction: its block, position and receipt.
    pub fn transaction_by_hash(
        &self,
        tx_hash: Hash,
    ) -> Result<Option<(Block, usize, Option<TransactionReceipt>)>, String> {
        let Some(location) = self
            .storage
            .get_tx_location(tx_hash)
            .map_err(|err| err.to_string())?
        else {
            return Ok(None);
        };
        let Some(block) = self.block_by_hash(location.block_hash)? else {
            return Ok(None);
        };
        let index = location.index as usize;
        if block.transactions.get(index).map(|tx| tx.hash()) != Some(tx_hash) {
            return Ok(None);
        }
        let receipt = self
            .receipts_by_block_hash(location.block_hash)?
            .and_then(|receipts| receipts.get(index).cloned());
        Ok(Some((block, index, receipt)))
    }

    /// Delete old blocks so that only the last `keep` finalized blocks (and
    /// genesis) stay, at most `max` per call. Returns how many went. The
    /// state, validators and everything consensus needs live outside the
    /// blocks; what is lost is serving old blocks to syncing peers and RPC
    /// lookups of old blocks and transactions.
    pub fn prune(&mut self, keep: u64, max: usize) -> Result<usize, String> {
        let keep = keep.max(1);
        let below = (self.finalized_height() + 1).saturating_sub(keep);
        if below <= 1 {
            return Ok(0);
        }
        self.storage
            .prune_blocks(below, max)
            .map_err(|err| err.to_string())
    }

    /// The lowest height above genesis whose block this node still holds.
    pub fn earliest_block(&self) -> Result<Option<u64>, String> {
        self.storage.earliest_block().map_err(|err| err.to_string())
    }

    /// The heights history backfill should fetch next, `(from, to)`
    /// inclusive and at most `max` of them: just below the earliest block
    /// held, down to genesis or, when pruning keeps `keep` blocks (0: all),
    /// down to where the pruner would delete. `None` once nothing is missing.
    pub fn history_gap(&self, keep: u64, max: u64) -> Result<Option<(u64, u64)>, String> {
        let Some(earliest) = self.earliest_block()? else {
            return Ok(None);
        };
        let floor = if keep == 0 {
            1
        } else {
            (self.finalized_height() + 1).saturating_sub(keep).max(1)
        };
        if earliest <= floor {
            return Ok(None);
        }
        let to = earliest - 1;
        let from = to.saturating_sub(max.max(1) - 1).max(floor);
        Ok(Some((from, to)))
    }

    /// Verify blocks fetched for the gap below the earliest block held
    /// ([`Self::history_gap`]) and store them with their receipts. They come
    /// in height order and must end just below the earliest block held.
    /// Each must hash to the parent hash of the block above it, so trust
    /// runs down from blocks this node already holds, and bodies and
    /// receipts are checked against the headers. No header commits to a
    /// receipt's error message, so those are dropped. Returns how many
    /// blocks were stored.
    pub fn backfill(
        &mut self,
        blocks: Vec<(Block, Vec<TransactionReceipt>)>,
    ) -> Result<usize, String> {
        if blocks.is_empty() {
            return Ok(0);
        }
        let stored = |height: u64| -> Result<Block, String> {
            self.storage
                .get_block_by_height(height)
                .map_err(|err| err.to_string())?
                .ok_or_else(|| format!("block {height} is missing"))
        };
        let earliest = self
            .earliest_block()?
            .ok_or_else(|| "no block above genesis to backfill below".to_string())?;
        let mut expected = stored(earliest)?.header.parent_hash;
        let mut height = earliest;
        let mut checked = Vec::with_capacity(blocks.len());
        for (block, receipts) in blocks.into_iter().rev() {
            height -= 1;
            if height == 0 {
                return Err("backfill reached genesis".to_string());
            }
            if block.header.height != height {
                return Err(format!(
                    "expected block {height}, got block {}",
                    block.header.height
                ));
            }
            if block.hash() != expected {
                return Err(format!(
                    "block {height} does not link to the block above it"
                ));
            }
            if !block.verify_tx_root() || !block.verify_evidence_root() {
                return Err(format!("block {height}'s body does not match its header"));
            }
            let receipts_match = receipts.len() == block.transactions.len()
                && receipts
                    .iter()
                    .zip(&block.transactions)
                    .all(|(receipt, tx)| receipt.tx_hash == tx.hash())
                && ExecutionEngine::receipts_root(&receipts) == block.header.receipts_root;
            if !receipts_match {
                return Err(format!("block {height}'s receipts do not match its header"));
            }
            expected = block.header.parent_hash;
            let receipts = receipts
                .into_iter()
                .map(|receipt| TransactionReceipt {
                    error: None,
                    ..receipt
                })
                .collect();
            checked.push((block, receipts));
        }
        if height == 1 && expected != stored(0)?.hash() {
            return Err("block 1 does not link to genesis".to_string());
        }
        checked.reverse();
        let count = checked.len();
        self.storage
            .put_history(checked)
            .map_err(|err| err.to_string())?;
        Ok(count)
    }

    /// Included transactions sent from or to `address`, newest first: at
    /// most `limit`, strictly before `before` (height, index) when given.
    /// A node restored from a snapshot knows what came before it once
    /// history backfill has fetched it.
    pub fn address_history(
        &self,
        address: Address,
        before: Option<(u64, u32)>,
        limit: usize,
    ) -> Result<Vec<(Block, usize, Option<TransactionReceipt>)>, String> {
        let entries = self
            .storage
            .address_transactions(address, before, limit)
            .map_err(|err| err.to_string())?;
        let mut found = Vec::with_capacity(entries.len());
        for entry in entries {
            if let Some(tx) = self.transaction_by_hash(entry.tx_hash)? {
                found.push(tx);
            }
        }
        Ok(found)
    }

    pub fn receipts_by_block_hash(
        &self,
        hash: Hash,
    ) -> Result<Option<Vec<TransactionReceipt>>, String> {
        self.storage
            .get_receipts_by_block_hash(hash)
            .map_err(|err| err.to_string())
    }

    pub fn storage(&self) -> &S {
        &self.storage
    }

    pub fn total_burned(&self) -> u128 {
        self.total_burned
    }

    pub fn add_transaction(&mut self, tx: SignedTransaction) -> Result<Hash, String> {
        if tx.chain_id != self.config.chain_id {
            return Err("Transaction chain_id does not match this chain".to_string());
        }
        if tx.gas_price < self.config.min_base_fee {
            return Err(format!(
                "Gas price {} is below the minimum base fee {}",
                tx.gas_price, self.config.min_base_fee
            ));
        }
        self.mempool.add(tx, &self.state)
    }

    // ── Evidence ────────────────────────────────────────────────────────────

    /// Queue misbehaviour evidence for inclusion in a block we produce.
    /// Evidence that does not check out now, is a duplicate, or was already
    /// punished is refused.
    pub fn add_evidence(&mut self, evidence: Evidence) -> Result<(), String> {
        let key = evidence.offence_key();
        if self.evidence_pool.iter().any(|e| e.offence_key() == key) {
            return Err("Evidence already pending".to_string());
        }
        let view = self.slot_view(self.slot_for_round(0));
        self.check_evidence(&view, &evidence, self.height() + 1)?;
        if self.evidence_pool.len() >= MAX_EVIDENCE_POOL {
            return Err("Evidence pool is full".to_string());
        }
        self.evidence_pool.push(evidence);
        Ok(())
    }

    pub fn pending_evidence(&self) -> &[Evidence] {
        &self.evidence_pool
    }

    /// If `block` (a proposal for the next height) is signed by a registered
    /// validator but commits to activity scores that contradict ours, the
    /// evidence that proves it.
    pub fn activity_fraud(&self, block: &Block) -> Option<Evidence> {
        let header = &block.header;
        if header.height != self.height() + 1 || header.slot <= self.tip().header.slot {
            return None;
        }
        let evidence = Evidence::InvalidActivityProof {
            header: Box::new(header.clone()),
        };
        let view = self.slot_view(header.slot);
        self.check_evidence(&view, &evidence, header.height)
            .ok()
            .map(|_| evidence)
    }

    /// Is `evidence` valid for inclusion in a block at `height` under `view`?
    fn check_evidence(
        &self,
        view: &SlotView,
        evidence: &Evidence,
        height: u64,
    ) -> Result<(), String> {
        if view.validators.is_punished(&evidence.offence_key()) {
            return Err("Offence already punished".to_string());
        }
        if evidence.height() > height {
            return Err("Evidence is from the future".to_string());
        }
        if evidence.height() + self.config.max_evidence_age_blocks < height {
            return Err("Evidence is too old".to_string());
        }
        match evidence {
            Evidence::DoubleVote { .. } | Evidence::DoubleProposal { .. } => {
                evidence.verify_double_sign(&self.config.chain_id, &view.validators)
            }
            Evidence::InvalidActivityProof { header } => {
                let offender = view
                    .validators
                    .get(&header.producer)
                    .ok_or_else(|| "Evidence names an unknown validator".to_string())?;
                if header.chain_id != self.config.chain_id {
                    return Err("Evidence header is for another chain".to_string());
                }
                if !offender
                    .public_key
                    .verify(&header.signable_bytes(), &header.signature)
                {
                    return Err("Evidence header signature is invalid".to_string());
                }
                // Scores are known for the epoch in force and, from protocol
                // v5, the one before; the false header must be from one of
                // them.
                let header_epoch = header.slot / self.config.slots_per_epoch;
                let known = header_epoch == view.epoch
                    || (header_epoch + 1 == view.epoch
                        && Feature::PreviousEpochActivityEvidence.active(&self.config, height));
                let expected = known
                    .then(|| view.scorer.scores_root(header_epoch))
                    .flatten()
                    .ok_or_else(|| "Evidence header is from another epoch".to_string())?;
                let proof = &header.activity_proof;
                let honest = proof.epoch == header_epoch
                    && proof.verify_merkle_root()
                    && proof.score_merkle_root == expected;
                if honest {
                    return Err("Evidence header's activity proof is correct".to_string());
                }
                Ok(())
            }
        }
    }

    /// Valid pending evidence for a block at `height`, at most
    /// [`MAX_EVIDENCE_PER_BLOCK`], one per offence.
    fn evidence_for_block(&self, view: &SlotView, height: u64) -> Vec<Evidence> {
        let mut keys = std::collections::HashSet::new();
        self.evidence_pool
            .iter()
            .filter(|e| keys.insert(e.offence_key()))
            .filter(|e| self.check_evidence(view, e, height).is_ok())
            .take(MAX_EVIDENCE_PER_BLOCK)
            .cloned()
            .collect()
    }

    // ── Producing ───────────────────────────────────────────────────────────

    /// Seed for a future slot (one after the tip).
    pub fn slot_seed(&self, slot: u64) -> Hash {
        self.slot_view(slot).slot_seed
    }

    /// Cluster and validator entitled to produce in a future slot.
    pub fn expected_producer(&self, slot: u64) -> Option<(ClusterId, ValidatorId)> {
        self.select_producer(&self.slot_view(slot))
    }

    /// Record a verified BFT commit for the current tip. Required before the
    /// next block can be produced on top of it.
    pub fn record_commit(&mut self, commit: CommitInfo) -> Result<(), String> {
        if self.height() == 0 {
            return Err("Genesis is final by definition and takes no commit".to_string());
        }
        self.check_commit_for_tip(&commit)?;

        let mut metadata = self.metadata();
        metadata.finalized_height = self.height();
        metadata.tip_commit = Some(commit.clone());
        self.storage
            .save_metadata(metadata)
            .map_err(|err| err.to_string())?;

        self.finalized_height = self.height();
        self.tip_commit = Some(commit);
        self.remember_tip();
        Ok(())
    }

    /// Add a precommit for the tip that arrived after its commit was
    /// recorded. Consensus decides on the first quorum it sees, so the
    /// slowest voters' precommits would otherwise never reach a commit,
    /// and count against them as downtime. Returns whether the commit
    /// grew; an `Err` means the vote is forged.
    pub fn add_late_precommit(&mut self, vote: &Vote) -> Result<bool, String> {
        let Some(commit) = &self.tip_commit else {
            return Ok(false);
        };
        let ours = vote.vote_type == VoteType::Precommit
            && vote.height == commit.height
            && vote.round == commit.round
            && vote.block_hash == commit.block_hash;
        if !ours
            || commit
                .signatures
                .iter()
                .any(|s| s.validator == vote.validator)
        {
            return Ok(false);
        }
        let Some(voter) = self
            .tip_voters
            .eligible()
            .into_iter()
            .find(|v| v.id == vote.validator)
        else {
            return Ok(false);
        };
        let bytes = vote_sign_bytes(
            &self.config.chain_id,
            VoteType::Precommit,
            vote.height,
            vote.round,
            &vote.block_hash,
            vote.timestamp,
        );
        if !voter.public_key.verify(&bytes, &vote.signature) {
            return Err("Precommit signature is invalid".to_string());
        }

        let mut commit = commit.clone();
        commit.signatures.push(CommitSignature {
            validator: vote.validator,
            signature: vote.signature,
            timestamp: vote.timestamp,
        });
        let mut metadata = self.metadata();
        metadata.tip_commit = Some(commit.clone());
        self.storage
            .save_metadata(metadata)
            .map_err(|err| err.to_string())?;
        self.tip_commit = Some(commit);
        self.remember_tip();
        Ok(true)
    }

    /// Keep up to `blocks` finalized states below the tip for
    /// [`Self::account_proof_at`]; 0 keeps none. Each costs, for a durable
    /// store, what later blocks overwrote, held in memory until it drops
    /// out, and every block written while any is kept reads the values it
    /// overwrites first. States are not kept across restarts.
    pub fn set_state_history(&mut self, blocks: usize) {
        self.state_history = blocks;
        self.trim_history();
    }

    /// The heights [`Self::account_proof_at`] can prove now, lowest first.
    pub fn provable_heights(&self) -> Option<(u64, u64)> {
        let tip = self.tip_commit.as_ref().map(|_| self.height());
        let low = self.history.front().map(|f| f.header.height).or(tip)?;
        Some((
            low,
            tip.unwrap_or_else(|| self.history.back().expect("non-empty").header.height),
        ))
    }

    /// Keep the tip's state, now that it has a commit (or a larger one).
    fn remember_tip(&mut self) {
        // The tip may have moved since the last state was kept.
        self.trim_history();
        let Some(commit) = self.tip_commit.clone() else {
            return;
        };
        let tip = FinalizedState {
            header: self.tip().header.clone(),
            commit,
            voters: crate::light::voters_of(&self.tip_voters),
            state: self.state.clone(),
        };
        self.remember(tip);
    }

    fn remember(&mut self, finalized: FinalizedState) {
        if self.state_history == 0 {
            return;
        }
        match self.history.back_mut() {
            Some(last) if last.header.height == finalized.header.height => {
                // A commit with more signatures for the same block.
                if last.commit.signatures.len() < finalized.commit.signatures.len() {
                    last.commit = finalized.commit;
                }
            }
            Some(last) if last.header.height > finalized.header.height => {}
            _ => self.history.push_back(finalized),
        }
        self.trim_history();
    }

    /// Drop states more than `state_history` blocks below the tip.
    fn trim_history(&mut self) {
        let tip = self.height();
        while self.history.front().is_some_and(|oldest| {
            self.state_history == 0 || oldest.header.height + (self.state_history as u64) < tip
        }) {
            self.history.pop_front();
        }
    }

    /// A proof of `address`'s account at `height` (the finalized tip when
    /// `None`), for a client that does not follow the chain (see
    /// [`crate::light`]). Heights below the tip can be proven while their
    /// state is kept (see [`Self::set_state_history`]).
    pub fn account_proof_at(
        &self,
        address: Address,
        height: Option<u64>,
    ) -> Result<crate::light::AccountProof, String> {
        match height {
            None => return self.account_proof(address),
            Some(h) if h == self.height() && self.tip_commit.is_some() => {
                return self.account_proof(address)
            }
            _ => {}
        }
        let height = height.expect("handled above");
        let Some(finalized) = self.history.iter().find(|f| f.header.height == height) else {
            return Err(match self.provable_heights() {
                Some((low, high)) => format!(
                    "the state at height {height} is not kept; this node proves heights {low} to {high}"
                ),
                None => format!("the state at height {height} is not kept"),
            });
        };
        let state = &finalized.state;
        Ok(crate::light::AccountProof {
            header: finalized.header.clone(),
            commit: finalized.commit.clone(),
            voters: finalized.voters.clone(),
            address,
            account: state.exists(&address).then(|| state.get_account(&address)),
            proof: state.proof(&address),
        })
    }

    /// A proof of `address`'s account at the finalized tip, for a client
    /// that does not follow the chain (see [`crate::light`]).
    pub fn account_proof(&self, address: Address) -> Result<crate::light::AccountProof, String> {
        let commit = self
            .tip_commit
            .clone()
            .ok_or_else(|| "the tip is not finalized yet; try again".to_string())?;
        Ok(crate::light::AccountProof {
            header: self.tip().header.clone(),
            commit,
            voters: crate::light::voters_of(&self.tip_voters),
            address,
            account: self
                .state
                .exists(&address)
                .then(|| self.state.get_account(&address)),
            proof: self.state.proof(&address),
        })
    }

    /// The finalized tip as a light client needs it to follow the
    /// validator set (see [`crate::light::LightBlock`]).
    pub fn light_block(&self) -> Result<crate::light::LightBlock, String> {
        let commit = self
            .tip_commit
            .clone()
            .ok_or_else(|| "the tip is not finalized yet; try again".to_string())?;
        Ok(crate::light::LightBlock {
            header: self.tip().header.clone(),
            commit,
            voters: self.tip_voters.clone(),
            next_validators: self.validators.commitment(),
            scorer: self.scorer.commitment(),
            beacon: self.beacon.commitment(),
            total_burned: self.total_burned,
        })
    }

    /// The slot whose PoRA leader proposes in BFT `round` of the next
    /// height: a failed round hands over to the next slot's leader.
    pub fn slot_for_round(&self, round: u32) -> u64 {
        self.tip()
            .header
            .slot
            .saturating_add(1)
            .saturating_add(round as u64)
    }

    /// The validator that proposes in BFT `round` of the next height.
    pub fn leader_for_round(&self, round: u32) -> Option<ValidatorId> {
        self.expected_producer(self.slot_for_round(round))
            .map(|(_, id)| id)
    }

    /// Build the block we propose in `round` of the next height. Its
    /// timestamp is `now_ms`, nudged past the parent's if clocks disagree.
    pub fn propose_block(
        &self,
        producer_key: &PrivateKey,
        round: u32,
        now_ms: u64,
    ) -> Result<Block, String> {
        self.propose_block_with(&self.tool_signer(producer_key), round, now_ms)
    }

    /// `propose_block`, signing through `signer`.
    pub fn propose_block_with(
        &self,
        signer: &dyn Signer,
        round: u32,
        now_ms: u64,
    ) -> Result<Block, String> {
        let timestamp = now_ms.max(self.tip().header.timestamp + 1);
        self.produce_block_with(signer, self.slot_for_round(round), timestamp)
    }

    /// A signer for tools and tests that hold the key themselves.
    fn tool_signer(&self, key: &PrivateKey) -> LocalSigner {
        LocalSigner::unguarded(key.clone(), &self.config.chain_id)
    }

    /// Build a block for the wall-clock slot containing `timestamp`.
    pub fn produce_next_block(
        &self,
        producer_key: &PrivateKey,
        timestamp: u64,
    ) -> Result<Block, String> {
        let slot = self
            .slot_at(timestamp)
            .ok_or_else(|| "Timestamp is before genesis".to_string())?;
        self.produce_block(producer_key, slot, timestamp)
    }

    /// Build the next block for `slot`, if `producer_key` leads it.
    pub fn produce_block(
        &self,
        producer_key: &PrivateKey,
        slot: u64,
        timestamp: u64,
    ) -> Result<Block, String> {
        self.produce_block_with(&self.tool_signer(producer_key), slot, timestamp)
    }

    /// `produce_block`, with the VRF proof and the header signature made by
    /// `signer`.
    pub fn produce_block_with(
        &self,
        signer: &dyn Signer,
        slot: u64,
        timestamp: u64,
    ) -> Result<Block, String> {
        let producer = signer.validator_id();
        let height = self.height() + 1;
        if timestamp <= self.tip().header.timestamp {
            return Err("Timestamp is not after the tip's timestamp".to_string());
        }
        if slot <= self.tip().header.slot {
            return Err("Slot is not after the tip's slot".to_string());
        }
        protocol::check_supported(&self.config, height)?;
        if self.height() > 0 && self.tip_commit.is_none() {
            return Err("Tip has no commit yet; collect precommits first".to_string());
        }

        let view = self.slot_view(slot);
        let (producer_cluster, expected) = self
            .select_producer(&view)
            .ok_or_else(|| "No eligible producer for slot".to_string())?;
        if producer != expected {
            return Err("Validator is not selected for this slot".to_string());
        }

        let transactions: Vec<SignedTransaction> = self
            .mempool
            .get_cluster_txs_ordered(
                producer_cluster,
                &self.state,
                self.config.max_txs_per_block,
                self.next_base_fee(),
            )
            .into_iter()
            .cloned()
            .collect();
        let evidence = self.evidence_for_block(&view, height);

        let (vrf_out, vrf_proof) = signer.vrf(slot, view.beacon.randomness())?;
        let execution = self.execute(
            &view,
            slot,
            height,
            timestamp,
            &transactions,
            &evidence,
            self.tip_commit.as_ref(),
            producer,
            producer_cluster,
        );
        let tx_root = merkle_root(
            &transactions
                .iter()
                .map(|tx| tx.hash())
                .collect::<Vec<Hash>>(),
        );
        let mut beacon = view.beacon.clone();
        beacon.absorb(&vrf_out);
        let consensus_root = self.consensus_root_after(&execution, &beacon);

        let mut header = BlockHeader {
            version: protocol::version_at(&self.config, height),
            chain_id: self.config.chain_id.clone(),
            height,
            slot,
            timestamp,
            parent_hash: self.tip().hash(),
            state_root: execution.state.state_root(),
            tx_root,
            receipts_root: ExecutionEngine::receipts_root(&execution.receipts),
            last_commit_hash: commit_hash(self.tip_commit.as_ref()),
            evidence_root: evidence_root(&evidence),
            consensus_root,
            base_fee: self.next_base_fee(),
            gas_used: execution.gas_used,
            activity_proof: ActivityProof::new(
                view.epoch,
                view.scorer.scores().to_vec(),
                view.slot_seed,
            ),
            producer,
            producer_cluster,
            vrf_proof: VrfProof {
                output: vrf_out,
                proof: vrf_proof,
            },
            signature: Signature::zero(),
        };
        header.signature = signer.signature(&SignRequest::Header(Box::new(header.clone())))?;

        Ok(Block {
            header,
            transactions,
            evidence,
            last_commit: self.tip_commit.clone(),
        })
    }

    // ── Importing ───────────────────────────────────────────────────────────

    /// Validate and apply a block received at wall-clock time `now_ms`.
    /// Rejects blocks timestamped more than one slot in the future. Networked
    /// nodes should import through this, not [`Self::apply_block`].
    pub fn import_block(&mut self, block: Block, now_ms: u64) -> Result<(), String> {
        let limit = now_ms.saturating_add(self.config.slot_duration_ms);
        if block.header.timestamp > limit {
            return Err("Block timestamp is too far in the future".to_string());
        }
        self.apply_block(block)
    }

    pub fn apply_block(&mut self, block: Block) -> Result<(), String> {
        self.apply(block, None)
    }

    /// Apply `block` together with the BFT `commit` that decided it, in one
    /// durable write: the same result as [`Self::apply_block`] followed by
    /// [`Self::record_commit`], at half the disk syncs. Nothing changes if
    /// either the block or the commit is refused.
    pub fn apply_committed_block(
        &mut self,
        block: Block,
        commit: CommitInfo,
    ) -> Result<(), String> {
        if commit.height != block.header.height || commit.block_hash != block.hash() {
            return Err("Commit is not for this block".to_string());
        }
        self.apply(block, Some(commit))
    }

    fn apply(&mut self, block: Block, commit: Option<CommitInfo>) -> Result<(), String> {
        // The block's voters are the set as it stood before the block, the
        // same set `record_commit` would check against once it is the tip.
        let tip_voters = self.validators.clone();
        if let Some(commit) = &commit {
            verify_commit(commit, &self.config.chain_id, &tip_voters)?;
        }
        let ValidatedBlock { execution, beacon } = self.check_block(&block)?;
        let height = block.header.height;
        let finalized_height = if commit.is_some() {
            height
        } else if block.last_commit.is_some() {
            height - 1
        } else {
            self.finalized_height
        };
        let total_burned = self.total_burned + execution.burned;

        // Persist first, so a storage failure leaves memory untouched.
        let metadata = ChainMetadata {
            chain_id: self.config.chain_id.clone(),
            tip_height: height,
            tip_hash: block.hash(),
            state_root: execution.state.state_root(),
            beacon: beacon.clone(),
            total_burned,
            finalized_height,
            tip_commit: commit.clone(),
            tip_voters: tip_voters.clone(),
        };
        self.storage
            .commit_chain_snapshot(
                block.clone(),
                execution.receipts,
                execution.state.clone(),
                execution.validators.clone(),
                execution.scorer.clone(),
                metadata,
            )
            .map_err(|err| err.to_string())?;

        // The block's last commit finalizes the parent: keep the parent's
        // state for proofs, unless its own commit already put it there.
        if let Some(last) = &block.last_commit {
            let parent = FinalizedState {
                header: self.tip().header.clone(),
                commit: last.clone(),
                voters: crate::light::voters_of(&self.tip_voters),
                state: self.state.clone(),
            };
            self.remember(parent);
        }
        self.state = self.storage.committed_state(execution.state);
        self.scorer = execution.scorer;
        self.validators = execution.validators;
        self.tip_voters = tip_voters;
        self.beacon = beacon;
        self.total_burned = total_burned;
        self.finalized_height = finalized_height;
        self.tip_commit = commit;
        for tx in &block.transactions {
            self.mempool.remove(&tx.hash());
        }
        self.mempool.prune_stale(&self.state);
        let validators = &self.validators;
        self.evidence_pool
            .retain(|e| !validators.is_punished(&e.offence_key()));
        self.tip_block = block;
        self.remember_tip();
        Ok(())
    }

    pub fn validate_block(&self, block: &Block) -> Result<(), String> {
        self.check_block(block).map(|_| ())
    }

    fn check_block(&self, block: &Block) -> Result<ValidatedBlock, String> {
        let header = &block.header;
        let tip = self.tip();

        if header.chain_id != self.config.chain_id {
            return Err("Block chain_id does not match this chain".to_string());
        }
        protocol::check_supported(&self.config, header.height)?;
        if header.version != protocol::version_at(&self.config, header.height) {
            return Err(format!(
                "Block version {} is not the protocol version in force at height {}",
                header.version, header.height
            ));
        }
        if header.height != self.height() + 1 {
            return Err("Block height is not the next height".to_string());
        }
        if header.parent_hash != tip.hash() {
            return Err("Block parent hash does not match tip".to_string());
        }
        if header.slot <= tip.header.slot {
            return Err("Block slot must be after its parent's slot".to_string());
        }
        // Slots are leader-election ticks (one per BFT round), not wall-clock
        // windows; timestamps only have to move forward. `import_block`
        // bounds how far ahead of our clock they may be.
        if header.timestamp <= tip.header.timestamp {
            return Err("Block timestamp must be after its parent's".to_string());
        }
        if block.transactions.len() > self.config.max_txs_per_block {
            return Err("Block has too many transactions".to_string());
        }
        if header.base_fee != self.next_base_fee() {
            return Err("Block base_fee is invalid".to_string());
        }
        if block
            .transactions
            .iter()
            .any(|tx| tx.gas_price < header.base_fee)
        {
            return Err("Block includes a transaction priced below the base fee".to_string());
        }
        if block.evidence.len() > MAX_EVIDENCE_PER_BLOCK {
            return Err("Block has too much evidence".to_string());
        }
        if !block.verify_tx_root() {
            return Err("Block tx_root is invalid".to_string());
        }
        if !block.verify_evidence_root() {
            return Err("Block evidence_root is invalid".to_string());
        }
        if !header.activity_proof.verify_merkle_root() {
            return Err("Block activity proof root is invalid".to_string());
        }
        if header.last_commit_hash != commit_hash(block.last_commit.as_ref()) {
            return Err("Block last_commit_hash does not match last_commit".to_string());
        }
        self.check_last_commit(block.last_commit.as_ref())?;

        // The set in force for the block's epoch decides eligibility.
        let view = self.slot_view(header.slot);
        let producer = view
            .validators
            .get(&header.producer)
            .ok_or_else(|| "Block producer is not registered".to_string())?;
        if !producer.is_eligible() {
            return Err("Block producer is not eligible".to_string());
        }
        if producer.cluster_id != header.producer_cluster {
            return Err("Block producer cluster does not match validator set".to_string());
        }
        if !producer
            .public_key
            .verify(&header.signable_bytes(), &header.signature)
        {
            return Err("Block producer signature is invalid".to_string());
        }

        let (expected_cluster, expected) = self
            .select_producer(&view)
            .ok_or_else(|| "No eligible producer for block slot".to_string())?;
        if header.producer != expected || header.producer_cluster != expected_cluster {
            return Err("Block producer was not selected for this slot".to_string());
        }

        let input = vrf_input(
            &self.config.chain_id,
            header.slot,
            &view.beacon.randomness(),
        );
        match producer
            .vrf_public_key
            .verify(&input, &header.vrf_proof.proof)
        {
            None => return Err("Block VRF proof is invalid".to_string()),
            Some(output) if output != header.vrf_proof.output => {
                return Err("Block VRF output does not match proof".to_string())
            }
            Some(_) => {}
        }

        let proof = &header.activity_proof;
        if proof.epoch != view.epoch
            || proof.vrf_seed != view.slot_seed
            || proof.score_merkle_root
                != ActivityProof::new(view.epoch, view.scorer.scores().to_vec(), view.slot_seed)
                    .score_merkle_root
        {
            return Err("Block activity proof does not match recomputed scores".to_string());
        }

        let mut offences = std::collections::HashSet::new();
        for evidence in &block.evidence {
            if !offences.insert(evidence.offence_key()) {
                return Err("Block repeats evidence for one offence".to_string());
            }
            self.check_evidence(&view, evidence, header.height)
                .map_err(|e| format!("Block evidence is invalid: {e}"))?;
        }

        let execution = self.execute(
            &view,
            header.slot,
            header.height,
            header.timestamp,
            &block.transactions,
            &block.evidence,
            block.last_commit.as_ref(),
            header.producer,
            header.producer_cluster,
        );
        if header.gas_used != execution.gas_used {
            return Err("Block gas_used is invalid".to_string());
        }
        if header.state_root != execution.state.state_root() {
            return Err("Block state_root is invalid".to_string());
        }
        if header.receipts_root != ExecutionEngine::receipts_root(&execution.receipts) {
            return Err("Block receipts_root is invalid".to_string());
        }

        let mut beacon = view.beacon;
        beacon.absorb(&header.vrf_proof.output);
        if header.consensus_root != self.consensus_root_after(&execution, &beacon) {
            return Err("Block consensus_root is invalid".to_string());
        }
        Ok(ValidatedBlock { execution, beacon })
    }

    /// The `consensus_root` of a block on the tip that executes to
    /// `execution` and leaves the beacon at `beacon`.
    fn consensus_root_after(&self, execution: &BlockExecution, beacon: &RandomnessBeacon) -> Hash {
        snapshot::consensus_root(
            &execution.validators,
            &execution.scorer,
            beacon,
            self.total_burned + execution.burned,
            &self.validators,
        )
    }

    /// The first block after genesis carries no commit; every later block must
    /// carry a valid commit for its parent (the current tip).
    fn check_last_commit(&self, commit: Option<&CommitInfo>) -> Result<(), String> {
        if self.height() == 0 {
            return match commit {
                None => Ok(()),
                Some(_) => Err("First block must not carry a commit".to_string()),
            };
        }
        let commit =
            commit.ok_or_else(|| "Block is missing the commit for its parent".to_string())?;
        self.check_commit_for_tip(commit)
    }

    /// A commit for the tip must carry a quorum of the set that voted on it.
    fn check_commit_for_tip(&self, commit: &CommitInfo) -> Result<(), String> {
        if commit.height != self.height() || commit.block_hash != self.tip().hash() {
            return Err("Commit is not for the current tip".to_string());
        }
        verify_commit(commit, &self.config.chain_id, &self.tip_voters)
    }

    fn slot_view(&self, slot: u64) -> SlotView {
        let epoch = slot / self.config.slots_per_epoch;
        let mut validators = self.validators.clone();
        let (refunds, burned) = if epoch > self.epoch() {
            // Judge the region claims of the epoch the tip closes, then apply
            // the queued set changes.
            let release = self.release_epoch(epoch, SlashReason::FalseRegionClaim);
            let burned = validators.close_attestation_epoch(
                self.epoch(),
                &self.config.attestation_rules(),
                release,
            );
            // Anchor proposals are tallied on the stake as it stood.
            validators.close_anchor_proposals(
                self.epoch(),
                epoch.saturating_add(self.config.unbonding_epochs()),
            );
            let refunds = validators.apply_epoch_transition(epoch, self.config.unbonding_epochs());
            (refunds, burned)
        } else {
            (Vec::new(), 0)
        };
        let active_clusters = Self::active_clusters_from(&validators);

        let mut scorer = self.scorer.clone();
        let keep_previous =
            Feature::PreviousEpochActivityEvidence.active(&self.config, self.height() + 1);
        scorer.advance_to_epoch(epoch, &active_clusters, &self.state, keep_previous);
        let mut beacon = self.beacon.clone();
        beacon.advance_to(epoch);
        let slot_seed = SlotScheduler::compute_slot_seed(slot, &beacon.randomness());

        SlotView {
            epoch,
            scorer,
            beacon,
            slot_seed,
            validators,
            refunds,
            burned,
        }
    }

    fn select_producer(&self, view: &SlotView) -> Option<(ClusterId, ValidatorId)> {
        let active_clusters = Self::active_clusters_from(&view.validators);
        let scores: Vec<_> = view
            .scorer
            .scores()
            .iter()
            .filter(|score| active_clusters.contains(&score.cluster_id))
            .cloned()
            .collect();
        let weights = view.scorer.selection_weights(&scores);
        let cluster = SlotScheduler::select_cluster(&weights, &view.slot_seed)?;
        let validators = view.validators.eligible_in_cluster(cluster);
        let producer = SlotScheduler::select_validator(&validators, &view.slot_seed)?;
        Some((cluster, producer))
    }

    /// Release epoch for a sentence for `reason` starting in `epoch`.
    fn release_epoch(&self, epoch: u64, reason: SlashReason) -> u64 {
        epoch.saturating_add(self.config.epochs_for(reason.jail_duration_ms()))
    }

    /// Liveness bookkeeping for a block at `slot` carrying `commit` (the
    /// commit for the tip). Every eligible member of the set that voted on
    /// the tip whose precommit is missing from the commit misses a block; at
    /// `max_consecutive_missed_slots` in a row it is slashed for downtime.
    /// Leaders of skipped slots are counted in `slots_missed` (a statistic
    /// only: a whole-network stall must not slash everyone). Returns the
    /// stake burned.
    fn record_liveness(
        &self,
        validators: &mut ValidatorSet,
        commit: Option<&CommitInfo>,
        slot: u64,
        epoch: u64,
        producer: ValidatorId,
    ) -> u128 {
        let first = (self.tip().header.slot + 1).max(slot.saturating_sub(MAX_LIVENESS_SLOTS));
        for skipped in first..slot {
            if let Some((_, leader)) = self.expected_producer(skipped) {
                if leader != producer {
                    if let Ok(v) = validators.get_mut(&leader) {
                        v.slots_missed += 1;
                    }
                }
            }
        }
        if let Ok(v) = validators.get_mut(&producer) {
            v.blocks_produced += 1;
        }

        let Some(commit) = commit else {
            return 0;
        };
        let signed: std::collections::HashSet<ValidatorId> =
            commit.signatures.iter().map(|s| s.validator).collect();
        let mut burned = 0;
        for voter in self.tip_voters.eligible() {
            let id = voter.id;
            let Ok(v) = validators.get_mut(&id) else {
                continue;
            };
            if !v.is_eligible() {
                continue;
            }
            if signed.contains(&id) {
                v.consecutive_missed = 0;
                continue;
            }
            v.consecutive_missed += 1;
            if v.consecutive_missed >= self.config.max_consecutive_missed_slots {
                let release = self.release_epoch(epoch, SlashReason::Downtime);
                burned += validators
                    .slash(id, SlashReason::Downtime, release)
                    .unwrap_or(0);
            }
        }
        burned
    }

    #[allow(clippy::too_many_arguments)]
    fn execute(
        &self,
        view: &SlotView,
        slot: u64,
        height: u64,
        timestamp: u64,
        transactions: &[SignedTransaction],
        evidence: &[Evidence],
        commit: Option<&CommitInfo>,
        producer: ValidatorId,
        producer_cluster: ClusterId,
    ) -> BlockExecution {
        let mut state = self.state.clone();
        let mut scorer = view.scorer.clone();
        let mut validators = view.validators.clone();
        let mut burned = view.burned;

        // 1. The epoch transition's refunds (its burns are counted above).
        for (operator, amount) in &view.refunds {
            Self::credit(&mut state, *operator, *amount);
        }

        // 2. Punish evidence (already checked).
        let keep_from = height.saturating_sub(self.config.max_evidence_age_blocks);
        for ev in evidence {
            let release = self.release_epoch(view.epoch, ev.reason());
            burned += validators
                .slash(ev.offender(), ev.reason(), release)
                .unwrap_or(0);
            validators.mark_punished(ev.offence_key(), ev.height(), keep_from);
        }

        // 3. Liveness.
        burned += self.record_liveness(&mut validators, commit, slot, view.epoch, producer);

        // 4. Transactions.
        let staking = staking_address();
        let ctx = StakingContext {
            chain_id: &self.config.chain_id,
            epoch: view.epoch,
            now_ms: timestamp,
            max_clusters: self.config.max_clusters,
            version: protocol::version_at(&self.config, height),
            anchor_min_bond: self.config.anchor_min_bond,
            unbonding_epochs: self.config.unbonding_epochs(),
            anchor_vote_epochs: self.config.anchor_vote_epochs(),
        };
        let mut receipts = Vec::with_capacity(transactions.len());
        for tx in transactions {
            if tx.to == Some(staking) {
                // Staking is not regional activity: it earns no score.
                let (receipt, slashed) = staking::execute(&mut state, &mut validators, tx, &ctx);
                burned += slashed;
                receipts.push(receipt);
                continue;
            }
            let recipient_home = tx.to.and_then(|to| state.get_account(&to).home_cluster);
            let receipt = ExecutionEngine::execute_tx(&mut state, tx);
            if receipt.success {
                scorer.record_tx(tx, recipient_home);
            }
            receipts.push(receipt);
        }

        // 5. Fees: the base fee is burned, the rest is the producer's tip.
        // Every included transaction pays at least the base fee (checked).
        let base_fee = self.next_base_fee();
        let mut gas_used = 0u64;
        let mut tips = 0u128;
        for (tx, receipt) in transactions.iter().zip(&receipts) {
            if receipt.success {
                gas_used = gas_used.saturating_add(receipt.gas_used);
                burned += u128::from(receipt.gas_used) * u128::from(base_fee);
                tips += u128::from(receipt.gas_used) * u128::from(tx.gas_price - base_fee);
            }
        }

        // 6. Rewards, to operators: the producer's share plus its tips, the
        // cluster share split across its peers, the rest burned. Any
        // rounding remainder, and the peer share when there are no peers,
        // is burned too.
        let reward_pool = economics::block_reward(&self.config, height);
        let commit_power = if Feature::CommitInclusionReward.active(&self.config, height) {
            self.commit_power(commit)
        } else {
            None
        };
        let producer_reward = economics::producer_reward(&self.config, reward_pool, commit_power);
        let mut paid = 0u128;
        if let Some(v) = validators.get(&producer) {
            Self::credit(&mut state, v.operator, producer_reward + tips);
            paid += producer_reward;
        } else {
            burned += tips;
        }
        let peers: Vec<Address> = validators
            .eligible_in_cluster(producer_cluster)
            .into_iter()
            .filter(|validator| validator.id != producer)
            .map(|validator| validator.operator)
            .collect();
        if !peers.is_empty() {
            let per_peer =
                (reward_pool * self.config.cluster_reward_bps / 10_000) / peers.len() as u128;
            for operator in &peers {
                Self::credit(&mut state, *operator, per_peer);
            }
            paid += per_peer * peers.len() as u128;
        }
        burned += reward_pool - paid;

        BlockExecution {
            state,
            receipts,
            burned,
            scorer,
            validators,
            gas_used,
        }
    }

    /// Voting power whose precommits `commit` carries, and the power of the
    /// whole set that voted on the tip.
    fn commit_power(&self, commit: Option<&CommitInfo>) -> Option<(u128, u128)> {
        let commit = commit?;
        let signed: std::collections::HashSet<ValidatorId> =
            commit.signatures.iter().map(|s| s.validator).collect();
        let voters = self.tip_voters.eligible();
        let total = voters.iter().map(|v| v.stake).sum();
        let included = voters
            .iter()
            .filter(|v| signed.contains(&v.id))
            .map(|v| v.stake)
            .sum();
        Some((included, total))
    }

    /// The base fee of the next block, from the tip.
    pub fn next_base_fee(&self) -> u64 {
        let tip = &self.tip().header;
        if tip.height == 0 {
            return tip.base_fee.max(self.config.min_base_fee);
        }
        economics::next_base_fee(&self.config, tip.base_fee, tip.gas_used)
    }

    fn metadata(&self) -> ChainMetadata {
        ChainMetadata {
            chain_id: self.config.chain_id.clone(),
            tip_height: self.height(),
            tip_hash: self.tip().hash(),
            state_root: self.state.state_root(),
            beacon: self.beacon.clone(),
            total_burned: self.total_burned,
            finalized_height: self.finalized_height,
            tip_commit: self.tip_commit.clone(),
            tip_voters: self.tip_voters.clone(),
        }
    }

    fn active_clusters_from(validators: &ValidatorSet) -> Vec<ClusterId> {
        let mut clusters: Vec<ClusterId> = validators
            .eligible()
            .into_iter()
            .map(|validator| validator.cluster_id)
            .collect();
        clusters.sort();
        clusters.dedup();
        clusters
    }

    fn credit(state: &mut WorldState, address: Address, amount: u128) {
        if amount == 0 {
            return;
        }

        let mut account = state.get_account(&address);
        account.balance += amount;
        state.set_account(address, account);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::{FinalityRound, Vote, VoteType};
    use crate::staking::StakingCall;
    #[cfg(feature = "rocksdb-storage")]
    use crate::storage::RocksDbStorage;
    use crate::types::account::Account;
    use crate::types::transaction::TransactionBuilder;
    use crate::types::validator::ValidatorStatus;

    const GENESIS_TS: u64 = 1_000;

    fn key(seed: u8) -> PrivateKey {
        PrivateKey::from_bytes(&[seed; 32])
    }

    fn addr_of(key: &PrivateKey) -> Address {
        Address::from_public_key(&key.public_key())
    }

    /// Validator keys plus a funded sender, on a dev chain.
    struct Net {
        chain: Blockchain,
        genesis: GenesisConfig,
        validators: Vec<PrivateKey>,
        sender: PrivateKey,
        /// Validators that never precommit.
        offline: Vec<ValidatorId>,
    }

    impl Net {
        fn new(clusters: &[ClusterId]) -> Self {
            Self::with_config(clusters, ChainConfig::dev())
        }

        fn with_config(clusters: &[ClusterId], config: ChainConfig) -> Self {
            Self::with_keys(clusters, config, 100)
        }

        /// Validators keyed from seed `first` on.
        fn with_keys(clusters: &[ClusterId], config: ChainConfig, first: u8) -> Self {
            let validators: Vec<PrivateKey> =
                (0..clusters.len()).map(|i| key(first + i as u8)).collect();
            let sender = key(1);
            let mut genesis = GenesisConfig::new(config.chain_id.clone(), GENESIS_TS)
                .with_account(addr_of(&sender), Account::nxr_to_base(10_000));
            for (validator, &cluster) in validators.iter().zip(clusters) {
                genesis = genesis.with_validator_key(validator, cluster, ValidatorInfo::MIN_STAKE);
            }
            Net {
                chain: Blockchain::new(config, genesis.clone()).unwrap(),
                genesis,
                validators,
                sender,
                offline: Vec::new(),
            }
        }

        fn single() -> Self {
            Self::new(&[ClusterId::AFRICA])
        }

        fn producer_key(&self, slot: u64) -> &PrivateKey {
            let (_, producer) = self.chain.expected_producer(slot).unwrap();
            self.validators
                .iter()
                .find(|k| ValidatorId::from_address(addr_of(k)) == producer)
                .unwrap()
        }

        /// Collect precommits from every validator and record the commit.
        fn finalize_tip(&mut self) {
            let chain_id = self.chain.config.chain_id.clone();
            let height = self.chain.height();
            let hash = self.chain.tip().hash();
            let voters = self.chain.tip_voters().clone();
            let mut round = FinalityRound::new(chain_id.clone(), height, 0, &voters);
            let mut commit = None;
            for validator in &self.validators {
                let id = ValidatorId::of(&validator.public_key());
                if self.offline.contains(&id) || !voters.get(&id).is_some_and(|v| v.is_eligible()) {
                    continue;
                }
                let vote = Vote::sign(
                    validator,
                    &chain_id,
                    VoteType::Precommit,
                    height,
                    0,
                    hash,
                    5,
                );
                if let Some(c) = round.submit_vote(vote).unwrap() {
                    commit = Some(c);
                }
            }
            self.chain.record_commit(commit.unwrap()).unwrap();
        }

        /// Every online validator's precommit for `block`, which is not
        /// applied yet: signed by the set that will vote on it.
        fn commit_for(&self, block: &Block) -> CommitInfo {
            let chain_id = self.chain.config.chain_id.clone();
            let height = block.header.height;
            let voters = self.chain.validators.clone();
            let mut round = FinalityRound::new(chain_id.clone(), height, 0, &voters);
            let mut commit = None;
            for validator in &self.validators {
                let id = ValidatorId::of(&validator.public_key());
                if self.offline.contains(&id) || !voters.get(&id).is_some_and(|v| v.is_eligible()) {
                    continue;
                }
                let vote = Vote::sign(
                    validator,
                    &chain_id,
                    VoteType::Precommit,
                    height,
                    0,
                    block.hash(),
                    5,
                );
                if let Some(c) = round.submit_vote(vote).unwrap() {
                    commit = Some(c);
                }
            }
            commit.unwrap()
        }

        fn produce(&self, slot: u64) -> Block {
            self.chain
                .produce_next_block(self.producer_key(slot), self.chain.slot_start(slot))
                .unwrap()
        }

        /// Finalize the tip if needed, then produce and apply a block at `slot`.
        fn advance(&mut self, slot: u64) -> Block {
            if self.chain.height() > 0 && self.chain.tip_commit().is_none() {
                self.finalize_tip();
            }
            let block = self.produce(slot);
            self.chain.apply_block(block.clone()).unwrap();
            block
        }

        fn transfer(&mut self, nonce: u64, cluster: ClusterId, to: Address, nxr: u64) {
            let tx = TransactionBuilder::new(nonce, cluster)
                .chain_id(self.chain.config.chain_id.clone())
                .to(to)
                .value(Account::nxr_to_base(nxr))
                .sign(&self.sender);
            self.chain.add_transaction(tx).unwrap();
        }
    }

    fn resign(block: &mut Block, key: &PrivateKey) {
        block.header.signature = key.sign(&block.header.signable_bytes());
    }

    fn total_supply(state: &WorldState) -> u128 {
        state.accounts().iter().map(|(_, a)| a.balance).sum()
    }

    #[test]
    fn test_genesis_bootstrap() {
        let net = Net::single();
        assert_eq!(net.chain.height(), 0);
        assert_eq!(
            net.chain.state.balance_of(&addr_of(&net.sender)),
            Account::nxr_to_base(10_000)
        );
        assert_eq!(net.chain.validators.eligible().len(), 1);
        assert_eq!(net.chain.finalized_height(), 0);
    }

    #[test]
    fn test_reject_wrong_chain_transaction() {
        let mut net = Net::single();
        let tx = TransactionBuilder::new(0, ClusterId::AFRICA)
            .chain_id("other-chain")
            .value(1)
            .sign(&net.sender);
        assert!(net
            .chain
            .add_transaction(tx)
            .unwrap_err()
            .contains("chain_id"));
    }

    #[test]
    fn test_produce_and_apply_block() {
        let mut net = Net::single();
        let recipient = addr_of(&key(9));
        net.transfer(0, ClusterId::AFRICA, recipient, 10);

        let block = net.advance(1);
        assert_eq!(block.header.height, 1);
        assert_eq!(block.header.slot, 1);
        assert_eq!(block.transactions.len(), 1);
        assert!(block.last_commit.is_none());

        assert_eq!(net.chain.height(), 1);
        assert_eq!(
            net.chain.state.balance_of(&recipient),
            Account::nxr_to_base(10)
        );
        assert!(net.chain.total_burned() > 0);
        let receipts = net.chain.receipts_by_height(1).unwrap().unwrap();
        assert_eq!(receipts.len(), 1);
        assert!(receipts[0].success);
    }

    #[test]
    fn test_reward_accounting_conserves_supply() {
        let mut net = Net::new(&[ClusterId::AFRICA, ClusterId::AFRICA, ClusterId::AFRICA]);
        net.transfer(0, ClusterId::AFRICA, addr_of(&key(9)), 10);
        let before = total_supply(&net.chain.state);
        let burned_before = net.chain.total_burned();

        net.advance(1);
        let minted = net.chain.config.block_reward;
        let burned = net.chain.total_burned() - burned_before;
        assert_eq!(total_supply(&net.chain.state), before + minted - burned);
    }

    #[test]
    fn test_skipped_slots_keep_heights_contiguous() {
        let mut net = Net::single();
        net.advance(1);
        let block = net.advance(7);
        assert_eq!(block.header.height, 2);
        assert_eq!(block.header.slot, 7);
    }

    #[test]
    fn test_reject_slot_not_after_parent() {
        let mut net = Net::single();
        net.advance(2);
        net.finalize_tip();
        assert!(net
            .chain
            .produce_next_block(&net.validators[0], net.chain.slot_start(2))
            .is_err());

        let mut block = net.produce(3);
        block.header.slot = 2;
        block.header.timestamp = net.chain.slot_start(2);
        resign(&mut block, &net.validators[0]);
        assert!(net
            .chain
            .validate_block(&block)
            .unwrap_err()
            .contains("after its parent"));
    }

    #[test]
    fn test_reject_timestamp_not_after_parent() {
        let net = Net::single();
        let mut block = net.produce(3);
        block.header.timestamp = net.chain.tip().header.timestamp;
        resign(&mut block, &net.validators[0]);
        assert!(net
            .chain
            .validate_block(&block)
            .unwrap_err()
            .contains("after its parent"));
    }

    #[test]
    fn test_rounds_map_to_consecutive_slots() {
        let mut net = Net::new(&[ClusterId::AFRICA, ClusterId::EUROPE, ClusterId::ASIA]);
        net.advance(1);
        net.finalize_tip();
        let tip_slot = net.chain.tip().header.slot;
        for round in 0..6 {
            let slot = net.chain.slot_for_round(round);
            assert_eq!(slot, tip_slot + 1 + round as u64);
            let leader = net.chain.leader_for_round(round).unwrap();
            let key = net.producer_key(slot).clone();
            assert_eq!(ValidatorId::from_address(addr_of(&key)), leader);
            let block = net.chain.propose_block(&key, round, 1).unwrap();
            assert_eq!(block.header.slot, slot);
            assert!(block.header.timestamp > net.chain.tip().header.timestamp);
            net.chain.validate_block(&block).unwrap();
        }
    }

    #[test]
    fn test_import_rejects_future_block() {
        let mut net = Net::single();
        let block = net.produce(50);
        let now = net.chain.slot_start(10);
        assert!(net
            .chain
            .import_block(block.clone(), now)
            .unwrap_err()
            .contains("future"));
        net.chain
            .import_block(block, net.chain.slot_start(50))
            .unwrap();
    }

    #[test]
    fn test_cannot_build_on_uncommitted_tip() {
        let mut net = Net::single();
        net.advance(1);
        assert!(net
            .chain
            .produce_next_block(&net.validators[0], net.chain.slot_start(2))
            .unwrap_err()
            .contains("commit"));

        net.finalize_tip();
        assert_eq!(net.chain.finalized_height(), 1);
        let block = net.produce(2);
        assert_eq!(block.last_commit.as_ref().unwrap().height, 1);
    }

    #[test]
    fn test_reject_block_missing_or_tampered_commit() {
        let mut net = Net::single();
        net.advance(1);
        net.finalize_tip();
        let good = net.produce(2);

        let mut missing = good.clone();
        missing.last_commit = None;
        missing.header.last_commit_hash = Hash::ZERO;
        resign(&mut missing, &net.validators[0]);
        assert!(net
            .chain
            .validate_block(&missing)
            .unwrap_err()
            .contains("missing the commit"));

        let mut forged = good.clone();
        forged.last_commit.as_mut().unwrap().signatures[0].signature = Signature::zero();
        forged.header.last_commit_hash = commit_hash(forged.last_commit.as_ref());
        resign(&mut forged, &net.validators[0]);
        assert!(net.chain.validate_block(&forged).is_err());

        let mut unbound = good.clone();
        unbound.last_commit.as_mut().unwrap().signatures[0].timestamp += 1;
        assert!(net
            .chain
            .validate_block(&unbound)
            .unwrap_err()
            .contains("last_commit_hash"));

        net.chain.apply_block(good).unwrap();
        assert_eq!(net.chain.height(), 2);
    }

    #[test]
    fn test_record_commit_rejects_forgery() {
        let mut net = Net::single();
        net.advance(1);
        let hash = net.chain.tip().hash();
        let commit = CommitInfo {
            height: 1,
            round: 0,
            block_hash: hash,
            signatures: vec![crate::types::block::CommitSignature {
                validator: ValidatorId::from_address(addr_of(&net.validators[0])),
                signature: Signature::zero(),
                timestamp: 5,
            }],
        };
        assert!(net.chain.record_commit(commit).is_err());
        assert_eq!(net.chain.finalized_height(), 0);
    }

    #[test]
    fn test_committed_block_lands_in_one_write() {
        // Two identical chains: one takes the block and then its commit,
        // the other takes both at once. They must end in the same place.
        let mut apart = Net::single();
        let mut together = Net::single();
        let recipient = addr_of(&key(9));
        apart.transfer(0, ClusterId::AFRICA, recipient, 10);
        together.transfer(0, ClusterId::AFRICA, recipient, 10);

        let block = apart.advance(1);
        apart.finalize_tip();
        assert_eq!(together.produce(1).hash(), block.hash());
        let commit = together.commit_for(&block);
        together
            .chain
            .apply_committed_block(block.clone(), commit)
            .unwrap();

        assert_eq!(together.chain.finalized_height(), 1);
        assert_eq!(together.chain.tip_commit(), apart.chain.tip_commit());
        assert_eq!(together.chain.metadata(), apart.chain.metadata());
        let reopened = Blockchain::open(
            together.chain.config.clone(),
            together.chain.storage().clone(),
        )
        .unwrap();
        assert_eq!(reopened.metadata(), apart.chain.metadata());
        assert_eq!(reopened.state.state_root(), apart.chain.state.state_root());

        // The tip is final, so the next block builds on it with no
        // separate `record_commit`.
        assert!(together.chain.tip_commit().is_some());
        together.advance(2);
        assert_eq!(together.chain.height(), 2);
    }

    #[test]
    fn test_committed_block_refuses_a_bad_commit_untouched() {
        let mut net = Net::single();
        let block = net.produce(1);
        let good = net.commit_for(&block);

        let mut forged = good.clone();
        forged.signatures[0].signature = Signature::zero();
        assert!(net
            .chain
            .apply_committed_block(block.clone(), forged)
            .is_err());

        let mut elsewhere = good.clone();
        elsewhere.block_hash = Hash::compute(b"another block");
        assert!(net
            .chain
            .apply_committed_block(block.clone(), elsewhere)
            .unwrap_err()
            .contains("not for this block"));

        assert_eq!(net.chain.height(), 0);
        assert!(net
            .chain
            .storage()
            .get_block_by_height(1)
            .unwrap()
            .is_none());
        net.chain.apply_committed_block(block, good).unwrap();
        assert_eq!(net.chain.finalized_height(), 1);
    }

    #[test]
    fn test_reject_bad_vrf_proof() {
        let net = Net::single();
        let mut block = net.produce(1);
        block.header.vrf_proof.proof[40] ^= 1;
        resign(&mut block, &net.validators[0]);
        assert!(net
            .chain
            .validate_block(&block)
            .unwrap_err()
            .contains("VRF"));

        // A valid proof by another key does not prove this producer's slot.
        let mut block = net.produce(1);
        let slot = block.header.slot;
        let input = vrf_input(
            &net.chain.config.chain_id,
            slot,
            &net.chain.slot_view(slot).beacon.randomness(),
        );
        let (output, proof) = key(7).vrf_key().prove(&input);
        block.header.vrf_proof = VrfProof { output, proof };
        resign(&mut block, &net.validators[0]);
        assert!(net
            .chain
            .validate_block(&block)
            .unwrap_err()
            .contains("VRF"));
    }

    #[test]
    fn test_multi_cluster_network_rotates_producers() {
        let clusters = ClusterId::default_clusters();
        let mut net = Net::new(&clusters);

        let mut producer_clusters = std::collections::BTreeSet::new();
        for slot in 1..=40 {
            if net.chain.height() > 0 {
                net.finalize_tip();
            }
            // A validator that was not selected cannot produce.
            let selected = net.producer_key(slot).public_key();
            for other in net.validators.iter().filter(|k| k.public_key() != selected) {
                assert!(net
                    .chain
                    .produce_next_block(other, net.chain.slot_start(slot))
                    .unwrap_err()
                    .contains("not selected"));
            }
            let block = net.advance(slot);
            producer_clusters.insert(block.header.producer_cluster);
        }
        assert_eq!(net.chain.height(), 40);
        assert_eq!(net.chain.finalized_height(), 39);
        assert!(producer_clusters.len() >= 3, "got {producer_clusters:?}");
    }

    /// Block contents (timestamp within the slot, transaction set) must not
    /// influence any future slot seed. This is the grinding attack the old
    /// per-block-hash randomness allowed.
    #[test]
    fn test_block_contents_cannot_steer_future_slots() {
        let mut a = Net::single();
        let mut b = Net::single();

        a.transfer(0, ClusterId::AFRICA, addr_of(&key(9)), 5);
        a.advance(1);

        let late_in_slot = b.chain.slot_start(1) + b.chain.config.slot_duration_ms - 1;
        let block = b
            .chain
            .produce_next_block(&b.validators[0], late_in_slot)
            .unwrap();
        b.chain.apply_block(block).unwrap();

        assert_ne!(a.chain.tip().hash(), b.chain.tip().hash());
        for slot in 2..40 {
            assert_eq!(
                a.chain.slot_seed(slot),
                b.chain.slot_seed(slot),
                "slot {slot}"
            );
        }
    }

    #[test]
    fn test_activity_scores_update_at_epoch_boundary() {
        let mut net = Net::single();
        let per_epoch = net.chain.config.slots_per_epoch;
        let recipient = addr_of(&key(9));

        net.transfer(0, ClusterId::AFRICA, recipient, 1);
        net.advance(1);
        net.transfer(1, ClusterId::AFRICA, recipient, 1);
        let mid_epoch = net.advance(2);
        assert_eq!(mid_epoch.header.activity_proof.epoch, 0);
        assert_eq!(
            mid_epoch.header.activity_proof.cluster_scores[0].tx_count,
            0
        );

        let next_epoch = net.advance(per_epoch);
        let proof = &next_epoch.header.activity_proof;
        assert_eq!(proof.epoch, 1);
        let africa = proof.score_for(ClusterId::AFRICA).unwrap();
        assert_eq!(africa.tx_count, 2);
        assert_eq!(africa.unique_signers, 1);
    }

    #[test]
    fn test_reopen_from_storage_snapshot() {
        let mut net = Net::single();
        let recipient = addr_of(&key(9));
        net.transfer(0, ClusterId::AFRICA, recipient, 10);
        let block = net.advance(1);
        let block_hash = block.hash();
        net.finalize_tip();

        let reopened =
            Blockchain::open(net.chain.config.clone(), net.chain.storage().clone()).unwrap();
        assert_eq!(reopened.height(), 1);
        assert_eq!(reopened.tip().hash(), block_hash);
        assert_eq!(
            reopened.state.balance_of(&recipient),
            Account::nxr_to_base(10)
        );
        assert_eq!(reopened.validators.to_vec(), net.chain.validators.to_vec());
        assert_eq!(reopened.total_burned(), net.chain.total_burned());
        assert_eq!(reopened.finalized_height(), 1);
        assert_eq!(reopened.tip_commit(), net.chain.tip_commit());
        assert_eq!(reopened.slot_seed(5), net.chain.slot_seed(5));
        assert_eq!(
            reopened
                .receipts_by_block_hash(block_hash)
                .unwrap()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn test_reopened_chain_can_continue_producing_blocks() {
        let mut net = Net::single();
        let recipient = addr_of(&key(9));
        net.transfer(0, ClusterId::AFRICA, recipient, 1);
        net.advance(1);
        net.finalize_tip();

        let reopened =
            Blockchain::open(net.chain.config.clone(), net.chain.storage().clone()).unwrap();
        net.chain = reopened;
        net.transfer(1, ClusterId::AFRICA, recipient, 2);
        let next = net.advance(2);
        assert_eq!(next.header.height, 2);
        assert_eq!(net.chain.height(), 2);
        assert_eq!(
            net.chain.state.balance_of(&recipient),
            Account::nxr_to_base(3)
        );
    }

    #[test]
    fn test_restore_from_snapshot_and_follow_the_chain() {
        let mut net = Net::new(&[ClusterId::AFRICA, ClusterId::EUROPE]);
        let recipient = addr_of(&key(9));
        let per_epoch = net.chain.config.slots_per_epoch;
        for (nonce, slot) in (1..=per_epoch + 3).enumerate() {
            net.transfer(nonce as u64, ClusterId::AFRICA, recipient, 1);
            // A gapped nonce: pending, never executable (inside the
            // mempool's 64-nonce window).
            net.transfer(nonce as u64 + 50, ClusterId::EUROPE, recipient, 1);
            net.advance(slot);
        }
        let snapshot = net.chain.snapshot();
        let trusted = net.chain.tip().hash();
        let decoded = Snapshot::decode(&snapshot.encode()).unwrap();

        let mut restored = Blockchain::restore(
            net.chain.config.clone(),
            net.genesis.clone(),
            InMemoryStorage::new(),
            decoded,
            trusted,
        )
        .unwrap();
        assert_eq!(restored.height(), net.chain.height());
        assert_eq!(restored.state.state_root(), net.chain.state.state_root());
        assert_eq!(restored.slot_seed(1_000), net.chain.slot_seed(1_000));

        // The restored node follows: the next block's commit for the
        // snapshot block verifies against the restored voters.
        for slot in per_epoch + 4..per_epoch * 2 + 2 {
            let block = net.advance(slot);
            restored.apply_block(block).unwrap();
        }
        assert_eq!(restored.state.state_root(), net.chain.state.state_root());
        assert_eq!(restored.total_burned(), net.chain.total_burned());

        // And it survives a restart.
        let reopened =
            Blockchain::open(restored.config.clone(), restored.storage().clone()).unwrap();
        assert_eq!(reopened.tip().hash(), net.chain.tip().hash());
    }

    /// A net with transfers between two clusters, past an epoch.
    fn busy_net() -> Net {
        let mut net = Net::new(&[ClusterId::AFRICA, ClusterId::EUROPE]);
        let per_epoch = net.chain.config.slots_per_epoch;
        for (nonce, slot) in (1..=per_epoch + 3).enumerate() {
            let to = addr_of(&key(200 + nonce as u8));
            net.transfer(nonce as u64, ClusterId::AFRICA, to, 1);
            net.advance(slot);
        }
        net
    }

    #[test]
    fn test_streamed_restore_matches_and_follows() {
        use crate::storage::RedbStorage;
        let mut net = busy_net();
        let snapshot = net.chain.snapshot();
        let trusted = net.chain.tip().hash();
        let bytes = snapshot.encode();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chain.redb");

        let mut restored = Blockchain::restore_encoded(
            net.chain.config.clone(),
            net.genesis.clone(),
            RedbStorage::open(&path).unwrap(),
            &bytes,
            trusted,
        )
        .unwrap();
        assert!(restored.state.as_disk().is_some());
        assert_eq!(restored.height(), net.chain.height());
        assert_eq!(restored.state.accounts(), net.chain.state.accounts());
        assert_eq!(restored.total_burned(), net.chain.total_burned());
        assert_eq!(
            restored.tip_voters().to_vec(),
            net.chain.tip_voters().to_vec()
        );
        assert_eq!(restored.slot_seed(1_000), net.chain.slot_seed(1_000));

        let per_epoch = net.chain.config.slots_per_epoch;
        for slot in per_epoch + 4..per_epoch * 2 + 2 {
            let block = net.advance(slot);
            restored.apply_block(block).unwrap();
        }
        assert_eq!(restored.state.state_root(), net.chain.state.state_root());
        drop(restored);
        let reopened =
            Blockchain::open(net.chain.config.clone(), RedbStorage::open(&path).unwrap()).unwrap();
        assert_eq!(reopened.tip().hash(), net.chain.tip().hash());
    }

    /// Blocks and receipts of `from..=to` as `source` holds them.
    fn history_of<S: Storage>(
        source: &Blockchain<S>,
        from: u64,
        to: u64,
    ) -> Vec<(Block, Vec<TransactionReceipt>)> {
        (from..=to)
            .map(|height| {
                let block = source.block_by_height(height).unwrap().unwrap();
                let receipts = source
                    .receipts_by_block_hash(block.hash())
                    .unwrap()
                    .unwrap();
                (block, receipts)
            })
            .collect()
    }

    /// Restore `net`'s tip into `storage`, backfill everything from `net` in
    /// batches of 4, and check the history matches.
    fn restore_and_backfill<S: Storage>(net: &Net, storage: S) {
        let trusted = net.chain.tip().hash();
        let mut restored = Blockchain::restore(
            net.chain.config.clone(),
            net.genesis.clone(),
            storage,
            net.chain.snapshot(),
            trusted,
        )
        .unwrap();
        let sender = addr_of(&net.sender);
        let height = restored.height();
        // Only the snapshot block's own transactions, to start with.
        let before = restored.address_history(sender, None, 100).unwrap();
        assert!(before
            .iter()
            .all(|(block, _, _)| block.header.height == height));
        assert_eq!(
            restored.history_gap(0, 4).unwrap(),
            Some((height - 4, height - 1))
        );

        let mut batches = 0;
        while let Some((from, to)) = restored.history_gap(0, 4).unwrap() {
            let stored = restored.backfill(history_of(&net.chain, from, to)).unwrap();
            assert_eq!(stored as u64, to - from + 1);
            batches += 1;
        }
        assert_eq!(batches, (height - 1).div_ceil(4));
        assert_eq!(restored.earliest_block().unwrap(), Some(1));

        let hashes = |chain: &Blockchain<S>| -> Vec<(u64, Hash)> {
            chain
                .address_history(sender, None, 100)
                .unwrap()
                .iter()
                .map(|(block, index, _)| (block.header.height, block.transactions[*index].hash()))
                .collect()
        };
        let expected: Vec<(u64, Hash)> = net
            .chain
            .address_history(sender, None, 100)
            .unwrap()
            .iter()
            .map(|(block, index, _)| (block.header.height, block.transactions[*index].hash()))
            .collect();
        assert!(expected.len() as u64 > height / 2);
        assert_eq!(hashes(&restored), expected);
        let tx = expected.last().unwrap().1;
        let (_, _, receipt) = restored.transaction_by_hash(tx).unwrap().unwrap();
        assert!(receipt.unwrap().success);
    }

    #[test]
    fn test_backfill_restores_history_below_a_snapshot() {
        let net = busy_net();
        restore_and_backfill(&net, InMemoryStorage::new());
        let dir = tempfile::tempdir().unwrap();
        restore_and_backfill(
            &net,
            crate::storage::RedbStorage::open(dir.path().join("chain.redb")).unwrap(),
        );
    }

    #[cfg(feature = "rocksdb-storage")]
    #[test]
    fn test_backfill_restores_history_below_a_snapshot_on_rocksdb() {
        let dir = tempfile::tempdir().unwrap();
        restore_and_backfill(
            &busy_net(),
            crate::storage::RocksDbStorage::open(dir.path()).unwrap(),
        );
    }

    #[test]
    fn test_backfill_refuses_what_does_not_link() {
        let net = busy_net();
        let trusted = net.chain.tip().hash();
        let mut restored = Blockchain::restore(
            net.chain.config.clone(),
            net.genesis.clone(),
            InMemoryStorage::new(),
            net.chain.snapshot(),
            trusted,
        )
        .unwrap();
        let h = restored.height();
        let refused = |restored: &mut Blockchain, batch| {
            let err = restored.backfill(batch).unwrap_err();
            assert_eq!(
                restored.earliest_block().unwrap(),
                Some(h),
                "nothing stored"
            );
            err
        };

        // Not next to the earliest block held.
        let err = refused(&mut restored, history_of(&net.chain, h - 4, h - 2));
        assert!(err.contains("expected block"), "{err}");
        // A gap inside the batch.
        let mut gapped = history_of(&net.chain, h - 4, h - 1);
        gapped.remove(1);
        assert!(refused(&mut restored, gapped).contains("expected block"));
        // A block from another chain at the right height.
        let other = busy_net_with_offset(1);
        let mut foreign = history_of(&net.chain, h - 2, h - 1);
        foreign[0] = history_of(&other.chain, h - 2, h - 2).remove(0);
        assert!(refused(&mut restored, foreign).contains("does not link"));
        // Receipts that do not match the header.
        let mut lying = history_of(&net.chain, h - 2, h - 1);
        let (block, receipts) = &mut lying[1];
        assert!(!block.transactions.is_empty());
        receipts[0].gas_used += 1;
        assert!(refused(&mut restored, lying).contains("receipts"));
        let mut short = history_of(&net.chain, h - 2, h - 1);
        short[1].1.clear();
        assert!(refused(&mut restored, short).contains("receipts"));

        // Error text is not committed to, so it is not kept.
        let mut worded = history_of(&net.chain, h - 2, h - 1);
        worded[1].1[0].error = Some("made up".to_string());
        restored.backfill(worded).unwrap();
        let block = restored.block_by_height(h - 1).unwrap().unwrap();
        let receipts = restored
            .receipts_by_block_hash(block.hash())
            .unwrap()
            .unwrap();
        assert_eq!(receipts[0].error, None);

        // With pruning, only down to what the pruner keeps.
        let keep = 5;
        let floor = restored.finalized_height() + 1 - keep;
        assert_eq!(
            restored.history_gap(keep, 64).unwrap(),
            Some((floor, h - 3))
        );
    }

    /// Like [`busy_net`], with different transfers, so its blocks differ.
    fn busy_net_with_offset(offset: u8) -> Net {
        let mut net = Net::new(&[ClusterId::AFRICA, ClusterId::EUROPE]);
        let per_epoch = net.chain.config.slots_per_epoch;
        for (nonce, slot) in (1..=per_epoch + 3).enumerate() {
            let to = addr_of(&key(100 + offset + nonce as u8));
            net.transfer(nonce as u64, ClusterId::AFRICA, to, 2);
            net.advance(slot);
        }
        net
    }

    /// An encoded snapshot assembled by hand, accounts in the order given.
    fn encode_parts(snapshot: &Snapshot, accounts: &[(Address, Account)]) -> Vec<u8> {
        use bincode::Options;
        let parts = (
            &snapshot.block,
            accounts,
            &snapshot.validators,
            &snapshot.scorer,
            &snapshot.beacon,
            snapshot.total_burned,
            &snapshot.voters,
        );
        let mut bytes = b"NXS4".to_vec();
        bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .serialize_into(&mut bytes, &parts)
            .unwrap();
        bytes
    }

    #[test]
    fn test_streamed_restore_rejects_bad_snapshots_and_leaves_nothing() {
        use crate::storage::RedbStorage;
        let net = busy_net();
        let snapshot = net.chain.snapshot();
        let trusted = net.chain.tip().hash();
        let accounts = snapshot.state.accounts();
        assert_eq!(encode_parts(&snapshot, &accounts), snapshot.encode());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chain.redb");
        let restore = |bytes: &[u8], trusted: Hash| {
            let result = Blockchain::restore_encoded(
                net.chain.config.clone(),
                net.genesis.clone(),
                RedbStorage::open(&path).unwrap(),
                bytes,
                trusted,
            )
            .map(|_| ());
            let store = RedbStorage::open(&path).unwrap();
            assert!(!store.is_initialized());
            assert_eq!(store.load_state().unwrap().account_count(), 0);
            result.unwrap_err()
        };

        let good = snapshot.encode();
        assert!(restore(&good, Hash::compute(b"other")).contains("trusted hash"));

        let mut extra = accounts.clone();
        extra.push((Address([0xff; 20]), Account::new(5)));
        assert!(restore(&encode_parts(&snapshot, &extra), trusted).contains("state_root"));

        let mut changed = accounts.clone();
        changed[0].1.balance += 1;
        assert!(restore(&encode_parts(&snapshot, &changed), trusted).contains("state_root"));

        let mut reordered = accounts.clone();
        reordered.swap(0, 1);
        assert!(restore(&encode_parts(&snapshot, &reordered), trusted).contains("order"));

        let mut forged = snapshot.clone();
        forged.total_burned += 1;
        assert!(restore(&forged.encode(), trusted).contains("consensus"));

        assert!(restore(&good[..good.len() - 3], trusted).contains("decode"));
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(restore(&trailing, trusted).contains("trailing"));

        // After all that, the same store takes the good snapshot.
        Blockchain::restore_encoded(
            net.chain.config.clone(),
            net.genesis.clone(),
            RedbStorage::open(&path).unwrap(),
            &good,
            trusted,
        )
        .unwrap();
    }

    #[test]
    fn test_restore_rejects_untrusted_or_tampered_snapshots() {
        let mut net = Net::single();
        net.transfer(0, ClusterId::AFRICA, addr_of(&key(9)), 1);
        net.advance(1);
        net.advance(2);
        let trusted = net.chain.tip().hash();
        let restore = |snapshot: Snapshot, trusted: Hash| {
            Blockchain::restore(
                net.chain.config.clone(),
                net.genesis.clone(),
                InMemoryStorage::new(),
                snapshot,
                trusted,
            )
            .map(|_| ())
        };

        let err = restore(net.chain.snapshot(), Hash::compute(b"other")).unwrap_err();
        assert!(err.contains("trusted hash"), "{err}");

        let mut forged = net.chain.snapshot();
        forged
            .state
            .set_account(addr_of(&key(66)), Account::new(1_000_000));
        assert!(restore(forged, trusted).unwrap_err().contains("state_root"));

        let mut forged = net.chain.snapshot();
        forged.total_burned += 1;
        assert!(restore(forged, trusted).unwrap_err().contains("consensus"));

        let mut forged = net.chain.snapshot();
        forged.voters = ValidatorSet::new();
        assert!(restore(forged, trusted).unwrap_err().contains("consensus"));

        assert!(Snapshot::decode(b"NXS1garbage").is_err());
        assert!(Snapshot::decode(b"nope").is_err());
        restore(net.chain.snapshot(), trusted).unwrap();
    }

    fn priced_transfer(net: &Net, nonce: u64, gas_price: u64) -> SignedTransaction {
        TransactionBuilder::new(nonce, ClusterId::AFRICA)
            .chain_id(net.chain.config.chain_id.clone())
            .to(addr_of(&key(9)))
            .value(1)
            .gas_price(gas_price)
            .sign(&net.sender)
    }

    #[test]
    fn address_history_pages_newest_first() {
        let mut config = ChainConfig::dev();
        config.min_base_fee = 10;
        let mut net = Net::with_config(&[ClusterId::AFRICA], config);
        let sender = addr_of(&net.sender);
        let recipient = addr_of(&key(9));
        let mut hashes = Vec::new();
        for (height, nonces) in [(1, [0, 1]), (2, [2, 3])] {
            for nonce in nonces {
                let tx = priced_transfer(&net, nonce, 20);
                hashes.push(tx.hash());
                net.chain.add_transaction(tx).unwrap();
            }
            net.advance(height);
        }
        let positions = |address, before, limit| {
            net.chain
                .address_history(address, before, limit)
                .unwrap()
                .into_iter()
                .map(|(block, index, receipt)| {
                    assert!(receipt.unwrap().success);
                    (block.header.height, index as u32)
                })
                .collect::<Vec<_>>()
        };
        let all = [(2, 1), (2, 0), (1, 1), (1, 0)];
        assert_eq!(positions(recipient, None, 10), all);
        assert_eq!(positions(sender, None, 10), all);
        assert_eq!(positions(recipient, None, 3), all[..3]);
        assert_eq!(positions(recipient, Some((2, 0)), 10), all[2..]);
        assert!(positions(addr_of(&key(7)), None, 10).is_empty());
        let newest = net.chain.address_history(recipient, None, 1).unwrap();
        assert_eq!(newest[0].0.transactions[newest[0].1].hash(), hashes[3]);
    }

    #[test]
    fn test_base_fee_rises_with_full_blocks_and_is_burned() {
        let mut config = ChainConfig::dev();
        config.max_txs_per_block = 2; // gas target: one transfer
        config.min_base_fee = 10;
        let mut net = Net::with_config(&[ClusterId::AFRICA], config);
        assert_eq!(net.chain.next_base_fee(), 10);

        // Two transfers fill the block: twice the target.
        net.chain
            .add_transaction(priced_transfer(&net, 0, 50))
            .unwrap();
        net.chain
            .add_transaction(priced_transfer(&net, 1, 50))
            .unwrap();
        let operator = net.chain.validators.to_vec()[0].operator;
        let operator_before = net.chain.state.balance_of(&operator);
        let burned_before = net.chain.total_burned();
        let block = net.advance(1);
        assert_eq!(block.header.base_fee, 10);
        assert_eq!(block.header.gas_used, 2 * economics::TRANSFER_GAS);

        // The base fee is burned; the tip (50 - 10 per gas) is the producer's.
        let gas = u128::from(2 * economics::TRANSFER_GAS);
        let reward = economics::block_reward(&net.chain.config, 1);
        let producer_share = reward * net.chain.config.producer_reward_bps / 10_000;
        assert_eq!(
            net.chain.state.balance_of(&operator) - operator_before,
            producer_share + gas * 40
        );
        assert_eq!(
            net.chain.total_burned() - burned_before,
            gas * 10 + (reward - producer_share)
        );

        // Full block: +1/8. Empty block: back down, never under the floor.
        assert_eq!(net.chain.next_base_fee(), 11);
        let empty = net.advance(2);
        assert_eq!(empty.header.base_fee, 11);
        assert_eq!(net.chain.next_base_fee(), 10);
    }

    #[test]
    fn test_underpriced_transactions_wait_and_cannot_be_forced_in() {
        let mut config = ChainConfig::dev();
        config.min_base_fee = 5;
        let mut net = Net::with_config(&[ClusterId::AFRICA], config);
        assert!(net
            .chain
            .add_transaction(priced_transfer(&net, 0, 4))
            .unwrap_err()
            .contains("base fee"));

        // A producer that slips one in anyway is rejected.
        let mut block = net.produce(1);
        block.transactions.push(priced_transfer(&net, 0, 4));
        block.header.tx_root = merkle_root(
            &block
                .transactions
                .iter()
                .map(|tx| tx.hash())
                .collect::<Vec<_>>(),
        );
        resign(&mut block, net.producer_key(1));
        let err = net.chain.validate_block(&block).unwrap_err();
        assert!(err.contains("below the base fee"), "{err}");

        // A wrong base fee in the header is rejected too.
        let mut block = net.produce(1);
        block.header.base_fee += 1;
        resign(&mut block, net.producer_key(1));
        assert!(net
            .chain
            .validate_block(&block)
            .unwrap_err()
            .contains("base_fee"));
    }

    /// Node B holds a transaction whose nonce is consumed by a different
    /// transaction in a block from node A. B must drop it on import.
    #[test]
    fn test_applied_block_prunes_stale_mempool_txs() {
        let mut a = Net::single();
        let mut b = Net::single();
        let recipient = addr_of(&key(9));
        a.transfer(0, ClusterId::AFRICA, recipient, 1);
        b.transfer(0, ClusterId::EUROPE, recipient, 2);

        let block = a.produce(1);
        b.chain.apply_block(block).unwrap();
        assert!(b.chain.mempool.is_empty());
    }

    #[cfg(feature = "rocksdb-storage")]
    #[test]
    fn test_rocksdb_chain_reopen_and_continue() {
        let dir = tempfile::tempdir().unwrap();
        let producer_key = key(100);
        let sender_key = key(1);
        let config = ChainConfig::dev();
        let genesis = GenesisConfig::new(config.chain_id.clone(), GENESIS_TS)
            .with_account(addr_of(&sender_key), Account::nxr_to_base(10_000))
            .with_validator_key(&producer_key, ClusterId::AFRICA, ValidatorInfo::MIN_STAKE);

        let storage = RocksDbStorage::open(dir.path()).unwrap();
        let mut chain = Blockchain::bootstrap(config.clone(), genesis, storage).unwrap();
        let recipient = addr_of(&key(9));
        let first = TransactionBuilder::new(0, ClusterId::AFRICA)
            .chain_id(config.chain_id.clone())
            .to(recipient)
            .value(Account::nxr_to_base(1))
            .sign(&sender_key);
        chain.add_transaction(first).unwrap();
        let block = chain
            .produce_next_block(&producer_key, chain.slot_start(1))
            .unwrap();
        let block_hash = block.hash();
        chain.apply_block(block).unwrap();

        let vote = Vote::sign(
            &producer_key,
            &config.chain_id,
            VoteType::Precommit,
            1,
            0,
            block_hash,
            5,
        );
        let mut round = FinalityRound::new(config.chain_id.clone(), 1, 0, &chain.validators);
        let commit = round.submit_vote(vote).unwrap().unwrap();
        chain.record_commit(commit).unwrap();
        drop(chain);

        let storage = RocksDbStorage::open(dir.path()).unwrap();
        let mut reopened = Blockchain::open(config.clone(), storage).unwrap();
        assert_eq!(reopened.height(), 1);
        assert_eq!(reopened.tip().hash(), block_hash);
        assert_eq!(reopened.finalized_height(), 1);
        assert_eq!(
            reopened.state.balance_of(&recipient),
            Account::nxr_to_base(1)
        );

        let second = TransactionBuilder::new(1, ClusterId::AFRICA)
            .chain_id(config.chain_id.clone())
            .to(recipient)
            .value(Account::nxr_to_base(2))
            .sign(&sender_key);
        reopened.add_transaction(second).unwrap();
        let next = reopened
            .produce_next_block(&producer_key, reopened.slot_start(2))
            .unwrap();
        reopened.apply_block(next).unwrap();

        assert_eq!(reopened.height(), 2);
        assert_eq!(
            reopened.state.balance_of(&recipient),
            Account::nxr_to_base(3)
        );
    }

    // ── P5: staking, slashing, liveness ─────────────────────────────────────

    impl Net {
        /// Send a staking call from the sender (who operates the validators
        /// it registers).
        fn stake_call(&mut self, nonce: u64, call: &StakingCall, value: u128) {
            let tx = TransactionBuilder::new(nonce, ClusterId::AFRICA)
                .chain_id(self.chain.config.chain_id.clone())
                .to(staking_address())
                .value(value)
                .data(call.encode())
                .sign(&self.sender);
            self.chain.add_transaction(tx).unwrap();
        }

        /// Produce blocks at consecutive slots until the mempool is empty.
        fn drain_mempool(&mut self) {
            for _ in 0..20 {
                if self.chain.mempool.is_empty() {
                    return;
                }
                let slot = self.chain.tip().header.slot + 1;
                self.advance(slot);
            }
            panic!("mempool never drained");
        }

        /// Produce one block in the first slot of `epoch`.
        fn advance_to_epoch(&mut self, epoch: u64) {
            self.advance(epoch * self.chain.config.slots_per_epoch);
        }

        fn info(&self, key: &PrivateKey) -> ValidatorInfo {
            self.chain
                .validators
                .get(&ValidatorId::of(&key.public_key()))
                .cloned()
                .unwrap()
        }
    }

    fn double_vote(key: &PrivateKey, chain_id: &str, height: u64) -> Evidence {
        let vote = |hash: &str| {
            Vote::sign(
                key,
                chain_id,
                VoteType::Precommit,
                height,
                0,
                Hash::compute(hash.as_bytes()),
                5,
            )
        };
        Evidence::DoubleVote {
            first: vote("a"),
            second: vote("b"),
        }
    }

    #[test]
    fn test_rewards_go_to_operator_not_consensus_key() {
        let validator = key(100);
        let operator = addr_of(&key(77));
        let config = ChainConfig::dev();
        let genesis = GenesisConfig::new(config.chain_id.clone(), GENESIS_TS)
            .with_validator_operated_by(
                &validator,
                operator,
                ClusterId::AFRICA,
                ValidatorInfo::MIN_STAKE,
            );
        let mut net = Net {
            chain: Blockchain::new(config, genesis.clone()).unwrap(),
            genesis,
            validators: vec![validator.clone()],
            sender: key(1),
            offline: Vec::new(),
        };
        net.advance(1);
        assert!(net.chain.state.balance_of(&operator) > 0);
        assert_eq!(net.chain.state.balance_of(&addr_of(&validator)), 0);
    }

    #[test]
    fn test_registration_bonds_at_next_epoch_and_unbonding_refunds() {
        let mut net = Net::single();
        let newcomer = key(50);
        let operator = addr_of(&net.sender);
        let call = StakingCall::register(
            &net.chain.config.chain_id,
            &newcomer,
            operator,
            ClusterId::AFRICA,
        );
        let before = net.chain.state.balance_of(&operator);
        net.stake_call(0, &call, ValidatorInfo::MIN_STAKE);
        net.drain_mempool();
        net.validators.push(newcomer.clone());

        let receipt = &net.chain.receipts_by_height(1).unwrap().unwrap()[0];
        assert!(receipt.success, "{:?}", receipt.error);
        assert_eq!(
            net.chain.state.balance_of(&operator),
            before - ValidatorInfo::MIN_STAKE - receipt.gas_used as u128
        );
        assert_eq!(net.info(&newcomer).status, ValidatorStatus::Pending);
        assert_eq!(net.info(&newcomer).operator, operator);

        net.advance_to_epoch(1);
        assert_eq!(net.info(&newcomer).status, ValidatorStatus::Bonded);
        assert_eq!(net.chain.validators.eligible().len(), 2);

        // Unbond: leaves at the next boundary, refunded after the period.
        let id = ValidatorId::of(&newcomer.public_key());
        net.stake_call(1, &StakingCall::Unbond { validator: id }, 0);
        net.drain_mempool();
        let epoch = net.chain.epoch() + 1;
        net.advance_to_epoch(epoch);
        let completion = epoch + net.chain.config.unbonding_epochs();
        assert_eq!(
            net.info(&newcomer).status,
            ValidatorStatus::Unbonding {
                completion_epoch: completion
            }
        );
        assert!(!net.info(&newcomer).is_eligible());

        let balance = net.chain.state.balance_of(&operator);
        net.advance_to_epoch(completion);
        assert_eq!(net.info(&newcomer).status, ValidatorStatus::Unbonded);
        assert_eq!(net.info(&newcomer).stake, 0);
        assert!(net.chain.state.balance_of(&operator) >= balance + ValidatorInfo::MIN_STAKE);
    }

    #[test]
    fn test_staking_tx_earns_no_activity() {
        let mut net = Net::single();
        let call = StakingCall::register(
            &net.chain.config.chain_id,
            &key(50),
            addr_of(&net.sender),
            ClusterId::AFRICA,
        );
        net.stake_call(0, &call, ValidatorInfo::MIN_STAKE);
        net.drain_mempool();
        net.validators.push(key(50));
        net.advance_to_epoch(1);
        let africa = net
            .chain
            .tip()
            .header
            .activity_proof
            .cluster_scores
            .iter()
            .find(|s| s.cluster_id == ClusterId::AFRICA)
            .unwrap()
            .clone();
        assert_eq!(africa.tx_count, 0);
    }

    #[test]
    fn test_double_vote_evidence_slashes_and_jails() {
        let mut net = Net::new(&[ClusterId::AFRICA; 4]);
        net.advance(1);
        let offender = net.validators[3].clone();
        let stake = net.info(&offender).stake;
        let evidence = double_vote(&offender, &net.chain.config.chain_id, 1);
        net.chain.add_evidence(evidence.clone()).unwrap();
        assert!(
            net.chain.add_evidence(evidence.clone()).is_err(),
            "duplicate"
        );

        let burned = net.chain.total_burned();
        let block = net.advance(2);
        assert_eq!(block.evidence, vec![evidence.clone()]);
        let info = net.info(&offender);
        assert!(matches!(
            info.status,
            ValidatorStatus::Jailed {
                reason: SlashReason::DoubleSign,
                ..
            }
        ));
        let penalty = SlashReason::DoubleSign.penalty_amount(stake);
        assert_eq!(info.stake, stake - penalty);
        assert!(net.chain.total_burned() >= burned + penalty);
        assert!(net.chain.pending_evidence().is_empty());

        // Punished once only.
        let err = net.chain.add_evidence(evidence).unwrap_err();
        assert!(err.contains("punished"), "{err}");
        // A jailed validator is never picked to produce.
        for slot in 3..40 {
            let (_, leader) = net.chain.expected_producer(slot).unwrap();
            assert_ne!(leader, info.id);
        }
        net.advance(3);
    }

    #[test]
    fn test_reject_block_with_bogus_or_unknown_evidence() {
        let mut net = Net::new(&[ClusterId::AFRICA; 2]);
        net.advance(1);
        net.finalize_tip();
        // Two votes for the same block are not an offence.
        let vote = Vote::sign(
            &net.validators[1],
            &net.chain.config.chain_id,
            VoteType::Precommit,
            1,
            0,
            Hash::compute(b"a"),
            5,
        );
        let bogus = Evidence::DoubleVote {
            first: vote.clone(),
            second: vote,
        };
        assert!(net.chain.add_evidence(bogus.clone()).is_err());
        // Evidence against a non-validator is refused too.
        assert!(net
            .chain
            .add_evidence(double_vote(&key(9), &net.chain.config.chain_id, 1))
            .is_err());

        // A producer cannot smuggle bogus evidence in.
        let slot = 2;
        let producer = net.producer_key(slot).clone();
        let mut block = net.produce(slot);
        block.evidence = vec![bogus];
        block.header.evidence_root = evidence_root(&block.evidence);
        resign(&mut block, &producer);
        let err = net.chain.validate_block(&block).unwrap_err();
        assert!(err.contains("evidence"), "{err}");
    }

    #[test]
    fn a_late_precommit_joins_the_commit_and_spares_the_voter() {
        let mut net = Net::new(&[ClusterId::AFRICA; 4]);
        let slow = net.validators[3].clone();
        let slow_id = ValidatorId::of(&slow.public_key());
        let chain_id = net.chain.config.chain_id.clone();
        let late = |chain: &Blockchain, round: u32, ts: u64| {
            Vote::sign(
                &slow,
                &chain_id,
                VoteType::Precommit,
                chain.height(),
                round,
                chain.tip().hash(),
                ts,
            )
        };
        let limit = net.chain.config.max_consecutive_missed_slots;
        net.offline.push(slow_id);
        net.advance(1);
        for slot in 2..=limit + 2 {
            net.finalize_tip();
            assert_eq!(net.chain.tip_commit().unwrap().signatures.len(), 3);

            // Precommits for another round, and forged ones, do not count.
            assert_eq!(
                net.chain.add_late_precommit(&late(&net.chain, 1, 7)),
                Ok(false)
            );
            let mut forged = late(&net.chain, 0, 7);
            forged.timestamp += 1;
            assert!(net.chain.add_late_precommit(&forged).is_err());

            assert_eq!(
                net.chain.add_late_precommit(&late(&net.chain, 0, 7)),
                Ok(true)
            );
            assert_eq!(
                net.chain.add_late_precommit(&late(&net.chain, 0, 8)),
                Ok(false),
                "a second precommit from the same voter"
            );
            assert_eq!(net.chain.tip_commit().unwrap().signatures.len(), 4);
            let block = net.advance(slot);
            assert_eq!(block.last_commit.unwrap().signatures.len(), 4);
        }
        // Past the downtime limit, and never counted as down.
        assert_eq!(net.info(&slow).consecutive_missed, 0);
        assert!(net.info(&slow).is_eligible());
    }

    #[test]
    fn a_producer_that_leaves_precommits_out_earns_less() {
        let mut net = Net::new(&[ClusterId::AFRICA; 4]);
        net.advance(1);
        let reward = economics::block_reward(&net.chain.config, 2);
        let bonus = reward * net.chain.config.commit_inclusion_bps / 10_000;

        let before = net.chain.total_burned();
        net.advance(2); // every precommit included
        let full = net.chain.total_burned() - before;

        net.offline
            .push(ValidatorId::of(&net.validators[3].public_key()));
        let before = net.chain.total_burned();
        net.advance(3); // one of four equal voters left out
        let partial = net.chain.total_burned() - before;
        assert_eq!(partial, full + bonus / 4);
    }

    #[test]
    fn an_upgrade_switches_header_version_and_rules_at_its_height() {
        let mut config = ChainConfig::dev();
        config.version = 1;
        config.upgrades = vec![crate::protocol::ProtocolUpgrade {
            version: 2,
            height: 4,
        }];
        let mut net = Net::with_config(&[ClusterId::AFRICA; 4], config);
        net.offline
            .push(ValidatorId::of(&net.validators[3].public_key()));
        let reward = economics::block_reward(&net.chain.config, 2);
        let bonus = reward * net.chain.config.commit_inclusion_bps / 10_000;

        net.advance(1);
        let mut burned = Vec::new();
        for slot in 2..=5 {
            let before = net.chain.total_burned();
            let block = net.advance(slot);
            let expected = if slot < 4 { 1 } else { 2 };
            assert_eq!(block.header.version, expected, "block {slot}");
            burned.push(net.chain.total_burned() - before);
        }
        // v1 pays the full producer share whatever the commit holds; from
        // v2 on, the voter left out costs a quarter of the inclusion part.
        assert_eq!(burned[0], burned[1]);
        assert_eq!(burned[2], burned[0] + bonus / 4);
        assert_eq!(burned[3], burned[2]);

        // A block made under the old version after the upgrade is refused.
        net.finalize_tip();
        let slot = 6;
        let producer = net.producer_key(slot).clone();
        let mut stale = net.produce(slot);
        stale.header.version = 1;
        resign(&mut stale, &producer);
        let err = net.chain.validate_block(&stale).unwrap_err();
        assert!(err.contains("version"), "{err}");
    }

    #[test]
    fn a_release_stops_at_a_version_it_does_not_implement() {
        let mut config = ChainConfig::dev();
        config.upgrades = vec![crate::protocol::ProtocolUpgrade {
            version: crate::protocol::CURRENT + 1,
            height: 3,
        }];
        let mut net = Net::with_config(&[ClusterId::AFRICA], config);
        net.advance(1);
        net.advance(2);
        net.finalize_tip();
        let err = net
            .chain
            .produce_next_block(net.producer_key(3), net.chain.slot_start(3))
            .unwrap_err();
        assert!(err.contains("upgrade nexora"), "{err}");
        assert_eq!(net.chain.height(), 2);
    }

    /// Advance one block and finalize it; its light block.
    fn light_step(net: &mut Net) -> crate::light::LightBlock {
        let slot = net.chain.tip().header.slot + 1;
        net.advance(slot);
        net.finalize_tip();
        net.chain.light_block().unwrap()
    }

    const TRUSTING: u64 = 1_000_000;

    #[test]
    fn a_light_client_follows_the_validators_through_a_change() {
        use crate::light::{voters_commitment, voters_of, TrustedState, Update};
        let mut net = Net::new(&[ClusterId::AFRICA; 4]);
        let chain_id = net.chain.config.chain_id.clone();
        net.advance(1);
        assert!(net.chain.light_block().is_err(), "tip not finalized");
        net.finalize_tip();
        let first = net.chain.light_block().unwrap();
        let commitment = voters_commitment(&voters_of(net.chain.tip_voters()));
        assert!(TrustedState::anchor(&first, &chain_id, &Hash::ZERO).is_err());
        assert!(TrustedState::anchor(&first, "other", &commitment).is_err());
        let mut trust = TrustedState::anchor(&first, &chain_id, &commitment).unwrap();
        assert_eq!(trust.voters.len(), 4);

        // The next block: checked exactly.
        let second = light_step(&mut net);
        let now = |b: &crate::light::LightBlock| b.header.timestamp + 1;
        assert_eq!(
            trust.update(&second, now(&second), TRUSTING),
            Ok(Update::Next)
        );
        assert_eq!(
            trust.update(&second, now(&second), TRUSTING),
            Ok(Update::Unchanged)
        );
        assert!(trust.update(&first, now(&second), TRUSTING).is_err());

        // A validator double-signs and is jailed: the voters change.
        let offender = net.validators[3].clone();
        net.chain
            .add_evidence(double_vote(&offender, &chain_id, 2))
            .unwrap();
        light_step(&mut net);
        light_step(&mut net);
        let fifth = light_step(&mut net);
        assert_eq!(voters_of(&fifth.voters).len(), 3);
        assert_eq!(
            trust.update(&fifth, now(&fifth), TRUSTING),
            Ok(Update::Skipped { skipped: 2 })
        );
        assert_eq!(trust.voters.len(), 3);
        assert!(!trust
            .voters
            .iter()
            .any(|v| v.id == ValidatorId::of(&offender.public_key())));
        // Exactly, one block at a time, from here on.
        let sixth = light_step(&mut net);
        assert_eq!(
            trust.update(&sixth, now(&sixth), TRUSTING),
            Ok(Update::Next)
        );

        // Account reads check against the state the client follows.
        let proof = net.chain.account_proof(addr_of(&net.sender)).unwrap();
        assert!(proof.verify(&chain_id, &trust.voters_commitment()).is_ok());
    }

    #[test]
    fn a_light_client_refuses_what_its_validators_did_not_sign() {
        use crate::light::{voters_commitment, voters_of, TrustedState, MAX_CLOCK_DRIFT_MS};
        // Minute slots, so header times leave room to test clock drift.
        let mut config = ChainConfig::dev();
        config.slot_duration_ms = 60_000;
        let mut net = Net::with_config(&[ClusterId::AFRICA; 4], config.clone());
        let chain_id = net.chain.config.chain_id.clone();
        net.advance(1);
        light_step(&mut net);
        let trusted_block = net.chain.light_block().unwrap();
        let commitment = voters_commitment(&voters_of(net.chain.tip_voters()));
        let trust = TrustedState::anchor(&trusted_block, &chain_id, &commitment).unwrap();
        let next = light_step(&mut net);
        let now = next.header.timestamp + 1;
        let refused = |block: &crate::light::LightBlock, now: u64| {
            trust.clone().update(block, now, TRUSTING).unwrap_err()
        };

        // A node that edits the voters, or the parts of the root, is caught.
        let mut padded = next.clone();
        let id = ValidatorId::of(&net.validators[0].public_key());
        padded.voters.add_stake(id, 1).unwrap();
        assert!(
            refused(&padded, now).contains("commits to"),
            "{}",
            refused(&padded, now)
        );
        let mut burned = next.clone();
        burned.total_burned += 1;
        assert!(refused(&burned, now).contains("commits to"));
        let mut thin = next.clone();
        thin.commit.signatures.truncate(2);
        assert!(refused(&thin, now).contains("not finalized"));

        // A chain with the same id run by other validators: self-consistent,
        // fully signed, and refused.
        let mut impostor = Net::with_keys(&[ClusterId::AFRICA; 4], config, 150);
        impostor.advance(1);
        let fake2 = light_step(&mut impostor);
        assert!(fake2.verify(&chain_id).is_ok());
        assert!(refused(&fake2, now).contains("different block at trusted height"));
        let fake3 = light_step(&mut impostor);
        assert!(refused(&fake3, now).contains("does not follow"));
        light_step(&mut impostor);
        let fake5 = light_step(&mut impostor);
        assert!(
            refused(&fake5, fake5.header.timestamp).contains("too few"),
            "{}",
            refused(&fake5, fake5.header.timestamp)
        );

        // Trust runs out; clocks are checked.
        let late = trust.time_ms + TRUSTING + 1;
        assert!(refused(&next, late).contains("trusting period"));
        let early = next.header.timestamp - MAX_CLOCK_DRIFT_MS - 1;
        assert!(refused(&next, early).contains("future"));
        // Nothing above moved the trusted state.
        let mut trust = trust;
        assert!(trust.update(&next, now, TRUSTING).is_ok());
    }

    #[test]
    fn an_account_proof_verifies_and_any_tampering_is_caught() {
        use crate::light::{voters_commitment, voters_of};
        let mut net = Net::new(&[ClusterId::AFRICA; 4]);
        let recipient = addr_of(&key(9));
        net.advance(1);
        net.transfer(0, ClusterId::AFRICA, recipient, 7);
        net.advance(2);
        assert!(
            net.chain.account_proof(recipient).is_err(),
            "tip not finalized"
        );
        net.finalize_tip();

        let chain_id = net.chain.config.chain_id.clone();
        let trusted = voters_commitment(&voters_of(net.chain.tip_voters()));
        let proof = net.chain.account_proof(recipient).unwrap();
        let account = proof.verify(&chain_id, &trusted).unwrap();
        assert_eq!(account.balance, Account::nxr_to_base(7));

        // An address with no account proves empty.
        let nobody = addr_of(&key(77));
        let empty = net.chain.account_proof(nobody).unwrap();
        assert!(empty.account.is_none());
        assert_eq!(empty.verify(&chain_id, &trusted).unwrap().balance, 0);

        let refused = |p: &crate::light::AccountProof| p.verify(&chain_id, &trusted).unwrap_err();
        let mut rich = proof.clone();
        rich.account.as_mut().unwrap().balance += 1;
        assert!(refused(&rich).contains("state root"), "{}", refused(&rich));

        let mut hidden = proof.clone();
        hidden.account = None;
        assert!(refused(&hidden).contains("state root"));

        let mut forged_root = proof.clone();
        forged_root.header.state_root = Hash::compute(b"another state");
        assert!(refused(&forged_root).contains("commit is not for"));

        let mut thin = proof.clone();
        thin.commit.signatures.truncate(2);
        assert!(refused(&thin).contains("not finalized"));

        // Voters the client does not trust are refused before anything else.
        let mut stranger = proof.clone();
        stranger.voters[0].stake += 1;
        assert!(refused(&stranger).contains("not the ones you trust"));
        assert!(proof.verify("another-chain", &trusted).is_err());
    }

    /// A chain of blocks 1..=8, each paying `recipient` one more NXR from
    /// block 2 on, keeping three states below the tip; the tip finalized.
    fn chain_with_history(recipient: Address) -> Net {
        let mut net = Net::new(&[ClusterId::AFRICA; 4]);
        net.chain.set_state_history(3);
        net.advance(1);
        for slot in 2..=8 {
            net.transfer(slot - 2, ClusterId::AFRICA, recipient, 1);
            net.advance(slot);
        }
        net.finalize_tip();
        net
    }

    #[test]
    fn account_proofs_at_kept_heights_verify() {
        use crate::light::{voters_commitment, voters_of};
        let recipient = addr_of(&key(9));
        let mut net = chain_with_history(recipient);
        let chain_id = net.chain.config.chain_id.clone();
        let trusted = voters_commitment(&voters_of(net.chain.tip_voters()));
        assert_eq!(net.chain.provable_heights(), Some((5, 8)));
        for height in 5..=8 {
            let proof = net.chain.account_proof_at(recipient, Some(height)).unwrap();
            assert_eq!(proof.header.height, height);
            let account = proof.verify(&chain_id, &trusted).unwrap();
            // Block h holds the (h - 1)th payment.
            assert_eq!(account.balance, Account::nxr_to_base(height - 1));
        }
        assert_eq!(
            net.chain.account_proof_at(recipient, None).unwrap(),
            net.chain.account_proof(recipient).unwrap()
        );

        // A past account under the tip's header does not verify.
        let mut moved = net.chain.account_proof_at(recipient, Some(6)).unwrap();
        let tip = net.chain.account_proof(recipient).unwrap();
        moved.header = tip.header;
        moved.commit = tip.commit;
        assert!(moved
            .verify(&chain_id, &trusted)
            .unwrap_err()
            .contains("state root"));

        let err = net.chain.account_proof_at(recipient, Some(4)).unwrap_err();
        assert!(err.contains("proves heights 5 to 8"), "{err}");
        assert!(net.chain.account_proof_at(recipient, Some(9)).is_err());

        net.chain.set_state_history(0);
        assert_eq!(net.chain.provable_heights(), Some((8, 8)));
        assert!(net.chain.account_proof_at(recipient, Some(7)).is_err());
        assert!(net.chain.account_proof_at(recipient, Some(8)).is_ok());
    }

    /// A node that syncs the blocks, learning each commit from the next
    /// block, proves the same past states from a durable store.
    #[test]
    fn account_proofs_at_kept_heights_from_a_durable_store() {
        let recipient = addr_of(&key(9));
        let net = chain_with_history(recipient);
        let dir = tempfile::tempdir().unwrap();
        let storage = crate::storage::RedbStorage::open(dir.path().join("chain.redb")).unwrap();
        let mut synced =
            Blockchain::bootstrap(net.chain.config.clone(), net.genesis.clone(), storage).unwrap();
        synced.set_state_history(3);
        for height in 1..=net.chain.height() {
            let block = net.chain.block_by_height(height).unwrap().unwrap();
            synced.apply_block(block).unwrap();
        }
        assert_eq!(synced.provable_heights(), Some((5, 7)), "tip not final yet");
        synced
            .record_commit(net.chain.tip_commit().unwrap().clone())
            .unwrap();
        assert_eq!(synced.provable_heights(), Some((5, 8)));
        for height in 5..=8 {
            for address in [recipient, addr_of(&key(77))] {
                let ours = synced.account_proof_at(address, Some(height)).unwrap();
                let theirs = net.chain.account_proof_at(address, Some(height)).unwrap();
                assert_eq!(ours.account, theirs.account, "height {height}");
                assert_eq!(ours.proof, theirs.proof, "height {height}");
                assert_eq!(ours.header.hash(), theirs.header.hash());
            }
        }
    }

    #[test]
    fn test_downtime_slashes_validator_missing_from_commits() {
        let mut net = Net::new(&[ClusterId::AFRICA; 4]);
        let absent = net.validators[3].clone();
        net.offline.push(ValidatorId::of(&absent.public_key()));
        let stake = net.info(&absent).stake;
        let limit = net.chain.config.max_consecutive_missed_slots;
        // Block 1 carries no commit; each later block records one miss.
        for slot in 1..=limit {
            net.advance(slot);
            assert!(
                !net.info(&absent).is_jailed(),
                "jailed early at slot {slot}"
            );
        }
        net.advance(limit + 1);
        let info = net.info(&absent);
        assert!(matches!(
            info.status,
            ValidatorStatus::Jailed {
                reason: SlashReason::Downtime,
                ..
            }
        ));
        assert_eq!(
            info.stake,
            stake - SlashReason::Downtime.penalty_amount(stake)
        );
        // Validators that signed every commit are untouched.
        assert_eq!(net.info(&net.validators[0]).consecutive_missed, 0);
        assert!(net.info(&net.validators[0]).is_eligible());
    }

    #[test]
    fn test_network_stall_slashes_nobody() {
        let mut net = Net::new(&[ClusterId::AFRICA; 4]);
        net.advance(1);
        // A long gap with no blocks at all, then the chain resumes.
        net.advance(500);
        net.advance(501);
        for v in &net.validators {
            assert!(net.info(v).is_eligible());
        }
        let missed: u64 = net
            .validators
            .iter()
            .map(|v| net.info(v).slots_missed)
            .sum();
        assert!(missed > 0, "skipped leader slots are still counted");
    }

    #[test]
    fn test_false_activity_proof_is_provable() {
        let mut net = Net::new(&[ClusterId::AFRICA; 3]);
        net.advance(1);
        net.finalize_tip();
        let slot = 2;
        let honest = net.produce(slot);
        assert!(net.chain.activity_fraud(&honest).is_none());

        // The producer inflates its cluster's score.
        let producer = net.producer_key(slot).clone();
        let mut block = honest.clone();
        let proof = &block.header.activity_proof;
        let mut scores = proof.cluster_scores.clone();
        scores[0].normalized_score += 1_000;
        block.header.activity_proof = ActivityProof::new(proof.epoch, scores, proof.vrf_seed);
        resign(&mut block, &producer);
        assert!(net
            .chain
            .validate_block(&block)
            .unwrap_err()
            .contains("activity proof"));

        let evidence = net.chain.activity_fraud(&block).expect("fraud is provable");
        net.chain.add_evidence(evidence).unwrap();
        net.chain.apply_block(honest).unwrap();
        // The evidence stays valid for the rest of the epoch.
        net.advance(3);
        let info = net.info(&producer);
        assert!(matches!(
            info.status,
            ValidatorStatus::Jailed {
                reason: SlashReason::InvalidActivityProof,
                ..
            }
        ));
    }

    /// A false activity proof in the last slot of epoch 0, and its evidence
    /// offered only once the chain is in epoch 1.
    fn late_activity_fraud(version: u32) -> (Net, PrivateKey, Result<(), String>) {
        let mut config = ChainConfig::dev();
        config.version = version;
        let mut net = Net::with_config(&[ClusterId::AFRICA; 3], config);
        let last = net.chain.config.slots_per_epoch - 1;
        for slot in 1..last {
            net.advance(slot);
        }
        net.finalize_tip();
        let honest = net.produce(last);
        let producer = net.producer_key(last).clone();
        let mut block = honest.clone();
        let proof = &block.header.activity_proof;
        let mut scores = proof.cluster_scores.clone();
        scores[0].normalized_score += 1_000;
        block.header.activity_proof = ActivityProof::new(proof.epoch, scores, proof.vrf_seed);
        resign(&mut block, &producer);
        let evidence = net.chain.activity_fraud(&block).expect("fraud is provable");
        net.chain.apply_block(honest).unwrap();
        net.advance(last + 1);
        assert_eq!(net.chain.epoch(), 1);
        let filed = net.chain.add_evidence(evidence);
        (net, producer, filed)
    }

    #[test]
    fn a_false_activity_proof_stays_provable_into_the_next_epoch() {
        let (mut net, producer, filed) = late_activity_fraud(crate::protocol::CURRENT);
        filed.unwrap();
        let slot = net.chain.tip().header.slot + 1;
        net.advance(slot);
        assert!(matches!(
            net.info(&producer).status,
            ValidatorStatus::Jailed {
                reason: SlashReason::InvalidActivityProof,
                ..
            }
        ));
        // In epoch 1 the scorer still holds epoch 0's root (and drops it at
        // the next boundary).
        assert!(net.chain.scorer.scores_root(0).is_some());

        // Before protocol v5, the epoch boundary ended it.
        let (_, _, filed) = late_activity_fraud(4);
        assert!(filed.unwrap_err().contains("another epoch"));
    }

    #[test]
    fn test_reopened_chain_keeps_tip_voters() {
        let mut net = Net::new(&[ClusterId::AFRICA; 2]);
        net.advance(1);
        let storage = net.chain.storage().clone();
        let reopened = Blockchain::open(net.chain.config.clone(), storage).unwrap();
        assert_eq!(reopened.tip_voters(), net.chain.tip_voters());
    }
}
