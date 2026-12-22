//! Single-process blockchain kernel.
//!
//! This is the executable core used before P2P is introduced. It owns state,
//! blocks, mempool, validators, deterministic producer selection, transaction
//! execution, block validation and finality bookkeeping.
//!
//! ## Time
//!
//! Slots are wall-clock windows of `slot_duration_ms` counted from the genesis
//! timestamp. A block names its slot, and its timestamp must fall inside it.
//! A slot whose producer is offline is simply skipped: heights stay contiguous,
//! slots need not.
//!
//! ## Epochs
//!
//! `epoch = slot / slots_per_epoch`. Crossing into a new epoch closes the
//! previous epoch's activity into scores ([`ActivityScorer`]) and rolls the
//! randomness beacon ([`RandomnessBeacon`]). Both are applied lazily, by the
//! first block of the new epoch.
//!
//! ## Finality
//!
//! A block at height `h >= 2` must carry, as `last_commit`, a BFT commit proving
//! more than ⅔ of voting power precommitted block `h - 1`. The producer cannot
//! build on an uncommitted tip. Collected commits are submitted through
//! [`Blockchain::record_commit`].

use crate::config::ChainConfig;
use crate::consensus::{verify_commit, ActivityScorer, RandomnessBeacon, SlotScheduler};
use crate::crypto::hash::{merkle_root, Hash};
use crate::crypto::keys::{PrivateKey, Signature};
use crate::crypto::Address;
use crate::encoding::{domain, Encoder};
use crate::execution::{ExecutionEngine, TransactionReceipt};
use crate::genesis::GenesisConfig;
use crate::mempool::Mempool;
use crate::state::WorldState;
use crate::storage::{ChainMetadata, InMemoryStorage, Storage};
use crate::types::activity::ActivityProof;
use crate::types::block::{commit_hash, Block, BlockHeader, CommitInfo, VrfProof};
use crate::types::cluster::ClusterId;
use crate::types::transaction::SignedTransaction;
use crate::types::validator::{ValidatorId, ValidatorInfo};
use crate::validators::ValidatorSet;

/// Bytes the producer signs to produce its VRF proof for a slot.
///
/// **Placeholder VRF.** The proof is an Ed25519 signature and the output is its
/// hash. Ed25519 is deterministic for an honest signer, but verification does
/// not enforce the nonce, so a malicious producer could produce several valid
/// outputs for one slot. The only effect would be choosing among
/// contributions to a beacon that takes effect two epochs later. Replace with
/// an sr25519 VRF (roadmap P5).
pub fn vrf_input(chain_id: &str, slot: u64, epoch_randomness: &Hash) -> Vec<u8> {
    let mut e = Encoder::new(domain::VRF_INPUT);
    e.str(chain_id).u64(slot).hash(epoch_randomness);
    e.finish()
}

/// VRF output derived from a proof.
pub fn vrf_output(proof: &[u8]) -> Hash {
    let mut e = Encoder::new(domain::VRF_OUTPUT);
    e.bytes(proof);
    e.digest()
}

/// Consensus inputs for one slot, after any pending epoch transition.
struct SlotView {
    epoch: u64,
    scorer: ActivityScorer,
    beacon: RandomnessBeacon,
    slot_seed: Hash,
}

/// Result of executing a block's transactions on top of the tip.
struct BlockExecution {
    state: WorldState,
    receipts: Vec<TransactionReceipt>,
    burned: u128,
    scorer: ActivityScorer,
}

/// Everything `apply_block` needs, computed once during validation.
struct ValidatedBlock {
    execution: BlockExecution,
    beacon: RandomnessBeacon,
}

/// A running Nexora chain backed by a storage implementation.
pub struct Blockchain<S: Storage = InMemoryStorage> {
    pub config: ChainConfig,
    pub state: WorldState,
    pub mempool: Mempool,
    pub validators: ValidatorSet,
    storage: S,
    tip_block: Block,
    genesis_timestamp: u64,
    scorer: ActivityScorer,
    beacon: RandomnessBeacon,
    total_burned: u128,
    finalized_height: u64,
    tip_commit: Option<CommitInfo>,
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
        if storage.is_initialized() {
            return Err("Storage is already initialized".to_string());
        }

        let state = WorldState::with_genesis_accounts(
            genesis
                .accounts
                .iter()
                .map(|account| (account.address, account.balance))
                .collect(),
        );

        let mut validators = ValidatorSet::new();
        for validator in genesis.validators {
            let id = validators.register(
                validator.public_key,
                validator.cluster_id,
                validator.stake,
                genesis.timestamp,
            )?;
            validators.bond(id)?;
        }

        let active_clusters = Self::active_clusters_from(&validators);
        let scorer = ActivityScorer::new(config.clone(), &active_clusters);
        let proof = ActivityProof::new(0, scorer.scores().to_vec(), Hash::ZERO);
        let mut genesis_block = Block::genesis(&genesis.chain_id, genesis.timestamp, proof);
        genesis_block.header.state_root = state.state_root();
        let beacon = RandomnessBeacon::new(&genesis_block.hash());

        let metadata = ChainMetadata {
            chain_id: config.chain_id.clone(),
            tip_height: 0,
            tip_hash: genesis_block.hash(),
            state_root: state.state_root(),
            beacon: beacon.clone(),
            total_burned: 0,
            finalized_height: 0,
            tip_commit: None,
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

        Ok(Blockchain {
            mempool: Mempool::new(config.max_txs_per_block * 10),
            config,
            state,
            validators,
            storage,
            tip_block: genesis_block,
            genesis_timestamp: genesis.timestamp,
            scorer,
            beacon,
            total_burned: 0,
            finalized_height: 0,
            tip_commit: None,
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
            config,
            state,
            validators: storage.load_validators().map_err(|err| err.to_string())?,
            scorer: storage
                .load_activity_scorer()
                .map_err(|err| err.to_string())?,
            storage,
            tip_block,
            genesis_timestamp,
            beacon: metadata.beacon,
            total_burned: metadata.total_burned,
            finalized_height: metadata.finalized_height,
            tip_commit: metadata.tip_commit,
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
        self.mempool.add(tx, &self.state)
    }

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
        Ok(())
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
        let timestamp = now_ms.max(self.tip().header.timestamp + 1);
        self.produce_block(producer_key, self.slot_for_round(round), timestamp)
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
        let public_key = producer_key.public_key();
        let producer = ValidatorId::from_address(Address::from_public_key(&public_key));
        let height = self.height() + 1;
        if timestamp <= self.tip().header.timestamp {
            return Err("Timestamp is not after the tip's timestamp".to_string());
        }
        if slot <= self.tip().header.slot {
            return Err("Slot is not after the tip's slot".to_string());
        }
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
            .get_cluster_txs_ordered(producer_cluster, &self.state, self.config.max_txs_per_block)
            .into_iter()
            .cloned()
            .collect();

        let vrf_proof = producer_key
            .sign(&vrf_input(
                &self.config.chain_id,
                slot,
                &view.beacon.randomness(),
            ))
            .to_bytes()
            .to_vec();
        let execution = self.execute(&view.scorer, &transactions, producer, producer_cluster);
        let tx_root = merkle_root(
            &transactions
                .iter()
                .map(|tx| tx.hash())
                .collect::<Vec<Hash>>(),
        );

        let mut header = BlockHeader {
            version: self.config.version,
            chain_id: self.config.chain_id.clone(),
            height,
            slot,
            timestamp,
            parent_hash: self.tip().hash(),
            state_root: execution.state.state_root(),
            tx_root,
            receipts_root: ExecutionEngine::receipts_root(&execution.receipts),
            last_commit_hash: commit_hash(self.tip_commit.as_ref()),
            activity_proof: ActivityProof::new(
                view.epoch,
                view.scorer.scores().to_vec(),
                view.slot_seed,
            ),
            producer,
            producer_cluster,
            vrf_proof: VrfProof {
                output: vrf_output(&vrf_proof),
                proof: vrf_proof,
            },
            signature: Signature::zero(),
        };
        header.signature = producer_key.sign(&header.signable_bytes());

        Ok(Block {
            header,
            transactions,
            evidence: Vec::new(),
            last_commit: self.tip_commit.clone(),
        })
    }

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
        let ValidatedBlock { execution, beacon } = self.check_block(&block)?;
        let height = block.header.height;
        let finalized_height = if block.last_commit.is_some() {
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
            tip_commit: None,
        };
        self.storage
            .commit_chain_snapshot(
                block.clone(),
                execution.receipts,
                execution.state.clone(),
                self.validators.clone(),
                execution.scorer.clone(),
                metadata,
            )
            .map_err(|err| err.to_string())?;

        self.state = execution.state;
        self.scorer = execution.scorer;
        self.beacon = beacon;
        self.total_burned = total_burned;
        self.finalized_height = finalized_height;
        self.tip_commit = None;
        for tx in &block.transactions {
            self.mempool.remove(&tx.hash());
        }
        self.mempool.prune_stale(&self.state);
        self.tip_block = block;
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
        if header.version != self.config.version {
            return Err("Block version is not supported".to_string());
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
        if !block.verify_tx_root() {
            return Err("Block tx_root is invalid".to_string());
        }
        if !header.activity_proof.verify_merkle_root() {
            return Err("Block activity proof root is invalid".to_string());
        }
        if header.last_commit_hash != commit_hash(block.last_commit.as_ref()) {
            return Err("Block last_commit_hash does not match last_commit".to_string());
        }
        self.check_last_commit(block.last_commit.as_ref())?;

        let producer = self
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

        let view = self.slot_view(header.slot);
        let (expected_cluster, expected) = self
            .select_producer(&view)
            .ok_or_else(|| "No eligible producer for block slot".to_string())?;
        if header.producer != expected || header.producer_cluster != expected_cluster {
            return Err("Block producer was not selected for this slot".to_string());
        }

        let proof_bytes: [u8; 64] = header
            .vrf_proof
            .proof
            .as_slice()
            .try_into()
            .map_err(|_| "Block VRF proof must be 64 bytes".to_string())?;
        let input = vrf_input(
            &self.config.chain_id,
            header.slot,
            &view.beacon.randomness(),
        );
        if !producer
            .public_key
            .verify(&input, &Signature::from_bytes(&proof_bytes))
        {
            return Err("Block VRF proof is invalid".to_string());
        }
        if header.vrf_proof.output != vrf_output(&header.vrf_proof.proof) {
            return Err("Block VRF output does not match proof".to_string());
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

        let execution = self.execute(
            &view.scorer,
            &block.transactions,
            header.producer,
            header.producer_cluster,
        );
        if header.state_root != execution.state.state_root() {
            return Err("Block state_root is invalid".to_string());
        }
        if header.receipts_root != ExecutionEngine::receipts_root(&execution.receipts) {
            return Err("Block receipts_root is invalid".to_string());
        }

        let mut beacon = view.beacon;
        beacon.absorb(&header.vrf_proof.output);
        Ok(ValidatedBlock { execution, beacon })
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

    fn check_commit_for_tip(&self, commit: &CommitInfo) -> Result<(), String> {
        if commit.height != self.height() || commit.block_hash != self.tip().hash() {
            return Err("Commit is not for the current tip".to_string());
        }
        verify_commit(commit, &self.config.chain_id, &self.validators)
    }

    fn slot_view(&self, slot: u64) -> SlotView {
        let epoch = slot / self.config.slots_per_epoch;
        let active_clusters = Self::active_clusters_from(&self.validators);

        let mut scorer = self.scorer.clone();
        scorer.advance_to_epoch(epoch, &active_clusters, &self.state);
        let mut beacon = self.beacon.clone();
        beacon.advance_to(epoch);
        let slot_seed = SlotScheduler::compute_slot_seed(slot, &beacon.randomness());

        SlotView {
            epoch,
            scorer,
            beacon,
            slot_seed,
        }
    }

    fn select_producer(&self, view: &SlotView) -> Option<(ClusterId, ValidatorId)> {
        let active_clusters = Self::active_clusters_from(&self.validators);
        let scores: Vec<_> = view
            .scorer
            .scores()
            .iter()
            .filter(|score| active_clusters.contains(&score.cluster_id))
            .cloned()
            .collect();
        let weights = view.scorer.selection_weights(&scores);
        let cluster = SlotScheduler::select_cluster(&weights, &view.slot_seed)?;
        let validators = self.validators.eligible_in_cluster(cluster);
        let producer = SlotScheduler::select_validator(&validators, &view.slot_seed)?;
        Some((cluster, producer))
    }

    fn execute(
        &self,
        scorer: &ActivityScorer,
        transactions: &[SignedTransaction],
        producer: ValidatorId,
        producer_cluster: ClusterId,
    ) -> BlockExecution {
        let mut state = self.state.clone();
        let mut scorer = scorer.clone();
        let mut receipts = Vec::with_capacity(transactions.len());
        for tx in transactions {
            let recipient_home = tx.to.and_then(|to| state.get_account(&to).home_cluster);
            let receipt = ExecutionEngine::execute_tx(&mut state, tx);
            if receipt.success {
                scorer.record_tx(tx, recipient_home);
            }
            receipts.push(receipt);
        }

        let successful_fees: u128 = transactions
            .iter()
            .zip(receipts.iter())
            .filter(|(_, receipt)| receipt.success)
            .map(|(tx, receipt)| receipt.gas_used as u128 * tx.gas_price as u128)
            .sum();

        // 70% producer, 20% split across cluster peers, the rest burned. Any
        // rounding remainder, and the peer share when there are no peers, is
        // burned too, so nothing silently disappears from the supply.
        let reward_pool = self.config.block_reward + successful_fees;
        let producer_reward = reward_pool * 70 / 100;
        Self::credit(&mut state, producer.0, producer_reward);

        let peers: Vec<&ValidatorInfo> = self
            .validators
            .eligible_in_cluster(producer_cluster)
            .into_iter()
            .filter(|validator| validator.id != producer)
            .collect();
        let mut peer_paid = 0u128;
        if !peers.is_empty() {
            let per_peer = (reward_pool * 20 / 100) / peers.len() as u128;
            for peer in &peers {
                Self::credit(&mut state, peer.id.0, per_peer);
            }
            peer_paid = per_peer * peers.len() as u128;
        }
        let burned = reward_pool - producer_reward - peer_paid;

        BlockExecution {
            state,
            receipts,
            burned,
            scorer,
        }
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
    #[cfg(feature = "rocksdb-storage")]
    use crate::storage::RocksDbStorage;
    use crate::types::account::Account;
    use crate::types::transaction::TransactionBuilder;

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
        validators: Vec<PrivateKey>,
        sender: PrivateKey,
    }

    impl Net {
        fn new(clusters: &[ClusterId]) -> Self {
            let validators: Vec<PrivateKey> =
                (0..clusters.len()).map(|i| key(100 + i as u8)).collect();
            let sender = key(1);
            let config = ChainConfig::dev();
            let mut genesis = GenesisConfig::new(config.chain_id.clone(), GENESIS_TS)
                .with_account(addr_of(&sender), Account::nxr_to_base(10_000));
            for (validator, &cluster) in validators.iter().zip(clusters) {
                genesis = genesis.with_validator(
                    validator.public_key(),
                    cluster,
                    ValidatorInfo::MIN_STAKE,
                );
            }
            Net {
                chain: Blockchain::new(config, genesis).unwrap(),
                validators,
                sender,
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
            let mut round = FinalityRound::new(chain_id.clone(), height, 0, &self.chain.validators);
            let mut commit = None;
            for validator in &self.validators {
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
    fn test_reject_bad_vrf_proof() {
        let net = Net::single();
        let mut block = net.produce(1);
        block.header.vrf_proof.proof[0] ^= 1;
        block.header.vrf_proof.output = vrf_output(&block.header.vrf_proof.proof);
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
            .with_validator(
                producer_key.public_key(),
                ClusterId::AFRICA,
                ValidatorInfo::MIN_STAKE,
            );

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
}
