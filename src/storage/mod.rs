//! Storage abstraction for chain data.
//!
//! The blockchain kernel talks to the [`Storage`] trait. Backends:
//!
//! - [`InMemoryStorage`]: tests and throwaway chains.
//! - [`RedbStorage`]: durable, pure Rust. The node's default.
//! - `RocksDbStorage`: durable, behind the `rocksdb-storage` feature (needs a
//!   C++ toolchain and libclang to build).
//!
//! Every backend runs the same conformance suite ([`conformance`]).

mod redb_store;
#[cfg(feature = "rocksdb-storage")]
mod rocksdb_store;

pub use redb_store::RedbStorage;
#[cfg(feature = "rocksdb-storage")]
pub use rocksdb_store::RocksDbStorage;

use crate::config::ChainConfig;
use crate::consensus::{ActivityScorer, RandomnessBeacon};
use crate::crypto::{Address, Hash};
use crate::execution::TransactionReceipt;
use crate::state::WorldState;
use crate::types::account::Account;
use crate::types::block::{Block, CommitInfo};
use crate::validators::ValidatorSet;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::error::Error;
use std::fmt;

/// A durable backend a node's data directory can hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// `chain.redb`, the default.
    Redb,
    /// `chain.rocksdb/`, with the `rocksdb-storage` feature.
    RocksDb,
}

impl Backend {
    /// Where this backend keeps its database in `data_dir`.
    pub fn path(self, data_dir: &std::path::Path) -> std::path::PathBuf {
        data_dir.join(match self {
            Backend::Redb => "chain.redb",
            Backend::RocksDb => "chain.rocksdb",
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Backend::Redb => "redb",
            Backend::RocksDb => "rocksdb",
        }
    }

    /// Whether this build can open the backend.
    pub fn available(self) -> bool {
        match self {
            Backend::Redb => true,
            Backend::RocksDb => cfg!(feature = "rocksdb-storage"),
        }
    }

    /// The backend for `data_dir`: the one it already holds, which
    /// `requested` must not contradict, or for a new directory `requested`
    /// (redb when none).
    pub fn choose(
        data_dir: &std::path::Path,
        requested: Option<Backend>,
    ) -> Result<Backend, String> {
        let present: Vec<Backend> = [Backend::Redb, Backend::RocksDb]
            .into_iter()
            .filter(|backend| backend.path(data_dir).exists())
            .collect();
        let backend = match (present.as_slice(), requested) {
            ([], requested) => requested.unwrap_or(Backend::Redb),
            ([held], None) => *held,
            ([held], Some(requested)) if *held == requested => requested,
            ([held], Some(requested)) => {
                return Err(format!(
                    "{} holds a {} chain; it cannot be opened with --storage {}",
                    data_dir.display(),
                    held.name(),
                    requested.name()
                ))
            }
            _ => {
                return Err(format!(
                    "{} holds both {} and {}; remove the one not in use",
                    data_dir.display(),
                    Backend::Redb.path(data_dir).display(),
                    Backend::RocksDb.path(data_dir).display()
                ))
            }
        };
        if !backend.available() {
            return Err(format!(
                "{} needs RocksDB, which this build lacks; rebuild with --features rocksdb-storage",
                data_dir.display()
            ));
        }
        Ok(backend)
    }
}

/// Chain-level state stored alongside each committed block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainMetadata {
    pub chain_id: String,
    pub tip_height: u64,
    pub tip_hash: Hash,
    pub state_root: Hash,
    pub beacon: RandomnessBeacon,
    pub total_burned: u128,
    /// Highest height proven final by a verified BFT commit.
    pub finalized_height: u64,
    /// Verified commit for the tip block, once one has been collected. The
    /// next block must carry it as `last_commit`.
    pub tip_commit: Option<CommitInfo>,
    /// The validator set that voted on the tip: the set as it stood before
    /// the tip was applied. The tip's commit is checked against it, since
    /// the tip itself may have changed the set (slashing, epoch changes).
    pub tip_voters: ValidatorSet,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageError {
    Empty,
    NotFound(String),
    Conflict(String),
    Corrupt(String),
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StorageError::Empty => write!(f, "Storage is empty"),
            StorageError::NotFound(msg) => write!(f, "Not found: {msg}"),
            StorageError::Conflict(msg) => write!(f, "Storage conflict: {msg}"),
            StorageError::Corrupt(msg) => write!(f, "Corrupt storage: {msg}"),
        }
    }
}

impl Error for StorageError {}

pub type StorageResult<T> = Result<T, StorageError>;

/// Memory a durable store spends on caching database pages, unless told
/// otherwise (`--db-cache-mb`). The world state's own memory is apart from
/// this and fixed (see [`crate::state::disk`]), so the two bound a node's
/// storage memory.
pub const DEFAULT_CACHE_BYTES: usize = 64 << 20;

/// Reject a snapshot whose metadata disagrees with the block and state it is
/// stored with. Shared by every backend.
pub(crate) fn check_snapshot(
    block: &Block,
    state: &WorldState,
    metadata: &ChainMetadata,
) -> StorageResult<()> {
    if metadata.tip_height != block.header.height || metadata.tip_hash != block.hash() {
        return Err(StorageError::Conflict(
            "snapshot metadata does not match block tip".to_string(),
        ));
    }
    if metadata.state_root != state.state_root() {
        return Err(StorageError::Conflict(
            "snapshot metadata state root does not match state".to_string(),
        ));
    }
    Ok(())
}

/// Where a transaction was included.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxLocation {
    pub block_hash: Hash,
    pub index: u32,
}

/// Where an included transaction sits in an address's history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressTx {
    pub height: u64,
    pub index: u32,
    pub tx_hash: Hash,
}

/// The addresses whose history a transaction belongs to: its sender, and
/// its recipient when that is someone else.
pub fn transaction_parties(tx: &crate::types::transaction::SignedTransaction) -> Vec<Address> {
    let mut parties = vec![tx.from];
    if let Some(to) = tx.to.filter(|to| *to != tx.from) {
        parties.push(to);
    }
    parties
}

pub trait Storage: Clone {
    fn is_initialized(&self) -> bool;

    /// Included transactions sent from or to `address`, newest first: at
    /// most `limit`, all strictly before position `before` (height, index)
    /// when given. Stores that keep no index answer nothing.
    fn address_transactions(
        &self,
        _address: Address,
        _before: Option<(u64, u32)>,
        _limit: usize,
    ) -> StorageResult<Vec<AddressTx>> {
        Ok(Vec::new())
    }

    /// The block and position of an included transaction. Stores that keep
    /// no index answer `None`.
    fn get_tx_location(&self, _tx_hash: Hash) -> StorageResult<Option<TxLocation>> {
        Ok(None)
    }

    /// The lowest height above genesis whose block is stored, or `None`
    /// when no block above genesis is. Blocks below it were pruned, or
    /// skipped by a snapshot restore. Stores that cannot tell answer `None`.
    fn earliest_block(&self) -> StorageResult<Option<u64>> {
        Ok(None)
    }

    /// Delete up to `max` stored blocks above genesis and below `below`,
    /// oldest first, with their receipts and index entries. Returns how
    /// many were deleted. Stores that cannot prune delete nothing.
    fn prune_blocks(&mut self, _below: u64, _max: usize) -> StorageResult<usize> {
        Ok(0)
    }

    fn put_block(&mut self, block: Block) -> StorageResult<()>;

    /// Store blocks with their receipts, indexing their transactions, and
    /// touch nothing else (not the tip, not the state): history a node
    /// restored from a snapshot fetches for the heights below it. Durable
    /// stores write a batch atomically, so no block lands without its
    /// receipts.
    fn put_history(&mut self, blocks: Vec<(Block, Vec<TransactionReceipt>)>) -> StorageResult<()> {
        for (block, receipts) in blocks {
            let hash = block.hash();
            self.put_block(block)?;
            self.put_receipts(hash, receipts)?;
        }
        Ok(())
    }
    fn get_block_by_height(&self, height: u64) -> StorageResult<Option<Block>>;
    fn get_block_by_hash(&self, hash: Hash) -> StorageResult<Option<Block>>;
    fn put_receipts(
        &mut self,
        block_hash: Hash,
        receipts: Vec<TransactionReceipt>,
    ) -> StorageResult<()>;
    fn get_receipts_by_block_hash(
        &self,
        block_hash: Hash,
    ) -> StorageResult<Option<Vec<TransactionReceipt>>>;
    fn set_canonical_tip(&mut self, height: u64, hash: Hash) -> StorageResult<()>;
    fn canonical_tip(&self) -> StorageResult<Option<(u64, Hash)>>;

    fn save_state(&mut self, state: WorldState) -> StorageResult<()>;
    /// The committed state. A state a durable store hands out reads its
    /// accounts from disk, so it keeps the store open while it lives.
    fn load_state(&self) -> StorageResult<WorldState>;

    /// Replace the stored state with `accounts`, which must be non-empty and
    /// in strictly increasing address order. Durable stores write them in
    /// batches as they arrive instead of holding them in memory. Only for a
    /// store no chain is running on (a bootstrap or a restore): until it
    /// returns the stored state is incomplete. Returns the state as stored.
    fn import_state(
        &mut self,
        accounts: &mut dyn Iterator<Item = Result<(Address, Account), String>>,
    ) -> Result<WorldState, String> {
        let mut all = Vec::new();
        for account in accounts {
            let (address, account) = account?;
            let in_order = all
                .last()
                .is_none_or(|(last, _): &(Address, Account)| *last < address);
            if account.is_empty() || !in_order {
                return Err(
                    "imported accounts must be non-empty and in increasing address order"
                        .to_string(),
                );
            }
            all.push((address, account));
        }
        let state = WorldState::from_accounts(all);
        self.save_state(state.clone()).map_err(|e| e.to_string())?;
        Ok(state)
    }

    /// The state to carry on from once `committed` is stored. Stores that
    /// keep the state on disk hand back a view of what they wrote, so memory
    /// holds only changes made after; others keep `committed` as it is.
    fn committed_state(&self, committed: WorldState) -> WorldState {
        committed
    }

    fn save_validators(&mut self, validators: ValidatorSet) -> StorageResult<()>;
    fn load_validators(&self) -> StorageResult<ValidatorSet>;

    fn save_activity_scorer(&mut self, scorer: ActivityScorer) -> StorageResult<()>;
    fn load_activity_scorer(&self) -> StorageResult<ActivityScorer>;

    fn save_metadata(&mut self, metadata: ChainMetadata) -> StorageResult<()>;
    fn load_metadata(&self) -> StorageResult<ChainMetadata>;

    fn commit_chain_snapshot(
        &mut self,
        block: Block,
        receipts: Vec<TransactionReceipt>,
        state: WorldState,
        validators: ValidatorSet,
        scorer: ActivityScorer,
        metadata: ChainMetadata,
    ) -> StorageResult<()> {
        check_snapshot(&block, &state, &metadata)?;
        let height = block.header.height;
        let hash = block.hash();
        self.put_block(block)?;
        self.put_receipts(hash, receipts)?;
        self.set_canonical_tip(height, hash)?;
        self.save_state(state)?;
        self.save_validators(validators)?;
        self.save_activity_scorer(scorer)?;
        self.save_metadata(metadata)?;
        Ok(())
    }

    fn get_receipts_by_height(
        &self,
        height: u64,
    ) -> StorageResult<Option<Vec<TransactionReceipt>>> {
        let Some(block) = self.get_block_by_height(height)? else {
            return Ok(None);
        };
        self.get_receipts_by_block_hash(block.hash())
    }
}

#[derive(Debug, Clone)]
pub struct InMemoryStorage {
    blocks_by_height: BTreeMap<u64, Hash>,
    blocks_by_hash: HashMap<Hash, Block>,
    receipts_by_block_hash: HashMap<Hash, Vec<TransactionReceipt>>,
    tx_index: HashMap<Hash, TxLocation>,
    address_index: HashMap<Address, BTreeMap<(u64, u32), Hash>>,
    canonical_tip: Option<(u64, Hash)>,
    state: Option<WorldState>,
    validators: Option<ValidatorSet>,
    activity_scorer: Option<ActivityScorer>,
    metadata: Option<ChainMetadata>,
}

impl InMemoryStorage {
    pub fn new() -> Self {
        InMemoryStorage {
            blocks_by_height: BTreeMap::new(),
            blocks_by_hash: HashMap::new(),
            receipts_by_block_hash: HashMap::new(),
            tx_index: HashMap::new(),
            address_index: HashMap::new(),
            canonical_tip: None,
            state: None,
            validators: None,
            activity_scorer: None,
            metadata: None,
        }
    }

    pub fn initialized_from(
        config: &ChainConfig,
        block: Block,
        state: WorldState,
        validators: ValidatorSet,
        scorer: ActivityScorer,
        beacon: RandomnessBeacon,
        total_burned: u128,
    ) -> StorageResult<Self> {
        let mut storage = Self::new();
        let metadata = ChainMetadata {
            chain_id: config.chain_id.clone(),
            tip_height: block.header.height,
            tip_hash: block.hash(),
            state_root: state.state_root(),
            beacon,
            total_burned,
            finalized_height: 0,
            tip_commit: None,
            tip_voters: validators.clone(),
        };
        storage.commit_chain_snapshot(block, Vec::new(), state, validators, scorer, metadata)?;
        Ok(storage)
    }

    fn require_initialized<T>(value: Option<T>, label: &str) -> StorageResult<T> {
        value.ok_or_else(|| StorageError::NotFound(label.to_string()))
    }
}

impl Default for InMemoryStorage {
    fn default() -> Self {
        Self::new()
    }
}

impl Storage for InMemoryStorage {
    fn is_initialized(&self) -> bool {
        self.canonical_tip.is_some()
            && self.state.is_some()
            && self.validators.is_some()
            && self.activity_scorer.is_some()
            && self.metadata.is_some()
    }

    fn put_block(&mut self, block: Block) -> StorageResult<()> {
        let height = block.header.height;
        let hash = block.hash();

        if let Some(existing_hash) = self.blocks_by_height.get(&height) {
            if *existing_hash != hash {
                return Err(StorageError::Conflict(format!(
                    "height {height} already stores a different block"
                )));
            }
        }

        for (index, tx) in block.transactions.iter().enumerate() {
            let location = TxLocation {
                block_hash: hash,
                index: index as u32,
            };
            self.tx_index.insert(tx.hash(), location);
            for party in transaction_parties(tx) {
                self.address_index
                    .entry(party)
                    .or_default()
                    .insert((height, index as u32), tx.hash());
            }
        }
        self.blocks_by_height.insert(height, hash);
        self.blocks_by_hash.insert(hash, block);
        Ok(())
    }

    fn get_tx_location(&self, tx_hash: Hash) -> StorageResult<Option<TxLocation>> {
        Ok(self.tx_index.get(&tx_hash).copied())
    }

    fn earliest_block(&self) -> StorageResult<Option<u64>> {
        Ok(self.blocks_by_height.range(1..).next().map(|(h, _)| *h))
    }

    fn prune_blocks(&mut self, below: u64, max: usize) -> StorageResult<usize> {
        let doomed: Vec<(u64, Hash)> = self
            .blocks_by_height
            .range(1..below.max(1))
            .take(max)
            .map(|(h, hash)| (*h, *hash))
            .collect();
        for (height, hash) in &doomed {
            self.blocks_by_height.remove(height);
            self.receipts_by_block_hash.remove(hash);
            let Some(block) = self.blocks_by_hash.remove(hash) else {
                continue;
            };
            for (index, tx) in block.transactions.iter().enumerate() {
                self.tx_index.remove(&tx.hash());
                for party in transaction_parties(tx) {
                    if let Some(history) = self.address_index.get_mut(&party) {
                        history.remove(&(*height, index as u32));
                        if history.is_empty() {
                            self.address_index.remove(&party);
                        }
                    }
                }
            }
        }
        Ok(doomed.len())
    }

    fn address_transactions(
        &self,
        address: Address,
        before: Option<(u64, u32)>,
        limit: usize,
    ) -> StorageResult<Vec<AddressTx>> {
        let Some(history) = self.address_index.get(&address) else {
            return Ok(Vec::new());
        };
        // No position is (MAX, MAX): a block never holds 2^32 transactions.
        let end = before.unwrap_or((u64::MAX, u32::MAX));
        Ok(history
            .range(..end)
            .rev()
            .take(limit)
            .map(|(&(height, index), &tx_hash)| AddressTx {
                height,
                index,
                tx_hash,
            })
            .collect())
    }

    fn get_block_by_height(&self, height: u64) -> StorageResult<Option<Block>> {
        let Some(hash) = self.blocks_by_height.get(&height) else {
            return Ok(None);
        };
        Ok(self.blocks_by_hash.get(hash).cloned())
    }

    fn get_block_by_hash(&self, hash: Hash) -> StorageResult<Option<Block>> {
        Ok(self.blocks_by_hash.get(&hash).cloned())
    }

    fn put_receipts(
        &mut self,
        block_hash: Hash,
        receipts: Vec<TransactionReceipt>,
    ) -> StorageResult<()> {
        if !self.blocks_by_hash.contains_key(&block_hash) {
            return Err(StorageError::NotFound(format!(
                "receipt block {block_hash}"
            )));
        }
        self.receipts_by_block_hash.insert(block_hash, receipts);
        Ok(())
    }

    fn get_receipts_by_block_hash(
        &self,
        block_hash: Hash,
    ) -> StorageResult<Option<Vec<TransactionReceipt>>> {
        Ok(self.receipts_by_block_hash.get(&block_hash).cloned())
    }

    fn set_canonical_tip(&mut self, height: u64, hash: Hash) -> StorageResult<()> {
        match self.blocks_by_height.get(&height) {
            Some(stored_hash) if *stored_hash == hash => {
                self.canonical_tip = Some((height, hash));
                Ok(())
            }
            Some(_) => Err(StorageError::Conflict(format!(
                "canonical tip height {height} points at a different block"
            ))),
            None => Err(StorageError::NotFound(format!(
                "canonical tip block at height {height}"
            ))),
        }
    }

    fn canonical_tip(&self) -> StorageResult<Option<(u64, Hash)>> {
        Ok(self.canonical_tip)
    }

    fn save_state(&mut self, state: WorldState) -> StorageResult<()> {
        self.state = Some(state);
        Ok(())
    }

    fn load_state(&self) -> StorageResult<WorldState> {
        Self::require_initialized(self.state.clone(), "world state")
    }

    fn save_validators(&mut self, validators: ValidatorSet) -> StorageResult<()> {
        self.validators = Some(validators);
        Ok(())
    }

    fn load_validators(&self) -> StorageResult<ValidatorSet> {
        Self::require_initialized(self.validators.clone(), "validator set")
    }

    fn save_activity_scorer(&mut self, scorer: ActivityScorer) -> StorageResult<()> {
        self.activity_scorer = Some(scorer);
        Ok(())
    }

    fn load_activity_scorer(&self) -> StorageResult<ActivityScorer> {
        Self::require_initialized(self.activity_scorer.clone(), "activity scorer")
    }

    fn save_metadata(&mut self, metadata: ChainMetadata) -> StorageResult<()> {
        self.metadata = Some(metadata);
        Ok(())
    }

    fn load_metadata(&self) -> StorageResult<ChainMetadata> {
        Self::require_initialized(self.metadata.clone(), "chain metadata")
    }
}

/// Behavioural tests every backend must pass.
#[cfg(test)]
pub(crate) mod conformance {
    use super::*;
    use crate::config::ChainConfig;
    use crate::consensus::{ActivityScorer, RandomnessBeacon};
    use crate::crypto::keys::PrivateKey;
    use crate::crypto::Address;
    use crate::types::account::Account;
    use crate::types::activity::ActivityProof;
    use crate::types::cluster::ClusterId;
    use crate::types::validator::ValidatorInfo;

    pub fn genesis_block() -> Block {
        let scorer = ActivityScorer::new(ChainConfig::dev(), &[ClusterId::AFRICA]);
        let proof = ActivityProof::new(0, scorer.scores().to_vec(), Hash::ZERO);
        Block::genesis("nexora-dev", 1_000, proof)
    }

    pub fn test_receipts() -> Vec<TransactionReceipt> {
        vec![TransactionReceipt {
            tx_hash: Hash::compute(b"tx"),
            success: true,
            gas_used: 21_000,
            error: None,
        }]
    }

    pub fn put_and_get<S: Storage>(mut storage: S) {
        let block = genesis_block();
        let hash = block.hash();
        assert!(storage.get_block_by_height(0).unwrap().is_none());

        storage.put_block(block).unwrap();
        storage.put_receipts(hash, test_receipts()).unwrap();
        assert_eq!(
            storage.get_block_by_height(0).unwrap().unwrap().hash(),
            hash
        );
        assert_eq!(
            storage
                .get_block_by_hash(hash)
                .unwrap()
                .unwrap()
                .header
                .height,
            0
        );
        assert_eq!(
            storage.get_receipts_by_height(0).unwrap().unwrap(),
            test_receipts()
        );
        assert!(storage
            .put_receipts(Hash::compute(b"nope"), Vec::new())
            .is_err());
    }

    pub fn rejects_conflicting_block<S: Storage>(mut storage: S) {
        storage.put_block(genesis_block()).unwrap();
        // Re-putting the identical block is idempotent.
        storage.put_block(genesis_block()).unwrap();

        let mut conflicting = genesis_block();
        conflicting.header.timestamp = 2_000;
        assert!(matches!(
            storage.put_block(conflicting),
            Err(StorageError::Conflict(_))
        ));
    }

    pub fn canonical_tip_requires_block<S: Storage>(mut storage: S) {
        assert_eq!(storage.canonical_tip().unwrap(), None);
        assert!(matches!(
            storage.set_canonical_tip(1, Hash::compute(b"missing")),
            Err(StorageError::NotFound(_))
        ));
        let block = genesis_block();
        let hash = block.hash();
        storage.put_block(block).unwrap();
        assert!(matches!(
            storage.set_canonical_tip(0, Hash::compute(b"other")),
            Err(StorageError::Conflict(_))
        ));
        storage.set_canonical_tip(0, hash).unwrap();
        assert_eq!(storage.canonical_tip().unwrap(), Some((0, hash)));
    }

    fn snapshot_parts() -> (
        Block,
        WorldState,
        ValidatorSet,
        ActivityScorer,
        ChainMetadata,
    ) {
        let block = genesis_block();
        let hash = block.hash();
        let account = Address::from_public_key(&PrivateKey::from_bytes(&[7; 32]).public_key());
        let state = WorldState::with_genesis_accounts(vec![(account, Account::nxr_to_base(1))]);
        let validator = ValidatorInfo::from_key(
            &PrivateKey::from_bytes(&[8; 32]),
            ClusterId::AFRICA,
            ValidatorInfo::MIN_STAKE,
            1_000,
        );
        let validators = ValidatorSet::from_validators(vec![validator]);
        let scorer = ActivityScorer::new(ChainConfig::dev(), &[ClusterId::AFRICA]);
        let metadata = ChainMetadata {
            chain_id: "nexora-dev".to_string(),
            tip_height: 0,
            tip_hash: hash,
            state_root: state.state_root(),
            beacon: RandomnessBeacon::new(&hash),
            total_burned: 5,
            finalized_height: 0,
            tip_commit: None,
            tip_voters: validators.clone(),
        };
        (block, state, validators, scorer, metadata)
    }

    /// Commit a full snapshot, pass the storage through `reopen` (drop and
    /// reopen for durable backends), and check everything came back.
    pub fn snapshot_roundtrip<S: Storage>(mut storage: S, reopen: impl FnOnce(S) -> S) {
        assert!(!storage.is_initialized());
        let (block, state, validators, scorer, metadata) = snapshot_parts();
        let hash = block.hash();
        storage
            .commit_chain_snapshot(
                block,
                test_receipts(),
                state.clone(),
                validators.clone(),
                scorer,
                metadata.clone(),
            )
            .unwrap();

        let reopened = reopen(storage);
        assert!(reopened.is_initialized());
        assert_eq!(reopened.canonical_tip().unwrap(), Some((0, hash)));
        assert_eq!(reopened.load_metadata().unwrap(), metadata);
        assert_eq!(reopened.load_state().unwrap(), state);
        assert_eq!(reopened.load_validators().unwrap(), validators);
        assert_eq!(reopened.load_activity_scorer().unwrap().current_epoch(), 0);
        assert_eq!(
            reopened.get_receipts_by_block_hash(hash).unwrap().unwrap(),
            test_receipts()
        );
    }

    /// Blocks 1..=3, each with a transfer from `alice` to `bob` and one
    /// `alice` sends to herself.
    fn indexed_blocks(alice: &PrivateKey, bob: Address) -> Vec<Block> {
        (1..=3u64)
            .map(|height| {
                let mut block = genesis_block();
                block.header.height = height;
                block.header.timestamp = 1_000 + height;
                block.transactions = vec![
                    crate::types::transaction::TransactionBuilder::new(
                        height * 2,
                        ClusterId::AFRICA,
                    )
                    .to(bob)
                    .value(1)
                    .sign(alice),
                    crate::types::transaction::TransactionBuilder::new(
                        height * 2 + 1,
                        ClusterId::AFRICA,
                    )
                    .to(Address::from_public_key(&alice.public_key()))
                    .sign(alice),
                ];
                block
            })
            .collect()
    }

    /// Transaction lookup, address history with paging, and pruning keep
    /// their indexes in step.
    pub fn indexes_and_prunes<S: Storage>(mut storage: S) {
        let alice_key = PrivateKey::from_bytes(&[9; 32]);
        let alice = Address::from_public_key(&alice_key.public_key());
        let bob = Address::from_public_key(&PrivateKey::from_bytes(&[10; 32]).public_key());
        storage.put_block(genesis_block()).unwrap();
        let blocks = indexed_blocks(&alice_key, bob);
        for block in &blocks {
            storage.put_block(block.clone()).unwrap();
        }
        assert_eq!(storage.earliest_block().unwrap(), Some(1));

        let transfer = blocks[1].transactions[0].hash();
        assert_eq!(
            storage.get_tx_location(transfer).unwrap(),
            Some(TxLocation {
                block_hash: blocks[1].hash(),
                index: 0
            })
        );
        assert_eq!(storage.get_tx_location(Hash::compute(b"no")).unwrap(), None);

        let positions = |found: Vec<AddressTx>| -> Vec<(u64, u32)> {
            found.iter().map(|tx| (tx.height, tx.index)).collect()
        };
        // A transaction to oneself is listed once.
        assert_eq!(
            positions(storage.address_transactions(alice, None, 10).unwrap()),
            vec![(3, 1), (3, 0), (2, 1), (2, 0), (1, 1), (1, 0)]
        );
        assert_eq!(
            positions(storage.address_transactions(bob, None, 2).unwrap()),
            vec![(3, 0), (2, 0)]
        );
        let page = storage.address_transactions(bob, Some((2, 0)), 2).unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].tx_hash, blocks[0].transactions[0].hash());
        assert!(storage
            .address_transactions(Address::ZERO, None, 10)
            .unwrap()
            .is_empty());

        assert_eq!(storage.prune_blocks(1, 10).unwrap(), 0);
        assert_eq!(storage.prune_blocks(3, 1).unwrap(), 1);
        assert_eq!(storage.earliest_block().unwrap(), Some(2));
        assert_eq!(storage.prune_blocks(3, 10).unwrap(), 1);
        assert_eq!(storage.earliest_block().unwrap(), Some(3));
        assert!(storage.get_block_by_height(0).unwrap().is_some());
        assert!(storage.get_block_by_height(2).unwrap().is_none());
        assert_eq!(storage.get_tx_location(transfer).unwrap(), None);
        assert_eq!(
            positions(storage.address_transactions(alice, None, 10).unwrap()),
            vec![(3, 1), (3, 0)]
        );
        assert_eq!(
            positions(storage.address_transactions(bob, None, 10).unwrap()),
            vec![(3, 0)]
        );
    }

    /// Saved states write only the accounts that changed, and whatever
    /// was written reads back after reopening; `open` opens the same store
    /// afresh each time.
    pub fn account_diffs_survive_reopen<S: Storage>(open: impl Fn() -> S) {
        let addr = |i: u8| Address([i; 20]);
        let mut state = WorldState::new();
        for i in 1..=50u8 {
            state.set_account(addr(i), Account::new(u128::from(i) * 1_000));
        }
        let mut storage = open();
        storage.save_state(state.clone()).unwrap();

        // Change a few accounts, empty one (which removes it) and add one.
        state.set_account(addr(3), Account::new(7));
        state.set_account(addr(4), Account::new(0));
        state.set_account(addr(99), Account::new(1));
        storage.save_state(state.clone()).unwrap();
        drop(storage);

        let mut reopened = open();
        let loaded = reopened.load_state().unwrap();
        assert_eq!(loaded.state_root(), state.state_root());
        assert_eq!(loaded.account_count(), 50);
        assert!(!loaded.exists(&addr(4)));
        assert_eq!(loaded.balance_of(&addr(3)), 7);
        // A state read from disk keeps its store open.
        drop(loaded);

        // A store opened on existing data diffs against what is on disk.
        state.set_account(addr(5), Account::new(0));
        reopened.save_state(state.clone()).unwrap();
        drop(reopened);
        let again = open().load_state().unwrap();
        assert_eq!(again.state_root(), state.state_root());
        assert_eq!(again.account_count(), 49);
        drop(again);

        // A store that never loaded diffs against what is on disk too.
        let mut fresh = open();
        state.set_account(addr(6), Account::new(0));
        fresh.save_state(state.clone()).unwrap();
        drop(fresh);
        let last = open().load_state().unwrap();
        assert_eq!(last.state_root(), state.state_root());
        assert_eq!(last.account_count(), 48);
    }

    pub fn imports_a_state<S: Storage>(mut storage: S) {
        let mut old = WorldState::new();
        old.set_account(Address([0xee; 20]), Account::new(9));
        storage.save_state(old).unwrap();

        let accounts: Vec<(Address, Account)> = (1..=30u8)
            .map(|i| (Address([i; 20]), Account::new(u128::from(i))))
            .collect();
        let imported = storage
            .import_state(&mut accounts.clone().into_iter().map(Ok))
            .unwrap();
        let expected = WorldState::from_accounts(accounts.clone());
        assert_eq!(imported.state_root(), expected.state_root());
        assert_eq!(
            storage.load_state().unwrap().accounts(),
            expected.accounts()
        );
        drop(imported);

        let mut reversed = accounts;
        reversed.reverse();
        assert!(storage
            .import_state(&mut reversed.into_iter().map(Ok))
            .unwrap_err()
            .contains("order"));
        let failing = vec![Err("the source failed".to_string())];
        assert_eq!(
            storage.import_state(&mut failing.into_iter()).unwrap_err(),
            "the source failed"
        );
    }

    pub fn rejects_inconsistent_snapshot<S: Storage>(mut storage: S) {
        let (block, state, validators, scorer, mut metadata) = snapshot_parts();
        metadata.state_root = Hash::compute(b"wrong");
        assert!(matches!(
            storage.commit_chain_snapshot(block, Vec::new(), state, validators, scorer, metadata),
            Err(StorageError::Conflict(_))
        ));
        assert!(!storage.is_initialized());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_memory_put_and_get() {
        conformance::put_and_get(InMemoryStorage::new());
    }

    #[test]
    fn test_memory_rejects_conflicting_block() {
        conformance::rejects_conflicting_block(InMemoryStorage::new());
    }

    #[test]
    fn test_memory_canonical_tip_requires_block() {
        conformance::canonical_tip_requires_block(InMemoryStorage::new());
    }

    #[test]
    fn test_memory_snapshot_roundtrip() {
        conformance::snapshot_roundtrip(InMemoryStorage::new(), |storage| storage);
    }

    #[test]
    fn test_memory_rejects_inconsistent_snapshot() {
        conformance::rejects_inconsistent_snapshot(InMemoryStorage::new());
    }

    #[test]
    fn a_data_directory_keeps_the_backend_it_was_made_with() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        assert_eq!(Backend::choose(path, None), Ok(Backend::Redb));
        assert_eq!(
            Backend::choose(path, Some(Backend::Redb)),
            Ok(Backend::Redb)
        );
        assert_eq!(
            Backend::choose(path, Some(Backend::RocksDb)).is_ok(),
            cfg!(feature = "rocksdb-storage")
        );

        std::fs::write(Backend::Redb.path(path), b"").unwrap();
        assert_eq!(Backend::choose(path, None), Ok(Backend::Redb));
        let err = Backend::choose(path, Some(Backend::RocksDb)).unwrap_err();
        assert!(err.contains("holds a redb chain"), "{err}");

        std::fs::create_dir(Backend::RocksDb.path(path)).unwrap();
        let err = Backend::choose(path, None).unwrap_err();
        assert!(err.contains("holds both"), "{err}");

        std::fs::remove_file(Backend::Redb.path(path)).unwrap();
        let held = Backend::choose(path, None);
        if cfg!(feature = "rocksdb-storage") {
            assert_eq!(held, Ok(Backend::RocksDb));
        } else {
            let err = held.unwrap_err();
            assert!(
                err.contains("rebuild with --features rocksdb-storage"),
                "{err}"
            );
        }
        let err = Backend::choose(path, Some(Backend::Redb)).unwrap_err();
        assert!(err.contains("holds a rocksdb chain"), "{err}");
    }

    #[test]
    fn test_memory_imports_a_state() {
        conformance::imports_a_state(InMemoryStorage::new());
    }

    #[test]
    fn test_memory_indexes_and_prunes() {
        conformance::indexes_and_prunes(InMemoryStorage::new());
    }
}
