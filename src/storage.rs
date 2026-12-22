//! Storage abstraction for chain data.
//!
//! The blockchain kernel talks to this trait instead of owning raw block
//! vectors. The default backend is in-memory for tests, and Phase 2B adds a
//! durable RocksDB implementation behind the `rocksdb-storage` feature.

use crate::config::ChainConfig;
use crate::consensus::{ActivityScorer, RandomnessBeacon};
use crate::crypto::Hash;
use crate::execution::TransactionReceipt;
use crate::state::WorldState;
use crate::types::block::{Block, CommitInfo};
use crate::validators::ValidatorSet;
#[cfg(feature = "rocksdb-storage")]
use rocksdb::{ColumnFamilyDescriptor, Options, WriteBatch, DB};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::error::Error;
use std::fmt;
#[cfg(feature = "rocksdb-storage")]
use std::path::{Path, PathBuf};
#[cfg(feature = "rocksdb-storage")]
use std::sync::Arc;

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

#[cfg(feature = "rocksdb-storage")]
impl From<rocksdb::Error> for StorageError {
    fn from(value: rocksdb::Error) -> Self {
        StorageError::Corrupt(value.to_string())
    }
}

pub type StorageResult<T> = Result<T, StorageError>;

pub trait Storage: Clone {
    fn is_initialized(&self) -> bool;

    fn put_block(&mut self, block: Block) -> StorageResult<()>;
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
    fn load_state(&self) -> StorageResult<WorldState>;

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
    blocks_by_height: HashMap<u64, Hash>,
    blocks_by_hash: HashMap<Hash, Block>,
    receipts_by_block_hash: HashMap<Hash, Vec<TransactionReceipt>>,
    canonical_tip: Option<(u64, Hash)>,
    state: Option<WorldState>,
    validators: Option<ValidatorSet>,
    activity_scorer: Option<ActivityScorer>,
    metadata: Option<ChainMetadata>,
}

impl InMemoryStorage {
    pub fn new() -> Self {
        InMemoryStorage {
            blocks_by_height: HashMap::new(),
            blocks_by_hash: HashMap::new(),
            receipts_by_block_hash: HashMap::new(),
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

        self.blocks_by_height.insert(height, hash);
        self.blocks_by_hash.insert(hash, block);
        Ok(())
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

#[cfg(feature = "rocksdb-storage")]
const CF_BLOCKS: &str = "blocks";
#[cfg(feature = "rocksdb-storage")]
const CF_BLOCK_HEIGHTS: &str = "block_heights";
#[cfg(feature = "rocksdb-storage")]
const CF_METADATA: &str = "metadata";
#[cfg(feature = "rocksdb-storage")]
const CF_RECEIPTS: &str = "receipts";
#[cfg(feature = "rocksdb-storage")]
const CF_STATE: &str = "state";
#[cfg(feature = "rocksdb-storage")]
const CF_VALIDATORS: &str = "validators";
#[cfg(feature = "rocksdb-storage")]
const CF_SCORER: &str = "activity_scorer";
#[cfg(feature = "rocksdb-storage")]
const KEY_CANONICAL_TIP: &[u8] = b"canonical_tip";
#[cfg(feature = "rocksdb-storage")]
const KEY_METADATA: &[u8] = b"metadata";
#[cfg(feature = "rocksdb-storage")]
const KEY_CURRENT: &[u8] = b"current";

/// Durable RocksDB-backed storage.
#[cfg(feature = "rocksdb-storage")]
#[derive(Debug, Clone)]
pub struct RocksDbStorage {
    db: Arc<DB>,
    path: PathBuf,
}

#[cfg(feature = "rocksdb-storage")]
impl RocksDbStorage {
    pub fn open(path: impl AsRef<Path>) -> StorageResult<Self> {
        let mut options = Options::default();
        options.create_if_missing(true);
        options.create_missing_column_families(true);

        let cfs = [
            CF_BLOCKS,
            CF_BLOCK_HEIGHTS,
            CF_METADATA,
            CF_RECEIPTS,
            CF_STATE,
            CF_VALIDATORS,
            CF_SCORER,
        ]
        .into_iter()
        .map(|name| ColumnFamilyDescriptor::new(name, Options::default()));

        let db = DB::open_cf_descriptors(&options, path.as_ref(), cfs)?;
        Ok(RocksDbStorage {
            db: Arc::new(db),
            path: path.as_ref().to_path_buf(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn cf(&self, name: &str) -> StorageResult<Arc<rocksdb::BoundColumnFamily<'_>>> {
        self.db
            .cf_handle(name)
            .ok_or_else(|| StorageError::Corrupt(format!("missing column family {name}")))
    }

    fn serialize<T: Serialize>(value: &T) -> StorageResult<Vec<u8>> {
        bincode::serialize(value).map_err(|err| StorageError::Corrupt(err.to_string()))
    }

    fn deserialize<T: for<'de> Deserialize<'de>>(bytes: &[u8], label: &str) -> StorageResult<T> {
        bincode::deserialize(bytes)
            .map_err(|err| StorageError::Corrupt(format!("failed to decode {label}: {err}")))
    }

    fn height_key(height: u64) -> [u8; 8] {
        height.to_be_bytes()
    }

    fn encode_tip(height: u64, hash: Hash) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(40);
        bytes.extend_from_slice(&height.to_be_bytes());
        bytes.extend_from_slice(hash.as_bytes());
        bytes
    }

    fn decode_tip(bytes: &[u8]) -> StorageResult<(u64, Hash)> {
        if bytes.len() != 40 {
            return Err(StorageError::Corrupt(format!(
                "canonical tip must be 40 bytes, got {}",
                bytes.len()
            )));
        }

        let mut height_bytes = [0u8; 8];
        height_bytes.copy_from_slice(&bytes[..8]);
        let mut hash_bytes = [0u8; 32];
        hash_bytes.copy_from_slice(&bytes[8..]);
        Ok((u64::from_be_bytes(height_bytes), Hash(hash_bytes)))
    }

    fn read_current<T: for<'de> Deserialize<'de>>(
        &self,
        cf_name: &str,
        label: &str,
    ) -> StorageResult<T> {
        let cf = self.cf(cf_name)?;
        let bytes = self
            .db
            .get_cf(&cf, KEY_CURRENT)?
            .ok_or_else(|| StorageError::NotFound(label.to_string()))?;
        Self::deserialize(&bytes, label)
    }

    fn write_current<T: Serialize>(&self, cf_name: &str, value: &T) -> StorageResult<()> {
        let cf = self.cf(cf_name)?;
        self.db.put_cf(&cf, KEY_CURRENT, Self::serialize(value)?)?;
        Ok(())
    }
}

#[cfg(feature = "rocksdb-storage")]
impl Storage for RocksDbStorage {
    fn is_initialized(&self) -> bool {
        self.canonical_tip().ok().flatten().is_some()
            && self.load_metadata().is_ok()
            && self.load_state().is_ok()
            && self.load_validators().is_ok()
            && self.load_activity_scorer().is_ok()
    }

    fn put_block(&mut self, block: Block) -> StorageResult<()> {
        let height = block.header.height;
        let hash = block.hash();
        let height_cf = self.cf(CF_BLOCK_HEIGHTS)?;
        let block_cf = self.cf(CF_BLOCKS)?;

        if let Some(existing_hash) = self.db.get_cf(&height_cf, Self::height_key(height))? {
            if existing_hash.as_slice() != hash.as_bytes() {
                return Err(StorageError::Conflict(format!(
                    "height {height} already stores a different block"
                )));
            }
        }

        let mut batch = WriteBatch::default();
        batch.put_cf(&height_cf, Self::height_key(height), hash.as_bytes());
        batch.put_cf(&block_cf, hash.as_bytes(), Self::serialize(&block)?);
        self.db.write(batch)?;
        Ok(())
    }

    fn get_block_by_height(&self, height: u64) -> StorageResult<Option<Block>> {
        let height_cf = self.cf(CF_BLOCK_HEIGHTS)?;
        let Some(hash_bytes) = self.db.get_cf(&height_cf, Self::height_key(height))? else {
            return Ok(None);
        };
        if hash_bytes.len() != 32 {
            return Err(StorageError::Corrupt(format!(
                "block height index for {height} must be 32 bytes"
            )));
        }

        let mut hash = [0u8; 32];
        hash.copy_from_slice(&hash_bytes);
        let Some(block) = self.get_block_by_hash(Hash(hash))? else {
            return Err(StorageError::Corrupt(format!(
                "height {height} points to missing block"
            )));
        };
        Ok(Some(block))
    }

    fn get_block_by_hash(&self, hash: Hash) -> StorageResult<Option<Block>> {
        let block_cf = self.cf(CF_BLOCKS)?;
        let Some(bytes) = self.db.get_cf(&block_cf, hash.as_bytes())? else {
            return Ok(None);
        };
        Ok(Some(Self::deserialize(&bytes, "block")?))
    }

    fn put_receipts(
        &mut self,
        block_hash: Hash,
        receipts: Vec<TransactionReceipt>,
    ) -> StorageResult<()> {
        if self.get_block_by_hash(block_hash)?.is_none() {
            return Err(StorageError::NotFound(format!(
                "receipt block {block_hash}"
            )));
        }

        let receipts_cf = self.cf(CF_RECEIPTS)?;
        self.db.put_cf(
            &receipts_cf,
            block_hash.as_bytes(),
            Self::serialize(&receipts)?,
        )?;
        Ok(())
    }

    fn get_receipts_by_block_hash(
        &self,
        block_hash: Hash,
    ) -> StorageResult<Option<Vec<TransactionReceipt>>> {
        let receipts_cf = self.cf(CF_RECEIPTS)?;
        let Some(bytes) = self.db.get_cf(&receipts_cf, block_hash.as_bytes())? else {
            return Ok(None);
        };
        Ok(Some(Self::deserialize(&bytes, "receipts")?))
    }

    fn set_canonical_tip(&mut self, height: u64, hash: Hash) -> StorageResult<()> {
        let Some(block) = self.get_block_by_height(height)? else {
            return Err(StorageError::NotFound(format!(
                "canonical tip block at height {height}"
            )));
        };
        if block.hash() != hash {
            return Err(StorageError::Conflict(format!(
                "canonical tip height {height} points at a different block"
            )));
        }

        let metadata_cf = self.cf(CF_METADATA)?;
        self.db.put_cf(
            &metadata_cf,
            KEY_CANONICAL_TIP,
            Self::encode_tip(height, hash),
        )?;
        Ok(())
    }

    fn canonical_tip(&self) -> StorageResult<Option<(u64, Hash)>> {
        let metadata_cf = self.cf(CF_METADATA)?;
        let Some(bytes) = self.db.get_cf(&metadata_cf, KEY_CANONICAL_TIP)? else {
            return Ok(None);
        };
        Ok(Some(Self::decode_tip(&bytes)?))
    }

    fn save_state(&mut self, state: WorldState) -> StorageResult<()> {
        self.write_current(CF_STATE, &state)
    }

    fn load_state(&self) -> StorageResult<WorldState> {
        self.read_current(CF_STATE, "world state")
    }

    fn save_validators(&mut self, validators: ValidatorSet) -> StorageResult<()> {
        self.write_current(CF_VALIDATORS, &validators)
    }

    fn load_validators(&self) -> StorageResult<ValidatorSet> {
        self.read_current(CF_VALIDATORS, "validator set")
    }

    fn save_activity_scorer(&mut self, scorer: ActivityScorer) -> StorageResult<()> {
        self.write_current(CF_SCORER, &scorer)
    }

    fn load_activity_scorer(&self) -> StorageResult<ActivityScorer> {
        self.read_current(CF_SCORER, "activity scorer")
    }

    fn save_metadata(&mut self, metadata: ChainMetadata) -> StorageResult<()> {
        let metadata_cf = self.cf(CF_METADATA)?;
        self.db
            .put_cf(&metadata_cf, KEY_METADATA, Self::serialize(&metadata)?)?;
        Ok(())
    }

    fn load_metadata(&self) -> StorageResult<ChainMetadata> {
        let metadata_cf = self.cf(CF_METADATA)?;
        let bytes = self
            .db
            .get_cf(&metadata_cf, KEY_METADATA)?
            .ok_or_else(|| StorageError::NotFound("chain metadata".to_string()))?;
        Self::deserialize(&bytes, "chain metadata")
    }

    fn commit_chain_snapshot(
        &mut self,
        block: Block,
        receipts: Vec<TransactionReceipt>,
        state: WorldState,
        validators: ValidatorSet,
        scorer: ActivityScorer,
        metadata: ChainMetadata,
    ) -> StorageResult<()> {
        let height = block.header.height;
        let hash = block.hash();
        if metadata.tip_height != height || metadata.tip_hash != hash {
            return Err(StorageError::Conflict(
                "snapshot metadata does not match block tip".to_string(),
            ));
        }
        if metadata.state_root != state.state_root() {
            return Err(StorageError::Conflict(
                "snapshot metadata state root does not match state".to_string(),
            ));
        }

        let height_cf = self.cf(CF_BLOCK_HEIGHTS)?;
        if let Some(existing_hash) = self.db.get_cf(&height_cf, Self::height_key(height))? {
            if existing_hash.as_slice() != hash.as_bytes() {
                return Err(StorageError::Conflict(format!(
                    "height {height} already stores a different block"
                )));
            }
        }

        let block_cf = self.cf(CF_BLOCKS)?;
        let receipts_cf = self.cf(CF_RECEIPTS)?;
        let metadata_cf = self.cf(CF_METADATA)?;
        let state_cf = self.cf(CF_STATE)?;
        let validators_cf = self.cf(CF_VALIDATORS)?;
        let scorer_cf = self.cf(CF_SCORER)?;

        let mut batch = WriteBatch::default();
        batch.put_cf(&height_cf, Self::height_key(height), hash.as_bytes());
        batch.put_cf(&block_cf, hash.as_bytes(), Self::serialize(&block)?);
        batch.put_cf(&receipts_cf, hash.as_bytes(), Self::serialize(&receipts)?);
        batch.put_cf(
            &metadata_cf,
            KEY_CANONICAL_TIP,
            Self::encode_tip(height, hash),
        );
        batch.put_cf(&metadata_cf, KEY_METADATA, Self::serialize(&metadata)?);
        batch.put_cf(&state_cf, KEY_CURRENT, Self::serialize(&state)?);
        batch.put_cf(&validators_cf, KEY_CURRENT, Self::serialize(&validators)?);
        batch.put_cf(&scorer_cf, KEY_CURRENT, Self::serialize(&scorer)?);
        self.db.write(batch)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution::TransactionReceipt;
    use crate::types::activity::{ActivityProof, ClusterScore};
    use crate::types::cluster::ClusterId;
    #[cfg(feature = "rocksdb-storage")]
    use crate::{
        config::ChainConfig, consensus::ActivityScorer, consensus::RandomnessBeacon,
        crypto::keys::PrivateKey, crypto::Address, types::account::Account,
        types::validator::ValidatorInfo,
    };

    fn genesis_block() -> Block {
        let scores = vec![ClusterScore {
            cluster_id: ClusterId::AFRICA,
            tx_count: 0,
            tx_value: 0,
            unique_signers: 0,
            contract_calls: 0,
            cross_cluster_tx: 0,
            raw_score: 0,
            normalized_score: 10_000,
        }];
        let proof = ActivityProof::new(0, scores, Hash::compute(b"genesis"));
        Block::genesis("nexora-dev", 1_000, proof)
    }

    fn test_receipts() -> Vec<TransactionReceipt> {
        vec![TransactionReceipt {
            tx_hash: Hash::compute(b"tx"),
            success: true,
            gas_used: 21_000,
            error: None,
        }]
    }

    #[test]
    fn test_put_and_get_block_indexes() {
        let mut storage = InMemoryStorage::new();
        let block = genesis_block();
        let hash = block.hash();

        storage.put_block(block.clone()).unwrap();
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
    }

    #[test]
    fn test_canonical_tip_requires_stored_block() {
        let mut storage = InMemoryStorage::new();
        assert!(matches!(
            storage.set_canonical_tip(1, Hash::compute(b"missing")),
            Err(StorageError::NotFound(_))
        ));
    }

    #[test]
    fn test_reject_conflicting_block_at_height() {
        let mut storage = InMemoryStorage::new();
        let block = genesis_block();
        storage.put_block(block).unwrap();

        let mut conflicting = genesis_block();
        conflicting.header.timestamp = 2_000;
        assert!(matches!(
            storage.put_block(conflicting),
            Err(StorageError::Conflict(_))
        ));
    }

    #[cfg(feature = "rocksdb-storage")]
    #[test]
    fn test_rocksdb_put_and_reopen_block_indexes() {
        let dir = tempfile::tempdir().unwrap();
        let mut storage = RocksDbStorage::open(dir.path()).unwrap();
        let block = genesis_block();
        let hash = block.hash();

        storage.put_block(block.clone()).unwrap();
        storage.put_receipts(hash, test_receipts()).unwrap();
        storage.set_canonical_tip(0, hash).unwrap();
        drop(storage);

        let reopened = RocksDbStorage::open(dir.path()).unwrap();
        assert_eq!(reopened.canonical_tip().unwrap(), Some((0, hash)));
        assert_eq!(
            reopened.get_block_by_height(0).unwrap().unwrap().hash(),
            hash
        );
        assert_eq!(
            reopened
                .get_block_by_hash(hash)
                .unwrap()
                .unwrap()
                .header
                .height,
            0
        );
        assert_eq!(
            reopened.get_receipts_by_height(0).unwrap().unwrap(),
            test_receipts()
        );
    }

    #[cfg(feature = "rocksdb-storage")]
    #[test]
    fn test_rocksdb_commit_snapshot_reopens_state() {
        let dir = tempfile::tempdir().unwrap();
        let config = ChainConfig::dev();
        let block = genesis_block();
        let hash = block.hash();
        let account_key = PrivateKey::generate();
        let account = Address::from_public_key(&account_key.public_key());
        let state = WorldState::with_genesis_accounts(vec![(account, Account::nxr_to_base(1))]);
        let validator = ValidatorInfo::new(
            PrivateKey::generate().public_key(),
            ClusterId::AFRICA,
            ValidatorInfo::MIN_STAKE,
            1_000,
        );
        let validators = ValidatorSet::from_validators(vec![validator]);
        let scorer = ActivityScorer::new(config.clone(), &[ClusterId::AFRICA]);
        let metadata = ChainMetadata {
            chain_id: config.chain_id.clone(),
            tip_height: 0,
            tip_hash: hash,
            state_root: state.state_root(),
            beacon: RandomnessBeacon::new(&hash),
            total_burned: 5,
            finalized_height: 0,
            tip_commit: None,
        };

        let mut storage = RocksDbStorage::open(dir.path()).unwrap();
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
        drop(storage);

        let reopened = RocksDbStorage::open(dir.path()).unwrap();
        assert!(reopened.is_initialized());
        assert_eq!(reopened.load_metadata().unwrap(), metadata);
        assert_eq!(reopened.load_state().unwrap(), state);
        assert_eq!(reopened.load_validators().unwrap(), validators);
        assert_eq!(
            reopened.get_receipts_by_block_hash(hash).unwrap().unwrap(),
            test_receipts()
        );
    }
}
