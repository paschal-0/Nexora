//! Durable RocksDB-backed storage (`rocksdb-storage` feature).
//!
//! Needs a C++ toolchain and libclang to build. The default backend is
//! [`super::RedbStorage`], which is pure Rust.
//!
//! The world state stays on disk ([`crate::state::disk`]), as in the redb
//! store: accounts keyed by state key in `state_accounts`, bucket summaries
//! in `state_buckets`. Stores from before kept accounts by address in
//! `accounts`; opening one moves them over.

use super::{
    transaction_parties, AddressTx, ChainMetadata, Storage, StorageError, StorageResult, TxLocation,
};
use crate::consensus::ActivityScorer;
use crate::crypto::{Address, Hash};
use crate::execution::TransactionReceipt;
use crate::state::disk::{bucket_range, AccountSource, Entry, Importer, Plan, StateStore, Summary};
use crate::state::WorldState;
use crate::types::account::Account;
use crate::types::block::Block;
use crate::validators::ValidatorSet;
use rocksdb::{ColumnFamilyDescriptor, Direction, IteratorMode, Options, WriteBatch, DB};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

impl From<rocksdb::Error> for StorageError {
    fn from(value: rocksdb::Error) -> Self {
        StorageError::Corrupt(value.to_string())
    }
}

const CF_BLOCKS: &str = "blocks";
const CF_BLOCK_HEIGHTS: &str = "block_heights";
const CF_METADATA: &str = "metadata";
const CF_RECEIPTS: &str = "receipts";
/// Address → account, as stores kept accounts before; moved on open.
const CF_LEGACY_ACCOUNTS: &str = "accounts";
/// State key → bincode `(Address, Account)`.
const CF_STATE_ACCOUNTS: &str = "state_accounts";
/// Bucket (u16 BE) → bincode bucket summary.
const CF_STATE_BUCKETS: &str = "state_buckets";
const CF_VALIDATORS: &str = "validators";
const CF_SCORER: &str = "activity_scorer";
/// Transaction hash → block hash ‖ index (u32 BE).
const CF_TX_INDEX: &str = "tx_index";
/// `address ‖ height ‖ index` (big-endian) → transaction hash.
const CF_ADDRESS_TXS: &str = "address_txs";
const KEY_CANONICAL_TIP: &[u8] = b"canonical_tip";
const KEY_METADATA: &[u8] = b"metadata";
const KEY_CURRENT: &[u8] = b"current";

/// Durable RocksDB-backed storage. Cheap to clone: clones share one
/// database.
#[derive(Clone)]
pub struct RocksDbStorage {
    db: Arc<DB>,
    path: PathBuf,
    /// The committed world state, read from disk.
    state: Arc<StateStore>,
}

/// Reads committed accounts for [`StateStore`]. Iterators read one
/// consistent version of the database.
struct RocksAccounts {
    db: Arc<DB>,
}

impl RocksAccounts {
    fn cf(&self, name: &str) -> StorageResult<&rocksdb::ColumnFamily> {
        self.db
            .cf_handle(name)
            .ok_or_else(|| StorageError::Corrupt(format!("missing column family {name}")))
    }
}

fn decode_entry(bytes: &[u8]) -> StorageResult<Entry> {
    bincode::deserialize(bytes).map_err(|err| StorageError::Corrupt(format!("bad account: {err}")))
}

fn decode_key(bytes: &[u8]) -> StorageResult<Hash> {
    Ok(Hash(bytes.try_into().map_err(|_| {
        StorageError::Corrupt("bad state key".into())
    })?))
}

impl AccountSource for RocksAccounts {
    fn account(&self, key: &Hash) -> StorageResult<Option<Entry>> {
        let cf = self.cf(CF_STATE_ACCOUNTS)?;
        self.db
            .get_cf(cf, key.as_bytes())?
            .map(|bytes| decode_entry(&bytes))
            .transpose()
    }

    fn bucket(&self, bucket: u16) -> StorageResult<Vec<(Hash, Entry)>> {
        let cf = self.cf(CF_STATE_ACCOUNTS)?;
        let (low, high) = bucket_range(bucket);
        let mut found = Vec::new();
        let from = IteratorMode::From(low.as_bytes(), Direction::Forward);
        for entry in self.db.iterator_cf(cf, from) {
            let (key, value) = entry?;
            if key.as_ref() > high.as_bytes().as_slice() {
                break;
            }
            found.push((decode_key(&key)?, decode_entry(&value)?));
        }
        Ok(found)
    }

    fn for_each(&self, f: &mut dyn FnMut(Hash, Entry)) -> StorageResult<()> {
        let cf = self.cf(CF_STATE_ACCOUNTS)?;
        for entry in self.db.iterator_cf(cf, IteratorMode::Start) {
            let (key, value) = entry?;
            f(decode_key(&key)?, decode_entry(&value)?);
        }
        Ok(())
    }

    fn summaries(&self) -> StorageResult<Vec<(u16, Summary)>> {
        let cf = self.cf(CF_STATE_BUCKETS)?;
        let mut found = Vec::new();
        for entry in self.db.iterator_cf(cf, IteratorMode::Start) {
            let (key, value) = entry?;
            let bucket: [u8; 2] = key[..]
                .try_into()
                .map_err(|_| StorageError::Corrupt("bad bucket key".into()))?;
            let summary = bincode::deserialize(&value)
                .map_err(|err| StorageError::Corrupt(format!("bad bucket summary: {err}")))?;
            found.push((u16::from_be_bytes(bucket), summary));
        }
        Ok(found)
    }
}

impl fmt::Debug for RocksDbStorage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RocksDbStorage")
            .field("path", &self.path)
            .finish()
    }
}

impl RocksDbStorage {
    /// Open the database at `path`, creating it if missing, with a
    /// [`super::DEFAULT_CACHE_BYTES`] block cache.
    pub fn open(path: impl AsRef<Path>) -> StorageResult<Self> {
        Self::open_with_cache(path, super::DEFAULT_CACHE_BYTES)
    }

    /// [`Self::open`] with one block cache of `cache_bytes` shared by every
    /// column family. RocksDB's memtables (write buffers) come on top.
    pub fn open_with_cache(path: impl AsRef<Path>, cache_bytes: usize) -> StorageResult<Self> {
        let mut options = Options::default();
        options.create_if_missing(true);
        options.create_missing_column_families(true);
        let cache = rocksdb::Cache::new_lru_cache(cache_bytes);
        let mut table = rocksdb::BlockBasedOptions::default();
        table.set_block_cache(&cache);
        let cf_options = || {
            let mut cf = Options::default();
            cf.set_block_based_table_factory(&table);
            cf
        };

        let cfs = [
            CF_BLOCKS,
            CF_BLOCK_HEIGHTS,
            CF_METADATA,
            CF_RECEIPTS,
            CF_LEGACY_ACCOUNTS,
            CF_STATE_ACCOUNTS,
            CF_STATE_BUCKETS,
            CF_VALIDATORS,
            CF_SCORER,
            CF_TX_INDEX,
            CF_ADDRESS_TXS,
        ]
        .into_iter()
        .map(|name| ColumnFamilyDescriptor::new(name, cf_options()));

        let db = Arc::new(DB::open_cf_descriptors(&options, path.as_ref(), cfs)?);
        let state = StateStore::open(RocksAccounts { db: db.clone() })?;
        let storage = RocksDbStorage {
            db,
            path: path.as_ref().to_path_buf(),
            state,
        };
        storage.move_legacy_accounts()?;
        Ok(storage)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn cf(&self, name: &str) -> StorageResult<&rocksdb::ColumnFamily> {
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

    /// Commit a state plan on its own.
    fn commit_state(&self, plan: Plan) -> StorageResult<()> {
        self.state.commit(plan, |plan| {
            let mut batch = WriteBatch::default();
            self.write_state(&mut batch, plan)?;
            Ok(self.db.write(batch)?)
        })
    }

    /// Move accounts kept by address (stores from before state keys) into
    /// the state column families, in one write.
    fn move_legacy_accounts(&self) -> StorageResult<()> {
        let legacy_cf = self.cf(CF_LEGACY_ACCOUNTS)?;
        let mut accounts = Vec::new();
        let mut legacy_keys = Vec::new();
        for entry in self.db.iterator_cf(legacy_cf, IteratorMode::Start) {
            let (key, value) = entry?;
            let address: [u8; 20] = key[..]
                .try_into()
                .map_err(|_| StorageError::Corrupt("bad account key".into()))?;
            accounts.push((
                Address(address),
                Self::deserialize::<Account>(&value, "account")?,
            ));
            legacy_keys.push(key);
        }
        if legacy_keys.is_empty() {
            return Ok(());
        }
        let drop_legacy = |state: Option<&Plan>| {
            let mut batch = WriteBatch::default();
            if let Some(plan) = state {
                self.write_state(&mut batch, plan)?;
            }
            for key in &legacy_keys {
                batch.delete_cf(legacy_cf, key);
            }
            Ok(self.db.write(batch)?)
        };
        // Accounts already under state keys win; there is nothing to move.
        if self.state.view().account_count() > 0 {
            return drop_legacy(None);
        }
        let plan = self.state.plan(&WorldState::from_accounts(accounts))?;
        self.state.commit(plan, |plan| drop_legacy(Some(plan)))
    }

    /// Add `plan`'s account and bucket writes to `batch`.
    fn write_state(&self, batch: &mut WriteBatch, plan: &Plan) -> StorageResult<()> {
        let accounts_cf = self.cf(CF_STATE_ACCOUNTS)?;
        let buckets_cf = self.cf(CF_STATE_BUCKETS)?;
        if plan.clear {
            for cf in [accounts_cf, buckets_cf] {
                for entry in self.db.iterator_cf(cf, IteratorMode::Start) {
                    batch.delete_cf(cf, entry?.0);
                }
            }
        }
        plan.for_each_write(&mut |key, entry| {
            match entry {
                Some(entry) => batch.put_cf(accounts_cf, key.as_bytes(), Self::serialize(entry)?),
                None => batch.delete_cf(accounts_cf, key.as_bytes()),
            }
            Ok(())
        })?;
        for (bucket, summary) in &plan.summaries {
            let key = bucket.to_be_bytes();
            match summary {
                Some(summary) => batch.put_cf(buckets_cf, key, Self::serialize(summary)?),
                None => batch.delete_cf(buckets_cf, key),
            }
        }
        Ok(())
    }

    fn height_key(height: u64) -> [u8; 8] {
        height.to_be_bytes()
    }

    /// `address ‖ height ‖ index`, big-endian, so one address's entries are
    /// contiguous and in chain order (the redb layout).
    fn address_key(address: &Address, height: u64, index: u32) -> [u8; 32] {
        let mut key = [0u8; 32];
        key[..20].copy_from_slice(&address.0);
        key[20..28].copy_from_slice(&height.to_be_bytes());
        key[28..].copy_from_slice(&index.to_be_bytes());
        key
    }

    fn decode_hash(bytes: &[u8], label: &str) -> StorageResult<Hash> {
        let bytes: [u8; 32] = bytes
            .try_into()
            .map_err(|_| StorageError::Corrupt(format!("{label} must be 32 bytes")))?;
        Ok(Hash(bytes))
    }

    /// Add `block`'s transaction and address-history entries to `batch`.
    fn index_transactions(
        &self,
        batch: &mut WriteBatch,
        block: &Block,
        block_hash: Hash,
    ) -> StorageResult<()> {
        let tx_cf = self.cf(CF_TX_INDEX)?;
        let history_cf = self.cf(CF_ADDRESS_TXS)?;
        let height = block.header.height;
        for (index, tx) in block.transactions.iter().enumerate() {
            let tx_hash = tx.hash();
            let mut location = block_hash.as_bytes().to_vec();
            location.extend_from_slice(&(index as u32).to_be_bytes());
            batch.put_cf(&tx_cf, tx_hash.as_bytes(), location);
            for party in transaction_parties(tx) {
                let key = Self::address_key(&party, height, index as u32);
                batch.put_cf(&history_cf, key, tx_hash.as_bytes());
            }
        }
        Ok(())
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

impl Storage for RocksDbStorage {
    /// Whether a chain was ever written here, not whether it still decodes
    /// (see `RedbStorage::is_initialized`).
    fn is_initialized(&self) -> bool {
        !matches!(self.canonical_tip(), Ok(None))
    }

    fn put_history(&mut self, blocks: Vec<(Block, Vec<TransactionReceipt>)>) -> StorageResult<()> {
        let height_cf = self.cf(CF_BLOCK_HEIGHTS)?;
        let block_cf = self.cf(CF_BLOCKS)?;
        let receipts_cf = self.cf(CF_RECEIPTS)?;
        let mut batch = WriteBatch::default();
        for (block, receipts) in &blocks {
            let height = block.header.height;
            let hash = block.hash();
            if let Some(existing) = self.db.get_cf(&height_cf, Self::height_key(height))? {
                if existing.as_slice() != hash.as_bytes() {
                    return Err(StorageError::Conflict(format!(
                        "height {height} already stores a different block"
                    )));
                }
            }
            batch.put_cf(&height_cf, Self::height_key(height), hash.as_bytes());
            batch.put_cf(&block_cf, hash.as_bytes(), Self::serialize(block)?);
            batch.put_cf(&receipts_cf, hash.as_bytes(), Self::serialize(receipts)?);
            self.index_transactions(&mut batch, block, hash)?;
        }
        self.db.write(batch)?;
        Ok(())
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
        self.index_transactions(&mut batch, &block, hash)?;
        self.db.write(batch)?;
        Ok(())
    }

    fn get_tx_location(&self, tx_hash: Hash) -> StorageResult<Option<TxLocation>> {
        let tx_cf = self.cf(CF_TX_INDEX)?;
        let Some(bytes) = self.db.get_cf(&tx_cf, tx_hash.as_bytes())? else {
            return Ok(None);
        };
        if bytes.len() != 36 {
            return Err(StorageError::Corrupt("bad tx index entry".into()));
        }
        Ok(Some(TxLocation {
            block_hash: Self::decode_hash(&bytes[..32], "tx index block hash")?,
            index: u32::from_be_bytes(bytes[32..].try_into().expect("4 bytes")),
        }))
    }

    fn earliest_block(&self) -> StorageResult<Option<u64>> {
        let height_cf = self.cf(CF_BLOCK_HEIGHTS)?;
        let start = Self::height_key(1);
        let mode = IteratorMode::From(&start, Direction::Forward);
        match self.db.iterator_cf(&height_cf, mode).next() {
            Some(entry) => {
                let (key, _) = entry?;
                let key: [u8; 8] = key[..]
                    .try_into()
                    .map_err(|_| StorageError::Corrupt("bad block height key".into()))?;
                Ok(Some(u64::from_be_bytes(key)))
            }
            None => Ok(None),
        }
    }

    fn prune_blocks(&mut self, below: u64, max: usize) -> StorageResult<usize> {
        if below <= 1 || max == 0 {
            return Ok(0);
        }
        let height_cf = self.cf(CF_BLOCK_HEIGHTS)?;
        let block_cf = self.cf(CF_BLOCKS)?;
        let receipts_cf = self.cf(CF_RECEIPTS)?;
        let tx_cf = self.cf(CF_TX_INDEX)?;
        let history_cf = self.cf(CF_ADDRESS_TXS)?;

        let start = Self::height_key(1);
        let mut doomed = Vec::new();
        for entry in self
            .db
            .iterator_cf(&height_cf, IteratorMode::From(&start, Direction::Forward))
        {
            let (key, value) = entry?;
            let key: [u8; 8] = key[..]
                .try_into()
                .map_err(|_| StorageError::Corrupt("bad block height key".into()))?;
            let height = u64::from_be_bytes(key);
            if height >= below || doomed.len() == max {
                break;
            }
            doomed.push((height, Self::decode_hash(&value, "block height index")?));
        }

        let mut batch = WriteBatch::default();
        for (height, hash) in &doomed {
            if let Some(bytes) = self.db.get_cf(&block_cf, hash.as_bytes())? {
                let block: Block = Self::deserialize(&bytes, "block")?;
                for (index, tx) in block.transactions.iter().enumerate() {
                    batch.delete_cf(&tx_cf, tx.hash().as_bytes());
                    for party in transaction_parties(tx) {
                        let key = Self::address_key(&party, *height, index as u32);
                        batch.delete_cf(&history_cf, key);
                    }
                }
            }
            batch.delete_cf(&block_cf, hash.as_bytes());
            batch.delete_cf(&receipts_cf, hash.as_bytes());
            batch.delete_cf(&height_cf, Self::height_key(*height));
        }
        self.db.write(batch)?;
        Ok(doomed.len())
    }

    fn address_transactions(
        &self,
        address: Address,
        before: Option<(u64, u32)>,
        limit: usize,
    ) -> StorageResult<Vec<AddressTx>> {
        let history_cf = self.cf(CF_ADDRESS_TXS)?;
        // No position is (MAX, MAX): a block never holds 2^32 transactions.
        let (height, index) = before.unwrap_or((u64::MAX, u32::MAX));
        let end = Self::address_key(&address, height, index);
        let mut found = Vec::new();
        // Seeks to the last key at or before `end`; `end` itself is excluded.
        for entry in self
            .db
            .iterator_cf(&history_cf, IteratorMode::From(&end, Direction::Reverse))
        {
            if found.len() == limit {
                break;
            }
            let (key, value) = entry?;
            if key.len() != 32 {
                return Err(StorageError::Corrupt("bad address index entry".into()));
            }
            if key[..20] != address.0 {
                break;
            }
            if key[..] == end[..] {
                continue;
            }
            found.push(AddressTx {
                height: u64::from_be_bytes(key[20..28].try_into().expect("8 bytes")),
                index: u32::from_be_bytes(key[28..].try_into().expect("4 bytes")),
                tx_hash: Self::decode_hash(&value, "address index entry")?,
            });
        }
        Ok(found)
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
        let plan = self.state.plan(&state)?;
        self.commit_state(plan)
    }

    fn import_state(
        &mut self,
        accounts: &mut dyn Iterator<Item = Result<(Address, Account), String>>,
    ) -> Result<WorldState, String> {
        let mut import = Importer::new();
        for account in accounts {
            let (address, account) = account?;
            if let Some(batch) = import.add(address, account)? {
                self.commit_state(batch).map_err(|e| e.to_string())?;
            }
        }
        self.commit_state(import.finish())
            .map_err(|e| e.to_string())?;
        Ok(self.state.view())
    }

    fn load_state(&self) -> StorageResult<WorldState> {
        Ok(self.state.view())
    }

    fn committed_state(&self, _committed: WorldState) -> WorldState {
        self.state.view()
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
        super::check_snapshot(&block, &state, &metadata)?;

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
        let validators_cf = self.cf(CF_VALIDATORS)?;
        let scorer_cf = self.cf(CF_SCORER)?;

        let mut batch = WriteBatch::default();
        batch.put_cf(&height_cf, Self::height_key(height), hash.as_bytes());
        batch.put_cf(&block_cf, hash.as_bytes(), Self::serialize(&block)?);
        batch.put_cf(&receipts_cf, hash.as_bytes(), Self::serialize(&receipts)?);
        self.index_transactions(&mut batch, &block, hash)?;
        batch.put_cf(
            &metadata_cf,
            KEY_CANONICAL_TIP,
            Self::encode_tip(height, hash),
        );
        batch.put_cf(&metadata_cf, KEY_METADATA, Self::serialize(&metadata)?);
        batch.put_cf(&validators_cf, KEY_CURRENT, Self::serialize(&validators)?);
        batch.put_cf(&scorer_cf, KEY_CURRENT, Self::serialize(&scorer)?);
        let plan = self.state.plan(&state)?;
        self.state.commit(plan, |plan| {
            self.write_state(&mut batch, plan)?;
            Ok(self.db.write(batch)?)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::conformance;

    /// A store from before state keys, with accounts kept by address,
    /// moves them over when opened, and reads them from disk after.
    #[test]
    fn test_rocksdb_moves_accounts_kept_by_address() {
        let dir = tempfile::tempdir().unwrap();
        let mut expected = WorldState::new();
        {
            let mut options = Options::default();
            options.create_if_missing(true);
            options.create_missing_column_families(true);
            let db = DB::open_cf(&options, dir.path(), [CF_LEGACY_ACCOUNTS]).unwrap();
            let cf = db.cf_handle(CF_LEGACY_ACCOUNTS).unwrap();
            for i in 1..=20u8 {
                let account = Account::new(u128::from(i) * 10);
                db.put_cf(cf, [i; 20], bincode::serialize(&account).unwrap())
                    .unwrap();
                expected.set_account(Address([i; 20]), account);
            }
        }

        let storage = RocksDbStorage::open(dir.path()).unwrap();
        let state = storage.load_state().unwrap();
        assert!(state.as_disk().is_some());
        assert_eq!(state.state_root(), expected.state_root());
        assert_eq!(state.accounts(), expected.accounts());
        let legacy = storage.cf(CF_LEGACY_ACCOUNTS).unwrap();
        assert!(storage
            .db
            .iterator_cf(legacy, IteratorMode::Start)
            .next()
            .is_none());
        drop((state, storage));

        let reopened = RocksDbStorage::open(dir.path())
            .unwrap()
            .load_state()
            .unwrap();
        assert_eq!(reopened.state_root(), expected.state_root());
    }

    #[test]
    fn test_rocksdb_put_and_get() {
        let dir = tempfile::tempdir().unwrap();
        conformance::put_and_get(RocksDbStorage::open(dir.path()).unwrap());
    }

    #[test]
    fn test_rocksdb_rejects_conflicting_block() {
        let dir = tempfile::tempdir().unwrap();
        conformance::rejects_conflicting_block(RocksDbStorage::open(dir.path()).unwrap());
    }

    #[test]
    fn test_rocksdb_canonical_tip_requires_block() {
        let dir = tempfile::tempdir().unwrap();
        conformance::canonical_tip_requires_block(RocksDbStorage::open(dir.path()).unwrap());
    }

    #[test]
    fn test_rocksdb_snapshot_survives_reopen() {
        let dir = tempfile::tempdir().unwrap();
        conformance::snapshot_roundtrip(RocksDbStorage::open(dir.path()).unwrap(), |storage| {
            drop(storage);
            RocksDbStorage::open(dir.path()).unwrap()
        });
    }

    #[test]
    fn test_rocksdb_rejects_inconsistent_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        conformance::rejects_inconsistent_snapshot(RocksDbStorage::open(dir.path()).unwrap());
    }

    #[test]
    fn test_rocksdb_writes_account_diffs_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        conformance::account_diffs_survive_reopen(|| RocksDbStorage::open(dir.path()).unwrap());
    }

    #[test]
    fn test_rocksdb_imports_a_state() {
        let dir = tempfile::tempdir().unwrap();
        conformance::imports_a_state(RocksDbStorage::open(dir.path()).unwrap());
    }

    #[test]
    fn test_rocksdb_indexes_and_prunes() {
        let dir = tempfile::tempdir().unwrap();
        conformance::indexes_and_prunes(RocksDbStorage::open(dir.path()).unwrap());
    }
}
