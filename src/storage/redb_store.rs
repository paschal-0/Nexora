//! Durable storage on [redb](https://docs.rs/redb): a pure-Rust, ACID,
//! crash-safe embedded database. The default node backend because it builds
//! anywhere with plain `cargo`, without a C++ toolchain.
//!
//! Layout:
//!
//! | table           | key            | value                    |
//! |-----------------|----------------|--------------------------|
//! | `blocks`        | block hash     | bincode `Block`          |
//! | `block_heights` | height (`u64`) | block hash               |
//! | `receipts`      | block hash     | bincode `Vec<Receipt>`   |
//! | `state_accounts`| state key      | bincode `(Address, Account)` |
//! | `state_buckets` | bucket (`u16`) | bincode bucket summary   |
//! | `tx_index`      | tx hash        | block hash ‖ index (u32) |
//! | `address_txs`   | address ‖ height (u64) ‖ index (u32), big-endian | tx hash |
//! | `singletons`    | name           | tip, metadata, validators, … |
//!
//! The world state stays on disk ([`crate::state::disk`]): accounts are
//! keyed by state key so a bucket of them is one range read, and a block
//! writes only the accounts it changed and their buckets' summaries. Stores
//! from before keyed accounts by address in an `accounts` table; opening one
//! moves them over.
//!
//! bincode is fine here: this is local storage, never hashed by consensus.

use super::{
    transaction_parties, AddressTx, ChainMetadata, Storage, StorageError, StorageResult, TxLocation,
};
use crate::consensus::ActivityScorer;
use crate::crypto::Address;
use crate::crypto::Hash;
use crate::execution::TransactionReceipt;
use crate::state::disk::{bucket_range, AccountSource, Entry, Importer, Plan, StateStore, Summary};
use crate::state::WorldState;
use crate::types::account::Account;
use crate::types::block::Block;
use crate::validators::ValidatorSet;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const BLOCKS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("blocks");
const HEIGHTS: TableDefinition<u64, &[u8]> = TableDefinition::new("block_heights");
const RECEIPTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("receipts");
const SINGLETONS: TableDefinition<&str, &[u8]> = TableDefinition::new("singletons");
const STATE_ACCOUNTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("state_accounts");
const STATE_BUCKETS: TableDefinition<u16, &[u8]> = TableDefinition::new("state_buckets");
/// Address → account, as stores kept accounts before; moved on open.
const LEGACY_ACCOUNTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("accounts");
const TX_INDEX: TableDefinition<&[u8], &[u8]> = TableDefinition::new("tx_index");
const ADDRESS_TXS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("address_txs");

const KEY_CANONICAL_TIP: &str = "canonical_tip";
const KEY_METADATA: &str = "metadata";
const KEY_VALIDATORS: &str = "validators";
const KEY_SCORER: &str = "activity_scorer";

/// `address ‖ height ‖ index`, big-endian, so one address's entries are
/// contiguous and in chain order.
fn address_key(address: &Address, height: u64, index: u32) -> [u8; 32] {
    let mut key = [0u8; 32];
    key[..20].copy_from_slice(&address.0);
    key[20..28].copy_from_slice(&height.to_be_bytes());
    key[28..].copy_from_slice(&index.to_be_bytes());
    key
}

fn db_err(err: impl fmt::Display) -> StorageError {
    StorageError::Corrupt(err.to_string())
}

/// Durable redb-backed storage. Cheap to clone: clones share one database.
#[derive(Clone)]
pub struct RedbStorage {
    db: Arc<Database>,
    path: PathBuf,
    /// The committed world state, read from disk.
    state: Arc<StateStore>,
}

/// Reads committed accounts for [`StateStore`], one read transaction a call.
struct RedbAccounts {
    db: Arc<Database>,
}

fn decode_entry(bytes: &[u8]) -> StorageResult<Entry> {
    bincode::deserialize(bytes).map_err(|err| StorageError::Corrupt(format!("bad account: {err}")))
}

fn decode_key(bytes: &[u8]) -> StorageResult<Hash> {
    Ok(Hash(bytes.try_into().map_err(|_| {
        StorageError::Corrupt("bad state key".into())
    })?))
}

impl AccountSource for RedbAccounts {
    fn account(&self, key: &Hash) -> StorageResult<Option<Entry>> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(STATE_ACCOUNTS).map_err(db_err)?;
        let found = table.get(key.as_bytes().as_slice()).map_err(db_err)?;
        found.map(|v| decode_entry(v.value())).transpose()
    }

    fn bucket(&self, bucket: u16) -> StorageResult<Vec<(Hash, Entry)>> {
        let (low, high) = bucket_range(bucket);
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(STATE_ACCOUNTS).map_err(db_err)?;
        let mut found = Vec::new();
        for entry in table
            .range(low.as_bytes().as_slice()..=high.as_bytes().as_slice())
            .map_err(db_err)?
        {
            let (key, value) = entry.map_err(db_err)?;
            found.push((decode_key(key.value())?, decode_entry(value.value())?));
        }
        Ok(found)
    }

    fn for_each(&self, f: &mut dyn FnMut(Hash, Entry)) -> StorageResult<()> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(STATE_ACCOUNTS).map_err(db_err)?;
        for entry in table.iter().map_err(db_err)? {
            let (key, value) = entry.map_err(db_err)?;
            f(decode_key(key.value())?, decode_entry(value.value())?);
        }
        Ok(())
    }

    fn summaries(&self) -> StorageResult<Vec<(u16, Summary)>> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(STATE_BUCKETS).map_err(db_err)?;
        let mut found = Vec::new();
        for entry in table.iter().map_err(db_err)? {
            let (bucket, value) = entry.map_err(db_err)?;
            let summary = bincode::deserialize(value.value())
                .map_err(|err| StorageError::Corrupt(format!("bad bucket summary: {err}")))?;
            found.push((bucket.value(), summary));
        }
        Ok(found)
    }
}

impl fmt::Debug for RedbStorage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedbStorage")
            .field("path", &self.path)
            .finish()
    }
}

impl RedbStorage {
    /// Open the database at `path`, creating it (and its parent directory)
    /// if missing, with a [`super::DEFAULT_CACHE_BYTES`] cache.
    pub fn open(path: impl AsRef<Path>) -> StorageResult<Self> {
        Self::open_with_cache(path, super::DEFAULT_CACHE_BYTES)
    }

    /// [`Self::open`] with a cache of `cache_bytes`: the most memory redb
    /// spends on pages, its read cache and write buffer together (redb's
    /// own default is 1 GiB).
    pub fn open_with_cache(path: impl AsRef<Path>, cache_bytes: usize) -> StorageResult<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(db_err)?;
        }
        let db = redb::Builder::new()
            .set_cache_size(cache_bytes)
            .create(&path)
            .map_err(db_err)?;

        // Create every table up front so read transactions never fail on a
        // missing table.
        let txn = db.begin_write().map_err(db_err)?;
        txn.open_table(BLOCKS).map_err(db_err)?;
        txn.open_table(HEIGHTS).map_err(db_err)?;
        txn.open_table(RECEIPTS).map_err(db_err)?;
        txn.open_table(SINGLETONS).map_err(db_err)?;
        txn.open_table(STATE_ACCOUNTS).map_err(db_err)?;
        txn.open_table(STATE_BUCKETS).map_err(db_err)?;
        txn.open_table(TX_INDEX).map_err(db_err)?;
        txn.open_table(ADDRESS_TXS).map_err(db_err)?;
        txn.commit().map_err(db_err)?;

        let db = Arc::new(db);
        let state = StateStore::open(RedbAccounts { db: db.clone() })?;
        let storage = RedbStorage { db, path, state };
        storage.move_legacy_accounts()?;
        Ok(storage)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Commit a state plan on its own.
    fn commit_state(&self, plan: Plan) -> StorageResult<()> {
        self.state.commit(plan, |plan| {
            let txn = self.db.begin_write().map_err(db_err)?;
            Self::write_state(&txn, plan)?;
            txn.commit().map_err(db_err)
        })
    }

    /// Move accounts kept by address (stores from before state keys) into
    /// the state tables, in one transaction.
    fn move_legacy_accounts(&self) -> StorageResult<()> {
        let accounts = {
            let txn = self.db.begin_read().map_err(db_err)?;
            let table = match txn.open_table(LEGACY_ACCOUNTS) {
                Ok(table) => table,
                Err(redb::TableError::TableDoesNotExist(_)) => return Ok(()),
                Err(err) => return Err(db_err(err)),
            };
            let mut accounts = Vec::new();
            for entry in table.iter().map_err(db_err)? {
                let (key, value) = entry.map_err(db_err)?;
                let address: [u8; 20] = key
                    .value()
                    .try_into()
                    .map_err(|_| StorageError::Corrupt("bad account key".into()))?;
                accounts.push((
                    Address(address),
                    Self::decode::<Account>(value.value(), "account")?,
                ));
            }
            accounts
        };
        let drop_legacy = |state: Option<&Plan>| {
            let txn = self.db.begin_write().map_err(db_err)?;
            if let Some(plan) = state {
                Self::write_state(&txn, plan)?;
            }
            txn.delete_table(LEGACY_ACCOUNTS).map_err(db_err)?;
            txn.commit().map_err(db_err)
        };
        // Accounts already under state keys win; there is nothing to move.
        if accounts.is_empty() || self.state.view().account_count() > 0 {
            return drop_legacy(None);
        }
        let plan = self.state.plan(&WorldState::from_accounts(accounts))?;
        self.state.commit(plan, |plan| drop_legacy(Some(plan)))
    }

    fn index_transactions(
        txn: &redb::WriteTransaction,
        block: &Block,
        block_hash: Hash,
    ) -> StorageResult<()> {
        let mut table = txn.open_table(TX_INDEX).map_err(db_err)?;
        let mut history = txn.open_table(ADDRESS_TXS).map_err(db_err)?;
        let height = block.header.height;
        for (index, tx) in block.transactions.iter().enumerate() {
            let tx_hash = tx.hash();
            let mut value = block_hash.as_bytes().to_vec();
            value.extend_from_slice(&(index as u32).to_be_bytes());
            table
                .insert(tx_hash.as_bytes().as_slice(), value.as_slice())
                .map_err(db_err)?;
            for party in transaction_parties(tx) {
                let key = address_key(&party, height, index as u32);
                history
                    .insert(key.as_slice(), tx_hash.as_bytes().as_slice())
                    .map_err(db_err)?;
            }
        }
        Ok(())
    }

    fn write_state(txn: &redb::WriteTransaction, plan: &Plan) -> StorageResult<()> {
        if plan.clear {
            txn.delete_table(STATE_ACCOUNTS).map_err(db_err)?;
            txn.delete_table(STATE_BUCKETS).map_err(db_err)?;
        }
        let mut accounts = txn.open_table(STATE_ACCOUNTS).map_err(db_err)?;
        plan.for_each_write(&mut |key, entry| {
            let key = key.as_bytes().as_slice();
            match entry {
                Some(entry) => {
                    let bytes = Self::encode(entry)?;
                    accounts.insert(key, bytes.as_slice()).map_err(db_err)?;
                }
                None => {
                    accounts.remove(key).map_err(db_err)?;
                }
            }
            Ok(())
        })?;
        let mut buckets = txn.open_table(STATE_BUCKETS).map_err(db_err)?;
        for (bucket, summary) in &plan.summaries {
            match summary {
                Some(summary) => {
                    let bytes = Self::encode(summary)?;
                    buckets.insert(*bucket, bytes.as_slice()).map_err(db_err)?;
                }
                None => {
                    buckets.remove(*bucket).map_err(db_err)?;
                }
            }
        }
        Ok(())
    }

    fn encode<T: Serialize>(value: &T) -> StorageResult<Vec<u8>> {
        bincode::serialize(value).map_err(db_err)
    }

    fn decode<T: for<'de> Deserialize<'de>>(bytes: &[u8], label: &str) -> StorageResult<T> {
        bincode::deserialize(bytes)
            .map_err(|err| StorageError::Corrupt(format!("failed to decode {label}: {err}")))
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
        let height = u64::from_be_bytes(bytes[..8].try_into().unwrap());
        let hash = Hash(bytes[8..].try_into().unwrap());
        Ok((height, hash))
    }

    fn decode_hash(bytes: &[u8], label: &str) -> StorageResult<Hash> {
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| StorageError::Corrupt(format!("{label} must be 32 bytes")))?;
        Ok(Hash(arr))
    }

    fn singleton(&self, key: &str) -> StorageResult<Option<Vec<u8>>> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(SINGLETONS).map_err(db_err)?;
        let value = table.get(key).map_err(db_err)?.map(|v| v.value().to_vec());
        Ok(value)
    }

    fn read_singleton<T: for<'de> Deserialize<'de>>(&self, key: &str) -> StorageResult<T> {
        let bytes = self
            .singleton(key)?
            .ok_or_else(|| StorageError::NotFound(key.to_string()))?;
        Self::decode(&bytes, key)
    }

    fn write_singleton<T: Serialize>(&self, key: &str, value: &T) -> StorageResult<()> {
        let bytes = Self::encode(value)?;
        let txn = self.db.begin_write().map_err(db_err)?;
        txn.open_table(SINGLETONS)
            .map_err(db_err)?
            .insert(key, bytes.as_slice())
            .map_err(db_err)?;
        txn.commit().map_err(db_err)
    }

    fn hash_at_height(&self, height: u64) -> StorageResult<Option<Hash>> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(HEIGHTS).map_err(db_err)?;
        let result = match table.get(height).map_err(db_err)? {
            Some(v) => Ok(Some(Self::decode_hash(v.value(), "height index")?)),
            None => Ok(None),
        };
        result
    }

    fn ensure_height_free(&self, height: u64, hash: Hash) -> StorageResult<()> {
        match self.hash_at_height(height)? {
            Some(existing) if existing != hash => Err(StorageError::Conflict(format!(
                "height {height} already stores a different block"
            ))),
            _ => Ok(()),
        }
    }
}

impl Storage for RedbStorage {
    /// Whether a chain was ever written here. Deliberately not whether it
    /// still decodes: a store that fails to load must fail loudly when the
    /// chain opens, not look empty and be bootstrapped over.
    fn is_initialized(&self) -> bool {
        !matches!(self.canonical_tip(), Ok(None))
    }

    fn put_block(&mut self, block: Block) -> StorageResult<()> {
        let height = block.header.height;
        let hash = block.hash();
        self.ensure_height_free(height, hash)?;
        let bytes = Self::encode(&block)?;

        let txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut heights = txn.open_table(HEIGHTS).map_err(db_err)?;
            heights
                .insert(height, hash.as_bytes().as_slice())
                .map_err(db_err)?;
            let mut blocks = txn.open_table(BLOCKS).map_err(db_err)?;
            blocks
                .insert(hash.as_bytes().as_slice(), bytes.as_slice())
                .map_err(db_err)?;
        }
        Self::index_transactions(&txn, &block, hash)?;
        txn.commit().map_err(db_err)
    }

    fn put_history(&mut self, blocks: Vec<(Block, Vec<TransactionReceipt>)>) -> StorageResult<()> {
        let mut encoded = Vec::with_capacity(blocks.len());
        for (block, receipts) in &blocks {
            let hash = block.hash();
            self.ensure_height_free(block.header.height, hash)?;
            encoded.push((hash, Self::encode(block)?, Self::encode(receipts)?));
        }
        let txn = self.db.begin_write().map_err(db_err)?;
        for ((block, _), (hash, block_bytes, receipts_bytes)) in blocks.iter().zip(&encoded) {
            let key = hash.as_bytes().as_slice();
            {
                txn.open_table(HEIGHTS)
                    .map_err(db_err)?
                    .insert(block.header.height, key)
                    .map_err(db_err)?;
                txn.open_table(BLOCKS)
                    .map_err(db_err)?
                    .insert(key, block_bytes.as_slice())
                    .map_err(db_err)?;
                txn.open_table(RECEIPTS)
                    .map_err(db_err)?
                    .insert(key, receipts_bytes.as_slice())
                    .map_err(db_err)?;
            }
            Self::index_transactions(&txn, block, *hash)?;
        }
        txn.commit().map_err(db_err)
    }

    fn get_tx_location(&self, tx_hash: Hash) -> StorageResult<Option<TxLocation>> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(TX_INDEX).map_err(db_err)?;
        let Some(value) = table.get(tx_hash.as_bytes().as_slice()).map_err(db_err)? else {
            return Ok(None);
        };
        let bytes = value.value();
        if bytes.len() != 36 {
            return Err(StorageError::Corrupt("bad tx index entry".into()));
        }
        let mut block_hash = [0u8; 32];
        block_hash.copy_from_slice(&bytes[..32]);
        let index = u32::from_be_bytes(bytes[32..].try_into().expect("4 bytes"));
        Ok(Some(TxLocation {
            block_hash: Hash(block_hash),
            index,
        }))
    }

    fn earliest_block(&self) -> StorageResult<Option<u64>> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(HEIGHTS).map_err(db_err)?;
        let first = table.range(1..).map_err(db_err)?.next();
        match first {
            Some(entry) => Ok(Some(entry.map_err(db_err)?.0.value())),
            None => Ok(None),
        }
    }

    fn prune_blocks(&mut self, below: u64, max: usize) -> StorageResult<usize> {
        if below <= 1 || max == 0 {
            return Ok(0);
        }
        let txn = self.db.begin_write().map_err(db_err)?;
        let mut pruned = 0;
        {
            let mut heights = txn.open_table(HEIGHTS).map_err(db_err)?;
            let mut blocks = txn.open_table(BLOCKS).map_err(db_err)?;
            let mut receipts = txn.open_table(RECEIPTS).map_err(db_err)?;
            let mut tx_index = txn.open_table(TX_INDEX).map_err(db_err)?;
            let mut history = txn.open_table(ADDRESS_TXS).map_err(db_err)?;
            let doomed = heights
                .range(1..below)
                .map_err(db_err)?
                .take(max)
                .map(|entry| {
                    let (height, hash) = entry.map_err(db_err)?;
                    Ok((
                        height.value(),
                        Self::decode_hash(hash.value(), "height index")?,
                    ))
                })
                .collect::<StorageResult<Vec<(u64, Hash)>>>()?;
            for (height, hash) in doomed {
                let key = hash.as_bytes().as_slice();
                let block = blocks
                    .remove(key)
                    .map_err(db_err)?
                    .map(|bytes| Self::decode::<Block>(bytes.value(), "block"))
                    .transpose()?;
                if let Some(block) = block {
                    for (index, tx) in block.transactions.iter().enumerate() {
                        tx_index
                            .remove(tx.hash().as_bytes().as_slice())
                            .map_err(db_err)?;
                        for party in transaction_parties(tx) {
                            let entry = address_key(&party, height, index as u32);
                            history.remove(entry.as_slice()).map_err(db_err)?;
                        }
                    }
                }
                receipts.remove(key).map_err(db_err)?;
                heights.remove(height).map_err(db_err)?;
                pruned += 1;
            }
        }
        txn.commit().map_err(db_err)?;
        Ok(pruned)
    }

    fn address_transactions(
        &self,
        address: Address,
        before: Option<(u64, u32)>,
        limit: usize,
    ) -> StorageResult<Vec<AddressTx>> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(ADDRESS_TXS).map_err(db_err)?;
        let start = address_key(&address, 0, 0);
        let (height, index) = before.unwrap_or((u64::MAX, u32::MAX));
        let end = address_key(&address, height, index);
        let mut found = Vec::new();
        for entry in table
            .range(start.as_slice()..end.as_slice())
            .map_err(db_err)?
            .rev()
            .take(limit)
        {
            let (key, value) = entry.map_err(db_err)?;
            let (key, value) = (key.value(), value.value());
            if key.len() != 32 || value.len() != 32 {
                return Err(StorageError::Corrupt("bad address index entry".into()));
            }
            let mut tx_hash = [0u8; 32];
            tx_hash.copy_from_slice(value);
            found.push(AddressTx {
                height: u64::from_be_bytes(key[20..28].try_into().expect("8 bytes")),
                index: u32::from_be_bytes(key[28..].try_into().expect("4 bytes")),
                tx_hash: Hash(tx_hash),
            });
        }
        Ok(found)
    }

    fn get_block_by_height(&self, height: u64) -> StorageResult<Option<Block>> {
        let Some(hash) = self.hash_at_height(height)? else {
            return Ok(None);
        };
        self.get_block_by_hash(hash)?.map(Some).ok_or_else(|| {
            StorageError::Corrupt(format!("height {height} points to missing block"))
        })
    }

    fn get_block_by_hash(&self, hash: Hash) -> StorageResult<Option<Block>> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(BLOCKS).map_err(db_err)?;
        let result = match table.get(hash.as_bytes().as_slice()).map_err(db_err)? {
            Some(v) => Ok(Some(Self::decode(v.value(), "block")?)),
            None => Ok(None),
        };
        result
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
        let bytes = Self::encode(&receipts)?;
        let txn = self.db.begin_write().map_err(db_err)?;
        txn.open_table(RECEIPTS)
            .map_err(db_err)?
            .insert(block_hash.as_bytes().as_slice(), bytes.as_slice())
            .map_err(db_err)?;
        txn.commit().map_err(db_err)
    }

    fn get_receipts_by_block_hash(
        &self,
        block_hash: Hash,
    ) -> StorageResult<Option<Vec<TransactionReceipt>>> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(RECEIPTS).map_err(db_err)?;
        let result = match table
            .get(block_hash.as_bytes().as_slice())
            .map_err(db_err)?
        {
            Some(v) => Ok(Some(Self::decode(v.value(), "receipts")?)),
            None => Ok(None),
        };
        result
    }

    fn set_canonical_tip(&mut self, height: u64, hash: Hash) -> StorageResult<()> {
        match self.hash_at_height(height)? {
            Some(stored) if stored == hash => {}
            Some(_) => {
                return Err(StorageError::Conflict(format!(
                    "canonical tip height {height} points at a different block"
                )))
            }
            None => {
                return Err(StorageError::NotFound(format!(
                    "canonical tip block at height {height}"
                )))
            }
        }
        let bytes = Self::encode_tip(height, hash);
        let txn = self.db.begin_write().map_err(db_err)?;
        txn.open_table(SINGLETONS)
            .map_err(db_err)?
            .insert(KEY_CANONICAL_TIP, bytes.as_slice())
            .map_err(db_err)?;
        txn.commit().map_err(db_err)
    }

    fn canonical_tip(&self) -> StorageResult<Option<(u64, Hash)>> {
        self.singleton(KEY_CANONICAL_TIP)?
            .map(|bytes| Self::decode_tip(&bytes))
            .transpose()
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
        self.write_singleton(KEY_VALIDATORS, &validators)
    }

    fn load_validators(&self) -> StorageResult<ValidatorSet> {
        self.read_singleton(KEY_VALIDATORS)
    }

    fn save_activity_scorer(&mut self, scorer: ActivityScorer) -> StorageResult<()> {
        self.write_singleton(KEY_SCORER, &scorer)
    }

    fn load_activity_scorer(&self) -> StorageResult<ActivityScorer> {
        self.read_singleton(KEY_SCORER)
    }

    fn save_metadata(&mut self, metadata: ChainMetadata) -> StorageResult<()> {
        self.write_singleton(KEY_METADATA, &metadata)
    }

    fn load_metadata(&self) -> StorageResult<ChainMetadata> {
        self.read_singleton(KEY_METADATA)
    }

    /// Everything for one block in a single ACID write transaction.
    fn commit_chain_snapshot(
        &mut self,
        block: Block,
        receipts: Vec<TransactionReceipt>,
        state: WorldState,
        validators: ValidatorSet,
        scorer: ActivityScorer,
        metadata: ChainMetadata,
    ) -> StorageResult<()> {
        super::check_snapshot(&block, &state, &metadata)?;
        let height = block.header.height;
        let hash = block.hash();
        self.ensure_height_free(height, hash)?;

        let block_bytes = Self::encode(&block)?;
        let receipts_bytes = Self::encode(&receipts)?;
        let singletons = [
            (KEY_CANONICAL_TIP, Self::encode_tip(height, hash)),
            (KEY_METADATA, Self::encode(&metadata)?),
            (KEY_VALIDATORS, Self::encode(&validators)?),
            (KEY_SCORER, Self::encode(&scorer)?),
        ];
        let plan = self.state.plan(&state)?;
        self.state.commit(plan, |plan| {
            let txn = self.db.begin_write().map_err(db_err)?;
            Self::write_state(&txn, plan)?;
            Self::index_transactions(&txn, &block, hash)?;
            {
                let key = hash.as_bytes().as_slice();
                txn.open_table(HEIGHTS)
                    .map_err(db_err)?
                    .insert(height, key)
                    .map_err(db_err)?;
                txn.open_table(BLOCKS)
                    .map_err(db_err)?
                    .insert(key, block_bytes.as_slice())
                    .map_err(db_err)?;
                txn.open_table(RECEIPTS)
                    .map_err(db_err)?
                    .insert(key, receipts_bytes.as_slice())
                    .map_err(db_err)?;
                let mut table = txn.open_table(SINGLETONS).map_err(db_err)?;
                for (name, bytes) in &singletons {
                    table.insert(*name, bytes.as_slice()).map_err(db_err)?;
                }
            }
            txn.commit().map_err(db_err)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::conformance;

    fn fresh() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chain.redb");
        (dir, path)
    }

    #[test]
    fn test_redb_put_and_get() {
        let (_dir, path) = fresh();
        conformance::put_and_get(RedbStorage::open(&path).unwrap());
    }

    #[test]
    fn test_redb_rejects_conflicting_block() {
        let (_dir, path) = fresh();
        conformance::rejects_conflicting_block(RedbStorage::open(&path).unwrap());
    }

    #[test]
    fn test_redb_canonical_tip_requires_block() {
        let (_dir, path) = fresh();
        conformance::canonical_tip_requires_block(RedbStorage::open(&path).unwrap());
    }

    #[test]
    fn test_redb_snapshot_survives_reopen() {
        let (_dir, path) = fresh();
        conformance::snapshot_roundtrip(RedbStorage::open(&path).unwrap(), |storage| {
            drop(storage);
            RedbStorage::open(&path).unwrap()
        });
    }

    #[test]
    fn test_redb_rejects_inconsistent_snapshot() {
        let (_dir, path) = fresh();
        conformance::rejects_inconsistent_snapshot(RedbStorage::open(&path).unwrap());
    }

    #[test]
    fn test_redb_imports_a_state() {
        let (_dir, path) = fresh();
        conformance::imports_a_state(RedbStorage::open(&path).unwrap());
    }

    #[test]
    fn test_redb_indexes_and_prunes() {
        let (_dir, path) = fresh();
        conformance::indexes_and_prunes(RedbStorage::open(&path).unwrap());
    }

    #[test]
    fn test_redb_writes_account_diffs_across_reopen() {
        let (_dir, path) = fresh();
        conformance::account_diffs_survive_reopen(|| RedbStorage::open(&path).unwrap());
    }

    /// A store from before state keys, with accounts kept by address,
    /// moves them over when opened, and reads them from disk after.
    #[test]
    fn test_redb_moves_accounts_kept_by_address() {
        let (_dir, path) = fresh();
        let mut expected = WorldState::new();
        {
            let db = Database::create(&path).unwrap();
            let txn = db.begin_write().unwrap();
            {
                let mut table = txn.open_table(LEGACY_ACCOUNTS).unwrap();
                for i in 1..=20u8 {
                    let account = Account::new(u128::from(i) * 10);
                    let bytes = bincode::serialize(&account).unwrap();
                    table.insert([i; 20].as_slice(), bytes.as_slice()).unwrap();
                    expected.set_account(Address([i; 20]), account);
                }
            }
            txn.commit().unwrap();
        }

        let storage = RedbStorage::open(&path).unwrap();
        let state = storage.load_state().unwrap();
        assert!(state.as_disk().is_some());
        assert_eq!(state.state_root(), expected.state_root());
        assert_eq!(state.accounts(), expected.accounts());
        drop((state, storage));

        let db = Database::open(&path).unwrap();
        let txn = db.begin_read().unwrap();
        assert!(matches!(
            txn.open_table(LEGACY_ACCOUNTS),
            Err(redb::TableError::TableDoesNotExist(_))
        ));
        drop((txn, db));
        let reopened = RedbStorage::open(&path).unwrap().load_state().unwrap();
        assert_eq!(reopened.state_root(), expected.state_root());
    }

    #[test]
    fn test_redb_creates_parent_directory() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/deeper/chain.redb");
        RedbStorage::open(&path).unwrap();
        assert!(path.exists());
    }

    /// A chain whose config carries fields the stored format never saw
    /// (here an upgrade schedule) reopens, and a store that no longer
    /// decodes is reported as initialized so it fails loudly on open
    /// instead of being bootstrapped over.
    #[test]
    fn test_redb_chain_reopens_whatever_its_config_and_never_looks_empty() {
        use crate::chain::Blockchain;
        use crate::config::ChainConfig;
        use crate::crypto::keys::PrivateKey;
        use crate::genesis::GenesisConfig;
        use crate::protocol::ProtocolUpgrade;
        use crate::types::cluster::ClusterId;
        use crate::types::validator::ValidatorInfo;

        let (_dir, path) = fresh();
        let config = ChainConfig::dev();
        let key = PrivateKey::from_bytes(&[7; 32]);
        let genesis = GenesisConfig::new(config.chain_id.clone(), 1_000).with_validator_key(
            &key,
            ClusterId::AFRICA,
            ValidatorInfo::MIN_STAKE,
        );
        let storage = RedbStorage::open(&path).unwrap();
        Blockchain::bootstrap(config.clone(), genesis, storage).unwrap();

        // Reopened twice: as it was, then after adopting an upgrade.
        let mut upgraded = config.clone();
        upgraded.upgrades = vec![ProtocolUpgrade {
            version: crate::protocol::CURRENT + 1,
            height: 100,
        }];
        for config in [config, upgraded] {
            let storage = RedbStorage::open(&path).unwrap();
            assert!(storage.is_initialized());
            let chain = Blockchain::open(config, storage).unwrap();
            assert_eq!(chain.height(), 0);
        }

        let storage = RedbStorage::open(&path).unwrap();
        storage.write_singleton(KEY_SCORER, &[1u8, 2, 3]).unwrap();
        assert!(storage.is_initialized());
        let err = Blockchain::open(ChainConfig::dev(), storage).err().unwrap();
        assert!(err.contains("activity_scorer"), "{err}");
    }
}
