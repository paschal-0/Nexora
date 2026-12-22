//! Durable RocksDB-backed storage (`rocksdb-storage` feature).
//!
//! Needs a C++ toolchain and libclang to build. The default backend is
//! [`super::RedbStorage`], which is pure Rust.

use super::{ChainMetadata, Storage, StorageError, StorageResult};
use crate::consensus::ActivityScorer;
use crate::crypto::Hash;
use crate::execution::TransactionReceipt;
use crate::state::WorldState;
use crate::types::block::Block;
use crate::validators::ValidatorSet;
use rocksdb::{ColumnFamilyDescriptor, Options, WriteBatch, DB};
use serde::{Deserialize, Serialize};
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
const CF_STATE: &str = "state";
const CF_VALIDATORS: &str = "validators";
const CF_SCORER: &str = "activity_scorer";
const KEY_CANONICAL_TIP: &[u8] = b"canonical_tip";
const KEY_METADATA: &[u8] = b"metadata";
const KEY_CURRENT: &[u8] = b"current";

/// Durable RocksDB-backed storage.
#[derive(Debug, Clone)]
pub struct RocksDbStorage {
    db: Arc<DB>,
    path: PathBuf,
}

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
    use crate::storage::conformance;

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
}
