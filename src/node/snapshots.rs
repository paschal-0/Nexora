//! Serving and fetching state snapshots (see [`crate::snapshot`]).
//!
//! A serving node takes a snapshot of its tip every `interval` blocks, once
//! the tip is committed, and keeps the last [`KEPT`] encoded in memory for
//! `nexora_getSnapshots` / `nexora_getSnapshotChunk`. Taking one is O(1)
//! under the chain lock; encoding happens on a blocking thread.
//!
//! A fresh node fetches the snapshot at the operator's trusted checkpoint,
//! checks the transfer against the advertised digest, then verifies the
//! snapshot itself against the trusted block hash before restoring from it.

use super::client::RpcClient;
use super::SharedChain;
use crate::crypto::Hash;
use crate::snapshot::{EncodedSnapshot, Snapshot, SnapshotStream, MAX_SNAPSHOT_BYTES};
use crate::storage::Storage;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Snapshots a node keeps, newest last. Two give a joining operator a full
/// interval to look up the checkpoint hash before it is dropped.
pub const KEPT: usize = 2;

/// A snapshot as `nexora_getSnapshots` describes it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotInfoJson {
    pub height: u64,
    /// Hash of the snapshot's block: the value to check against a trusted
    /// source and pass as `--trusted-block height:hash`.
    pub block_hash: String,
    pub size: u64,
    pub chunk_size: u64,
    pub chunks: u64,
    /// Hash of the encoded bytes, to detect a corrupted transfer.
    pub digest: String,
}

impl From<&EncodedSnapshot> for SnapshotInfoJson {
    fn from(s: &EncodedSnapshot) -> Self {
        SnapshotInfoJson {
            height: s.height,
            block_hash: format!("0x{}", s.block_hash.to_hex()),
            size: s.bytes.len() as u64,
            chunk_size: crate::snapshot::CHUNK_SIZE as u64,
            chunks: s.chunk_count() as u64,
            digest: format!("0x{}", s.digest.to_hex()),
        }
    }
}

/// The snapshots a node serves.
#[derive(Debug, Clone, Default)]
pub struct SnapshotCache(Arc<Mutex<VecDeque<EncodedSnapshot>>>);

impl SnapshotCache {
    pub fn new() -> Self {
        Self::default()
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, VecDeque<EncodedSnapshot>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn insert(&self, snapshot: EncodedSnapshot) {
        let mut inner = self.inner();
        inner.retain(|s| s.height != snapshot.height);
        inner.push_back(snapshot);
        while inner.len() > KEPT {
            inner.pop_front();
        }
    }

    pub fn list(&self) -> Vec<SnapshotInfoJson> {
        self.inner().iter().map(SnapshotInfoJson::from).collect()
    }

    pub fn get(&self, height: u64) -> Option<EncodedSnapshot> {
        self.inner().iter().find(|s| s.height == height).cloned()
    }

    fn latest_height(&self) -> Option<u64> {
        self.inner().back().map(|s| s.height)
    }
}

/// Snapshot the chain every `interval` blocks, forever. The first snapshot
/// is taken as soon as the tip is committed, so a node serves one right
/// after it starts.
pub async fn run_snapshotter<S>(chain: SharedChain<S>, cache: SnapshotCache, interval: u64)
where
    S: Storage + Send + 'static,
{
    let interval = interval.max(1);
    let mut ticker = tokio::time::interval(Duration::from_millis(500));
    loop {
        ticker.tick().await;
        let snapshot = {
            let chain = chain.lock().unwrap_or_else(|e| e.into_inner());
            let height = chain.height();
            let due = match cache.latest_height() {
                None => true,
                Some(last) => height >= last + interval,
            };
            // Only a committed tip: that is what operators can check.
            if height == 0 || !due || chain.finalized_height() < height {
                continue;
            }
            chain.snapshot()
        };
        match tokio::task::spawn_blocking(move || EncodedSnapshot::new(&snapshot)).await {
            Ok(encoded) => {
                log::info!(
                    "snapshot at height {} ({} bytes)",
                    encoded.height,
                    encoded.bytes.len()
                );
                cache.insert(encoded);
            }
            Err(e) => log::error!("snapshot encoding failed: {e}"),
        }
    }
}

/// Download the snapshot at `height` from `client` and verify it against
/// `trusted`, the hash of the block at that height.
pub async fn fetch(
    client: &RpcClient,
    chain_id: &str,
    height: u64,
    trusted: Hash,
) -> Result<Snapshot, String> {
    let bytes = fetch_bytes(client, chain_id, height, trusted).await?;
    let snapshot = Snapshot::decode(&bytes)?;
    snapshot.verify(chain_id, trusted)?;
    Ok(snapshot)
}

/// Download the snapshot at `height` from `client`, undecoded, for
/// [`crate::chain::Blockchain::restore_encoded`]. The transfer is checked
/// against the peer's digest, and the snapshot's block against `trusted`;
/// the accounts are checked as the restore reads them.
pub async fn fetch_bytes(
    client: &RpcClient,
    chain_id: &str,
    height: u64,
    trusted: Hash,
) -> Result<Vec<u8>, String> {
    let offered = client.snapshots().await?;
    let Some(info) = offered.iter().find(|s| s.height == height) else {
        let heights: Vec<String> = offered.iter().map(|s| s.height.to_string()).collect();
        return Err(format!(
            "the peer has no snapshot at height {height} (it offers: {}); \
             look up the hash of one of those blocks from a source you trust",
            if heights.is_empty() {
                "none".to_string()
            } else {
                heights.join(", ")
            }
        ));
    };
    if info.size > MAX_SNAPSHOT_BYTES {
        return Err(format!("snapshot is too large ({} bytes)", info.size));
    }
    let digest = super::format::parse_hash(&info.digest)?;

    let mut bytes = Vec::with_capacity(info.size as usize);
    for index in 0..info.chunks {
        let chunk = client.snapshot_chunk(height, index).await?;
        bytes.extend_from_slice(&chunk);
        if bytes.len() as u64 > info.size {
            return Err("snapshot is longer than advertised".to_string());
        }
        if index % 16 == 15 || index + 1 == info.chunks {
            log::info!("snapshot download: {}/{} chunks", index + 1, info.chunks);
        }
    }
    if bytes.len() as u64 != info.size || Hash::compute(&bytes) != digest {
        return Err("snapshot transfer is corrupted (digest mismatch)".to_string());
    }
    let block = &SnapshotStream::open(&bytes, chain_id, trusted)?.block;
    if block.header.height != height {
        return Err("snapshot is not at the requested height".to_string());
    }
    Ok(bytes)
}

/// Parse `height:0xhash`.
pub fn parse_checkpoint(s: &str) -> Result<(u64, Hash), String> {
    let (height, hash) = s
        .split_once(':')
        .ok_or_else(|| "expected height:hash".to_string())?;
    let height = height
        .trim()
        .parse()
        .map_err(|e| format!("bad checkpoint height: {e}"))?;
    Ok((height, super::format::parse_hash(hash.trim())?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_checkpoint() {
        let hash = Hash::compute(b"x");
        let (h, parsed) = parse_checkpoint(&format!("42:0x{}", hash.to_hex())).unwrap();
        assert_eq!((h, parsed), (42, hash));
        assert!(parse_checkpoint("42").is_err());
        assert!(parse_checkpoint("x:0x00").is_err());
    }
}
