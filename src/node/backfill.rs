//! History backfill: fetch the blocks below a snapshot-restored node's
//! earliest one, so its transaction lookups and address history reach
//! back past the snapshot.
//!
//! A restored node holds genesis and the blocks from the snapshot on. The
//! backfiller asks a peer's RPC (`nexora_getRawBlocks`) for the blocks just
//! below the earliest one held, newest first, and the chain checks them
//! before storing them ([`crate::chain::Blockchain::backfill`]): each must
//! hash to the parent hash of the block above it, so trust runs down from
//! the trusted snapshot block, and bodies and receipts are checked against
//! the headers. The peer need not be trusted. Consensus never waits on
//! this; it runs beside it, in batches, until it reaches genesis (or the
//! pruning floor, under `--prune-blocks`).

use super::client::RpcClient;
use super::metrics::Metrics;
use super::SharedChain;
use crate::execution::TransactionReceipt;
use crate::storage::Storage;
use crate::types::block::Block;
use bincode::Options;
use std::sync::Arc;
use std::time::Duration;

/// Most blocks asked for, or served, in one request.
pub const MAX_BLOCKS_PER_REQUEST: u64 = 64;

/// Most encoded bytes served in one response: 8 MiB as hex, under the RPC
/// server's 10 MiB response limit.
pub const MAX_RESPONSE_BYTES: usize = 4 << 20;

/// Wait after a failed request or a bad batch before trying again.
const RETRY: Duration = Duration::from_secs(15);

/// Blocks stored between progress lines in the log.
const LOG_EVERY: u64 = 10_000;

fn codec(limit: u64) -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(limit)
        .reject_trailing_bytes()
}

/// A block and its receipts, as `nexora_getRawBlocks` serves them.
pub fn encode_block(block: &Block, receipts: &[TransactionReceipt]) -> Vec<u8> {
    codec(u64::MAX)
        .serialize(&(block, receipts))
        .expect("blocks serialize")
}

/// Decode untrusted bytes from [`encode_block`]. Never reads past `bytes`.
pub fn decode_block(bytes: &[u8]) -> Result<(Block, Vec<TransactionReceipt>), String> {
    codec(bytes.len() as u64)
        .deserialize(bytes)
        .map_err(|e| format!("block does not decode: {e}"))
}

/// Fill in the history below the earliest block held from `client`, then
/// return. `keep` is `--prune-blocks` (0: keep every block).
pub async fn run_backfiller<S>(
    chain: SharedChain<S>,
    client: RpcClient,
    keep: u64,
    metrics: Arc<Metrics>,
) where
    S: Storage + Send + 'static,
{
    let lock = || chain.lock().unwrap_or_else(|e| e.into_inner());
    let mut total = 0u64;
    let mut announced = false;
    loop {
        let gap = lock().history_gap(keep, MAX_BLOCKS_PER_REQUEST);
        let (from, to) = match gap {
            Ok(Some(gap)) => gap,
            Ok(None) => {
                if announced {
                    log::info!("history backfill complete: {total} blocks fetched");
                }
                return;
            }
            Err(err) => {
                log::error!("history backfill: {err}");
                tokio::time::sleep(RETRY).await;
                continue;
            }
        };
        if !announced {
            log::info!("history backfill: fetching the blocks below {}", to + 1);
            announced = true;
        }
        let fetched = match client.raw_blocks(from, to).await {
            Ok(fetched) => fetched,
            Err(err) => {
                log::warn!("history backfill: {err}; retrying");
                tokio::time::sleep(RETRY).await;
                continue;
            }
        };
        if fetched.last().map(|(block, _)| block.header.height) != Some(to) {
            log::warn!(
                "history backfill stopped: the peer does not hold block {to} (pruned, or \
                 restored from a later snapshot); history before block {} stays unavailable \
                 until --backfill-from names an archive node",
                to + 1
            );
            return;
        }
        let stored = lock().backfill(fetched);
        match stored {
            Ok(count) => {
                let before = total;
                total += count as u64;
                metrics.blocks_backfilled(count as u64);
                if before / LOG_EVERY != total / LOG_EVERY {
                    log::info!("history backfill: {total} blocks fetched, now below {from}");
                }
                // Let consensus have the lock first.
                tokio::task::yield_now().await;
            }
            Err(err) => {
                log::warn!("history backfill: the peer sent a bad batch ({err}); retrying");
                tokio::time::sleep(RETRY).await;
            }
        }
    }
}
