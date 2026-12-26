//! Block pruning (`--prune-blocks`): keep only the most recent blocks.
//!
//! A node needs the state, the validator set and the tip to take part in
//! consensus, and none of them live in old blocks. Old blocks serve peers
//! that sync from far behind and RPC lookups of history. A pruned node
//! answers neither for the heights it dropped: peers joining from scratch
//! restore a snapshot instead (`--snapshot-from`), and explorers point at an
//! archive node (one without `--prune-blocks`).

use super::metrics::Metrics;
use super::SharedChain;
use crate::storage::Storage;
use std::sync::Arc;
use std::time::Duration;

/// The fewest blocks a pruning node may keep. Peers that were offline a
/// little while catch up from recent blocks, so a node should keep at least
/// several hours of them; operators are advised far more (see
/// `docs/OPERATOR.md`).
pub const MIN_KEEP_BLOCKS: u64 = 1_000;

/// Blocks deleted per pass, so the chain lock is never held for long.
const BATCH: usize = 500;
/// Pause between passes once caught up.
const IDLE: Duration = Duration::from_secs(5);

/// Whether keeping `keep` blocks is allowed alongside snapshots every
/// `snapshot_interval` blocks (0: none). A node restored from our latest
/// snapshot syncs the blocks after it from us, so they must still be there.
pub fn check_keep(keep: u64, snapshot_interval: u64) -> Result<(), String> {
    if keep < MIN_KEEP_BLOCKS {
        return Err(format!(
            "--prune-blocks must keep at least {MIN_KEEP_BLOCKS} blocks (0 keeps every block)"
        ));
    }
    if snapshot_interval > 0 && keep < 2 * snapshot_interval {
        return Err(format!(
            "--prune-blocks {keep} must be at least twice --snapshot-interval ({snapshot_interval}), \
             so peers restoring our latest snapshot can sync the blocks after it"
        ));
    }
    Ok(())
}

/// Delete blocks older than the last `keep` finalized ones, forever.
pub async fn run_pruner<S>(chain: SharedChain<S>, keep: u64, metrics: Arc<Metrics>)
where
    S: Storage + Send + 'static,
{
    let mut announced = false;
    loop {
        let result = {
            let mut chain = chain.lock().unwrap_or_else(|e| e.into_inner());
            chain.prune(keep, BATCH)
        };
        match result {
            Ok(0) => tokio::time::sleep(IDLE).await,
            Ok(pruned) => {
                metrics.blocks_pruned(pruned as u64);
                if !announced {
                    log::info!("pruning blocks older than the last {keep}");
                    announced = true;
                }
                if pruned < BATCH {
                    tokio::time::sleep(IDLE).await;
                } else {
                    // More to do: let consensus have the lock first.
                    tokio::task::yield_now().await;
                }
            }
            Err(err) => {
                log::error!("pruning failed: {err}");
                tokio::time::sleep(IDLE * 12).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keep_must_cover_the_floor_and_two_snapshots() {
        assert!(check_keep(MIN_KEEP_BLOCKS - 1, 0).is_err());
        assert!(check_keep(MIN_KEEP_BLOCKS, 0).is_ok());
        assert!(check_keep(1_500, 1_000).is_err());
        assert!(check_keep(2_000, 1_000).is_ok());
    }
}
