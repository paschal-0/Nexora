//! Fees, burn and issuance.
//!
//! **Base fee (EIP-1559 style).** Every block carries a `base_fee` per unit
//! of gas, derived from its parent alone: it rises by up to 1/8 when the
//! parent used more than the gas target (half of the block's capacity) and
//! falls by up to 1/8 when it used less, never below `min_base_fee`. A
//! transaction's `gas_price` is its fee cap: it must be at least the base fee
//! to be included, the base-fee part of what it pays is **burned**, and the
//! rest (`gas_price - base_fee` per gas) is the producer's tip.
//!
//! **Issuance.** The block reward starts at `block_reward` and halves every
//! `halving_interval_blocks` (about four years of 3-second blocks by
//! default), so total issuance is bounded by
//! `2 × block_reward × halving_interval_blocks` (≈ 841M NXR with the
//! defaults). Each reward is split: `producer_reward_bps` to the producer's
//! operator, `cluster_reward_bps` shared by the other eligible validators of
//! its cluster, and the remainder burned. Of the producer's share,
//! `commit_inclusion_bps` is paid only in proportion to the voting power
//! whose precommits the block includes (see [`producer_reward`]).

use crate::config::ChainConfig;

/// Gas a plain transfer uses.
pub const TRANSFER_GAS: u64 = 21_000;

/// The base fee moves by at most `1 / BASE_FEE_CHANGE_DENOMINATOR` per block.
pub const BASE_FEE_CHANGE_DENOMINATOR: u64 = 8;

/// Gas a block may use: room for `max_txs_per_block` transfers.
pub fn gas_limit(config: &ChainConfig) -> u64 {
    (config.max_txs_per_block as u64).saturating_mul(TRANSFER_GAS)
}

/// The gas a block should use for the base fee to stay put: half its limit.
pub fn gas_target(config: &ChainConfig) -> u64 {
    (gas_limit(config) / 2).max(1)
}

/// The base fee of a block whose parent had `parent_base_fee` and used
/// `parent_gas_used`.
pub fn next_base_fee(config: &ChainConfig, parent_base_fee: u64, parent_gas_used: u64) -> u64 {
    let target = gas_target(config);
    let base = u128::from(parent_base_fee);
    let next = if parent_gas_used > target {
        let excess = u128::from(parent_gas_used - target);
        let delta =
            (base * excess / u128::from(target) / u128::from(BASE_FEE_CHANGE_DENOMINATOR)).max(1);
        base.saturating_add(delta)
    } else {
        let shortfall = u128::from(target - parent_gas_used);
        base - base * shortfall / u128::from(target) / u128::from(BASE_FEE_CHANGE_DENOMINATOR)
    };
    u64::try_from(next)
        .unwrap_or(u64::MAX)
        .max(config.min_base_fee)
}

/// The reward minted for the block at `height` (genesis mints nothing).
pub fn block_reward(config: &ChainConfig, height: u64) -> u128 {
    if height == 0 {
        return 0;
    }
    let halvings = match config.halving_interval_blocks {
        0 => 0,
        interval => (height - 1) / interval,
    };
    if halvings >= 128 {
        0
    } else {
        config.block_reward >> halvings
    }
}

/// Upper bound on everything [`block_reward`] will ever mint.
pub fn max_issuance(config: &ChainConfig) -> Option<u128> {
    match config.halving_interval_blocks {
        0 => None,
        interval => Some(config.block_reward * 2 * u128::from(interval)),
    }
}

/// The producer's part of `reward_pool`. All of `producer_reward_bps` is
/// earned when the block's commit carries every voter's precommit; the
/// `commit_inclusion_bps` part of it shrinks in proportion to the voting
/// power left out. `commit_power` is `(included, total)`, or `None` for a
/// block that carries no commit (the first one), which earns it all.
pub fn producer_reward(
    config: &ChainConfig,
    reward_pool: u128,
    commit_power: Option<(u128, u128)>,
) -> u128 {
    let full = reward_pool * config.producer_reward_bps / 10_000;
    let bonus = reward_pool * config.commit_inclusion_bps / 10_000;
    let earned_bonus = match commit_power {
        None => bonus,
        Some((_, 0)) => 0,
        Some((included, total)) => bonus * included.min(total) / total,
    };
    full - bonus + earned_bonus
}

/// Check the economic parameters of a config.
pub fn check(config: &ChainConfig) -> Result<(), String> {
    if config.producer_reward_bps + config.cluster_reward_bps > 10_000 {
        return Err("producer_reward_bps + cluster_reward_bps exceeds 10000".to_string());
    }
    if config.commit_inclusion_bps > config.producer_reward_bps {
        return Err("commit_inclusion_bps exceeds producer_reward_bps".to_string());
    }
    if config.min_base_fee == 0 {
        return Err("min_base_fee must be at least 1".to_string());
    }
    if config.max_txs_per_block == 0 {
        return Err("max_txs_per_block must be at least 1".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> ChainConfig {
        ChainConfig::default()
    }

    #[test]
    fn leaving_precommits_out_costs_the_producer_its_inclusion_part() {
        let c = config();
        let pool = 10_000_000_000u128;
        let full = pool * c.producer_reward_bps / 10_000;
        let bonus = pool * c.commit_inclusion_bps / 10_000;
        assert_eq!(producer_reward(&c, pool, None), full);
        assert_eq!(producer_reward(&c, pool, Some((4, 4))), full);
        assert_eq!(producer_reward(&c, pool, Some((3, 4))), full - bonus / 4);
        assert_eq!(producer_reward(&c, pool, Some((0, 0))), full - bonus);

        let mut bad = config();
        bad.commit_inclusion_bps = bad.producer_reward_bps + 1;
        assert!(check(&bad).is_err());
    }

    #[test]
    fn base_fee_tracks_demand_within_an_eighth() {
        let c = config();
        let target = gas_target(&c);
        assert_eq!(next_base_fee(&c, 1_000, target), 1_000);
        assert_eq!(next_base_fee(&c, 1_000, 2 * target), 1_125);
        assert_eq!(next_base_fee(&c, 1_000, 0), 875);
        assert_eq!(next_base_fee(&c, 1_000, target + target / 2), 1_062);
        // Never below the floor, always able to rise from it.
        assert_eq!(next_base_fee(&c, 1, 0), c.min_base_fee);
        assert_eq!(next_base_fee(&c, 1, 2 * target), 2);
        assert_eq!(next_base_fee(&c, u64::MAX, 2 * target), u64::MAX);
    }

    #[test]
    fn rewards_halve_and_issuance_is_bounded() {
        let mut c = config();
        c.halving_interval_blocks = 10;
        assert_eq!(block_reward(&c, 0), 0);
        assert_eq!(block_reward(&c, 1), c.block_reward);
        assert_eq!(block_reward(&c, 10), c.block_reward);
        assert_eq!(block_reward(&c, 11), c.block_reward / 2);
        assert_eq!(block_reward(&c, 21), c.block_reward / 4);
        assert_eq!(block_reward(&c, 10 * 200), 0);
        let minted: u128 = (1..=10 * 200).map(|h| block_reward(&c, h)).sum();
        assert!(minted <= max_issuance(&c).unwrap());

        c.halving_interval_blocks = 0;
        assert_eq!(block_reward(&c, u64::MAX), c.block_reward);
        assert_eq!(max_issuance(&c), None);
    }

    #[test]
    fn default_issuance_cap() {
        let c = config();
        let cap = max_issuance(&c).unwrap();
        assert_eq!(cap / 1_000_000_000, 840_960_000, "≈ 841M NXR");
        check(&c).unwrap();
    }
}
