//! Protocol versions and scheduled upgrades.
//!
//! A chain starts at its genesis `config.version` and moves to a higher
//! version at the heights listed in `config.upgrades`. Every block header
//! carries the version in force at its height, and consensus rules that
//! changed check [`Feature::active`] rather than assuming the newest
//! rules, so a node replays old blocks exactly as they were made.
//!
//! The schedule is part of the genesis file's `config` but not of any hash,
//! so a coordinator can add an upgrade to a running chain: publish the new
//! genesis file, and nodes restarted with it adopt the schedule
//! ([`adopt_schedule`]). A node whose release does not implement a version
//! stops at the height it activates ([`check_supported`]) instead of
//! following the chain under rules it does not know, which would fork it.
//!
//! | Version | Changes |
//! |---|---|
//! | 1 | Launch rules. |
//! | 2 | The producer's `commit_inclusion_bps` share is paid in proportion to the stake its commit includes. |
//! | 3 | Staked anchors: anchors bond NXR (`BondAnchor`, `UnbondAnchor`), reports need `anchor_min_bond`, and an anchor proven to have signed two reports for one epoch (`ReportAnchor`) loses its bond and is retired. |
//! | 4 | Anchor governance: validators propose adding or removing anchors (`ProposeAnchorChange`) and vote (`VoteAnchorChange`); a proposal more than ⅔ of the eligible stake approves is applied at an epoch boundary. |
//! | 5 | A false activity proof stays provable for one epoch after the epoch it lies about: the scorer keeps the previous epoch's score root. |

use crate::config::ChainConfig;
use serde::{Deserialize, Serialize};

/// The highest protocol version this release implements.
pub const CURRENT: u32 = 5;

/// A version that activates at a height: the block at `height` is the
/// first made under it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolUpgrade {
    pub version: u32,
    pub height: u64,
}

/// Rules that changed after version 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Feature {
    /// Part of the producer's reward depends on the precommits it includes.
    CommitInclusionReward,
    /// Anchors bond NXR and are slashed for equivocating reports.
    StakedAnchors,
    /// Validators add and remove anchors by stake-weighted vote.
    AnchorGovernance,
    /// Activity-proof evidence may concern the epoch before the current one.
    PreviousEpochActivityEvidence,
}

impl Feature {
    /// The version that introduced this rule.
    pub fn since(self) -> u32 {
        match self {
            Feature::CommitInclusionReward => 2,
            Feature::StakedAnchors => 3,
            Feature::AnchorGovernance => 4,
            Feature::PreviousEpochActivityEvidence => 5,
        }
    }

    /// Whether this rule applies at `height`.
    pub fn active(self, config: &ChainConfig, height: u64) -> bool {
        version_at(config, height) >= self.since()
    }
}

/// The version in force for the block at `height`.
pub fn version_at(config: &ChainConfig, height: u64) -> u32 {
    config
        .upgrades
        .iter()
        .filter(|u| u.height <= height)
        .map(|u| u.version)
        .max()
        .unwrap_or(config.version)
        .max(config.version)
}

/// The first upgrade after `height`, if one is scheduled.
pub fn next_upgrade(config: &ChainConfig, height: u64) -> Option<ProtocolUpgrade> {
    config
        .upgrades
        .iter()
        .filter(|u| u.height > height)
        .min_by_key(|u| u.height)
        .copied()
}

/// Check that the genesis version is one this release implements and the
/// schedule moves strictly forward. Upgrades this release does not
/// implement are allowed: the node stops when one activates.
pub fn check_schedule(config: &ChainConfig) -> Result<(), String> {
    if config.version == 0 {
        return Err("protocol version must be at least 1".to_string());
    }
    if config.version > CURRENT {
        return Err(format!(
            "the chain starts at protocol v{}, but this release implements up to v{CURRENT}: upgrade nexora",
            config.version
        ));
    }
    let mut version = config.version;
    let mut height = 0;
    for upgrade in &config.upgrades {
        if upgrade.height <= height {
            return Err(format!(
                "upgrade to v{} at height {} must come after height {height} (heights rise, and genesis cannot be upgraded)",
                upgrade.version, upgrade.height
            ));
        }
        if upgrade.version <= version {
            return Err(format!(
                "upgrade at height {} goes to v{}, but v{version} is already in force",
                upgrade.height, upgrade.version
            ));
        }
        version = upgrade.version;
        height = upgrade.height;
    }
    Ok(())
}

/// Whether this release can make or check the block at `height`.
pub fn check_supported(config: &ChainConfig, height: u64) -> Result<(), String> {
    let version = version_at(config, height);
    if version > CURRENT {
        return Err(format!(
            "protocol v{version} is in force from height {height}, and this release implements up to v{CURRENT}: upgrade nexora to follow the chain"
        ));
    }
    Ok(())
}

/// The schedule `current` should follow after being offered `offered` (from
/// a newer genesis file) on a chain at height `tip`. Upgrades at or below
/// the tip are history: the offer must keep them exactly, and may not add
/// any there. Returns `None` when the schedules are the same.
pub fn adopt_schedule(
    current: &ChainConfig,
    offered: &[ProtocolUpgrade],
    tip: u64,
) -> Result<Option<Vec<ProtocolUpgrade>>, String> {
    if current.upgrades == offered {
        return Ok(None);
    }
    let past = |list: &[ProtocolUpgrade]| -> Vec<ProtocolUpgrade> {
        list.iter().filter(|u| u.height <= tip).copied().collect()
    };
    if past(&current.upgrades) != past(offered) {
        return Err(format!(
            "the new genesis file changes upgrades at or below height {tip}, which this chain has already passed"
        ));
    }
    let mut candidate = current.clone();
    candidate.upgrades = offered.to_vec();
    check_schedule(&candidate)?;
    Ok(Some(offered.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(version: u32, upgrades: &[(u32, u64)]) -> ChainConfig {
        ChainConfig {
            version,
            upgrades: upgrades
                .iter()
                .map(|&(version, height)| ProtocolUpgrade { version, height })
                .collect(),
            ..ChainConfig::dev()
        }
    }

    #[test]
    fn versions_follow_the_schedule() {
        let c = config(1, &[(2, 100), (3, 200)]);
        assert_eq!(version_at(&c, 0), 1);
        assert_eq!(version_at(&c, 99), 1);
        assert_eq!(version_at(&c, 100), 2);
        assert_eq!(version_at(&c, 250), 3);
        assert_eq!(next_upgrade(&c, 99).unwrap().height, 100);
        assert_eq!(next_upgrade(&c, 100).unwrap().version, 3);
        assert!(next_upgrade(&c, 200).is_none());

        assert!(!Feature::CommitInclusionReward.active(&c, 99));
        assert!(Feature::CommitInclusionReward.active(&c, 100));
        assert!(Feature::CommitInclusionReward.active(&config(2, &[]), 1));
    }

    #[test]
    fn a_schedule_must_move_forward() {
        assert!(check_schedule(&config(1, &[(2, 100), (3, 200)])).is_ok());
        assert!(check_schedule(&config(1, &[(2, 0)])).is_err(), "at genesis");
        assert!(
            check_schedule(&config(2, &[(2, 100)])).is_err(),
            "same version"
        );
        assert!(check_schedule(&config(1, &[(3, 200), (2, 300)])).is_err());
        assert!(check_schedule(&config(1, &[(2, 200), (3, 200)])).is_err());
        assert!(check_schedule(&config(CURRENT + 1, &[])).is_err());
        assert!(check_schedule(&config(0, &[])).is_err());
        // A version this release lacks may be scheduled; it stops there.
        let ahead = config(1, &[(CURRENT + 1, 50)]);
        assert!(check_schedule(&ahead).is_ok());
        assert!(check_supported(&ahead, 49).is_ok());
        let err = check_supported(&ahead, 50).unwrap_err();
        assert!(err.contains("upgrade nexora"), "{err}");
    }

    #[test]
    fn a_new_schedule_cannot_rewrite_history() {
        let c = config(1, &[(2, 100)]);
        let up = |v, h| ProtocolUpgrade {
            version: v,
            height: h,
        };
        assert_eq!(adopt_schedule(&c, &[up(2, 100)], 150), Ok(None));
        // Adding a future upgrade is fine.
        assert_eq!(
            adopt_schedule(&c, &[up(2, 100), up(3, 300)], 150),
            Ok(Some(vec![up(2, 100), up(3, 300)]))
        );
        // Moving one not yet reached is fine; moving one already passed is not.
        assert!(adopt_schedule(&c, &[up(2, 120)], 90).unwrap().is_some());
        assert!(adopt_schedule(&c, &[up(2, 120)], 110).is_err());
        assert!(
            adopt_schedule(&c, &[], 150).is_err(),
            "dropping a passed upgrade"
        );
        assert!(adopt_schedule(&c, &[up(2, 100), up(3, 140)], 150).is_err());
        // The offer must itself be a valid schedule.
        assert!(adopt_schedule(&c, &[up(2, 100), up(2, 300)], 150).is_err());
    }
}
