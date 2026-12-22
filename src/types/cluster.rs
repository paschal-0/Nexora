//! Regional cluster definitions for PoRA.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Unique identifier for a regional cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ClusterId(pub u8);

impl ClusterId {
    pub const AFRICA: ClusterId = ClusterId(0);
    pub const EUROPE: ClusterId = ClusterId(1);
    pub const ASIA: ClusterId = ClusterId(2);
    pub const AMERICAS: ClusterId = ClusterId(3);

    /// The default set of regional clusters.
    pub fn default_clusters() -> Vec<ClusterId> {
        vec![Self::AFRICA, Self::EUROPE, Self::ASIA, Self::AMERICAS]
    }

    /// Human-readable name for the cluster.
    pub fn name(&self) -> &'static str {
        match self.0 {
            0 => "Africa",
            1 => "Europe",
            2 => "Asia",
            3 => "Americas",
            _ => "Unknown",
        }
    }
}

impl std::str::FromStr for ClusterId {
    type Err = String;

    /// Parse a cluster name ("africa", case-insensitive) or numeric id ("0").
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Ok(id) = s.parse::<u8>() {
            return Ok(ClusterId(id));
        }
        Self::default_clusters()
            .into_iter()
            .find(|c| c.name().eq_ignore_ascii_case(s))
            .ok_or_else(|| {
                format!(
                    "unknown cluster '{s}' (expected africa, europe, asia, americas or a number)"
                )
            })
    }
}

impl fmt::Display for ClusterId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.name())
    }
}

/// Represents a regional validator cluster with its configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegionCluster {
    /// The unique identifier for this cluster.
    pub id: ClusterId,

    /// Human-readable name.
    pub name: String,

    /// Minimum number of validators for this cluster to be active.
    pub min_validators: u32,

    /// Maximum percentage of total validators this cluster can hold.
    ///
    /// Stored as basis points. `4_000` means 40%.
    pub max_validator_share_bps: u32,
}

impl RegionCluster {
    /// Create the default set of regional clusters.
    pub fn defaults() -> Vec<Self> {
        vec![
            RegionCluster {
                id: ClusterId::AFRICA,
                name: "Africa".into(),
                min_validators: 4,
                max_validator_share_bps: 4_000,
            },
            RegionCluster {
                id: ClusterId::EUROPE,
                name: "Europe".into(),
                min_validators: 4,
                max_validator_share_bps: 4_000,
            },
            RegionCluster {
                id: ClusterId::ASIA,
                name: "Asia".into(),
                min_validators: 4,
                max_validator_share_bps: 4_000,
            },
            RegionCluster {
                id: ClusterId::AMERICAS,
                name: "Americas".into(),
                min_validators: 4,
                max_validator_share_bps: 4_000,
            },
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cluster_ids() {
        assert_eq!(ClusterId::AFRICA.name(), "Africa");
        assert_eq!(ClusterId::EUROPE.name(), "Europe");
        assert_eq!(ClusterId::ASIA.name(), "Asia");
        assert_eq!(ClusterId::AMERICAS.name(), "Americas");
    }

    #[test]
    fn test_default_clusters() {
        let clusters = RegionCluster::defaults();
        assert_eq!(clusters.len(), 4);
        assert_eq!(clusters[0].id, ClusterId::AFRICA);
        assert_eq!(clusters[3].id, ClusterId::AMERICAS);
    }

    #[test]
    fn test_cluster_id_equality() {
        assert_eq!(ClusterId(0), ClusterId::AFRICA);
        assert_ne!(ClusterId::AFRICA, ClusterId::EUROPE);
    }
}
