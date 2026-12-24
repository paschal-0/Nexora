//! `genesis.json`: the file that defines a chain.
//!
//! ```json
//! {
//!   "config": { "chain_id": "nexora-devnet-1", "slot_duration_ms": 3000, ... },
//!   "genesis_time_ms": 1767225600000,
//!   "accounts": [
//!     { "address": "0x…", "balance": "1000000000000000" }
//!   ],
//!   "validators": [
//!     {
//!       "public_key": "0x…", "vrf_public_key": "0x…", "operator": "0x…",
//!       "cluster": "africa", "stake": "1000000000000",
//!       "attest_endpoint": "41.0.0.7:9944"
//!     }
//!   ],
//!   "anchors": [
//!     { "public_key": "0x…", "cluster": "africa", "name": "lagos-1" }
//!   ]
//! }
//! ```
//!
//! A validator's `public_key` is its consensus key and `vrf_public_key` its
//! slot-VRF key (both held by the node). `operator` is the account that
//! owns the stake and receives rewards; it defaults to the consensus key's
//! address, but production validators should name a separate cold account.
//! `attest_endpoint` is where the node answers region-attestation challenges;
//! `anchors` lists the region anchors (optional: without any, no cluster is
//! attested).
//!
//! Balances and stakes are strings in base units (1 NXR = 10^9), because
//! u128 values do not survive JSON number parsing in most clients.

use super::format::{
    hex0x, parse_address, parse_base_units, parse_public_key, parse_vrf_public_key,
};
use crate::config::ChainConfig;
use crate::crypto::Address;
use crate::genesis::GenesisConfig;
use crate::genesis::GenesisValidator;
use crate::types::validator::ValidatorInfo;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GenesisAccountEntry {
    pub address: String,
    pub balance: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GenesisValidatorEntry {
    pub public_key: String,
    pub vrf_public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    pub cluster: String,
    pub stake: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attest_endpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GenesisAnchorEntry {
    pub public_key: String,
    pub cluster: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisFile {
    pub config: ChainConfig,
    pub genesis_time_ms: u64,
    pub accounts: Vec<GenesisAccountEntry>,
    pub validators: Vec<GenesisValidatorEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anchors: Vec<GenesisAnchorEntry>,
}

impl GenesisFile {
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read genesis file {}: {e}", path.display()))?;
        serde_json::from_str(&text)
            .map_err(|e| format!("invalid genesis file {}: {e}", path.display()))
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let json = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(path, json + "\n")
            .map_err(|e| format!("cannot write genesis file {}: {e}", path.display()))
    }

    /// Build a file from in-memory genesis values.
    pub fn from_parts(config: ChainConfig, genesis: &GenesisConfig) -> Self {
        GenesisFile {
            config,
            genesis_time_ms: genesis.timestamp,
            accounts: genesis
                .accounts
                .iter()
                .map(|a| GenesisAccountEntry {
                    address: a.address.to_hex(),
                    balance: a.balance.to_string(),
                })
                .collect(),
            validators: genesis
                .validators
                .iter()
                .map(|v| GenesisValidatorEntry {
                    public_key: hex0x(v.public_key.to_bytes()),
                    vrf_public_key: hex0x(v.vrf_public_key.to_bytes()),
                    operator: Some(v.operator.to_hex()),
                    cluster: v.cluster_id.name().to_lowercase(),
                    stake: v.stake.to_string(),
                    attest_endpoint: v.attest_endpoint.clone(),
                })
                .collect(),
            anchors: genesis
                .anchors
                .iter()
                .map(|a| GenesisAnchorEntry {
                    public_key: hex0x(a.public_key.to_bytes()),
                    cluster: a.cluster_id.name().to_lowercase(),
                    name: a.name.clone(),
                })
                .collect(),
        }
    }

    /// Validate and convert into the values `Blockchain::bootstrap` takes.
    pub fn into_parts(self) -> Result<(ChainConfig, GenesisConfig), String> {
        if self.config.chain_id.trim().is_empty() {
            return Err("genesis: chain_id is empty".to_string());
        }
        if self.validators.is_empty() {
            return Err("genesis: at least one validator is required".to_string());
        }

        let mut genesis = GenesisConfig::new(self.config.chain_id.clone(), self.genesis_time_ms);

        let mut seen_accounts = HashSet::new();
        for (i, entry) in self.accounts.iter().enumerate() {
            let address = parse_address(&entry.address)
                .map_err(|e| format!("genesis: accounts[{i}]: {e}"))?;
            if !seen_accounts.insert(address) {
                return Err(format!("genesis: accounts[{i}]: duplicate address"));
            }
            let balance = parse_base_units(&entry.balance)
                .map_err(|e| format!("genesis: accounts[{i}]: {e}"))?;
            genesis = genesis.with_account(address, balance);
        }

        let mut seen_keys = HashSet::new();
        for (i, entry) in self.validators.iter().enumerate() {
            let context = |e: String| format!("genesis: validators[{i}]: {e}");
            let public_key = parse_public_key(&entry.public_key).map_err(context)?;
            if !seen_keys.insert(public_key.to_bytes()) {
                return Err(context("duplicate public key".to_string()));
            }
            let vrf_public_key = parse_vrf_public_key(&entry.vrf_public_key).map_err(context)?;
            let operator = match &entry.operator {
                Some(operator) => parse_address(operator).map_err(context)?,
                None => Address::from_public_key(&public_key),
            };
            let cluster = entry.cluster.parse().map_err(context)?;
            let stake = parse_base_units(&entry.stake).map_err(context)?;
            if stake < ValidatorInfo::MIN_STAKE {
                return Err(context(format!(
                    "stake {stake} is below the minimum {}",
                    ValidatorInfo::MIN_STAKE
                )));
            }
            genesis = genesis.with_validator(GenesisValidator {
                public_key,
                vrf_public_key,
                operator,
                cluster_id: cluster,
                stake,
                attest_endpoint: entry.attest_endpoint.clone(),
            });
        }

        let mut seen_anchors = HashSet::new();
        for (i, entry) in self.anchors.iter().enumerate() {
            let context = |e: String| format!("genesis: anchors[{i}]: {e}");
            let public_key = parse_public_key(&entry.public_key).map_err(context)?;
            if !seen_anchors.insert(public_key.to_bytes()) {
                return Err(context("duplicate public key".to_string()));
            }
            let cluster = entry.cluster.parse().map_err(context)?;
            genesis = genesis.with_anchor(public_key, cluster, entry.name.clone());
        }

        Ok((self.config, genesis))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{Address, PrivateKey};
    use crate::types::cluster::ClusterId;

    fn sample() -> GenesisFile {
        let validator = PrivateKey::from_bytes(&[3; 32]);
        let account = Address::from_public_key(&PrivateKey::from_bytes(&[4; 32]).public_key());
        let config = ChainConfig::dev();
        let genesis = GenesisConfig::new(config.chain_id.clone(), 1_000)
            .with_account(account, 5_000)
            .with_validator_key(&validator, ClusterId::ASIA, ValidatorInfo::MIN_STAKE);
        GenesisFile::from_parts(config, &genesis)
    }

    #[test]
    fn test_roundtrip_through_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("genesis.json");
        sample().save(&path).unwrap();

        let (config, genesis) = GenesisFile::load(&path).unwrap().into_parts().unwrap();
        assert_eq!(config.chain_id, "nexora-dev");
        assert_eq!(genesis.timestamp, 1_000);
        assert_eq!(genesis.accounts[0].balance, 5_000);
        assert_eq!(genesis.validators[0].cluster_id, ClusterId::ASIA);
        assert_eq!(genesis.validators[0].stake, ValidatorInfo::MIN_STAKE);
    }

    #[test]
    fn test_operator_roundtrips_and_defaults_to_consensus_address() {
        let validator = PrivateKey::from_bytes(&[3; 32]);
        let (_, genesis) = sample().into_parts().unwrap();
        assert_eq!(
            genesis.validators[0].operator,
            Address::from_public_key(&validator.public_key())
        );
        assert_eq!(
            genesis.validators[0].vrf_public_key,
            validator.vrf_key().public_key()
        );

        let operator = Address::from_public_key(&PrivateKey::from_bytes(&[5; 32]).public_key());
        let mut file = sample();
        file.validators[0].operator = Some(operator.to_hex());
        let (_, genesis) = file.into_parts().unwrap();
        assert_eq!(genesis.validators[0].operator, operator);

        let mut file = sample();
        file.validators[0].operator = None;
        let json = serde_json::to_string(&file).unwrap();
        assert!(!json.contains("operator"));
        let (_, genesis) = serde_json::from_str::<GenesisFile>(&json)
            .unwrap()
            .into_parts()
            .unwrap();
        assert_eq!(
            genesis.validators[0].operator,
            Address::from_public_key(&validator.public_key())
        );
    }

    #[test]
    fn test_anchors_and_endpoints_roundtrip() {
        let validator = PrivateKey::from_bytes(&[3; 32]);
        let anchor = PrivateKey::from_bytes(&[6; 32]);
        let config = ChainConfig::dev();
        let genesis = GenesisConfig::new(config.chain_id.clone(), 1_000)
            .with_validator_key(&validator, ClusterId::AFRICA, ValidatorInfo::MIN_STAKE)
            .with_endpoint("41.0.0.7:9944")
            .with_anchor(anchor.public_key(), ClusterId::AFRICA, "lagos-1");
        let file = GenesisFile::from_parts(config, &genesis);
        let json = serde_json::to_string(&file).unwrap();
        assert!(json.contains(r#""attest_endpoint":"41.0.0.7:9944""#));
        assert!(json.contains(r#""name":"lagos-1""#));
        let (_, back) = serde_json::from_str::<GenesisFile>(&json)
            .unwrap()
            .into_parts()
            .unwrap();
        assert_eq!(back.anchors, genesis.anchors);
        assert_eq!(
            back.validators[0].attest_endpoint.as_deref(),
            Some("41.0.0.7:9944")
        );

        // Files without anchors still load, and leave the field out.
        let plain = serde_json::to_string(&sample()).unwrap();
        assert!(!plain.contains("anchors"));

        let mut dup = file.clone();
        dup.anchors.push(dup.anchors[0].clone());
        assert!(dup.into_parts().unwrap_err().contains("anchors[1]"));
    }

    #[test]
    fn test_human_readable_fields() {
        let json = serde_json::to_string(&sample()).unwrap();
        assert!(json.contains(r#""cluster":"asia""#));
        assert!(json.contains(r#""balance":"5000""#));
        assert!(json.contains(r#""address":"0x"#));
    }

    #[test]
    fn test_rejects_bad_entries() {
        let mut no_validators = sample();
        no_validators.validators.clear();
        assert!(no_validators
            .into_parts()
            .unwrap_err()
            .contains("validator"));

        let mut low_stake = sample();
        low_stake.validators[0].stake = "1".to_string();
        assert!(low_stake.into_parts().unwrap_err().contains("minimum"));

        let mut bad_cluster = sample();
        bad_cluster.validators[0].cluster = "atlantis".to_string();
        assert!(bad_cluster
            .into_parts()
            .unwrap_err()
            .contains("validators[0]"));

        let mut bad_vrf = sample();
        bad_vrf.validators[0].vrf_public_key = "0x1234".to_string();
        assert!(bad_vrf.into_parts().unwrap_err().contains("VRF"));

        let mut duplicate = sample();
        duplicate.accounts.push(duplicate.accounts[0].clone());
        assert!(duplicate.into_parts().unwrap_err().contains("duplicate"));
    }
}
