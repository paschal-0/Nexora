//! Genesis transactions: how external validators join a chain at genesis.
//!
//! Each prospective validator runs `nexora validator gentx` on their own
//! machine. It writes a small JSON file with the validator's public keys,
//! cluster, operator account and a **proof of possession**: the consensus key's
//! signature over the same message on-chain registration uses
//! ([`crate::staking::pop_message`]). No private key leaves the machine.
//!
//! The coordinator collects the files and merges them with
//! `nexora genesis add-gentx`, which checks every proof, the chain id, and
//! duplicates. `nexora genesis check` then summarizes the result: supply,
//! validators per cluster, operators running more than one validator.

use super::format::{
    hex0x, parse_address, parse_base_units, parse_public_key, parse_vrf_public_key,
};
use super::genesis_file::{GenesisFile, GenesisValidatorEntry};
use crate::crypto::{Address, PrivateKey, Signature};
use crate::staking::{check_endpoint, pop_message};
use crate::types::cluster::ClusterId;
use crate::types::validator::ValidatorInfo;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A validator's application to be in the genesis set.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Gentx {
    pub chain_id: String,
    /// Display name, e.g. the operator's organization.
    pub name: String,
    pub public_key: String,
    pub vrf_public_key: String,
    pub operator: String,
    pub cluster: String,
    /// Stake in base units.
    pub stake: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attest_endpoint: Option<String>,
    /// Where the node (or its sentry) takes p2p connections, with peer id:
    /// collected into the network's peer list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p2p_address: Option<String>,
    pub proof_of_possession: String,
}

impl Gentx {
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        key: &PrivateKey,
        chain_id: &str,
        name: &str,
        operator: Address,
        cluster: ClusterId,
        stake: u128,
        attest_endpoint: Option<String>,
        p2p_address: Option<String>,
    ) -> Result<Self, String> {
        if let Some(endpoint) = &attest_endpoint {
            check_endpoint(endpoint)?;
        }
        if stake < ValidatorInfo::MIN_STAKE {
            return Err(format!(
                "stake is below the minimum of {} NXR",
                ValidatorInfo::MIN_STAKE / 1_000_000_000
            ));
        }
        let vrf_key = key.vrf_key().public_key();
        let pop = key.sign(&pop_message(chain_id, &operator, &vrf_key, cluster));
        Ok(Gentx {
            chain_id: chain_id.to_string(),
            name: name.to_string(),
            public_key: hex0x(key.public_key().to_bytes()),
            vrf_public_key: hex0x(vrf_key.to_bytes()),
            operator: operator.to_hex(),
            cluster: cluster.name().to_lowercase(),
            stake: stake.to_string(),
            attest_endpoint,
            p2p_address,
            proof_of_possession: hex0x(pop.to_bytes()),
        })
    }

    /// Check the application for `chain_id` and turn it into a genesis entry.
    pub fn verify(&self, chain_id: &str) -> Result<GenesisValidatorEntry, String> {
        let context = |e: String| format!("gentx '{}': {e}", self.name);
        if self.chain_id != chain_id {
            return Err(context(format!(
                "made for chain '{}', not '{chain_id}'",
                self.chain_id
            )));
        }
        if self.name.trim().is_empty() || self.name.len() > 64 {
            return Err(context("name must be 1 to 64 characters".into()));
        }
        let public_key = parse_public_key(&self.public_key).map_err(context)?;
        let vrf_key = parse_vrf_public_key(&self.vrf_public_key).map_err(context)?;
        let operator = parse_address(&self.operator).map_err(context)?;
        let cluster: ClusterId = self.cluster.parse().map_err(context)?;
        let stake = parse_base_units(&self.stake).map_err(context)?;
        if stake < ValidatorInfo::MIN_STAKE {
            return Err(context("stake is below the minimum".into()));
        }
        if let Some(endpoint) = &self.attest_endpoint {
            check_endpoint(endpoint).map_err(context)?;
        }
        if let Some(addr) = &self.p2p_address {
            let parsed: libp2p::Multiaddr = addr
                .parse()
                .map_err(|e| context(format!("bad p2p address: {e}")))?;
            if !parsed
                .iter()
                .any(|p| matches!(p, libp2p::multiaddr::Protocol::P2p(_)))
            {
                return Err(context("p2p address must end in /p2p/<peer id>".into()));
            }
        }
        let pop_bytes =
            super::format::parse_hex_bytes(&self.proof_of_possession).map_err(context)?;
        let pop: [u8; 64] = pop_bytes
            .try_into()
            .map_err(|_| context("proof of possession must be 64 bytes".into()))?;
        let message = pop_message(chain_id, &operator, &vrf_key, cluster);
        if !public_key.verify(&message, &Signature::from_bytes(&pop)) {
            return Err(context("proof of possession does not verify".into()));
        }
        Ok(GenesisValidatorEntry {
            public_key: self.public_key.clone(),
            vrf_public_key: self.vrf_public_key.clone(),
            operator: Some(operator.to_hex()),
            cluster: cluster.name().to_lowercase(),
            stake: stake.to_string(),
            attest_endpoint: self.attest_endpoint.clone(),
        })
    }
}

/// Add verified gentxs to `genesis`. All or nothing: one bad file adds none.
pub fn add_gentxs(genesis: &mut GenesisFile, gentxs: &[Gentx]) -> Result<(), String> {
    let mut entries = Vec::new();
    for gentx in gentxs {
        let entry = gentx.verify(&genesis.config.chain_id)?;
        let duplicate = genesis
            .validators
            .iter()
            .chain(entries.iter())
            .any(|v: &GenesisValidatorEntry| v.public_key.eq_ignore_ascii_case(&entry.public_key));
        if duplicate {
            return Err(format!(
                "gentx '{}': validator key is already in genesis",
                gentx.name
            ));
        }
        entries.push(entry);
    }
    genesis.validators.extend(entries);
    Ok(())
}

/// A human-readable summary of a genesis file, with warnings.
pub fn summarize(genesis: &GenesisFile) -> Result<String, String> {
    let (config, parts) = genesis.clone().into_parts()?;
    crate::economics::check(&config)?;
    crate::protocol::check_schedule(&config)?;
    let mut out = String::new();
    let nxr = |base: u128| format!("{} NXR", super::format::format_nxr(base));
    let supply: u128 = parts.accounts.iter().map(|a| a.balance).sum();
    let staked: u128 = parts.validators.iter().map(|v| v.stake).sum();
    out += &format!("chain id        {}\n", config.chain_id);
    out += &format!("genesis time    {} ms\n", parts.timestamp);
    out += &format!("slot            {} ms\n", config.slot_duration_ms);
    out += &format!("protocol        v{}\n", config.version);
    for upgrade in &config.upgrades {
        out += &format!(
            "  upgrade       v{} at height {}\n",
            upgrade.version, upgrade.height
        );
    }
    out += &format!(
        "accounts        {} holding {}\n",
        parts.accounts.len(),
        nxr(supply)
    );
    out += &format!(
        "validators      {} staking {}\n",
        parts.validators.len(),
        nxr(staked)
    );
    out += &format!("anchors         {}\n", parts.anchors.len());
    if config.anchor_min_bond > 0 {
        out += &format!(
            "  bond needed   {} per anchor from protocol v3\n",
            nxr(config.anchor_min_bond)
        );
    }
    out += &format!(
        "block reward    {} (halving every {} blocks)\n",
        nxr(config.block_reward),
        config.halving_interval_blocks
    );

    let mut per_cluster: BTreeMap<String, usize> = BTreeMap::new();
    let mut per_operator: BTreeMap<Address, usize> = BTreeMap::new();
    for v in &parts.validators {
        *per_cluster
            .entry(v.cluster_id.name().to_string())
            .or_default() += 1;
        *per_operator.entry(v.operator).or_default() += 1;
    }
    out += "\nvalidators per cluster\n";
    for (cluster, n) in &per_cluster {
        out += &format!("  {cluster:<10} {n}\n");
    }

    let mut warnings = Vec::new();
    for (cluster, n) in &per_cluster {
        if (*n as u32) < config.min_validators_per_cluster {
            warnings.push(format!(
                "{cluster} has {n} validator(s), fewer than min_validators_per_cluster ({})",
                config.min_validators_per_cluster
            ));
        }
    }
    for (operator, n) in &per_operator {
        if *n > 1 {
            warnings.push(format!("operator {operator} runs {n} validators"));
        }
    }
    let anchored: std::collections::HashSet<_> =
        parts.anchors.iter().map(|a| a.cluster_id).collect();
    for v in &parts.validators {
        if anchored.contains(&v.cluster_id) && v.attest_endpoint.is_none() {
            warnings.push(format!(
                "validator {} in attested cluster {} has no attest endpoint",
                Address::from_public_key(&v.public_key),
                v.cluster_id.name()
            ));
        }
    }
    let bonds_from_genesis =
        config.anchor_min_bond > 0 && crate::protocol::Feature::StakedAnchors.active(&config, 1);
    if bonds_from_genesis && !parts.anchors.is_empty() {
        warnings.push(format!(
            "anchors need {} bonded before their reports count, and start with none: \
             attested clusters give no verdicts until enough anchors bond \
             (nexora anchors bond)",
            nxr(config.anchor_min_bond)
        ));
    }
    if !warnings.is_empty() {
        out += "\nwarnings\n";
        for w in warnings {
            out += &format!("  - {w}\n");
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ChainConfig;
    use crate::genesis::GenesisConfig;

    fn empty_genesis() -> GenesisFile {
        let config = ChainConfig {
            chain_id: "nexora-testnet-9".into(),
            ..ChainConfig::default()
        };
        let mut file = GenesisFile::from_parts(config, &GenesisConfig::new("nexora-testnet-9", 1));
        file.validators.clear();
        file
    }

    fn gentx(seed: u8, name: &str) -> Gentx {
        Gentx::create(
            &PrivateKey::from_bytes(&[seed; 32]),
            "nexora-testnet-9",
            name,
            Address([seed; 20]),
            ClusterId::EUROPE,
            ValidatorInfo::MIN_STAKE,
            Some("10.0.0.1:9944".into()),
            Some(
                "/ip4/10.0.0.1/tcp/30333/p2p/12D3KooWBEwKQLsjipRCYGewK1cPV8sY2syDDCMvD3WgxbCQVNXe"
                    .into(),
            ),
        )
        .unwrap()
    }

    #[test]
    fn gentxs_merge_into_a_bootable_genesis() {
        let mut genesis = empty_genesis();
        add_gentxs(&mut genesis, &[gentx(1, "a"), gentx(2, "b")]).unwrap();
        assert_eq!(genesis.validators.len(), 2);
        let (config, parts) = genesis.clone().into_parts().unwrap();
        crate::chain::Blockchain::new(config, parts).unwrap();
        let summary = summarize(&genesis).unwrap();
        assert!(summary.contains("validators      2"), "{summary}");
        assert!(summary.contains("Europe"), "{summary}");

        // The same key twice, in one batch or across batches, is refused.
        assert!(add_gentxs(&mut genesis, &[gentx(1, "again")]).is_err());
        let mut fresh = empty_genesis();
        assert!(add_gentxs(&mut fresh, &[gentx(3, "c"), gentx(3, "c2")]).is_err());
        assert!(fresh.validators.is_empty(), "all or nothing");
    }

    #[test]
    fn tampered_or_foreign_gentxs_are_refused() {
        let genesis = empty_genesis();
        let mut other_chain = gentx(1, "a");
        other_chain.chain_id = "elsewhere".into();
        assert!(other_chain.verify(&genesis.config.chain_id).is_err());

        // Changing what the proof covers breaks it.
        let mut moved = gentx(1, "a");
        moved.cluster = "asia".into();
        let err = moved.verify(&genesis.config.chain_id).unwrap_err();
        assert!(err.contains("proof of possession"), "{err}");
        let mut stolen = gentx(1, "a");
        stolen.operator = Address([9; 20]).to_hex();
        assert!(stolen.verify(&genesis.config.chain_id).is_err());

        let mut bad_peer = gentx(1, "a");
        bad_peer.p2p_address = Some("/ip4/10.0.0.1/tcp/30333".into());
        assert!(bad_peer.verify(&genesis.config.chain_id).is_err());
    }
}
