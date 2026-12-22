//! `nexora testnet`: a ready-to-run multi-validator network on one machine.
//!
//! Writes a shared genesis and, per validator, a data directory holding its
//! validator key and network identity, plus a script that starts it with
//! every other node as a peer. The keys are freshly random.

use super::network::load_or_create_identity;
use super::GenesisFile;
use crate::config::ChainConfig;
use crate::crypto::{Address, PrivateKey};
use crate::genesis::GenesisConfig;
use crate::types::account::Account;
use crate::types::cluster::ClusterId;
use crate::types::validator::ValidatorInfo;
use std::path::{Path, PathBuf};

/// NXR pre-funded to the testnet faucet.
pub const TESTNET_FAUCET_NXR: u64 = 1_000_000;

pub struct TestnetNode {
    pub dir: PathBuf,
    pub p2p_addr: String,
    pub rpc_addr: String,
    pub peer_id: String,
    pub address: Address,
    pub cluster: ClusterId,
}

pub struct Testnet {
    pub genesis: PathBuf,
    pub faucet_key: PathBuf,
    pub nodes: Vec<TestnetNode>,
}

impl Testnet {
    /// Command-line arguments that start node `i`.
    pub fn node_args(&self, i: usize) -> Vec<String> {
        let node = &self.nodes[i];
        let mut args = vec![
            "--genesis".into(),
            self.genesis.display().to_string(),
            "--data-dir".into(),
            node.dir.display().to_string(),
            "--validator-key".into(),
            node.dir.join("validator.key").display().to_string(),
            "--p2p-listen".into(),
            node.p2p_addr.clone(),
            "--rpc-addr".into(),
            node.rpc_addr.clone(),
        ];
        for (j, peer) in self.nodes.iter().enumerate() {
            if j != i {
                args.push("--peer".into());
                args.push(format!("{}/p2p/{}", peer.p2p_addr, peer.peer_id));
            }
        }
        args
    }
}

fn write_new(path: &Path, contents: &str) -> Result<(), String> {
    if path.exists() {
        return Err(format!(
            "{} already exists; refusing to overwrite",
            path.display()
        ));
    }
    std::fs::write(path, contents).map_err(|e| format!("{}: {e}", path.display()))
}

/// Create a `validators`-node testnet in `out`. Validators are spread
/// round-robin over the four clusters, each with the minimum stake.
pub fn generate(
    out: &Path,
    validators: usize,
    p2p_base_port: u16,
    rpc_base_port: u16,
    genesis_time_ms: u64,
) -> Result<Testnet, String> {
    if !(1..=64).contains(&validators) {
        return Err("a local testnet needs between 1 and 64 validators".into());
    }
    std::fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    let clusters = [
        ClusterId::AFRICA,
        ClusterId::EUROPE,
        ClusterId::ASIA,
        ClusterId::AMERICAS,
    ];

    let mut config = ChainConfig::dev();
    config.chain_id = "nexora-local-testnet".into();
    config.slot_duration_ms = 1_000;

    let faucet = PrivateKey::generate();
    let faucet_key = out.join("faucet.key");
    write_new(&faucet_key, &(hex::encode(faucet.to_bytes()) + "\n"))?;
    let mut genesis = GenesisConfig::new(config.chain_id.clone(), genesis_time_ms).with_account(
        Address::from_public_key(&faucet.public_key()),
        Account::nxr_to_base(TESTNET_FAUCET_NXR),
    );

    let mut nodes = Vec::new();
    for i in 0..validators {
        let dir = out.join(format!("node{i}"));
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let key = PrivateKey::generate();
        write_new(
            &dir.join("validator.key"),
            &(hex::encode(key.to_bytes()) + "\n"),
        )?;
        let identity = load_or_create_identity(&dir.join("node.key"))?;
        let cluster = clusters[i % clusters.len()];
        genesis = genesis.with_validator(key.public_key(), cluster, ValidatorInfo::MIN_STAKE);
        let port = |base: u16| {
            base.checked_add(i as u16)
                .ok_or_else(|| "port range overflows".to_string())
        };
        nodes.push(TestnetNode {
            dir,
            p2p_addr: format!("/ip4/127.0.0.1/tcp/{}", port(p2p_base_port)?),
            rpc_addr: format!("127.0.0.1:{}", port(rpc_base_port)?),
            peer_id: identity.public().to_peer_id().to_string(),
            address: Address::from_public_key(&key.public_key()),
            cluster,
        });
    }

    let genesis_path = out.join("genesis.json");
    if genesis_path.exists() {
        return Err(format!(
            "{} already exists; refusing to overwrite",
            genesis_path.display()
        ));
    }
    GenesisFile::from_parts(config, &genesis).save(&genesis_path)?;
    Ok(Testnet {
        genesis: genesis_path,
        faucet_key,
        nodes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_a_bootable_testnet() {
        let dir = tempfile::tempdir().unwrap();
        let net = generate(dir.path(), 4, 40000, 41000, 1_000).unwrap();
        assert_eq!(net.nodes.len(), 4);
        let (config, genesis) = GenesisFile::load(&net.genesis)
            .unwrap()
            .into_parts()
            .unwrap();
        assert_eq!(config.chain_id, "nexora-local-testnet");
        assert_eq!(genesis.validators.len(), 4);

        let args = net.node_args(2);
        assert_eq!(args.iter().filter(|a| *a == "--peer").count(), 3);
        assert!(args.contains(&format!(
            "/ip4/127.0.0.1/tcp/40001/p2p/{}",
            net.nodes[1].peer_id
        )));
        assert!(!args.iter().any(|a| a.contains(&net.nodes[2].peer_id)));

        // Never overwrites keys.
        assert!(generate(dir.path(), 4, 40000, 41000, 1_000).is_err());
    }
}
