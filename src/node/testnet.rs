//! `nexora testnet`: generate a multi-validator network.
//!
//! Two layouts:
//!
//! - **Local** — every node on this machine, on consecutive ports, with a
//!   1-second slot. For trying things out.
//! - **Hosts** — one node per machine, read from a hosts file (one line per
//!   node: `name address cluster [role]`). This is the cross-region devnet
//!   (ROADMAP §P4): every node listens on the same ports, uses the production
//!   3-second slot, and gets a `nexora.env` for the systemd unit in `deploy/`.
//!
//! **Sentries.** A sentry (`sentry:<validator>` in a hosts file, or
//! `--sentries` locally) is a keyless relaying node in front of one
//! validator. A validator with sentries peers only with them
//! (`--reserved-only`); sentries and unprotected validators mesh with each
//! other.
//!
//! Either way the output holds a shared genesis and, per validator, a
//! directory with its validator key, operator key (the cold account that owns
//! the stake; move it off the host) and network identity. Keys are freshly
//! random, and nothing is ever overwritten.

use super::network::load_or_create_identity;
use super::GenesisFile;
use crate::config::ChainConfig;
use crate::crypto::{Address, PrivateKey};
use crate::genesis::GenesisConfig;
use crate::types::account::Account;
use crate::types::cluster::ClusterId;
use crate::types::validator::ValidatorInfo;
use std::collections::HashSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// NXR pre-funded to the testnet faucet.
pub const TESTNET_FAUCET_NXR: u64 = 1_000_000;

/// Ports every node uses in the hosts layout.
pub const P2P_PORT: u16 = 30333;
pub const RPC_PORT: u16 = 8545;
pub const METRICS_PORT: u16 = 9615;
/// UDP port validators answer attestation challenges on (hosts layout).
pub const ATTEST_PORT: u16 = 9944;
/// Locally, node `i` answers attestation challenges on its p2p port + this.
const LOCAL_ATTEST_OFFSET: u16 = 1_000;
/// NXR pre-funded to each anchor's account, for the reports it publishes.
pub const ANCHOR_FUNDS_NXR: u64 = 1_000;

/// Where `deploy/fleet.sh` installs things on each host.
pub const REMOTE_GENESIS: &str = "/etc/nexora/genesis.json";
pub const REMOTE_VALIDATOR_KEY: &str = "/etc/nexora/validator.key";
pub const REMOTE_DATA_DIR: &str = "/var/lib/nexora";
pub const REMOTE_ANCHOR_KEY: &str = "/etc/nexora/anchor.key";

/// One machine in a hosts file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    pub name: String,
    /// IPv4 address or DNS name other nodes reach this one at.
    pub address: String,
    pub cluster: ClusterId,
    /// A region anchor rather than a validator.
    pub anchor: bool,
    /// A sentry in front of the named validator, rather than a validator.
    pub sentry_for: Option<String>,
}

/// Parse a hosts file: `name address cluster [role]` per line, whitespace
/// separated; blank lines and `#` comments are ignored. The role is
/// `anchor` for a region anchor of the cluster, `sentry:<validator>` for a
/// sentry in front of that validator; without one the host is a validator.
pub fn parse_hosts(text: &str) -> Result<Vec<Host>, String> {
    let mut hosts = Vec::new();
    let mut names = HashSet::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (name, address, cluster, anchor, sentry_for) = match fields[..] {
            [name, address, cluster] => (name, address, cluster, false, None),
            [name, address, cluster, "anchor"] => (name, address, cluster, true, None),
            [name, address, cluster, role] if role.starts_with("sentry:") => {
                let validator = role["sentry:".len()..].to_string();
                (name, address, cluster, false, Some(validator))
            }
            _ => {
                return Err(format!(
                    "hosts line {}: expected `name address cluster [anchor|sentry:<validator>]`, got `{line}`",
                    i + 1
                ))
            }
        };
        if !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(format!(
                "hosts line {}: name `{name}` may only use letters, digits, - and _",
                i + 1
            ));
        }
        if !address
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        {
            return Err(format!(
                "hosts line {}: address `{address}` must be an IPv4 address or DNS name",
                i + 1
            ));
        }
        if !names.insert(name.to_string()) {
            return Err(format!("hosts line {}: duplicate name `{name}`", i + 1));
        }
        let cluster = cluster
            .parse::<ClusterId>()
            .map_err(|e| format!("hosts line {}: {e}", i + 1))?;
        hosts.push(Host {
            name: name.to_string(),
            address: address.to_string(),
            cluster,
            anchor,
            sentry_for,
        });
    }
    if !hosts.iter().any(Host::is_validator) {
        return Err("the hosts file lists no validators".into());
    }
    for host in &hosts {
        if let Some(validator) = &host.sentry_for {
            if !hosts
                .iter()
                .any(|h| h.is_validator() && &h.name == validator)
            {
                return Err(format!(
                    "{} is a sentry for `{validator}`, which is not a validator in the file",
                    host.name
                ));
            }
        }
    }
    Ok(hosts)
}

impl Host {
    pub fn is_validator(&self) -> bool {
        !self.anchor && self.sentry_for.is_none()
    }
}

pub enum Layout {
    /// `validators` nodes on this machine; node `i` uses each base port + i.
    Local {
        validators: usize,
        p2p_base_port: u16,
        rpc_base_port: u16,
        metrics_base_port: u16,
        /// Region anchors per validator cluster (they measure loopback, so
        /// every claim passes: a demo of the plumbing, not of geography).
        anchors_per_cluster: usize,
        /// Put one sentry in front of every validator.
        sentries: bool,
    },
    /// One node per host (anchors included).
    Hosts(Vec<Host>),
}

pub struct TestnetNode {
    pub name: String,
    pub dir: PathBuf,
    /// Where the node listens for peers.
    pub p2p_listen: String,
    /// Where other nodes reach it.
    pub p2p_addr: String,
    pub rpc_addr: String,
    pub metrics_addr: String,
    pub peer_id: String,
    pub address: Address,
    pub cluster: ClusterId,
    /// The machine it runs on (`127.0.0.1` locally).
    pub host: String,
    /// UDP address it answers attestation challenges on (validators only).
    pub attest_listen: String,
    /// For a sentry: the validator it stands in front of.
    pub sentry_for: Option<String>,
}

impl TestnetNode {
    pub fn is_sentry(&self) -> bool {
        self.sentry_for.is_some()
    }
}

pub struct TestnetAnchor {
    pub name: String,
    pub dir: PathBuf,
    pub cluster: ClusterId,
    pub address: Address,
    pub host: String,
    /// The node RPC it follows.
    pub rpc: String,
}

pub struct Testnet {
    pub out: PathBuf,
    pub genesis: PathBuf,
    pub faucet_key: PathBuf,
    pub nodes: Vec<TestnetNode>,
    pub anchors: Vec<TestnetAnchor>,
    pub remote: bool,
}

impl Testnet {
    /// Command-line arguments that start node `i`: with paths on this
    /// machine (local layout) or on the host (hosts layout).
    pub fn node_args(&self, i: usize) -> Vec<String> {
        let node = &self.nodes[i];
        let (genesis, data_dir, key) = if self.remote {
            (
                REMOTE_GENESIS.to_string(),
                REMOTE_DATA_DIR.to_string(),
                REMOTE_VALIDATOR_KEY.to_string(),
            )
        } else {
            (
                self.genesis.display().to_string(),
                node.dir.display().to_string(),
                node.dir.join("validator.key").display().to_string(),
            )
        };
        let mut args = vec!["--genesis".into(), genesis, "--data-dir".into(), data_dir];
        if node.is_sentry() {
            args.push("--sentry".into());
        } else {
            args.extend(["--validator-key".into(), key]);
        }
        args.extend([
            "--node-name".into(),
            node.name.clone(),
            "--p2p-listen".into(),
            node.p2p_listen.clone(),
            "--rpc-addr".into(),
            node.rpc_addr.clone(),
            "--metrics-addr".into(),
            node.metrics_addr.clone(),
        ]);
        if !node.is_sentry() {
            args.extend(["--attest-listen".into(), node.attest_listen.clone()]);
        }
        let shielded = self.has_sentries(&node.name);
        if shielded {
            args.push("--reserved-only".into());
        }
        for (j, peer) in self.nodes.iter().enumerate() {
            let connect = if j == i {
                false
            } else if shielded {
                // A shielded validator talks to its own sentries only.
                peer.sentry_for.as_ref() == Some(&node.name)
            } else {
                // Everyone else meshes, but reaches a shielded validator only
                // as its sentry.
                !self.has_sentries(&peer.name) || node.sentry_for.as_ref() == Some(&peer.name)
            };
            if connect {
                args.push("--peer".into());
                args.push(format!("{}/p2p/{}", peer.p2p_addr, peer.peer_id));
            }
        }
        args
    }

    /// Whether the validator `name` stands behind sentries.
    pub fn has_sentries(&self, name: &str) -> bool {
        self.nodes
            .iter()
            .any(|n| n.sentry_for.as_deref() == Some(name))
    }

    /// Arguments of `nexora anchor` for anchor `i`.
    pub fn anchor_args(&self, i: usize) -> Vec<String> {
        let anchor = &self.anchors[i];
        let key = if self.remote {
            REMOTE_ANCHOR_KEY.to_string()
        } else {
            anchor.dir.join("anchor.key").display().to_string()
        };
        let mut args = vec![
            "--key".into(),
            key,
            "--rpc".into(),
            format!("http://{}", anchor.rpc),
        ];
        // Remote anchors keep it in the unit's state directory.
        if !self.remote {
            args.push("--state".into());
            args.push(anchor.dir.join("anchor-reports.json").display().to_string());
        }
        args
    }

    /// Tab-separated `name host cluster peer_id address role`, one host per
    /// line, for scripts. Anchors have no peer id (`-`); their address is
    /// the anchor key's. Sentries hold no key, so no address (`-`).
    pub fn inventory(&self) -> String {
        let mut out = String::from("# name\thost\tcluster\tpeer_id\taddress\trole\n");
        for node in &self.nodes {
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}\t{}",
                node.name,
                node.host,
                super::metrics::cluster_label(node.cluster),
                node.peer_id,
                if node.is_sentry() {
                    "-".to_string()
                } else {
                    node.address.to_string()
                },
                if node.is_sentry() {
                    "sentry"
                } else {
                    "validator"
                }
            );
        }
        for anchor in &self.anchors {
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t-\t{}\tanchor",
                anchor.name,
                anchor.host,
                super::metrics::cluster_label(anchor.cluster),
                anchor.address
            );
        }
        out
    }

    /// Prometheus `file_sd` targets: every node's metrics endpoint, labelled
    /// with its name and cluster.
    pub fn prometheus_targets(&self) -> String {
        let targets: Vec<serde_json::Value> = self
            .nodes
            .iter()
            .map(|node| {
                let port = node.metrics_addr.rsplit(':').next().unwrap_or_default();
                serde_json::json!({
                    "targets": [format!("{}:{port}", node.host)],
                    "labels": {
                        "node": node.name,
                        "cluster": super::metrics::cluster_label(node.cluster),
                    }
                })
            })
            .collect();
        serde_json::to_string_pretty(&targets).unwrap_or_default() + "\n"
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

/// A libp2p address for `host`: `/ip4/…` for an IPv4 address, else `/dns4/…`.
fn p2p_multiaddr(host: &str, port: u16) -> String {
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        format!("/ip4/{host}/tcp/{port}")
    } else {
        format!("/dns4/{host}/tcp/{port}")
    }
}

/// Create a testnet in `out`. `slot_ms` overrides the slot duration (local
/// default 1 s; hosts default 3 s, the production value).
pub fn generate(
    out: &Path,
    layout: Layout,
    chain_id: Option<&str>,
    slot_ms: Option<u64>,
    genesis_time_ms: u64,
) -> Result<Testnet, String> {
    let default_clusters = ClusterId::default_clusters();
    let (hosts, remote, mut config) = match layout {
        Layout::Local {
            validators,
            p2p_base_port,
            rpc_base_port,
            metrics_base_port,
            anchors_per_cluster,
            sentries,
        } => {
            if anchors_per_cluster > 16 {
                return Err("at most 16 anchors per cluster".into());
            }
            if !(1..=64).contains(&validators) {
                return Err("a local testnet needs between 1 and 64 validators".into());
            }
            let port = |base: u16, i: usize| {
                base.checked_add(i as u16)
                    .ok_or_else(|| "port range overflows".to_string())
            };
            let mut hosts = Vec::new();
            for i in 0..validators {
                hosts.push((
                    Host {
                        name: format!("node{i}"),
                        address: "127.0.0.1".into(),
                        cluster: default_clusters[i % default_clusters.len()],
                        anchor: false,
                        sentry_for: None,
                    },
                    port(p2p_base_port, i)?,
                    port(rpc_base_port, i)?,
                    port(metrics_base_port, i)?,
                ));
            }
            if sentries {
                for i in 0..validators {
                    let j = validators + i;
                    hosts.push((
                        Host {
                            name: format!("sentry{i}"),
                            address: "127.0.0.1".into(),
                            cluster: default_clusters[i % default_clusters.len()],
                            anchor: false,
                            sentry_for: Some(format!("node{i}")),
                        },
                        port(p2p_base_port, j)?,
                        port(rpc_base_port, j)?,
                        port(metrics_base_port, j)?,
                    ));
                }
            }
            let mut clusters: Vec<ClusterId> = Vec::new();
            for (host, ..) in &hosts {
                if host.is_validator() && !clusters.contains(&host.cluster) {
                    clusters.push(host.cluster);
                }
            }
            for cluster in clusters {
                for a in 0..anchors_per_cluster {
                    let label = super::metrics::cluster_label(cluster);
                    hosts.push((
                        Host {
                            name: format!("anchor-{label}-{a}"),
                            address: "127.0.0.1".into(),
                            cluster,
                            anchor: true,
                            sentry_for: None,
                        },
                        0,
                        0,
                        0,
                    ));
                }
            }
            let mut config = ChainConfig::dev();
            config.chain_id = "nexora-local-testnet".into();
            config.slot_duration_ms = 1_000;
            (hosts, false, config)
        }
        Layout::Hosts(hosts) => {
            if hosts.len() > 128 {
                return Err("at most 128 hosts".into());
            }
            let hosts = hosts
                .into_iter()
                .map(|h| (h, P2P_PORT, RPC_PORT, METRICS_PORT))
                .collect();
            let config = ChainConfig {
                chain_id: "nexora-devnet-1".into(),
                ..ChainConfig::default()
            };
            (hosts, true, config)
        }
    };
    if let Some(id) = chain_id {
        config.chain_id = id.to_string();
    }
    if let Some(slot) = slot_ms {
        if slot < 100 {
            return Err("slot duration must be at least 100 ms".into());
        }
        config.slot_duration_ms = slot;
        config.finality_timeout_ms = slot * 3;
    }

    std::fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    let genesis_path = out.join("genesis.json");
    if genesis_path.exists() {
        return Err(format!(
            "{} already exists; refusing to overwrite",
            genesis_path.display()
        ));
    }

    let faucet = PrivateKey::generate();
    let faucet_key = out.join("faucet.key");
    write_new(&faucet_key, &(hex::encode(faucet.to_bytes()) + "\n"))?;
    let mut genesis = GenesisConfig::new(config.chain_id.clone(), genesis_time_ms).with_account(
        Address::from_public_key(&faucet.public_key()),
        Account::nxr_to_base(TESTNET_FAUCET_NXR),
    );

    // Anchors follow a node's RPC, in their own cluster if possible, and a
    // sentry's or unshielded validator's rather than a shielded validator's.
    let shielded = |name: &str| {
        hosts
            .iter()
            .any(|(h, ..)| h.sentry_for.as_deref() == Some(name))
    };
    let rpc_of = |cluster: ClusterId| {
        let open: Vec<_> = hosts
            .iter()
            .filter(|(h, ..)| !h.anchor && !shielded(&h.name))
            .collect();
        open.iter()
            .find(|(h, ..)| h.cluster == cluster)
            .or_else(|| open.first())
            .map(|(h, _, rpc, _)| format!("{}:{rpc}", h.address))
            .expect("at least one validator or sentry")
    };
    let mut nodes = Vec::new();
    let mut anchors = Vec::new();
    for (host, p2p_port, rpc_port, metrics_port) in hosts.iter().cloned() {
        let dir = out.join(&host.name);
        if host.anchor {
            std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            let key = PrivateKey::generate();
            write_new(
                &dir.join("anchor.key"),
                &(hex::encode(key.to_bytes()) + "\n"),
            )?;
            let address = Address::from_public_key(&key.public_key());
            genesis = genesis
                .with_account(address, Account::nxr_to_base(ANCHOR_FUNDS_NXR))
                .with_anchor(key.public_key(), host.cluster, host.name.clone());
            anchors.push(TestnetAnchor {
                name: host.name,
                dir,
                cluster: host.cluster,
                address,
                host: host.address,
                rpc: rpc_of(host.cluster),
            });
            continue;
        }
        let (p2p_listen, rpc_addr, metrics_addr) = if remote {
            (
                format!("/ip4/0.0.0.0/tcp/{p2p_port}"),
                format!("0.0.0.0:{rpc_port}"),
                format!("0.0.0.0:{metrics_port}"),
            )
        } else {
            (
                p2p_multiaddr(&host.address, p2p_port),
                format!("{}:{rpc_port}", host.address),
                format!("{}:{metrics_port}", host.address),
            )
        };
        if host.sentry_for.is_some() {
            std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            let node_key = dir.join("node.key");
            if node_key.exists() {
                return Err(format!(
                    "{} already exists; refusing to overwrite",
                    node_key.display()
                ));
            }
            let identity = load_or_create_identity(&node_key)?;
            nodes.push(TestnetNode {
                name: host.name,
                dir,
                p2p_listen,
                p2p_addr: p2p_multiaddr(&host.address, p2p_port),
                rpc_addr,
                metrics_addr,
                peer_id: identity.public().to_peer_id().to_string(),
                address: Address::ZERO,
                cluster: host.cluster,
                host: host.address,
                attest_listen: String::new(),
                sentry_for: host.sentry_for,
            });
            continue;
        }
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let key = PrivateKey::generate();
        write_new(
            &dir.join("validator.key"),
            &(hex::encode(key.to_bytes()) + "\n"),
        )?;
        let node_key = dir.join("node.key");
        if node_key.exists() {
            return Err(format!(
                "{} already exists; refusing to overwrite",
                node_key.display()
            ));
        }
        let identity = load_or_create_identity(&node_key)?;
        // The operator owns the stake and collects rewards; it stays off the
        // node (keep operator.key offline in a real deployment).
        let operator = PrivateKey::generate();
        write_new(
            &dir.join("operator.key"),
            &(hex::encode(operator.to_bytes()) + "\n"),
        )?;
        let (attest_listen, attest_endpoint) = if remote {
            (
                format!("0.0.0.0:{ATTEST_PORT}"),
                format!("{}:{ATTEST_PORT}", host.address),
            )
        } else {
            let port = p2p_port
                .checked_add(LOCAL_ATTEST_OFFSET)
                .ok_or_else(|| "attestation port overflows".to_string())?;
            let addr = format!("{}:{port}", host.address);
            (addr.clone(), addr)
        };
        genesis = genesis
            .with_validator_operated_by(
                &key,
                Address::from_public_key(&operator.public_key()),
                host.cluster,
                ValidatorInfo::MIN_STAKE,
            )
            .with_endpoint(attest_endpoint);
        nodes.push(TestnetNode {
            name: host.name,
            dir,
            p2p_listen,
            p2p_addr: p2p_multiaddr(&host.address, p2p_port),
            rpc_addr,
            metrics_addr,
            peer_id: identity.public().to_peer_id().to_string(),
            address: Address::from_public_key(&key.public_key()),
            cluster: host.cluster,
            host: host.address,
            attest_listen,
            sentry_for: None,
        });
    }

    GenesisFile::from_parts(config, &genesis).save(&genesis_path)?;
    let net = Testnet {
        out: out.to_path_buf(),
        genesis: genesis_path,
        faucet_key,
        nodes,
        anchors,
        remote,
    };
    write_new(&out.join("inventory.tsv"), &net.inventory())?;
    write_new(
        &out.join("prometheus-targets.json"),
        &net.prometheus_targets(),
    )?;
    if remote {
        for (i, node) in net.nodes.iter().enumerate() {
            // systemd splits an unquoted $NEXORA_ARGS on whitespace; no
            // argument contains any.
            let env = format!(
                "# Arguments for the nexora systemd unit on {}.\nNEXORA_ARGS={}\nRUST_LOG=info\n",
                node.name,
                net.node_args(i).join(" ")
            );
            write_new(&node.dir.join("nexora.env"), &env)?;
        }
        for (i, anchor) in net.anchors.iter().enumerate() {
            let env = format!(
                "# Arguments for the nexora-anchor systemd unit on {}.\nNEXORA_ANCHOR_ARGS={}\nRUST_LOG=info\n",
                anchor.name,
                net.anchor_args(i).join(" ")
            );
            write_new(&anchor.dir.join("anchor.env"), &env)?;
        }
    }
    Ok(net)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local(validators: usize) -> Layout {
        Layout::Local {
            validators,
            p2p_base_port: 40000,
            rpc_base_port: 41000,
            metrics_base_port: 42000,
            anchors_per_cluster: 0,
            sentries: false,
        }
    }

    #[test]
    fn generates_a_bootable_local_testnet() {
        let dir = tempfile::tempdir().unwrap();
        let net = generate(dir.path(), local(4), None, None, 1_000).unwrap();
        assert_eq!(net.nodes.len(), 4);
        let (config, genesis) = GenesisFile::load(&net.genesis)
            .unwrap()
            .into_parts()
            .unwrap();
        assert_eq!(config.chain_id, "nexora-local-testnet");
        assert_eq!(config.slot_duration_ms, 1_000);
        assert_eq!(genesis.validators.len(), 4);
        // Each validator is operated by its own cold key, not its node key.
        for (node, validator) in net.nodes.iter().zip(&genesis.validators) {
            let operator =
                crate::node::format::load_private_key(&node.dir.join("operator.key")).unwrap();
            assert_eq!(
                validator.operator,
                Address::from_public_key(&operator.public_key())
            );
            assert_ne!(
                validator.operator,
                Address::from_public_key(&validator.public_key)
            );
        }

        let args = net.node_args(2);
        assert_eq!(args.iter().filter(|a| *a == "--peer").count(), 3);
        assert!(args.contains(&format!(
            "/ip4/127.0.0.1/tcp/40001/p2p/{}",
            net.nodes[1].peer_id
        )));
        assert!(args.contains(&"127.0.0.1:42002".to_string()));
        assert!(args.contains(&"node2".to_string()));
        assert!(!args.iter().any(|a| a.contains(&net.nodes[2].peer_id)));
        assert!(dir.path().join("inventory.tsv").exists());

        assert!(args.contains(&"--attest-listen".to_string()));
        assert!(
            args.contains(&"127.0.0.1:41002".to_string()),
            "p2p port + 1000"
        );
        assert_eq!(
            genesis.validators[2].attest_endpoint.as_deref(),
            Some("127.0.0.1:41002")
        );
        assert!(genesis.anchors.is_empty());

        // Never overwrites keys.
        assert!(generate(dir.path(), local(4), None, None, 1_000).is_err());
    }

    #[test]
    fn local_testnet_with_sentries() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::Local {
            validators: 2,
            p2p_base_port: 40000,
            rpc_base_port: 41000,
            metrics_base_port: 42000,
            anchors_per_cluster: 1,
            sentries: true,
        };
        let net = generate(dir.path(), layout, None, None, 1_000).unwrap();
        assert_eq!(net.nodes.len(), 4);
        let (_, genesis) = GenesisFile::load(&net.genesis)
            .unwrap()
            .into_parts()
            .unwrap();
        assert_eq!(genesis.validators.len(), 2, "sentries are not validators");
        let peers = |args: &[String]| -> Vec<String> {
            args.windows(2)
                .filter(|w| w[0] == "--peer")
                .map(|w| w[1].clone())
                .collect()
        };
        let addr = |i: usize| format!("{}/p2p/{}", net.nodes[i].p2p_addr, net.nodes[i].peer_id);

        // node0 talks only to sentry0 (node 2).
        let v = net.node_args(0);
        assert!(v.contains(&"--reserved-only".to_string()));
        assert!(v.contains(&"--validator-key".to_string()));
        assert_eq!(peers(&v), vec![addr(2)]);

        // sentry0 relays, holds no key, and reaches node0 and the other sentry.
        let s = net.node_args(2);
        assert!(s.contains(&"--sentry".to_string()));
        assert!(!s.contains(&"--validator-key".to_string()));
        assert!(!s.contains(&"--attest-listen".to_string()));
        assert_eq!(peers(&s), vec![addr(0), addr(3)]);
        assert!(!net.nodes[2].dir.join("validator.key").exists());
        assert!(net.inventory().contains("sentry0\t127.0.0.1\tafrica"));

        // Anchors follow a sentry's RPC, not a shielded validator's.
        assert!(net
            .anchors
            .iter()
            .all(|a| a.rpc == net.nodes[2].rpc_addr || a.rpc == net.nodes[3].rpc_addr));
    }

    #[test]
    fn hosts_file_sentries_must_name_a_validator() {
        let ok = parse_hosts("v 1.1.1.1 africa\ns 2.2.2.2 africa sentry:v\n").unwrap();
        assert_eq!(ok[1].sentry_for.as_deref(), Some("v"));
        assert!(parse_hosts("v 1.1.1.1 africa\ns 2.2.2.2 africa sentry:x\n").is_err());
        assert!(parse_hosts("s 2.2.2.2 africa sentry:s\n").is_err());
    }

    #[test]
    fn local_testnet_with_anchors() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::Local {
            validators: 2,
            p2p_base_port: 40000,
            rpc_base_port: 41000,
            metrics_base_port: 42000,
            anchors_per_cluster: 2,
            sentries: false,
        };
        let net = generate(dir.path(), layout, None, None, 1_000).unwrap();
        assert_eq!(net.nodes.len(), 2);
        assert_eq!(net.anchors.len(), 4, "two clusters, two anchors each");
        let (_, genesis) = GenesisFile::load(&net.genesis)
            .unwrap()
            .into_parts()
            .unwrap();
        assert_eq!(genesis.anchors.len(), 4);
        // Anchors are funded, and follow their own cluster's validator.
        let a = &net.anchors[0];
        assert!(genesis.accounts.iter().any(|acc| acc.address == a.address));
        assert_eq!(a.rpc, "127.0.0.1:41000");
        let args = net.anchor_args(0);
        assert!(args.contains(&"http://127.0.0.1:41000".to_string()));
        assert!(a.dir.join("anchor.key").exists());
    }

    #[test]
    fn generates_a_devnet_from_a_hosts_file() {
        let hosts = parse_hosts(
            "# devnet\n\
             af-1  13.244.0.1  africa\n\
             eu-1  3.120.0.1   europe   # Frankfurt\n\
             as-1  sg.example.net asia\n\
             am-1  3.80.0.1    americas\n\
             lagos-anchor 41.1.1.1 africa anchor\n",
        )
        .unwrap();
        assert_eq!(hosts.len(), 5);
        assert!(hosts[4].anchor);
        assert_eq!(hosts[2].cluster, ClusterId::ASIA);

        let dir = tempfile::tempdir().unwrap();
        let net = generate(
            dir.path(),
            Layout::Hosts(hosts),
            Some("nexora-devnet-7"),
            None,
            1_000,
        )
        .unwrap();
        let (config, genesis) = GenesisFile::load(&net.genesis)
            .unwrap()
            .into_parts()
            .unwrap();
        assert_eq!(config.chain_id, "nexora-devnet-7");
        assert_eq!(config.slot_duration_ms, 3_000, "production slot");
        assert_eq!(genesis.validators.len(), 4);

        let args = net.node_args(0);
        assert!(args.contains(&REMOTE_GENESIS.to_string()));
        assert!(args.contains(&"/ip4/0.0.0.0/tcp/30333".to_string()));
        assert!(args.contains(&format!(
            "/dns4/sg.example.net/tcp/30333/p2p/{}",
            net.nodes[2].peer_id
        )));
        assert!(args.contains(&"0.0.0.0:9944".to_string()));
        assert_eq!(
            genesis.validators[0].attest_endpoint.as_deref(),
            Some("13.244.0.1:9944")
        );
        assert_eq!(genesis.anchors.len(), 1);
        assert_eq!(genesis.anchors[0].name, "lagos-anchor");
        let anchor_env =
            std::fs::read_to_string(dir.path().join("lagos-anchor/anchor.env")).unwrap();
        assert!(anchor_env.contains(
            "NEXORA_ANCHOR_ARGS=--key /etc/nexora/anchor.key --rpc http://13.244.0.1:8545"
        ));
        assert!(!dir.path().join("lagos-anchor/nexora.env").exists());
        let env = std::fs::read_to_string(dir.path().join("eu-1/nexora.env")).unwrap();
        assert!(env.contains("NEXORA_ARGS=--genesis /etc/nexora/genesis.json"));
        assert!(env.contains("--node-name eu-1"));

        let targets: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(dir.path().join("prometheus-targets.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(targets[0]["targets"][0], "13.244.0.1:9615");
        assert_eq!(targets[0]["labels"]["cluster"], "africa");
    }

    #[test]
    fn rejects_bad_hosts_files() {
        assert!(parse_hosts("").is_err());
        assert!(parse_hosts("a 1.2.3.4").is_err());
        assert!(parse_hosts("a 1.2.3.4 atlantis").is_err());
        assert!(parse_hosts("a 1.2.3.4 africa relay").is_err());
        assert!(
            parse_hosts("a 1.2.3.4 africa anchor").is_err(),
            "no validators"
        );
        assert!(parse_hosts("a 1.2.3.4 africa\na 1.2.3.5 europe").is_err());
        assert!(parse_hosts("a;rm 1.2.3.4 africa").is_err());
        assert!(parse_hosts("a 1.2.3.4;rm africa").is_err());
    }
}
