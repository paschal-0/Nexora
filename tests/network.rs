//! Real nodes over real libp2p connections on localhost: four validators
//! finalize together; one is killed, the rest carry on; it restarts from disk
//! and catches up. This is the P3 exit scenario, minus the cloud VMs.

use libp2p::multiaddr::Protocol;
use libp2p::Multiaddr;
use nexora::chain::Blockchain;
use nexora::config::ChainConfig;
use nexora::crypto::PrivateKey;
use nexora::genesis::GenesisConfig;
use nexora::node::network::{load_or_create_identity, NetworkConfig, NetworkService};
use nexora::node::{now_ms, Driver, DriverConfig, SharedChain};
use nexora::storage::{RedbStorage, Storage};
use nexora::types::cluster::ClusterId;
use nexora::types::validator::ValidatorInfo;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

struct Running {
    chain: SharedChain<RedbStorage>,
    addr: Multiaddr,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl Running {
    fn height(&self) -> u64 {
        self.chain.lock().unwrap().height()
    }

    async fn kill(self) {
        let _ = self.stop.send(());
        self.task.await.unwrap();
    }
}

fn open_chain(dir: &Path, genesis: &GenesisConfig) -> Blockchain<RedbStorage> {
    let storage = RedbStorage::open(dir.join("chain.redb")).unwrap();
    if storage.is_initialized() {
        Blockchain::open(ChainConfig::dev(), storage).unwrap()
    } else {
        Blockchain::bootstrap(ChainConfig::dev(), genesis.clone(), storage).unwrap()
    }
}

async fn launch(
    dir: PathBuf,
    key: PrivateKey,
    genesis: &GenesisConfig,
    peers: Vec<Multiaddr>,
) -> Running {
    let chain = open_chain(&dir, genesis);
    let config = DriverConfig::for_chain(&chain.config.chain_id, chain.config.slot_duration_ms);
    let chain: SharedChain<RedbStorage> = Arc::new(Mutex::new(chain));
    let driver = Driver::new(chain.clone(), Some(key), config);
    let network = NetworkConfig {
        identity: load_or_create_identity(&dir.join("node.key")).unwrap(),
        listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
        peers,
    };
    let (service, bound) = NetworkService::start(network, driver).await.unwrap();
    let addr = bound[0]
        .clone()
        .with(Protocol::P2p(service.local_peer_id()));
    let (stop, stopped) = oneshot::channel::<()>();
    let (_gossip_tx, gossip_rx) = tokio::sync::mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        // Keep the sender alive for the node's lifetime.
        let _keep = _gossip_tx;
        service
            .run(gossip_rx, async {
                let _ = stopped.await;
            })
            .await;
    });
    Running {
        chain,
        addr,
        stop,
        task,
    }
}

async fn wait_for(what: &str, timeout: Duration, mut ready: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + timeout;
    while !ready() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn block_hash(chain: &SharedChain<RedbStorage>, height: u64) -> nexora::crypto::Hash {
    chain
        .lock()
        .unwrap()
        .block_by_height(height)
        .unwrap()
        .unwrap()
        .hash()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn four_nodes_finalize_over_libp2p_and_a_restarted_node_catches_up() {
    let _ = env_logger::builder().is_test(true).try_init();
    let root = tempfile::tempdir().unwrap();
    let keys: Vec<PrivateKey> = (0..4)
        .map(|i| PrivateKey::from_bytes(&[i + 40; 32]))
        .collect();
    let clusters = [
        ClusterId::AFRICA,
        ClusterId::EUROPE,
        ClusterId::ASIA,
        ClusterId::AMERICAS,
    ];
    let mut genesis = GenesisConfig::new(ChainConfig::dev().chain_id, now_ms());
    for (key, cluster) in keys.iter().zip(clusters) {
        genesis = genesis.with_validator(key.public_key(), cluster, ValidatorInfo::MIN_STAKE);
    }
    let dirs: Vec<PathBuf> = (0..4)
        .map(|i| root.path().join(format!("node{i}")))
        .collect();

    // Each node knows the ones started before it; together that is a full mesh.
    let mut nodes: Vec<Running> = Vec::new();
    for i in 0..4 {
        let peers = nodes.iter().map(|n| n.addr.clone()).collect();
        nodes.push(launch(dirs[i].clone(), keys[i].clone(), &genesis, peers).await);
    }

    wait_for(
        "all four nodes to reach height 5",
        Duration::from_secs(20),
        || nodes.iter().all(|n| n.height() >= 5),
    )
    .await;

    // Kill node 3; 75% of the power remains, which is a quorum.
    let killed = nodes.pop().unwrap();
    let stalled = killed.height();
    killed.kill().await;
    wait_for(
        "the other three to finalize 5 more",
        Duration::from_secs(60),
        || nodes.iter().all(|n| n.height() >= stalled + 5),
    )
    .await;
    assert!(nodes.iter().all(|n| n.height() > stalled));

    // Restart it from its database; it dials the others and syncs.
    let peers = nodes.iter().map(|n| n.addr.clone()).collect();
    let restarted = launch(dirs[3].clone(), keys[3].clone(), &genesis, peers).await;
    assert_eq!(restarted.height(), stalled, "reopened from disk");
    let target = nodes[0].height();
    nodes.push(restarted);
    wait_for(
        "the restarted node to catch up",
        Duration::from_secs(60),
        || nodes[3].height() >= target,
    )
    .await;
    wait_for(
        "it to finalize alongside the rest",
        Duration::from_secs(60),
        || nodes.iter().all(|n| n.height() >= target + 3),
    )
    .await;

    let common = nodes.iter().map(|n| n.height()).min().unwrap();
    for h in 1..=common {
        let first = block_hash(&nodes[0].chain, h);
        for n in &nodes[1..] {
            assert_eq!(block_hash(&n.chain, h), first, "fork at height {h}");
        }
    }
    for n in nodes {
        n.kill().await;
    }
}
