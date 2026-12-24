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
use nexora::node::{now_ms, Driver, DriverConfig, Metrics, NodeInfo, SharedChain};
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
    metrics: Arc<Metrics>,
    addr: Multiaddr,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl Running {
    fn height(&self) -> u64 {
        self.chain.lock().unwrap().height()
    }

    fn scrape(&self) -> String {
        self.metrics.render(&self.chain, &NodeInfo::default())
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
    name: &str,
    dir: PathBuf,
    key: PrivateKey,
    genesis: &GenesisConfig,
    listen: Multiaddr,
    peers: Vec<Multiaddr>,
) -> Running {
    launch_with(name, dir, Some(key), genesis, listen, peers, false, false).await
}

#[allow(clippy::too_many_arguments)]
async fn launch_with(
    name: &str,
    dir: PathBuf,
    key: Option<PrivateKey>,
    genesis: &GenesisConfig,
    listen: Multiaddr,
    peers: Vec<Multiaddr>,
    relay: bool,
    reserved_only: bool,
) -> Running {
    let chain = open_chain(&dir, genesis);
    let mut config = DriverConfig::for_chain(&chain.config.chain_id, chain.config.slot_duration_ms);
    config.relay = relay;
    let chain: SharedChain<RedbStorage> = Arc::new(Mutex::new(chain));
    let driver = Driver::new(chain.clone(), key, config);
    let network = NetworkConfig {
        identity: load_or_create_identity(&dir.join("node.key")).unwrap(),
        listen: vec![listen],
        peers,
        node_name: name.to_string(),
        reserved_only,
    };
    let (service, bound) = NetworkService::start(network, driver).await.unwrap();
    let addr = bound[0]
        .clone()
        .with(Protocol::P2p(service.local_peer_id()));
    let metrics = service.metrics();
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
        metrics,
        addr,
        stop,
        task,
    }
}

fn any_port() -> Multiaddr {
    "/ip4/127.0.0.1/tcp/0".parse().unwrap()
}

/// A port that was free a moment ago.
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn four_validator_genesis(keys: &[PrivateKey]) -> GenesisConfig {
    let clusters = [
        ClusterId::AFRICA,
        ClusterId::EUROPE,
        ClusterId::ASIA,
        ClusterId::AMERICAS,
    ];
    let mut genesis = GenesisConfig::new(ChainConfig::dev().chain_id, now_ms());
    for (key, cluster) in keys.iter().zip(clusters) {
        genesis = genesis.with_validator_key(key, cluster, ValidatorInfo::MIN_STAKE);
    }
    genesis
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
    let genesis = four_validator_genesis(&keys);
    let dirs: Vec<PathBuf> = (0..4)
        .map(|i| root.path().join(format!("node{i}")))
        .collect();

    // Each node knows the ones started before it; together that is a full mesh.
    let mut nodes: Vec<Running> = Vec::new();
    for i in 0..4 {
        let peers = nodes.iter().map(|n| n.addr.clone()).collect();
        let name = format!("node{i}");
        nodes.push(
            launch(
                &name,
                dirs[i].clone(),
                keys[i].clone(),
                &genesis,
                any_port(),
                peers,
            )
            .await,
        );
    }

    wait_for(
        "all four nodes to reach height 5",
        Duration::from_secs(20),
        || nodes.iter().all(|n| n.height() >= 5),
    )
    .await;

    // Every node measures its RTT to every other, labelled by node name.
    wait_for("a full RTT matrix", Duration::from_secs(20), || {
        nodes.iter().enumerate().all(|(i, n)| {
            let text = n.scrape();
            (0..4)
                .filter(|j| *j != i)
                .all(|j| text.contains(&format!("nexora_peer_rtt_seconds{{peer=\"node{j}\"}}")))
        })
    })
    .await;
    assert!(nodes[0].scrape().contains("nexora_peers 3"));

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
    let restarted = launch(
        "node3",
        dirs[3].clone(),
        keys[3].clone(),
        &genesis,
        any_port(),
        peers,
    )
    .await;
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

    let synced: u64 = nodes[3]
        .scrape()
        .lines()
        .find_map(|l| l.strip_prefix("nexora_synced_blocks_total "))
        .unwrap()
        .parse()
        .unwrap();
    assert!(synced >= 1, "the restarted node caught up by sync");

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

/// Nodes that start together and all dial each other at once, as on a
/// devnet, must still end up fully meshed. libp2p dials from the listen port
/// by default, which makes two nodes dialling each other collide on the same
/// address pair; on Windows the pair then never connected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nodes_started_together_form_a_full_mesh() {
    let _ = env_logger::builder().is_test(true).try_init();
    let root = tempfile::tempdir().unwrap();
    let keys: Vec<PrivateKey> = (0..4)
        .map(|i| PrivateKey::from_bytes(&[i + 60; 32]))
        .collect();
    let genesis = four_validator_genesis(&keys);
    let dirs: Vec<PathBuf> = (0..4)
        .map(|i| root.path().join(format!("node{i}")))
        .collect();
    let listen: Vec<Multiaddr> = (0..4)
        .map(|_| {
            format!("/ip4/127.0.0.1/tcp/{}", free_port())
                .parse()
                .unwrap()
        })
        .collect();
    let addrs: Vec<Multiaddr> = (0..4)
        .map(|i| {
            let id = load_or_create_identity(&dirs[i].join("node.key"))
                .unwrap()
                .public()
                .to_peer_id();
            listen[i].clone().with(Protocol::P2p(id))
        })
        .collect();

    let names: Vec<String> = (0..4).map(|i| format!("node{i}")).collect();
    let launches = (0..4).map(|i| {
        let peers = (0..4)
            .filter(|j| *j != i)
            .map(|j| addrs[j].clone())
            .collect();
        launch(
            &names[i],
            dirs[i].clone(),
            keys[i].clone(),
            &genesis,
            listen[i].clone(),
            peers,
        )
    });
    let nodes = futures::future::join_all(launches).await;

    wait_for(
        "every node to see all three peers",
        Duration::from_secs(20),
        || nodes.iter().all(|n| n.scrape().contains("nexora_peers 3")),
    )
    .await;
    wait_for("finality", Duration::from_secs(20), || {
        nodes.iter().all(|n| n.height() >= 3)
    })
    .await;
    for n in nodes {
        n.kill().await;
    }
}

/// A validator behind a sentry over real libp2p: the sentry follows it, an
/// outsider dialling the validator directly is refused and learns nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reserved_only_validator_talks_only_to_its_sentry() {
    let _ = env_logger::builder().is_test(true).try_init();
    let root = tempfile::tempdir().unwrap();
    let key = PrivateKey::from_bytes(&[60; 32]);
    let genesis = GenesisConfig::new(ChainConfig::dev().chain_id, now_ms()).with_validator_key(
        &key,
        ClusterId::AFRICA,
        ValidatorInfo::MIN_STAKE,
    );
    let dir = |name: &str| root.path().join(name);

    let sentry = launch_with(
        "sentry",
        dir("sentry"),
        None,
        &genesis,
        any_port(),
        vec![],
        true,
        false,
    )
    .await;
    let validator = launch_with(
        "validator",
        dir("validator"),
        Some(key),
        &genesis,
        any_port(),
        vec![sentry.addr.clone()],
        false,
        true,
    )
    .await;
    let outsider = launch_with(
        "outsider",
        dir("outsider"),
        None,
        &genesis,
        any_port(),
        vec![validator.addr.clone()],
        false,
        false,
    )
    .await;

    wait_for(
        "the sentry to follow the validator",
        Duration::from_secs(20),
        || sentry.height() >= 4,
    )
    .await;
    // Several redial rounds have passed: the outsider never got in.
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(outsider.height(), 0);
    assert!(validator.scrape().contains("nexora_peers 1"));

    for node in [outsider, validator, sentry] {
        node.kill().await;
    }
}
