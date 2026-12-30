//! Node-level tests: the consensus driver on real chains, multi-validator
//! networks over an in-memory network, restart durability on redb (and on
//! RocksDB with `--features rocksdb-storage`), block sync, and the JSON-RPC
//! API over real HTTP.

use jsonrpsee::core::client::ClientT;
use jsonrpsee::http_client::HttpClientBuilder;
use jsonrpsee::rpc_params;
use nexora::chain::Blockchain;
use nexora::config::ChainConfig;
use nexora::consensus::{Vote, VoteType};
use nexora::crypto::Hash;
use nexora::crypto::{Address, PrivateKey};
use nexora::genesis::GenesisConfig;
use nexora::node::client::RpcClient;
use nexora::node::rpc::{
    AccountJson, AddressHistoryJson, BlockJson, FeeHistoryJson, FeeSuggestionJson, HeadJson,
    TransactionJson, TxLookupJson, ValidatorJson,
};
use nexora::node::signguard::SignGuard;
use nexora::node::snapshots::{self, SnapshotCache};
use nexora::node::{
    dev, rpc, Driver, DriverConfig, GenesisFile, NetMessage, Outbound, SharedChain, SyncResponse,
};
use nexora::signer::LocalSigner;
use nexora::storage::{InMemoryStorage, RedbStorage, Storage};
use nexora::types::account::Account;
use nexora::types::cluster::ClusterId;
use nexora::types::transaction::TransactionBuilder;
use nexora::types::validator::{SlashReason, ValidatorId, ValidatorInfo, ValidatorStatus};
use std::collections::{HashSet, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex};

const GENESIS_MS: u64 = 1_700_000_000_000;

fn dev_chain(path: &Path) -> Blockchain<RedbStorage> {
    dev_chain_on(RedbStorage::open(path).unwrap())
}

fn dev_chain_on<S: Storage>(storage: S) -> Blockchain<S> {
    let (config, genesis) = dev::genesis(GENESIS_MS).into_parts().unwrap();
    Blockchain::bootstrap(config, genesis, storage).unwrap()
}

#[cfg(feature = "rocksdb-storage")]
fn open_rocksdb(path: &Path) -> nexora::storage::RocksDbStorage {
    nexora::storage::RocksDbStorage::open(path).unwrap()
}

fn shared<S: Storage>(chain: Blockchain<S>) -> SharedChain<S> {
    Arc::new(Mutex::new(chain))
}

fn driver<S: Storage + Send + 'static>(
    chain: SharedChain<S>,
    key: Option<PrivateKey>,
) -> Driver<S, usize> {
    let config = {
        let c = chain.lock().unwrap();
        DriverConfig::for_chain(&c.config.chain_id, c.config.slot_duration_ms)
    };
    Driver::new(chain, key, config)
}

/// A validator driver whose signer keeps its double-sign guard in `guard`.
fn guarded_driver<S: Storage + Send + 'static>(
    chain: SharedChain<S>,
    key: PrivateKey,
    guard: SignGuard,
) -> Driver<S, usize> {
    let config = {
        let c = chain.lock().unwrap();
        DriverConfig::for_chain(&c.config.chain_id, c.config.slot_duration_ms)
    };
    let signer = LocalSigner::new(key, &config.consensus.chain_id, guard);
    Driver::with_signer(chain, Some(Arc::new(signer)), config)
}

/// Drivers connected by an instant, lossless in-memory network with a
/// virtual clock. Nodes can be taken down (they neither send nor receive).
struct LocalNet<S: Storage> {
    nodes: Vec<Driver<S, usize>>,
    down: HashSet<usize>,
    now: u64,
    /// Which pairs are connected; `None` is a full mesh.
    links: Option<HashSet<(usize, usize)>>,
}

impl<S: Storage + Send + 'static> LocalNet<S> {
    fn new(nodes: Vec<Driver<S, usize>>) -> Self {
        Self::starting_at(nodes, GENESIS_MS + 1)
    }

    fn starting_at(nodes: Vec<Driver<S, usize>>, now: u64) -> Self {
        Self::build(nodes, now, None)
    }

    /// Only the given (undirected) pairs are connected.
    fn with_links(nodes: Vec<Driver<S, usize>>, links: &[(usize, usize)]) -> Self {
        let links = links.iter().flat_map(|&(a, b)| [(a, b), (b, a)]).collect();
        Self::build(nodes, GENESIS_MS + 1, Some(links))
    }

    fn build(
        nodes: Vec<Driver<S, usize>>,
        now: u64,
        links: Option<HashSet<(usize, usize)>>,
    ) -> Self {
        let mut net = LocalNet {
            nodes,
            down: HashSet::new(),
            now,
            links,
        };
        for i in 0..net.nodes.len() {
            net.nodes[i].start(net.now);
            for j in 0..net.nodes.len() {
                if i != j && net.linked(i, j) {
                    net.nodes[i].peer_connected(j);
                }
            }
        }
        net.deliver();
        net
    }

    /// Bring a new node up and connect it to the others.
    fn add(&mut self, mut node: Driver<S, usize>) {
        let i = self.nodes.len();
        node.start(self.now);
        self.nodes.push(node);
        for j in 0..i {
            if self.linked(i, j) {
                self.nodes[i].peer_connected(j);
                self.nodes[j].peer_connected(i);
            }
        }
        self.deliver();
    }

    fn linked(&self, a: usize, b: usize) -> bool {
        self.links.as_ref().is_none_or(|l| l.contains(&(a, b)))
    }

    fn chain(&self, i: usize) -> SharedChain<S> {
        self.nodes[i].chain()
    }

    fn height(&self, i: usize) -> u64 {
        self.chain(i).lock().unwrap().height()
    }

    /// Deliver every queued message, including the replies they cause.
    fn deliver(&mut self) {
        let mut queue: VecDeque<(usize, Outbound<usize>)> = VecDeque::new();
        loop {
            for i in 0..self.nodes.len() {
                for out in self.nodes[i].take_outbox() {
                    queue.push_back((i, out));
                }
            }
            let Some((from, out)) = queue.pop_front() else {
                return;
            };
            if self.down.contains(&from) {
                continue;
            }
            match out {
                Outbound::Broadcast(msg) => {
                    for to in 0..self.nodes.len() {
                        if to != from && !self.down.contains(&to) && self.linked(from, to) {
                            self.nodes[to].handle_message(self.now, from, msg.clone());
                        }
                    }
                }
                Outbound::Send(to, msg) => {
                    if !self.down.contains(&to) && self.linked(from, to) {
                        self.nodes[to].handle_message(self.now, from, msg);
                    }
                }
                Outbound::Relay(origin, msg) => {
                    for to in 0..self.nodes.len() {
                        if to != from
                            && to != origin
                            && !self.down.contains(&to)
                            && self.linked(from, to)
                        {
                            self.nodes[to].handle_message(self.now, from, msg.clone());
                        }
                    }
                }
                Outbound::Sync(to, request) => {
                    if !self.down.contains(&to) && self.linked(from, to) {
                        let response = self.nodes[to].handle_sync_request(&request);
                        self.nodes[from].handle_sync_response(self.now, response);
                    }
                }
            }
        }
    }

    /// Advance virtual time to `until`, waking nodes when they ask to be.
    fn run_until(&mut self, until: u64) {
        while self.now < until {
            let next = (0..self.nodes.len())
                .filter(|i| !self.down.contains(i))
                .map(|i| self.nodes[i].next_wakeup())
                .min()
                .unwrap_or(until)
                .clamp(self.now + 1, until);
            self.now = next;
            for i in 0..self.nodes.len() {
                if !self.down.contains(&i) {
                    self.nodes[i].tick(self.now);
                }
            }
            self.deliver();
        }
    }

    fn run_for(&mut self, ms: u64) {
        self.run_until(self.now + ms);
    }

    /// Every up node holds the same block at every height it has.
    fn assert_agreement(&self) {
        let up: Vec<usize> = (0..self.nodes.len())
            .filter(|i| !self.down.contains(i))
            .collect();
        let min = up.iter().map(|i| self.height(*i)).min().unwrap();
        for h in 1..=min {
            let hashes: HashSet<_> = up
                .iter()
                .map(|i| {
                    self.chain(*i)
                        .lock()
                        .unwrap()
                        .block_by_height(h)
                        .unwrap()
                        .unwrap()
                        .hash()
                })
                .collect();
            assert_eq!(hashes.len(), 1, "nodes disagree at height {h}");
        }
    }
}

/// `n` validators with equal stake, spread over the clusters.
fn validators(n: u8) -> (Vec<PrivateKey>, GenesisConfig, ChainConfig) {
    let keys: Vec<PrivateKey> = (0..n)
        .map(|i| PrivateKey::from_bytes(&[i + 1; 32]))
        .collect();
    let config = ChainConfig::dev();
    let clusters = [
        ClusterId::AFRICA,
        ClusterId::EUROPE,
        ClusterId::ASIA,
        ClusterId::AMERICAS,
    ];
    let mut genesis = GenesisConfig::new(config.chain_id.clone(), GENESIS_MS).with_account(
        Address::from_public_key(&dev::faucet_key().public_key()),
        Account::nxr_to_base(1_000),
    );
    for (i, key) in keys.iter().enumerate() {
        genesis = genesis.with_validator_key(key, clusters[i % 4], ValidatorInfo::MIN_STAKE);
    }
    (keys, genesis, config)
}

fn memory_net(n: u8) -> LocalNet<InMemoryStorage> {
    let (keys, genesis, config) = validators(n);
    let nodes = keys
        .into_iter()
        .map(|key| {
            let chain = Blockchain::new(config.clone(), genesis.clone()).unwrap();
            driver(shared(chain), Some(key))
        })
        .collect();
    LocalNet::new(nodes)
}

#[test]
fn dev_node_finalizes_on_its_own_at_the_block_time() {
    let dir = tempfile::tempdir().unwrap();
    let chain = shared(dev_chain(&dir.path().join("chain.redb")));
    let mut net = LocalNet::new(vec![driver(chain, Some(dev::validator_key()))]);
    let slot = ChainConfig::dev().slot_duration_ms;
    net.run_for(10 * slot + slot / 2);

    let chain = net.chain(0);
    let chain = chain.lock().unwrap();
    // One validator holds all the power: every round succeeds at once, so
    // blocks come exactly one commit wait (one slot) apart.
    assert!((10..=11).contains(&chain.height()), "{}", chain.height());
    assert_eq!(chain.finalized_height(), chain.height());
    let first = chain.block_by_height(1).unwrap().unwrap().header;
    let second = chain.block_by_height(2).unwrap().unwrap().header;
    assert_eq!(second.timestamp - first.timestamp, slot);
    assert_eq!(second.slot, first.slot + 1, "round 0 every time");
}

#[test]
fn dev_node_survives_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("chain.redb");
    survives_restart(|| RedbStorage::open(&path).unwrap());
}

/// On a durable store the state is read from disk. A snapshot taken at
/// one height still encodes that height after later blocks overwrite the
/// accounts it holds, as the snapshotter encodes off the chain lock.
#[test]
fn a_snapshot_of_disk_state_outlives_later_blocks() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("chain.redb");
    let chain = shared(dev_chain_on(RedbStorage::open(&path).unwrap()));
    let mut net = LocalNet::new(vec![driver(chain, Some(dev::validator_key()))]);
    let mut load = TransferLoad {
        faucet: dev::faucet_key(),
        nonce: 0,
        next: 0,
        accounts: 20,
        per_block: 5,
    };
    load.grow_to(&mut net, 4);
    let snapshot = net.chain(0).lock().unwrap().snapshot();
    let taken_at = snapshot.height();

    load.grow_to(&mut net, taken_at + 6);
    let (later_root, trusted) = {
        let shared = net.chain(0);
        let chain = shared.lock().unwrap();
        let block = chain
            .storage()
            .get_block_by_height(taken_at)
            .unwrap()
            .unwrap();
        (chain.tip().header.state_root, block.hash())
    };
    assert_ne!(
        later_root, snapshot.block.header.state_root,
        "the state moved on"
    );

    let encoded = nexora::snapshot::EncodedSnapshot::new(&snapshot);
    let decoded = nexora::snapshot::Snapshot::decode(&encoded.bytes).unwrap();
    decoded
        .verify(&ChainConfig::dev().chain_id, trusted)
        .unwrap();
    assert_eq!(decoded.state.accounts(), snapshot.state.accounts());
}

#[cfg(feature = "rocksdb-storage")]
#[test]
fn dev_node_survives_restart_on_rocksdb() {
    let dir = tempfile::tempdir().unwrap();
    survives_restart(|| open_rocksdb(dir.path()));
}

/// `open` opens the same store afresh each time.
fn survives_restart<S: Storage + Send + 'static>(open: impl Fn() -> S) {
    let (tip_hash, now) = {
        let chain = shared(dev_chain_on(open()));
        let mut net = LocalNet::new(vec![driver(chain, Some(dev::validator_key()))]);
        net.run_for(5_000);
        let hash = net.chain(0).lock().unwrap().tip().hash();
        (hash, net.now)
    };

    let reopened = Blockchain::open(ChainConfig::dev(), open()).unwrap();
    let height = reopened.height();
    assert!(height >= 9);
    assert_eq!(reopened.tip().hash(), tip_hash);
    assert_eq!(reopened.finalized_height(), height);

    // Restarted a minute later.
    let restarted = driver(shared(reopened), Some(dev::validator_key()));
    let mut net = LocalNet::starting_at(vec![restarted], now + 60_000);
    net.run_for(2_000);
    assert!(net.height(0) >= height + 4, "{} vs {height}", net.height(0));

    // Restarted with a clock behind the chain (e.g. badly set): it must not
    // stall on its own decided blocks.
    drop(net);
    let reopened = Blockchain::open(ChainConfig::dev(), open()).unwrap();
    let height = reopened.height();
    let restarted = driver(shared(reopened), Some(dev::validator_key()));
    let mut net = LocalNet::starting_at(vec![restarted], GENESIS_MS + 1);
    net.run_for(2_000);
    assert!(net.height(0) >= height + 4, "{} vs {height}", net.height(0));
}

#[test]
fn sign_state_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let chain_path = dir.path().join("chain.redb");
    let state_path = dir.path().join("sign_state.json");
    let me = ValidatorId::of(&dev::validator_key().public_key());
    let guarded = |chain| {
        let guard = SignGuard::open(&state_path, me, 3).unwrap();
        guarded_driver(shared(chain), dev::validator_key(), guard)
    };

    let (height, now) = {
        let mut net = LocalNet::new(vec![guarded(dev_chain(&chain_path))]);
        net.run_for(5_000);
        (net.height(0), net.now)
    };
    let last = SignGuard::open(&state_path, me, 3).unwrap().last().unwrap();
    assert!(last.height >= height, "{} vs {height}", last.height);

    // Back up with its sign state: it signs on at once, past what it signed.
    let reopened =
        Blockchain::open(ChainConfig::dev(), RedbStorage::open(&chain_path).unwrap()).unwrap();
    let mut net = LocalNet::starting_at(vec![guarded(reopened)], now + 1_000);
    assert!(!net.nodes[0].signing_paused());
    net.run_for(2_000);
    assert!(net.height(0) >= height + 4, "{} vs {height}", net.height(0));
    let after = SignGuard::open(&state_path, me, 3).unwrap().last().unwrap();
    assert!(after.height > last.height);
}

#[test]
fn a_second_instance_of_a_validator_waits_until_the_first_is_gone() {
    let (keys, genesis, config) = validators(4);
    let me = ValidatorId::of(&keys[0].public_key());
    let mut net = memory_net(4);
    net.run_for(3_000);
    let height = net.height(0);
    assert!(height >= 3);

    // Validator 0 is started again on another machine, from an empty data
    // directory, while the first instance still runs.
    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join("sign_state.json");
    let twin = guarded_driver(
        shared(Blockchain::new(config, genesis).unwrap()),
        keys[0].clone(),
        SignGuard::open(&state_path, me, 3).unwrap(),
    );
    net.add(twin);
    net.run_for(5_000);

    // It follows the chain but keeps seeing its key at work, so it signs
    // nothing: no double signs, nobody slashed.
    let twin = 4;
    assert!(net.height(twin) >= height + 5, "{}", net.height(twin));
    assert!(net.nodes[twin].signing_paused());
    assert!(!state_path.exists(), "the twin signed something");
    net.assert_agreement();
    for i in 0..4 {
        let chain = net.chain(i);
        let chain = chain.lock().unwrap();
        let status = chain.validators.get(&me).unwrap().status;
        assert!(
            !matches!(status, ValidatorStatus::Jailed { .. }),
            "node {i}: {status:?}"
        );
        assert!((1..=chain.height()).all(|h| chain
            .block_by_height(h)
            .unwrap()
            .unwrap()
            .evidence
            .is_empty()));
    }

    // The first instance stops: after three blocks without its key the
    // twin takes over.
    net.down.insert(0);
    net.run_for(5_000);
    assert!(!net.nodes[twin].signing_paused());
    let last = SignGuard::open(&state_path, me, 3).unwrap().last().unwrap();
    assert!(last.height > height + 5, "{}", last.height);
    let chain = net.chain(twin);
    let chain = chain.lock().unwrap();
    let commit = chain.tip_commit().unwrap();
    assert!(
        commit.signatures.iter().any(|s| s.validator == me),
        "the twin's precommit made it into a commit"
    );
}

/// A signer that can be switched off, like a remote one whose link drops.
struct Switchable {
    inner: LocalSigner,
    up: std::sync::atomic::AtomicBool,
}

impl nexora::signer::Signer for Switchable {
    fn public_key(&self) -> nexora::crypto::PublicKey {
        self.inner.public_key()
    }

    fn sign(
        &self,
        request: &nexora::signer::SignRequest,
    ) -> Result<nexora::signer::Signed, String> {
        if !self.up.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("signer unreachable".into());
        }
        self.inner.sign(request)
    }

    fn observe(
        &self,
        observation: &nexora::signer::Observation,
    ) -> Result<nexora::signer::GuardStatus, String> {
        if !self.up.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("signer unreachable".into());
        }
        self.inner.observe(observation)
    }
}

/// A lone validator whose signer goes away mid-round must not stay stuck
/// once it is back: the steps it could not sign are retried.
#[test]
fn a_validator_resumes_when_its_signer_comes_back() {
    use std::sync::atomic::Ordering;
    let dir = tempfile::tempdir().unwrap();
    let chain = shared(dev_chain(&dir.path().join("chain.redb")));
    let chain_id = ChainConfig::dev().chain_id;
    let signer = Arc::new(Switchable {
        inner: LocalSigner::in_memory(dev::validator_key(), &chain_id),
        up: true.into(),
    });
    let config = DriverConfig::for_chain(&chain_id, ChainConfig::dev().slot_duration_ms);
    let node = Driver::with_signer(chain, Some(signer.clone()), config);
    let mut net = LocalNet::new(vec![node]);
    net.run_for(3_000);
    let before = net.height(0);
    assert!(before >= 2, "{before}");

    signer.up.store(false, Ordering::SeqCst);
    net.run_for(5_000);
    let stalled = net.height(0);
    assert!(stalled <= before + 1, "nothing is signed while it is away");

    signer.up.store(true, Ordering::SeqCst);
    net.run_for(3_000);
    assert!(
        net.height(0) >= stalled + 2,
        "stuck at {} after the signer returned",
        net.height(0)
    );
}

/// Validator 0 keeps its key in a separate signer process, reached over an
/// authenticated TCP link. It signs blocks like the others; while the
/// signer is gone the rest carry on without it, and when the signer comes
/// back (from its sign state) validator 0 signs again.
#[test]
fn a_validator_signs_through_a_remote_signer() {
    use nexora::node::remote_signer::{self, RemoteSigner, RemoteSignerConfig, SignerConfig};
    use std::sync::atomic::{AtomicBool, Ordering};

    let (keys, genesis, config) = validators(4);
    let me = ValidatorId::of(&keys[0].public_key());
    let identity = libp2p::identity::Keypair::generate_ed25519();
    let (remote, addr) = RemoteSigner::listen(RemoteSignerConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        chain_id: config.chain_id.clone(),
        expected: keys[0].public_key(),
        identity: identity.clone(),
    })
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join("sign_state.json");
    let start_signer = || {
        let stop = Arc::new(AtomicBool::new(false));
        let signer = SignerConfig {
            node: addr.to_string(),
            node_peer_id: identity.public().to_peer_id(),
            signer: Arc::new(LocalSigner::new(
                keys[0].clone(),
                &config.chain_id,
                SignGuard::open(&state_path, me, 3).unwrap(),
            )),
        };
        let stopping = stop.clone();
        let thread = std::thread::spawn(move || remote_signer::run(&signer, &stopping));
        (stop, thread)
    };
    // What the signer last signed (its guard records it before signing).
    let last_signed = || {
        SignGuard::open(&state_path, me, 3)
            .unwrap()
            .last()
            .map_or(0, |l| l.height)
    };
    let wait_connected = |remote: &RemoteSigner| {
        let start = std::time::Instant::now();
        while !remote.is_connected() {
            assert!(start.elapsed().as_secs() < 10, "the signer never connected");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    };

    let (stop, thread) = start_signer();
    wait_connected(&remote);
    let nodes = keys
        .iter()
        .enumerate()
        .map(|(i, key)| {
            let chain = shared(Blockchain::new(config.clone(), genesis.clone()).unwrap());
            if i == 0 {
                let driver_config =
                    DriverConfig::for_chain(&config.chain_id, config.slot_duration_ms);
                Driver::with_signer(chain, Some(remote.clone()), driver_config)
            } else {
                driver(chain, Some(key.clone()))
            }
        })
        .collect();
    let mut net = LocalNet::new(nodes);
    net.run_for(3_000);
    assert!(net.height(0) >= 3, "{}", net.height(0));
    net.assert_agreement();
    let signed = last_signed();
    assert!(
        signed + 1 >= net.height(0),
        "validator 0 signs through its signer: {signed}"
    );

    // The signer stops: the other three carry on; validator 0 signs nothing.
    stop.store(true, Ordering::SeqCst);
    thread.join().unwrap();
    net.run_for(3_000);
    let without = net.height(1);
    assert!(without >= signed + 3, "the others carry on: {without}");
    assert_eq!(last_signed(), signed, "no signer, no signatures");
    assert!(!remote.is_connected());

    // It comes back from its sign state and validator 0 signs again.
    let (stop, thread) = start_signer();
    wait_connected(&remote);
    net.run_for(3_000);
    net.assert_agreement();
    assert!(net.height(1) >= without + 3);
    assert!(
        last_signed() > without,
        "signing again after the signer returned"
    );
    stop.store(true, Ordering::SeqCst);
    thread.join().unwrap();
}

#[test]
fn four_validators_agree_and_include_a_transfer() {
    let mut net = memory_net(4);
    net.run_for(3_000);
    assert!(net.height(0) >= 3);

    let recipient = Address::from_public_key(&PrivateKey::from_bytes(&[99; 32]).public_key());
    let tx = TransactionBuilder::new(0, ClusterId::EUROPE)
        .chain_id(ChainConfig::dev().chain_id)
        .to(recipient)
        .value(Account::nxr_to_base(5))
        .sign(&dev::faucet_key());
    // Submitted to one node; gossip carries it to whoever leads.
    net.nodes[2].submit_transaction(tx).unwrap();
    net.deliver();
    net.run_for(5_000);

    net.assert_agreement();
    for i in 0..4 {
        let chain = net.chain(i);
        let chain = chain.lock().unwrap();
        assert_eq!(
            chain.state.get_account(&recipient).balance,
            Account::nxr_to_base(5),
            "node {i}"
        );
        assert!(chain.height() >= 8, "node {i} at {}", chain.height());
    }

    // The slot-wins-per-cluster metric accounts for every block, and with
    // one validator in each cluster, more than one cluster wins.
    let wins = net.nodes[0].metrics().blocks_by_cluster();
    assert_eq!(wins.values().sum::<u64>(), net.height(0), "{wins:?}");
    assert!(wins.values().filter(|w| **w > 0).count() >= 2, "{wins:?}");
}

/// Consensus decides on the first quorum of precommits, but the slower
/// voters' precommits still reach the commit the next block carries, so
/// no honest validator is counted as missing.
#[test]
fn commits_carry_every_precommit_not_just_the_first_quorum() {
    let mut net = memory_net(4);
    net.run_for(15_000);
    net.assert_agreement();
    let chain = net.chain(0);
    let chain = chain.lock().unwrap();
    assert!(chain.height() > chain.config.max_consecutive_missed_slots + 2);
    for h in 2..=chain.height() {
        let block = chain.block_by_height(h).unwrap().unwrap();
        let signers = block.last_commit.unwrap().signatures.len();
        assert_eq!(
            signers, 4,
            "the commit in block {h} has {signers} precommits"
        );
    }
    for v in chain.validators.all() {
        assert_eq!(v.consecutive_missed, 0, "{:?}", v.id);
        assert!(v.is_eligible());
    }
    drop(chain);
    assert!(net.nodes[0].metrics().late_precommits() > 0);
}

/// A scheduled upgrade switches the network to v2 at its height. A node
/// still on the old schedule stops there instead of following blocks
/// under rules it does not know, and catches up once it adopts it.
#[test]
fn an_upgrade_activates_and_a_node_without_it_stops_at_the_height() {
    let (keys, genesis, mut config) = validators(4);
    config.version = 1;
    let upgrade = nexora::protocol::ProtocolUpgrade {
        version: 2,
        height: 5,
    };
    let nodes = keys
        .into_iter()
        .enumerate()
        .map(|(i, key)| {
            let mut config = config.clone();
            if i < 3 {
                config.upgrades = vec![upgrade];
            }
            let chain = Blockchain::new(config, genesis.clone()).unwrap();
            driver(shared(chain), Some(key))
        })
        .collect();
    let mut net = LocalNet::new(nodes);
    net.run_for(10_000);

    assert!(net.height(0) >= 8, "upgraded nodes at {}", net.height(0));
    assert_eq!(net.height(3), 4, "the stale node went past the upgrade");
    {
        let chain = net.chain(0);
        let chain = chain.lock().unwrap();
        for h in 1..=chain.height() {
            let version = chain.block_by_height(h).unwrap().unwrap().header.version;
            assert_eq!(version, if h < 5 { 1 } else { 2 }, "block {h}");
        }
    }

    // The operator restarts it with the new genesis file.
    net.chain(3).lock().unwrap().config.upgrades = vec![upgrade];
    net.run_for(5_000);
    assert!(
        net.height(3) + 1 >= net.height(0),
        "still at {}",
        net.height(3)
    );
    net.assert_agreement();
}

#[test]
fn equivocating_validator_is_slashed_automatically() {
    let (keys, _, _) = validators(4);
    let offender = keys[3].clone();
    let id = ValidatorId::of(&offender.public_key());
    let mut net = memory_net(4);
    net.run_for(2_000);
    // Validator 3 sends two different prevotes for the height in progress
    // (its node is cut off, so it does nothing else).
    net.down.insert(3);
    let height = net.height(0) + 1;
    let chain_id = ChainConfig::dev().chain_id;
    for target in ["fork-a", "fork-b"] {
        let vote = Vote::sign(
            &offender,
            &chain_id,
            VoteType::Prevote,
            height,
            0,
            Hash::compute(target.as_bytes()),
            net.now,
        );
        for to in 0..3 {
            net.nodes[to].handle_message(net.now, 3, NetMessage::Vote(vote.clone()));
        }
    }
    net.deliver();
    net.run_for(3_000);

    net.assert_agreement();
    for i in 0..3 {
        let chain = net.chain(i);
        let chain = chain.lock().unwrap();
        let v = chain.validators.get(&id).unwrap();
        assert!(
            matches!(
                v.status,
                ValidatorStatus::Jailed {
                    reason: SlashReason::DoubleSign,
                    ..
                }
            ),
            "node {i}: {:?}",
            v.status
        );
        assert_eq!(
            v.stake,
            ValidatorInfo::MIN_STAKE
                - SlashReason::DoubleSign.penalty_amount(ValidatorInfo::MIN_STAKE)
        );
        let slashing_blocks = (1..=chain.height())
            .filter(|h| {
                !chain
                    .block_by_height(*h)
                    .unwrap()
                    .unwrap()
                    .evidence
                    .is_empty()
            })
            .count();
        assert_eq!(slashing_blocks, 1, "punished exactly once");
    }
}

#[test]
fn chain_continues_without_one_of_four_and_it_syncs_back() {
    let mut net = memory_net(4);
    net.run_for(2_000);
    net.down.insert(3);
    let stalled_at = net.height(3);
    net.run_for(10_000);
    // Three of four equal validators are 75% > ⅔: still finalizing.
    assert!(
        net.height(0) >= stalled_at + 5,
        "{} vs {stalled_at}",
        net.height(0)
    );
    assert_eq!(net.height(3), stalled_at);

    net.down.remove(&3);
    for i in 0..3 {
        net.nodes[i].peer_connected(3);
        net.nodes[3].peer_connected(i);
    }
    net.deliver();
    net.run_for(4_000);
    net.assert_agreement();
    let lead = net.height(0);
    assert!(
        net.height(3) + 1 >= lead,
        "node 3 at {} of {lead}",
        net.height(3)
    );
    assert!(net.height(3) > stalled_at + 5);
}

/// Bring node `i` back up and reconnect it to everyone.
fn reconnect<S: Storage + Send + 'static>(net: &mut LocalNet<S>, i: usize) {
    net.down.remove(&i);
    for j in 0..net.nodes.len() {
        if j != i {
            net.nodes[j].peer_connected(i);
            net.nodes[i].peer_connected(j);
        }
    }
    net.deliver();
}

/// Validator 3 is away while every other node prunes what it missed: no
/// peer can serve those blocks, so it cannot catch up by sync, while the
/// rest carry on.
#[test]
fn a_node_behind_everyone_s_pruning_cannot_sync() {
    let mut net = memory_net(4);
    net.run_for(2_000);
    net.down.insert(3);
    let stalled_at = net.height(3);
    net.run_for(10_000);
    for i in 0..3 {
        let chain = net.chain(i);
        let mut chain = chain.lock().unwrap();
        while chain.prune(3, 100).unwrap() > 0 {}
        assert!(chain.block_by_height(stalled_at + 1).unwrap().is_none());
        assert!(chain.block_by_height(0).unwrap().is_some(), "genesis stays");
        let earliest = chain.earliest_block().unwrap().unwrap();
        assert_eq!(earliest + 2, chain.finalized_height(), "three blocks kept");
    }
    reconnect(&mut net, 3);
    net.run_for(4_000);
    assert_eq!(net.height(3), stalled_at, "nobody can serve what it missed");
    assert!(net.height(0) > stalled_at + 10);
}

/// A peer that answers a sync request with nothing (it pruned those
/// blocks) is passed over for one that can serve them, even when it is
/// the most advanced; with nobody left, the node stops asking.
#[test]
fn sync_passes_over_peers_that_pruned_what_we_need() {
    let (_, genesis, config) = validators(4);
    let chain = shared(Blockchain::new(config, genesis).unwrap());
    let mut node = driver(chain, None);
    let now = GENESIS_MS + 1;
    node.start(now);
    let (pruned, archive) = (1usize, 2usize);
    for (peer, height) in [(pruned, 50), (archive, 40)] {
        node.peer_connected(peer);
        node.handle_message(now, peer, NetMessage::Status { height });
    }
    let sync_targets = |node: &mut Driver<InMemoryStorage, usize>, at: u64| {
        node.tick(at);
        node.take_outbox()
            .into_iter()
            .filter_map(|out| match out {
                Outbound::Sync(peer, request) => {
                    assert_eq!(request.from_height, 1);
                    Some(peer)
                }
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        sync_targets(&mut node, now + 1),
        [pruned],
        "the most advanced first"
    );
    node.handle_sync_response(now + 2, SyncResponse::default());
    assert_eq!(sync_targets(&mut node, now + 3), [archive]);
    node.handle_sync_response(now + 4, SyncResponse::default());
    assert!(
        sync_targets(&mut node, now + 5).is_empty(),
        "nobody can serve block 1"
    );
    // Hearing from them again changes nothing while we are still stuck.
    node.handle_message(now + 6, pruned, NetMessage::Status { height: 51 });
    assert!(sync_targets(&mut node, now + 7).is_empty());
}

/// A pruned redb chain reopens and keeps going; pruned transactions are no
/// longer found, recent ones are.
#[test]
fn a_pruned_chain_reopens_and_continues() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("chain.redb");
    pruned_chain_reopens(|| RedbStorage::open(&path).unwrap());
}

#[cfg(feature = "rocksdb-storage")]
#[test]
fn a_pruned_chain_reopens_and_continues_on_rocksdb() {
    let dir = tempfile::tempdir().unwrap();
    pruned_chain_reopens(|| open_rocksdb(dir.path()));
}

/// `open` opens the same store afresh each time.
fn pruned_chain_reopens<S: Storage + Send + 'static>(open: impl Fn() -> S) {
    let faucet = dev::faucet_key();
    let to = Address::from_public_key(&PrivateKey::from_bytes(&[9; 32]).public_key());
    let transfer = |chain: &SharedChain<S>, nonce| {
        let mut chain = chain.lock().unwrap();
        let tx = TransactionBuilder::new(nonce, ClusterId::AFRICA)
            .chain_id(chain.config.chain_id.clone())
            .to(to)
            .value(1)
            .sign(&faucet);
        chain.add_transaction(tx).unwrap()
    };

    let (old_tx, new_tx, height, now) = {
        let chain = shared(dev_chain_on(open()));
        let mut net = LocalNet::new(vec![driver(chain.clone(), Some(dev::validator_key()))]);
        let old_tx = transfer(&chain, 0);
        net.run_for(5_000);
        let new_tx = transfer(&chain, 1);
        net.run_for(1_000);
        let mut c = chain.lock().unwrap();
        assert!(c.transaction_by_hash(old_tx).unwrap().is_some());
        let mut pruned = 0;
        loop {
            let n = c.prune(5, 4).unwrap();
            if n == 0 {
                break;
            }
            assert!(n <= 4);
            pruned += n;
        }
        assert_eq!(pruned as u64, c.finalized_height() - 5);
        (old_tx, new_tx, c.height(), net.now)
    };

    let reopened = Blockchain::open(ChainConfig::dev(), open()).unwrap();
    assert_eq!(reopened.height(), height);
    assert_eq!(reopened.earliest_block().unwrap(), Some(height - 4));
    assert!(reopened.transaction_by_hash(old_tx).unwrap().is_none());
    assert!(reopened.transaction_by_hash(new_tx).unwrap().is_some());
    let history = reopened.address_history(to, None, 10).unwrap();
    assert_eq!(
        history.len(),
        1,
        "only the recent transfer is still indexed"
    );
    let mut net = LocalNet::starting_at(
        vec![driver(shared(reopened), Some(dev::validator_key()))],
        now + 1_000,
    );
    net.run_for(2_000);
    assert!(net.height(0) >= height + 4);
}

#[test]
fn two_of_four_cannot_finalize_and_resume_when_healed() {
    let mut net = memory_net(4);
    net.run_for(2_000);
    net.down.extend([2, 3]);
    let before = net.height(0);
    net.run_for(6_000);
    // Half the power is not a quorum: nothing is finalized.
    assert!(net.height(0) <= before + 1);

    net.down.clear();
    for i in 0..4 {
        for j in 0..4 {
            if i != j {
                net.nodes[i].peer_connected(j);
            }
        }
    }
    net.deliver();
    net.run_for(15_000);
    net.assert_agreement();
    assert!(net.height(0) >= before + 4, "{} vs {before}", net.height(0));
}

#[test]
fn observer_follows_the_validators() {
    let (keys, genesis, config) = validators(4);
    let mut nodes: Vec<_> = keys
        .into_iter()
        .map(|key| {
            driver(
                shared(Blockchain::new(config.clone(), genesis.clone()).unwrap()),
                Some(key),
            )
        })
        .collect();
    nodes.push(driver(
        shared(Blockchain::new(config, genesis).unwrap()),
        None,
    ));
    let mut net = LocalNet::new(nodes);
    net.run_for(5_000);
    net.assert_agreement();
    assert!(net.height(4) >= 4);
    assert!(net.height(4) + 1 >= net.height(0));
}

#[test]
fn genesis_file_bootstraps_same_chain_as_dev_genesis() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("genesis.json");
    dev::genesis(GENESIS_MS).save(&file).unwrap();

    let (config, genesis) = GenesisFile::load(&file).unwrap().into_parts().unwrap();
    let from_file = Blockchain::new(config, genesis).unwrap();
    let direct = dev_chain(&dir.path().join("chain.redb"));
    assert_eq!(from_file.tip().hash(), direct.tip().hash());
}

#[tokio::test]
async fn rpc_end_to_end_transfer() {
    let dir = tempfile::tempdir().unwrap();
    let chain = shared(dev_chain(&dir.path().join("chain.redb")));
    let (handle, addr) = rpc::start(
        "127.0.0.1:0".parse().unwrap(),
        chain.clone(),
        None,
        SnapshotCache::new(),
    )
    .await
    .unwrap();
    let client = HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .unwrap();

    let head: HeadJson = client.request("nexora_head", rpc_params![]).await.unwrap();
    assert_eq!(head.chain_id, "nexora-dev");
    assert_eq!(head.height, 0);

    let validators: Vec<ValidatorJson> = client
        .request("nexora_getValidators", rpc_params![])
        .await
        .unwrap();
    assert_eq!(validators.len(), 1);
    assert_eq!(validators[0].cluster, "africa");
    assert_eq!(validators[0].status, "bonded");

    // Sign a transfer from the dev faucet and submit it over RPC.
    let faucet = dev::faucet_key();
    let faucet_addr = Address::from_public_key(&faucet.public_key());
    let account: AccountJson = client
        .request("nexora_getAccount", rpc_params![faucet_addr.to_hex()])
        .await
        .unwrap();
    assert_eq!(
        account.balance,
        Account::nxr_to_base(dev::DEV_FAUCET_NXR).to_string()
    );

    let recipient = Address::from_public_key(&PrivateKey::from_bytes(&[9; 32]).public_key());
    let tx = TransactionBuilder::new(account.nonce, ClusterId::AFRICA)
        .chain_id(head.chain_id.clone())
        .to(recipient)
        .value(Account::nxr_to_base(42))
        .sign(&faucet);
    let tx_hash: String = client
        .request(
            "nexora_sendTransaction",
            rpc_params![TransactionJson::from(&tx)],
        )
        .await
        .unwrap();
    assert_eq!(tx_hash, format!("0x{}", tx.hash().to_hex()));

    // A bad transaction is refused with an error, not a panic.
    let mut tampered = TransactionJson::from(&tx);
    tampered.hash = None;
    tampered.value = "1".to_string();
    let err = client
        .request::<String, _>("nexora_sendTransaction", rpc_params![tampered])
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("Invalid transaction signature"),
        "{err}"
    );

    // Pending: found in the mempool, not yet in a block.
    let pending: Option<TxLookupJson> = client
        .request("nexora_getTransaction", rpc_params![tx_hash.clone()])
        .await
        .unwrap();
    assert_eq!(pending.unwrap().block_height, None);

    // Run consensus until the first block, which includes it.
    let mut net = LocalNet::new(vec![driver(chain, Some(dev::validator_key()))]);
    net.run_for(10);
    assert_eq!(net.height(0), 1);

    let block: Option<BlockJson> = client
        .request("nexora_getBlockByHeight", rpc_params![1])
        .await
        .unwrap();
    let block = block.unwrap();
    assert_eq!(block.transactions.len(), 1);
    assert_eq!(
        block.transactions[0].hash.as_deref(),
        Some(tx_hash.as_str())
    );
    assert!(block.receipts[0].success);
    assert_eq!(block.producer_cluster, "africa");

    let by_hash: Option<BlockJson> = client
        .request("nexora_getBlockByHash", rpc_params![block.hash.clone()])
        .await
        .unwrap();
    assert_eq!(by_hash.unwrap().height, 1);

    let found: Option<TxLookupJson> = client
        .request("nexora_getTransaction", rpc_params![tx_hash.clone()])
        .await
        .unwrap();
    let found = found.unwrap();
    assert_eq!(found.block_height, Some(1));
    assert_eq!(found.index, Some(0));
    assert!(found.receipt.unwrap().success);
    assert_eq!(block.base_fee, ChainConfig::dev().min_base_fee);
    assert_eq!(block.gas_used, nexora::economics::TRANSFER_GAS);
    let unknown: Option<TxLookupJson> = client
        .request(
            "nexora_getTransaction",
            rpc_params![format!("0x{}", Hash::compute(b"nope").to_hex())],
        )
        .await
        .unwrap();
    assert!(unknown.is_none());
    let missing: Option<BlockJson> = client
        .request("nexora_getBlockByHeight", rpc_params![99])
        .await
        .unwrap();
    assert!(missing.is_none());

    let received: AccountJson = client
        .request("nexora_getAccount", rpc_params![recipient.to_hex()])
        .await
        .unwrap();
    assert_eq!(received.balance, Account::nxr_to_base(42).to_string());

    let head: HeadJson = client.request("nexora_head", rpc_params![]).await.unwrap();
    assert_eq!(head.height, 1);
    assert_eq!(head.mempool_size, 0);

    handle.stop().unwrap();
    handle.stopped().await;
}

/// What wallets and explorers need beyond lookups: the pending feed, the
/// next nonce with transactions in flight, fee guidance, and an address's
/// history with what each transaction cost.
#[tokio::test]
async fn rpc_serves_pending_feed_history_and_fees() {
    use jsonrpsee::core::client::SubscriptionClientT;
    use jsonrpsee::ws_client::WsClientBuilder;

    let dir = tempfile::tempdir().unwrap();
    let chain = shared(dev_chain(&dir.path().join("chain.redb")));
    let (handle, addr) = rpc::start(
        "127.0.0.1:0".parse().unwrap(),
        chain.clone(),
        None,
        SnapshotCache::new(),
    )
    .await
    .unwrap();
    let ws = WsClientBuilder::default()
        .build(format!("ws://{addr}"))
        .await
        .unwrap();
    let mut pending_feed = ws
        .subscribe::<TransactionJson, _>(
            "nexora_subscribePendingTransactions",
            rpc_params![],
            "nexora_unsubscribePendingTransactions",
        )
        .await
        .unwrap();
    let cli = RpcClient::new(&format!("http://{addr}")).unwrap();

    // Before any transaction: the fee suggestion is the base fee plus one
    // step of headroom, with no tip.
    let base = ChainConfig::dev().min_base_fee;
    let fee: FeeSuggestionJson = ws
        .request("nexora_suggestFee", rpc_params![])
        .await
        .unwrap();
    assert_eq!((fee.base_fee, fee.tip), (base, 0));
    assert_eq!(fee.gas_price, base + base.div_ceil(8));

    // Two transfers back to back: the second must take the next nonce.
    let faucet = dev::faucet_key();
    let from = Address::from_public_key(&faucet.public_key());
    let to = Address::from_public_key(&PrivateKey::from_bytes(&[9; 32]).public_key());
    let mut sent = Vec::new();
    for nxr in [1, 2] {
        let hash = cli
            .submit(
                &faucet,
                to,
                Account::nxr_to_base(nxr),
                vec![],
                ClusterId::AFRICA,
                0,
            )
            .await
            .unwrap();
        sent.push(hash);
    }
    let account: AccountJson = ws
        .request("nexora_getAccount", rpc_params![from.to_hex()])
        .await
        .unwrap();
    assert_eq!((account.nonce, account.next_nonce), (0, 2));
    let pending: Vec<TransactionJson> = ws
        .request("nexora_getPendingTransactions", rpc_params![from.to_hex()])
        .await
        .unwrap();
    assert_eq!(pending.iter().map(|t| t.nonce).collect::<Vec<_>>(), [0, 1]);
    assert_eq!(
        pending[0].gas_price, fee.gas_price,
        "the client took the suggestion"
    );
    let wait = std::time::Duration::from_secs(5);
    for hash in &sent {
        let tx = tokio::time::timeout(wait, pending_feed.next())
            .await
            .expect("pending notification")
            .unwrap()
            .unwrap();
        assert_eq!(tx.hash.as_ref(), Some(hash));
    }

    // Both go into block 1.
    let mut net = LocalNet::new(vec![driver(chain, Some(dev::validator_key()))]);
    net.run_for(10);
    assert_eq!(net.height(0), 1);

    // The recipient's history, newest first, a page of one at a time.
    let mut seen = Vec::new();
    let mut page = serde_json::json!({ "limit": 1 });
    loop {
        let history: AddressHistoryJson = ws
            .request(
                "nexora_getTransactionsByAddress",
                rpc_params![to.to_hex(), page.clone()],
            )
            .await
            .unwrap();
        for t in &history.transactions {
            let fee = t.fee.as_ref().unwrap();
            let burned = u128::from(nexora::economics::TRANSFER_GAS) * u128::from(base);
            assert_eq!(fee.burned, burned.to_string());
            let paid: u128 = fee.paid.parse().unwrap();
            let tip: u128 = fee.tip.parse().unwrap();
            assert_eq!(paid, burned + tip);
            assert!(tip > 0);
            seen.push(t.transaction.hash.clone().unwrap());
        }
        match history.next {
            Some(next) => page = serde_json::json!({ "limit": 1, "before": next }),
            None => break,
        }
    }
    sent.reverse();
    assert_eq!(seen, sent);
    // The sender's history holds the same two; a stranger has none.
    let sender: AddressHistoryJson = ws
        .request(
            "nexora_getTransactionsByAddress",
            rpc_params![from.to_hex()],
        )
        .await
        .unwrap();
    assert_eq!(sender.transactions.len(), 2);
    assert!(sender.next.is_none());
    let stranger = Address::from_public_key(&PrivateKey::from_bytes(&[7; 32]).public_key());
    let none: AddressHistoryJson = ws
        .request(
            "nexora_getTransactionsByAddress",
            rpc_params![stranger.to_hex()],
        )
        .await
        .unwrap();
    assert!(none.transactions.is_empty());

    let history: FeeHistoryJson = ws
        .request("nexora_feeHistory", rpc_params![5])
        .await
        .unwrap();
    assert_eq!(history.blocks.len(), 1);
    let b = &history.blocks[0];
    assert_eq!((b.height, b.tx_count, b.base_fee), (1, 2, base));
    assert_eq!(b.median_tip, Some(fee.gas_price - base));
    assert_eq!(b.min_tip, b.median_tip);
    // Block 1 was far under the gas target: still no tip, so suggestions
    // do not feed on their own headroom.
    let again: FeeSuggestionJson = ws
        .request("nexora_suggestFee", rpc_params![])
        .await
        .unwrap();
    assert_eq!(again.tip, 0);
    let account: AccountJson = ws
        .request("nexora_getAccount", rpc_params![from.to_hex()])
        .await
        .unwrap();
    assert_eq!((account.nonce, account.next_nonce), (2, 2));

    handle.stop().unwrap();
}

/// A fresh node fetches a snapshot over HTTP from a validator, verifies it
/// against the trusted block hash, restores and then follows the network.
#[tokio::test]
async fn fresh_node_syncs_from_a_snapshot_and_follows() {
    let (keys, genesis, config) = validators(4);
    let dir = tempfile::tempdir().unwrap();
    let nodes = keys
        .into_iter()
        .enumerate()
        .map(|(i, key)| {
            let storage = RedbStorage::open(dir.path().join(format!("v{i}.redb"))).unwrap();
            let chain = Blockchain::bootstrap(config.clone(), genesis.clone(), storage).unwrap();
            driver(shared(chain), Some(key))
        })
        .collect();
    let mut net = LocalNet::new(nodes);
    net.run_for(8_000);
    let server = net.chain(0);
    let (height, trusted, snapshot) = {
        let chain = server.lock().unwrap();
        (chain.height(), chain.tip().hash(), chain.snapshot())
    };
    assert!(height >= 5, "{height}");

    let cache = SnapshotCache::new();
    cache.insert(nexora::snapshot::EncodedSnapshot::new(&snapshot));
    let (handle, addr) = rpc::start("127.0.0.1:0".parse().unwrap(), server, None, cache)
        .await
        .unwrap();
    let client = RpcClient::new(&format!("http://{addr}")).unwrap();

    // The wrong checkpoint is refused, whether hash or height.
    let err = snapshots::fetch(&client, &config.chain_id, height, Hash::compute(b"x"))
        .await
        .unwrap_err();
    assert!(err.contains("trusted"), "{err}");
    let err = snapshots::fetch(&client, &config.chain_id, height + 1, trusted)
        .await
        .unwrap_err();
    assert!(err.contains("no snapshot"), "{err}");

    let fetched = snapshots::fetch(&client, &config.chain_id, height, trusted)
        .await
        .unwrap();
    handle.stop().unwrap();
    let restored = Blockchain::restore(
        config,
        genesis,
        RedbStorage::open(dir.path().join("observer.redb")).unwrap(),
        fetched,
        trusted,
    )
    .unwrap();
    assert_eq!(restored.height(), height);

    // Join the network as an observer.
    let observer = net.nodes.len();
    net.nodes.push(driver(shared(restored), None));
    net.nodes[observer].start(net.now);
    for peer in 0..observer {
        net.nodes[observer].peer_connected(peer);
        net.nodes[peer].peer_connected(observer);
    }
    net.run_for(5_000);

    let observed = net.height(observer);
    assert!(observed >= height + 3, "{observed} vs {height}");
    let at = |i: usize| {
        let chain = net.chain(i);
        let chain = chain.lock().unwrap();
        let block = chain.block_by_height(observed).unwrap().unwrap();
        (block.hash(), chain.state.state_root())
    };
    assert_eq!(at(observer).0, at(0).0);
    // Blocks before the snapshot were never fetched.
    let chain = net.chain(observer);
    assert!(chain.lock().unwrap().block_by_height(1).unwrap().is_none());
}

/// A node restored from a snapshot fetches the history below it from a
/// peer's RPC, verifying every block, until its address history matches
/// the peer's. Pointed at a peer that holds no older blocks, it gives up.
#[tokio::test(flavor = "multi_thread")]
async fn a_restored_node_backfills_its_history_over_rpc() {
    use nexora::node::backfill::run_backfiller;
    use nexora::node::metrics::Metrics;

    let dir = tempfile::tempdir().unwrap();
    let chain = shared(dev_chain_on(
        RedbStorage::open(dir.path().join("source.redb")).unwrap(),
    ));
    let mut net = LocalNet::new(vec![driver(chain, Some(dev::validator_key()))]);
    let mut load = TransferLoad {
        faucet: dev::faucet_key(),
        nonce: 0,
        next: 0,
        accounts: 50,
        per_block: 3,
    };
    load.grow_to(&mut net, 150);
    let server = net.chain(0);
    let (height, trusted, snapshot) = {
        let chain = server.lock().unwrap();
        (chain.height(), chain.tip().hash(), chain.snapshot())
    };
    let (config, genesis) = dev::genesis(GENESIS_MS).into_parts().unwrap();
    let cache = SnapshotCache::new();
    cache.insert(nexora::snapshot::EncodedSnapshot::new(&snapshot));
    let (handle, addr) = rpc::start("127.0.0.1:0".parse().unwrap(), server.clone(), None, cache)
        .await
        .unwrap();
    let client = RpcClient::new(&format!("http://{addr}")).unwrap();
    let bytes = snapshots::fetch_bytes(&client, &config.chain_id, height, trusted)
        .await
        .unwrap();
    let restore = |name: &str| {
        let storage = RedbStorage::open(dir.path().join(name)).unwrap();
        shared(
            Blockchain::restore_encoded(config.clone(), genesis.clone(), storage, &bytes, trusted)
                .unwrap(),
        )
    };

    let restored = restore("restored.redb");
    let faucet = Address::from_public_key(&dev::faucet_key().public_key());
    let history = |chain: &SharedChain<RedbStorage>| -> Vec<Hash> {
        chain
            .lock()
            .unwrap()
            .address_history(faucet, None, 1_000)
            .unwrap()
            .iter()
            .map(|(block, index, _)| block.transactions[*index].hash())
            .collect()
    };
    assert!(history(&restored).len() < 10);

    let metrics = Arc::new(Metrics::new());
    tokio::time::timeout(
        std::time::Duration::from_secs(60),
        run_backfiller(restored.clone(), client, 0, metrics.clone()),
    )
    .await
    .expect("backfill finishes");
    handle.stop().unwrap();
    let expected = history(&server);
    assert!(expected.len() > 300, "{}", expected.len());
    assert_eq!(history(&restored), expected);
    assert_eq!(restored.lock().unwrap().earliest_block().unwrap(), Some(1));
    assert_eq!(metrics.backfilled(), height - 1);

    // A peer restored from the same snapshot holds nothing below it.
    let bare = restore("bare.redb");
    let (handle, addr) = rpc::start(
        "127.0.0.1:0".parse().unwrap(),
        bare.clone(),
        None,
        SnapshotCache::new(),
    )
    .await
    .unwrap();
    let other = restore("other.redb");
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        run_backfiller(
            other.clone(),
            RpcClient::new(&format!("http://{addr}")).unwrap(),
            0,
            Arc::new(Metrics::new()),
        ),
    )
    .await
    .expect("a backfill with nothing to fetch gives up");
    handle.stop().unwrap();
    assert_eq!(
        other.lock().unwrap().earliest_block().unwrap(),
        Some(height)
    );
}

/// New blocks and heads arrive over WebSocket as the chain grows.
#[tokio::test]
async fn websocket_subscriptions_stream_new_blocks() {
    use jsonrpsee::core::client::SubscriptionClientT;
    use jsonrpsee::ws_client::WsClientBuilder;

    let dir = tempfile::tempdir().unwrap();
    let chain = shared(dev_chain(&dir.path().join("chain.redb")));
    let (handle, addr) = rpc::start(
        "127.0.0.1:0".parse().unwrap(),
        chain.clone(),
        None,
        SnapshotCache::new(),
    )
    .await
    .unwrap();
    let client = WsClientBuilder::default()
        .build(format!("ws://{addr}"))
        .await
        .unwrap();
    let mut blocks = client
        .subscribe::<BlockJson, _>(
            "nexora_subscribeNewBlocks",
            rpc_params![],
            "nexora_unsubscribeNewBlocks",
        )
        .await
        .unwrap();
    let mut heads = client
        .subscribe::<HeadJson, _>(
            "nexora_subscribeNewHeads",
            rpc_params![],
            "nexora_unsubscribeNewHeads",
        )
        .await
        .unwrap();

    // Drive the dev validator on a virtual clock, three blocks at a time,
    // while the subscriptions listen.
    let mut net = LocalNet::new(vec![driver(chain.clone(), Some(dev::validator_key()))]);
    let slot = ChainConfig::dev().slot_duration_ms;
    net.run_for(3 * slot + slot / 2);
    let height = chain.lock().unwrap().height();
    assert!(height >= 3, "{height}");

    let wait = std::time::Duration::from_secs(5);
    for expected in 1..=height {
        let block = tokio::time::timeout(wait, blocks.next())
            .await
            .expect("block notification")
            .unwrap()
            .unwrap();
        assert_eq!(block.height, expected);
    }
    let head = tokio::time::timeout(wait, heads.next())
        .await
        .expect("head notification")
        .unwrap()
        .unwrap();
    assert!(head.height >= 1);
    handle.stop().unwrap();
}

/// Four validators, each reachable only through its own sentry; the
/// sentries are fully meshed and relay. Consensus still finalizes, and a
/// transfer submitted at one sentry is included.
#[test]
fn validators_behind_sentries_finalize_through_relays() {
    let (keys, genesis, config) = validators(4);
    let mut nodes = Vec::new();
    for key in keys {
        let chain = shared(Blockchain::new(config.clone(), genesis.clone()).unwrap());
        nodes.push(driver(chain, Some(key)));
    }
    for _ in 0..4 {
        let chain = shared(Blockchain::new(config.clone(), genesis.clone()).unwrap());
        let mut c = DriverConfig::for_chain(&config.chain_id, config.slot_duration_ms);
        c.relay = true;
        nodes.push(Driver::new(chain, None, c));
    }
    // Validator i <-> sentry 4 + i; sentries meshed; no validator-validator links.
    let mut links: Vec<(usize, usize)> = (0..4).map(|i| (i, 4 + i)).collect();
    for a in 4..8 {
        for b in a + 1..8 {
            links.push((a, b));
        }
    }
    let mut net = LocalNet::with_links(nodes, &links);

    let faucet = dev::faucet_key();
    let recipient = Address::from_public_key(&PrivateKey::from_bytes(&[77; 32]).public_key());
    let tx = TransactionBuilder::new(0, ClusterId::AFRICA)
        .chain_id(config.chain_id.clone())
        .to(recipient)
        .value(Account::nxr_to_base(5))
        .sign(&faucet);
    net.nodes[5].submit_transaction(tx).unwrap();

    net.run_for(10_000);
    for i in 0..8 {
        assert!(net.height(i) >= 5, "node {i} at {}", net.height(i));
    }
    net.assert_agreement();
    let chain = net.chain(0);
    assert_eq!(
        chain.lock().unwrap().state.balance_of(&recipient),
        Account::nxr_to_base(5)
    );

    // Without relaying, the same topology cannot reach a quorum.
    let (keys, genesis, config) = validators(4);
    let mut nodes = Vec::new();
    for key in keys {
        nodes.push(driver(
            shared(Blockchain::new(config.clone(), genesis.clone()).unwrap()),
            Some(key),
        ));
    }
    for _ in 0..4 {
        nodes.push(driver(
            shared(Blockchain::new(config.clone(), genesis.clone()).unwrap()),
            None,
        ));
    }
    let mut net = LocalNet::with_links(nodes, &links);
    net.run_for(5_000);
    assert_eq!(net.height(0), 0);
}

/// One HTTP/1.1 request over a fresh connection: (status, body).
async fn http(addr: std::net::SocketAddr, method: &str, path: &str, body: &str) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    let status = response[9..12].parse().unwrap();
    let body = response
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap();
    (status, body)
}

#[tokio::test]
async fn faucet_and_explorer_serve_the_chain() {
    use nexora::node::{explorer, faucet};
    let dir = tempfile::tempdir().unwrap();
    let chain = shared(dev_chain(&dir.path().join("chain.redb")));
    let (_handle, rpc_addr) = rpc::start(
        "127.0.0.1:0".parse().unwrap(),
        chain.clone(),
        None,
        SnapshotCache::new(),
    )
    .await
    .unwrap();
    let rpc_url = format!("http://{rpc_addr}");

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let faucet_addr = listener.local_addr().unwrap();
    let config = faucet::FaucetConfig {
        key: dev::faucet_key(),
        rpc: rpc_url.clone(),
        amount: Account::nxr_to_base(100),
        cooldown: std::time::Duration::from_secs(3600),
        max_per_hour: 2,
        cluster: ClusterId::AFRICA,
        trust_proxy: false,
    };
    tokio::spawn(faucet::serve_on(listener, config));

    let (status, page) = http(faucet_addr, "GET", "/", "").await;
    assert_eq!(status, 200);
    assert!(page.contains("100 NXR per claim"), "{page}");

    let (status, _) = http(faucet_addr, "POST", "/api/claim", r#"{"address":"nope"}"#).await;
    assert_eq!(status, 400);

    // First claim goes out; it lands in the mempool, not yet in a block.
    let a = Address::from_public_key(&PrivateKey::from_bytes(&[21; 32]).public_key());
    let claim = format!(r#"{{"address":"{}"}}"#, a.to_hex());
    let (status, body) = http(faucet_addr, "POST", "/api/claim", &claim).await;
    assert_eq!(status, 200, "{body}");
    let sent: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(sent["amount"], "100");
    assert_eq!(chain.lock().unwrap().mempool.len(), 1);

    // The same client is told to wait, even for another address.
    let (status, _) = http(faucet_addr, "POST", "/api/claim", &claim).await;
    assert_eq!(status, 429);
    let b = Address::from_public_key(&PrivateKey::from_bytes(&[22; 32]).public_key());
    let other = format!(r#"{{"address":"{}"}}"#, b.to_hex());
    let (status, _) = http(faucet_addr, "POST", "/api/claim", &other).await;
    assert_eq!(status, 429);

    // The explorer forwards reads and refuses everything else.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let explorer_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        explorer::serve_on(listener, &rpc_url, explorer::ExplorerLimits::default()).await
    });
    let (status, page) = http(explorer_addr, "GET", "/", "").await;
    assert_eq!(status, 200);
    assert!(page.contains("Nexora explorer"));
    let (status, body) = http(explorer_addr, "POST", "/api/nexora_head", "[]").await;
    assert_eq!(status, 200);
    let head: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(head["result"]["chain_id"], "nexora-dev");
    assert_eq!(head["result"]["mempool_size"], 1);
    let tx_hash = sent["tx_hash"].as_str().unwrap();
    let (_, body) = http(
        explorer_addr,
        "POST",
        "/api/nexora_getTransaction",
        &format!(r#"["{tx_hash}"]"#),
    )
    .await;
    let lookup: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(lookup["result"]["transaction"]["to"], a.to_hex());
    let (status, _) = http(explorer_addr, "POST", "/api/nexora_sendTransaction", "[{}]").await;
    assert_eq!(status, 400);
}

/// A public RPC endpoint refuses calls past a client's rate, oversized
/// batches, and connections past the per-IP cap, and keeps serving
/// everyone else.
#[tokio::test]
async fn rpc_limits_hold_off_a_greedy_client() {
    use nexora::node::rpc_limits::{RpcLimits, LIMIT_EXCEEDED};
    use tokio::io::AsyncReadExt;

    let chain = shared(
        Blockchain::new(
            ChainConfig::dev(),
            dev::genesis(GENESIS_MS).into_parts().unwrap().1,
        )
        .unwrap(),
    );
    let limits = RpcLimits {
        calls_per_second: 5,
        max_batch: 3,
        max_connections_per_ip: 2,
        exempt_loopback: false,
        ..RpcLimits::default()
    };
    let (handle, addr) = rpc::start_with_limits(
        "127.0.0.1:0".parse().unwrap(),
        chain,
        None,
        SnapshotCache::new(),
        limits,
    )
    .await
    .unwrap();
    let head = r#"{"jsonrpc":"2.0","id":1,"method":"nexora_head","params":[]}"#;

    // A burst of twice the rate, then refusals.
    for i in 0..10 {
        let (status, body) = http(addr, "POST", "/", head).await;
        assert_eq!(status, 200);
        assert!(body.contains("\"result\""), "call {i}: {body}");
    }
    let (_, body) = http(addr, "POST", "/", head).await;
    assert!(body.contains(&LIMIT_EXCEEDED.to_string()), "{body}");

    // Batches longer than the limit are refused whole.
    tokio::time::sleep(std::time::Duration::from_millis(1_000)).await;
    let batch = format!("[{head},{head},{head},{head}]");
    let (_, body) = http(addr, "POST", "/", &batch).await;
    assert!(!body.contains("\"result\""), "{body}");

    // Two idle connections fill this client's share; a third is closed.
    let _idle: Vec<_> =
        futures::future::join_all((0..2).map(|_| tokio::net::TcpStream::connect(addr)))
            .await
            .into_iter()
            .map(Result::unwrap)
            .collect();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let mut third = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 1];
    let read = tokio::time::timeout(std::time::Duration::from_secs(2), third.read(&mut buf))
        .await
        .expect("the refused connection was left open");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");

    handle.stop().unwrap();
}

/// A client that trusts only the validator commitment from one node checks
/// a balance served by another, and catches a node that lies about it.
#[tokio::test]
async fn an_account_read_over_rpc_is_verified_against_trusted_validators() {
    use nexora::node::rpc::AccountProofJson;
    let mut net = memory_net(4);
    net.run_for(4_000);
    let faucet = Address::from_public_key(&dev::faucet_key().public_key());

    let (handle, addr) = rpc::start(
        "127.0.0.1:0".parse().unwrap(),
        net.chain(1),
        None,
        SnapshotCache::new(),
    )
    .await
    .unwrap();
    let client = HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .unwrap();
    let answer: AccountProofJson = client
        .request("nexora_getAccountProof", rpc_params![faucet.to_hex()])
        .await
        .unwrap();

    // The commitment comes from another node (here, node 0's chain).
    let trusted = {
        let chain = net.chain(0);
        let chain = chain.lock().unwrap();
        nexora::light::voters_commitment(&nexora::light::voters_of(chain.tip_voters()))
    };
    let chain_id = ChainConfig::dev().chain_id;
    let proof = answer.decode().unwrap();
    let account = proof.verify(&chain_id, &trusted).unwrap();
    assert_eq!(account.balance, Account::nxr_to_base(1_000));
    assert_eq!(answer.balance, Some(account.balance.to_string()));
    let head: HeadJson = client.request("nexora_head", rpc_params![]).await.unwrap();
    assert_eq!(head.voters_commitment, format!("0x{}", trusted.to_hex()));

    // A node that inflates the balance cannot make it verify.
    let mut lie = proof.clone();
    lie.account.as_mut().unwrap().balance *= 2;
    assert!(lie.verify(&chain_id, &trusted).is_err());

    // A recent height is proven from the state kept for it; one that was
    // never finalized here is refused.
    let past = proof.header.height - 1;
    let answer: AccountProofJson = client
        .request("nexora_getAccountProof", rpc_params![faucet.to_hex(), past])
        .await
        .unwrap();
    let old = answer.decode().unwrap();
    assert_eq!(old.header.height, past);
    assert_eq!(
        old.verify(&chain_id, &trusted).unwrap().balance,
        Account::nxr_to_base(1_000)
    );
    let refused = client
        .request::<AccountProofJson, _>(
            "nexora_getAccountProof",
            rpc_params![faucet.to_hex(), 1_000_000u64],
        )
        .await
        .unwrap_err();
    assert!(refused.to_string().contains("not kept"), "{refused}");

    handle.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_light_client_follows_a_node_over_rpc() {
    use nexora::light::{TrustedState, Update};
    use nexora::node::rpc::LightBlockJson;
    let mut net = memory_net(4);
    net.run_for(3_000);

    let (handle, addr) = rpc::start(
        "127.0.0.1:0".parse().unwrap(),
        net.chain(1),
        None,
        SnapshotCache::new(),
    )
    .await
    .unwrap();
    let client = HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .unwrap();
    let fetch = || async {
        let answer: LightBlockJson = client
            .request("nexora_getLightBlock", rpc_params![])
            .await
            .unwrap();
        (answer.decode().unwrap(), answer)
    };

    // Anchor on node 0's word for the validators, as a user would.
    let trusted = {
        let chain = net.chain(0);
        let chain = chain.lock().unwrap();
        nexora::light::voters_commitment(&nexora::light::voters_of(chain.tip_voters()))
    };
    let chain_id = ChainConfig::dev().chain_id;
    let (block, answer) = fetch().await;
    assert_eq!(answer.voters_commitment, format!("0x{}", trusted.to_hex()));
    let mut trust = TrustedState::anchor(&block, &chain_id, &trusted).unwrap();
    let anchored = trust.height;

    // The chain moves on; the client catches up in one step.
    net.run_for(3_000);
    let (block, _) = fetch().await;
    let update = trust
        .update(&block, block.header.timestamp + 1, 3_600_000)
        .unwrap();
    assert!(trust.height > anchored);
    assert!(matches!(update, Update::Next | Update::Skipped { .. }));

    handle.stop().unwrap();
}

/// Keeps a stream of transfers from the dev faucet going to `accounts`
/// genesis holders, spread over the whole set.
struct TransferLoad {
    faucet: PrivateKey,
    nonce: u64,
    next: u64,
    accounts: u64,
    per_block: usize,
}

impl TransferLoad {
    /// Grow the single-validator `net` to `height`, offering `per_block`
    /// transfers before each slot.
    fn grow_to<S: Storage + Send + 'static>(&mut self, net: &mut LocalNet<S>, height: u64) {
        let chain = net.chain(0);
        while net.height(0) < height {
            let slot = {
                let mut c = chain.lock().unwrap();
                let gas_price = c.next_base_fee() * 2 + 1;
                for _ in 0..self.per_block {
                    let tx = TransactionBuilder::new(self.nonce, ClusterId::AFRICA)
                        .chain_id(c.config.chain_id.clone())
                        .to(genesis_holder(self.next % self.accounts))
                        .value(1)
                        .gas_price(gas_price)
                        .sign(&self.faucet);
                    if c.add_transaction(tx).is_err() {
                        break; // the pool holds enough of ours for now
                    }
                    self.nonce += 1;
                    self.next += 7_919;
                }
                c.config.slot_duration_ms
            };
            net.run_for(slot);
        }
    }
}

fn genesis_holder(i: u64) -> Address {
    let hash = Hash::compute(&i.to_be_bytes());
    let mut address = [0u8; 20];
    address.copy_from_slice(&hash.as_bytes()[..20]);
    Address(address)
}

/// How long a fresh node takes to join a chain with many accounts from a
/// snapshot (P7 exit: under 30 minutes): download and verify the snapshot
/// over real HTTP, restore it into redb, restart on it, then sync the
/// blocks made since through the driver's sync path, commits verified.
///
/// Ignored by default. Run in release, sized by environment variables:
///
/// ```text
/// NEXORA_SYNC_ACCOUNTS=1000000 NEXORA_SYNC_BLOCKS=1000 NEXORA_SYNC_TXS=50 \
/// NEXORA_SYNC_CACHE_MB=64 cargo test --release --test node -- --ignored --nocapture snapshot_sync_at_scale
/// ```
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn snapshot_sync_at_scale() {
    use nexora::genesis::GenesisAccount;
    use nexora::node::SyncRequest;
    use std::time::Instant;

    let setting = |name: &str, default: u64| -> u64 {
        std::env::var(name)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    };
    let accounts = setting("NEXORA_SYNC_ACCOUNTS", 100_000);
    let blocks = setting("NEXORA_SYNC_BLOCKS", 1_000);
    let per_block = setting("NEXORA_SYNC_TXS", 50) as usize;
    let cache_mb = setting(
        "NEXORA_SYNC_CACHE_MB",
        (nexora::storage::DEFAULT_CACHE_BYTES >> 20) as u64,
    );
    let open = |path: &Path| RedbStorage::open_with_cache(path, (cache_mb as usize) << 20).unwrap();
    let report = |label: &str, started: Instant, detail: String| {
        let seconds = started.elapsed().as_secs_f64();
        println!("{label:<40} {seconds:>9.2} s  {detail}");
        seconds
    };
    println!(
        "\nsnapshot sync: {accounts} accounts, {blocks} blocks to catch up, \
         up to {per_block} transfers per block, {cache_mb} MiB redb cache\n"
    );

    let dir = tempfile::tempdir().unwrap();
    let (config, mut genesis) = dev::genesis(GENESIS_MS).into_parts().unwrap();
    genesis
        .accounts
        .extend((0..accounts).map(|i| GenesisAccount {
            address: genesis_holder(i),
            balance: 1_000 + u128::from(i),
        }));

    // The serving node (not part of the measurement).
    let started = Instant::now();
    let storage = open(&dir.path().join("source.redb"));
    let chain = Blockchain::bootstrap(config.clone(), genesis.clone(), storage).unwrap();
    report("setup: genesis", started, format!("{accounts} accounts"));
    let mut net = LocalNet::new(vec![driver(shared(chain), Some(dev::validator_key()))]);
    let mut load = TransferLoad {
        faucet: dev::faucet_key(),
        nonce: 0,
        next: 0,
        accounts: accounts.max(1),
        per_block,
    };
    let started = Instant::now();
    load.grow_to(&mut net, 10);
    report("setup: first 10 blocks", started, String::new());

    let source = net.chain(0);
    let started = Instant::now();
    let (height, trusted, snapshot) = {
        let chain = source.lock().unwrap();
        (chain.height(), chain.tip().hash(), chain.snapshot())
    };
    let encoded = nexora::snapshot::EncodedSnapshot::new(&snapshot);
    drop(snapshot);
    report(
        "server: take and encode the snapshot",
        started,
        format!(
            "height {height}, {:.1} MB, {} chunks",
            encoded.bytes.len() as f64 / 1e6,
            encoded.chunk_count()
        ),
    );
    let cache = SnapshotCache::new();
    cache.insert(encoded);

    let started = Instant::now();
    load.grow_to(&mut net, height + blocks);
    let tip = net.height(0);
    let included = load.nonce;
    report(
        "setup: blocks made since the snapshot",
        started,
        format!("tip {tip}, {included} transfers offered in all"),
    );

    let (handle, addr) = rpc::start("127.0.0.1:0".parse().unwrap(), source.clone(), None, cache)
        .await
        .unwrap();
    let client = RpcClient::new(&format!("http://{addr}")).unwrap();

    // ── The fresh node ──────────────────────────────────────────────────
    let started = Instant::now();
    let fetched = snapshots::fetch_bytes(&client, &config.chain_id, height, trusted)
        .await
        .unwrap();
    let fetch = report(
        "fresh: download, check the block",
        started,
        "over HTTP on loopback".to_string(),
    );
    handle.stop().unwrap();

    let observer_path = dir.path().join("observer.redb");
    let started = Instant::now();
    let restored = Blockchain::restore_encoded(
        config.clone(),
        genesis,
        open(&observer_path),
        &fetched,
        trusted,
    )
    .unwrap();
    let restore = report(
        "fresh: decode, verify, restore into redb",
        started,
        "streamed".to_string(),
    );
    drop((restored, fetched));

    let started = Instant::now();
    let reopened = Blockchain::open(config, open(&observer_path)).unwrap();
    let reopen = report(
        "fresh: restart on the restored store",
        started,
        String::new(),
    );
    assert_eq!(reopened.height(), height);

    let observer = shared(reopened);
    let mut syncing = driver(observer.clone(), None);
    let started = Instant::now();
    loop {
        let from = observer.lock().unwrap().height() + 1;
        if from > tip {
            break;
        }
        let response = net.nodes[0].handle_sync_request(&SyncRequest {
            from_height: from,
            max_blocks: u32::MAX,
        });
        syncing.handle_sync_response(net.now, response);
        assert!(
            observer.lock().unwrap().height() >= from,
            "sync stalled at {from}"
        );
    }
    let catch_up = report(
        "fresh: sync the blocks since",
        started,
        format!(
            "{} blocks, {:.0} blocks/s",
            tip - height,
            (tip - height) as f64 / started.elapsed().as_secs_f64()
        ),
    );

    let root = |chain: &SharedChain<RedbStorage>| chain.lock().unwrap().state.state_root();
    assert_eq!(root(&observer), root(&source));
    println!(
        "\nfresh node joined in {:.1} s (download {fetch:.1} + restore {restore:.1} \
         + sync {catch_up:.1}); a restart on it takes {reopen:.1} s\n",
        fetch + restore + catch_up
    );
}
