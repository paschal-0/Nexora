//! Node-level tests: the consensus driver on real chains, multi-validator
//! networks over an in-memory network, restart durability on redb, block
//! sync, and the JSON-RPC API over real HTTP.

use jsonrpsee::core::client::ClientT;
use jsonrpsee::http_client::HttpClientBuilder;
use jsonrpsee::rpc_params;
use nexora::chain::Blockchain;
use nexora::config::ChainConfig;
use nexora::consensus::{Vote, VoteType};
use nexora::crypto::Hash;
use nexora::crypto::{Address, PrivateKey};
use nexora::genesis::GenesisConfig;
use nexora::node::rpc::{AccountJson, BlockJson, HeadJson, TransactionJson, ValidatorJson};
use nexora::node::{
    dev, rpc, Driver, DriverConfig, GenesisFile, NetMessage, Outbound, SharedChain,
};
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
    let (config, genesis) = dev::genesis(GENESIS_MS).into_parts().unwrap();
    Blockchain::bootstrap(config, genesis, RedbStorage::open(path).unwrap()).unwrap()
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

/// Drivers connected by an instant, lossless in-memory network with a
/// virtual clock. Nodes can be taken down (they neither send nor receive).
struct LocalNet<S: Storage> {
    nodes: Vec<Driver<S, usize>>,
    down: HashSet<usize>,
    now: u64,
}

impl<S: Storage + Send + 'static> LocalNet<S> {
    fn new(nodes: Vec<Driver<S, usize>>) -> Self {
        Self::starting_at(nodes, GENESIS_MS + 1)
    }

    fn starting_at(nodes: Vec<Driver<S, usize>>, now: u64) -> Self {
        let mut net = LocalNet {
            nodes,
            down: HashSet::new(),
            now,
        };
        for i in 0..net.nodes.len() {
            net.nodes[i].start(net.now);
            for j in 0..net.nodes.len() {
                if i != j {
                    net.nodes[i].peer_connected(j);
                }
            }
        }
        net.deliver();
        net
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
                        if to != from && !self.down.contains(&to) {
                            self.nodes[to].handle_message(self.now, from, msg.clone());
                        }
                    }
                }
                Outbound::Send(to, msg) => {
                    if !self.down.contains(&to) {
                        self.nodes[to].handle_message(self.now, from, msg);
                    }
                }
                Outbound::Sync(to, request) => {
                    if !self.down.contains(&to) {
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
    let (tip_hash, now) = {
        let chain = shared(dev_chain(&path));
        let mut net = LocalNet::new(vec![driver(chain, Some(dev::validator_key()))]);
        net.run_for(5_000);
        let hash = net.chain(0).lock().unwrap().tip().hash();
        (hash, net.now)
    };

    let reopened = Blockchain::open(ChainConfig::dev(), RedbStorage::open(&path).unwrap()).unwrap();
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
    let reopened = Blockchain::open(ChainConfig::dev(), RedbStorage::open(&path).unwrap()).unwrap();
    let height = reopened.height();
    let restarted = driver(shared(reopened), Some(dev::validator_key()));
    let mut net = LocalNet::starting_at(vec![restarted], GENESIS_MS + 1);
    net.run_for(2_000);
    assert!(net.height(0) >= height + 4, "{} vs {height}", net.height(0));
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
    let (handle, addr) = rpc::start("127.0.0.1:0".parse().unwrap(), chain.clone(), None)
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
