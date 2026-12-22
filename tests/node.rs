//! Node-level tests: slot-driven production, restart durability on redb, and
//! the JSON-RPC API over real HTTP.

use jsonrpsee::core::client::ClientT;
use jsonrpsee::http_client::HttpClientBuilder;
use jsonrpsee::rpc_params;
use nexora::chain::Blockchain;
use nexora::config::ChainConfig;
use nexora::crypto::{Address, PrivateKey};
use nexora::genesis::GenesisConfig;
use nexora::node::rpc::{AccountJson, BlockJson, HeadJson, TransactionJson, ValidatorJson};
use nexora::node::{dev, rpc, GenesisFile, Node, TickOutcome};
use nexora::storage::{InMemoryStorage, RedbStorage};
use nexora::types::account::Account;
use nexora::types::cluster::ClusterId;
use nexora::types::transaction::TransactionBuilder;
use nexora::types::validator::ValidatorInfo;
use std::path::Path;

const GENESIS_MS: u64 = 1_700_000_000_000;

fn dev_chain(path: &Path) -> Blockchain<RedbStorage> {
    let (config, genesis) = dev::genesis(GENESIS_MS).into_parts().unwrap();
    Blockchain::bootstrap(config, genesis, RedbStorage::open(path).unwrap()).unwrap()
}

fn slot_time(slot: u64) -> u64 {
    GENESIS_MS + slot * ChainConfig::dev().slot_duration_ms + 1
}

#[test]
fn dev_node_produces_one_block_per_slot() {
    let dir = tempfile::tempdir().unwrap();
    let node = Node::new(
        dev_chain(&dir.path().join("chain.redb")),
        Some(dev::validator_key()),
    );

    assert_eq!(
        node.tick(GENESIS_MS - 1).unwrap(),
        TickOutcome::BeforeGenesis
    );
    assert_eq!(
        node.tick(slot_time(0)).unwrap(),
        TickOutcome::SlotAlreadyFilled { slot: 0 },
        "slot 0 belongs to genesis"
    );
    for (i, slot) in [1u64, 2, 3, 7, 8].into_iter().enumerate() {
        assert_eq!(
            node.tick(slot_time(slot)).unwrap(),
            TickOutcome::Produced {
                height: i as u64 + 1,
                slot,
                txs: 0
            }
        );
        // A second tick in the same slot does nothing.
        assert_eq!(
            node.tick(slot_time(slot) + 5).unwrap(),
            TickOutcome::SlotAlreadyFilled { slot }
        );
    }

    let chain = node.chain();
    let chain = chain.lock().unwrap();
    assert_eq!(chain.height(), 5);
    // Each block is committed on the first tick after it was produced (here,
    // the repeat tick in the same slot), so all five are final.
    assert_eq!(chain.finalized_height(), 5);
}

#[test]
fn dev_node_survives_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("chain.redb");
    let tip_hash = {
        let node = Node::new(dev_chain(&path), Some(dev::validator_key()));
        for slot in 1..=4 {
            node.tick(slot_time(slot)).unwrap();
        }
        let chain = node.chain();
        let hash = chain.lock().unwrap().tip().hash();
        hash
    };

    let reopened = Blockchain::open(ChainConfig::dev(), RedbStorage::open(&path).unwrap()).unwrap();
    assert_eq!(reopened.height(), 4);
    assert_eq!(reopened.tip().hash(), tip_hash);

    let node = Node::new(reopened, Some(dev::validator_key()));
    assert_eq!(
        node.tick(slot_time(20)).unwrap(),
        TickOutcome::Produced {
            height: 5,
            slot: 20,
            txs: 0
        }
    );
}

#[test]
fn non_validator_node_never_produces() {
    let dir = tempfile::tempdir().unwrap();
    let node = Node::new(dev_chain(&dir.path().join("chain.redb")), None);
    assert!(matches!(
        node.tick(slot_time(1)).unwrap(),
        TickOutcome::NotOurSlot { slot: 1, .. }
    ));
}

#[test]
fn lone_minority_validator_waits_for_commit() {
    // Two equal validators: one alone holds 50%, short of the ⅔ quorum.
    let a = PrivateKey::from_bytes(&[1; 32]);
    let b = PrivateKey::from_bytes(&[2; 32]);
    let config = ChainConfig::dev();
    let genesis = GenesisConfig::new(config.chain_id.clone(), GENESIS_MS)
        .with_validator(a.public_key(), ClusterId::AFRICA, ValidatorInfo::MIN_STAKE)
        .with_validator(b.public_key(), ClusterId::AFRICA, ValidatorInfo::MIN_STAKE);
    let chain = Blockchain::bootstrap(config, genesis, InMemoryStorage::new()).unwrap();

    let slot = (1..50)
        .find(|&s| {
            chain.expected_producer(s).unwrap().1
                == nexora::types::ValidatorId(Address::from_public_key(&a.public_key()))
        })
        .unwrap();
    let node = Node::new(chain, Some(a));
    assert!(matches!(
        node.tick(slot_time(slot)).unwrap(),
        TickOutcome::Produced { height: 1, .. }
    ));
    assert_eq!(
        node.tick(slot_time(slot + 1)).unwrap(),
        TickOutcome::AwaitingCommit { height: 1 }
    );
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
    let node = Node::new(
        dev_chain(&dir.path().join("chain.redb")),
        Some(dev::validator_key()),
    );
    let (handle, addr) = rpc::start("127.0.0.1:0".parse().unwrap(), node.chain())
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

    // Produce the block that includes it.
    assert_eq!(
        node.tick(slot_time(1)).unwrap(),
        TickOutcome::Produced {
            height: 1,
            slot: 1,
            txs: 1
        }
    );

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
