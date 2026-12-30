//! Entry points for fuzzing every decoder that reads bytes from outside.
//!
//! Each function takes arbitrary bytes and must never panic, hang or
//! allocate without bound; where a decoder succeeds it also checks that
//! re-encoding is consistent. The cargo-fuzz targets in `fuzz/` call these,
//! and `tests/fuzz_smoke.rs` runs them over random and mutated inputs on
//! every CI build.
//!
//! | target              | input                                         |
//! |---------------------|-----------------------------------------------|
//! | [`wire_message`]    | a p2p request or response (JSON)              |
//! | [`gossip_message`]  | a gossipsub message (bincode)                 |
//! | [`block`]           | a block from a peer, through full validation  |
//! | [`snapshot`]        | a snapshot download, decoded and verified     |
//! | [`staking_call`]    | transaction data sent to the staking address  |
//! | [`attest_packet`]   | an attestation challenge or answer (UDP)      |
//! | [`transaction_json`]| a transaction submitted over RPC              |
//! | [`light_block`]     | a light block from a node (`nexora light`)    |

use crate::chain::Blockchain;
use crate::node::attest::{Answer, Challenge};
use crate::node::network::{decode_gossip, encode_gossip, WireRequest, WireResponse};
use crate::node::rpc::TransactionJson;
use crate::snapshot::{Snapshot, SnapshotStream};
use crate::staking::StakingCall;
use crate::types::block::Block;
use crate::types::transaction::SignedTransaction;
use std::sync::{Mutex, OnceLock};

/// A p2p message as the network codec would read it.
pub fn wire_message(data: &[u8]) {
    if let Ok(request) = serde_json::from_slice::<WireRequest>(data) {
        let again = serde_json::to_vec(&request).expect("decoded requests re-encode");
        serde_json::from_slice::<WireRequest>(&again).expect("re-encoded requests decode");
    }
    if let Ok(response) = serde_json::from_slice::<WireResponse>(data) {
        let again = serde_json::to_vec(&response).expect("decoded responses re-encode");
        serde_json::from_slice::<WireResponse>(&again).expect("re-encoded responses decode");
    }
}

/// A gossipsub message as the network would decode it. A decoded message
/// re-encodes to the very same bytes: gossip addresses messages by hash,
/// so two encodings of one message would be two messages.
pub fn gossip_message(data: &[u8]) {
    if let Ok(msg) = decode_gossip(data) {
        assert_eq!(encode_gossip(&msg), data, "gossip encoding is canonical");
    }
}

/// A shared chain to validate fuzzed blocks against: the dev chain at
/// genesis. Validation never changes it.
fn dev_chain() -> &'static Mutex<Blockchain> {
    static CHAIN: OnceLock<Mutex<Blockchain>> = OnceLock::new();
    CHAIN.get_or_init(|| {
        let (config, genesis) = crate::node::dev::genesis(1_700_000_000_000)
            .into_parts()
            .expect("dev genesis is valid");
        Mutex::new(Blockchain::new(config, genesis).expect("dev chain bootstraps"))
    })
}

/// A block from a peer, decoded and run through full validation.
pub fn block(data: &[u8]) {
    let Ok(block) = serde_json::from_slice::<Block>(data) else {
        return;
    };
    let chain = dev_chain().lock().unwrap_or_else(|e| e.into_inner());
    let _ = chain.validate_block(&block);
}

/// A snapshot download, decoded and checked against its own block hash (so
/// that everything past the hash check runs too).
pub fn snapshot(data: &[u8]) {
    if let Ok(snapshot) = Snapshot::decode(data) {
        let hash = snapshot.block_hash();
        let _ = snapshot.verify(&snapshot.block.header.chain_id.clone(), hash);
        let again = Snapshot::decode(&snapshot.encode()).expect("re-encoded snapshots decode");
        assert_eq!(again.block_hash(), hash);
        assert_eq!(again.state.state_root(), snapshot.state.state_root());

        // The streaming decoder a restore uses agrees wherever it accepts.
        let chain_id = snapshot.block.header.chain_id.clone();
        if let Ok(mut stream) = SnapshotStream::open(data, &chain_id, hash) {
            let accounts: Result<Vec<_>, _> = stream.by_ref().collect();
            if let (Ok(accounts), Ok((block, tail))) = (accounts, stream.finish()) {
                assert_eq!(block.hash(), hash);
                assert_eq!(accounts, snapshot.state.accounts());
                assert_eq!(tail.total_burned, snapshot.total_burned);
            }
        }
    }
}

/// Transaction data for the staking address.
pub fn staking_call(data: &[u8]) {
    if let Ok(call) = StakingCall::decode(data) {
        let again = StakingCall::decode(&call.encode()).expect("re-encoded calls decode");
        assert_eq!(again.encode(), call.encode());
    }
}

/// An attestation challenge or answer.
pub fn attest_packet(data: &[u8]) {
    if let Some(challenge) = Challenge::decode(data) {
        assert_eq!(Challenge::decode(&challenge.encode()), Some(challenge));
    }
    if let Some(answer) = Answer::decode(data) {
        assert_eq!(Answer::decode(&answer.encode()), Some(answer));
    }
}

/// A transaction as `nexora_sendTransaction` receives it.
pub fn transaction_json(data: &[u8]) {
    if let Ok(json) = serde_json::from_slice::<TransactionJson>(data) {
        if let Ok(tx) = SignedTransaction::try_from(json) {
            let _ = tx.is_valid();
            let back = SignedTransaction::try_from(TransactionJson::from(&tx))
                .expect("a decoded transaction converts back");
            assert_eq!(back.hash(), tx.hash());
        }
    }
}

/// A light block as a light client reads it from a node it does not trust.
pub fn light_block(data: &[u8]) {
    if let Ok(block) = crate::light::LightBlock::decode(data) {
        let _ = block.verify("nexora-dev");
        let again = crate::light::LightBlock::decode(&block.encode())
            .expect("re-encoded light blocks decode");
        assert_eq!(again, block);
    }
}
