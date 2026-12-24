//! JSON-RPC 2.0 API over HTTP.
//!
//! | method                     | params                  | returns            |
//! |----------------------------|-------------------------|--------------------|
//! | `nexora_head`              | none                    | [`HeadJson`]       |
//! | `nexora_getBlockByHeight`  | `[height]`              | [`BlockJson`]/null |
//! | `nexora_getBlockByHash`    | `["0x…"]`               | [`BlockJson`]/null |
//! | `nexora_getAccount`        | `["0x address"]`        | [`AccountJson`]    |
//! | `nexora_getValidators`     | none                    | `[ValidatorJson]`  |
//! | `nexora_getAnchors`        | none                    | `[AnchorJson]`     |
//! | `nexora_sendTransaction`   | `[TransactionJson]`     | tx hash `"0x…"`    |
//!
//! Hashes, addresses, keys and signatures are `0x` hex. Amounts are decimal
//! strings in base units (1 NXR = 10^9).

use super::format::{
    hex0x, parse_address, parse_base_units, parse_hash, parse_hex_bytes, parse_public_key,
    parse_signature,
};
use super::network::TxGossip;
use super::SharedChain;
use crate::chain::Blockchain;
use crate::execution::TransactionReceipt;
use crate::storage::Storage;
use crate::types::block::Block;
use crate::types::cluster::ClusterId;
use crate::types::transaction::SignedTransaction;
use crate::types::validator::{PendingChange, ValidatorInfo, ValidatorStatus};
use jsonrpsee::server::{Server, ServerHandle};
use jsonrpsee::types::ErrorObjectOwned;
use jsonrpsee::RpcModule;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::MutexGuard;

const INVALID_PARAMS: i32 = -32602;
const CHAIN_ERROR: i32 = -32000;

fn invalid_params(msg: impl Into<String>) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(INVALID_PARAMS, msg, None::<()>)
}

fn chain_error(msg: impl Into<String>) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(CHAIN_ERROR, msg, None::<()>)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HeadJson {
    pub chain_id: String,
    pub height: u64,
    pub hash: String,
    pub slot: u64,
    pub epoch: u64,
    pub timestamp: u64,
    pub finalized_height: u64,
    pub mempool_size: usize,
    #[serde(default)]
    pub slot_duration_ms: u64,
    #[serde(default)]
    pub slots_per_epoch: u64,
}

/// A region anchor (see `crate::attestation`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AnchorJson {
    pub id: String,
    pub public_key: String,
    pub cluster: String,
    pub name: String,
}

/// A signed transaction. Used both for submission and in block responses
/// (where `hash` is filled in; on submission it is ignored).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransactionJson {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
    pub chain_id: String,
    pub nonce: u64,
    pub from: String,
    pub to: Option<String>,
    pub value: String,
    pub gas_limit: u64,
    pub gas_price: u64,
    pub data: String,
    pub cluster: String,
    pub public_key: String,
    pub signature: String,
}

impl From<&SignedTransaction> for TransactionJson {
    fn from(tx: &SignedTransaction) -> Self {
        TransactionJson {
            hash: Some(tx.hash().to_hex_0x()),
            chain_id: tx.chain_id.clone(),
            nonce: tx.nonce,
            from: tx.from.to_hex(),
            to: tx.to.map(|a| a.to_hex()),
            value: tx.value.to_string(),
            gas_limit: tx.gas_limit,
            gas_price: tx.gas_price,
            data: hex0x(&tx.data),
            cluster: tx.cluster_id.name().to_lowercase(),
            public_key: hex0x(tx.sender_public_key.to_bytes()),
            signature: hex0x(tx.signature.to_bytes()),
        }
    }
}

impl TryFrom<TransactionJson> for SignedTransaction {
    type Error = String;

    fn try_from(json: TransactionJson) -> Result<Self, String> {
        let tx = SignedTransaction {
            chain_id: json.chain_id,
            nonce: json.nonce,
            from: parse_address(&json.from)?,
            to: json.to.as_deref().map(parse_address).transpose()?,
            value: parse_base_units(&json.value)?,
            gas_limit: json.gas_limit,
            gas_price: json.gas_price,
            data: parse_hex_bytes(&json.data)?,
            cluster_id: json.cluster.parse::<ClusterId>()?,
            sender_public_key: parse_public_key(&json.public_key)?,
            signature: parse_signature(&json.signature)?,
        };
        if let Some(hash) = json.hash {
            if parse_hash(&hash)? != tx.hash() {
                return Err("hash does not match transaction contents".to_string());
            }
        }
        Ok(tx)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReceiptJson {
    pub tx_hash: String,
    pub success: bool,
    pub gas_used: u64,
    pub error: Option<String>,
}

impl From<&TransactionReceipt> for ReceiptJson {
    fn from(r: &TransactionReceipt) -> Self {
        ReceiptJson {
            tx_hash: r.tx_hash.to_hex_0x(),
            success: r.success,
            gas_used: r.gas_used,
            error: r.error.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClusterScoreJson {
    pub cluster: String,
    pub tx_count: u64,
    pub unique_signers: u64,
    pub cross_cluster_tx: u64,
    pub raw_score: u64,
    pub normalized_score_bps: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockJson {
    pub hash: String,
    pub height: u64,
    pub slot: u64,
    pub epoch: u64,
    pub timestamp: u64,
    pub parent_hash: String,
    pub state_root: String,
    pub tx_root: String,
    pub receipts_root: String,
    pub producer: String,
    pub producer_cluster: String,
    pub vrf_output: String,
    /// Validators whose precommits for the parent this block carries.
    pub last_commit_signers: usize,
    pub cluster_scores: Vec<ClusterScoreJson>,
    pub transactions: Vec<TransactionJson>,
    pub receipts: Vec<ReceiptJson>,
}

impl BlockJson {
    fn new(block: &Block, receipts: &[TransactionReceipt]) -> Self {
        let h = &block.header;
        BlockJson {
            hash: block.hash().to_hex_0x(),
            height: h.height,
            slot: h.slot,
            epoch: h.activity_proof.epoch,
            timestamp: h.timestamp,
            parent_hash: h.parent_hash.to_hex_0x(),
            state_root: h.state_root.to_hex_0x(),
            tx_root: h.tx_root.to_hex_0x(),
            receipts_root: h.receipts_root.to_hex_0x(),
            producer: h.producer.0.to_hex(),
            producer_cluster: h.producer_cluster.name().to_lowercase(),
            vrf_output: h.vrf_proof.output.to_hex_0x(),
            last_commit_signers: block.last_commit.as_ref().map_or(0, |c| c.signatures.len()),
            cluster_scores: h
                .activity_proof
                .cluster_scores
                .iter()
                .map(|s| ClusterScoreJson {
                    cluster: s.cluster_id.name().to_lowercase(),
                    tx_count: s.tx_count,
                    unique_signers: s.unique_signers,
                    cross_cluster_tx: s.cross_cluster_tx,
                    raw_score: s.raw_score,
                    normalized_score_bps: s.normalized_score,
                })
                .collect(),
            transactions: block
                .transactions
                .iter()
                .map(TransactionJson::from)
                .collect(),
            receipts: receipts.iter().map(ReceiptJson::from).collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountJson {
    pub address: String,
    pub balance: String,
    pub nonce: u64,
    pub home_cluster: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ValidatorJson {
    pub id: String,
    pub public_key: String,
    pub vrf_public_key: String,
    /// The account that owns the stake and receives rewards.
    pub operator: String,
    pub cluster: String,
    pub stake: String,
    pub status: String,
    /// Epoch a jailing ends or an unbonding completes, if either applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until_epoch: Option<u64>,
    /// Why a jailed validator was slashed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jail_reason: Option<String>,
    /// A change queued for the next epoch boundary: `exit` or `unjail`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<String>,
    pub blocks_produced: u64,
    pub slots_missed: u64,
    pub consecutive_missed: u64,
    /// UDP `host:port` it answers region-attestation challenges on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attest_endpoint: Option<String>,
    /// Region attestation epochs failed in a row.
    #[serde(default)]
    pub failed_attestations: u32,
    /// Network (ASN) anchors last placed it in; 0 if unknown.
    #[serde(default)]
    pub asn: u32,
    /// Sitting out for sharing its ASN with too many cluster peers.
    #[serde(default)]
    pub asn_capped: bool,
}

impl From<&ValidatorInfo> for ValidatorJson {
    fn from(v: &ValidatorInfo) -> Self {
        let status = match v.status {
            ValidatorStatus::Pending => "pending",
            ValidatorStatus::Bonded => "bonded",
            ValidatorStatus::Active => "active",
            ValidatorStatus::Unbonding { .. } => "unbonding",
            ValidatorStatus::Unbonded => "unbonded",
            ValidatorStatus::Jailed { .. } => "jailed",
        };
        let (until_epoch, jail_reason) = match v.status {
            ValidatorStatus::Jailed {
                release_epoch,
                reason,
            } => (Some(release_epoch), Some(reason.name().to_string())),
            ValidatorStatus::Unbonding { completion_epoch } => (Some(completion_epoch), None),
            _ => (None, None),
        };
        ValidatorJson {
            id: v.id.0.to_hex(),
            public_key: hex0x(v.public_key.to_bytes()),
            vrf_public_key: hex0x(v.vrf_public_key.to_bytes()),
            operator: v.operator.to_hex(),
            cluster: v.cluster_id.name().to_lowercase(),
            stake: v.stake.to_string(),
            status: status.to_string(),
            until_epoch,
            jail_reason,
            pending: v.pending.map(|p| {
                match p {
                    PendingChange::Exit => "exit",
                    PendingChange::Unjail => "unjail",
                }
                .to_string()
            }),
            blocks_produced: v.blocks_produced,
            slots_missed: v.slots_missed,
            consecutive_missed: v.consecutive_missed,
            attest_endpoint: v.attest_endpoint.clone(),
            failed_attestations: v.failed_attestations,
            asn: v.asn,
            asn_capped: v.asn_capped,
        }
    }
}

trait Hex0x {
    fn to_hex_0x(&self) -> String;
}

impl Hex0x for crate::crypto::Hash {
    fn to_hex_0x(&self) -> String {
        format!("0x{}", self.to_hex())
    }
}

fn lock<S: Storage>(chain: &SharedChain<S>) -> MutexGuard<'_, Blockchain<S>> {
    chain
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn block_json<S: Storage>(
    chain: &Blockchain<S>,
    block: Option<Block>,
) -> Result<Option<BlockJson>, ErrorObjectOwned> {
    let Some(block) = block else {
        return Ok(None);
    };
    let receipts = chain
        .receipts_by_block_hash(block.hash())
        .map_err(chain_error)?
        .unwrap_or_default();
    Ok(Some(BlockJson::new(&block, &receipts)))
}

/// Build the RPC method table over a shared chain.
/// `gossip`, when given, receives every transaction `nexora_sendTransaction`
/// accepts, so the network service can forward it to peers.
pub fn rpc_module<S>(chain: SharedChain<S>, gossip: Option<TxGossip>) -> RpcModule<SharedChain<S>>
where
    S: Storage + Send + 'static,
{
    let mut module = RpcModule::new(chain);

    module
        .register_method("nexora_head", |_, chain, _| {
            let chain = lock(chain);
            let tip = chain.tip();
            Ok::<_, ErrorObjectOwned>(HeadJson {
                chain_id: chain.config.chain_id.clone(),
                height: tip.header.height,
                hash: tip.hash().to_hex_0x(),
                slot: tip.header.slot,
                epoch: tip.header.slot / chain.config.slots_per_epoch,
                timestamp: tip.header.timestamp,
                finalized_height: chain.finalized_height(),
                mempool_size: chain.mempool.len(),
                slot_duration_ms: chain.config.slot_duration_ms,
                slots_per_epoch: chain.config.slots_per_epoch,
            })
        })
        .expect("unique method name");

    module
        .register_method("nexora_getBlockByHeight", |params, chain, _| {
            let height: u64 = params.one()?;
            let chain = lock(chain);
            let block = chain.block_by_height(height).map_err(chain_error)?;
            block_json(&chain, block)
        })
        .expect("unique method name");

    module
        .register_method("nexora_getBlockByHash", |params, chain, _| {
            let hash: String = params.one()?;
            let hash = parse_hash(&hash).map_err(invalid_params)?;
            let chain = lock(chain);
            let block = chain.block_by_hash(hash).map_err(chain_error)?;
            block_json(&chain, block)
        })
        .expect("unique method name");

    module
        .register_method("nexora_getAccount", |params, chain, _| {
            let address: String = params.one()?;
            let address = parse_address(&address).map_err(invalid_params)?;
            let chain = lock(chain);
            let account = chain.state.get_account(&address);
            Ok::<_, ErrorObjectOwned>(AccountJson {
                address: address.to_hex(),
                balance: account.balance.to_string(),
                nonce: account.nonce,
                home_cluster: account.home_cluster.map(|c| c.name().to_lowercase()),
            })
        })
        .expect("unique method name");

    module
        .register_method("nexora_getValidators", |_, chain, _| {
            let chain = lock(chain);
            Ok::<_, ErrorObjectOwned>(
                chain
                    .validators
                    .all()
                    .into_iter()
                    .map(ValidatorJson::from)
                    .collect::<Vec<_>>(),
            )
        })
        .expect("unique method name");

    module
        .register_method("nexora_getAnchors", |_, chain, _| {
            let chain = lock(chain);
            Ok::<_, ErrorObjectOwned>(
                chain
                    .validators
                    .attestation
                    .anchors()
                    .map(|a| AnchorJson {
                        id: a.id().to_hex(),
                        public_key: hex0x(a.public_key.to_bytes()),
                        cluster: a.cluster_id.name().to_lowercase(),
                        name: a.name.clone(),
                    })
                    .collect::<Vec<_>>(),
            )
        })
        .expect("unique method name");

    module
        .register_method("nexora_sendTransaction", move |params, chain, _| {
            let json: TransactionJson = params.one()?;
            let tx = SignedTransaction::try_from(json).map_err(invalid_params)?;
            let hash = lock(chain)
                .add_transaction(tx.clone())
                .map_err(chain_error)?;
            if let Some(gossip) = &gossip {
                // The receiver only goes away at shutdown.
                let _ = gossip.send(tx);
            }
            Ok::<_, ErrorObjectOwned>(hash.to_hex_0x())
        })
        .expect("unique method name");

    module
}

/// Start the RPC server on `addr`. Returns the handle (dropping it does not
/// stop the server; call `stop()`) and the bound address, which differs from
/// `addr` when binding port 0.
pub async fn start<S>(
    addr: SocketAddr,
    chain: SharedChain<S>,
    gossip: Option<TxGossip>,
) -> std::io::Result<(ServerHandle, SocketAddr)>
where
    S: Storage + Send + 'static,
{
    let server = Server::builder().build(addr).await?;
    let local_addr = server.local_addr()?;
    Ok((server.start(rpc_module(chain, gossip)), local_addr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{Address, PrivateKey};
    use crate::types::transaction::TransactionBuilder;

    #[test]
    fn test_transaction_json_roundtrip() {
        let key = PrivateKey::from_bytes(&[5; 32]);
        let tx = TransactionBuilder::new(3, ClusterId::EUROPE)
            .to(Address::from_public_key(
                &PrivateKey::from_bytes(&[6; 32]).public_key(),
            ))
            .value(42)
            .data(vec![1, 2, 3])
            .sign(&key);

        let json = TransactionJson::from(&tx);
        let text = serde_json::to_string(&json).unwrap();
        let back: TransactionJson = serde_json::from_str(&text).unwrap();
        let decoded = SignedTransaction::try_from(back).unwrap();
        assert_eq!(decoded.hash(), tx.hash());
        assert!(decoded.is_valid());
    }

    #[test]
    fn test_transaction_json_rejects_mismatched_hash() {
        let tx =
            TransactionBuilder::new(0, ClusterId::AFRICA).sign(&PrivateKey::from_bytes(&[5; 32]));
        let mut json = TransactionJson::from(&tx);
        json.value = "999".to_string();
        assert!(SignedTransaction::try_from(json)
            .unwrap_err()
            .contains("hash"));
    }
}
