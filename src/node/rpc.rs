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
//! | `nexora_getTransaction`    | `["0x tx hash"]`        | [`TxLookupJson`]/null |
//! | `nexora_getTransactionsByAddress` | `["0x address", {limit, before}?]` | [`AddressHistoryJson`] |
//! | `nexora_getPendingTransactions` | `["0x address"?]`  | `[TransactionJson]` |
//! | `nexora_feeHistory`        | `[blocks]`              | [`FeeHistoryJson`] |
//! | `nexora_suggestFee`        | none                    | [`FeeSuggestionJson`] |
//! | `nexora_getSnapshots`      | none                    | `[SnapshotInfoJson]` |
//! | `nexora_getSnapshotChunk`  | `[height, index]`       | chunk `"0x…"`      |
//! | `nexora_getRawBlocks`      | `[from, to]` (≤ 64)     | `["0x…"]`, block and receipts each (see [`super::backfill`]) |
//!
//! Subscriptions, over WebSocket on the same port:
//!
//! | subscribe                    | notification       | unsubscribe                    | payload |
//! |------------------------------|--------------------|--------------------------------|---------|
//! | `nexora_subscribeNewHeads`   | `nexora_newHead`   | `nexora_unsubscribeNewHeads`   | [`HeadJson`], when the tip or finalized height moves |
//! | `nexora_subscribeNewBlocks`  | `nexora_newBlock`  | `nexora_unsubscribeNewBlocks`  | [`BlockJson`], every block in order |
//! | `nexora_subscribePendingTransactions` | `nexora_pendingTransaction` | `nexora_unsubscribePendingTransactions` | [`TransactionJson`], each transaction entering the mempool (best effort: one included within the poll interval may be skipped) |
//!
//! A subscriber that falls more than [`EVENT_BUFFER`] events behind is
//! dropped and should resubscribe.
//!
//! Hashes, addresses, keys and signatures are `0x` hex. Amounts are decimal
//! strings in base units (1 NXR = 10^9).

use super::format::{
    hex0x, parse_address, parse_base_units, parse_hash, parse_hex_bytes, parse_public_key,
    parse_signature,
};
use super::network::TxGossip;
use super::rpc_limits::{ClientIp, ConnectionCounter, RateLimit, RateLimiter, RpcLimits};
use super::snapshots::SnapshotCache;
use super::SharedChain;
use crate::chain::Blockchain;
use crate::execution::TransactionReceipt;
use crate::storage::Storage;
use crate::types::block::Block;
use crate::types::cluster::ClusterId;
use crate::types::transaction::SignedTransaction;
use crate::types::validator::{PendingChange, ValidatorInfo, ValidatorStatus};
use jsonrpsee::core::SubscriptionResult;
use jsonrpsee::server::middleware::rpc::RpcServiceBuilder;
use jsonrpsee::server::{
    serve_with_graceful_shutdown, stop_channel, BatchRequestConfig, PendingSubscriptionSink,
    Server, ServerConfig, ServerHandle,
};
use jsonrpsee::types::ErrorObjectOwned;
use jsonrpsee::Methods;
use jsonrpsee::RpcModule;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::{Arc, MutexGuard};
use std::time::Duration;
use tokio::sync::broadcast;

/// Events buffered per subscription before a slow subscriber is dropped.
pub const EVENT_BUFFER: usize = 256;

/// How often the chain is checked for new blocks to publish.
const EVENT_POLL: Duration = Duration::from_millis(100);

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
    /// Base fee per gas of the next block: the least a transaction's
    /// `gas_price` must offer to be included.
    #[serde(default)]
    pub base_fee: u64,
    /// NXR burned so far (base fees, the reward remainder, slashing), in
    /// base units.
    #[serde(default)]
    pub total_burned: String,
    /// What the next block mints, in base units (halves every
    /// `halving_interval_blocks`).
    #[serde(default)]
    pub block_reward: String,
    /// The lowest height above genesis whose block this node holds: older
    /// ones were pruned or skipped by a snapshot restore. `None` before the
    /// first block, and from stores that cannot tell.
    #[serde(default)]
    pub earliest_block: Option<u64>,
    /// Protocol version in force for the next block.
    #[serde(default)]
    pub protocol_version: u32,
    /// Highest protocol version the answering node implements.
    #[serde(default)]
    pub protocol_supported: u32,
    /// The next scheduled protocol upgrade, if any.
    #[serde(default)]
    pub next_upgrade: Option<crate::protocol::ProtocolUpgrade>,
    /// Commitment to the validators who vote on the tip (see
    /// `crate::light`): what light clients check account proofs against.
    #[serde(default)]
    pub voters_commitment: String,
}

/// A transaction found by hash: included in a block, or still pending.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TxLookupJson {
    pub transaction: TransactionJson,
    /// `None` while the transaction waits in the mempool.
    pub block_hash: Option<String>,
    pub block_height: Option<u64>,
    pub index: Option<u32>,
    pub receipt: Option<ReceiptJson>,
    /// What the transaction cost, once included.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee: Option<FeeJson>,
}

/// The fee an included transaction paid, in base units: `burned` (base
/// fee × gas used) plus the producer's `tip`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeeJson {
    pub paid: String,
    pub burned: String,
    pub tip: String,
}

impl TxLookupJson {
    fn included(block: &Block, index: usize, receipt: Option<&TransactionReceipt>) -> Self {
        let tx = &block.transactions[index];
        let base_fee = block.header.base_fee;
        let fee = receipt.map(|r| {
            let gas = u128::from(r.gas_used);
            let burned = gas * u128::from(base_fee);
            let tip = gas * u128::from(tx.gas_price.saturating_sub(base_fee));
            FeeJson {
                paid: (burned + tip).to_string(),
                burned: burned.to_string(),
                tip: tip.to_string(),
            }
        });
        TxLookupJson {
            transaction: TransactionJson::from(tx),
            block_hash: Some(block.hash().to_hex_0x()),
            block_height: Some(block.header.height),
            index: Some(index as u32),
            receipt: receipt.map(ReceiptJson::from),
            fee,
        }
    }

    fn pending(tx: &SignedTransaction) -> Self {
        TxLookupJson {
            transaction: TransactionJson::from(tx),
            block_hash: None,
            block_height: None,
            index: None,
            receipt: None,
            fee: None,
        }
    }
}

/// A position in an address's history: pass it back as `before` for the
/// next (older) page.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryCursorJson {
    pub height: u64,
    pub index: u32,
}

/// Optional paging for `nexora_getTransactionsByAddress`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryPageJson {
    /// At most this many (default 25, at most 100).
    #[serde(default)]
    pub limit: Option<u32>,
    /// Only transactions before this position.
    #[serde(default)]
    pub before: Option<HistoryCursorJson>,
}

/// One page of an address's included transactions, newest first.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AddressHistoryJson {
    pub transactions: Vec<TxLookupJson>,
    /// Where the next page starts; `None` on the last page.
    pub next: Option<HistoryCursorJson>,
}

/// Fees of one recent block.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeeBlockJson {
    pub height: u64,
    pub base_fee: u64,
    pub gas_used: u64,
    pub gas_target: u64,
    pub tx_count: u32,
    /// Median of `gas_price - base_fee` over the block's transactions.
    pub median_tip: Option<u64>,
    /// The lowest tip that made it in.
    #[serde(default)]
    pub min_tip: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeeHistoryJson {
    /// Oldest first, ending at the tip.
    pub blocks: Vec<FeeBlockJson>,
    /// The base fee the next block will charge.
    pub next_base_fee: u64,
}

/// A `gas_price` likely to be included within a couple of blocks.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeeSuggestionJson {
    /// The base fee of the next block: a lower `gas_price` waits.
    pub base_fee: u64,
    /// What it took to get into recent busy blocks (over the gas target),
    /// beyond the headroom below; 0 when blocks have had room to spare.
    pub tip: u64,
    /// `base_fee` raised by one full step (it can rise ⅛ a block), plus
    /// `tip`. The whole excess over the base fee goes to the producer.
    pub gas_price: u64,
}

/// Default and largest page for address history.
const HISTORY_PAGE: u32 = 25;
const HISTORY_PAGE_MAX: u32 = 100;
/// Most blocks `nexora_feeHistory` reports, and how many `suggestFee` reads.
const FEE_HISTORY_MAX: u64 = 256;
const FEE_SUGGEST_BLOCKS: u64 = 20;
/// Most transactions `nexora_getPendingTransactions` returns.
const PENDING_MAX: usize = 1_000;

fn median(mut values: Vec<u64>) -> Option<u64> {
    if values.is_empty() {
        return None;
    }
    values.sort_unstable();
    Some(values[values.len() / 2])
}

fn fee_block(config: &crate::config::ChainConfig, block: &Block) -> FeeBlockJson {
    let base_fee = block.header.base_fee;
    let tips: Vec<u64> = block
        .transactions
        .iter()
        .map(|tx| tx.gas_price.saturating_sub(base_fee))
        .collect();
    FeeBlockJson {
        height: block.header.height,
        base_fee,
        gas_used: block.header.gas_used,
        gas_target: crate::economics::gas_target(config),
        tx_count: block.transactions.len() as u32,
        min_tip: tips.iter().min().copied(),
        median_tip: median(tips),
    }
}

/// The tip to suggest on top of `base fee + step`. `gas_price` is both
/// cap and price, so the headroom of earlier suggestions shows up as tips:
/// it is taken back out, or suggestions would climb a step every round.
/// Quiet blocks admit anything over the base fee, so only busy ones (over
/// the gas target) say what a tip must be: the median of their cheapest.
fn suggested_tip(blocks: &[FeeBlockJson], step: u64) -> u64 {
    let busy = blocks
        .iter()
        .filter(|b| b.gas_used > b.gas_target)
        .filter_map(|b| b.min_tip)
        .collect();
    median(busy).unwrap_or(0).saturating_sub(step)
}

/// Fee data for the last `count` blocks up to the tip.
fn fee_blocks<S: Storage>(chain: &Blockchain<S>, count: u64) -> Result<Vec<FeeBlockJson>, String> {
    let tip = chain.height();
    let first = tip.saturating_sub(count.saturating_sub(1)).max(1);
    let mut blocks = Vec::new();
    for h in first..=tip {
        if let Some(block) = chain.block_by_height(h)? {
            blocks.push(fee_block(&chain.config, &block));
        }
    }
    Ok(blocks)
}

/// A region anchor (see `crate::attestation`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AnchorJson {
    pub id: String,
    pub public_key: String,
    pub cluster: String,
    pub name: String,
    /// The account that bonded for it, once one has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    /// Bonded, in base units (a string: u128 does not survive JSON numbers).
    #[serde(default)]
    pub bonded: String,
    /// Unbonding, in base units, and the epoch it is released at.
    #[serde(default)]
    pub unbonding: String,
    #[serde(default)]
    pub release_epoch: u64,
    /// Retired for signing two reports for one epoch.
    #[serde(default)]
    pub retired: bool,
}

/// An open proposal to change the anchor set (protocol v4).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AnchorProposalJson {
    /// What votes name: the hash of the transaction that proposed it.
    pub id: String,
    /// "add" or "remove".
    pub change: String,
    pub public_key: String,
    /// For "add": where the anchor would sit, and its name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub proposer: String,
    /// The last epoch whose closing boundary can still pass it.
    pub expires_epoch: u64,
    /// Stake, in base units, of the eligible validators voting yes and no,
    /// and of all eligible validators. It passes with yes above ⅔ of total.
    pub yes_stake: String,
    pub no_stake: String,
    pub total_stake: String,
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
    #[serde(default)]
    pub consensus_root: String,
    #[serde(default)]
    pub base_fee: u64,
    #[serde(default)]
    pub gas_used: u64,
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
            consensus_root: h.consensus_root.to_hex_0x(),
            base_fee: h.base_fee,
            gas_used: h.gas_used,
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
    /// The nonce to sign the next transaction with: past `nonce` and every
    /// pending transaction from this account that follows on without a gap.
    #[serde(default)]
    pub next_nonce: u64,
    pub home_cluster: Option<String>,
}

/// The finalized tip for a light client (`nexora_getLightBlock`, see
/// `crate::light`). As with account proofs, only `encoded` counts; the rest
/// is for display.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LightBlockJson {
    pub height: u64,
    pub block_hash: String,
    /// Commitment to the block's voters.
    pub voters_commitment: String,
    pub encoded: String,
}

impl LightBlockJson {
    pub fn new(block: &crate::light::LightBlock) -> Self {
        LightBlockJson {
            height: block.header.height,
            block_hash: block.header.hash().to_hex_0x(),
            voters_commitment: crate::light::voters_commitment(&crate::light::voters_of(
                &block.voters,
            ))
            .to_hex_0x(),
            encoded: hex0x(block.encode()),
        }
    }

    /// The light block to verify.
    pub fn decode(&self) -> Result<crate::light::LightBlock, String> {
        crate::light::LightBlock::decode(&super::format::parse_hex_bytes(&self.encoded)?)
    }
}

/// A verifiable account read (`nexora_getAccountProof`, see
/// `crate::light`). The readable fields are for display; `encoded` is the
/// whole proof (bincode, hex), which [`AccountProofJson::decode`] turns
/// into a `light::AccountProof` to verify.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountProofJson {
    pub address: String,
    pub height: u64,
    pub block_hash: String,
    pub state_root: String,
    /// What a client compares with a validator commitment it trusts.
    pub voters_commitment: String,
    /// `None` when the address holds no account.
    pub balance: Option<String>,
    pub nonce: u64,
    pub encoded: String,
}

impl AccountProofJson {
    pub fn new(proof: &crate::light::AccountProof) -> Self {
        AccountProofJson {
            address: proof.address.to_hex(),
            height: proof.header.height,
            block_hash: proof.header.hash().to_hex_0x(),
            state_root: proof.header.state_root.to_hex_0x(),
            voters_commitment: crate::light::voters_commitment(&proof.voters).to_hex_0x(),
            balance: proof.account.as_ref().map(|a| a.balance.to_string()),
            nonce: proof.account.as_ref().map_or(0, |a| a.nonce),
            encoded: hex0x(bincode::serialize(proof).expect("a proof serializes")),
        }
    }

    /// The proof to verify. Only `encoded` counts: the other fields are
    /// whatever the node said.
    pub fn decode(&self) -> Result<crate::light::AccountProof, String> {
        let bytes = super::format::parse_hex_bytes(&self.encoded)?;
        bincode::deserialize(&bytes).map_err(|err| format!("not an account proof: {err}"))
    }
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

fn head_json<S: Storage>(chain: &Blockchain<S>) -> HeadJson {
    let tip = chain.tip();
    HeadJson {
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
        base_fee: chain.next_base_fee(),
        total_burned: chain.total_burned().to_string(),
        block_reward: crate::economics::block_reward(&chain.config, tip.header.height + 1)
            .to_string(),
        earliest_block: chain.earliest_block().ok().flatten(),
        protocol_version: crate::protocol::version_at(&chain.config, tip.header.height + 1),
        protocol_supported: crate::protocol::CURRENT,
        next_upgrade: crate::protocol::next_upgrade(&chain.config, tip.header.height),
        voters_commitment: crate::light::voters_commitment(&crate::light::voters_of(
            chain.tip_voters(),
        ))
        .to_hex_0x(),
    }
}

/// The feeds subscriptions draw from.
#[derive(Clone)]
pub struct ChainEvents {
    heads: broadcast::Sender<Arc<HeadJson>>,
    blocks: broadcast::Sender<Arc<BlockJson>>,
    pending: broadcast::Sender<Arc<TransactionJson>>,
}

impl Default for ChainEvents {
    fn default() -> Self {
        ChainEvents {
            heads: broadcast::channel(EVENT_BUFFER).0,
            blocks: broadcast::channel(EVENT_BUFFER).0,
            pending: broadcast::channel(EVENT_BUFFER).0,
        }
    }
}

impl ChainEvents {
    pub fn new() -> Self {
        Self::default()
    }

    /// Watch `chain` and publish every new block, head and pending
    /// transaction until `stop` resolves.
    pub async fn publish<S>(
        self,
        chain: SharedChain<S>,
        stop: impl std::future::Future<Output = ()>,
    ) where
        S: Storage + Send + 'static,
    {
        let (mut height, mut finalized, mut arrivals) = {
            let chain = lock(&chain);
            (
                chain.height(),
                chain.finalized_height(),
                chain.mempool.arrival_cursor(),
            )
        };
        let mut ticker = tokio::time::interval(EVENT_POLL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tokio::pin!(stop);
        loop {
            tokio::select! {
                _ = &mut stop => return,
                _ = ticker.tick() => {}
            }
            let (head, blocks) = {
                let chain = lock(&chain);
                if self.pending.receiver_count() > 0 {
                    let (arrived, cursor) = chain.mempool.arrived_since(arrivals);
                    for tx in arrived {
                        let _ = self.pending.send(Arc::new(TransactionJson::from(tx)));
                    }
                    arrivals = cursor;
                } else {
                    arrivals = chain.mempool.arrival_cursor();
                }
                if chain.height() == height && chain.finalized_height() == finalized {
                    continue;
                }
                let mut blocks = Vec::new();
                if self.blocks.receiver_count() > 0 && chain.height() > height {
                    // After a long sync, only the most recent blocks.
                    let first =
                        (height + 1).max(chain.height().saturating_sub(EVENT_BUFFER as u64 - 1));
                    for h in first..=chain.height() {
                        let block = chain.block_by_height(h).ok().flatten();
                        if let Ok(Some(json)) = block_json(&chain, block) {
                            blocks.push(Arc::new(json));
                        }
                    }
                }
                height = chain.height();
                finalized = chain.finalized_height();
                (Arc::new(head_json(&chain)), blocks)
            };
            // Sending fails only when nobody is subscribed.
            for block in blocks {
                let _ = self.blocks.send(block);
            }
            let _ = self.heads.send(head);
        }
    }
}

/// Accept a subscription and forward `events` to it until either side ends.
async fn forward<T: Serialize>(
    pending: PendingSubscriptionSink,
    mut events: broadcast::Receiver<Arc<T>>,
) -> SubscriptionResult {
    let sink = pending.accept().await?;
    loop {
        tokio::select! {
            _ = sink.closed() => return Ok(()),
            event = events.recv() => match event {
                Ok(event) => {
                    let message = serde_json::value::to_raw_value(&*event)?;
                    if sink.send(message).await.is_err() {
                        return Ok(());
                    }
                }
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    return Err(format!("subscriber fell {n} events behind; resubscribe").into());
                }
                Err(broadcast::error::RecvError::Closed) => return Ok(()),
            }
        }
    }
}

/// Build the RPC method table over a shared chain.
/// `gossip`, when given, receives every transaction `nexora_sendTransaction`
/// accepts, so the network service can forward it to peers.
/// `snapshots` are served by `nexora_getSnapshots` and
/// `nexora_getSnapshotChunk`.
/// `events` feed the subscriptions.
pub fn rpc_module<S>(
    chain: SharedChain<S>,
    gossip: Option<TxGossip>,
    snapshots: SnapshotCache,
    events: ChainEvents,
) -> RpcModule<SharedChain<S>>
where
    S: Storage + Send + 'static,
{
    let mut module = RpcModule::new(chain);

    let heads = events.heads.clone();
    module
        .register_subscription(
            "nexora_subscribeNewHeads",
            "nexora_newHead",
            "nexora_unsubscribeNewHeads",
            move |_, pending, _, _| forward(pending, heads.subscribe()),
        )
        .expect("unique method name");

    let blocks = events.blocks.clone();
    module
        .register_subscription(
            "nexora_subscribeNewBlocks",
            "nexora_newBlock",
            "nexora_unsubscribeNewBlocks",
            move |_, pending, _, _| forward(pending, blocks.subscribe()),
        )
        .expect("unique method name");

    let pending = events.pending.clone();
    module
        .register_subscription(
            "nexora_subscribePendingTransactions",
            "nexora_pendingTransaction",
            "nexora_unsubscribePendingTransactions",
            move |_, pending_sink, _, _| forward(pending_sink, pending.subscribe()),
        )
        .expect("unique method name");

    let cache = snapshots.clone();
    module
        .register_method("nexora_getSnapshots", move |_, _, _| {
            Ok::<_, ErrorObjectOwned>(cache.list())
        })
        .expect("unique method name");

    module
        .register_method("nexora_getSnapshotChunk", move |params, _, _| {
            let (height, index): (u64, u64) = params.parse()?;
            let snapshot = snapshots
                .get(height)
                .ok_or_else(|| chain_error(format!("no snapshot at height {height}")))?;
            let chunk = usize::try_from(index)
                .ok()
                .and_then(|i| snapshot.chunk(i))
                .ok_or_else(|| invalid_params("chunk index out of range"))?;
            Ok::<_, ErrorObjectOwned>(hex0x(chunk))
        })
        .expect("unique method name");

    module
        .register_method("nexora_getRawBlocks", |params, chain, _| {
            use super::backfill::{encode_block, MAX_BLOCKS_PER_REQUEST, MAX_RESPONSE_BYTES};
            let (from, to): (u64, u64) = params.parse()?;
            if to < from || to - from >= MAX_BLOCKS_PER_REQUEST {
                return Err(invalid_params(format!(
                    "ask for 1 to {MAX_BLOCKS_PER_REQUEST} blocks, from <= to"
                )));
            }
            // Highest first, so a response cut short by size still ends at
            // `to`, next to the blocks the asker holds.
            let chain = lock(chain);
            let mut entries = Vec::new();
            let mut bytes = 0;
            for height in (from..=to).rev() {
                let Some(block) = chain.block_by_height(height).map_err(chain_error)? else {
                    break;
                };
                let receipts = chain
                    .receipts_by_block_hash(block.hash())
                    .map_err(chain_error)?
                    .unwrap_or_default();
                let encoded = encode_block(&block, &receipts);
                bytes += encoded.len();
                if bytes > MAX_RESPONSE_BYTES && !entries.is_empty() {
                    break;
                }
                entries.push(hex0x(&encoded));
            }
            entries.reverse();
            Ok::<_, ErrorObjectOwned>(entries)
        })
        .expect("unique method name");

    module
        .register_method("nexora_head", |_, chain, _| {
            Ok::<_, ErrorObjectOwned>(head_json(&lock(chain)))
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
                next_nonce: chain.mempool.next_nonce(&address, account.nonce),
                home_cluster: account.home_cluster.map(|c| c.name().to_lowercase()),
            })
        })
        .expect("unique method name");

    module
        .register_method("nexora_getLightBlock", |_, chain, _| {
            let block = lock(chain).light_block().map_err(chain_error)?;
            Ok::<_, ErrorObjectOwned>(LightBlockJson::new(&block))
        })
        .expect("unique method name");

    module
        .register_method("nexora_getAccountProof", |params, chain, _| {
            let mut params = params.sequence();
            let address: String = params.next()?;
            let address = parse_address(&address).map_err(invalid_params)?;
            // Absent: the finalized tip.
            let height: Option<u64> = params.optional_next()?;
            let proof = lock(chain)
                .account_proof_at(address, height)
                .map_err(chain_error)?;
            Ok::<_, ErrorObjectOwned>(AccountProofJson::new(&proof))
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
                    .map(|a| {
                        let bond = chain.validators.attestation.bond(&a.public_key);
                        AnchorJson {
                            id: a.id().to_hex(),
                            public_key: hex0x(a.public_key.to_bytes()),
                            cluster: a.cluster_id.name().to_lowercase(),
                            name: a.name.clone(),
                            operator: bond.map(|b| b.operator.to_hex()),
                            bonded: bond.map_or(0, |b| b.bonded).to_string(),
                            unbonding: bond.map_or(0, |b| b.unbonding).to_string(),
                            release_epoch: bond.map_or(0, |b| b.release_epoch),
                            retired: bond.is_some_and(|b| b.retired),
                        }
                    })
                    .collect::<Vec<_>>(),
            )
        })
        .expect("unique method name");

    module
        .register_method("nexora_getAnchorProposals", |_, chain, _| {
            let chain = lock(chain);
            let stakes = chain.validators.eligible_stakes();
            let total: u128 = stakes.values().sum();
            Ok::<_, ErrorObjectOwned>(
                chain
                    .validators
                    .attestation
                    .proposals()
                    .map(|(id, p)| {
                        let (yes, no) = crate::attestation::AttestationState::tally(p, &stakes);
                        let (change, key, cluster, name) = match &p.change {
                            crate::attestation::AnchorChange::Add(a) => (
                                "add",
                                a.public_key,
                                Some(a.cluster_id.name().to_lowercase()),
                                Some(a.name.clone()),
                            ),
                            crate::attestation::AnchorChange::Remove(k) => {
                                ("remove", *k, None, None)
                            }
                        };
                        AnchorProposalJson {
                            id: id.to_hex_0x(),
                            change: change.to_string(),
                            public_key: hex0x(key.to_bytes()),
                            cluster,
                            name,
                            proposer: p.proposer.0.to_hex(),
                            expires_epoch: p.expires_epoch,
                            yes_stake: yes.to_string(),
                            no_stake: no.to_string(),
                            total_stake: total.to_string(),
                        }
                    })
                    .collect::<Vec<_>>(),
            )
        })
        .expect("unique method name");

    module
        .register_method("nexora_getTransaction", |params, chain, _| {
            let hash: String = params.one()?;
            let hash = parse_hash(&hash).map_err(invalid_params)?;
            let chain = lock(chain);
            if let Some((block, index, receipt)) =
                chain.transaction_by_hash(hash).map_err(chain_error)?
            {
                return Ok::<_, ErrorObjectOwned>(Some(TxLookupJson::included(
                    &block,
                    index,
                    receipt.as_ref(),
                )));
            }
            Ok(chain.mempool.get(&hash).map(TxLookupJson::pending))
        })
        .expect("unique method name");

    module
        .register_method("nexora_getTransactionsByAddress", |params, chain, _| {
            let mut params = params.sequence();
            let address: String = params.next()?;
            let address = parse_address(&address).map_err(invalid_params)?;
            let page: HistoryPageJson = params.optional_next()?.unwrap_or_default();
            let limit = page
                .limit
                .unwrap_or(HISTORY_PAGE)
                .clamp(1, HISTORY_PAGE_MAX);
            let before = page.before.map(|c| (c.height, c.index));
            let chain = lock(chain);
            let found = chain
                .address_history(address, before, limit as usize)
                .map_err(chain_error)?;
            let transactions: Vec<TxLookupJson> = found
                .iter()
                .map(|(block, index, receipt)| {
                    TxLookupJson::included(block, *index, receipt.as_ref())
                })
                .collect();
            let next = (transactions.len() == limit as usize)
                .then(|| found.last())
                .flatten()
                .map(|(block, index, _)| HistoryCursorJson {
                    height: block.header.height,
                    index: *index as u32,
                });
            Ok::<_, ErrorObjectOwned>(AddressHistoryJson { transactions, next })
        })
        .expect("unique method name");

    module
        .register_method("nexora_getPendingTransactions", |params, chain, _| {
            let address: Option<String> = params.sequence().optional_next()?;
            let address = address
                .as_deref()
                .map(parse_address)
                .transpose()
                .map_err(invalid_params)?;
            let chain = lock(chain);
            let mut txs = match address {
                Some(address) => chain.mempool.pending_from(&address),
                None => chain.mempool.pending(),
            };
            if address.is_none() {
                // Best paying first, as producers pick them.
                txs.sort_by(|a, b| b.gas_price.cmp(&a.gas_price).then(a.nonce.cmp(&b.nonce)));
            }
            Ok::<_, ErrorObjectOwned>(
                txs.into_iter()
                    .take(PENDING_MAX)
                    .map(TransactionJson::from)
                    .collect::<Vec<_>>(),
            )
        })
        .expect("unique method name");

    module
        .register_method("nexora_feeHistory", |params, chain, _| {
            let count: u64 = params.one()?;
            let chain = lock(chain);
            let blocks =
                fee_blocks(&chain, count.clamp(1, FEE_HISTORY_MAX)).map_err(chain_error)?;
            Ok::<_, ErrorObjectOwned>(FeeHistoryJson {
                blocks,
                next_base_fee: chain.next_base_fee(),
            })
        })
        .expect("unique method name");

    module
        .register_method("nexora_suggestFee", |_, chain, _| {
            let chain = lock(chain);
            let blocks = fee_blocks(&chain, FEE_SUGGEST_BLOCKS).map_err(chain_error)?;
            let base_fee = chain.next_base_fee();
            let step = base_fee.div_ceil(crate::economics::BASE_FEE_CHANGE_DENOMINATOR);
            let tip = suggested_tip(&blocks, step);
            Ok::<_, ErrorObjectOwned>(FeeSuggestionJson {
                base_fee,
                tip,
                gas_price: base_fee.saturating_add(step).saturating_add(tip),
            })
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

type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;
type HyperRequest = jsonrpsee::server::HttpRequest<hyper::body::Incoming>;
type HyperResponse = jsonrpsee::server::HttpResponse;
type BoxFuture<T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send>>;

/// Start the RPC server (HTTP and WebSocket) on `addr` with the default
/// [`RpcLimits`]. See [`start_with_limits`].
pub async fn start<S>(
    addr: SocketAddr,
    chain: SharedChain<S>,
    gossip: Option<TxGossip>,
    snapshots: SnapshotCache,
) -> std::io::Result<(ServerHandle, SocketAddr)>
where
    S: Storage + Send + 'static,
{
    start_with_limits(addr, chain, gossip, snapshots, RpcLimits::default()).await
}

/// Start the RPC server (HTTP and WebSocket) on `addr`, enforcing `limits`
/// (see [`super::rpc_limits`]). Returns the handle (dropping it does not
/// stop the server; call `stop()`) and the bound address, which differs
/// from `addr` when binding port 0.
pub async fn start_with_limits<S>(
    addr: SocketAddr,
    chain: SharedChain<S>,
    gossip: Option<TxGossip>,
    snapshots: SnapshotCache,
    limits: RpcLimits,
) -> std::io::Result<(ServerHandle, SocketAddr)>
where
    S: Storage + Send + 'static,
{
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;

    // A snapshot chunk is 1 MiB, 2 MiB as hex: under the 10 MiB default
    // response limit. Requests are small (a transaction is under 1 KiB).
    let config = ServerConfig::builder()
        .max_connections(limits.max_connections)
        .max_request_body_size(limits.max_request_bytes)
        .set_batch_request_config(BatchRequestConfig::Limit(limits.max_batch))
        .max_subscriptions_per_connection(limits.max_subscriptions)
        .build();
    let limiter = Arc::new(RateLimiter::new(
        limits.calls_per_second,
        limits.exempt_loopback,
    ));
    let middleware =
        RpcServiceBuilder::new().layer_fn(move |service| RateLimit::new(service, limiter.clone()));
    let builder = Server::builder()
        .set_config(config)
        .set_rpc_middleware(middleware)
        .to_service_builder();

    let events = ChainEvents::new();
    let methods: Methods = rpc_module(chain.clone(), gossip, snapshots, events.clone()).into();
    let (stop, handle) = stop_channel();
    let connections = Arc::new(ConnectionCounter::new(
        limits.max_connections,
        limits.max_connections_per_ip,
        limits.exempt_loopback,
    ));

    tokio::spawn(async move {
        loop {
            let (socket, remote) = tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok(accepted) => accepted,
                    Err(err) => {
                        log::debug!("RPC accept failed: {err}");
                        continue;
                    }
                },
                _ = stop.clone().shutdown() => break,
            };
            let client = remote.ip();
            // Refused connections are closed at once: an idle socket must
            // not hold a slot.
            let Some(permit) = connections.admit(client) else {
                log::debug!("RPC connection from {client} refused: too many open");
                continue;
            };
            let stopped = stop.clone().shutdown();
            let builder = builder.clone();
            let methods = methods.clone();
            let stop = stop.clone();
            // Held by the connection's service, so released when hyper
            // drops it at the end of the connection.
            let permit = Arc::new(permit);
            let service = tower::service_fn(move |mut request: HyperRequest| {
                let _held = &permit;
                request.extensions_mut().insert(ClientIp(client));
                let mut service = builder.clone().build(methods.clone(), stop.clone());
                let response: BoxFuture<Result<HyperResponse, BoxError>> =
                    Box::pin(async move { tower::Service::call(&mut service, request).await });
                response
            });
            tokio::spawn(serve_with_graceful_shutdown(socket, service, stopped));
        }
    });

    let stopped = handle.clone();
    tokio::spawn(events.publish(chain, async move { stopped.stopped().await }));
    Ok((handle, local_addr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggested_tips_come_from_busy_blocks_without_compounding() {
        let block = |gas_used, min_tip| FeeBlockJson {
            height: 1,
            base_fee: 80,
            gas_used,
            gas_target: 100,
            tx_count: 1,
            median_tip: min_tip,
            min_tip,
        };
        // Quiet blocks: whatever people paid, no tip is needed.
        assert_eq!(suggested_tip(&[block(50, Some(500))], 10), 0);
        // Busy blocks whose cheapest tip is just our own headroom: none.
        assert_eq!(suggested_tip(&vec![block(150, Some(10)); 3], 10), 0);
        // Outbid: the excess over the headroom carries over, unchanged.
        let busy = [
            block(150, Some(30)),
            block(150, Some(40)),
            block(50, Some(900)),
        ];
        assert_eq!(suggested_tip(&busy, 10), 30);
    }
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
