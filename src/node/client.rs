//! A JSON-RPC client for the node API (`super::rpc`), shared by the CLI and
//! the anchor service.

use super::rpc::{
    AccountJson, AnchorJson, FeeSuggestionJson, HeadJson, TransactionJson, ValidatorJson,
};
use super::snapshots::SnapshotInfoJson;
use crate::crypto::{Address, PrivateKey};
use crate::types::cluster::ClusterId;
use crate::types::transaction::TransactionBuilder;
use jsonrpsee::core::client::ClientT;
use jsonrpsee::http_client::{HttpClient, HttpClientBuilder};
use jsonrpsee::rpc_params;

pub struct RpcClient {
    url: String,
    inner: HttpClient,
}

impl RpcClient {
    pub fn new(url: &str) -> Result<Self, String> {
        let inner = HttpClientBuilder::default()
            .max_response_size(16 << 20)
            .request_timeout(std::time::Duration::from_secs(120))
            .build(url)
            .map_err(|e| format!("bad RPC url {url}: {e}"))?;
        Ok(RpcClient {
            url: url.to_string(),
            inner,
        })
    }

    fn err(&self, e: jsonrpsee::core::ClientError) -> String {
        format!("RPC {}: {e}", self.url)
    }

    pub async fn head(&self) -> Result<HeadJson, String> {
        self.inner
            .request("nexora_head", rpc_params![])
            .await
            .map_err(|e| self.err(e))
    }

    pub async fn account(&self, address: &Address) -> Result<AccountJson, String> {
        self.inner
            .request("nexora_getAccount", rpc_params![address.to_hex()])
            .await
            .map_err(|e| self.err(e))
    }

    /// A `gas_price` likely to be included soon. Nodes from before
    /// `nexora_suggestFee` get twice the head's base fee instead.
    pub async fn gas_price(&self, head: &HeadJson) -> u64 {
        match self
            .inner
            .request::<FeeSuggestionJson, _>("nexora_suggestFee", rpc_params![])
            .await
        {
            Ok(fee) => fee.gas_price.max(1),
            Err(_) => head.base_fee.max(1).saturating_mul(2),
        }
    }

    /// The nonce `address`'s next transaction should carry, counting its
    /// pending transactions (older nodes report only the account nonce).
    pub async fn next_nonce(&self, address: &Address) -> Result<u64, String> {
        let account = self.account(address).await?;
        Ok(account.next_nonce.max(account.nonce))
    }

    pub async fn validators(&self) -> Result<Vec<ValidatorJson>, String> {
        self.inner
            .request("nexora_getValidators", rpc_params![])
            .await
            .map_err(|e| self.err(e))
    }

    pub async fn anchors(&self) -> Result<Vec<AnchorJson>, String> {
        self.inner
            .request("nexora_getAnchors", rpc_params![])
            .await
            .map_err(|e| self.err(e))
    }

    pub async fn snapshots(&self) -> Result<Vec<SnapshotInfoJson>, String> {
        self.inner
            .request("nexora_getSnapshots", rpc_params![])
            .await
            .map_err(|e| self.err(e))
    }

    pub async fn snapshot_chunk(&self, height: u64, index: u64) -> Result<Vec<u8>, String> {
        let hex: String = self
            .inner
            .request("nexora_getSnapshotChunk", rpc_params![height, index])
            .await
            .map_err(|e| self.err(e))?;
        super::format::parse_hex_bytes(&hex)
    }

    /// The blocks the peer holds in `from..=to`, with their receipts, in
    /// height order; the highest first if they do not all fit one response.
    /// Undecodable entries are an error; nothing else is checked here.
    pub async fn raw_blocks(
        &self,
        from: u64,
        to: u64,
    ) -> Result<
        Vec<(
            crate::types::block::Block,
            Vec<crate::execution::TransactionReceipt>,
        )>,
        String,
    > {
        let entries: Vec<String> = self
            .inner
            .request("nexora_getRawBlocks", rpc_params![from, to])
            .await
            .map_err(|e| self.err(e))?;
        entries
            .iter()
            .map(|hex| super::backfill::decode_block(&super::format::parse_hex_bytes(hex)?))
            .collect()
    }

    /// Submit an already signed transaction; returns its hash.
    pub async fn send(
        &self,
        tx: &crate::types::transaction::SignedTransaction,
    ) -> Result<String, String> {
        self.inner
            .request(
                "nexora_sendTransaction",
                rpc_params![TransactionJson::from(tx)],
            )
            .await
            .map_err(|e| self.err(e))
    }

    /// Call any method with positional parameters, as raw JSON.
    pub async fn call(
        &self,
        method: &str,
        params: Vec<serde_json::Value>,
    ) -> Result<serde_json::Value, String> {
        let mut array = jsonrpsee::core::params::ArrayParams::new();
        for param in params {
            array.insert(param).map_err(|e| e.to_string())?;
        }
        self.inner
            .request(method, array)
            .await
            .map_err(|e| self.err(e))
    }

    /// Sign and submit a transaction from `key` at its next nonce; returns
    /// the transaction hash. A `gas_price` of 0 takes the node's suggestion.
    pub async fn submit(
        &self,
        key: &PrivateKey,
        to: Address,
        value: u128,
        data: Vec<u8>,
        cluster: ClusterId,
        gas_price: u64,
    ) -> Result<String, String> {
        let from = Address::from_public_key(&key.public_key());
        let head = self.head().await?;
        let gas_price = match gas_price {
            0 => self.gas_price(&head).await,
            price => price,
        };
        let nonce = self.next_nonce(&from).await?;
        let tx = TransactionBuilder::new(nonce, cluster)
            .chain_id(head.chain_id)
            .to(to)
            .value(value)
            .data(data)
            .gas_price(gas_price)
            .sign(key);
        self.inner
            .request(
                "nexora_sendTransaction",
                rpc_params![TransactionJson::from(&tx)],
            )
            .await
            .map_err(|e| self.err(e))
    }
}
