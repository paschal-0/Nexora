//! Transaction types for Nexora.

use crate::crypto::{Address, Hash, PublicKey, Signature};
use crate::encoding::{domain, Encoder};
use crate::types::cluster::ClusterId;
use serde::{Deserialize, Serialize};

/// A signed transaction ready for inclusion in a block.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedTransaction {
    /// Chain this transaction is valid on.
    pub chain_id: String,

    /// Sender's nonce (sequential counter to prevent replay).
    pub nonce: u64,

    /// Sender's address.
    pub from: Address,

    /// Recipient address. `None` for contract creation (future).
    pub to: Option<Address>,

    /// Value to transfer (in smallest NXR unit).
    pub value: u128,

    /// Maximum gas units this transaction can consume.
    pub gas_limit: u64,

    /// Price per gas unit (in smallest NXR unit).
    pub gas_price: u64,

    /// Arbitrary data payload (contract calls, etc.).
    pub data: Vec<u8>,

    /// Which cluster this transaction was submitted to.
    pub cluster_id: ClusterId,

    /// The sender's public key (needed for signature verification).
    pub sender_public_key: PublicKey,

    /// Ed25519 signature over the transaction hash.
    pub signature: Signature,
}

impl SignedTransaction {
    /// Compute the canonical hash of this transaction (excluding signature).
    pub fn hash(&self) -> Hash {
        let signable = self.signable_bytes();
        Hash::compute(&signable)
    }

    /// Produce the bytes that are signed (everything except signature and pubkey).
    pub fn signable_bytes(&self) -> Vec<u8> {
        let mut e = Encoder::new(domain::TRANSACTION);
        e.str(&self.chain_id).u64(self.nonce).fixed(&self.from.0);
        match &self.to {
            Some(addr) => e.u8(1).fixed(&addr.0),
            None => e.u8(0),
        };
        e.u128(self.value)
            .u64(self.gas_limit)
            .u64(self.gas_price)
            .bytes(&self.data)
            .u8(self.cluster_id.0);
        e.finish()
    }

    /// Verify the signature against the sender's public key.
    pub fn verify_signature(&self) -> bool {
        let msg = self.signable_bytes();
        self.sender_public_key.verify(&msg, &self.signature)
    }

    /// Verify that `from` address matches the public key.
    pub fn verify_sender(&self) -> bool {
        Address::from_public_key(&self.sender_public_key) == self.from
    }

    /// Full validation: checks signature + sender consistency.
    pub fn is_valid(&self) -> bool {
        self.verify_sender() && self.verify_signature()
    }

    /// Calculate the minimum fee for this transaction.
    pub fn fee(&self) -> u128 {
        self.gas_limit as u128 * self.gas_price as u128
    }
}

/// Builder for constructing and signing transactions.
pub struct TransactionBuilder {
    chain_id: String,
    nonce: u64,
    to: Option<Address>,
    value: u128,
    gas_limit: u64,
    gas_price: u64,
    data: Vec<u8>,
    cluster_id: ClusterId,
}

impl TransactionBuilder {
    pub fn new(nonce: u64, cluster_id: ClusterId) -> Self {
        TransactionBuilder {
            chain_id: "nexora-dev".to_string(),
            nonce,
            to: None,
            value: 0,
            gas_limit: 21_000, // default transfer gas
            gas_price: 1,
            data: Vec::new(),
            cluster_id,
        }
    }

    pub fn chain_id(mut self, chain_id: impl Into<String>) -> Self {
        self.chain_id = chain_id.into();
        self
    }

    pub fn to(mut self, addr: Address) -> Self {
        self.to = Some(addr);
        self
    }

    pub fn value(mut self, amount: u128) -> Self {
        self.value = amount;
        self
    }

    pub fn gas_limit(mut self, limit: u64) -> Self {
        self.gas_limit = limit;
        self
    }

    pub fn gas_price(mut self, price: u64) -> Self {
        self.gas_price = price;
        self
    }

    pub fn data(mut self, data: Vec<u8>) -> Self {
        self.data = data;
        self
    }

    /// Sign the transaction with the given private key.
    pub fn sign(self, private_key: &crate::crypto::keys::PrivateKey) -> SignedTransaction {
        let public_key = private_key.public_key();
        let from = Address::from_public_key(&public_key);

        let mut tx = SignedTransaction {
            chain_id: self.chain_id,
            nonce: self.nonce,
            from,
            to: self.to,
            value: self.value,
            gas_limit: self.gas_limit,
            gas_price: self.gas_price,
            data: self.data,
            cluster_id: self.cluster_id,
            sender_public_key: public_key,
            signature: Signature::zero(), // placeholder
        };

        let msg = tx.signable_bytes();
        tx.signature = private_key.sign(&msg);
        tx
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::PrivateKey;

    fn make_test_tx() -> (PrivateKey, SignedTransaction) {
        let sk = PrivateKey::generate();
        let recipient = PrivateKey::generate();
        let recipient_addr = Address::from_public_key(&recipient.public_key());

        let tx = TransactionBuilder::new(0, ClusterId::AFRICA)
            .to(recipient_addr)
            .value(1_000_000)
            .gas_limit(21_000)
            .gas_price(10)
            .sign(&sk);

        (sk, tx)
    }

    #[test]
    fn test_transaction_valid() {
        let (_sk, tx) = make_test_tx();
        assert!(tx.is_valid(), "Properly signed tx must be valid");
    }

    #[test]
    fn test_transaction_hash_deterministic() {
        let (_sk, tx) = make_test_tx();
        let h1 = tx.hash();
        let h2 = tx.hash();
        assert_eq!(h1, h2, "Hash must be deterministic");
    }

    #[test]
    fn test_transaction_signature_verification() {
        let (_sk, tx) = make_test_tx();
        assert!(tx.verify_signature());
        assert!(tx.verify_sender());
    }

    #[test]
    fn test_transaction_tampered() {
        let (_sk, mut tx) = make_test_tx();
        tx.value = 999_999_999; // tamper with value
        assert!(!tx.verify_signature(), "Tampered tx must fail verification");
    }

    #[test]
    fn test_transaction_fee() {
        let (_sk, tx) = make_test_tx();
        assert_eq!(tx.fee(), 21_000 * 10);
    }

    #[test]
    fn test_transaction_builder_defaults() {
        let sk = PrivateKey::generate();
        let tx = TransactionBuilder::new(5, ClusterId::EUROPE).sign(&sk);
        assert_eq!(tx.nonce, 5);
        assert_eq!(tx.chain_id, "nexora-dev");
        assert_eq!(tx.cluster_id, ClusterId::EUROPE);
        assert!(tx.to.is_none());
        assert_eq!(tx.value, 0);
        assert!(tx.is_valid());
    }

    #[test]
    fn test_transaction_chain_id_prevents_replay() {
        let sk = PrivateKey::generate();
        let mut tx = TransactionBuilder::new(0, ClusterId::AFRICA)
            .chain_id("nexora-testnet-1")
            .sign(&sk);

        assert!(tx.is_valid());
        tx.chain_id = "nexora-mainnet-1".to_string();
        assert!(
            !tx.is_valid(),
            "Changing chain_id must invalidate signature"
        );
    }
}
