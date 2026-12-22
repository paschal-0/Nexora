//! Transaction execution engine for Nexora.
//!
//! Processes transactions against the world state, applying balance transfers
//! and collecting fees.

use crate::crypto::Hash;
use crate::encoding::{domain, Encoder};
use crate::state::WorldState;
use crate::types::transaction::SignedTransaction;
use serde::{Deserialize, Serialize};

/// Result of executing a transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionReceipt {
    /// Hash of the executed transaction.
    pub tx_hash: Hash,

    /// Whether the transaction succeeded.
    pub success: bool,

    /// Gas actually consumed.
    pub gas_used: u64,

    /// Error message if failed.
    pub error: Option<String>,
}

/// The execution engine processes transactions against the world state.
pub struct ExecutionEngine;

impl ExecutionEngine {
    /// Execute a single transaction against the world state.
    ///
    /// Modifies the state in-place. Returns a receipt.
    pub fn execute_tx(state: &mut WorldState, tx: &SignedTransaction) -> TransactionReceipt {
        let tx_hash = tx.hash();

        // Re-validate signature
        if !tx.is_valid() {
            return TransactionReceipt {
                tx_hash,
                success: false,
                gas_used: 0,
                error: Some("Invalid signature".to_string()),
            };
        }

        // Check nonce
        let mut sender = state.get_account(&tx.from);
        if tx.nonce != sender.nonce {
            return TransactionReceipt {
                tx_hash,
                success: false,
                gas_used: 0,
                error: Some(format!(
                    "Nonce mismatch: expected={}, got={}",
                    sender.nonce, tx.nonce
                )),
            };
        }

        // Calculate fee
        let gas_used = 21_000u64; // flat fee for V1 (no contract execution)
        let fee = gas_used as u128 * tx.gas_price as u128;
        let total_cost = tx.value + fee;

        // Check balance
        if sender.balance < total_cost {
            return TransactionReceipt {
                tx_hash,
                success: false,
                gas_used,
                error: Some("Insufficient balance".to_string()),
            };
        }

        // Apply state changes
        sender.balance -= total_cost;
        sender.nonce += 1;
        sender.home_cluster.get_or_insert(tx.cluster_id);
        state.set_account(tx.from, sender);

        // Credit recipient
        if let Some(to) = tx.to {
            let mut recipient = state.get_account(&to);
            recipient.balance += tx.value;
            state.set_account(to, recipient);
        }

        TransactionReceipt {
            tx_hash,
            success: true,
            gas_used,
            error: None,
        }
    }

    /// Execute a batch of transactions (for block processing).
    ///
    /// Returns receipts for all transactions.
    pub fn execute_block_txs(
        state: &mut WorldState,
        transactions: &[SignedTransaction],
    ) -> Vec<TransactionReceipt> {
        transactions
            .iter()
            .map(|tx| Self::execute_tx(state, tx))
            .collect()
    }

    /// Compute the receipts Merkle root.
    ///
    /// The error message is deliberately excluded: wording is diagnostic only
    /// and must not be able to fork consensus.
    pub fn receipts_root(receipts: &[TransactionReceipt]) -> Hash {
        let hashes: Vec<Hash> = receipts
            .iter()
            .map(|r| {
                let mut e = Encoder::new(domain::RECEIPT);
                e.hash(&r.tx_hash).bool(r.success).u64(r.gas_used);
                e.digest()
            })
            .collect();
        crate::crypto::hash::merkle_root(&hashes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::PrivateKey;
    use crate::crypto::Address;
    use crate::types::account::Account;
    use crate::types::cluster::ClusterId;
    use crate::types::transaction::TransactionBuilder;

    fn setup() -> (PrivateKey, Address, Address, WorldState) {
        let sender_sk = PrivateKey::generate();
        let sender_addr = Address::from_public_key(&sender_sk.public_key());
        let recipient_addr = Address::from_public_key(&PrivateKey::generate().public_key());

        let mut state = WorldState::new();
        state.set_account(sender_addr, Account::new(Account::nxr_to_base(1_000)));

        (sender_sk, sender_addr, recipient_addr, state)
    }

    #[test]
    fn test_execute_transfer() {
        let (sk, sender, recipient, mut state) = setup();

        let transfer_amount = Account::nxr_to_base(100);
        let tx = TransactionBuilder::new(0, ClusterId::AFRICA)
            .to(recipient)
            .value(transfer_amount)
            .gas_price(1)
            .sign(&sk);

        let receipt = ExecutionEngine::execute_tx(&mut state, &tx);

        assert!(receipt.success);
        assert_eq!(receipt.gas_used, 21_000);
        assert_eq!(state.balance_of(&recipient), transfer_amount);

        // Sender: original - value - fee
        let fee = 21_000u128;
        let expected_sender = Account::nxr_to_base(1_000) - transfer_amount - fee;
        assert_eq!(state.balance_of(&sender), expected_sender);

        // Nonce incremented
        assert_eq!(state.nonce_of(&sender), 1);
    }

    #[test]
    fn test_execute_insufficient_balance() {
        let (sk, _sender, recipient, mut state) = setup();

        let huge = Account::nxr_to_base(999_999);
        let tx = TransactionBuilder::new(0, ClusterId::AFRICA)
            .to(recipient)
            .value(huge)
            .sign(&sk);

        let receipt = ExecutionEngine::execute_tx(&mut state, &tx);
        assert!(!receipt.success);
        assert!(receipt.error.unwrap().contains("Insufficient"));
    }

    #[test]
    fn test_execute_wrong_nonce() {
        let (sk, _sender, recipient, mut state) = setup();

        let tx = TransactionBuilder::new(5, ClusterId::AFRICA) // nonce=5, expected=0
            .to(recipient)
            .value(100)
            .sign(&sk);

        let receipt = ExecutionEngine::execute_tx(&mut state, &tx);
        assert!(!receipt.success);
        assert!(receipt.error.unwrap().contains("Nonce"));
    }

    #[test]
    fn test_execute_batch() {
        let (sk, _sender, recipient, mut state) = setup();

        let txs: Vec<SignedTransaction> = (0..3)
            .map(|i| {
                TransactionBuilder::new(i, ClusterId::AFRICA)
                    .to(recipient)
                    .value(Account::nxr_to_base(1))
                    .gas_price(1)
                    .sign(&sk)
            })
            .collect();

        let receipts = ExecutionEngine::execute_block_txs(&mut state, &txs);

        assert_eq!(receipts.len(), 3);
        assert!(receipts.iter().all(|r| r.success));
        assert_eq!(state.balance_of(&recipient), Account::nxr_to_base(3));
        assert_eq!(state.nonce_of(&_sender), 3);
    }

    #[test]
    fn test_receipts_root() {
        let receipts = vec![
            TransactionReceipt {
                tx_hash: Hash::compute(b"tx1"),
                success: true,
                gas_used: 21_000,
                error: None,
            },
            TransactionReceipt {
                tx_hash: Hash::compute(b"tx2"),
                success: true,
                gas_used: 21_000,
                error: None,
            },
        ];

        let root = ExecutionEngine::receipts_root(&receipts);
        assert!(!root.is_zero());

        // Deterministic
        let root2 = ExecutionEngine::receipts_root(&receipts);
        assert_eq!(root, root2);
    }
}
