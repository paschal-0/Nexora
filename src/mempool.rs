//! Transaction mempool for Nexora.
//!
//! Validates, orders, and stores pending transactions before block inclusion.

use crate::crypto::Address;
use crate::crypto::Hash;
use crate::state::WorldState;
use crate::types::cluster::ClusterId;
use crate::types::transaction::SignedTransaction;
use std::collections::{HashMap, HashSet, VecDeque};

/// How many recent arrivals the pool remembers for `arrived_since`.
pub const ARRIVAL_LOG: usize = 4096;

/// The transaction mempool — holds validated pending transactions.
pub struct Mempool {
    /// Transactions keyed by their hash.
    transactions: HashMap<Hash, SignedTransaction>,

    /// Maximum number of transactions to hold.
    max_size: usize,

    /// Recent arrivals in order, each with a sequence number, for feeds.
    arrivals: VecDeque<(u64, Hash)>,
    next_arrival: u64,
}

impl Mempool {
    /// Create a new mempool with the given capacity.
    pub fn new(max_size: usize) -> Self {
        Mempool {
            transactions: HashMap::new(),
            max_size,
            arrivals: VecDeque::new(),
            next_arrival: 0,
        }
    }

    /// Add a transaction to the mempool after validation.
    ///
    /// Returns the transaction hash on success, or an error string.
    pub fn add(&mut self, tx: SignedTransaction, state: &WorldState) -> Result<Hash, String> {
        // Signature verification
        if !tx.is_valid() {
            return Err("Invalid transaction signature or sender".to_string());
        }

        // Check nonce
        let account_nonce = state.nonce_of(&tx.from);
        if tx.nonce < account_nonce {
            return Err(format!(
                "Nonce too low: tx={}, account={}",
                tx.nonce, account_nonce
            ));
        }

        // Check balance (must cover value + max fee)
        let total_cost = tx.value + tx.fee();
        let balance = state.balance_of(&tx.from);
        if balance < total_cost {
            return Err(format!(
                "Insufficient balance: need={}, have={}",
                total_cost, balance
            ));
        }

        let tx_hash = tx.hash();
        if self.transactions.contains_key(&tx_hash) {
            return Err("Duplicate transaction".to_string());
        }

        if let Some(existing_hash) = self.same_sender_nonce_hash(&tx) {
            let existing = self.transactions.get(&existing_hash).unwrap();
            if tx.gas_price <= existing.gas_price {
                return Err("Replacement transaction underpriced".to_string());
            }
            self.transactions.remove(&existing_hash);
        }

        // Check capacity after possible replacement. If full, evict the
        // cheapest transaction only when the new one is more valuable.
        if self.transactions.len() >= self.max_size {
            let (evict_hash, evict_gas_price) = self
                .lowest_gas_price_tx()
                .ok_or_else(|| "Mempool is full".to_string())?;
            if tx.gas_price <= evict_gas_price {
                return Err("Mempool is full".to_string());
            }
            self.transactions.remove(&evict_hash);
        }

        self.transactions.insert(tx_hash, tx);
        if self.arrivals.len() == ARRIVAL_LOG {
            self.arrivals.pop_front();
        }
        self.arrivals.push_back((self.next_arrival, tx_hash));
        self.next_arrival += 1;
        Ok(tx_hash)
    }

    /// Remove a transaction from the pool (after block inclusion).
    pub fn remove(&mut self, tx_hash: &Hash) -> Option<SignedTransaction> {
        self.transactions.remove(tx_hash)
    }

    /// Drop transactions that can no longer execute because their sender's
    /// nonce has moved past them. Call after every applied block.
    pub fn prune_stale(&mut self, state: &WorldState) {
        self.transactions
            .retain(|_, tx| tx.nonce >= state.nonce_of(&tx.from));
    }

    /// Get all transactions for a specific cluster, sorted by gas price (descending).
    pub fn get_cluster_txs(&self, cluster_id: ClusterId, limit: usize) -> Vec<&SignedTransaction> {
        let mut txs: Vec<&SignedTransaction> = self
            .transactions
            .values()
            .filter(|tx| tx.cluster_id == cluster_id)
            .collect();

        // Sort by gas price descending (highest fee first)
        txs.sort_by(|a, b| b.gas_price.cmp(&a.gas_price));
        txs.truncate(limit);
        txs
    }

    /// Get block candidates for a cluster in nonce-safe order, paying at
    /// least `min_gas_price` (the base fee).
    ///
    /// Selection repeatedly picks the highest-gas ready transaction while
    /// preserving each sender's nonce sequence. Staking calls (including
    /// anchors' attestation reports) are system calls rather than regional
    /// activity, so every cluster's producers include them.
    pub fn get_cluster_txs_ordered(
        &self,
        cluster_id: ClusterId,
        state: &WorldState,
        limit: usize,
        min_gas_price: u64,
    ) -> Vec<&SignedTransaction> {
        let staking = crate::staking::staking_address();
        let mut by_sender: HashMap<Address, Vec<&SignedTransaction>> = HashMap::new();
        for tx in self
            .transactions
            .values()
            .filter(|tx| tx.cluster_id == cluster_id || tx.to == Some(staking))
        {
            by_sender.entry(tx.from).or_default().push(tx);
        }

        let mut sender_nonces: HashMap<Address, u64> = HashMap::new();
        for (sender, txs) in by_sender.iter_mut() {
            txs.sort_by(|a, b| {
                a.nonce
                    .cmp(&b.nonce)
                    .then_with(|| b.gas_price.cmp(&a.gas_price))
            });
            sender_nonces.insert(*sender, state.nonce_of(sender));
        }

        let mut used_hashes = HashSet::new();
        let mut selected = Vec::new();
        while selected.len() < limit {
            let mut best: Option<&SignedTransaction> = None;
            for (sender, txs) in &by_sender {
                let expected_nonce = sender_nonces[sender];
                if let Some(candidate) = txs
                    .iter()
                    .copied()
                    .find(|tx| tx.nonce == expected_nonce && !used_hashes.contains(&tx.hash()))
                    // Below the base fee: the sender waits (its later
                    // nonces cannot go first).
                    .filter(|tx| tx.gas_price >= min_gas_price)
                {
                    if best
                        .map(|current| candidate.gas_price > current.gas_price)
                        .unwrap_or(true)
                    {
                        best = Some(candidate);
                    }
                }
            }

            let Some(tx) = best else {
                break;
            };
            used_hashes.insert(tx.hash());
            sender_nonces.entry(tx.from).and_modify(|nonce| *nonce += 1);
            selected.push(tx);
        }

        selected
    }

    /// A pending transaction by hash.
    pub fn get(&self, hash: &Hash) -> Option<&SignedTransaction> {
        self.transactions.get(hash)
    }

    /// The sequence number the next arrival will get.
    pub fn arrival_cursor(&self) -> u64 {
        self.next_arrival
    }

    /// Transactions that arrived at or after `cursor` and are still
    /// pending, oldest first, and the cursor to ask from next time. Only the
    /// last `ARRIVAL_LOG` arrivals are remembered.
    pub fn arrived_since(&self, cursor: u64) -> (Vec<&SignedTransaction>, u64) {
        let txs = self
            .arrivals
            .iter()
            .filter(|(seq, _)| *seq >= cursor)
            .filter_map(|(_, hash)| self.transactions.get(hash))
            .collect();
        (txs, self.next_arrival)
    }

    /// Pending transactions from `sender`, by nonce.
    pub fn pending_from(&self, sender: &Address) -> Vec<&SignedTransaction> {
        let mut txs: Vec<_> = self
            .transactions
            .values()
            .filter(|tx| tx.from == *sender)
            .collect();
        txs.sort_by_key(|tx| tx.nonce);
        txs
    }

    /// The nonce `sender`'s next transaction should carry: past its
    /// account nonce and every pending transaction that follows on without
    /// a gap.
    pub fn next_nonce(&self, sender: &Address, account_nonce: u64) -> u64 {
        let mut next = account_nonce;
        for tx in self.pending_from(sender) {
            if tx.nonce == next {
                next += 1;
            } else if tx.nonce > next {
                break;
            }
        }
        next
    }

    /// Get all pending transactions (unsorted).
    pub fn pending(&self) -> Vec<&SignedTransaction> {
        self.transactions.values().collect()
    }

    /// Number of transactions in the pool.
    pub fn len(&self) -> usize {
        self.transactions.len()
    }

    /// Whether the pool is empty.
    pub fn is_empty(&self) -> bool {
        self.transactions.is_empty()
    }

    /// Clear all transactions from the pool.
    pub fn clear(&mut self) {
        self.transactions.clear();
    }

    fn same_sender_nonce_hash(&self, tx: &SignedTransaction) -> Option<Hash> {
        self.transactions
            .iter()
            .find(|(_, existing)| existing.from == tx.from && existing.nonce == tx.nonce)
            .map(|(hash, _)| *hash)
    }

    fn lowest_gas_price_tx(&self) -> Option<(Hash, u64)> {
        self.transactions
            .iter()
            .min_by_key(|(_, tx)| tx.gas_price)
            .map(|(hash, tx)| (*hash, tx.gas_price))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::PrivateKey;
    use crate::crypto::Address;
    use crate::types::account::Account;
    use crate::types::transaction::TransactionBuilder;

    fn setup() -> (PrivateKey, Address, WorldState) {
        let sk = PrivateKey::generate();
        let addr = Address::from_public_key(&sk.public_key());
        let mut state = WorldState::new();
        state.set_account(addr, Account::new(Account::nxr_to_base(10_000))); // 10,000 NXR
        (sk, addr, state)
    }

    #[test]
    fn test_add_valid_tx() {
        let (sk, _addr, state) = setup();
        let recipient = Address::from_public_key(&PrivateKey::generate().public_key());
        let mut pool = Mempool::new(100);

        let tx = TransactionBuilder::new(0, ClusterId::AFRICA)
            .to(recipient)
            .value(1_000_000)
            .sign(&sk);

        let result = pool.add(tx, &state);
        assert!(result.is_ok());
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn arrivals_are_fed_in_order_and_next_nonce_skips_pending() {
        let (sk, addr, state) = setup();
        let mut pool = Mempool::new(100);
        let tx = |nonce| {
            TransactionBuilder::new(nonce, ClusterId::AFRICA)
                .value(1)
                .sign(&sk)
        };
        let start = pool.arrival_cursor();
        let first = pool.add(tx(0), &state).unwrap();
        let second = pool.add(tx(1), &state).unwrap();
        let (seen, cursor) = pool.arrived_since(start);
        assert_eq!(
            seen.iter().map(|t| t.hash()).collect::<Vec<_>>(),
            [first, second]
        );
        assert!(pool.arrived_since(cursor).0.is_empty());

        // 0 and 1 pending, 3 waits behind a gap: the next one is 2.
        pool.add(tx(3), &state).unwrap();
        assert_eq!(pool.next_nonce(&addr, 0), 2);
        assert_eq!(pool.pending_from(&addr).len(), 3);
        // Included transactions leave the pool; the account nonce moved on.
        pool.remove(&first);
        pool.remove(&second);
        assert_eq!(pool.next_nonce(&addr, 2), 2);
        let (seen, _) = pool.arrived_since(start);
        assert_eq!(seen.len(), 1, "only what is still pending is fed");
    }

    #[test]
    fn test_reject_invalid_signature() {
        let (sk, _addr, state) = setup();
        let mut pool = Mempool::new(100);

        let mut tx = TransactionBuilder::new(0, ClusterId::AFRICA)
            .value(100)
            .sign(&sk);
        tx.value = 999; // tamper after signing

        let result = pool.add(tx, &state);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Invalid"));
    }

    #[test]
    fn test_reject_insufficient_balance() {
        let (sk, _addr, state) = setup();
        let mut pool = Mempool::new(100);

        let huge_value = Account::nxr_to_base(999_999); // way more than balance
        let tx = TransactionBuilder::new(0, ClusterId::AFRICA)
            .value(huge_value)
            .sign(&sk);

        let result = pool.add(tx, &state);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Insufficient"));
    }

    #[test]
    fn test_reject_duplicate() {
        let (sk, _addr, state) = setup();
        let mut pool = Mempool::new(100);

        let tx = TransactionBuilder::new(0, ClusterId::AFRICA)
            .value(100)
            .sign(&sk);

        pool.add(tx.clone(), &state).unwrap();
        let result = pool.add(tx, &state);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Duplicate"));
    }

    #[test]
    fn test_cluster_tx_ordering() {
        let (sk, _addr, state) = setup();
        let mut pool = Mempool::new(100);

        // Add txs with different gas prices
        for i in 0..5u64 {
            let tx = TransactionBuilder::new(i, ClusterId::AFRICA)
                .value(100)
                .gas_price(i + 1)
                .sign(&sk);
            pool.add(tx, &state).unwrap();
        }

        let cluster_txs = pool.get_cluster_txs(ClusterId::AFRICA, 10);
        assert_eq!(cluster_txs.len(), 5);

        // Should be sorted by gas price descending
        for i in 0..cluster_txs.len() - 1 {
            assert!(
                cluster_txs[i].gas_price >= cluster_txs[i + 1].gas_price,
                "Transactions must be sorted by gas price descending"
            );
        }
    }

    #[test]
    fn test_mempool_capacity() {
        let (sk, _addr, state) = setup();
        let mut pool = Mempool::new(2); // tiny pool

        for i in 0..3u64 {
            let tx = TransactionBuilder::new(i, ClusterId::AFRICA)
                .value(100)
                .sign(&sk);
            let result = pool.add(tx, &state);
            if i < 2 {
                assert!(result.is_ok());
            } else {
                assert!(result.is_err());
                assert!(result.unwrap_err().contains("full"));
            }
        }
    }

    #[test]
    fn test_replacement_requires_higher_gas_price() {
        let (sk, _addr, state) = setup();
        let mut pool = Mempool::new(100);

        let original = TransactionBuilder::new(0, ClusterId::AFRICA)
            .value(100)
            .gas_price(10)
            .sign(&sk);
        let underpriced = TransactionBuilder::new(0, ClusterId::AFRICA)
            .value(100)
            .gas_price(10)
            .sign(&sk);
        let replacement = TransactionBuilder::new(0, ClusterId::AFRICA)
            .value(100)
            .gas_price(11)
            .sign(&sk);

        pool.add(original, &state).unwrap();
        assert!(pool.add(underpriced, &state).is_err());
        pool.add(replacement, &state).unwrap();
        assert_eq!(pool.len(), 1);
        assert_eq!(pool.pending()[0].gas_price, 11);
    }

    #[test]
    fn test_full_pool_evicts_lowest_fee_tx() {
        let (sk, _addr, state) = setup();
        let mut pool = Mempool::new(2);

        pool.add(
            TransactionBuilder::new(0, ClusterId::AFRICA)
                .value(100)
                .gas_price(1)
                .sign(&sk),
            &state,
        )
        .unwrap();
        pool.add(
            TransactionBuilder::new(1, ClusterId::AFRICA)
                .value(100)
                .gas_price(2)
                .sign(&sk),
            &state,
        )
        .unwrap();
        pool.add(
            TransactionBuilder::new(2, ClusterId::AFRICA)
                .value(100)
                .gas_price(3)
                .sign(&sk),
            &state,
        )
        .unwrap();

        assert_eq!(pool.len(), 2);
        assert!(pool.pending().iter().all(|tx| tx.gas_price >= 2));
    }

    #[test]
    fn test_ordered_cluster_txs_preserve_sender_nonce() {
        let (sk, _addr, state) = setup();
        let mut pool = Mempool::new(100);

        pool.add(
            TransactionBuilder::new(1, ClusterId::AFRICA)
                .value(100)
                .gas_price(100)
                .sign(&sk),
            &state,
        )
        .unwrap();
        pool.add(
            TransactionBuilder::new(0, ClusterId::AFRICA)
                .value(100)
                .gas_price(1)
                .sign(&sk),
            &state,
        )
        .unwrap();

        let ordered = pool.get_cluster_txs_ordered(ClusterId::AFRICA, &state, 10, 0);
        assert_eq!(ordered.len(), 2);
        assert_eq!(ordered[0].nonce, 0);
        assert_eq!(ordered[1].nonce, 1);
    }
}
