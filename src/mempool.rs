//! Transaction mempool for Nexora.
//!
//! Validates, orders, and stores pending transactions before block inclusion.
//!
//! **Admission.** Anyone can gossip transactions, so the pool must not be
//! cheap to fill. A transaction may run at most [`MAX_NONCE_AHEAD`] nonces
//! ahead of its sender's account (one per nonce, so that also caps each
//! sender), a sender's pending transactions together must fit its
//! balance, and a replacement must raise the gas price by
//! [`REPLACEMENT_BUMP_PERCENT`]. When the pool is full, transactions that
//! cannot execute yet (a nonce gap before them) go first, and only ever
//! make room for each other: spam that never executes, and so never pays,
//! can only take space nobody paying wants. Eviction takes a sender's
//! last transaction, so it never opens a gap.

use crate::crypto::Address;
use crate::crypto::Hash;
use crate::state::WorldState;
use crate::types::cluster::ClusterId;
use crate::types::transaction::SignedTransaction;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

/// How many recent arrivals the pool remembers for `arrived_since`.
pub const ARRIVAL_LOG: usize = 4096;

/// How far past its account nonce a sender's transaction may be.
pub const MAX_NONCE_AHEAD: u64 = 64;

/// How much more a replacement must offer per gas, in percent.
pub const REPLACEMENT_BUMP_PERCENT: u64 = 10;

/// The transaction mempool — holds validated pending transactions.
pub struct Mempool {
    /// Transactions keyed by their hash.
    transactions: HashMap<Hash, SignedTransaction>,

    /// Each sender's pending transactions by nonce.
    by_sender: HashMap<Address, BTreeMap<u64, Hash>>,

    /// Maximum number of transactions to hold.
    max_size: usize,

    /// Recent arrivals in order, each with a sequence number, for feeds.
    arrivals: VecDeque<(u64, Hash)>,
    next_arrival: u64,
}

/// A transaction that could be evicted to make room.
struct Evictable {
    hash: Hash,
    gas_price: u64,
    /// Whether it could execute now (no nonce gap before it).
    ready: bool,
}

impl Mempool {
    /// Create a new mempool with the given capacity.
    pub fn new(max_size: usize) -> Self {
        Mempool {
            transactions: HashMap::new(),
            by_sender: HashMap::new(),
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
        if tx.nonce - account_nonce >= MAX_NONCE_AHEAD {
            return Err(format!(
                "Nonce too far ahead: tx={}, account={}, at most {} ahead",
                tx.nonce,
                account_nonce,
                MAX_NONCE_AHEAD - 1
            ));
        }

        let tx_hash = tx.hash();
        if self.transactions.contains_key(&tx_hash) {
            return Err("Duplicate transaction".to_string());
        }

        let replaced = self.hash_at(&tx.from, tx.nonce);
        if let Some(existing) = replaced.and_then(|hash| self.transactions.get(&hash)) {
            let floor =
                u128::from(existing.gas_price) * u128::from(100 + REPLACEMENT_BUMP_PERCENT) / 100;
            if u128::from(tx.gas_price) < floor.max(u128::from(existing.gas_price) + 1) {
                return Err(format!(
                    "Replacement transaction underpriced: offer at least {}% more than {} per gas",
                    REPLACEMENT_BUMP_PERCENT, existing.gas_price
                ));
            }
        }

        // Everything the sender has pending must fit its balance, this
        // transaction included (in place of the one it replaces).
        let committed: u128 = self
            .pending_from(&tx.from)
            .into_iter()
            .filter(|pending| pending.nonce != tx.nonce)
            .map(|pending| pending.value + pending.fee())
            .sum();
        let total_cost = committed + tx.value + tx.fee();
        let balance = state.balance_of(&tx.from);
        if balance < total_cost {
            return Err(format!(
                "Insufficient balance: need={}, have={} (including pending transactions)",
                total_cost, balance
            ));
        }

        if let Some(hash) = replaced {
            self.remove(&hash);
        } else if self.transactions.len() >= self.max_size {
            self.make_room(&tx, state)?;
        }

        self.by_sender
            .entry(tx.from)
            .or_default()
            .insert(tx.nonce, tx_hash);
        self.transactions.insert(tx_hash, tx);
        if self.arrivals.len() == ARRIVAL_LOG {
            self.arrivals.pop_front();
        }
        self.arrivals.push_back((self.next_arrival, tx_hash));
        self.next_arrival += 1;
        Ok(tx_hash)
    }

    /// Evict one transaction for `tx`, or say why it cannot come in.
    fn make_room(&mut self, tx: &SignedTransaction, state: &WorldState) -> Result<(), String> {
        let ready = tx.nonce <= self.next_nonce(&tx.from, state.nonce_of(&tx.from));
        let victim = self
            .evictable(state, &tx.from)
            .filter(|victim| match (victim.ready, ready) {
                // A transaction that can execute displaces one that cannot.
                (false, true) => true,
                (false, false) | (true, true) => tx.gas_price > victim.gas_price,
                // One that cannot execute never displaces one that can.
                (true, false) => false,
            })
            .ok_or_else(|| "Mempool is full".to_string())?;
        self.remove(&victim.hash);
        Ok(())
    }

    /// The transaction to evict first: of every other sender's last
    /// transaction, one that cannot execute yet, else the cheapest.
    fn evictable(&self, state: &WorldState, except: &Address) -> Option<Evictable> {
        let mut best: Option<Evictable> = None;
        for (sender, nonces) in &self.by_sender {
            if sender == except {
                continue;
            }
            let Some((&last, &hash)) = nonces.iter().next_back() else {
                continue;
            };
            let first = state.nonce_of(sender);
            // Ready if the nonces from the account's run on without a gap.
            let ready = nonces.range(first..).map(|(n, _)| *n).eq(first..=last);
            let gas_price = self.transactions[&hash].gas_price;
            let better = best.as_ref().is_none_or(|current| {
                (current.ready && !ready)
                    || (current.ready == ready && gas_price < current.gas_price)
            });
            if better {
                best = Some(Evictable {
                    hash,
                    gas_price,
                    ready,
                });
            }
        }
        best
    }

    /// Remove a transaction from the pool (after block inclusion).
    pub fn remove(&mut self, tx_hash: &Hash) -> Option<SignedTransaction> {
        let tx = self.transactions.remove(tx_hash)?;
        if let Some(nonces) = self.by_sender.get_mut(&tx.from) {
            nonces.remove(&tx.nonce);
            if nonces.is_empty() {
                self.by_sender.remove(&tx.from);
            }
        }
        Some(tx)
    }

    /// Drop transactions that can no longer execute because their sender's
    /// nonce has moved past them. Call after every applied block.
    pub fn prune_stale(&mut self, state: &WorldState) {
        let stale: Vec<Hash> = self
            .transactions
            .iter()
            .filter(|(_, tx)| tx.nonce < state.nonce_of(&tx.from))
            .map(|(hash, _)| *hash)
            .collect();
        for hash in stale {
            self.remove(&hash);
        }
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
        self.by_sender
            .get(sender)
            .map(|nonces| {
                nonces
                    .values()
                    .map(|hash| &self.transactions[hash])
                    .collect()
            })
            .unwrap_or_default()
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
        self.by_sender.clear();
    }

    fn hash_at(&self, sender: &Address, nonce: u64) -> Option<Hash> {
        self.by_sender.get(sender)?.get(&nonce).copied()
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
        let (a, b, c, state) = three_senders();
        let mut pool = Mempool::new(2);
        pool.add(transfer(&a, 0, 1), &state).unwrap();
        pool.add(transfer(&b, 0, 2), &state).unwrap();
        pool.add(transfer(&c, 0, 3), &state).unwrap();
        assert_eq!(pool.len(), 2);
        assert!(pool.pending().iter().all(|tx| tx.gas_price >= 2));
        // Paying no more than the cheapest gets nothing in.
        let (d, _, _, _) = three_senders();
        let mut state = state;
        state.set_account(
            Address::from_public_key(&d.public_key()),
            Account::new(Account::nxr_to_base(10)),
        );
        assert!(pool.add(transfer(&d, 0, 2), &state).is_err());
    }

    fn transfer(key: &PrivateKey, nonce: u64, gas_price: u64) -> SignedTransaction {
        TransactionBuilder::new(nonce, ClusterId::AFRICA)
            .value(100)
            .gas_price(gas_price)
            .sign(key)
    }

    /// Three funded senders.
    fn three_senders() -> (PrivateKey, PrivateKey, PrivateKey, WorldState) {
        let keys = [
            PrivateKey::generate(),
            PrivateKey::generate(),
            PrivateKey::generate(),
        ];
        let mut state = WorldState::new();
        for key in &keys {
            state.set_account(
                Address::from_public_key(&key.public_key()),
                Account::new(Account::nxr_to_base(10)),
            );
        }
        let [a, b, c] = keys;
        (a, b, c, state)
    }

    #[test]
    fn a_sender_cannot_queue_far_ahead_or_past_its_balance() {
        let (sk, addr, mut state) = setup();
        let mut pool = Mempool::new(1_000);
        assert!(pool
            .add(transfer(&sk, MAX_NONCE_AHEAD - 1, 1), &state)
            .is_ok());
        let err = pool
            .add(transfer(&sk, MAX_NONCE_AHEAD, 1), &state)
            .unwrap_err();
        assert!(err.contains("too far ahead"), "{err}");

        // Each transaction alone fits the balance; together they do not.
        pool.clear();
        let one = transfer(&sk, 0, 1);
        let cost = one.value + one.fee();
        state.set_account(addr, Account::new(cost * 2));
        pool.add(one, &state).unwrap();
        pool.add(transfer(&sk, 1, 1), &state).unwrap();
        let err = pool.add(transfer(&sk, 2, 1), &state).unwrap_err();
        assert!(err.contains("including pending"), "{err}");
        // A replacement counts in place of the one it replaces.
        state.set_account(addr, Account::new(cost * 2 + transfer(&sk, 1, 2).fee()));
        assert!(pool.add(transfer(&sk, 1, 2), &state).is_ok());
    }

    #[test]
    fn a_replacement_must_pay_ten_percent_more() {
        let (sk, _addr, state) = setup();
        let mut pool = Mempool::new(10);
        pool.add(transfer(&sk, 0, 100), &state).unwrap();
        let err = pool.add(transfer(&sk, 0, 109), &state).unwrap_err();
        assert!(err.contains("underpriced"), "{err}");
        pool.add(transfer(&sk, 0, 110), &state).unwrap();
        assert_eq!(pool.len(), 1);
        assert_eq!(pool.pending()[0].gas_price, 110);
        // Small prices still have to rise.
        pool.add(transfer(&sk, 1, 1), &state).unwrap();
        assert!(pool.add(transfer(&sk, 1, 1), &state).is_err());
        assert!(pool.add(transfer(&sk, 1, 2), &state).is_ok());
    }

    #[test]
    fn a_full_pool_drops_what_cannot_execute_before_what_pays() {
        let (a, b, c, state) = three_senders();
        let mut pool = Mempool::new(2);
        // `a` is ready; `b` skipped nonce 0, so its transaction cannot run.
        pool.add(transfer(&a, 0, 5), &state).unwrap();
        let gapped = pool.add(transfer(&b, 1, 50), &state).unwrap();

        // A ready transaction displaces the gapped one, though it pays less.
        let ready = pool.add(transfer(&c, 0, 1), &state).unwrap();
        assert!(pool.get(&gapped).is_none());
        assert!(pool.get(&ready).is_some());

        // A gapped transaction cannot displace ready ones, whatever it pays.
        let err = pool.add(transfer(&b, 3, 1_000), &state).unwrap_err();
        assert!(err.contains("full"), "{err}");

        // Eviction takes a sender's last transaction, never one in the
        // middle: `a` keeps nonce 0 when its nonce 1 is the cheapest.
        let mut pool = Mempool::new(3);
        pool.add(transfer(&a, 0, 1), &state).unwrap();
        pool.add(transfer(&a, 1, 2), &state).unwrap();
        pool.add(transfer(&b, 0, 3), &state).unwrap();
        pool.add(transfer(&c, 0, 4), &state).unwrap();
        let left: Vec<(u64, u64)> = pool
            .pending_from(&Address::from_public_key(&a.public_key()))
            .iter()
            .map(|tx| (tx.nonce, tx.gas_price))
            .collect();
        assert_eq!(left, vec![(0, 1)]);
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
