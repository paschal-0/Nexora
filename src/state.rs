//! World state management for Nexora.
//!
//! Manages account states using an in-memory HashMap for V1.
//! Will be replaced with a Merkle Patricia Trie backed by RocksDB in Phase 2.

use crate::crypto::{Address, Hash};
use crate::encoding::{domain, Encoder};
use crate::types::account::Account;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// In-memory world state (V1 implementation).
///
/// Tracks all account balances, nonces, and contract state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorldState {
    /// Account states keyed by address.
    accounts: HashMap<Address, Account>,
}

impl WorldState {
    /// Create an empty world state.
    pub fn new() -> Self {
        WorldState {
            accounts: HashMap::new(),
        }
    }

    /// Create a world state with pre-funded genesis accounts.
    pub fn with_genesis_accounts(accounts: Vec<(Address, u128)>) -> Self {
        let mut state = Self::new();
        for (addr, balance) in accounts {
            state.accounts.insert(addr, Account::new(balance));
        }
        state
    }

    /// Get an account by address (returns empty account if not found).
    pub fn get_account(&self, address: &Address) -> Account {
        self.accounts
            .get(address)
            .cloned()
            .unwrap_or_else(Account::empty)
    }

    /// Set an account state. Removes the account if it's empty.
    pub fn set_account(&mut self, address: Address, account: Account) {
        if account.is_empty() {
            self.accounts.remove(&address);
        } else {
            self.accounts.insert(address, account);
        }
    }

    /// Get the balance of an address.
    pub fn balance_of(&self, address: &Address) -> u128 {
        self.get_account(address).balance
    }

    /// Get the nonce of an address.
    pub fn nonce_of(&self, address: &Address) -> u64 {
        self.get_account(address).nonce
    }

    /// Compute the state root hash (simple hash of all sorted accounts for V1).
    pub fn state_root(&self) -> Hash {
        if self.accounts.is_empty() {
            return Hash::ZERO;
        }

        // O(n) per call. To be replaced by an incremental sparse Merkle tree (P7).
        let mut sorted_keys: Vec<&Address> = self.accounts.keys().collect();
        sorted_keys.sort();

        let mut e = Encoder::new(domain::STATE_ROOT);
        e.u64(sorted_keys.len() as u64);
        for key in sorted_keys {
            e.fixed(&key.0).hash(&self.accounts[key].state_hash());
        }
        e.digest()
    }

    /// Total number of accounts in the state.
    pub fn account_count(&self) -> usize {
        self.accounts.len()
    }

    /// Check whether an address exists in the state.
    pub fn exists(&self, address: &Address) -> bool {
        self.accounts.contains_key(address)
    }

    /// Return a deterministic snapshot of all non-empty accounts.
    pub fn accounts(&self) -> Vec<(Address, Account)> {
        let mut accounts: Vec<(Address, Account)> = self
            .accounts
            .iter()
            .map(|(address, account)| (*address, account.clone()))
            .collect();
        accounts.sort_by_key(|(address, _)| address.0);
        accounts
    }
}

impl Default for WorldState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::PrivateKey;

    fn test_addr() -> Address {
        let sk = PrivateKey::generate();
        Address::from_public_key(&sk.public_key())
    }

    #[test]
    fn test_empty_state() {
        let state = WorldState::new();
        assert_eq!(state.account_count(), 0);
        assert_eq!(state.state_root(), Hash::ZERO);
    }

    #[test]
    fn test_get_nonexistent_account() {
        let state = WorldState::new();
        let addr = test_addr();
        let acc = state.get_account(&addr);
        assert!(acc.is_empty());
        assert_eq!(acc.balance, 0);
    }

    #[test]
    fn test_set_and_get_account() {
        let mut state = WorldState::new();
        let addr = test_addr();

        state.set_account(addr, Account::new(1_000_000));
        assert_eq!(state.balance_of(&addr), 1_000_000);
        assert_eq!(state.account_count(), 1);
    }

    #[test]
    fn test_genesis_accounts() {
        let addr1 = test_addr();
        let addr2 = test_addr();

        let state = WorldState::with_genesis_accounts(vec![(addr1, 1_000_000), (addr2, 2_000_000)]);

        assert_eq!(state.balance_of(&addr1), 1_000_000);
        assert_eq!(state.balance_of(&addr2), 2_000_000);
        assert_eq!(state.account_count(), 2);
    }

    #[test]
    fn test_state_root_deterministic() {
        let addr = test_addr();
        let mut state = WorldState::new();
        state.set_account(addr, Account::new(42));

        let r1 = state.state_root();
        let r2 = state.state_root();
        assert_eq!(r1, r2);
        assert!(!r1.is_zero());
    }

    #[test]
    fn test_state_root_changes() {
        let addr = test_addr();
        let mut state = WorldState::new();

        state.set_account(addr, Account::new(100));
        let r1 = state.state_root();

        state.set_account(addr, Account::new(200));
        let r2 = state.state_root();

        assert_ne!(r1, r2, "State root must change when state changes");
    }

    #[test]
    fn test_remove_empty_account() {
        let addr = test_addr();
        let mut state = WorldState::new();

        state.set_account(addr, Account::new(100));
        assert_eq!(state.account_count(), 1);

        state.set_account(addr, Account::empty());
        assert_eq!(state.account_count(), 0, "Empty accounts should be pruned");
    }
}
