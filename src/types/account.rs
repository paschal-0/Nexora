//! Account state for the Nexora world state.

use crate::crypto::Hash;
use crate::encoding::{domain, Encoder};
use crate::types::cluster::ClusterId;
use serde::{Deserialize, Serialize};

/// Represents an account in the Nexora world state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Account {
    /// Transaction counter (prevents replay attacks).
    pub nonce: u64,

    /// Balance in smallest NXR unit (1 NXR = 10^9 base units).
    pub balance: u128,

    /// Hash of smart contract code (`None` for externally owned accounts).
    pub code_hash: Option<Hash>,

    /// Merkle root of account storage (for contract accounts).
    pub storage_root: Hash,

    /// The cluster this account first transacted through, set by its first
    /// successful outgoing transaction. Used to decide whether a transfer
    /// crosses clusters. Accounts that never sent anything have no home.
    pub home_cluster: Option<ClusterId>,
}

impl Account {
    /// NXR decimal precision: 1 NXR = 10^9 base units.
    pub const DECIMALS: u32 = 9;

    /// Create a new externally owned account with the given balance.
    pub fn new(balance: u128) -> Self {
        Account {
            nonce: 0,
            balance,
            code_hash: None,
            storage_root: Hash::ZERO,
            home_cluster: None,
        }
    }

    /// Create an empty account (zero balance, zero nonce).
    pub fn empty() -> Self {
        Self::new(0)
    }

    /// Whether this account is functionally empty (can be pruned).
    pub fn is_empty(&self) -> bool {
        self.nonce == 0 && self.balance == 0 && self.code_hash.is_none()
    }

    /// Whether this is a smart contract account.
    pub fn is_contract(&self) -> bool {
        self.code_hash.is_some()
    }

    /// Convert NXR token amount to base units.
    pub fn nxr_to_base(nxr: u64) -> u128 {
        nxr as u128 * 10u128.pow(Self::DECIMALS)
    }

    /// Convert base units to NXR (integer part only).
    pub fn base_to_nxr(base: u128) -> u64 {
        (base / 10u128.pow(Self::DECIMALS)) as u64
    }

    /// Compute a unique hash representing this account state.
    pub fn state_hash(&self) -> Hash {
        let mut e = Encoder::new(domain::ACCOUNT);
        e.u64(self.nonce).u128(self.balance);
        match &self.code_hash {
            Some(hash) => e.u8(1).hash(hash),
            None => e.u8(0),
        };
        e.hash(&self.storage_root);
        match self.home_cluster {
            Some(cluster) => e.u8(1).u8(cluster.0),
            None => e.u8(0),
        };
        e.digest()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_account_new() {
        let acc = Account::new(1000);
        assert_eq!(acc.nonce, 0);
        assert_eq!(acc.balance, 1000);
        assert!(!acc.is_contract());
    }

    #[test]
    fn test_account_empty() {
        let acc = Account::empty();
        assert!(acc.is_empty());
        assert_eq!(acc.balance, 0);
    }

    #[test]
    fn test_nxr_conversion() {
        let base = Account::nxr_to_base(100); // 100 NXR
        assert_eq!(base, 100_000_000_000);
        assert_eq!(Account::base_to_nxr(base), 100);
    }

    #[test]
    fn test_account_state_hash_deterministic() {
        let acc = Account::new(42);
        let h1 = acc.state_hash();
        let h2 = acc.state_hash();
        assert_eq!(h1, h2);
    }

    #[test]
    fn test_account_state_hash_differs() {
        let acc1 = Account::new(100);
        let acc2 = Account::new(200);
        assert_ne!(acc1.state_hash(), acc2.state_hash());
    }
}
