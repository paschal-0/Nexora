//! World state: every account, in a sparse Merkle tree (`crate::smt`).
//!
//! Each account sits at `state_key(address)` with value hash
//! `H(address, account.state_hash())`; the state root is the tree's root. An
//! update costs O(log n) hashing, and cloning the state is O(1), so
//! executing a block on a copy, keeping snapshots, and persisting only what
//! changed are all cheap.
//!
//! A state is held one of two ways, with the same roots and proofs:
//!
//! - **in memory**: the whole tree (genesis, snapshots, tests, and
//!   [`crate::storage::InMemoryStorage`]);
//! - **on disk** ([`disk`]): the accounts stay in a durable store, and memory
//!   holds a fixed-size top of the tree plus the changes since the last
//!   commit. Durable stores hand these out, so a node's memory does not grow
//!   with the number of accounts.

pub mod disk;

use crate::crypto::{Address, Hash};
use crate::encoding::{domain, Encoder};
use crate::smt::{Smt, SmtProof};
use crate::types::account::Account;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// Where `address` lives in the state tree.
pub fn state_key(address: &Address) -> Hash {
    let mut e = Encoder::new(domain::STATE_KEY);
    e.fixed(&address.0);
    e.digest()
}

/// The leaf value hash committed for `address` holding `account`.
pub fn account_leaf_hash(address: &Address, account: &Account) -> Hash {
    let mut e = Encoder::new(domain::STATE_ROOT);
    e.fixed(&address.0).hash(&account.state_hash());
    e.digest()
}

/// The world state.
#[derive(Clone)]
pub struct WorldState {
    repr: Repr,
}

#[derive(Clone)]
enum Repr {
    Memory(Smt<(Address, Account)>),
    Disk(disk::DiskState),
}

impl Default for WorldState {
    fn default() -> Self {
        WorldState {
            repr: Repr::Memory(Smt::new()),
        }
    }
}

impl fmt::Debug for WorldState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorldState")
            .field("on_disk", &self.as_disk().is_some())
            .field("accounts", &self.account_count())
            .field("root", &self.state_root())
            .finish()
    }
}

impl WorldState {
    /// Create an empty world state.
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn from_disk(state: disk::DiskState) -> Self {
        WorldState {
            repr: Repr::Disk(state),
        }
    }

    pub(crate) fn as_disk(&self) -> Option<&disk::DiskState> {
        match &self.repr {
            Repr::Disk(state) => Some(state),
            Repr::Memory(_) => None,
        }
    }

    pub(crate) fn as_memory(&self) -> Option<&Smt<(Address, Account)>> {
        match &self.repr {
            Repr::Memory(tree) => Some(tree),
            Repr::Disk(_) => None,
        }
    }

    /// Create a world state with pre-funded genesis accounts.
    pub fn with_genesis_accounts(accounts: Vec<(Address, u128)>) -> Self {
        let mut state = Self::new();
        for (addr, balance) in accounts {
            state.set_account(addr, Account::new(balance));
        }
        state
    }

    /// Build an in-memory state from a list of accounts.
    pub fn from_accounts(accounts: impl IntoIterator<Item = (Address, Account)>) -> Self {
        // Empty accounts are not stored; a later entry for an address
        // replaces an earlier one, as with repeated `set_account`.
        let mut latest: std::collections::HashMap<Address, Account> = Default::default();
        for (address, account) in accounts {
            latest.insert(address, account);
        }
        let entries = latest
            .into_iter()
            .filter(|(_, account)| !account.is_empty())
            .map(|(address, account)| {
                let value_hash = account_leaf_hash(&address, &account);
                (state_key(&address), (address, account), value_hash)
            })
            .collect();
        WorldState {
            repr: Repr::Memory(Smt::from_entries(entries)),
        }
    }

    /// Get an account by address (returns empty account if not found).
    pub fn get_account(&self, address: &Address) -> Account {
        let key = state_key(address);
        match &self.repr {
            Repr::Memory(tree) => tree.get(&key).map(|(_, account)| account.clone()),
            Repr::Disk(state) => state.get(&key).map(|(_, account)| account),
        }
        .unwrap_or_else(Account::empty)
    }

    /// Set an account state. Removes the account if it's empty.
    pub fn set_account(&mut self, address: Address, account: Account) {
        let key = state_key(&address);
        match &mut self.repr {
            Repr::Memory(tree) => {
                if account.is_empty() {
                    tree.remove(&key);
                } else {
                    let value_hash = account_leaf_hash(&address, &account);
                    tree.insert(key, (address, account), value_hash);
                }
            }
            Repr::Disk(state) => {
                state.set(key, (!account.is_empty()).then_some((address, account)));
            }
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

    /// The state root: the root of the account tree (`ZERO` when empty).
    pub fn state_root(&self) -> Hash {
        match &self.repr {
            Repr::Memory(tree) => tree.root(),
            Repr::Disk(state) => state.root(),
        }
    }

    /// A proof of `address`'s account (or its absence) against the root.
    pub fn proof(&self, address: &Address) -> SmtProof {
        let key = state_key(address);
        match &self.repr {
            Repr::Memory(tree) => tree.proof(&key),
            Repr::Disk(state) => state.proof(&key),
        }
    }

    /// Total number of accounts in the state.
    pub fn account_count(&self) -> usize {
        match &self.repr {
            Repr::Memory(tree) => tree.len(),
            Repr::Disk(state) => state.count(),
        }
    }

    /// Check whether an address exists in the state.
    pub fn exists(&self, address: &Address) -> bool {
        !self.get_account(address).is_empty()
    }

    /// Every non-empty account, sorted by address. On disk this reads them
    /// all.
    pub fn accounts(&self) -> Vec<(Address, Account)> {
        let mut accounts: Vec<(Address, Account)> = match &self.repr {
            Repr::Memory(tree) => tree
                .entries()
                .into_iter()
                .map(|(_, (address, account))| (*address, account.clone()))
                .collect(),
            Repr::Disk(state) => state.entries().into_iter().map(|(_, e)| e).collect(),
        };
        accounts.sort_by_key(|(address, _)| address.0);
        accounts
    }

    /// Accounts that differ from `old`: the new account, or `None` if it was
    /// removed. Between in-memory states this costs time proportional to
    /// the changes; otherwise it compares every account.
    pub fn diff(&self, old: &WorldState) -> Vec<(Address, Option<Account>)> {
        if let (Repr::Memory(new), Repr::Memory(old)) = (&self.repr, &old.repr) {
            return new
                .diff(old)
                .into_iter()
                .map(|(key, value)| match value {
                    Some((address, account)) => (*address, Some(account.clone())),
                    None => {
                        let (address, _) = old.get(&key).expect("removed key was in old");
                        (*address, None)
                    }
                })
                .collect();
        }
        let before: std::collections::BTreeMap<Address, Account> =
            old.accounts().into_iter().collect();
        let mut after: std::collections::BTreeMap<Address, Account> =
            self.accounts().into_iter().collect();
        let mut changes: Vec<(Address, Option<Account>)> = before
            .keys()
            .filter(|address| !after.contains_key(address))
            .map(|address| (*address, None))
            .collect();
        after.retain(|address, account| before.get(address) != Some(account));
        changes.extend(after.into_iter().map(|(a, account)| (a, Some(account))));
        changes
    }
}

/// Two states are equal when they hold the same accounts, which their roots
/// commit to.
impl PartialEq for WorldState {
    fn eq(&self, other: &Self) -> bool {
        self.account_count() == other.account_count() && self.state_root() == other.state_root()
    }
}

impl Eq for WorldState {}

impl Serialize for WorldState {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.accounts().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for WorldState {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let accounts = Vec::<(Address, Account)>::deserialize(deserializer)?;
        Ok(WorldState::from_accounts(accounts))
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

    #[test]
    fn test_diff_and_proofs() {
        let (a, b, c) = (test_addr(), test_addr(), test_addr());
        let mut state = WorldState::with_genesis_accounts(vec![(a, 10), (b, 20)]);
        let before = state.clone();
        state.set_account(a, Account::new(11));
        state.set_account(b, Account::empty());
        state.set_account(c, Account::new(5));
        let mut diff = state.diff(&before);
        diff.sort_by_key(|(addr, _)| addr.0);
        let mut expected = vec![
            (a, Some(Account::new(11))),
            (b, None),
            (c, Some(Account::new(5))),
        ];
        expected.sort_by_key(|(addr, _)| addr.0);
        assert_eq!(diff, expected);
        assert_eq!(before.balance_of(&b), 20, "the clone kept its accounts");

        let root = state.state_root();
        let account = state.get_account(&a);
        assert!(state.proof(&a).verify(
            &root,
            &state_key(&a),
            Some(&account_leaf_hash(&a, &account))
        ));
        assert!(state.proof(&b).verify(&root, &state_key(&b), None));

        let copy: WorldState = bincode::deserialize(&bincode::serialize(&state).unwrap()).unwrap();
        assert_eq!(copy, state);
        assert_eq!(copy.accounts(), state.accounts());
    }

    /// Rough throughput of the pieces snapshot sync is made of. Run with
    /// `cargo test --release --lib state::tests::scale -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn scale() {
        let n: u32 = std::env::var("NEXORA_SCALE_ACCOUNTS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(200_000);
        let started = std::time::Instant::now();
        let mut state = WorldState::new();
        for i in 0..n {
            let mut bytes = [0u8; 20];
            bytes[..4].copy_from_slice(&i.to_be_bytes());
            state.set_account(Address(bytes), Account::new(u128::from(i) + 1));
        }
        let root = state.state_root();
        println!("{n} accounts inserted in {:?}", started.elapsed());

        let started = std::time::Instant::now();
        let bytes = bincode::serialize(&state).unwrap();
        println!("encoded {} bytes in {:?}", bytes.len(), started.elapsed());
        let started = std::time::Instant::now();
        let decoded: WorldState = bincode::deserialize(&bytes).unwrap();
        assert_eq!(decoded.state_root(), root);
        println!("decoded and rebuilt the tree in {:?}", started.elapsed());

        let started = std::time::Instant::now();
        let mut next = state.clone();
        for i in 0..1_000u32 {
            let mut bytes = [0u8; 20];
            bytes[..4].copy_from_slice(&(i * 97).to_be_bytes());
            next.set_account(Address(bytes), Account::new(7));
        }
        let _ = next.state_root();
        let diff = next.diff(&state);
        println!(
            "1000 updates + root + diff ({}) in {:?}",
            diff.len(),
            started.elapsed()
        );
    }
}
