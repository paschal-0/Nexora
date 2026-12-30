//! World state kept in the store, with a fixed-size summary in memory.
//!
//! Accounts live on disk, keyed by their state key. Memory holds only the
//! first [`BUCKET_BITS`] levels of the state tree: one node per *bucket*
//! (the accounts whose state keys share their first 16 bits), with the
//! bucket's subtree hash and account count. That is about 10 MB at most,
//! however many accounts there are. When an account changes, its bucket's
//! subtree is rebuilt from the store (a handful of accounts at a million,
//! about 1,500 at a hundred million) and the path above it is rehashed.
//! The root, counts and proofs are exactly those of the in-memory tree
//! ([`crate::smt`]) over the same accounts.
//!
//! A [`DiskState`] is the state as last committed plus the changes made to
//! it since, which stay in memory until the next commit. Cloning one is
//! O(1), as with the in-memory state.
//!
//! **Older views.** A view taken before a commit must keep reading the
//! state it was taken at (a snapshot being encoded off the chain lock, for
//! one). The [`StateStore`] records what each commit overwrote before it
//! writes, and keeps those records while any view older than the commit is
//! alive. A view reads the store, then the records: a value a newer commit
//! wrote is replaced by what was there before it.

use super::{account_leaf_hash, state_key, WorldState};
use crate::crypto::{Address, Hash};
use crate::smt::{self, Smt, SmtProof};
use crate::storage::StorageResult;
use crate::types::account::Account;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

/// Tree levels kept in memory. A bucket is a 16-bit state key prefix.
pub const BUCKET_BITS: usize = 16;

/// An account as stored: its address and its state.
pub type Entry = (Address, Account);

/// The bucket of a state key: its first 16 bits.
pub fn bucket_of(key: &Hash) -> u16 {
    u16::from_be_bytes([key.0[0], key.0[1]])
}

/// The first and last state keys in `bucket`.
pub fn bucket_range(bucket: u16) -> (Hash, Hash) {
    let [a, b] = bucket.to_be_bytes();
    let mut low = [0u8; 32];
    let mut high = [0xffu8; 32];
    low[..2].copy_from_slice(&[a, b]);
    high[..2].copy_from_slice(&[a, b]);
    (Hash(low), Hash(high))
}

/// A subtree's hash and how many accounts it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub hash: Hash,
    pub count: u64,
}

impl Summary {
    const EMPTY: Summary = Summary {
        hash: Hash::ZERO,
        count: 0,
    };
}

/// Where a disk-backed state reads committed accounts from. Each call must
/// read one consistent version of the store.
pub trait AccountSource: Send + Sync {
    fn account(&self, key: &Hash) -> StorageResult<Option<Entry>>;
    /// Every account in `bucket`, in state key order.
    fn bucket(&self, bucket: u16) -> StorageResult<Vec<(Hash, Entry)>>;
    /// Every account, in state key order.
    fn for_each(&self, f: &mut dyn FnMut(Hash, Entry)) -> StorageResult<()>;
    /// The summary of every non-empty bucket.
    fn summaries(&self) -> StorageResult<Vec<(u16, Summary)>>;
}

/// The hash of the subtree at `depth` holding `leaves` (state key, leaf
/// node hash), sorted by key: the compact tree's rule, as in [`crate::smt`].
fn subtree_hash(leaves: &[(Hash, Hash)], depth: usize) -> Hash {
    match leaves {
        [] => Hash::ZERO,
        [(_, leaf)] => *leaf,
        _ => {
            let mid = leaves.partition_point(|(key, _)| !smt::bit(key, depth));
            smt::branch_hash(
                &subtree_hash(&leaves[..mid], depth + 1),
                &subtree_hash(&leaves[mid..], depth + 1),
            )
        }
    }
}

/// The summary of one bucket holding `entries`, in state key order.
fn bucket_summary<'a>(entries: impl Iterator<Item = (&'a Hash, &'a Entry)>) -> Summary {
    let leaves: Vec<(Hash, Hash)> = entries
        .map(|(key, (address, account))| {
            (
                *key,
                smt::leaf_hash(key, &account_leaf_hash(address, account)),
            )
        })
        .collect();
    Summary {
        hash: subtree_hash(&leaves, BUCKET_BITS),
        count: leaves.len() as u64,
    }
}

// ── The in-memory top of the tree ───────────────────────────────────────────

/// A node of the top tree. Nodes at depth [`BUCKET_BITS`] are buckets and
/// have no children. Empty subtrees are absent.
#[derive(Debug)]
struct TopNode {
    summary: Summary,
    left: TopLink,
    right: TopLink,
}

type TopLink = Option<Arc<TopNode>>;

fn link_summary(link: &TopLink) -> Summary {
    link.as_ref().map_or(Summary::EMPTY, |node| node.summary)
}

/// A node over two subtrees. A subtree holding one account hashes as that
/// account's leaf, wherever it sits.
fn join(left: TopLink, right: TopLink) -> TopLink {
    let (l, r) = (link_summary(&left), link_summary(&right));
    let count = l.count + r.count;
    let hash = match count {
        0 => return None,
        1 if l.count == 1 => l.hash,
        1 => r.hash,
        _ => smt::branch_hash(&l.hash, &r.hash),
    };
    Some(Arc::new(TopNode {
        summary: Summary { hash, count },
        left,
        right,
    }))
}

fn bucket_bit(bucket: u16, depth: usize) -> bool {
    (bucket >> (BUCKET_BITS - 1 - depth)) & 1 == 1
}

/// `link` with the buckets in `updates` (sorted, all under `link`) set to
/// new summaries. Only the paths to updated buckets are rebuilt.
fn update_top(link: &TopLink, depth: usize, updates: &[(u16, Summary)]) -> TopLink {
    if updates.is_empty() {
        return link.clone();
    }
    if depth == BUCKET_BITS {
        let (_, summary) = updates[updates.len() - 1];
        return (summary.count > 0).then(|| {
            Arc::new(TopNode {
                summary,
                left: None,
                right: None,
            })
        });
    }
    let mid = updates.partition_point(|(bucket, _)| !bucket_bit(*bucket, depth));
    let (left, right) = match link {
        Some(node) => (&node.left, &node.right),
        None => (&None, &None),
    };
    join(
        update_top(left, depth + 1, &updates[..mid]),
        update_top(right, depth + 1, &updates[mid..]),
    )
}

// ── The shared store handle ─────────────────────────────────────────────────

/// One store's committed state: where to read accounts, the top of the
/// tree as last committed, and what recent commits overwrote.
pub struct StateStore {
    source: Box<dyn AccountSource>,
    inner: Mutex<Inner>,
}

struct Inner {
    /// Commits since the store was opened.
    version: u64,
    top: TopLink,
    /// For each key a commit overwrote: the commit's version and the value
    /// before it, oldest first.
    undo: BTreeMap<Hash, Vec<(u64, Option<Entry>)>>,
    /// Live views, by the version they read.
    pins: BTreeMap<u64, usize>,
}

impl Inner {
    /// What `key` held at `version`, if a later commit changed it.
    fn as_of(&self, version: u64, key: &Hash) -> Option<Option<Entry>> {
        self.undo
            .get(key)?
            .iter()
            .find(|(v, _)| *v > version)
            .map(|(_, old)| old.clone())
    }

    /// The keys changed after `version` in `range`, with their values then.
    fn changed_since(&self, version: u64, low: Hash, high: Hash) -> Vec<(Hash, Option<Entry>)> {
        self.undo
            .range(low..=high)
            .filter_map(|(key, history)| {
                history
                    .iter()
                    .find(|(v, _)| *v > version)
                    .map(|(_, old)| (*key, old.clone()))
            })
            .collect()
    }

    /// Forget what no live view can need.
    fn prune(&mut self) {
        let oldest = self.pins.keys().next().copied().unwrap_or(u64::MAX);
        let keep_after = oldest.min(self.version);
        self.undo.retain(|_, history| {
            history.retain(|(v, _)| *v > keep_after);
            !history.is_empty()
        });
    }
}

/// What a commit writes: account changes, bucket summaries, and whether
/// the stored accounts are replaced outright.
pub struct Plan {
    /// Every stored account and bucket summary is deleted first.
    pub clear: bool,
    writes: Writes,
    pub summaries: Vec<(u16, Option<Summary>)>,
    top: TopLink,
}

enum Writes {
    Changes(Vec<(Hash, Option<Entry>)>),
    /// Every account of an in-memory tree, written from the tree itself so
    /// a large state is not copied (a snapshot restore of a million).
    All(Smt<Entry>),
}

impl Plan {
    /// Visit every account write in state key order; `None` deletes.
    pub fn for_each_write(
        &self,
        f: &mut dyn FnMut(&Hash, Option<&Entry>) -> StorageResult<()>,
    ) -> StorageResult<()> {
        match &self.writes {
            Writes::Changes(changes) => {
                for (key, entry) in changes {
                    f(key, entry.as_ref())?;
                }
                Ok(())
            }
            Writes::All(tree) => {
                let mut result = Ok(());
                tree.for_each(&mut |key, entry, _| {
                    if result.is_ok() {
                        result = f(key, Some(entry));
                    }
                });
                result
            }
        }
    }
}

/// Bucket summaries from leaves (state key, leaf node hash) sorted by key.
fn summaries_of(leaves: &[(Hash, Hash)]) -> Vec<(u16, Summary)> {
    leaves
        .chunk_by(|a, b| bucket_of(&a.0) == bucket_of(&b.0))
        .map(|bucket| {
            (
                bucket_of(&bucket[0].0),
                Summary {
                    hash: subtree_hash(bucket, BUCKET_BITS),
                    count: bucket.len() as u64,
                },
            )
        })
        .collect()
}

/// The state root of `accounts`, which must be distinct and non-empty,
/// without building the tree: 64 bytes per account.
pub fn root_of<'a>(accounts: impl Iterator<Item = (&'a Address, &'a Account)>) -> Hash {
    let mut leaves: Vec<(Hash, Hash)> = accounts
        .map(|(address, account)| {
            let key = state_key(address);
            (
                key,
                smt::leaf_hash(&key, &account_leaf_hash(address, account)),
            )
        })
        .collect();
    leaves.sort_unstable_by_key(|(key, _)| *key);
    subtree_hash(&leaves, 0)
}

/// Accounts written per batch by an [`Importer`].
const IMPORT_BATCH: usize = if cfg!(test) { 7 } else { 50_000 };

/// Writes a whole state into a store in batches, as the accounts arrive,
/// keeping only a leaf hash per account in memory. Accounts must be
/// non-empty and come in strictly increasing address order. Until the last
/// batch is committed the store's state is incomplete, so only a store no
/// chain is running on may import.
pub struct Importer {
    started: bool,
    batch: Vec<(Hash, Option<Entry>)>,
    leaves: Vec<(Hash, Hash)>,
    last: Option<Address>,
}

impl Importer {
    pub fn new() -> Self {
        Importer {
            started: false,
            batch: Vec::new(),
            leaves: Vec::new(),
            last: None,
        }
    }

    /// Add an account; returns a batch to commit when one is full.
    pub fn add(&mut self, address: Address, account: Account) -> Result<Option<Plan>, String> {
        if account.is_empty() {
            return Err("an imported account is empty".to_string());
        }
        if self.last.is_some_and(|last| last >= address) {
            return Err("imported accounts are not in increasing address order".to_string());
        }
        self.last = Some(address);
        let key = state_key(&address);
        let leaf = smt::leaf_hash(&key, &account_leaf_hash(&address, &account));
        self.leaves.push((key, leaf));
        self.batch.push((key, Some((address, account))));
        Ok((self.batch.len() >= IMPORT_BATCH).then(|| self.take(Vec::new(), None)))
    }

    fn take(&mut self, summaries: Vec<(u16, Option<Summary>)>, top: TopLink) -> Plan {
        let plan = Plan {
            // The first batch replaces whatever the store held.
            clear: !self.started,
            writes: Writes::Changes(std::mem::take(&mut self.batch)),
            summaries,
            top,
        };
        self.started = true;
        plan
    }

    /// The last batch, with every bucket summary.
    pub fn finish(mut self) -> Plan {
        let mut leaves = std::mem::take(&mut self.leaves);
        leaves.sort_unstable_by_key(|(key, _)| *key);
        let summaries = summaries_of(&leaves);
        drop(leaves);
        let top = update_top(&None, 0, &summaries);
        let summaries = summaries.into_iter().map(|(b, s)| (b, Some(s))).collect();
        self.take(summaries, top)
    }
}

impl Default for Importer {
    fn default() -> Self {
        Self::new()
    }
}

/// Bucket summaries of a whole tree, in one walk: the walk is in key
/// order, so each bucket's accounts come together.
fn summarize(tree: &Smt<Entry>) -> Vec<(u16, Summary)> {
    let mut summaries = Vec::new();
    let mut leaves: Vec<(Hash, Hash)> = Vec::new();
    let mut current = None;
    let mut flush = |bucket: Option<u16>, leaves: &mut Vec<(Hash, Hash)>| {
        if let Some(bucket) = bucket {
            summaries.push((
                bucket,
                Summary {
                    hash: subtree_hash(leaves, BUCKET_BITS),
                    count: leaves.len() as u64,
                },
            ));
        }
        leaves.clear();
    };
    tree.for_each(&mut |key, _, value_hash| {
        let bucket = bucket_of(key);
        if current != Some(bucket) {
            flush(current, &mut leaves);
            current = Some(bucket);
        }
        leaves.push((*key, smt::leaf_hash(key, value_hash)));
    });
    flush(current, &mut leaves);
    summaries
}

impl StateStore {
    pub fn open(source: impl AccountSource + 'static) -> StorageResult<Arc<Self>> {
        let mut summaries = source.summaries()?;
        summaries.sort_by_key(|(bucket, _)| *bucket);
        let top = update_top(&None, 0, &summaries);
        Ok(Arc::new(StateStore {
            source: Box::new(source),
            inner: Mutex::new(Inner {
                version: 0,
                top,
                undo: BTreeMap::new(),
                pins: BTreeMap::new(),
            }),
        }))
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The state as last committed.
    pub fn view(self: &Arc<Self>) -> WorldState {
        let base = {
            let mut inner = self.lock();
            let version = inner.version;
            *inner.pins.entry(version).or_default() += 1;
            Base {
                store: self.clone(),
                version,
                top: inner.top.clone(),
            }
        };
        WorldState::from_disk(DiskState {
            base: Arc::new(base),
            changes: Arc::default(),
            update: OnceLock::new(),
        })
    }

    /// How many superseded values are held for older views.
    pub fn held(&self) -> usize {
        self.lock().undo.values().map(Vec::len).sum()
    }

    fn read(&self, version: u64, key: &Hash) -> StorageResult<Option<Entry>> {
        // The store first, then the records: a commit records before it
        // writes, so whatever it wrote has a record by now.
        let stored = self.source.account(key)?;
        Ok(self.lock().as_of(version, key).unwrap_or(stored))
    }

    fn read_bucket(&self, version: u64, bucket: u16) -> StorageResult<BTreeMap<Hash, Entry>> {
        let mut entries: BTreeMap<Hash, Entry> = self.source.bucket(bucket)?.into_iter().collect();
        let (low, high) = bucket_range(bucket);
        for (key, old) in self.lock().changed_since(version, low, high) {
            match old {
                Some(entry) => entries.insert(key, entry),
                None => entries.remove(&key),
            };
        }
        Ok(entries)
    }

    /// Every account at `version`, in state key order, and the values that
    /// differ from what was read.
    fn read_all(&self, version: u64) -> StorageResult<(Vec<(Hash, Entry)>, Overrides)> {
        let mut stored = Vec::new();
        self.source
            .for_each(&mut |key, entry| stored.push((key, entry)))?;
        let changed = self
            .lock()
            .changed_since(version, Hash::ZERO, Hash([0xff; 32]));
        Ok((stored, changed.into_iter().collect()))
    }

    /// What committing `state` writes. A state read from this store at its
    /// latest commit writes only its changes; any other state replaces the
    /// stored accounts outright.
    pub fn plan(self: &Arc<Self>, state: &WorldState) -> StorageResult<Plan> {
        if let Some(disk) = state.as_disk() {
            let current = self.lock().version;
            if Arc::ptr_eq(&disk.base.store, self) && disk.base.version == current {
                let update = disk.update();
                return Ok(Plan {
                    clear: false,
                    writes: Writes::Changes(
                        disk.changes
                            .iter()
                            .map(|(key, entry)| (*key, entry.clone()))
                            .collect(),
                    ),
                    summaries: update.summaries.clone(),
                    top: update.top.clone(),
                });
            }
        }
        let tree = match state.as_memory() {
            Some(tree) => tree.clone(),
            None => WorldState::from_accounts(state.accounts())
                .as_memory()
                .expect("built in memory")
                .clone(),
        };
        let summaries = summarize(&tree);
        Ok(Plan {
            clear: true,
            top: update_top(&None, 0, &summaries),
            summaries: summaries.into_iter().map(|(b, s)| (b, Some(s))).collect(),
            writes: Writes::All(tree),
        })
    }

    /// Commit `plan` through `write`, which must store it durably. Views
    /// taken before keep reading the state they were taken at.
    pub fn commit(
        &self,
        plan: Plan,
        write: impl FnOnce(&Plan) -> StorageResult<()>,
    ) -> StorageResult<()> {
        {
            let mut inner = self.lock();
            if inner.pins.is_empty() {
                // No view reads the old state, and none can be taken until
                // this is done, so there is nothing to record (a restore
                // into an empty store would otherwise note every account).
                write(&plan)?;
                inner.version += 1;
                inner.top = plan.top;
                inner.undo.clear();
                return Ok(());
            }
        }
        // What the keys held before, for older views. Only commits write
        // to the store, and they hold `&mut` to it, so this is stable.
        let mut before: BTreeMap<Hash, Option<Entry>> = BTreeMap::new();
        if plan.clear {
            self.source.for_each(&mut |key, entry| {
                before.insert(key, Some(entry));
            })?;
        }
        plan.for_each_write(&mut |key, _| {
            if !before.contains_key(key) {
                let old = if plan.clear {
                    None
                } else {
                    self.source.account(key)?
                };
                before.insert(*key, old);
            }
            Ok(())
        })?;
        let next = {
            let mut inner = self.lock();
            let next = inner.version + 1;
            for (key, old) in before {
                inner.undo.entry(key).or_default().push((next, old));
            }
            next
        };
        // On failure the records stay until pruned; they hold what the
        // store still holds, so reading them changes nothing.
        write(&plan)?;
        let mut inner = self.lock();
        inner.version = next;
        inner.top = plan.top;
        inner.prune();
        Ok(())
    }
}

type Overrides = BTreeMap<Hash, Option<Entry>>;

/// A view's committed version, kept readable while the view lives.
struct Base {
    store: Arc<StateStore>,
    version: u64,
    top: TopLink,
}

impl Drop for Base {
    fn drop(&mut self) {
        let mut inner = self.store.lock();
        if let Some(count) = inner.pins.get_mut(&self.version) {
            *count -= 1;
            if *count == 0 {
                inner.pins.remove(&self.version);
            }
        }
        inner.prune();
    }
}

/// The state after the changes: new bucket summaries and top.
struct Update {
    top: TopLink,
    summaries: Vec<(u16, Option<Summary>)>,
}

/// A committed state plus changes made in memory since.
#[derive(Clone)]
pub struct DiskState {
    base: Arc<Base>,
    /// Changed accounts by state key; `None` where one was removed.
    changes: Arc<BTreeMap<Hash, Option<Entry>>>,
    update: OnceLock<Arc<Update>>,
}

/// Disk reads under the state are not expected to fail; when they do the
/// node cannot go on, as with a failed read of any block it must apply.
fn fatal(err: impl std::fmt::Display) -> ! {
    panic!("reading the world state from storage failed: {err}")
}

impl DiskState {
    pub fn get(&self, key: &Hash) -> Option<Entry> {
        if let Some(changed) = self.changes.get(key) {
            return changed.clone();
        }
        self.base
            .store
            .read(self.base.version, key)
            .unwrap_or_else(|e| fatal(e))
    }

    pub fn set(&mut self, key: Hash, entry: Option<Entry>) {
        Arc::make_mut(&mut self.changes).insert(key, entry);
        self.update = OnceLock::new();
    }

    /// Every account in `bucket`, changes included.
    fn bucket(&self, bucket: u16) -> BTreeMap<Hash, Entry> {
        let mut entries = self
            .base
            .store
            .read_bucket(self.base.version, bucket)
            .unwrap_or_else(|e| fatal(e));
        let (low, high) = bucket_range(bucket);
        for (key, entry) in self.changes.range(low..=high) {
            match entry {
                Some(entry) => entries.insert(*key, entry.clone()),
                None => entries.remove(key),
            };
        }
        entries
    }

    fn update(&self) -> Arc<Update> {
        if let Some(update) = self.update.get() {
            return update.clone();
        }
        let mut dirty: Vec<u16> = self.changes.keys().map(bucket_of).collect();
        dirty.dedup();
        let summaries: Vec<(u16, Summary)> = dirty
            .into_iter()
            .map(|bucket| (bucket, bucket_summary(self.bucket(bucket).iter())))
            .collect();
        let update = Arc::new(Update {
            top: update_top(&self.base.top, 0, &summaries),
            summaries: summaries
                .into_iter()
                .map(|(bucket, s)| (bucket, (s.count > 0).then_some(s)))
                .collect(),
        });
        let _ = self.update.set(update.clone());
        update
    }

    pub fn root(&self) -> Hash {
        link_summary(&self.update().top).hash
    }

    pub fn count(&self) -> usize {
        link_summary(&self.update().top).count as usize
    }

    pub fn proof(&self, key: &Hash) -> SmtProof {
        let top = self.update().top.clone();
        let mut siblings = Vec::new();
        let mut link = &top;
        let mut prefix: u16 = 0;
        for depth in 0..=BUCKET_BITS {
            let Some(node) = link else {
                return SmtProof {
                    siblings,
                    leaf: None,
                };
            };
            if node.summary.count == 1 {
                // A lone account sits here as a leaf: find its bucket.
                let mut node = node;
                for d in depth..BUCKET_BITS {
                    node = match (&node.left, &node.right) {
                        (Some(left), _) => left,
                        (None, Some(right)) => {
                            prefix |= 1 << (BUCKET_BITS - 1 - d);
                            right
                        }
                        (None, None) => unreachable!("a counted subtree has a child"),
                    };
                }
                let (key, (address, account)) = self
                    .bucket(prefix)
                    .into_iter()
                    .next()
                    .expect("the bucket summary counts one account");
                return SmtProof {
                    siblings,
                    leaf: Some((key, account_leaf_hash(&address, &account))),
                };
            }
            if depth == BUCKET_BITS {
                break;
            }
            let right = smt::bit(key, depth);
            let (next, sibling) = if right {
                prefix |= 1 << (BUCKET_BITS - 1 - depth);
                (&node.right, &node.left)
            } else {
                (&node.left, &node.right)
            };
            siblings.push(link_summary(sibling).hash);
            link = next;
        }
        // Two or more accounts in the bucket: the rest of the path is in
        // its subtree. Built alone, that tree has empty siblings above the
        // bucket; the top supplies the real ones.
        let tree = Smt::from_entries(
            self.bucket(prefix)
                .into_iter()
                .map(|(key, (address, account))| (key, (), account_leaf_hash(&address, &account)))
                .collect(),
        );
        let mut proof = tree.proof(key);
        proof.siblings.splice(..BUCKET_BITS, siblings);
        proof
    }

    /// Every account, in state key order.
    pub fn entries(&self) -> Vec<(Hash, Entry)> {
        let (stored, mut overrides) = self
            .base
            .store
            .read_all(self.base.version)
            .unwrap_or_else(|e| fatal(e));
        for (key, entry) in self.changes.iter() {
            overrides.insert(*key, entry.clone());
        }
        let mut merged = Vec::with_capacity(stored.len() + overrides.len());
        let mut overrides = overrides.into_iter().peekable();
        for (key, entry) in stored {
            while let Some((k, _)) = overrides.peek() {
                if *k >= key {
                    break;
                }
                let (k, new) = overrides.next().expect("peeked");
                if let Some(new) = new {
                    merged.push((k, new));
                }
            }
            match overrides.peek() {
                Some((k, _)) if *k == key => {
                    let (k, new) = overrides.next().expect("peeked");
                    if let Some(new) = new {
                        merged.push((k, new));
                    }
                }
                _ => merged.push((key, entry)),
            }
        }
        merged.extend(overrides.filter_map(|(k, new)| new.map(|new| (k, new))));
        merged
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::state::state_key;
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};

    /// A store in memory, written like a real one.
    #[derive(Clone, Default)]
    pub struct MemorySource {
        accounts: Arc<Mutex<BTreeMap<Hash, Entry>>>,
        summaries: Arc<Mutex<BTreeMap<u16, Summary>>>,
    }

    impl MemorySource {
        pub fn write(&self, plan: &Plan) {
            let mut accounts = self.accounts.lock().unwrap();
            let mut summaries = self.summaries.lock().unwrap();
            if plan.clear {
                accounts.clear();
                summaries.clear();
            }
            plan.for_each_write(&mut |key, entry| {
                match entry {
                    Some(entry) => accounts.insert(*key, entry.clone()),
                    None => accounts.remove(key),
                };
                Ok(())
            })
            .unwrap();
            for (bucket, summary) in &plan.summaries {
                match summary {
                    Some(summary) => summaries.insert(*bucket, *summary),
                    None => summaries.remove(bucket),
                };
            }
        }
    }

    impl AccountSource for MemorySource {
        fn account(&self, key: &Hash) -> StorageResult<Option<Entry>> {
            Ok(self.accounts.lock().unwrap().get(key).cloned())
        }

        fn bucket(&self, bucket: u16) -> StorageResult<Vec<(Hash, Entry)>> {
            let (low, high) = bucket_range(bucket);
            Ok(self
                .accounts
                .lock()
                .unwrap()
                .range(low..=high)
                .map(|(k, e)| (*k, e.clone()))
                .collect())
        }

        fn for_each(&self, f: &mut dyn FnMut(Hash, Entry)) -> StorageResult<()> {
            for (key, entry) in self.accounts.lock().unwrap().iter() {
                f(*key, entry.clone());
            }
            Ok(())
        }

        fn summaries(&self) -> StorageResult<Vec<(u16, Summary)>> {
            Ok(self
                .summaries
                .lock()
                .unwrap()
                .iter()
                .map(|(b, s)| (*b, *s))
                .collect())
        }
    }

    fn commit(store: &Arc<StateStore>, source: &MemorySource, state: &WorldState) {
        let plan = store.plan(state).unwrap();
        store
            .commit(plan, |plan| {
                source.write(plan);
                Ok(())
            })
            .unwrap();
    }

    fn address(i: u64) -> Address {
        let mut bytes = [0u8; 20];
        bytes[..8].copy_from_slice(&i.to_be_bytes());
        Address(bytes)
    }

    /// Two addresses whose state keys share their bucket.
    fn same_bucket_pair() -> (Address, Address) {
        let mut seen: BTreeMap<u16, Address> = BTreeMap::new();
        for i in 0.. {
            let a = address(i);
            if let Some(b) = seen.insert(bucket_of(&state_key(&a)), a) {
                return (b, a);
            }
        }
        unreachable!()
    }

    fn assert_same(disk: &WorldState, memory: &WorldState, probes: &[Address]) {
        assert_eq!(disk.state_root(), memory.state_root());
        assert_eq!(disk.account_count(), memory.account_count());
        assert_eq!(disk.accounts(), memory.accounts());
        for a in probes {
            assert_eq!(disk.get_account(a), memory.get_account(a));
            let proof = disk.proof(a);
            assert_eq!(proof, memory.proof(a), "proof for {a:?}");
            let account = memory.get_account(a);
            let value = (!account.is_empty()).then(|| account_leaf_hash(a, &account));
            assert!(proof.verify(&memory.state_root(), &state_key(a), value.as_ref()));
        }
    }

    #[test]
    fn matches_the_in_memory_tree_through_commits() {
        let source = MemorySource::default();
        let store = StateStore::open(source.clone()).unwrap();
        let mut memory = WorldState::new();
        let mut rng = StdRng::seed_from_u64(7);
        let (twin_a, twin_b) = same_bucket_pair();
        let mut probes: Vec<Address> = (0..40).map(address).collect();
        probes.extend([twin_a, twin_b, address(9_999)]);

        for round in 0..12 {
            let mut disk = store.view();
            assert_same(&disk, &memory, &probes);
            let ops = if round == 0 { 300 } else { 25 };
            for _ in 0..ops {
                let a = if rng.gen_bool(0.1) {
                    [twin_a, twin_b][rng.gen_range(0..2)]
                } else {
                    address(rng.gen_range(0..400))
                };
                // Some removals, so buckets empty and leaves float up.
                let account = if rng.gen_bool(0.2) {
                    Account::empty()
                } else {
                    let mut account = Account::new(rng.gen_range(1..1_000_000));
                    account.nonce = rng.gen_range(0..5);
                    account
                };
                disk.set_account(a, account.clone());
                memory.set_account(a, account);
            }
            assert_same(&disk, &memory, &probes);
            commit(&store, &source, &disk);
        }
        assert_same(&store.view(), &memory, &probes);

        // A reopened store reads its summaries back.
        let reopened = StateStore::open(source.clone()).unwrap();
        assert_same(&reopened.view(), &memory, &probes);
    }

    #[test]
    fn lone_and_paired_accounts_prove_like_the_tree() {
        let source = MemorySource::default();
        let store = StateStore::open(source.clone()).unwrap();
        let (a, b) = same_bucket_pair();
        let mut disk = store.view();
        let mut memory = WorldState::new();
        let probes = [a, b, address(1)];
        assert_same(&disk, &memory, &probes);
        for (who, nxr) in [(a, 5), (b, 6)] {
            disk.set_account(who, Account::new(nxr));
            memory.set_account(who, Account::new(nxr));
            assert_same(&disk, &memory, &probes);
        }
        commit(&store, &source, &disk);
        let mut disk = store.view();
        disk.set_account(a, Account::empty());
        memory.set_account(a, Account::empty());
        assert_same(&disk, &memory, &probes);
    }

    #[test]
    fn an_older_view_keeps_its_state_until_dropped() {
        let source = MemorySource::default();
        let store = StateStore::open(source.clone()).unwrap();
        let mut first = WorldState::new();
        for i in 0..50 {
            first.set_account(address(i), Account::new(i as u128 + 1));
        }
        commit(&store, &source, &first);

        let old = store.view();
        let mut next = store.view();
        next.set_account(address(1), Account::new(999));
        next.set_account(address(2), Account::empty());
        next.set_account(address(77), Account::new(7));
        commit(&store, &source, &next);
        drop(next);
        assert!(store.held() > 0);

        assert_eq!(old.state_root(), first.state_root());
        assert_eq!(old.accounts(), first.accounts());
        assert_eq!(old.get_account(&address(1)), Account::new(2));
        assert!(old.get_account(&address(77)).is_empty());
        assert_eq!(old.proof(&address(2)), first.proof(&address(2)));
        assert_eq!(store.view().get_account(&address(1)), Account::new(999));

        drop(old);
        assert_eq!(store.held(), 0);
    }

    fn import(
        store: &Arc<StateStore>,
        source: &MemorySource,
        accounts: &[Entry],
    ) -> Result<(), String> {
        let write = |plan: Plan| {
            store
                .commit(plan, |plan| {
                    source.write(plan);
                    Ok(())
                })
                .unwrap()
        };
        let mut import = Importer::new();
        for (address, account) in accounts {
            if let Some(batch) = import.add(*address, account.clone())? {
                write(batch);
            }
        }
        write(import.finish());
        Ok(())
    }

    #[test]
    fn an_import_in_batches_equals_the_tree() {
        let source = MemorySource::default();
        let store = StateStore::open(source.clone()).unwrap();
        // Something to replace.
        let mut old = WorldState::new();
        old.set_account(address(5_000), Account::new(1));
        commit(&store, &source, &old);

        let mut accounts: Vec<Entry> = (0..60)
            .map(|i| (address(i), Account::new(i as u128 + 1)))
            .collect();
        accounts.sort_by_key(|(a, _)| *a);
        import(&store, &source, &accounts).unwrap();
        let expected = WorldState::from_accounts(accounts.clone());
        let probes: Vec<Address> = (0..62).map(address).chain([address(5_000)]).collect();
        assert_same(&store.view(), &expected, &probes);
        assert_eq!(
            root_of(accounts.iter().map(|(a, acc)| (a, acc))),
            expected.state_root()
        );
        assert_same(
            &StateStore::open(source.clone()).unwrap().view(),
            &expected,
            &probes,
        );

        let mut shuffled = accounts.clone();
        shuffled.swap(10, 11);
        assert!(import(&store, &source, &shuffled)
            .unwrap_err()
            .contains("order"));
        let mut repeated = accounts.clone();
        repeated[11] = repeated[10].clone();
        assert!(import(&store, &source, &repeated)
            .unwrap_err()
            .contains("order"));
        let mut empty = accounts;
        empty[3].1 = Account::empty();
        assert!(import(&store, &source, &empty)
            .unwrap_err()
            .contains("empty"));
    }

    #[test]
    fn a_state_from_elsewhere_replaces_the_stored_accounts() {
        let source = MemorySource::default();
        let store = StateStore::open(source.clone()).unwrap();
        let mut a = WorldState::new();
        a.set_account(address(1), Account::new(1));
        a.set_account(address(2), Account::new(2));
        commit(&store, &source, &a);

        let mut b = WorldState::new();
        b.set_account(address(3), Account::new(3));
        commit(&store, &source, &b);
        assert_same(&store.view(), &b, &[address(1), address(2), address(3)]);

        // A stale view of this store counts as "elsewhere" too.
        let stale = store.view();
        let mut newer = store.view();
        newer.set_account(address(4), Account::new(4));
        commit(&store, &source, &newer);
        commit(&store, &source, &stale);
        assert_same(&store.view(), &b, &[address(3), address(4)]);
    }
}
