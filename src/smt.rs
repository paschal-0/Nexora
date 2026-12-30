//! A persistent, compact binary sparse Merkle tree.
//!
//! Keys are 256-bit hashes; bit `d` of the key chooses the branch at depth
//! `d` (most significant bit first). The tree is *compact*: a subtree holding
//! a single leaf is represented, and hashed, as that leaf, wherever it sits.
//! So the root is a function of the key/value set alone:
//!
//! - empty subtree: `ZERO`
//! - one leaf: `H(SMT_LEAF, key, value_hash)`
//! - otherwise: `H(SMT_BRANCH, left, right)` (an empty side is `ZERO`)
//!
//! **Incremental.** An update rehashes one root-to-leaf path: O(log n) for
//! hashed keys, where the old state root re-hashed every account.
//!
//! **Persistent.** Nodes are shared behind `Arc`s and copied on write, so
//! cloning a tree is O(1), and a clone (a block being validated, a snapshot)
//! is unaffected by later updates. Comparing two versions ([`Smt::diff`])
//! only visits the paths where they differ.
//!
//! **Proofs.** [`Smt::proof`] gives the sibling hashes along a key's path;
//! [`SmtProof::verify`] checks inclusion of a value, or absence, against a
//! root.

use crate::crypto::Hash;
use crate::encoding::{domain, Encoder};
use std::sync::Arc;

pub(crate) fn bit(key: &Hash, depth: usize) -> bool {
    (key.0[depth / 8] >> (7 - depth % 8)) & 1 == 1
}

pub fn leaf_hash(key: &Hash, value_hash: &Hash) -> Hash {
    let mut e = Encoder::new(domain::SMT_LEAF);
    e.hash(key).hash(value_hash);
    e.digest()
}

pub(crate) fn branch_hash(left: &Hash, right: &Hash) -> Hash {
    let mut e = Encoder::new(domain::SMT_BRANCH);
    e.hash(left).hash(right);
    e.digest()
}

#[derive(Debug, Clone)]
enum Node<V> {
    Leaf {
        key: Hash,
        value: V,
        value_hash: Hash,
        hash: Hash,
    },
    Branch {
        left: Option<Arc<Node<V>>>,
        right: Option<Arc<Node<V>>>,
        hash: Hash,
    },
}

type Link<V> = Option<Arc<Node<V>>>;

impl<V> Node<V> {
    fn hash(&self) -> Hash {
        match self {
            Node::Leaf { hash, .. } | Node::Branch { hash, .. } => *hash,
        }
    }
}

fn link_hash<V>(link: &Link<V>) -> Hash {
    link.as_ref().map_or(Hash::ZERO, |n| n.hash())
}

fn branch<V>(left: Link<V>, right: Link<V>) -> Arc<Node<V>> {
    let hash = branch_hash(&link_hash(&left), &link_hash(&right));
    Arc::new(Node::Branch { left, right, hash })
}

/// Join two leaves that share the first `depth` key bits.
fn split<V>(
    a: Arc<Node<V>>,
    a_key: Hash,
    b: Arc<Node<V>>,
    b_key: Hash,
    depth: usize,
) -> Arc<Node<V>> {
    match (bit(&a_key, depth), bit(&b_key, depth)) {
        (false, true) => branch(Some(a), Some(b)),
        (true, false) => branch(Some(b), Some(a)),
        (false, false) => branch(Some(split(a, a_key, b, b_key, depth + 1)), None),
        (true, true) => branch(None, Some(split(a, a_key, b, b_key, depth + 1))),
    }
}

/// A sparse Merkle tree mapping 256-bit keys to values of type `V`.
#[derive(Debug, Clone)]
pub struct Smt<V> {
    root: Link<V>,
    len: usize,
}

impl<V> Default for Smt<V> {
    fn default() -> Self {
        Smt { root: None, len: 0 }
    }
}

impl<V: Clone> Smt<V> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Build a tree from `(key, value, value_hash)` entries in one pass:
    /// about two hashes per entry instead of one path per insert. When a key
    /// repeats, the last entry wins, as with repeated [`Self::insert`].
    pub fn from_entries(entries: Vec<(Hash, V, Hash)>) -> Self {
        let mut leaves: Vec<(Hash, Arc<Node<V>>)> = entries
            .into_iter()
            .map(|(key, value, value_hash)| {
                let leaf = Node::Leaf {
                    key,
                    value,
                    value_hash,
                    hash: leaf_hash(&key, &value_hash),
                };
                (key, Arc::new(leaf))
            })
            .collect();
        // Stable, so equal keys keep their order; keep the last of each run.
        leaves.sort_by(|a, b| a.0.cmp(&b.0));
        let mut unique: Vec<(Hash, Arc<Node<V>>)> = Vec::with_capacity(leaves.len());
        for leaf in leaves {
            match unique.last_mut() {
                Some(last) if last.0 == leaf.0 => *last = leaf,
                _ => unique.push(leaf),
            }
        }
        Smt {
            len: unique.len(),
            root: Self::build(&unique, 0),
        }
    }

    fn build(leaves: &[(Hash, Arc<Node<V>>)], depth: usize) -> Link<V> {
        match leaves {
            [] => None,
            [(_, leaf)] => Some(leaf.clone()),
            _ => {
                let mid = leaves.partition_point(|(key, _)| !bit(key, depth));
                let left = Self::build(&leaves[..mid], depth + 1);
                let right = Self::build(&leaves[mid..], depth + 1);
                Some(branch(left, right))
            }
        }
    }

    pub fn root(&self) -> Hash {
        link_hash(&self.root)
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn get(&self, key: &Hash) -> Option<&V> {
        let mut node = self.root.as_deref()?;
        let mut depth = 0;
        loop {
            match node {
                Node::Leaf { key: k, value, .. } => return (k == key).then_some(value),
                Node::Branch { left, right, .. } => {
                    node = if bit(key, depth) { right } else { left }.as_deref()?;
                    depth += 1;
                }
            }
        }
    }

    /// Set `key` to `value`, whose hash is `value_hash`.
    pub fn insert(&mut self, key: Hash, value: V, value_hash: Hash) {
        let leaf = Arc::new(Node::Leaf {
            key,
            value,
            value_hash,
            hash: leaf_hash(&key, &value_hash),
        });
        if Self::insert_at(&mut self.root, 0, key, leaf) {
            self.len += 1;
        }
    }

    /// Returns whether the key is new.
    fn insert_at(slot: &mut Link<V>, depth: usize, key: Hash, leaf: Arc<Node<V>>) -> bool {
        let Some(node) = slot else {
            *slot = Some(leaf);
            return true;
        };
        match &**node {
            Node::Leaf { key: k, .. } if *k == key => {
                *slot = Some(leaf);
                false
            }
            Node::Leaf { key: k, .. } => {
                let existing_key = *k;
                let existing = slot.take().expect("matched");
                *slot = Some(split(existing, existing_key, leaf, key, depth));
                true
            }
            Node::Branch { .. } => {
                let Node::Branch { left, right, hash } = Arc::make_mut(node) else {
                    unreachable!()
                };
                let child = if bit(&key, depth) {
                    &mut *right
                } else {
                    &mut *left
                };
                let new = Self::insert_at(child, depth + 1, key, leaf);
                *hash = branch_hash(&link_hash(left), &link_hash(right));
                new
            }
        }
    }

    /// Remove `key`; returns its value if it was present.
    pub fn remove(&mut self, key: &Hash) -> Option<V> {
        let removed = Self::remove_at(&mut self.root, 0, key);
        if removed.is_some() {
            self.len -= 1;
        }
        removed
    }

    fn remove_at(slot: &mut Link<V>, depth: usize, key: &Hash) -> Option<V> {
        let node = slot.as_mut()?;
        match &**node {
            Node::Leaf { key: k, value, .. } => {
                if k != key {
                    return None;
                }
                let value = value.clone();
                *slot = None;
                Some(value)
            }
            Node::Branch { left, right, .. } => {
                // Look before copying, so a miss copies nothing.
                let child = if bit(key, depth) { right } else { left };
                child.as_ref()?;
                let Node::Branch { left, right, hash } = Arc::make_mut(node) else {
                    unreachable!()
                };
                let child = if bit(key, depth) {
                    &mut *right
                } else {
                    &mut *left
                };
                let removed = Self::remove_at(child, depth + 1, key)?;
                // Keep the tree compact: a lone leaf moves up.
                let lone_leaf = match (&*left, &*right) {
                    (None, Some(n)) | (Some(n), None) if matches!(**n, Node::Leaf { .. }) => {
                        Some(n.clone())
                    }
                    _ => None,
                };
                match lone_leaf {
                    Some(leaf) => *slot = Some(leaf),
                    None if left.is_none() && right.is_none() => *slot = None,
                    None => *hash = branch_hash(&link_hash(left), &link_hash(right)),
                }
                Some(removed)
            }
        }
    }

    /// Every entry, in key order.
    pub fn entries(&self) -> Vec<(Hash, &V)> {
        let mut out = Vec::with_capacity(self.len);
        let mut stack: Vec<&Node<V>> = self.root.as_deref().into_iter().collect();
        while let Some(node) = stack.pop() {
            match node {
                Node::Leaf { key, value, .. } => out.push((*key, value)),
                Node::Branch { left, right, .. } => {
                    // Right first, so left pops first.
                    stack.extend(right.as_deref());
                    stack.extend(left.as_deref());
                }
            }
        }
        out
    }

    /// Keys whose value differs between `old` and `self`, with the new value
    /// (`None`: removed). Only paths that differ are visited.
    pub fn diff<'a>(&'a self, old: &Smt<V>) -> Vec<(Hash, Option<&'a V>)> {
        let mut out = Vec::new();
        Self::diff_links(&self.root, &old.root, &mut out);
        out
    }

    fn diff_links<'a>(new: &'a Link<V>, old: &Link<V>, out: &mut Vec<(Hash, Option<&'a V>)>) {
        if let (Some(n), Some(o)) = (new, old) {
            if Arc::ptr_eq(n, o) || n.hash() == o.hash() {
                return;
            }
        }
        match (new.as_deref(), old.as_deref()) {
            (None, None) => {}
            (
                Some(Node::Branch {
                    left: nl,
                    right: nr,
                    ..
                }),
                Some(Node::Branch {
                    left: ol,
                    right: or,
                    ..
                }),
            ) => {
                // Same position in both trees, so the same depth.
                Self::diff_links(nl, ol, out);
                Self::diff_links(nr, or, out);
            }
            _ => {
                // Shapes differ: compare the leaves underneath directly.
                let mut old_entries: Vec<(Hash, Hash)> = Vec::new();
                Self::collect(old, &mut |k, _, vh| old_entries.push((k, vh)));
                old_entries.sort_by_key(|(k, _)| *k);
                let mut seen = Vec::new();
                Self::collect_refs(new, &mut |k, v, vh| {
                    seen.push(k);
                    match old_entries.binary_search_by_key(&k, |(key, _)| *key) {
                        Ok(i) if old_entries[i].1 == vh => {}
                        _ => out.push((k, Some(v))),
                    }
                });
                seen.sort();
                for (k, _) in old_entries {
                    if seen.binary_search(&k).is_err() {
                        out.push((k, None));
                    }
                }
            }
        }
    }

    fn collect(link: &Link<V>, f: &mut dyn FnMut(Hash, &V, Hash)) {
        match link.as_deref() {
            None => {}
            Some(Node::Leaf {
                key,
                value,
                value_hash,
                ..
            }) => f(*key, value, *value_hash),
            Some(Node::Branch { left, right, .. }) => {
                Self::collect(left, f);
                Self::collect(right, f);
            }
        }
    }

    /// Visit every entry in key order: key, value and value hash.
    pub fn for_each(&self, f: &mut dyn FnMut(&Hash, &V, &Hash)) {
        Self::collect_refs(&self.root, &mut |key, value, value_hash| {
            f(&key, value, &value_hash)
        });
    }

    fn collect_refs<'a>(link: &'a Link<V>, f: &mut dyn FnMut(Hash, &'a V, Hash)) {
        match link.as_deref() {
            None => {}
            Some(Node::Leaf {
                key,
                value,
                value_hash,
                ..
            }) => f(*key, value, *value_hash),
            Some(Node::Branch { left, right, .. }) => {
                Self::collect_refs(left, f);
                Self::collect_refs(right, f);
            }
        }
    }

    /// A proof of `key`'s value, or of its absence.
    pub fn proof(&self, key: &Hash) -> SmtProof {
        let mut siblings = Vec::new();
        let mut link = &self.root;
        let mut depth = 0;
        loop {
            match link.as_deref() {
                None => {
                    return SmtProof {
                        siblings,
                        leaf: None,
                    }
                }
                Some(Node::Leaf {
                    key, value_hash, ..
                }) => {
                    return SmtProof {
                        siblings,
                        leaf: Some((*key, *value_hash)),
                    }
                }
                Some(Node::Branch { left, right, .. }) => {
                    let (next, sibling) = if bit(key, depth) {
                        (right, left)
                    } else {
                        (left, right)
                    };
                    siblings.push(link_hash(sibling));
                    link = next;
                    depth += 1;
                }
            }
        }
    }
}

/// The path from the root to where a key is, or would be.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SmtProof {
    /// Sibling hashes from the root down.
    pub siblings: Vec<Hash>,
    /// The leaf at the end of the path: `(key, value_hash)`, which is the
    /// proven key for an inclusion proof and another key (or none) for an
    /// absence proof.
    pub leaf: Option<(Hash, Hash)>,
}

impl SmtProof {
    /// Does this prove that `key` has value hash `value_hash` (`Some`) or is
    /// absent (`None`) in the tree with root `root`?
    pub fn verify(&self, root: &Hash, key: &Hash, value_hash: Option<&Hash>) -> bool {
        if self.siblings.len() > 256 {
            return false;
        }
        let depth = self.siblings.len();
        let start = match (&self.leaf, value_hash) {
            (Some((k, vh)), Some(expected)) => {
                if k != key || vh != expected {
                    return false;
                }
                leaf_hash(k, vh)
            }
            (Some((k, vh)), None) => {
                // Another key's leaf where ours would be: it must share our
                // path, or the proof is about some other place in the tree.
                if k == key || (0..depth).any(|d| bit(k, d) != bit(key, d)) {
                    return false;
                }
                leaf_hash(k, vh)
            }
            (None, Some(_)) => return false,
            (None, None) => Hash::ZERO,
        };
        let mut hash = start;
        for (d, sibling) in self.siblings.iter().enumerate().rev() {
            hash = if bit(key, d) {
                branch_hash(sibling, &hash)
            } else {
                branch_hash(&hash, sibling)
            };
        }
        hash == *root
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn k(i: u32) -> Hash {
        Hash::compute(&i.to_be_bytes())
    }

    fn vh(v: u64) -> Hash {
        Hash::compute(&v.to_le_bytes())
    }

    /// The root computed from scratch by the compaction rule.
    fn reference_root(entries: &BTreeMap<Hash, u64>) -> Hash {
        fn go(items: &[(Hash, u64)], depth: usize) -> Hash {
            match items {
                [] => Hash::ZERO,
                [(key, v)] => leaf_hash(key, &vh(*v)),
                _ => {
                    let split = items.partition_point(|(key, _)| !bit(key, depth));
                    branch_hash(
                        &go(&items[..split], depth + 1),
                        &go(&items[split..], depth + 1),
                    )
                }
            }
        }
        let items: Vec<(Hash, u64)> = entries.iter().map(|(k, v)| (*k, *v)).collect();
        go(&items, 0)
    }

    #[test]
    fn bulk_build_matches_inserts() {
        for n in [0u32, 1, 2, 3, 17, 500] {
            let mut tree = Smt::new();
            let mut entries = Vec::new();
            for i in 0..n {
                tree.insert(k(i), u64::from(i), vh(u64::from(i)));
                entries.push((k(i), u64::from(i), vh(u64::from(i))));
            }
            // A repeated key: the later entry wins.
            if n > 0 {
                tree.insert(k(0), 99, vh(99));
                entries.push((k(0), 99, vh(99)));
            }
            entries.reverse();
            if !entries.is_empty() {
                // Keep the repeat after the original, but shuffle the rest.
                let repeat = entries.remove(0);
                entries.push(repeat);
            }
            let built = Smt::from_entries(entries);
            assert_eq!(built.root(), tree.root(), "n = {n}");
            assert_eq!(built.len(), tree.len());
            if n > 0 {
                assert_eq!(built.get(&k(0)), Some(&99));
                assert!(built
                    .proof(&k(0))
                    .verify(&built.root(), &k(0), Some(&vh(99))));
            }
        }
    }

    #[test]
    fn root_depends_only_on_contents() {
        let mut model = BTreeMap::new();
        let mut tree = Smt::new();
        assert_eq!(tree.root(), Hash::ZERO);
        // A deterministic pseudo-random mix of inserts, updates and removes.
        let mut x: u64 = 7;
        for step in 0..3_000u64 {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let key = k((x >> 33) as u32 % 400);
            if x.is_multiple_of(5) {
                assert_eq!(tree.remove(&key).is_some(), model.remove(&key).is_some());
            } else {
                tree.insert(key, step, vh(step));
                model.insert(key, step);
            }
            if step % 97 == 0 {
                assert_eq!(tree.root(), reference_root(&model), "step {step}");
            }
        }
        assert_eq!(tree.len(), model.len());
        assert_eq!(tree.root(), reference_root(&model));
        for (key, v) in &model {
            assert_eq!(tree.get(key), Some(v));
        }
        assert_eq!(tree.entries().len(), model.len());

        // Removing everything returns to the empty root.
        for key in model.keys() {
            tree.remove(key);
        }
        assert_eq!(tree.root(), Hash::ZERO);
        assert!(tree.is_empty());
    }

    #[test]
    fn clones_are_independent_and_diffs_are_exact() {
        let mut a = Smt::new();
        for i in 0..200 {
            a.insert(k(i), i as u64, vh(i as u64));
        }
        let snapshot = a.clone();
        let root = a.root();
        a.insert(k(5), 999, vh(999));
        a.remove(&k(6));
        a.insert(k(1_000), 1, vh(1));
        assert_eq!(snapshot.root(), root, "the clone is untouched");
        assert_eq!(snapshot.get(&k(5)), Some(&5));

        let mut changes: Vec<(Hash, Option<u64>)> = a
            .diff(&snapshot)
            .into_iter()
            .map(|(h, v)| (h, v.copied()))
            .collect();
        changes.sort();
        let mut expected = vec![(k(5), Some(999)), (k(6), None), (k(1_000), Some(1))];
        expected.sort();
        assert_eq!(changes, expected);
        assert!(a.diff(&a.clone()).is_empty());
        assert_eq!(Smt::<u64>::new().diff(&snapshot).len(), 200);
    }

    #[test]
    fn proofs_of_inclusion_and_absence() {
        let mut tree = Smt::new();
        for i in 0..50 {
            tree.insert(k(i), i as u64, vh(i as u64));
        }
        let root = tree.root();
        for i in 0..50 {
            let p = tree.proof(&k(i));
            assert!(p.verify(&root, &k(i), Some(&vh(i as u64))));
            assert!(!p.verify(&root, &k(i), Some(&vh(7_777))), "wrong value");
            assert!(!p.verify(&root, &k(i), None), "present, not absent");
        }
        for i in 50..80 {
            let p = tree.proof(&k(i));
            assert!(p.verify(&root, &k(i), None), "absent {i}");
            assert!(!p.verify(&root, &k(i), Some(&vh(1))));
        }
        // A proof does not transfer to another root.
        let p = tree.proof(&k(3));
        tree.insert(k(3), 4, vh(4));
        assert!(!p.verify(&tree.root(), &k(3), Some(&vh(3))));

        let empty: Smt<u64> = Smt::new();
        assert!(empty.proof(&k(1)).verify(&Hash::ZERO, &k(1), None));
        let mut one = Smt::new();
        one.insert(k(1), 1, vh(1));
        assert!(one.proof(&k(1)).verify(&one.root(), &k(1), Some(&vh(1))));
        assert!(one.proof(&k(2)).verify(&one.root(), &k(2), None));
    }
}
