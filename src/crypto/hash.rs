//! SHA-256 hashing for blocks, transactions, and Merkle trees.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

/// A 32-byte SHA-256 hash.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default)]
pub struct Hash(pub [u8; 32]);

impl Hash {
    /// The zero hash (used as parent hash for the genesis block).
    pub const ZERO: Hash = Hash([0u8; 32]);

    /// Compute the SHA-256 hash of arbitrary data.
    pub fn compute(data: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(data);
        let result = hasher.finalize();
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&result);
        Hash(bytes)
    }

    /// Compute the hash of two hashes concatenated (used for Merkle trees).
    pub fn combine(left: &Hash, right: &Hash) -> Self {
        let mut data = Vec::with_capacity(64);
        data.extend_from_slice(&left.0);
        data.extend_from_slice(&right.0);
        Self::compute(&data)
    }

    /// Return the hash as a hex string.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Parse a hash from a hex string.
    pub fn from_hex(s: &str) -> Result<Self, hex::FromHexError> {
        let bytes = hex::decode(s)?;
        if bytes.len() != 32 {
            return Err(hex::FromHexError::InvalidStringLength);
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Hash(arr))
    }

    /// Check if this is the zero hash.
    pub fn is_zero(&self) -> bool {
        self.0 == [0u8; 32]
    }

    /// Returns the raw bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash({})", &self.to_hex()[..16]) // show first 8 bytes
    }
}

impl fmt::Display for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

impl AsRef<[u8]> for Hash {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Hash an internal Merkle node: `SHA-256(0x01 || left || right)`.
///
/// The `0x01` prefix keeps internal nodes distinct from leaves, which are
/// themselves domain-tagged hashes of canonical encodings.
pub fn merkle_node(left: &Hash, right: &Hash) -> Hash {
    let mut data = Vec::with_capacity(65);
    data.push(0x01);
    data.extend_from_slice(&left.0);
    data.extend_from_slice(&right.0);
    Hash::compute(&data)
}

/// Compute the Merkle root of a list of leaf hashes.
/// Returns `Hash::ZERO` for an empty list.
///
/// An odd node at the end of a level is promoted unchanged rather than
/// duplicated. Duplicating it would give `[a, b, c]` and `[a, b, c, c]` the
/// same root (the CVE-2012-2459 malleability).
pub fn merkle_root(hashes: &[Hash]) -> Hash {
    if hashes.is_empty() {
        return Hash::ZERO;
    }

    let mut current_level: Vec<Hash> = hashes.to_vec();

    while current_level.len() > 1 {
        let mut next_level = Vec::with_capacity(current_level.len().div_ceil(2));

        for chunk in current_level.chunks(2) {
            if chunk.len() == 2 {
                next_level.push(merkle_node(&chunk[0], &chunk[1]));
            } else {
                next_level.push(chunk[0]);
            }
        }

        current_level = next_level;
    }

    current_level[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hash_compute() {
        let h1 = Hash::compute(b"hello");
        let h2 = Hash::compute(b"hello");
        let h3 = Hash::compute(b"world");

        assert_eq!(h1, h2, "Same input must produce same hash");
        assert_ne!(h1, h3, "Different input must produce different hash");
        assert!(!h1.is_zero());
    }

    #[test]
    fn test_known_sha256() {
        // SHA-256("hello") = 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824
        let h = Hash::compute(b"hello");
        assert_eq!(
            h.to_hex(),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn test_hash_zero() {
        assert!(Hash::ZERO.is_zero());
        assert!(!Hash::compute(b"x").is_zero());
    }

    #[test]
    fn test_hash_hex_roundtrip() {
        let h = Hash::compute(b"nexora");
        let hex_str = h.to_hex();
        let recovered = Hash::from_hex(&hex_str).unwrap();
        assert_eq!(h, recovered);
    }

    #[test]
    fn test_hash_combine() {
        let a = Hash::compute(b"a");
        let b = Hash::compute(b"b");
        let combined = Hash::combine(&a, &b);

        assert_ne!(combined, a);
        assert_ne!(combined, b);

        // Combine is not commutative
        let combined_rev = Hash::combine(&b, &a);
        assert_ne!(combined, combined_rev);
    }

    #[test]
    fn test_merkle_root_empty() {
        assert_eq!(merkle_root(&[]), Hash::ZERO);
    }

    #[test]
    fn test_merkle_root_single() {
        let h = Hash::compute(b"only");
        assert_eq!(merkle_root(&[h]), h);
    }

    #[test]
    fn test_merkle_root_two() {
        let a = Hash::compute(b"a");
        let b = Hash::compute(b"b");
        let root = merkle_root(&[a, b]);
        assert_eq!(root, merkle_node(&a, &b));
    }

    #[test]
    fn test_merkle_root_not_malleable_by_duplication() {
        let a = Hash::compute(b"a");
        let b = Hash::compute(b"b");
        let c = Hash::compute(b"c");
        assert_ne!(merkle_root(&[a, b, c]), merkle_root(&[a, b, c, c]));
    }

    #[test]
    fn test_merkle_root_deterministic() {
        let hashes: Vec<Hash> = (0..7).map(|i| Hash::compute(&[i])).collect();
        let r1 = merkle_root(&hashes);
        let r2 = merkle_root(&hashes);
        assert_eq!(r1, r2, "Merkle root must be deterministic");
    }

    #[test]
    fn test_merkle_root_order_matters() {
        let a = Hash::compute(b"a");
        let b = Hash::compute(b"b");
        assert_ne!(merkle_root(&[a, b]), merkle_root(&[b, a]));
    }
}
