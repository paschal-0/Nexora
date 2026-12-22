//! Canonical byte encoding for everything consensus hashes or signs.
//!
//! Rules:
//! - Every message starts with a length-prefixed **domain tag**, so a hash of
//!   one message type can never equal a hash of another (a transaction hash can
//!   never collide with a vote hash).
//! - Integers are fixed-width little-endian.
//! - Variable-length fields carry a `u32` length prefix.
//! - Optional fields carry a one-byte presence flag.
//!
//! `bincode` must never be used for consensus-visible bytes: its output depends
//! on configuration and crate version. It is fine for local storage.

use crate::crypto::Hash;

/// Domain tags. Bump the `/vN` suffix whenever a layout changes.
pub mod domain {
    pub const TRANSACTION: &str = "nexora/tx/v1";
    pub const BLOCK_HEADER: &str = "nexora/block-header/v1";
    pub const VOTE: &str = "nexora/vote/v1";
    pub const COMMIT: &str = "nexora/commit/v1";
    pub const ACCOUNT: &str = "nexora/account/v1";
    pub const STATE_ROOT: &str = "nexora/state-root/v1";
    pub const CLUSTER_SCORE: &str = "nexora/cluster-score/v1";
    pub const RECEIPT: &str = "nexora/receipt/v1";
    pub const VRF_INPUT: &str = "nexora/vrf-input/v1";
    pub const VRF_OUTPUT: &str = "nexora/vrf-output/v1";
    pub const SLOT_SEED: &str = "nexora/slot-seed/v1";
    pub const VALIDATOR_SEED: &str = "nexora/validator-seed/v1";
    pub const BEACON_GENESIS: &str = "nexora/beacon-genesis/v1";
    pub const BEACON_ABSORB: &str = "nexora/beacon-absorb/v1";
    pub const BEACON_EPOCH: &str = "nexora/beacon-epoch/v1";
    pub const BEACON_SKIP: &str = "nexora/beacon-skip/v1";
    pub const PROPOSAL: &str = "nexora/proposal/v1";
    pub const PROPOSER_SEED: &str = "nexora/proposer-seed/v1";
}

/// Builds a canonical, domain-separated byte string.
pub struct Encoder {
    buf: Vec<u8>,
}

impl Encoder {
    pub fn new(domain: &str) -> Self {
        let mut encoder = Encoder {
            buf: Vec::with_capacity(128),
        };
        encoder.bytes(domain.as_bytes());
        encoder
    }

    pub fn u8(&mut self, value: u8) -> &mut Self {
        self.buf.push(value);
        self
    }

    pub fn bool(&mut self, value: bool) -> &mut Self {
        self.u8(value as u8)
    }

    pub fn u32(&mut self, value: u32) -> &mut Self {
        self.buf.extend_from_slice(&value.to_le_bytes());
        self
    }

    pub fn u64(&mut self, value: u64) -> &mut Self {
        self.buf.extend_from_slice(&value.to_le_bytes());
        self
    }

    pub fn u128(&mut self, value: u128) -> &mut Self {
        self.buf.extend_from_slice(&value.to_le_bytes());
        self
    }

    /// Fixed-width bytes (no length prefix). Only for types whose width is
    /// fixed by their type: hashes, addresses, keys, signatures.
    pub fn fixed(&mut self, bytes: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(bytes);
        self
    }

    /// Variable-length bytes with a `u32` length prefix.
    pub fn bytes(&mut self, bytes: &[u8]) -> &mut Self {
        let len = u32::try_from(bytes.len()).expect("encoded field exceeds u32::MAX bytes");
        self.u32(len);
        self.buf.extend_from_slice(bytes);
        self
    }

    pub fn str(&mut self, value: &str) -> &mut Self {
        self.bytes(value.as_bytes())
    }

    pub fn hash(&mut self, hash: &Hash) -> &mut Self {
        self.fixed(hash.as_bytes())
    }

    pub fn finish(self) -> Vec<u8> {
        self.buf
    }

    pub fn digest(self) -> Hash {
        Hash::compute(&self.buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_domain_separation() {
        let mut a = Encoder::new(domain::TRANSACTION);
        a.u64(7);
        let mut b = Encoder::new(domain::VOTE);
        b.u64(7);
        assert_ne!(a.digest(), b.digest());
    }

    #[test]
    fn test_length_prefix_prevents_ambiguity() {
        let mut a = Encoder::new(domain::TRANSACTION);
        a.str("ab").str("c");
        let mut b = Encoder::new(domain::TRANSACTION);
        b.str("a").str("bc");
        assert_ne!(a.digest(), b.digest());
    }

    /// Golden vector: this byte layout is consensus-critical and must never
    /// change without a new domain version.
    #[test]
    fn test_golden_encoding() {
        let mut e = Encoder::new("t");
        e.u8(1).u32(2).u64(3).str("x");
        assert_eq!(
            hex::encode(e.finish()),
            "0100000074010200000003000000000000000100000078"
        );
    }
}
