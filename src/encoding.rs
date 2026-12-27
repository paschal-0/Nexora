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
use serde::Deserialize;
use std::collections::BTreeMap;

/// Domain tags. Bump the `/vN` suffix whenever a layout changes.
pub mod domain {
    pub const TRANSACTION: &str = "nexora/tx/v1";
    pub const BLOCK_HEADER: &str = "nexora/block-header/v4";
    pub const VOTE: &str = "nexora/vote/v1";
    pub const COMMIT: &str = "nexora/commit/v1";
    pub const ACCOUNT: &str = "nexora/account/v1";
    pub const STATE_ROOT: &str = "nexora/state-root/v1";
    pub const CLUSTER_SCORE: &str = "nexora/cluster-score/v1";
    pub const RECEIPT: &str = "nexora/receipt/v1";
    pub const VRF_INPUT: &str = "nexora/vrf-input/v2";
    pub const VRF_KEY: &str = "nexora/vrf-key/v1";
    pub const SLOT_SEED: &str = "nexora/slot-seed/v1";
    pub const VALIDATOR_SEED: &str = "nexora/validator-seed/v1";
    pub const BEACON_GENESIS: &str = "nexora/beacon-genesis/v1";
    pub const BEACON_ABSORB: &str = "nexora/beacon-absorb/v1";
    pub const BEACON_EPOCH: &str = "nexora/beacon-epoch/v1";
    pub const BEACON_SKIP: &str = "nexora/beacon-skip/v1";
    pub const PROPOSAL: &str = "nexora/proposal/v1";
    pub const PROPOSER_SEED: &str = "nexora/proposer-seed/v1";
    pub const EVIDENCE: &str = "nexora/evidence/v1";
    pub const STAKING_CALL: &str = "nexora/staking-call/v1";
    pub const VALIDATOR_POP: &str = "nexora/validator-pop/v1";
    pub const STAKING_ADDRESS: &str = "nexora/staking-address/v1";
    pub const ANCHOR_REPORT: &str = "nexora/anchor-report/v1";
    pub const ANCHOR_POP: &str = "nexora/anchor-pop/v1";
    pub const ATTEST_CHALLENGE: &str = "nexora/attest-challenge/v1";
    pub const SMT_LEAF: &str = "nexora/smt-leaf/v1";
    pub const SMT_BRANCH: &str = "nexora/smt-branch/v1";
    pub const STATE_KEY: &str = "nexora/state-key/v1";
    pub const CONSENSUS_ROOT: &str = "nexora/consensus-root/v1";
    pub const SIGNER_AUTH: &str = "nexora/signer-auth/v1";
    pub const VOTERS: &str = "nexora/voters/v1";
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

/// Reads what an [`Encoder`] wrote, for messages that arrive as bytes
/// (staking calls). Every read is bounds-checked; [`Decoder::finish`]
/// rejects trailing bytes, so one message has exactly one encoding.
pub struct Decoder<'a> {
    rest: &'a [u8],
}

impl<'a> Decoder<'a> {
    /// Start reading `data`, which must begin with `domain`'s tag.
    pub fn new(data: &'a [u8], domain: &str) -> Result<Self, String> {
        let mut d = Decoder { rest: data };
        if d.bytes()? != domain.as_bytes() {
            return Err(format!("not a {domain} message"));
        }
        Ok(d)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.rest.len() < n {
            return Err("message is truncated".to_string());
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    pub fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    pub fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.fixed()?))
    }

    pub fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.fixed()?))
    }

    pub fn fixed<const N: usize>(&mut self) -> Result<[u8; N], String> {
        Ok(self.take(N)?.try_into().expect("took N bytes"))
    }

    pub fn bytes(&mut self) -> Result<&'a [u8], String> {
        let len = self.u32()? as usize;
        self.take(len)
    }

    pub fn finish(self) -> Result<(), String> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err("message has trailing bytes".to_string())
        }
    }
}

/// Decode a map that encodings from older releases end without: a field
/// added at the end of a structure stored as the last thing in a record
/// (the anchor bonds and proposals, the previous epoch's score root).
/// Running out of bytes *before the map starts* means "none"; running out
/// inside it is damage, and stays an error. Use as
/// `#[serde(default, deserialize_with = "crate::encoding::map_or_none")]`
/// on the structure's last field.
pub(crate) fn map_or_none<'de, D, K, V>(d: D) -> Result<BTreeMap<K, V>, D::Error>
where
    D: serde::Deserializer<'de>,
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
{
    use serde::de::{MapAccess, Visitor};
    use std::cell::Cell;
    use std::marker::PhantomData;

    struct Entries<'a, K, V>(&'a Cell<bool>, PhantomData<(K, V)>);

    impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Visitor<'de> for Entries<'_, K, V> {
        type Value = BTreeMap<K, V>;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a map")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            self.0.set(true);
            let mut entries = BTreeMap::new();
            while let Some((key, value)) = map.next_entry()? {
                entries.insert(key, value);
            }
            Ok(entries)
        }
    }

    let started = Cell::new(false);
    match d.deserialize_map(Entries(&started, PhantomData)) {
        Err(err) if !started.get() && is_end_of_input(&err.to_string()) => Ok(BTreeMap::new()),
        other => other,
    }
}

fn is_end_of_input(message: &str) -> bool {
    let message = message.to_ascii_lowercase();
    message.contains("unexpected end of file") || message.contains("failed to fill whole buffer")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decoder_reads_what_the_encoder_wrote() {
        let mut e = Encoder::new(domain::STAKING_CALL);
        e.u8(3).u32(9).u64(11).fixed(&[7; 4]).str("hi");
        let bytes = e.finish();
        let mut d = Decoder::new(&bytes, domain::STAKING_CALL).unwrap();
        assert_eq!(d.u8().unwrap(), 3);
        assert_eq!(d.u32().unwrap(), 9);
        assert_eq!(d.u64().unwrap(), 11);
        assert_eq!(d.fixed::<4>().unwrap(), [7; 4]);
        assert_eq!(d.bytes().unwrap(), b"hi");
        d.finish().unwrap();

        assert!(Decoder::new(&bytes, domain::VOTE).is_err());
        let mut d = Decoder::new(&bytes[..bytes.len() - 1], domain::STAKING_CALL).unwrap();
        d.u8().unwrap();
        d.u32().unwrap();
        d.u64().unwrap();
        d.fixed::<4>().unwrap();
        assert!(d.bytes().is_err(), "truncated");
        let d = Decoder::new(&bytes, domain::STAKING_CALL).unwrap();
        assert!(d.finish().is_err(), "trailing bytes");
    }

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
