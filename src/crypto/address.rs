//! Nexora address derivation from public keys.
//!
//! Address = last 20 bytes of SHA-256(public_key_bytes).

use crate::crypto::hash::Hash;
use crate::crypto::keys::PublicKey;
use serde::{Deserialize, Serialize};
use std::fmt;

/// A 20-byte account address, derived from a public key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default)]
pub struct Address(pub [u8; 20]);

impl Address {
    /// The zero address (used for coinbase / burn address).
    pub const ZERO: Address = Address([0u8; 20]);

    /// Derive an address from a public key.
    ///
    /// `Address = SHA-256(pubkey)[12..32]` (last 20 bytes).
    pub fn from_public_key(pk: &PublicKey) -> Self {
        let hash = Hash::compute(&pk.to_bytes());
        let mut addr = [0u8; 20];
        addr.copy_from_slice(&hash.0[12..32]);
        Address(addr)
    }

    /// Create from raw 20 bytes.
    pub fn from_bytes(bytes: &[u8; 20]) -> Self {
        Address(*bytes)
    }

    /// Return as hex string (with "0x" prefix).
    pub fn to_hex(&self) -> String {
        format!("0x{}", hex::encode(self.0))
    }

    /// Parse from hex string (with or without "0x" prefix).
    pub fn from_hex(s: &str) -> Result<Self, hex::FromHexError> {
        let s = s.strip_prefix("0x").unwrap_or(s);
        let bytes = hex::decode(s)?;
        if bytes.len() != 20 {
            return Err(hex::FromHexError::InvalidStringLength);
        }
        let mut arr = [0u8; 20];
        arr.copy_from_slice(&bytes);
        Ok(Address(arr))
    }

    /// Check if this is the zero address.
    pub fn is_zero(&self) -> bool {
        self.0 == [0u8; 20]
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Addr({})", &self.to_hex()[..10]) // 0x + first 4 bytes
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::PrivateKey;

    #[test]
    fn test_address_from_public_key() {
        let sk = PrivateKey::generate();
        let pk = sk.public_key();
        let addr = Address::from_public_key(&pk);

        assert!(!addr.is_zero(), "Derived address should not be zero");
        assert_eq!(addr.0.len(), 20);
    }

    #[test]
    fn test_address_deterministic() {
        let seed = [99u8; 32];
        let sk = PrivateKey::from_bytes(&seed);
        let pk = sk.public_key();

        let addr1 = Address::from_public_key(&pk);
        let addr2 = Address::from_public_key(&pk);
        assert_eq!(addr1, addr2, "Same key must produce same address");
    }

    #[test]
    fn test_address_different_keys() {
        let sk1 = PrivateKey::generate();
        let sk2 = PrivateKey::generate();

        let addr1 = Address::from_public_key(&sk1.public_key());
        let addr2 = Address::from_public_key(&sk2.public_key());
        assert_ne!(
            addr1, addr2,
            "Different keys should produce different addresses"
        );
    }

    #[test]
    fn test_address_hex_roundtrip() {
        let sk = PrivateKey::generate();
        let addr = Address::from_public_key(&sk.public_key());

        let hex_str = addr.to_hex();
        assert!(hex_str.starts_with("0x"));
        assert_eq!(hex_str.len(), 42); // "0x" + 40 hex chars

        let recovered = Address::from_hex(&hex_str).unwrap();
        assert_eq!(addr, recovered);
    }

    #[test]
    fn test_address_zero() {
        assert!(Address::ZERO.is_zero());
        let sk = PrivateKey::generate();
        let addr = Address::from_public_key(&sk.public_key());
        assert!(!addr.is_zero());
    }
}
