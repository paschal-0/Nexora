//! Ed25519 key pairs and digital signatures for Nexora.

use ed25519_dalek::{Signature as DalekSignature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::fmt;

/// A 32-byte Ed25519 private (signing) key.
#[derive(Clone)]
pub struct PrivateKey(SigningKey);

impl PrivateKey {
    /// Generate a new random private key.
    pub fn generate() -> Self {
        let mut csprng = OsRng;
        PrivateKey(SigningKey::generate(&mut csprng))
    }

    /// Create from raw 32-byte seed.
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        PrivateKey(SigningKey::from_bytes(bytes))
    }

    /// Get the corresponding public key.
    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.0.verifying_key())
    }

    /// Sign a message.
    pub fn sign(&self, message: &[u8]) -> Signature {
        let sig = self.0.sign(message);
        Signature(sig)
    }

    /// Return the raw 32-byte seed.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// The VRF key derived from this (validator) seed.
    pub fn vrf_key(&self) -> crate::crypto::VrfSecretKey {
        crate::crypto::VrfSecretKey::from_seed(&self.to_bytes())
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PrivateKey([REDACTED])")
    }
}

/// A 32-byte Ed25519 public (verifying) key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicKey(VerifyingKey);

impl PublicKey {
    /// Create from raw 32-byte compressed point.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, ed25519_dalek::SignatureError> {
        Ok(PublicKey(VerifyingKey::from_bytes(bytes)?))
    }

    /// Verify a signature against this public key.
    pub fn verify(&self, message: &[u8], signature: &Signature) -> bool {
        self.0.verify(message, &signature.0).is_ok()
    }

    /// Return the raw 32 bytes.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PubKey({})", hex::encode(&self.to_bytes()[..8]))
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(self.to_bytes()))
    }
}

impl Serialize for PublicKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.to_bytes())
    }
}

impl<'de> Deserialize<'de> for PublicKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes: Vec<u8> = Deserialize::deserialize(deserializer)?;
        if bytes.len() != 32 {
            return Err(serde::de::Error::custom("PublicKey must be 32 bytes"));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        PublicKey::from_bytes(&arr).map_err(serde::de::Error::custom)
    }
}

/// A 64-byte Ed25519 signature.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Signature(DalekSignature);

impl Signature {
    /// Create from raw 64 bytes.
    pub fn from_bytes(bytes: &[u8; 64]) -> Self {
        Signature(DalekSignature::from_bytes(bytes))
    }

    /// Return the raw 64 bytes.
    pub fn to_bytes(&self) -> [u8; 64] {
        self.0.to_bytes()
    }

    /// A dummy zero signature (used as placeholder in unsigned transactions).
    pub fn zero() -> Self {
        Signature(DalekSignature::from_bytes(&[0u8; 64]))
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sig({}...)", hex::encode(&self.to_bytes()[..8]))
    }
}

impl Serialize for Signature {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.to_bytes())
    }
}

impl<'de> Deserialize<'de> for Signature {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes: Vec<u8> = Deserialize::deserialize(deserializer)?;
        if bytes.len() != 64 {
            return Err(serde::de::Error::custom("Signature must be 64 bytes"));
        }
        let mut arr = [0u8; 64];
        arr.copy_from_slice(&bytes);
        Ok(Signature::from_bytes(&arr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_generation() {
        let sk = PrivateKey::generate();
        let pk = sk.public_key();
        // Public key should be 32 bytes
        assert_eq!(pk.to_bytes().len(), 32);
    }

    #[test]
    fn test_sign_verify_valid() {
        let sk = PrivateKey::generate();
        let pk = sk.public_key();
        let msg = b"nexora transaction data";

        let sig = sk.sign(msg);
        assert!(pk.verify(msg, &sig), "Valid signature must verify");
    }

    #[test]
    fn test_sign_verify_wrong_message() {
        let sk = PrivateKey::generate();
        let pk = sk.public_key();

        let sig = sk.sign(b"original message");
        assert!(
            !pk.verify(b"tampered message", &sig),
            "Signature must not verify for wrong message"
        );
    }

    #[test]
    fn test_sign_verify_wrong_key() {
        let sk1 = PrivateKey::generate();
        let sk2 = PrivateKey::generate();
        let pk2 = sk2.public_key();
        let msg = b"hello nexora";

        let sig = sk1.sign(msg);
        assert!(
            !pk2.verify(msg, &sig),
            "Signature must not verify with wrong public key"
        );
    }

    #[test]
    fn test_key_bytes_roundtrip() {
        let sk = PrivateKey::generate();
        let pk = sk.public_key();

        let pk_bytes = pk.to_bytes();
        let pk_restored = PublicKey::from_bytes(&pk_bytes).unwrap();
        assert_eq!(pk, pk_restored);
    }

    #[test]
    fn test_deterministic_signing() {
        let seed = [42u8; 32];
        let sk = PrivateKey::from_bytes(&seed);
        let msg = b"deterministic";

        let sig1 = sk.sign(msg);
        let sig2 = sk.sign(msg);
        assert_eq!(
            sig1.to_bytes(),
            sig2.to_bytes(),
            "Ed25519 signing is deterministic"
        );
    }
}
