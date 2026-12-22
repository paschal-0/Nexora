//! Cryptographic primitives for Nexora.
//!
//! Provides hashing (SHA-256), digital signatures (Ed25519),
//! and address derivation.

pub mod address;
pub mod hash;
pub mod keys;

pub use address::Address;
pub use hash::Hash;
pub use keys::{PrivateKey, PublicKey, Signature};
