//! Verifiable random function: sr25519 (schnorrkel), as Polkadot's BABE uses.
//!
//! A block producer evaluates the VRF on its slot's input. The output is
//! unique for that key and input, and anyone with the public key can check
//! it. Unlike the Ed25519-signature stand-in it replaces, a producer cannot
//! produce two valid outputs for one slot, so it gets no choice over what it
//! contributes to the randomness beacon.
//!
//! **Keys.** A validator's VRF key is derived from its consensus seed
//! (domain-separated, then expanded as an sr25519 mini secret key), so a
//! validator still keeps a single hot secret. Only the VRF *public* key is
//! registered on chain.
//!
//! **Determinism.** Proving uses a nonce derived from the secret key and the
//! whole transcript (the RNG schnorrkel mixes in is fixed), the same idea as
//! Ed25519's deterministic nonces. A fresh random nonce per proof would be
//! equally sound; deterministic proofs make blocks and test vectors
//! reproducible.

use crate::crypto::Hash;
use crate::encoding::{domain, Encoder};
use schnorrkel::vrf::{VRFPreOut, VRFProof};
use schnorrkel::{ExpansionMode, Keypair, MiniSecretKey, PublicKey};
use serde::{Deserialize, Serialize};
use std::fmt;

/// schnorrkel signing context for slot VRFs.
const VRF_CONTEXT: &[u8] = b"nexora-slot-vrf";
/// Label the output bytes are extracted under.
const VRF_OUTPUT_LABEL: &[u8] = b"nexora-vrf-output";

/// Bytes in a serialized proof: the 32-byte pre-output then the 64-byte proof.
pub const VRF_PROOF_LEN: usize = 96;

/// A validator's VRF secret key.
pub struct VrfSecretKey(Keypair);

impl VrfSecretKey {
    /// Derive the VRF key from a validator's 32-byte consensus seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let mut e = Encoder::new(domain::VRF_KEY);
        e.fixed(seed);
        let mini = MiniSecretKey::from_bytes(e.digest().as_bytes())
            .expect("a 32-byte digest is a valid mini secret key");
        VrfSecretKey(mini.expand_to_keypair(ExpansionMode::Ed25519))
    }

    pub fn public_key(&self) -> VrfPublicKey {
        VrfPublicKey(self.0.public.to_bytes())
    }

    /// Evaluate the VRF on `input`. Returns the output and its proof.
    pub fn prove(&self, input: &[u8]) -> (Hash, Vec<u8>) {
        // schnorrkel draws the proof nonce from the "extra" transcript (which
        // `vrf_sign` would create with OS randomness attached); it already
        // commits to the input point and our public key, and is keyed with
        // the secret nonce seed, so a fixed RNG leaves the nonce secret and
        // unique per input. Verification rebuilds the same transcript.
        let extra = schnorrkel::context::attach_rng(merlin::Transcript::new(b"VRF"), FixedRng);
        let (inout, proof, _) = self
            .0
            .vrf_sign_extra(schnorrkel::signing_context(VRF_CONTEXT).bytes(input), extra);
        let output = Hash(inout.make_bytes::<[u8; 32]>(VRF_OUTPUT_LABEL));
        let mut bytes = Vec::with_capacity(VRF_PROOF_LEN);
        bytes.extend_from_slice(&inout.to_preout().to_bytes());
        bytes.extend_from_slice(&proof.to_bytes());
        (output, bytes)
    }
}

impl fmt::Debug for VrfSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VrfSecretKey([REDACTED])")
    }
}

/// A validator's registered VRF public key (sr25519, 32 bytes).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VrfPublicKey(pub [u8; 32]);

impl VrfPublicKey {
    /// Parse and check that the bytes are a valid sr25519 public key.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, String> {
        PublicKey::from_bytes(bytes).map_err(|e| format!("invalid VRF public key: {e}"))?;
        Ok(VrfPublicKey(*bytes))
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    /// Check `proof` for `input` and return the VRF output it proves, or
    /// `None` if the proof is malformed or does not verify under this key.
    pub fn verify(&self, input: &[u8], proof: &[u8]) -> Option<Hash> {
        if proof.len() != VRF_PROOF_LEN {
            return None;
        }
        let key = PublicKey::from_bytes(&self.0).ok()?;
        let preout = VRFPreOut::from_bytes(&proof[..32]).ok()?;
        let proof = VRFProof::from_bytes(&proof[32..]).ok()?;
        let transcript = schnorrkel::signing_context(VRF_CONTEXT).bytes(input);
        let (inout, _) = key.vrf_verify(transcript, &preout, &proof).ok()?;
        Some(Hash(inout.make_bytes::<[u8; 32]>(VRF_OUTPUT_LABEL)))
    }
}

impl fmt::Debug for VrfPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VrfKey({})", hex::encode(&self.0[..8]))
    }
}

impl fmt::Display for VrfPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(self.0))
    }
}

impl Serialize for VrfPublicKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for VrfPublicKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes: Vec<u8> = Deserialize::deserialize(deserializer)?;
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| serde::de::Error::custom("VRF public key must be 32 bytes"))?;
        VrfPublicKey::from_bytes(&arr).map_err(serde::de::Error::custom)
    }
}

/// The "randomness" mixed into the proving nonce: constant, so proofs are
/// deterministic. The nonce stays secret and unique per input because
/// schnorrkel derives it from the secret key and the full transcript first.
struct FixedRng;

impl rand::RngCore for FixedRng {
    fn next_u32(&mut self) -> u32 {
        0
    }
    fn next_u64(&mut self) -> u64 {
        0
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        dest.fill(0);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        dest.fill(0);
        Ok(())
    }
}

impl rand::CryptoRng for FixedRng {}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> VrfSecretKey {
        VrfSecretKey::from_seed(&[seed; 32])
    }

    #[test]
    fn proof_verifies_and_yields_the_output() {
        let sk = key(1);
        let (output, proof) = sk.prove(b"slot 42");
        assert_eq!(proof.len(), VRF_PROOF_LEN);
        assert_eq!(sk.public_key().verify(b"slot 42", &proof), Some(output));
    }

    #[test]
    fn proofs_are_deterministic() {
        assert_eq!(key(1).prove(b"x"), key(1).prove(b"x"));
        assert_ne!(key(1).prove(b"x").0, key(1).prove(b"y").0);
        assert_ne!(key(1).prove(b"x").0, key(2).prove(b"x").0);
    }

    #[test]
    fn rejects_wrong_input_key_or_tampering() {
        let sk = key(1);
        let (_, proof) = sk.prove(b"slot 42");
        assert_eq!(sk.public_key().verify(b"slot 43", &proof), None);
        assert_eq!(key(2).public_key().verify(b"slot 42", &proof), None);
        for i in [0, 31, 32, 95] {
            let mut bad = proof.clone();
            bad[i] ^= 1;
            assert_eq!(sk.public_key().verify(b"slot 42", &bad), None, "byte {i}");
        }
        assert_eq!(sk.public_key().verify(b"slot 42", &proof[..95]), None);
    }

    /// The output is a function of key and input only: a second, different
    /// but valid proof for the same input cannot exist, so a producer has no
    /// choice of output. (A different pre-output fails verification.)
    #[test]
    fn output_is_unique_per_key_and_input() {
        let (output, proof) = key(1).prove(b"slot 7");
        let (_, other) = key(1).prove(b"slot 8");
        let mut spliced = other[..32].to_vec();
        spliced.extend_from_slice(&proof[32..]);
        assert_eq!(key(1).public_key().verify(b"slot 7", &spliced), None);
        assert_eq!(key(1).public_key().verify(b"slot 7", &proof), Some(output));
    }

    #[test]
    fn vrf_key_differs_from_the_ed25519_key() {
        let seed = [9u8; 32];
        let ed = crate::crypto::PrivateKey::from_bytes(&seed).public_key();
        assert_ne!(VrfSecretKey::from_seed(&seed).public_key().0, ed.to_bytes());
    }
}
