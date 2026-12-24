//! Epoch randomness beacon.
//!
//! Slot seeds for epoch `E` are derived from `R(E)`, which is fixed one full
//! epoch in advance:
//!
//! ```text
//! R(E + 1) = H(R(E), A(E - 1))
//! ```
//!
//! where `A(E)` folds together the VRF outputs of every block produced in
//! epoch `E`. Entropy collected in epoch `N` therefore first affects slot
//! selection in epoch `N + 2`.
//!
//! Why this matters: the previous scheme re-derived randomness from each
//! block's hash, so a producer could try timestamps or transaction sets until
//! the next slot fell to itself. Here, block contents never feed the beacon.
//! The only lever left is whether to publish at all, and that decides only one
//! contribution to a value used two epochs later.
//!
//! The VRF itself is still a placeholder (Ed25519 signature over the slot
//! input; see `chain.rs`). Real sr25519 VRF is roadmap P5.

use crate::crypto::Hash;
use crate::encoding::{domain, Encoder};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RandomnessBeacon {
    /// Epoch whose randomness is `current`.
    epoch: u64,
    /// `R(epoch)`: seeds every slot in the current epoch.
    current: Hash,
    /// `R(epoch + 1)`: already fixed.
    next: Hash,
    /// `A(epoch)`: VRF outputs absorbed so far this epoch.
    accumulator: Hash,
}

impl RandomnessBeacon {
    /// Hash of the beacon's state, as committed to by
    /// `BlockHeader::consensus_root`.
    pub fn commitment(&self) -> Hash {
        Hash::compute(&bincode::serialize(self).expect("beacon serializes"))
    }

    pub fn new(genesis_hash: &Hash) -> Self {
        let mut e = Encoder::new(domain::BEACON_GENESIS);
        e.hash(genesis_hash);
        let seed = e.digest();
        RandomnessBeacon {
            epoch: 0,
            current: seed,
            next: seed,
            accumulator: Hash::ZERO,
        }
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Randomness for the current epoch.
    pub fn randomness(&self) -> Hash {
        self.current
    }

    /// Fold a block's VRF output into this epoch's accumulator.
    pub fn absorb(&mut self, vrf_output: &Hash) {
        let mut e = Encoder::new(domain::BEACON_ABSORB);
        e.hash(&self.accumulator).hash(vrf_output);
        self.accumulator = e.digest();
    }

    /// Move forward to `epoch`. No-op if already there or past it.
    ///
    /// Constant time however many epochs were skipped: after two empty epochs
    /// every absorbed contribution has been consumed, so a long gap collapses
    /// into one domain-separated step keyed by the target epoch. Without that,
    /// a block with a far-future timestamp could force billions of hashes.
    pub fn advance_to(&mut self, epoch: u64) {
        if epoch <= self.epoch {
            return;
        }
        let mut steps = 0;
        while self.epoch < epoch && steps < 2 {
            self.step();
            steps += 1;
        }
        if self.epoch < epoch {
            let mut e = Encoder::new(domain::BEACON_SKIP);
            e.hash(&self.current).hash(&self.next).u64(epoch);
            let skipped = e.digest();
            self.current = skipped;
            self.next = skipped;
            self.epoch = epoch;
        }
    }

    fn step(&mut self) {
        let mut e = Encoder::new(domain::BEACON_EPOCH);
        e.hash(&self.next).hash(&self.accumulator);
        let after_next = e.digest();
        self.current = self.next;
        self.next = after_next;
        self.accumulator = Hash::ZERO;
        self.epoch += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn beacon() -> RandomnessBeacon {
        RandomnessBeacon::new(&Hash::compute(b"genesis"))
    }

    #[test]
    fn test_contribution_takes_effect_two_epochs_later() {
        let mut a = beacon();
        let mut b = beacon();
        a.absorb(&Hash::compute(b"vrf-1"));
        b.absorb(&Hash::compute(b"vrf-2"));

        a.advance_to(1);
        b.advance_to(1);
        assert_eq!(a.randomness(), b.randomness(), "epoch N+1 unaffected");

        a.advance_to(2);
        b.advance_to(2);
        assert_ne!(a.randomness(), b.randomness(), "epoch N+2 affected");
    }

    #[test]
    fn test_deterministic() {
        let mut a = beacon();
        let mut b = beacon();
        for beacon in [&mut a, &mut b] {
            beacon.absorb(&Hash::compute(b"x"));
            beacon.advance_to(5);
        }
        assert_eq!(a, b);
    }

    #[test]
    fn test_far_future_epoch_is_constant_time() {
        let mut b = beacon();
        b.advance_to(u64::MAX);
        assert_eq!(b.epoch(), u64::MAX);
    }

    #[test]
    fn test_advance_backwards_is_noop() {
        let mut b = beacon();
        b.advance_to(3);
        let before = b.clone();
        b.advance_to(1);
        assert_eq!(b, before);
    }
}
