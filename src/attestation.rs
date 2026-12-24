//! Region attestation (ROADMAP §4): proving a validator is in the cluster it
//! claims.
//!
//! Light in fibre covers about 100 km of path per millisecond of round trip,
//! and delay can be added but never removed. So a low RTT to a region's own
//! **anchors** is an unforgeable proof of proximity, while a high RTT proves
//! nothing. Attestation therefore only ever asks: *is this validator close
//! to its own cluster's anchors?*
//!
//! 1. Each cluster has anchors, fixed at genesis (the trust root; see the
//!    ROADMAP for the path to staked, rotated anchors).
//! 2. During each epoch, every anchor challenges the validators claiming its
//!    cluster: a nonce the validator signs **with its consensus key**
//!    ([`challenge_message`]); the anchor times the round trip.
//! 3. Each anchor publishes one signed [`AnchorReport`] per epoch: per
//!    validator, the median RTT, the sample count and the network (ASN) the
//!    replies came from. Reports are carried by ordinary transactions
//!    (`crate::staking::StakingCall::Attest`) and must land in the epoch they
//!    describe.
//! 4. At the epoch boundary ([`AttestationState::close_epoch`]) a claim holds
//!    if at least ⅔ of the cluster's anchors saw the validator under
//!    `region_max_rtt_ms` with enough samples. A validator that fails
//!    `attestation_fail_epochs` epochs in a row is slashed for a false region
//!    claim and jailed.
//!
//! A cluster with no anchors is not attested (dev chains, a consortium). An
//! epoch in which fewer than ⅔ of a cluster's anchors reported at all gives
//! no verdict for that cluster: anchors going offline must never slash the
//! validators they were meant to check.
//!
//! **What this proves**, and no more: a machine holding the validator's
//! consensus key answered from inside the region. It does not prove the
//! block-producing compute is there (a thin signing relay could forward);
//! but the key, and a machine costing about as much as the node itself,
//! genuinely are.
//!
//! **ASN diversity.** Anchors also report the network the replies came
//! from. At most `asn_cap_bps` of a cluster's attested validators may share
//! one; the excess (lowest stake first) sits out the next epoch.

use crate::crypto::{Address, PrivateKey, PublicKey, Signature};
use crate::encoding::{domain, Decoder, Encoder};
use crate::types::cluster::ClusterId;
use crate::types::validator::ValidatorId;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Most observations one report may carry.
pub const MAX_OBSERVATIONS: usize = 1_024;

/// A region anchor: a trusted measurement node in one cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorInfo {
    pub public_key: PublicKey,
    pub cluster_id: ClusterId,
    /// Human-readable location, e.g. "lagos-1".
    pub name: String,
}

impl AnchorInfo {
    pub fn id(&self) -> Address {
        Address::from_public_key(&self.public_key)
    }
}

/// One anchor's measurement of one validator over an epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    pub validator: ValidatorId,
    /// Median round trip of the validated replies, in microseconds.
    pub median_rtt_us: u32,
    /// Replies that verified.
    pub samples: u32,
    /// Autonomous system the replies came from; 0 if unknown.
    pub asn: u32,
}

/// An anchor's signed measurements for one epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorReport {
    pub anchor: PublicKey,
    pub epoch: u64,
    pub observations: Vec<Observation>,
    pub signature: Signature,
}

impl AnchorReport {
    fn body(&self, e: &mut Encoder) {
        e.fixed(&self.anchor.to_bytes())
            .u64(self.epoch)
            .u32(self.observations.len() as u32);
        for o in &self.observations {
            e.fixed(&o.validator.0 .0)
                .u32(o.median_rtt_us)
                .u32(o.samples)
                .u32(o.asn);
        }
    }

    /// The bytes the anchor signs.
    pub fn signing_bytes(&self, chain_id: &str) -> Vec<u8> {
        let mut e = Encoder::new(domain::ANCHOR_REPORT);
        e.str(chain_id);
        self.body(&mut e);
        e.finish()
    }

    pub fn sign(
        key: &PrivateKey,
        chain_id: &str,
        epoch: u64,
        observations: Vec<Observation>,
    ) -> Self {
        let mut report = AnchorReport {
            anchor: key.public_key(),
            epoch,
            observations,
            signature: Signature::zero(),
        };
        report.signature = key.sign(&report.signing_bytes(chain_id));
        report
    }

    pub fn verify(&self, chain_id: &str) -> bool {
        self.anchor
            .verify(&self.signing_bytes(chain_id), &self.signature)
    }

    /// Append this report to a staking-call encoding.
    pub(crate) fn encode_into(&self, e: &mut Encoder) {
        self.body(e);
        e.fixed(&self.signature.to_bytes());
    }

    pub(crate) fn decode_from(d: &mut Decoder) -> Result<Self, String> {
        let anchor =
            PublicKey::from_bytes(&d.fixed()?).map_err(|e| format!("invalid anchor key: {e}"))?;
        let epoch = d.u64()?;
        let count = d.u32()? as usize;
        if count > MAX_OBSERVATIONS {
            return Err(format!(
                "report has {count} observations (max {MAX_OBSERVATIONS})"
            ));
        }
        let mut observations = Vec::with_capacity(count);
        for _ in 0..count {
            observations.push(Observation {
                validator: ValidatorId(Address(d.fixed()?)),
                median_rtt_us: d.u32()?,
                samples: d.u32()?,
                asn: d.u32()?,
            });
        }
        Ok(AnchorReport {
            anchor,
            epoch,
            observations,
            signature: Signature::from_bytes(&d.fixed()?),
        })
    }
}

/// What a validator signs to answer an anchor's challenge.
pub fn challenge_message(
    chain_id: &str,
    anchor: &PublicKey,
    epoch: u64,
    nonce: &[u8; 32],
) -> Vec<u8> {
    let mut e = Encoder::new(domain::ATTEST_CHALLENGE);
    e.str(chain_id)
        .fixed(&anchor.to_bytes())
        .u64(epoch)
        .fixed(nonce);
    e.finish()
}

/// The thresholds a claim is judged by (from `ChainConfig`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttestationRules {
    pub max_rtt_us: u32,
    pub min_samples: u32,
    /// Consecutive failed epochs that make a claim slashable.
    pub fail_epochs: u32,
    /// Largest share of a cluster's attested validators one ASN may hold,
    /// in basis points; 10,000 or more disables the cap.
    pub asn_cap_bps: u32,
}

/// The outcome of one epoch's attestation for one validator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The cluster has no anchors, or too few reported this epoch.
    NoVerdict,
    /// At least ⅔ of the cluster's anchors place it in region; the ASN most
    /// of them saw (0 if unknown).
    Pass {
        asn: u32,
    },
    Fail,
}

/// Anchors, and the reports collected for the epoch in progress.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationState {
    anchors: BTreeMap<Address, AnchorInfo>,
    /// The epoch `reports` are for.
    epoch: u64,
    reports: BTreeMap<Address, Vec<Observation>>,
}

impl AttestationState {
    pub fn add_anchor(&mut self, anchor: AnchorInfo) -> Result<(), String> {
        let id = anchor.id();
        if self.anchors.contains_key(&id) {
            return Err("Anchor already registered".to_string());
        }
        self.anchors.insert(id, anchor);
        Ok(())
    }

    pub fn anchors(&self) -> impl Iterator<Item = &AnchorInfo> {
        self.anchors.values()
    }

    pub fn anchor(&self, key: &PublicKey) -> Option<&AnchorInfo> {
        self.anchors.get(&Address::from_public_key(key))
    }

    fn anchors_in(&self, cluster: ClusterId) -> Vec<Address> {
        self.anchors
            .iter()
            .filter(|(_, a)| a.cluster_id == cluster)
            .map(|(id, _)| *id)
            .collect()
    }

    /// Is `cluster` attested at all?
    pub fn is_attested(&self, cluster: ClusterId) -> bool {
        self.anchors.values().any(|a| a.cluster_id == cluster)
    }

    /// Reports collected so far for the epoch in progress.
    pub fn report_count(&self) -> usize {
        self.reports.len()
    }

    /// Accept `report` during `epoch`. One report per anchor per epoch.
    pub fn submit(
        &mut self,
        report: &AnchorReport,
        chain_id: &str,
        epoch: u64,
    ) -> Result<(), String> {
        let anchor = self
            .anchor(&report.anchor)
            .ok_or_else(|| "Report is not from a registered anchor".to_string())?;
        let id = anchor.id();
        if report.epoch != epoch {
            return Err(format!(
                "Report is for epoch {}, but this is epoch {epoch}",
                report.epoch
            ));
        }
        if !report.verify(chain_id) {
            return Err("Report signature is invalid".to_string());
        }
        if report.observations.len() > MAX_OBSERVATIONS {
            return Err("Report has too many observations".to_string());
        }
        let mut seen = BTreeSet::new();
        if !report.observations.iter().all(|o| seen.insert(o.validator)) {
            return Err("Report observes a validator twice".to_string());
        }
        if self.epoch != epoch {
            // Left over from an epoch that was never closed (no block
            // crossed its boundary); it can no longer count.
            self.reports.clear();
            self.epoch = epoch;
        }
        if self.reports.contains_key(&id) {
            return Err("Anchor already reported this epoch".to_string());
        }
        self.reports.insert(id, report.observations.clone());
        Ok(())
    }

    /// The verdict on `validator` (claiming `cluster`) from the reports for
    /// `epoch`.
    pub fn verdict(
        &self,
        validator: ValidatorId,
        cluster: ClusterId,
        epoch: u64,
        rules: &AttestationRules,
    ) -> Verdict {
        let anchors = self.anchors_in(cluster);
        if anchors.is_empty() || self.epoch != epoch {
            return Verdict::NoVerdict;
        }
        let quorum = |n: usize| n * 3 >= anchors.len() * 2;
        let reporting = anchors
            .iter()
            .filter(|a| self.reports.contains_key(a))
            .count();
        if !quorum(reporting) {
            return Verdict::NoVerdict;
        }
        let passing: Vec<&Observation> = anchors
            .iter()
            .filter_map(|a| self.reports.get(a))
            .filter_map(|obs| obs.iter().find(|o| o.validator == validator))
            .filter(|o| o.samples >= rules.min_samples && o.median_rtt_us <= rules.max_rtt_us)
            .collect();
        if !quorum(passing.len()) {
            return Verdict::Fail;
        }
        // The ASN most passing anchors saw; ties go to the lowest number.
        let mut votes: BTreeMap<u32, usize> = BTreeMap::new();
        for o in &passing {
            *votes.entry(o.asn).or_default() += 1;
        }
        let asn = votes
            .iter()
            .max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0)))
            .map(|(asn, _)| *asn)
            .unwrap_or(0);
        Verdict::Pass { asn }
    }

    /// Forget the reports for the epoch just closed.
    pub(crate) fn reset(&mut self, next_epoch: u64) {
        self.reports.clear();
        self.epoch = next_epoch;
    }
}

/// How many of `n` attested validators may share an ASN under `cap_bps`
/// (at least one).
pub fn asn_cap(n: usize, cap_bps: u32) -> usize {
    if cap_bps >= 10_000 {
        return n;
    }
    ((n as u128 * cap_bps as u128 / 10_000) as usize).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHAIN: &str = "nexora-test";

    fn key(seed: u8) -> PrivateKey {
        PrivateKey::from_bytes(&[seed; 32])
    }

    fn rules() -> AttestationRules {
        AttestationRules {
            max_rtt_us: 45_000,
            min_samples: 5,
            fail_epochs: 3,
            asn_cap_bps: 3_334,
        }
    }

    fn vid(seed: u8) -> ValidatorId {
        ValidatorId::of(&key(seed).public_key())
    }

    fn obs(validator: ValidatorId, rtt_ms: u32, asn: u32) -> Observation {
        Observation {
            validator,
            median_rtt_us: rtt_ms * 1_000,
            samples: 10,
            asn,
        }
    }

    /// Three Africa anchors (seeds 1..=3) and one Europe anchor (seed 9).
    fn state() -> AttestationState {
        let mut s = AttestationState::default();
        for (seed, cluster) in [
            (1, ClusterId::AFRICA),
            (2, ClusterId::AFRICA),
            (3, ClusterId::AFRICA),
            (9, ClusterId::EUROPE),
        ] {
            s.add_anchor(AnchorInfo {
                public_key: key(seed).public_key(),
                cluster_id: cluster,
                name: format!("anchor-{seed}"),
            })
            .unwrap();
        }
        s
    }

    fn report(s: &mut AttestationState, anchor: u8, epoch: u64, observations: Vec<Observation>) {
        let r = AnchorReport::sign(&key(anchor), CHAIN, epoch, observations);
        s.submit(&r, CHAIN, epoch).unwrap();
    }

    #[test]
    fn report_roundtrips_and_verifies() {
        let r = AnchorReport::sign(&key(1), CHAIN, 7, vec![obs(vid(50), 12, 37_100)]);
        assert!(r.verify(CHAIN));
        assert!(!r.verify("other-chain"));
        let mut e = Encoder::new("test");
        r.encode_into(&mut e);
        let bytes = e.finish();
        let mut d = Decoder::new(&bytes, "test").unwrap();
        assert_eq!(AnchorReport::decode_from(&mut d).unwrap(), r);
        d.finish().unwrap();

        let mut tampered = r.clone();
        tampered.observations[0].median_rtt_us = 1;
        assert!(!tampered.verify(CHAIN));
    }

    #[test]
    fn near_validator_passes_far_one_fails() {
        let mut s = state();
        let (near, far) = (vid(50), vid(51));
        for anchor in 1..=3 {
            report(&mut s, anchor, 4, vec![obs(near, 18, 0), obs(far, 120, 0)]);
        }
        let r = rules();
        assert_eq!(
            s.verdict(near, ClusterId::AFRICA, 4, &r),
            Verdict::Pass { asn: 0 }
        );
        assert_eq!(s.verdict(far, ClusterId::AFRICA, 4, &r), Verdict::Fail);
        // Unreported by anyone: cannot prove where it is.
        assert_eq!(s.verdict(vid(52), ClusterId::AFRICA, 4, &r), Verdict::Fail);
        // Asia has no anchors: not attested.
        assert_eq!(s.verdict(far, ClusterId::ASIA, 4, &r), Verdict::NoVerdict);
        // A different epoch's reports say nothing.
        assert_eq!(
            s.verdict(near, ClusterId::AFRICA, 5, &r),
            Verdict::NoVerdict
        );
    }

    #[test]
    fn two_thirds_of_anchors_must_agree() {
        let mut s = state();
        let v = vid(50);
        report(&mut s, 1, 1, vec![obs(v, 10, 0)]);
        report(&mut s, 2, 1, vec![obs(v, 10, 0)]);
        report(&mut s, 3, 1, vec![obs(v, 200, 0)]);
        assert!(matches!(
            s.verdict(v, ClusterId::AFRICA, 1, &rules()),
            Verdict::Pass { .. }
        ));

        let mut s = state();
        report(&mut s, 1, 1, vec![obs(v, 10, 0)]);
        report(&mut s, 2, 1, vec![obs(v, 200, 0)]);
        report(&mut s, 3, 1, vec![obs(v, 200, 0)]);
        assert_eq!(s.verdict(v, ClusterId::AFRICA, 1, &rules()), Verdict::Fail);

        // Too few samples do not count as passing.
        let mut s = state();
        for a in 1..=3 {
            let mut o = obs(v, 10, 0);
            o.samples = 2;
            report(&mut s, a, 1, vec![o]);
        }
        assert_eq!(s.verdict(v, ClusterId::AFRICA, 1, &rules()), Verdict::Fail);
    }

    #[test]
    fn silent_anchors_give_no_verdict() {
        let mut s = state();
        let v = vid(50);
        report(&mut s, 1, 1, vec![obs(v, 200, 0)]);
        assert_eq!(
            s.verdict(v, ClusterId::AFRICA, 1, &rules()),
            Verdict::NoVerdict
        );
    }

    #[test]
    fn majority_asn_is_reported() {
        let mut s = state();
        let v = vid(50);
        report(&mut s, 1, 1, vec![obs(v, 10, 100)]);
        report(&mut s, 2, 1, vec![obs(v, 10, 200)]);
        report(&mut s, 3, 1, vec![obs(v, 10, 200)]);
        assert_eq!(
            s.verdict(v, ClusterId::AFRICA, 1, &rules()),
            Verdict::Pass { asn: 200 }
        );
    }

    #[test]
    fn submissions_are_checked() {
        let mut s = state();
        let good = AnchorReport::sign(&key(1), CHAIN, 3, vec![obs(vid(50), 10, 0)]);
        assert!(s.submit(&good, CHAIN, 4).unwrap_err().contains("epoch"));
        let stranger = AnchorReport::sign(&key(7), CHAIN, 3, vec![]);
        assert!(s
            .submit(&stranger, CHAIN, 3)
            .unwrap_err()
            .contains("anchor"));
        let mut forged = good.clone();
        forged.observations[0].median_rtt_us = 1;
        assert!(s
            .submit(&forged, CHAIN, 3)
            .unwrap_err()
            .contains("signature"));
        let twice = AnchorReport::sign(
            &key(2),
            CHAIN,
            3,
            vec![obs(vid(50), 10, 0), obs(vid(50), 11, 0)],
        );
        assert!(s.submit(&twice, CHAIN, 3).unwrap_err().contains("twice"));
        s.submit(&good, CHAIN, 3).unwrap();
        assert!(s.submit(&good, CHAIN, 3).unwrap_err().contains("already"));
        assert_eq!(s.report_count(), 1);
    }

    #[test]
    fn asn_cap_allows_at_least_one() {
        assert_eq!(asn_cap(4, 3_334), 1);
        assert_eq!(asn_cap(9, 3_334), 3);
        assert_eq!(asn_cap(1, 3_334), 1);
        assert_eq!(asn_cap(4, 10_000), 4);
    }
}
