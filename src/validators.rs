//! Validator set management for Nexora.
//!
//! Owns the lifecycle transitions used by PoRA consensus. Operators request
//! changes with staking transactions (`crate::staking`); those take effect at
//! the next epoch boundary ([`ValidatorSet::apply_epoch_transition`]), so the
//! set that schedules leaders and votes is fixed for a whole epoch. Slashing
//! is the exception: a misbehaving validator is jailed at once.

use crate::attestation::{asn_cap, AttestationRules, AttestationState, Verdict};
use crate::crypto::{Address, Hash};
use crate::types::cluster::ClusterId;
use crate::types::validator::{
    PendingChange, SlashReason, ValidatorId, ValidatorInfo, ValidatorStatus,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

/// The registry of validators, plus the evidence already punished.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ValidatorSet {
    validators: BTreeMap<ValidatorId, ValidatorInfo>,
    /// Evidence already acted on, by key, with the height it concerns: the
    /// same offence is never punished twice.
    punished: BTreeMap<Hash, u64>,
    /// Region anchors and the attestation reports of the epoch in progress.
    #[serde(default)]
    pub attestation: AttestationState,
}

impl ValidatorSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Hash of the whole set, as committed to by `BlockHeader::consensus_root`.
    /// Every map in it is ordered, so the encoding is canonical.
    ///
    /// The attestation part is encoded as briefly as its contents allow
    /// (see [`crate::attestation::CompatAttestationState`]), so blocks made
    /// before anchor bonds or proposals existed keep their `consensus_root`.
    pub fn commitment(&self) -> Hash {
        #[derive(Serialize)]
        struct Compat<'a> {
            validators: &'a BTreeMap<ValidatorId, ValidatorInfo>,
            punished: &'a BTreeMap<Hash, u64>,
            attestation: crate::attestation::CompatAttestationState<'a>,
        }
        let bytes = bincode::serialize(&Compat {
            validators: &self.validators,
            punished: &self.punished,
            attestation: self.attestation.compat(),
        });
        Hash::compute(&bytes.expect("validator set serializes"))
    }

    /// Stake of every eligible validator.
    pub fn eligible_stakes(&self) -> BTreeMap<ValidatorId, u128> {
        self.eligible()
            .into_iter()
            .map(|v| (v.id, v.stake))
            .collect()
    }

    /// Close the anchor proposals at the end of `epoch` (see
    /// [`AttestationState::close_proposals`]); a removed anchor's bond is
    /// released at `release_epoch`.
    pub fn close_anchor_proposals(
        &mut self,
        epoch: u64,
        release_epoch: u64,
    ) -> Vec<(Hash, crate::attestation::ProposalOutcome)> {
        let stakes = self.eligible_stakes();
        self.attestation
            .close_proposals(epoch, &stakes, release_epoch)
    }

    pub fn from_validators(validators: Vec<ValidatorInfo>) -> Self {
        let validators = validators.into_iter().map(|v| (v.id, v)).collect();
        ValidatorSet {
            validators,
            punished: BTreeMap::new(),
            attestation: AttestationState::default(),
        }
    }

    /// Add a validator in `Pending` status.
    pub fn register(&mut self, mut validator: ValidatorInfo) -> Result<ValidatorId, String> {
        let id = validator.id;
        if self.validators.contains_key(&id) {
            return Err("Validator already registered".to_string());
        }
        if validator.stake < ValidatorInfo::MIN_STAKE {
            return Err("Validator stake below minimum bond".to_string());
        }
        validator.status = ValidatorStatus::Pending;
        validator.pending = None;
        self.validators.insert(id, validator);
        Ok(id)
    }

    /// `Pending` → `Bonded` now (genesis validators, and tests).
    pub fn bond(&mut self, id: ValidatorId) -> Result<(), String> {
        let validator = self.get_mut(&id)?;
        if validator.stake < ValidatorInfo::MIN_STAKE {
            return Err("Validator stake below minimum bond".to_string());
        }
        match validator.status {
            ValidatorStatus::Pending | ValidatorStatus::Unbonded => {
                validator.status = ValidatorStatus::Bonded;
                Ok(())
            }
            _ => Err("Validator cannot bond from current status".to_string()),
        }
    }

    /// Top up a validator's stake (it stays in whatever status it is in).
    pub fn add_stake(&mut self, id: ValidatorId, amount: u128) -> Result<(), String> {
        let validator = self.get_mut(&id)?;
        if matches!(
            validator.status,
            ValidatorStatus::Unbonding { .. } | ValidatorStatus::Unbonded
        ) {
            return Err("Cannot add stake to a validator that is leaving".to_string());
        }
        validator.stake = validator.stake.saturating_add(amount);
        Ok(())
    }

    /// Ask to leave at the next epoch boundary.
    pub fn request_exit(&mut self, id: ValidatorId) -> Result<(), String> {
        let validator = self.get_mut(&id)?;
        match validator.status {
            ValidatorStatus::Pending
            | ValidatorStatus::Bonded
            | ValidatorStatus::Active
            | ValidatorStatus::Jailed { .. } => {
                validator.pending = Some(PendingChange::Exit);
                Ok(())
            }
            _ => Err("Validator is already leaving".to_string()),
        }
    }

    /// Ask to leave jail at the next epoch boundary. `epoch` is the current
    /// epoch; the sentence must be served and the stake back at the minimum.
    pub fn request_unjail(&mut self, id: ValidatorId, epoch: u64) -> Result<(), String> {
        let validator = self.get_mut(&id)?;
        match validator.status {
            ValidatorStatus::Jailed { release_epoch, .. } if epoch >= release_epoch => {
                if validator.stake < ValidatorInfo::MIN_STAKE {
                    return Err("Stake is below the minimum; add stake first".to_string());
                }
                validator.pending = Some(PendingChange::Unjail);
                Ok(())
            }
            ValidatorStatus::Jailed { release_epoch, .. } => {
                Err(format!("Jailed until epoch {release_epoch} (now {epoch})"))
            }
            _ => Err("Validator is not jailed".to_string()),
        }
    }

    /// Burn the penalty for `reason` and jail until `release_epoch`, at once.
    /// Returns the stake burned. Any pending request is dropped.
    pub fn slash(
        &mut self,
        id: ValidatorId,
        reason: SlashReason,
        release_epoch: u64,
    ) -> Result<u128, String> {
        let validator = self.get_mut(&id)?;
        let burned = reason.penalty_amount(validator.stake);
        validator.stake = validator.stake.saturating_sub(burned);
        validator.pending = None;
        validator.consecutive_missed = 0;
        // A validator already leaving keeps leaving; the burn still applies.
        if !matches!(
            validator.status,
            ValidatorStatus::Unbonding { .. } | ValidatorStatus::Unbonded
        ) {
            validator.status = ValidatorStatus::Jailed {
                release_epoch,
                reason,
            };
        }
        Ok(burned)
    }

    /// Apply every change due at the start of `epoch`. Returns the stake to
    /// refund, per operator, for validators whose unbonding completed, then
    /// the anchor bonds released.
    pub fn apply_epoch_transition(
        &mut self,
        epoch: u64,
        unbonding_epochs: u64,
    ) -> Vec<(Address, u128)> {
        let mut refunds = Vec::new();
        let mut ids: Vec<ValidatorId> = self.validators.keys().copied().collect();
        ids.sort();
        for id in ids {
            let v = self.validators.get_mut(&id).expect("listed");
            match (v.pending.take(), v.status) {
                (Some(PendingChange::Exit), _) => {
                    v.status = ValidatorStatus::Unbonding {
                        completion_epoch: epoch.saturating_add(unbonding_epochs),
                    };
                }
                (Some(PendingChange::Unjail), ValidatorStatus::Jailed { .. })
                    if v.stake >= ValidatorInfo::MIN_STAKE =>
                {
                    v.status = ValidatorStatus::Bonded;
                    v.consecutive_missed = 0;
                }
                (_, ValidatorStatus::Pending) => v.status = ValidatorStatus::Bonded,
                _ => {}
            }
            if let ValidatorStatus::Unbonding { completion_epoch } = v.status {
                if epoch >= completion_epoch {
                    refunds.push((v.operator, v.stake));
                    v.stake = 0;
                    v.status = ValidatorStatus::Unbonded;
                }
            }
        }
        refunds.extend(self.attestation.release_bonds(epoch));
        refunds
    }

    /// Judge the region claims for `epoch`, which just ended: a validator
    /// that failed attestation `rules.fail_epochs` epochs in a row is
    /// slashed and jailed until `release_epoch`. Then re-apply the ASN cap.
    /// Returns the stake burned. Call before [`Self::apply_epoch_transition`].
    pub fn close_attestation_epoch(
        &mut self,
        epoch: u64,
        rules: &AttestationRules,
        release_epoch: u64,
    ) -> u128 {
        let mut ids: Vec<ValidatorId> = self.validators.keys().copied().collect();
        ids.sort();
        let mut burned = 0;
        for id in &ids {
            let v = &self.validators[id];
            if !matches!(v.status, ValidatorStatus::Bonded | ValidatorStatus::Active) {
                continue;
            }
            let verdict = self.attestation.verdict(*id, v.cluster_id, epoch, rules);
            let v = self.validators.get_mut(id).expect("listed");
            match verdict {
                Verdict::NoVerdict => {}
                Verdict::Pass { asn } => {
                    v.failed_attestations = 0;
                    v.asn = asn;
                }
                Verdict::Fail => {
                    v.failed_attestations += 1;
                    if v.failed_attestations >= rules.fail_epochs {
                        v.failed_attestations = 0;
                        burned += self
                            .slash(*id, SlashReason::FalseRegionClaim, release_epoch)
                            .unwrap_or(0);
                    }
                }
            }
        }
        self.apply_asn_cap(rules.asn_cap_bps);
        self.attestation.reset(epoch + 1);
        burned
    }

    /// In each attested cluster, let at most the capped number of bonded
    /// validators share one known ASN; the rest (lowest stake, then newest)
    /// sit out until the next boundary.
    fn apply_asn_cap(&mut self, cap_bps: u32) {
        let mut groups: BTreeMap<(ClusterId, u32), Vec<ValidatorId>> = BTreeMap::new();
        let mut members: BTreeMap<ClusterId, usize> = BTreeMap::new();
        for v in self.validators.values_mut() {
            v.asn_capped = false;
            if !matches!(v.status, ValidatorStatus::Bonded | ValidatorStatus::Active)
                || !self.attestation.is_attested(v.cluster_id)
            {
                continue;
            }
            *members.entry(v.cluster_id).or_default() += 1;
            if v.asn != 0 {
                groups.entry((v.cluster_id, v.asn)).or_default().push(v.id);
            }
        }
        for ((cluster, _), mut ids) in groups {
            let cap = asn_cap(members[&cluster], cap_bps);
            if ids.len() <= cap {
                continue;
            }
            ids.sort_by(|a, b| {
                let (va, vb) = (&self.validators[a], &self.validators[b]);
                vb.stake
                    .cmp(&va.stake)
                    .then(va.registered_at.cmp(&vb.registered_at))
                    .then(a.cmp(b))
            });
            for id in &ids[cap..] {
                self.validators.get_mut(id).expect("listed").asn_capped = true;
            }
        }
    }

    /// Has this evidence already been punished?
    pub fn is_punished(&self, key: &Hash) -> bool {
        self.punished.contains_key(key)
    }

    /// Remember punished evidence; forget entries older than `keep_from`.
    pub fn mark_punished(&mut self, key: Hash, height: u64, keep_from: u64) {
        self.punished.insert(key, height);
        self.punished.retain(|_, h| *h >= keep_from);
    }

    pub fn get(&self, id: &ValidatorId) -> Option<&ValidatorInfo> {
        self.validators.get(id)
    }

    pub fn get_mut(&mut self, id: &ValidatorId) -> Result<&mut ValidatorInfo, String> {
        self.validators
            .get_mut(id)
            .ok_or_else(|| "Validator not found".to_string())
    }

    pub fn all(&self) -> Vec<&ValidatorInfo> {
        let mut validators: Vec<&ValidatorInfo> = self.validators.values().collect();
        validators.sort_by_key(|v| v.id.0 .0);
        validators
    }

    pub fn to_vec(&self) -> Vec<ValidatorInfo> {
        self.all().into_iter().cloned().collect()
    }

    pub fn eligible(&self) -> Vec<&ValidatorInfo> {
        self.all().into_iter().filter(|v| v.is_eligible()).collect()
    }

    pub fn eligible_in_cluster(&self, cluster_id: ClusterId) -> Vec<&ValidatorInfo> {
        self.eligible()
            .into_iter()
            .filter(|v| v.cluster_id == cluster_id)
            .collect()
    }

    pub fn voting_power(&self) -> HashMap<ValidatorId, u128> {
        self.eligible()
            .into_iter()
            .map(|v| (v.id, v.stake))
            .collect()
    }

    /// Total NXR staked across all validators (part of the supply).
    pub fn total_stake(&self) -> u128 {
        self.validators.values().map(|v| v.stake).sum()
    }

    pub fn len(&self) -> usize {
        self.validators.len()
    }

    pub fn is_empty(&self) -> bool {
        self.validators.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::PrivateKey;

    fn validator(stake: u128) -> ValidatorInfo {
        let key = PrivateKey::generate();
        ValidatorInfo::new(
            key.public_key(),
            key.vrf_key().public_key(),
            Address([7; 20]),
            ClusterId::AFRICA,
            stake,
            1_000,
        )
    }

    mod attestation {
        use super::*;
        use crate::attestation::{AnchorInfo, AnchorReport, Observation};

        const CHAIN: &str = "c";

        fn rules(cap_bps: u32) -> AttestationRules {
            AttestationRules {
                max_rtt_us: 45_000,
                min_samples: 3,
                fail_epochs: 2,
                asn_cap_bps: cap_bps,
            }
        }

        /// `n` bonded Africa validators (stake rising with index) and three
        /// Africa anchors.
        fn setup(n: usize) -> (ValidatorSet, Vec<ValidatorId>, Vec<PrivateKey>) {
            let mut set = ValidatorSet::new();
            let mut ids = Vec::new();
            for i in 0..n {
                let id = set
                    .register(validator(ValidatorInfo::MIN_STAKE + i as u128))
                    .unwrap();
                set.bond(id).unwrap();
                ids.push(id);
            }
            let anchors: Vec<PrivateKey> = (0..3)
                .map(|i| PrivateKey::from_bytes(&[90 + i; 32]))
                .collect();
            for (i, a) in anchors.iter().enumerate() {
                set.attestation
                    .add_anchor(AnchorInfo {
                        public_key: a.public_key(),
                        cluster_id: ClusterId::AFRICA,
                        name: format!("a{i}"),
                    })
                    .unwrap();
            }
            (set, ids, anchors)
        }

        fn report_all(
            set: &mut ValidatorSet,
            anchors: &[PrivateKey],
            epoch: u64,
            obs: &[(ValidatorId, u32, u32)],
        ) {
            for a in anchors {
                let observations = obs
                    .iter()
                    .map(|&(validator, rtt_ms, asn)| Observation {
                        validator,
                        median_rtt_us: rtt_ms * 1_000,
                        samples: 5,
                        asn,
                    })
                    .collect();
                let r = AnchorReport::sign(a, CHAIN, epoch, observations);
                set.attestation.submit(&r, CHAIN, epoch, 0).unwrap();
            }
        }

        #[test]
        fn false_claim_is_slashed_after_consecutive_failures() {
            let (mut set, ids, anchors) = setup(2);
            let (near, far) = (ids[0], ids[1]);
            let r = rules(10_000);
            report_all(&mut set, &anchors, 0, &[(near, 10, 0), (far, 130, 0)]);
            assert_eq!(set.close_attestation_epoch(0, &r, 9), 0);
            assert_eq!(set.get(&far).unwrap().failed_attestations, 1);

            // A passing epoch resets the streak.
            report_all(&mut set, &anchors, 1, &[(near, 10, 0), (far, 30, 0)]);
            set.close_attestation_epoch(1, &r, 9);
            assert_eq!(set.get(&far).unwrap().failed_attestations, 0);

            // An epoch with no reports changes nothing.
            set.close_attestation_epoch(2, &r, 9);
            report_all(&mut set, &anchors, 3, &[(near, 10, 0), (far, 130, 0)]);
            set.close_attestation_epoch(3, &r, 9);
            report_all(&mut set, &anchors, 4, &[(near, 10, 0), (far, 130, 0)]);
            let burned = set.close_attestation_epoch(4, &r, 9);
            let v = set.get(&far).unwrap();
            assert_eq!(
                v.status,
                ValidatorStatus::Jailed {
                    release_epoch: 9,
                    reason: SlashReason::FalseRegionClaim
                }
            );
            assert_eq!(
                burned,
                SlashReason::FalseRegionClaim.penalty_amount(ValidatorInfo::MIN_STAKE + 1)
            );
            assert!(set.get(&near).unwrap().is_eligible());
            assert_eq!(set.attestation.report_count(), 0, "reports cleared");
        }

        #[test]
        fn asn_cap_benches_the_excess_by_stake() {
            let (mut set, ids, anchors) = setup(4);
            // Three share AS16509, one is elsewhere: cap ⅓ of 4 → 1 each.
            let obs: Vec<_> = ids
                .iter()
                .enumerate()
                .map(|(i, id)| (*id, 10, if i < 3 { 16_509 } else { 37_100 }))
                .collect();
            report_all(&mut set, &anchors, 0, &obs);
            set.close_attestation_epoch(0, &rules(3_334), 9);
            let capped: Vec<bool> = ids
                .iter()
                .map(|id| set.get(id).unwrap().asn_capped)
                .collect();
            // The highest stake of the three (index 2) stays.
            assert_eq!(capped, vec![true, true, false, false]);
            assert_eq!(set.eligible().len(), 2);
            assert_eq!(set.get(&ids[0]).unwrap().asn, 16_509);

            // With the cap disabled, everyone is back.
            report_all(&mut set, &anchors, 1, &obs);
            set.close_attestation_epoch(1, &rules(10_000), 9);
            assert_eq!(set.eligible().len(), 4);
        }
    }

    #[test]
    fn test_registered_validator_bonds_at_the_epoch_boundary() {
        let mut set = ValidatorSet::new();
        let id = set.register(validator(ValidatorInfo::MIN_STAKE)).unwrap();
        assert_eq!(set.len(), 1);
        assert_eq!(set.eligible().len(), 0, "pending until the boundary");

        set.apply_epoch_transition(1, 10);
        assert_eq!(set.eligible().len(), 1);
        assert!(set.register(validator(1)).is_err(), "below minimum");
        assert!(set.register(set.get(&id).unwrap().clone()).is_err());
    }

    #[test]
    fn test_exit_unbonds_then_refunds_after_the_period() {
        let mut set = ValidatorSet::new();
        let id = set.register(validator(ValidatorInfo::MIN_STAKE)).unwrap();
        set.bond(id).unwrap();
        set.request_exit(id).unwrap();
        assert!(set.get(&id).unwrap().is_eligible(), "until the boundary");

        assert!(set.apply_epoch_transition(5, 3).is_empty());
        assert_eq!(
            set.get(&id).unwrap().status,
            ValidatorStatus::Unbonding {
                completion_epoch: 8
            }
        );
        assert!(!set.get(&id).unwrap().is_eligible());
        assert!(set.request_exit(id).is_err());
        assert!(set.apply_epoch_transition(7, 3).is_empty());

        let refunds = set.apply_epoch_transition(8, 3);
        assert_eq!(refunds, vec![(Address([7; 20]), ValidatorInfo::MIN_STAKE)]);
        assert_eq!(set.get(&id).unwrap().status, ValidatorStatus::Unbonded);
        assert_eq!(set.total_stake(), 0);
    }

    #[test]
    fn test_slash_jails_at_once_and_unjail_waits_for_release_and_stake() {
        let mut set = ValidatorSet::new();
        let id = set.register(validator(ValidatorInfo::MIN_STAKE)).unwrap();
        set.bond(id).unwrap();

        let burned = set.slash(id, SlashReason::DoubleSign, 10).unwrap();
        assert_eq!(burned, ValidatorInfo::MIN_STAKE / 20);
        assert_eq!(set.eligible().len(), 0);

        assert!(set.request_unjail(id, 9).unwrap_err().contains("until"));
        // 5% was burned, so the stake is below the minimum.
        assert!(set.request_unjail(id, 10).unwrap_err().contains("minimum"));
        set.add_stake(id, burned).unwrap();
        set.request_unjail(id, 10).unwrap();
        assert_eq!(set.eligible().len(), 0, "until the boundary");
        set.apply_epoch_transition(11, 3);
        assert_eq!(set.eligible().len(), 1);
    }

    #[test]
    fn test_evidence_is_punished_once_and_old_keys_are_pruned() {
        let mut set = ValidatorSet::new();
        let a = Hash::compute(b"a");
        let b = Hash::compute(b"b");
        set.mark_punished(a, 5, 0);
        assert!(set.is_punished(&a));
        set.mark_punished(b, 20, 10);
        assert!(!set.is_punished(&a), "pruned");
        assert!(set.is_punished(&b));
    }
}
