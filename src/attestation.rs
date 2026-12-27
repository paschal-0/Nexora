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

use crate::crypto::{Address, Hash, PrivateKey, PublicKey, Signature};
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

/// What an anchor's key signs to let `operator` bond for it. Without it
/// anyone could bond a little for an anchor first and lock its real
/// operator out.
pub fn anchor_pop_message(chain_id: &str, operator: &Address) -> Vec<u8> {
    let mut e = Encoder::new(domain::ANCHOR_POP);
    e.str(chain_id).fixed(&operator.0);
    e.finish()
}

/// Do `first` and `second` prove their anchor equivocated: two different
/// reports, both signed by it, for the same epoch? An honest anchor signs
/// exactly one report per epoch, so two can only mean it told different
/// parties different things (or let its key out of its hands).
pub fn check_equivocation(
    first: &AnchorReport,
    second: &AnchorReport,
    chain_id: &str,
) -> Result<(), String> {
    if first.anchor != second.anchor {
        return Err("Reports are from different anchors".to_string());
    }
    if first.epoch != second.epoch {
        return Err("Reports are for different epochs".to_string());
    }
    if first.signing_bytes(chain_id) == second.signing_bytes(chain_id) {
        return Err("Reports are the same report".to_string());
    }
    if !first.verify(chain_id) || !second.verify(chain_id) {
        return Err("Report signature is invalid".to_string());
    }
    Ok(())
}

/// What an anchor has staked (protocol v3, see [`crate::protocol`]). The
/// bond is held by the chain like validator stake: it is part of the supply
/// but no account's balance.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorBond {
    /// Who posted the bond; it returns to them.
    pub operator: Address,
    /// Bonded now: this is what `anchor_min_bond` is checked against.
    pub bonded: u128,
    /// On its way back to the operator, released at `release_epoch`. Still
    /// slashable until then, so an anchor cannot lie and walk away.
    pub unbonding: u128,
    pub release_epoch: u64,
    /// Proven to have equivocated: its reports no longer count and it is
    /// out of its cluster's quorum for good.
    pub retired: bool,
}

/// Most anchor proposals open at once.
pub const MAX_OPEN_PROPOSALS: usize = 16;

/// Longest anchor name accepted on chain.
pub const MAX_ANCHOR_NAME: usize = 64;

/// A change to the anchor set, decided by the validators (protocol v4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AnchorChange {
    Add(AnchorInfo),
    /// Remove the anchor with this key. Its bond goes back to its operator
    /// through the unbonding period.
    Remove(PublicKey),
}

/// An open proposal to change the anchor set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorProposal {
    pub change: AnchorChange,
    pub proposer: ValidatorId,
    /// The last epoch whose closing boundary can still pass it.
    pub expires_epoch: u64,
    /// Each validator's latest vote, `true` for yes.
    pub votes: BTreeMap<ValidatorId, bool>,
}

/// What became of a proposal at an epoch boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProposalOutcome {
    /// Passed and applied.
    Passed,
    /// Passed, but no longer applicable (the anchor was already added,
    /// removed or retired meanwhile).
    Moot,
    Expired,
}

/// Decode a map that older encodings end without: the bonds (added in
/// protocol v3) and the anchor proposals (v4). Stores written by older
/// releases hold the attestation state as the very last thing in a record
/// (the validator set's last field, and the metadata's), so running out of
/// bytes *before the map starts* means "none". Running out inside it is
/// damage, and stays an error.
fn map_or_none<'de, D, K, V>(d: D) -> Result<BTreeMap<K, V>, D::Error>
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
    /// Anchor bonds, by anchor id (protocol v3).
    #[serde(default, deserialize_with = "map_or_none")]
    bonds: BTreeMap<Address, AnchorBond>,
    /// Open anchor proposals, by the hash of the transaction that made them
    /// (protocol v4). Must stay the last field: see [`map_or_none`].
    #[serde(default, deserialize_with = "map_or_none")]
    proposals: BTreeMap<Hash, AnchorProposal>,
}

/// The attestation state in the shortest encoding that holds it: as before
/// anchor bonds (v3) while there are none, as before proposals (v4) while
/// none are open, else whole. The state commits to this, so blocks made
/// under older rules keep their `consensus_root`.
#[derive(Serialize)]
#[serde(untagged)]
pub(crate) enum CompatAttestationState<'a> {
    BeforeBonds {
        anchors: &'a BTreeMap<Address, AnchorInfo>,
        epoch: u64,
        reports: &'a BTreeMap<Address, Vec<Observation>>,
    },
    BeforeProposals {
        anchors: &'a BTreeMap<Address, AnchorInfo>,
        epoch: u64,
        reports: &'a BTreeMap<Address, Vec<Observation>>,
        bonds: &'a BTreeMap<Address, AnchorBond>,
    },
    Whole(&'a AttestationState),
}

impl AttestationState {
    pub(crate) fn compat(&self) -> CompatAttestationState<'_> {
        match (self.bonds.is_empty(), self.proposals.is_empty()) {
            (true, true) => CompatAttestationState::BeforeBonds {
                anchors: &self.anchors,
                epoch: self.epoch,
                reports: &self.reports,
            },
            (false, true) => CompatAttestationState::BeforeProposals {
                anchors: &self.anchors,
                epoch: self.epoch,
                reports: &self.reports,
                bonds: &self.bonds,
            },
            _ => CompatAttestationState::Whole(self),
        }
    }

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

    /// The cluster's anchors that still count: all but the retired.
    fn anchors_in(&self, cluster: ClusterId) -> Vec<Address> {
        self.anchors
            .iter()
            .filter(|(id, a)| a.cluster_id == cluster && !self.is_retired(id))
            .map(|(id, _)| *id)
            .collect()
    }

    /// Is `cluster` attested at all?
    pub fn is_attested(&self, cluster: ClusterId) -> bool {
        !self.anchors_in(cluster).is_empty()
    }

    /// The bond of the anchor with key `key`, if one was ever posted.
    pub fn bond(&self, key: &PublicKey) -> Option<&AnchorBond> {
        self.bonds.get(&Address::from_public_key(key))
    }

    /// Total bonded and unbonding across all anchors (part of the supply).
    pub fn total_bonded(&self) -> u128 {
        self.bonds.values().map(|b| b.bonded + b.unbonding).sum()
    }

    /// Anchors retired for equivocation.
    pub fn retired_count(&self) -> usize {
        self.bonds.values().filter(|b| b.retired).count()
    }

    fn is_retired(&self, id: &Address) -> bool {
        self.bonds.get(id).is_some_and(|b| b.retired)
    }

    fn registered(&self, key: &PublicKey) -> Result<Address, String> {
        let id = Address::from_public_key(key);
        if !self.anchors.contains_key(&id) {
            return Err("Not a registered anchor".to_string());
        }
        if self.is_retired(&id) {
            return Err("Anchor was retired for equivocation".to_string());
        }
        Ok(id)
    }

    /// Add `amount` to the bond of the anchor with key `key`, posted by
    /// `operator`. The first bond makes `operator` the anchor's operator
    /// (the caller has checked the anchor consented, see
    /// [`anchor_pop_message`]); later bonds must come from it.
    pub fn add_bond(
        &mut self,
        key: &PublicKey,
        operator: Address,
        amount: u128,
    ) -> Result<(), String> {
        let id = self.registered(key)?;
        if amount == 0 {
            return Err("A bond needs a value".to_string());
        }
        let bond = self.bonds.entry(id).or_insert_with(|| AnchorBond {
            operator,
            ..AnchorBond::default()
        });
        if bond.operator != operator {
            return Err("Only the anchor's operator may bond for it".to_string());
        }
        bond.bonded = bond
            .bonded
            .checked_add(amount)
            .ok_or_else(|| "Bond overflows".to_string())?;
        Ok(())
    }

    /// Start returning the anchor's whole bond to `operator`, at
    /// `release_epoch`. Its reports stop counting at once if the chain
    /// requires a bond.
    pub fn start_unbond(
        &mut self,
        key: &PublicKey,
        operator: Address,
        release_epoch: u64,
    ) -> Result<(), String> {
        let id = self.registered(key)?;
        let bond = self
            .bonds
            .get_mut(&id)
            .filter(|b| b.operator == operator)
            .ok_or_else(|| "Only the anchor's operator may unbond it".to_string())?;
        if bond.bonded == 0 {
            return Err("Anchor has nothing bonded".to_string());
        }
        bond.unbonding += std::mem::take(&mut bond.bonded);
        bond.release_epoch = release_epoch;
        Ok(())
    }

    /// Release the unbonding bonds due by `epoch`: the refund per operator.
    /// A fully released bond is forgotten, so the anchor can be bonded
    /// again, by any operator it consents to.
    pub(crate) fn release_bonds(&mut self, epoch: u64) -> Vec<(Address, u128)> {
        let mut refunds = Vec::new();
        for bond in self.bonds.values_mut() {
            if bond.unbonding > 0 && epoch >= bond.release_epoch {
                refunds.push((bond.operator, std::mem::take(&mut bond.unbonding)));
            }
        }
        self.bonds
            .retain(|_, b| b.retired || b.bonded > 0 || b.unbonding > 0);
        refunds
    }

    /// Punish the anchor that signed both `first` and `second` (checked
    /// with [`check_equivocation`]): burn its whole bond, unbonding part
    /// included, drop any report it made this epoch and retire it. Returns
    /// the amount burned.
    pub fn punish_equivocation(
        &mut self,
        first: &AnchorReport,
        second: &AnchorReport,
        chain_id: &str,
    ) -> Result<u128, String> {
        check_equivocation(first, second, chain_id)?;
        // A removed anchor stays slashable while its bond unbonds.
        let id = Address::from_public_key(&first.anchor);
        if self.is_retired(&id) {
            return Err("Anchor was retired for equivocation".to_string());
        }
        if !self.anchors.contains_key(&id) && !self.bonds.contains_key(&id) {
            return Err("Not a registered anchor".to_string());
        }
        let bond = self.bonds.entry(id).or_default();
        let burned = std::mem::take(&mut bond.bonded) + std::mem::take(&mut bond.unbonding);
        bond.retired = true;
        self.reports.remove(&id);
        Ok(burned)
    }

    /// Reports collected so far for the epoch in progress.
    pub fn report_count(&self) -> usize {
        self.reports.len()
    }

    /// Open anchor proposals, by id.
    pub fn proposals(&self) -> impl Iterator<Item = (&Hash, &AnchorProposal)> {
        self.proposals.iter()
    }

    fn check_change(&self, change: &AnchorChange, max_clusters: u8) -> Result<(), String> {
        match change {
            AnchorChange::Add(anchor) => {
                if anchor.name.is_empty() || anchor.name.len() > MAX_ANCHOR_NAME {
                    return Err(format!("Anchor name must be 1 to {MAX_ANCHOR_NAME} bytes"));
                }
                if anchor.cluster_id.0 >= max_clusters {
                    return Err(format!("Cluster {} does not exist", anchor.cluster_id.0));
                }
                let id = anchor.id();
                if self.is_retired(&id) {
                    return Err("That key was retired for equivocation".to_string());
                }
                if self.anchors.contains_key(&id) {
                    return Err("Anchor already registered".to_string());
                }
            }
            AnchorChange::Remove(key) => {
                self.registered(key)?;
            }
        }
        Ok(())
    }

    /// Open proposal `id` (the hash of the transaction making it) by
    /// `proposer`, during `epoch`, open for `voting_epochs`. The proposer
    /// votes yes.
    pub fn propose(
        &mut self,
        id: Hash,
        change: AnchorChange,
        proposer: ValidatorId,
        epoch: u64,
        voting_epochs: u64,
        max_clusters: u8,
    ) -> Result<(), String> {
        if self.proposals.len() >= MAX_OPEN_PROPOSALS {
            return Err(format!(
                "{MAX_OPEN_PROPOSALS} anchor proposals are open already"
            ));
        }
        self.check_change(&change, max_clusters)?;
        if self.proposals.values().any(|p| p.change == change) {
            return Err("The same change is already proposed".to_string());
        }
        if self.proposals.contains_key(&id) {
            return Err("Proposal already exists".to_string());
        }
        self.proposals.insert(
            id,
            AnchorProposal {
                change,
                proposer,
                expires_epoch: epoch.saturating_add(voting_epochs.max(1) - 1),
                votes: BTreeMap::from([(proposer, true)]),
            },
        );
        Ok(())
    }

    /// Record `validator`'s vote on proposal `id` during `epoch`; a later
    /// vote replaces an earlier one.
    pub fn vote(
        &mut self,
        id: &Hash,
        validator: ValidatorId,
        approve: bool,
        epoch: u64,
    ) -> Result<(), String> {
        let proposal = self
            .proposals
            .get_mut(id)
            .ok_or_else(|| "No such open proposal".to_string())?;
        if epoch > proposal.expires_epoch {
            return Err("Voting on that proposal has closed".to_string());
        }
        proposal.votes.insert(validator, approve);
        Ok(())
    }

    /// The yes and no stake behind `proposal`, among `stakes` (the
    /// eligible validators).
    pub fn tally(proposal: &AnchorProposal, stakes: &BTreeMap<ValidatorId, u128>) -> (u128, u128) {
        let mut yes = 0u128;
        let mut no = 0u128;
        for (validator, approve) in &proposal.votes {
            if let Some(stake) = stakes.get(validator) {
                if *approve {
                    yes += stake;
                } else {
                    no += stake;
                }
            }
        }
        (yes, no)
    }

    /// At the end of `epoch`: apply every proposal that more than two
    /// thirds of `stakes` (the eligible validators' stake) approve, and drop
    /// those whose voting has closed. A removed anchor's bond is released
    /// at `release_epoch`.
    pub(crate) fn close_proposals(
        &mut self,
        epoch: u64,
        stakes: &BTreeMap<ValidatorId, u128>,
        release_epoch: u64,
    ) -> Vec<(Hash, ProposalOutcome)> {
        let total: u128 = stakes.values().sum();
        let mut outcomes = Vec::new();
        let ids: Vec<Hash> = self.proposals.keys().copied().collect();
        for id in ids {
            let proposal = &self.proposals[&id];
            let (yes, _) = Self::tally(proposal, stakes);
            let outcome = if total > 0 && yes.saturating_mul(3) > total.saturating_mul(2) {
                let change = proposal.change.clone();
                if self.apply_change(change, release_epoch) {
                    ProposalOutcome::Passed
                } else {
                    ProposalOutcome::Moot
                }
            } else if epoch >= proposal.expires_epoch {
                ProposalOutcome::Expired
            } else {
                continue;
            };
            self.proposals.remove(&id);
            outcomes.push((id, outcome));
        }
        outcomes
    }

    fn apply_change(&mut self, change: AnchorChange, release_epoch: u64) -> bool {
        match change {
            AnchorChange::Add(anchor) => {
                let id = anchor.id();
                if self.anchors.contains_key(&id) || self.is_retired(&id) {
                    return false;
                }
                self.anchors.insert(id, anchor);
                true
            }
            AnchorChange::Remove(key) => {
                let id = Address::from_public_key(&key);
                if self.anchors.remove(&id).is_none() {
                    return false;
                }
                self.reports.remove(&id);
                if let Some(bond) = self.bonds.get_mut(&id) {
                    if bond.bonded > 0 {
                        bond.unbonding += std::mem::take(&mut bond.bonded);
                        bond.release_epoch = release_epoch;
                    }
                }
                self.bonds
                    .retain(|_, b| b.retired || b.bonded > 0 || b.unbonding > 0);
                true
            }
        }
    }

    /// Accept `report` during `epoch`. One report per anchor per epoch,
    /// from an anchor with at least `min_bond` bonded.
    pub fn submit(
        &mut self,
        report: &AnchorReport,
        chain_id: &str,
        epoch: u64,
        min_bond: u128,
    ) -> Result<(), String> {
        let anchor = self
            .anchor(&report.anchor)
            .ok_or_else(|| "Report is not from a registered anchor".to_string())?;
        let id = anchor.id();
        if self.is_retired(&id) {
            return Err("Anchor was retired for equivocation".to_string());
        }
        let bonded = self.bonds.get(&id).map_or(0, |b| b.bonded);
        if bonded < min_bond {
            return Err(format!(
                "Anchor has {bonded} bonded; reports need at least {min_bond}"
            ));
        }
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
        s.submit(&r, CHAIN, epoch, 0).unwrap();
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
        assert!(s.submit(&good, CHAIN, 4, 0).unwrap_err().contains("epoch"));
        let stranger = AnchorReport::sign(&key(7), CHAIN, 3, vec![]);
        assert!(s
            .submit(&stranger, CHAIN, 3, 0)
            .unwrap_err()
            .contains("anchor"));
        let mut forged = good.clone();
        forged.observations[0].median_rtt_us = 1;
        assert!(s
            .submit(&forged, CHAIN, 3, 0)
            .unwrap_err()
            .contains("signature"));
        let twice = AnchorReport::sign(
            &key(2),
            CHAIN,
            3,
            vec![obs(vid(50), 10, 0), obs(vid(50), 11, 0)],
        );
        assert!(s.submit(&twice, CHAIN, 3, 0).unwrap_err().contains("twice"));
        s.submit(&good, CHAIN, 3, 0).unwrap();
        assert!(s
            .submit(&good, CHAIN, 3, 0)
            .unwrap_err()
            .contains("already"));
        assert_eq!(s.report_count(), 1);
    }

    fn operator(seed: u8) -> Address {
        Address::from_public_key(&key(seed).public_key())
    }

    #[test]
    fn bonds_follow_their_operator_and_come_back_after_unbonding() {
        let mut s = state();
        let anchor = key(1).public_key();
        assert!(s
            .add_bond(&key(7).public_key(), operator(40), 5)
            .unwrap_err()
            .contains("registered"));
        assert!(s.add_bond(&anchor, operator(40), 0).is_err());
        s.add_bond(&anchor, operator(40), 100).unwrap();
        s.add_bond(&anchor, operator(40), 50).unwrap();
        assert!(s
            .add_bond(&anchor, operator(41), 1)
            .unwrap_err()
            .contains("operator"));
        assert_eq!(s.bond(&anchor).unwrap().bonded, 150);
        assert_eq!(s.total_bonded(), 150);

        assert!(s.start_unbond(&anchor, operator(41), 9).is_err());
        s.start_unbond(&anchor, operator(40), 9).unwrap();
        assert!(s.start_unbond(&anchor, operator(40), 9).is_err());
        let bond = s.bond(&anchor).unwrap();
        assert_eq!(
            (bond.bonded, bond.unbonding, bond.release_epoch),
            (0, 150, 9)
        );
        // Unbonding is still part of the supply.
        assert_eq!(s.total_bonded(), 150);

        assert!(s.release_bonds(8).is_empty());
        assert_eq!(s.release_bonds(9), vec![(operator(40), 150)]);
        // Fully released: forgotten, so another operator may bond.
        assert!(s.bond(&anchor).is_none());
        s.add_bond(&anchor, operator(41), 1).unwrap();
    }

    #[test]
    fn reports_need_the_minimum_bond() {
        let mut s = state();
        let r = AnchorReport::sign(&key(1), CHAIN, 3, vec![obs(vid(50), 10, 0)]);
        assert!(s.submit(&r, CHAIN, 3, 10).unwrap_err().contains("bonded"));
        s.add_bond(&key(1).public_key(), operator(40), 9).unwrap();
        assert!(s.submit(&r, CHAIN, 3, 10).is_err());
        s.add_bond(&key(1).public_key(), operator(40), 1).unwrap();
        s.submit(&r, CHAIN, 3, 10).unwrap();
    }

    #[test]
    fn equivocation_needs_two_different_reports_signed_by_one_anchor() {
        let a = AnchorReport::sign(&key(1), CHAIN, 3, vec![obs(vid(50), 10, 0)]);
        let b = AnchorReport::sign(&key(1), CHAIN, 3, vec![obs(vid(50), 200, 0)]);
        check_equivocation(&a, &b, CHAIN).unwrap();
        assert!(check_equivocation(&a, &a.clone(), CHAIN)
            .unwrap_err()
            .contains("same"));
        let other_epoch = AnchorReport::sign(&key(1), CHAIN, 4, vec![obs(vid(50), 200, 0)]);
        assert!(check_equivocation(&a, &other_epoch, CHAIN)
            .unwrap_err()
            .contains("epoch"));
        let other_anchor = AnchorReport::sign(&key(2), CHAIN, 3, vec![obs(vid(50), 200, 0)]);
        assert!(check_equivocation(&a, &other_anchor, CHAIN)
            .unwrap_err()
            .contains("anchors"));
        // A forged second report proves nothing about the anchor.
        let mut forged = b.clone();
        forged.observations[0].median_rtt_us = 1;
        assert!(check_equivocation(&a, &forged, CHAIN)
            .unwrap_err()
            .contains("signature"));
        // Signed for another chain: not this chain's business.
        let elsewhere = AnchorReport::sign(&key(1), "other", 3, vec![obs(vid(50), 200, 0)]);
        assert!(check_equivocation(&a, &elsewhere, CHAIN).is_err());
    }

    #[test]
    fn an_equivocating_anchor_loses_its_bond_and_its_say() {
        let mut s = state();
        let liar = key(3).public_key();
        s.add_bond(&liar, operator(40), 100).unwrap();
        s.start_unbond(&liar, operator(40), 20).unwrap();
        s.add_bond(&liar, operator(40), 30).unwrap();

        let v = vid(50);
        report(&mut s, 1, 1, vec![obs(v, 10, 0)]);
        report(&mut s, 2, 1, vec![obs(v, 200, 0)]);
        report(&mut s, 3, 1, vec![obs(v, 10, 0)]);
        assert!(matches!(
            s.verdict(v, ClusterId::AFRICA, 1, &rules()),
            Verdict::Pass { .. }
        ));

        let first = AnchorReport::sign(&key(3), CHAIN, 1, vec![obs(v, 10, 0)]);
        let second = AnchorReport::sign(&key(3), CHAIN, 1, vec![obs(v, 200, 0)]);
        // Bonded and unbonding alike are burned.
        assert_eq!(s.punish_equivocation(&first, &second, CHAIN).unwrap(), 130);
        assert_eq!(s.total_bonded(), 0);
        assert_eq!(s.retired_count(), 1);
        assert!(s.bond(&liar).unwrap().retired);
        // Its report is gone and it is out of the quorum: the two anchors
        // left disagree, so the claim no longer passes.
        assert_eq!(s.report_count(), 2);
        assert_eq!(s.verdict(v, ClusterId::AFRICA, 1, &rules()), Verdict::Fail);
        // Punished once; no more reports, no more bonds, nothing released.
        assert!(s
            .punish_equivocation(&first, &second, CHAIN)
            .unwrap_err()
            .contains("retired"));
        assert!(s
            .submit(&first, CHAIN, 1, 0)
            .unwrap_err()
            .contains("retired"));
        assert!(s.add_bond(&liar, operator(40), 1).is_err());
        assert!(s.release_bonds(99).is_empty());
        assert!(s.bond(&liar).is_some());

        // A cluster whose every anchor is retired is no longer attested.
        for seed in [1, 2] {
            let a = AnchorReport::sign(&key(seed), CHAIN, 1, vec![]);
            let b = AnchorReport::sign(&key(seed), CHAIN, 1, vec![obs(v, 1, 0)]);
            s.punish_equivocation(&a, &b, CHAIN).unwrap();
        }
        assert!(!s.is_attested(ClusterId::AFRICA));
        assert!(s.is_attested(ClusterId::EUROPE));
    }

    #[test]
    fn state_without_bonds_encodes_as_before_and_old_encodings_still_decode() {
        let mut s = state();
        report(&mut s, 1, 2, vec![obs(vid(50), 10, 0)]);
        let legacy = bincode::serialize(&s.compat()).unwrap();
        // What a release from before staked anchors wrote, read back.
        let decoded: AttestationState = bincode::deserialize(&legacy).unwrap();
        assert_eq!(decoded, s);
        // Also when it ends a larger record.
        let wrapped = bincode::serialize(&(7u64, s.compat())).unwrap();
        let (n, decoded): (u64, AttestationState) = bincode::deserialize(&wrapped).unwrap();
        assert_eq!((n, decoded), (7, s.clone()));

        // With a bond, the new encoding roundtrips and differs.
        s.add_bond(&key(1).public_key(), operator(40), 5).unwrap();
        let bytes = bincode::serialize(&s).unwrap();
        assert_ne!(bytes, legacy);
        // The v3 layout (bonds, no proposals) is a prefix of the whole one.
        let v3 = bincode::serialize(&s.compat()).unwrap();
        assert_eq!(&bytes[..v3.len()], &v3[..]);
        assert_eq!(bincode::deserialize::<AttestationState>(&v3).unwrap(), s);
        assert_eq!(bincode::deserialize::<AttestationState>(&bytes).unwrap(), s);
        // A damaged bond map is an error, never "no bonds" (the last 8 bytes
        // are the empty proposal map's length).
        assert!(bincode::deserialize::<AttestationState>(&bytes[..bytes.len() - 11]).is_err());
    }

    fn stakes(entries: &[(u8, u128)]) -> BTreeMap<ValidatorId, u128> {
        entries
            .iter()
            .map(|(seed, stake)| (vid(*seed), *stake))
            .collect()
    }

    fn add(seed: u8, cluster: ClusterId) -> AnchorChange {
        AnchorChange::Add(AnchorInfo {
            public_key: key(seed).public_key(),
            cluster_id: cluster,
            name: format!("new-{seed}"),
        })
    }

    #[test]
    fn a_proposal_passes_with_more_than_two_thirds_of_the_stake() {
        let mut s = state();
        let voters = stakes(&[(50, 10), (51, 10), (52, 10)]);
        let id = Hash::compute(b"proposal");
        s.propose(id, add(20, ClusterId::AFRICA), vid(50), 4, 3, 8)
            .unwrap();
        s.vote(&id, vid(51), true, 4).unwrap();
        // Exactly two thirds is not enough.
        assert!(s.close_proposals(4, &voters, 99).is_empty());
        assert!(!s.is_attested(ClusterId::ASIA));
        // A vote from outside the eligible set counts for nothing.
        s.vote(&id, vid(60), true, 5).unwrap();
        assert!(s.close_proposals(5, &voters, 99).is_empty());
        s.vote(&id, vid(52), true, 6).unwrap();
        assert_eq!(
            s.close_proposals(6, &voters, 99),
            vec![(id, ProposalOutcome::Passed)]
        );
        assert!(s.anchor(&key(20).public_key()).is_some());
        assert_eq!(s.proposals().count(), 0);
    }

    #[test]
    fn a_proposal_expires_and_votes_can_change() {
        let mut s = state();
        let voters = stakes(&[(50, 10), (51, 10), (52, 10)]);
        let id = Hash::compute(b"proposal");
        s.propose(id, add(20, ClusterId::ASIA), vid(50), 4, 2, 8)
            .unwrap();
        s.vote(&id, vid(51), true, 4).unwrap();
        s.vote(&id, vid(52), true, 4).unwrap();
        s.vote(&id, vid(52), false, 5).unwrap();
        let (yes, no) = AttestationState::tally(&s.proposals[&id], &voters);
        assert_eq!((yes, no), (20, 10));
        assert!(s.close_proposals(4, &voters, 99).is_empty());
        // Open through epoch 5 (two epochs), then gone.
        assert_eq!(
            s.close_proposals(5, &voters, 99),
            vec![(id, ProposalOutcome::Expired)]
        );
        assert!(s.vote(&id, vid(52), true, 6).is_err());
        assert!(s.anchor(&key(20).public_key()).is_none());
    }

    #[test]
    fn proposals_are_checked_and_bounded() {
        let mut s = state();
        let p = |n: u8| Hash::compute(&[n]);
        // Already an anchor; no such anchor; bad cluster; bad name.
        assert!(s
            .propose(p(1), add(1, ClusterId::AFRICA), vid(50), 0, 3, 8)
            .is_err());
        assert!(s
            .propose(
                p(1),
                AnchorChange::Remove(key(20).public_key()),
                vid(50),
                0,
                3,
                8
            )
            .is_err());
        assert!(s
            .propose(p(1), add(20, ClusterId(9)), vid(50), 0, 3, 8)
            .is_err());
        let long = AnchorChange::Add(AnchorInfo {
            public_key: key(20).public_key(),
            cluster_id: ClusterId::AFRICA,
            name: "x".repeat(MAX_ANCHOR_NAME + 1),
        });
        assert!(s.propose(p(1), long, vid(50), 0, 3, 8).is_err());
        // The same change twice.
        s.propose(p(1), add(20, ClusterId::AFRICA), vid(50), 0, 3, 8)
            .unwrap();
        assert!(s
            .propose(p(2), add(20, ClusterId::AFRICA), vid(51), 0, 3, 8)
            .unwrap_err()
            .contains("already proposed"));
        for n in 2..MAX_OPEN_PROPOSALS as u8 + 1 {
            s.propose(p(n), add(20 + n, ClusterId::AFRICA), vid(50), 0, 3, 8)
                .unwrap();
        }
        assert!(s
            .propose(p(99), add(99, ClusterId::AFRICA), vid(50), 0, 3, 8)
            .unwrap_err()
            .contains("open already"));
        // A key retired for equivocation never comes back.
        let mut s = state();
        let a = AnchorReport::sign(&key(3), CHAIN, 1, vec![]);
        let b = AnchorReport::sign(&key(3), CHAIN, 1, vec![obs(vid(50), 1, 0)]);
        s.punish_equivocation(&a, &b, CHAIN).unwrap();
        let back = AnchorChange::Add(AnchorInfo {
            public_key: key(3).public_key(),
            cluster_id: ClusterId::AFRICA,
            name: "again".into(),
        });
        assert!(s
            .propose(p(1), back, vid(50), 0, 3, 8)
            .unwrap_err()
            .contains("retired"));
    }

    #[test]
    fn a_removed_anchor_leaves_the_quorum_and_its_bond_unbonds_still_slashable() {
        let mut s = state();
        let voters = stakes(&[(50, 10)]);
        let gone = key(3).public_key();
        s.add_bond(&gone, operator(40), 100).unwrap();
        report(&mut s, 3, 1, vec![obs(vid(50), 10, 0)]);
        let id = Hash::compute(b"remove");
        s.propose(id, AnchorChange::Remove(gone), vid(50), 1, 3, 8)
            .unwrap();
        assert_eq!(
            s.close_proposals(1, &voters, 30),
            vec![(id, ProposalOutcome::Passed)]
        );
        assert!(s.anchor(&gone).is_none());
        assert_eq!(s.report_count(), 0);
        assert_eq!(s.anchors_in(ClusterId::AFRICA).len(), 2);
        let bond = s.bond(&gone).unwrap();
        assert_eq!(
            (bond.bonded, bond.unbonding, bond.release_epoch),
            (0, 100, 30)
        );
        // Lies told before removal still cost the bond.
        let a = AnchorReport::sign(&key(3), CHAIN, 1, vec![]);
        let b = AnchorReport::sign(&key(3), CHAIN, 1, vec![obs(vid(50), 1, 0)]);
        assert_eq!(s.punish_equivocation(&a, &b, CHAIN).unwrap(), 100);

        // Moot: passed after the anchor was already removed some other way.
        let mut s = state();
        let first = Hash::compute(b"one");
        s.propose(
            first,
            AnchorChange::Remove(key(2).public_key()),
            vid(50),
            1,
            3,
            8,
        )
        .unwrap();
        s.apply_change(AnchorChange::Remove(key(2).public_key()), 9);
        assert_eq!(
            s.close_proposals(1, &voters, 9),
            vec![(first, ProposalOutcome::Moot)]
        );
    }

    #[test]
    fn asn_cap_allows_at_least_one() {
        assert_eq!(asn_cap(4, 3_334), 1);
        assert_eq!(asn_cap(9, 3_334), 3);
        assert_eq!(asn_cap(1, 3_334), 1);
        assert_eq!(asn_cap(4, 10_000), 4);
    }
}
