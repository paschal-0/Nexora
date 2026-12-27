//! Activity scoring engine for PoRA consensus.
//!
//! Lifecycle, per epoch `E`:
//! 1. Every successful transaction in a finalized block is recorded into the
//!    epoch accumulator ([`ActivityScorer::record_tx`]).
//! 2. When the chain crosses into epoch `E + 1`, the accumulator is closed into
//!    one [`ClusterScore`] per active cluster ([`ActivityScorer::advance_to_epoch`]).
//! 3. Those scores are in effect for every slot of epoch `E + 1`, and every
//!    block in that epoch commits to them in its `ActivityProof`.
//!
//! Scores are therefore a pure function of chain data. Every node recomputes
//! them; nobody self-reports.

use crate::config::ChainConfig;
use crate::crypto::{Address, Hash};
use crate::state::WorldState;
use crate::types::activity::ClusterScore;
use crate::types::cluster::ClusterId;
use crate::types::transaction::SignedTransaction;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Raw activity counters for one cluster during one epoch.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochActivity {
    pub tx_count: u64,
    pub tx_value: u128,
    pub signers: BTreeSet<Address>,
    pub contract_calls: u64,
    pub cross_cluster_tx: u64,
}

/// Computes activity scores for regional clusters based on transaction data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivityScorer {
    /// Not stored: whoever loads a scorer gives it the chain's config
    /// ([`Self::set_config`]), so adding a config field never makes stored
    /// scorers or snapshots unreadable.
    #[serde(skip)]
    config: ChainConfig,

    /// Raw scores of the last `history_window` closed epochs, per cluster.
    history: BTreeMap<ClusterId, VecDeque<u64>>,

    history_window: usize,

    /// Epoch currently accumulating activity.
    current_epoch: u64,

    /// Activity recorded so far in `current_epoch`.
    accumulator: BTreeMap<ClusterId, EpochActivity>,

    /// Scores in effect for `current_epoch`, computed from the previous epoch.
    scores: Vec<ClusterScore>,

    /// Merkle root of the scores that were in effect for the epoch before
    /// `current_epoch`, by that epoch (at most one entry; from protocol
    /// v5). Kept so a false activity proof signed late in an epoch is still
    /// provable after the epoch ends. Must stay the last field: see
    /// [`crate::encoding::map_or_none`].
    #[serde(default, deserialize_with = "crate::encoding::map_or_none")]
    previous_roots: BTreeMap<u64, Hash>,
}

impl ActivityScorer {
    /// Normalized scores are capped at 3.0x. Without a cap a cluster can go
    /// quiet to depress its own moving average and then burst to an unbounded
    /// weight.
    pub const MAX_NORMALIZED_BPS: u64 = 30_000;

    /// Total selection weight handed out by [`Self::selection_weights`].
    pub const WEIGHT_SCALE: u64 = 1_000_000_000;

    /// Hash of the scorer's state, as committed to by
    /// `BlockHeader::consensus_root`. The config is left out: every node has
    /// it from the genesis file.
    ///
    /// The previous epoch's root joins only once there is one (protocol
    /// v5), so blocks made before keep their `consensus_root`.
    pub fn commitment(&self) -> Hash {
        let state = (
            &self.history,
            self.history_window,
            self.current_epoch,
            &self.accumulator,
            &self.scores,
        );
        let bytes = if self.previous_roots.is_empty() {
            bincode::serialize(&state)
        } else {
            bincode::serialize(&(state, &self.previous_roots))
        };
        Hash::compute(&bytes.expect("scorer serializes"))
    }

    /// The Merkle root of the scores in effect for `epoch`, if the scorer
    /// still knows it: the current epoch always, the one before from
    /// protocol v5.
    pub fn scores_root(&self, epoch: u64) -> Option<Hash> {
        if epoch == self.current_epoch {
            return Some(Self::root_of(&self.scores));
        }
        self.previous_roots.get(&epoch).copied()
    }

    fn root_of(scores: &[ClusterScore]) -> Hash {
        crate::types::activity::ActivityProof::new(0, scores.to_vec(), Hash::ZERO).score_merkle_root
    }

    /// Set the config: after loading a scorer from storage or a snapshot.
    pub fn set_config(&mut self, config: ChainConfig) {
        self.config = config;
    }

    /// Create a scorer at genesis. Every active cluster starts with a zero
    /// score, so the first epoch's slots are split equally.
    pub fn new(config: ChainConfig, active_clusters: &[ClusterId]) -> Self {
        let scores = active_clusters
            .iter()
            .map(|&cluster_id| Self::score_from(cluster_id, &EpochActivity::default(), 0, 0))
            .collect();
        ActivityScorer {
            config,
            history: BTreeMap::new(),
            history_window: 10,
            current_epoch: 0,
            accumulator: BTreeMap::new(),
            scores,
            previous_roots: BTreeMap::new(),
        }
    }

    pub fn current_epoch(&self) -> u64 {
        self.current_epoch
    }

    /// Scores in effect for the current epoch.
    pub fn scores(&self) -> &[ClusterScore] {
        &self.scores
    }

    /// Activity accumulated so far in the current epoch.
    pub fn accumulator(&self) -> &BTreeMap<ClusterId, EpochActivity> {
        &self.accumulator
    }

    /// Record one successfully executed transaction.
    ///
    /// `recipient_home` is the recipient's home cluster as it stood *before*
    /// the transaction executed.
    pub fn record_tx(&mut self, tx: &SignedTransaction, recipient_home: Option<ClusterId>) {
        let activity = self.accumulator.entry(tx.cluster_id).or_default();
        activity.tx_count += 1;
        // Sending value to yourself proves nothing; it must not inflate value.
        if tx.to != Some(tx.from) {
            activity.tx_value = activity.tx_value.saturating_add(tx.value);
        }
        activity.signers.insert(tx.from);
        if !tx.data.is_empty() {
            activity.contract_calls += 1;
        }
        // Cross-cluster only when the recipient has an established home in
        // another cluster. Fresh addresses have no home and never count, so
        // spraying transfers at new addresses earns nothing.
        if matches!(recipient_home, Some(home) if home != tx.cluster_id) {
            activity.cross_cluster_tx += 1;
        }
    }

    /// Close epochs until `epoch` is current.
    ///
    /// `state` is the world state at the end of the epoch being closed; it
    /// decides which signers hold the minimum balance. Skipped epochs close as
    /// zero activity, and at most `history_window + 1` of them are processed,
    /// since after that the history is all zeros anyway.
    ///
    /// With `keep_previous` (protocol v5) the scorer remembers the root of
    /// the scores in effect for `epoch - 1` ([`Self::scores_root`]).
    pub fn advance_to_epoch(
        &mut self,
        epoch: u64,
        active_clusters: &[ClusterId],
        state: &WorldState,
        keep_previous: bool,
    ) {
        if epoch <= self.current_epoch {
            return;
        }
        let steps = (epoch - self.current_epoch).min(self.history_window as u64 + 1);
        let mut last = Hash::ZERO;
        for _ in 0..steps {
            last = Self::root_of(&self.scores);
            self.close_epoch(active_clusters, state);
        }
        // With epochs skipped, the scores before the last close stand in
        // for those of `epoch - 1`; every node computes the same.
        self.previous_roots.clear();
        if keep_previous {
            self.previous_roots.insert(epoch - 1, last);
        }
        self.current_epoch = epoch;
    }

    fn close_epoch(&mut self, active_clusters: &[ClusterId], state: &WorldState) {
        let accumulator = std::mem::take(&mut self.accumulator);
        let empty = EpochActivity::default();
        let mut active: Vec<ClusterId> = active_clusters.to_vec();
        active.sort();
        active.dedup();

        let mut scores = Vec::with_capacity(active.len());
        for cluster_id in active {
            let activity = accumulator.get(&cluster_id).unwrap_or(&empty);

            // UniqueSigners counts only addresses still holding the minimum
            // balance at epoch end, so N Sybil signers need N × the minimum
            // locked at the same moment. (A true signer bond is P5.)
            let unique_signers = activity
                .signers
                .iter()
                .filter(|addr| state.balance_of(addr) >= self.config.min_signer_balance)
                .count() as u64;

            let raw_score = ClusterScore::compute_raw_score(
                activity.tx_count,
                activity.tx_value,
                unique_signers,
                activity.contract_calls,
                activity.cross_cluster_tx,
            );
            let normalized_score = self.normalize_score(cluster_id, raw_score);
            scores.push(Self::score_from(
                cluster_id,
                activity,
                unique_signers,
                normalized_score,
            ));

            let history = self.history.entry(cluster_id).or_default();
            history.push_back(raw_score);
            if history.len() > self.history_window {
                history.pop_front();
            }
        }

        self.scores = scores;
    }

    fn score_from(
        cluster_id: ClusterId,
        activity: &EpochActivity,
        unique_signers: u64,
        normalized_score: u64,
    ) -> ClusterScore {
        ClusterScore {
            cluster_id,
            tx_count: activity.tx_count,
            tx_value: activity.tx_value,
            unique_signers,
            contract_calls: activity.contract_calls,
            cross_cluster_tx: activity.cross_cluster_tx,
            raw_score: ClusterScore::compute_raw_score(
                activity.tx_count,
                activity.tx_value,
                unique_signers,
                activity.contract_calls,
                activity.cross_cluster_tx,
            ),
            normalized_score,
        }
    }

    /// Normalize a raw score against the cluster's own moving average.
    ///
    /// Basis points: 10_000 = at its average, 12_000 = 1.2x. A zero score is
    /// zero regardless of history. Previously a permanently idle cluster
    /// (average 0) was reported as 1.0x, indistinguishable from a busy one.
    fn normalize_score(&self, cluster_id: ClusterId, raw_score: u64) -> u64 {
        if raw_score == 0 {
            return 0;
        }
        let avg = match self.history.get(&cluster_id) {
            Some(h) if !h.is_empty() => h.iter().sum::<u64>() / h.len() as u64,
            _ => 0,
        };
        if avg == 0 {
            return Self::MAX_NORMALIZED_BPS;
        }
        let normalized = (raw_score as u128 * 10_000) / avg as u128;
        normalized.min(Self::MAX_NORMALIZED_BPS as u128) as u64
    }

    /// Convert cluster scores into selection weights that guarantee the floor.
    ///
    /// Each of `n` clusters first receives `floor` of the total weight
    /// (`cluster_min_floor_bps`, 5% by default). The remaining `1 - n·floor`
    /// is split in proportion to normalized scores. So a zero-activity cluster
    /// wins exactly `floor` of slots.
    ///
    /// The old rule, `max(normalized, floor)`, compared a 500 bps floor with
    /// scores near 10_000: with three average clusters an idle one got
    /// 500 / 30_500 ≈ 1.6%, not 5%.
    ///
    /// If `n·floor` is 100% or more, every cluster gets an equal share.
    pub fn selection_weights(&self, scores: &[ClusterScore]) -> Vec<(ClusterId, u64)> {
        let mut scores: Vec<&ClusterScore> = scores.iter().collect();
        scores.sort_by_key(|s| s.cluster_id);
        let n = scores.len() as u64;
        if n == 0 {
            return Vec::new();
        }

        let floor_bps = self.config.cluster_min_floor_bps;
        let total_norm: u128 = scores.iter().map(|s| s.normalized_score as u128).sum();
        let equal_split = floor_bps.saturating_mul(n) >= 10_000 || total_norm == 0;
        if equal_split {
            let share = Self::WEIGHT_SCALE / n;
            return scores.iter().map(|s| (s.cluster_id, share)).collect();
        }

        let base = Self::WEIGHT_SCALE * floor_bps / 10_000;
        let remaining = (Self::WEIGHT_SCALE - base * n) as u128;
        scores
            .iter()
            .map(|s| {
                let extra = remaining * s.normalized_score as u128 / total_norm;
                (s.cluster_id, base + extra as u64)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::PrivateKey;
    use crate::types::account::Account;
    use crate::types::transaction::TransactionBuilder;

    fn addr() -> Address {
        Address::from_public_key(&PrivateKey::generate().public_key())
    }

    fn score(cluster_id: ClusterId, normalized_score: u64) -> ClusterScore {
        ClusterScore {
            cluster_id,
            tx_count: 0,
            tx_value: 0,
            unique_signers: 0,
            contract_calls: 0,
            cross_cluster_tx: 0,
            raw_score: 0,
            normalized_score,
        }
    }

    fn share_bps(weights: &[(ClusterId, u64)], cluster: ClusterId) -> u64 {
        let total: u64 = weights.iter().map(|(_, w)| w).sum();
        let w = weights.iter().find(|(id, _)| *id == cluster).unwrap().1;
        w * 10_000 / total
    }

    /// Record `count` signed transactions from one sender, and fund the
    /// sender in `state` so it qualifies as a unique signer.
    fn record(
        scorer: &mut ActivityScorer,
        state: &mut WorldState,
        cluster: ClusterId,
        count: usize,
    ) {
        let sk = PrivateKey::generate();
        let sender = Address::from_public_key(&sk.public_key());
        state.set_account(sender, Account::new(Account::nxr_to_base(1_000)));
        let recipient = addr();
        for i in 0..count {
            let tx = TransactionBuilder::new(i as u64, cluster)
                .to(recipient)
                .value(Account::nxr_to_base(1))
                .sign(&sk);
            scorer.record_tx(&tx, None);
        }
    }

    #[test]
    fn test_zero_activity_cluster_gets_exactly_the_floor() {
        let scorer = ActivityScorer::new(ChainConfig::dev(), &[]);
        let weights = scorer.selection_weights(&[
            score(ClusterId::AFRICA, 0),
            score(ClusterId::EUROPE, 10_000),
            score(ClusterId::ASIA, 10_000),
            score(ClusterId::AMERICAS, 10_000),
        ]);
        assert_eq!(share_bps(&weights, ClusterId::AFRICA), 500);
        // The rest split 95% equally.
        assert_eq!(share_bps(&weights, ClusterId::EUROPE), 3_166);
    }

    #[test]
    fn test_floor_holds_against_dominant_cluster() {
        let scorer = ActivityScorer::new(ChainConfig::dev(), &[]);
        let weights = scorer.selection_weights(&[
            score(ClusterId::AFRICA, 1),
            score(ClusterId::EUROPE, ActivityScorer::MAX_NORMALIZED_BPS),
        ]);
        assert!(share_bps(&weights, ClusterId::AFRICA) >= 500);
    }

    #[test]
    fn test_all_zero_scores_split_equally() {
        let scorer = ActivityScorer::new(ChainConfig::dev(), &[]);
        let weights =
            scorer.selection_weights(&[score(ClusterId::AFRICA, 0), score(ClusterId::EUROPE, 0)]);
        assert_eq!(weights[0].1, weights[1].1);
    }

    #[test]
    fn test_scores_change_only_at_epoch_boundary() {
        let clusters = ClusterId::default_clusters();
        let mut scorer = ActivityScorer::new(ChainConfig::dev(), &clusters);
        let mut state = WorldState::new();

        record(&mut scorer, &mut state, ClusterId::EUROPE, 20);
        record(&mut scorer, &mut state, ClusterId::AFRICA, 10);
        assert!(
            scorer.scores().iter().all(|s| s.raw_score == 0),
            "activity must not affect scores mid-epoch"
        );

        scorer.advance_to_epoch(1, &clusters, &state, false);
        let get = |c| scorer.scores().iter().find(|s| s.cluster_id == c).unwrap();
        assert_eq!(get(ClusterId::EUROPE).tx_count, 20);
        assert_eq!(get(ClusterId::AFRICA).tx_count, 10);
        assert!(get(ClusterId::EUROPE).raw_score > get(ClusterId::AFRICA).raw_score);
        assert_eq!(get(ClusterId::ASIA).normalized_score, 0);
        assert!(scorer.accumulator().is_empty());
    }

    #[test]
    fn test_idle_cluster_normalizes_to_zero() {
        let clusters = vec![ClusterId::AFRICA];
        let mut scorer = ActivityScorer::new(ChainConfig::dev(), &clusters);
        let state = WorldState::new();
        for epoch in 1..=5 {
            scorer.advance_to_epoch(epoch, &clusters, &state, false);
        }
        assert_eq!(scorer.scores()[0].normalized_score, 0);
    }

    #[test]
    fn test_normalized_score_is_capped() {
        let clusters = vec![ClusterId::AFRICA];
        let mut scorer = ActivityScorer::new(ChainConfig::dev(), &clusters);
        let mut state = WorldState::new();
        record(&mut scorer, &mut state, ClusterId::AFRICA, 4);
        scorer.advance_to_epoch(1, &clusters, &state, false);
        record(&mut scorer, &mut state, ClusterId::AFRICA, 400);
        scorer.advance_to_epoch(2, &clusters, &state, false);
        assert_eq!(
            scorer.scores()[0].normalized_score,
            ActivityScorer::MAX_NORMALIZED_BPS
        );
    }

    #[test]
    fn test_unique_signers_require_min_balance() {
        let clusters = vec![ClusterId::AFRICA];
        let config = ChainConfig::dev();
        let mut scorer = ActivityScorer::new(config.clone(), &clusters);
        let mut state = WorldState::new();

        let funded = PrivateKey::generate();
        let funded_addr = Address::from_public_key(&funded.public_key());
        state.set_account(funded_addr, Account::new(config.min_signer_balance));
        let sybils: Vec<PrivateKey> = (0..5).map(|_| PrivateKey::generate()).collect();

        for key in std::iter::once(&funded).chain(sybils.iter()) {
            let tx = TransactionBuilder::new(0, ClusterId::AFRICA).sign(key);
            scorer.record_tx(&tx, None);
        }
        scorer.advance_to_epoch(1, &clusters, &state, false);
        assert_eq!(scorer.scores()[0].tx_count, 6);
        assert_eq!(scorer.scores()[0].unique_signers, 1);
    }

    #[test]
    fn test_cross_cluster_requires_recipient_home_elsewhere() {
        let mut scorer = ActivityScorer::new(ChainConfig::dev(), &[]);
        let sk = PrivateKey::generate();
        let tx = TransactionBuilder::new(0, ClusterId::AFRICA)
            .to(addr())
            .value(1)
            .sign(&sk);

        scorer.record_tx(&tx, None);
        scorer.record_tx(&tx, Some(ClusterId::AFRICA));
        scorer.record_tx(&tx, Some(ClusterId::EUROPE));
        assert_eq!(scorer.accumulator()[&ClusterId::AFRICA].cross_cluster_tx, 1);
    }

    #[test]
    fn test_self_transfer_adds_no_value() {
        let mut scorer = ActivityScorer::new(ChainConfig::dev(), &[]);
        let sk = PrivateKey::generate();
        let me = Address::from_public_key(&sk.public_key());
        let tx = TransactionBuilder::new(0, ClusterId::AFRICA)
            .to(me)
            .value(Account::nxr_to_base(1_000_000))
            .sign(&sk);
        scorer.record_tx(&tx, None);
        assert_eq!(scorer.accumulator()[&ClusterId::AFRICA].tx_value, 0);
    }

    #[test]
    fn test_huge_epoch_gap_is_bounded() {
        let clusters = vec![ClusterId::AFRICA];
        let mut scorer = ActivityScorer::new(ChainConfig::dev(), &clusters);
        scorer.advance_to_epoch(u64::MAX, &clusters, &WorldState::new(), false);
        assert_eq!(scorer.scores_root(u64::MAX - 1), None);
        assert_eq!(scorer.current_epoch(), u64::MAX);
    }

    #[test]
    fn the_previous_epochs_root_is_kept_from_v5_and_old_scorers_still_decode() {
        let clusters = vec![ClusterId::AFRICA, ClusterId::EUROPE];
        let state = WorldState::new();
        let mut old = ActivityScorer::new(ChainConfig::dev(), &clusters);
        let mut new = old.clone();
        let root0 = old.scores_root(0).unwrap();

        old.advance_to_epoch(1, &clusters, &state, false);
        new.advance_to_epoch(1, &clusters, &state, true);
        assert_eq!(old.scores_root(0), None);
        assert_eq!(new.scores_root(0), Some(root0));
        assert_eq!(new.scores_root(1), old.scores_root(1));
        // Only the epoch just before is kept.
        new.advance_to_epoch(2, &clusters, &state, true);
        assert_eq!(new.scores_root(0), None);
        assert!(new.scores_root(1).is_some());

        // Without the root the scorer commits and encodes as before.
        let before = (
            &old.history,
            old.history_window,
            old.current_epoch,
            &old.accumulator,
            &old.scores,
        );
        let legacy = bincode::serialize(&before).unwrap();
        assert_eq!(old.commitment(), Hash::compute(&legacy));
        assert_ne!(new.commitment(), old.commitment());
        let decoded: ActivityScorer = bincode::deserialize(&legacy).unwrap();
        assert_eq!(decoded.commitment(), old.commitment());
        let roundtrip: ActivityScorer =
            bincode::deserialize(&bincode::serialize(&new).unwrap()).unwrap();
        assert_eq!(roundtrip.commitment(), new.commitment());
    }
}
