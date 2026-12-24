//! Proof of Regional Activity end to end: a real chain, real transactions,
//! real VRFs and BFT commits, over 10,000 slots (ROADMAP §P5 exit criterion).
//!
//! Three clusters carry steady activity; the fourth carries none. Producer
//! selection must still hand the idle cluster about its 5% floor: enough
//! to keep it in the schedule, and no more.

use nexora::chain::Blockchain;
use nexora::config::ChainConfig;
use nexora::consensus::{FinalityRound, Vote, VoteType};
use nexora::crypto::{Address, PrivateKey};
use nexora::genesis::GenesisConfig;
use nexora::types::account::Account;
use nexora::types::cluster::ClusterId;
use nexora::types::transaction::TransactionBuilder;
use nexora::types::validator::{ValidatorId, ValidatorInfo};
use std::collections::BTreeMap;

const SLOTS: u64 = 10_000;
const ACTIVE: [ClusterId; 3] = [ClusterId::AFRICA, ClusterId::EUROPE, ClusterId::ASIA];
const IDLE: ClusterId = ClusterId::AMERICAS;
/// Senders per active cluster.
const SENDERS: usize = 3;

fn key(seed: u8) -> PrivateKey {
    PrivateKey::from_bytes(&[seed; 32])
}

fn addr(key: &PrivateKey) -> Address {
    Address::from_public_key(&key.public_key())
}

struct Harness {
    chain: Blockchain,
    validators: Vec<PrivateKey>,
    senders: Vec<(PrivateKey, ClusterId, u64)>,
}

impl Harness {
    fn new() -> Self {
        let mut config = ChainConfig::dev();
        config.slots_per_epoch = 50;
        let validators: Vec<PrivateKey> = (0..4).map(|i| key(100 + i)).collect();
        let mut senders = Vec::new();
        let mut genesis = GenesisConfig::new(config.chain_id.clone(), 1_000);
        for (c, cluster) in ACTIVE.iter().enumerate() {
            for s in 0..SENDERS {
                let sender = key(10 + (c * SENDERS + s) as u8);
                genesis = genesis.with_account(addr(&sender), Account::nxr_to_base(1_000_000));
                senders.push((sender, *cluster, 0));
            }
        }
        let clusters = [ACTIVE[0], ACTIVE[1], ACTIVE[2], IDLE];
        for (validator, cluster) in validators.iter().zip(clusters) {
            genesis = genesis.with_validator_key(validator, cluster, ValidatorInfo::MIN_STAKE);
        }
        Harness {
            chain: Blockchain::new(config, genesis).unwrap(),
            validators,
            senders,
        }
    }

    /// Every sender submits one transfer to another sender (cross-cluster
    /// for some), keeping each active cluster busy every epoch.
    fn submit_activity(&mut self) {
        let addresses: Vec<Address> = self.senders.iter().map(|(k, _, _)| addr(k)).collect();
        let chain_id = self.chain.config.chain_id.clone();
        for (i, (sender, cluster, nonce)) in self.senders.iter_mut().enumerate() {
            let tx = TransactionBuilder::new(*nonce, *cluster)
                .chain_id(chain_id.clone())
                .to(addresses[(i + 1) % addresses.len()])
                .value(Account::nxr_to_base(1))
                .sign(sender);
            self.chain.add_transaction(tx).unwrap();
            *nonce += 1;
        }
    }

    fn finalize_tip(&mut self) {
        let chain_id = self.chain.config.chain_id.clone();
        let height = self.chain.height();
        let hash = self.chain.tip().hash();
        let voters = self.chain.tip_voters().clone();
        let mut round = FinalityRound::new(chain_id.clone(), height, 0, &voters);
        let mut commit = None;
        for validator in &self.validators {
            let vote = Vote::sign(
                validator,
                &chain_id,
                VoteType::Precommit,
                height,
                0,
                hash,
                5,
            );
            if let Some(c) = round.submit_vote(vote).unwrap() {
                commit = Some(c);
            }
        }
        self.chain.record_commit(commit.unwrap()).unwrap();
    }

    /// Produce, validate and apply the block for `slot`; returns the winning
    /// cluster.
    fn step(&mut self, slot: u64) -> ClusterId {
        if self.chain.height() > 0 {
            self.finalize_tip();
        }
        let (cluster, producer) = self.chain.expected_producer(slot).unwrap();
        let key = self
            .validators
            .iter()
            .find(|k| ValidatorId::of(&k.public_key()) == producer)
            .unwrap();
        let block = self
            .chain
            .produce_block(key, slot, self.chain.slot_start(slot))
            .unwrap();
        self.chain.apply_block(block).unwrap();
        cluster
    }
}

#[test]
fn idle_cluster_wins_about_its_floor_over_10k_slots() {
    let mut h = Harness::new();
    let spe = h.chain.config.slots_per_epoch;
    let mut wins: BTreeMap<ClusterId, u64> = BTreeMap::new();
    let mut counted = 0u64;
    for slot in 1..=SLOTS {
        // Activity is submitted ahead of each epoch, so every epoch has some.
        if slot % (spe / 5) == 1 {
            h.submit_activity();
        }
        let cluster = h.step(slot);
        // Epochs 0 and 1 have no closed activity yet: an equal split.
        if slot >= 2 * spe {
            *wins.entry(cluster).or_default() += 1;
            counted += 1;
        }
    }

    let share = |c: ClusterId| *wins.get(&c).unwrap_or(&0) as f64 / counted as f64;
    let idle = share(IDLE);
    println!("slot wins over {counted} slots: {wins:?}; idle share {idle:.4}");
    // Expected 5%; ±1.5 points is ~7 standard deviations at this sample size.
    assert!(
        (0.035..=0.065).contains(&idle),
        "idle cluster won {:.2}% of slots",
        idle * 100.0
    );
    for c in ACTIVE {
        assert!(share(c) > 0.2, "{c:?} won only {:.2}%", share(c) * 100.0);
    }

    // The idle cluster really had no activity, and the others did.
    let scores = &h.chain.tip().header.activity_proof.cluster_scores;
    for score in scores {
        if score.cluster_id == IDLE {
            assert_eq!(score.tx_count, 0);
        } else {
            assert!(score.tx_count > 0, "{:?} idle", score.cluster_id);
        }
    }
    // Every slot was produced: nobody was slashed for downtime.
    assert_eq!(h.chain.height(), SLOTS);
    assert_eq!(h.chain.validators.eligible().len(), 4);
}
