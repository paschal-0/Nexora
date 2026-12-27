//! Region attestation end to end (ROADMAP §P6 exit criterion): real anchor
//! probes over UDP against real validator responders, reports carried by
//! transactions, verdicts applied by the chain at epoch boundaries.
//!
//! Distance is simulated with an injected reply delay: a validator "in
//! us-east-1" claiming Africa answers ~120 ms late, as the physics of a
//! Virginia–Lagos round trip demands, however good its software is.

use nexora::attestation::AnchorReport;
use nexora::chain::Blockchain;
use nexora::config::ChainConfig;
use nexora::consensus::{FinalityRound, Vote, VoteType};
use nexora::crypto::{Address, PrivateKey};
use nexora::genesis::GenesisConfig;
use nexora::node::anchor::measure_cluster;
use nexora::node::attest::{run_responder, ProbeConfig, ResponderConfig};
use nexora::node::rpc::ValidatorJson;
use nexora::staking::{staking_address, StakingCall};
use nexora::types::account::Account;
use nexora::types::cluster::ClusterId;
use nexora::types::transaction::TransactionBuilder;
use nexora::types::validator::{SlashReason, ValidatorId, ValidatorInfo, ValidatorStatus};
use std::time::Duration;
use tokio::net::UdpSocket;

const ANCHORS: u8 = 3;

fn key(seed: u8) -> PrivateKey {
    PrivateKey::from_bytes(&[seed; 32])
}

fn addr(key: &PrivateKey) -> Address {
    Address::from_public_key(&key.public_key())
}

fn anchor_key(i: u8) -> PrivateKey {
    key(200 + i)
}

struct Harness {
    chain: Blockchain,
    validators: Vec<PrivateKey>,
    anchor_nonces: Vec<u64>,
}

impl Harness {
    /// Validators: `near` (Africa), `far` (claims Africa), `eu` (Europe,
    /// unattested). Endpoints point at the given responder addresses.
    fn new(endpoints: [Option<String>; 2]) -> Self {
        Self::with_min_bond(endpoints, 0)
    }

    /// As [`Self::new`], on a chain whose anchors need `min_bond` bonded.
    fn with_min_bond(endpoints: [Option<String>; 2], min_bond: u128) -> Self {
        let mut config = ChainConfig::dev();
        config.slots_per_epoch = 6;
        config.anchor_min_bond = min_bond;
        let (near, far, eu) = (key(100), key(101), key(102));
        let mut genesis = GenesisConfig::new(config.chain_id.clone(), 1_000);
        for i in 0..ANCHORS {
            let a = anchor_key(i);
            genesis = genesis
                .with_account(addr(&a), Account::nxr_to_base(100))
                .with_anchor(a.public_key(), ClusterId::AFRICA, format!("africa-{i}"));
        }
        // Validators operate themselves and pay their own fees.
        for k in [&near, &far, &eu] {
            genesis = genesis.with_account(addr(k), Account::nxr_to_base(100));
        }
        for (k, endpoint) in [&near, &far].into_iter().zip(endpoints) {
            genesis = genesis.with_validator_key(k, ClusterId::AFRICA, ValidatorInfo::MIN_STAKE);
            if let Some(e) = endpoint {
                genesis = genesis.with_endpoint(e);
            }
        }
        genesis = genesis.with_validator_key(&eu, ClusterId::EUROPE, ValidatorInfo::MIN_STAKE);
        Harness {
            chain: Blockchain::new(config, genesis).unwrap(),
            validators: vec![near, far, eu],
            anchor_nonces: vec![0; ANCHORS as usize],
        }
    }

    fn info(&self, k: &PrivateKey) -> ValidatorInfo {
        self.chain
            .validators
            .get(&ValidatorId::of(&k.public_key()))
            .cloned()
            .unwrap()
    }

    fn finalize_tip(&mut self) {
        let chain_id = self.chain.config.chain_id.clone();
        let height = self.chain.height();
        let hash = self.chain.tip().hash();
        let voters = self.chain.tip_voters().clone();
        let mut round = FinalityRound::new(chain_id.clone(), height, 0, &voters);
        let mut commit = None;
        for v in &self.validators {
            let id = ValidatorId::of(&v.public_key());
            if !voters.get(&id).is_some_and(|i| i.is_eligible()) {
                continue;
            }
            let vote = Vote::sign(v, &chain_id, VoteType::Precommit, height, 0, hash, 5);
            if let Some(c) = round.submit_vote(vote).unwrap() {
                commit = Some(c);
            }
        }
        self.chain.record_commit(commit.unwrap()).unwrap();
    }

    fn step(&mut self) {
        if self.chain.height() > 0 {
            self.finalize_tip();
        }
        let slot = self.chain.tip().header.slot + 1;
        let (_, producer) = self.chain.expected_producer(slot).unwrap();
        let producer = self
            .validators
            .iter()
            .find(|k| ValidatorId::of(&k.public_key()) == producer)
            .unwrap()
            .clone();
        let block = self
            .chain
            .produce_block(&producer, slot, self.chain.slot_start(slot))
            .unwrap();
        self.chain.apply_block(block).unwrap();
    }

    /// The epoch the next block is in.
    fn next_epoch(&self) -> u64 {
        (self.chain.tip().header.slot + 1) / self.chain.config.slots_per_epoch
    }

    /// Produce blocks until the next block opens a new epoch.
    fn finish_epoch(&mut self) {
        let epoch = self.next_epoch();
        while self.next_epoch() == epoch {
            self.step();
        }
    }

    /// Validator `v` (its own operator) sends `call`.
    fn validator_sends(&mut self, v: usize, call: StakingCall) {
        let key = self.validators[v].clone();
        let account = self.chain.state.get_account(&addr(&key)).nonce;
        let nonce = self.chain.mempool.next_nonce(&addr(&key), account);
        let tx = TransactionBuilder::new(nonce, ClusterId::AFRICA)
            .chain_id(self.chain.config.chain_id.clone())
            .to(staking_address())
            .data(call.encode())
            .sign(&key);
        self.chain.add_transaction(tx).unwrap();
    }

    /// Anchor `i` sends `call` with `value` attached.
    fn anchor_sends(&mut self, i: u8, call: StakingCall, value: u128) {
        let tx = TransactionBuilder::new(self.anchor_nonces[i as usize], ClusterId::AFRICA)
            .chain_id(self.chain.config.chain_id.clone())
            .to(staking_address())
            .value(value)
            .data(call.encode())
            .sign(&anchor_key(i));
        self.chain.add_transaction(tx).unwrap();
        self.anchor_nonces[i as usize] += 1;
    }

    /// Every anchor probes the Africa validators and submits its report.
    async fn anchors_report(&mut self, probe: &ProbeConfig) {
        let epoch = self.next_epoch();
        let listing: Vec<ValidatorJson> = self
            .chain
            .validators
            .all()
            .into_iter()
            .map(ValidatorJson::from)
            .collect();
        let chain_id = self.chain.config.chain_id.clone();
        for i in 0..ANCHORS {
            let a = anchor_key(i);
            let observations = measure_cluster(
                &listing,
                ClusterId::AFRICA,
                &chain_id,
                &a,
                epoch,
                probe,
                None,
            )
            .await;
            let report = AnchorReport::sign(&a, &chain_id, epoch, observations);
            let tx = TransactionBuilder::new(self.anchor_nonces[i as usize], ClusterId::AFRICA)
                .chain_id(chain_id.clone())
                .to(staking_address())
                .data(StakingCall::Attest(report).encode())
                .sign(&a);
            self.chain.add_transaction(tx).unwrap();
            self.anchor_nonces[i as usize] += 1;
        }
    }
}

/// A validator node's challenge responder, answering `delay` late.
async fn responder(k: &PrivateKey, chain_id: &str, delay_ms: u64) -> String {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let endpoint = socket.local_addr().unwrap().to_string();
    let anchors: Vec<_> = (0..ANCHORS).map(|i| anchor_key(i).public_key()).collect();
    let config = ResponderConfig {
        chain_id: chain_id.to_string(),
        signer: std::sync::Arc::new(nexora::signer::LocalSigner::unguarded(k.clone(), chain_id)),
        max_per_second: 1_000,
        delay: Duration::from_millis(delay_ms),
    };
    tokio::spawn(run_responder(socket, config, move |a| anchors.contains(a)));
    endpoint
}

fn quick_probe() -> ProbeConfig {
    ProbeConfig {
        samples: 6,
        spacing: Duration::from_millis(5),
        timeout: Duration::from_millis(600),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn validator_in_us_east_cannot_claim_africa() {
    let chain_id = ChainConfig::dev().chain_id;
    // ~2 ms on loopback: in Lagos. ~120 ms: in Virginia.
    let near = responder(&key(100), &chain_id, 0).await;
    let far = responder(&key(101), &chain_id, 120).await;
    let mut h = Harness::new([Some(near), Some(far)]);
    let fail_epochs = h.chain.config.attestation_fail_epochs as u64;
    let stake = ValidatorInfo::MIN_STAKE;

    h.step();
    for epoch in 0..fail_epochs {
        h.anchors_report(&quick_probe()).await;
        h.finish_epoch();
        h.step(); // the boundary block judges the epoch
        let far_info = h.info(&h.validators[1].clone());
        if epoch + 1 < fail_epochs {
            assert_eq!(far_info.failed_attestations, epoch as u32 + 1);
            assert!(far_info.is_eligible(), "slashed too early");
        }
        let near_info = h.info(&h.validators[0].clone());
        assert_eq!(near_info.failed_attestations, 0, "near validator failed");
        assert!(near_info.is_eligible());
    }

    let far_info = h.info(&h.validators[1].clone());
    assert!(
        matches!(
            far_info.status,
            ValidatorStatus::Jailed {
                reason: SlashReason::FalseRegionClaim,
                ..
            }
        ),
        "{:?}",
        far_info.status
    );
    assert_eq!(
        far_info.stake,
        stake - SlashReason::FalseRegionClaim.penalty_amount(stake)
    );
    // The unattested Europe validator is untouched, and the chain goes on.
    assert!(h.info(&h.validators[2].clone()).is_eligible());
    let height = h.chain.height();
    for _ in 0..6 {
        h.step();
    }
    assert_eq!(h.chain.height(), height + 6);
    for slot in h.chain.tip().header.slot + 1..h.chain.tip().header.slot + 30 {
        let (_, leader) = h.chain.expected_producer(slot).unwrap();
        assert_ne!(leader, far_info.id, "a jailed validator leads no slot");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn validator_without_an_endpoint_fails_attestation() {
    let chain_id = ChainConfig::dev().chain_id;
    let near = responder(&key(100), &chain_id, 0).await;
    let mut h = Harness::new([Some(near), None]);
    h.step();
    h.anchors_report(&quick_probe()).await;
    h.finish_epoch();
    h.step();
    assert_eq!(h.info(&h.validators[1].clone()).failed_attestations, 1);
    assert_eq!(h.info(&h.validators[0].clone()).failed_attestations, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silent_anchors_slash_nobody() {
    let mut h = Harness::new([None, None]);
    let fail_epochs = h.chain.config.attestation_fail_epochs as u64;
    h.step();
    for _ in 0..fail_epochs + 2 {
        h.finish_epoch();
        h.step();
    }
    for v in h.validators.clone() {
        let info = h.info(&v);
        assert!(info.is_eligible(), "{:?}", info.status);
        assert_eq!(info.failed_attestations, 0);
    }
}

/// Sum of every balance, stake and anchor bond: what the chain holds.
fn holdings(chain: &Blockchain) -> u128 {
    let balances: u128 = chain.state.accounts().iter().map(|(_, a)| a.balance).sum();
    balances + chain.validators.total_stake() + chain.validators.attestation.total_bonded()
}

#[test]
fn an_anchor_that_signs_two_reports_for_an_epoch_loses_its_bond() {
    let min_bond = Account::nxr_to_base(50);
    let mut h = Harness::with_min_bond([None, None], min_bond);
    let chain_id = h.chain.config.chain_id.clone();
    h.step();

    // Anchors 0 and 1 bond (anchor accounts act as their own operators);
    // anchor 2 does not, so its report is refused.
    for i in 0..2 {
        let call = StakingCall::bond_anchor(&chain_id, &anchor_key(i), addr(&anchor_key(i)));
        h.anchor_sends(i, call, min_bond);
    }
    h.step();
    for i in 0..2 {
        let bond = h
            .chain
            .validators
            .attestation
            .bond(&anchor_key(i).public_key());
        assert_eq!(bond.map(|b| b.bonded), Some(min_bond));
    }

    let epoch = h.next_epoch();
    let near = ValidatorId::of(&h.validators[0].public_key());
    let report = |i: u8, rtt_us: u32| {
        AnchorReport::sign(
            &anchor_key(i),
            &chain_id,
            epoch,
            vec![nexora::attestation::Observation {
                validator: near,
                median_rtt_us: rtt_us,
                samples: 10,
                asn: 0,
            }],
        )
    };
    for i in 0..3 {
        h.anchor_sends(i, StakingCall::Attest(report(i, 9_000)), 0);
    }
    h.step();
    assert_eq!(h.chain.validators.attestation.report_count(), 2);
    let receipts = h
        .chain
        .receipts_by_height(h.chain.height())
        .unwrap()
        .unwrap();
    let refused: Vec<_> = receipts.iter().filter_map(|r| r.error.clone()).collect();
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert!(refused[0].contains("bonded"), "{refused:?}");
    // A failed call changes nothing, its sender's nonce included.
    h.anchor_nonces[2] -= 1;

    // Anchor 1 also signed a report saying the opposite, and someone holds
    // it. Anchor 2 relays the proof (anyone may).
    let before = holdings(&h.chain);
    let burned_before = h.chain.total_burned();
    let proof = StakingCall::ReportAnchor {
        first: report(1, 9_000),
        second: report(1, 300_000),
    };
    h.anchor_sends(2, proof, 0);
    h.step();
    let bond = h
        .chain
        .validators
        .attestation
        .bond(&anchor_key(1).public_key())
        .unwrap();
    assert!(bond.retired);
    assert_eq!(bond.bonded, 0);
    assert_eq!(h.chain.validators.attestation.report_count(), 1);
    let burned = h.chain.total_burned() - burned_before;
    assert!(burned >= min_bond, "burned {burned}");
    // Nothing appears or vanishes: the block reward came in, and the bond
    // left with the rest of what was burned.
    let reward = h.chain.config.block_reward;
    assert_eq!(holdings(&h.chain), before + reward - burned);

    // The retired anchor is out for good; the chain goes on.
    let late = StakingCall::bond_anchor(&chain_id, &anchor_key(1), addr(&anchor_key(1)));
    h.anchor_sends(1, late, 1);
    h.finish_epoch();
    h.step();
    assert_eq!(
        h.chain
            .validators
            .attestation
            .bond(&anchor_key(1).public_key())
            .map(|b| b.bonded),
        Some(0)
    );
}

#[test]
fn validators_add_and_remove_anchors_by_vote() {
    use nexora::attestation::AnchorChange;
    let mut h = Harness::new([None, None]);
    let chain_id = h.chain.config.chain_id.clone();
    let vid = |h: &Harness, v: usize| ValidatorId::of(&h.validators[v].public_key());
    h.step();

    // Validator 0 proposes a fourth Africa anchor.
    let newcomer = key(210);
    let near = vid(&h, 0);
    h.validator_sends(
        0,
        StakingCall::ProposeAnchorChange {
            validator: near,
            change: AnchorChange::Add(nexora::attestation::AnchorInfo {
                public_key: newcomer.public_key(),
                cluster_id: ClusterId::AFRICA,
                name: "africa-new".into(),
            }),
        },
    );
    h.step();
    let (id, _) = h
        .chain
        .validators
        .attestation
        .proposals()
        .next()
        .map(|(id, p)| (*id, p.clone()))
        .expect("proposal open");

    // Two of three equal stakes: exactly two thirds, not enough.
    let far = vid(&h, 1);
    h.validator_sends(
        1,
        StakingCall::VoteAnchorChange {
            validator: far,
            proposal: id,
            approve: true,
        },
    );
    h.finish_epoch();
    h.step();
    assert!(h
        .chain
        .validators
        .attestation
        .anchor(&newcomer.public_key())
        .is_none());

    let eu = vid(&h, 2);
    h.validator_sends(
        2,
        StakingCall::VoteAnchorChange {
            validator: eu,
            proposal: id,
            approve: true,
        },
    );
    h.finish_epoch();
    h.step();
    assert!(h
        .chain
        .validators
        .attestation
        .anchor(&newcomer.public_key())
        .is_some());
    assert_eq!(h.chain.validators.attestation.proposals().count(), 0);

    // Then they remove anchor 0, which had bonded: its bond unbonds, and
    // its reports no longer count.
    let bond = StakingCall::bond_anchor(&chain_id, &anchor_key(0), addr(&anchor_key(0)));
    h.anchor_sends(0, bond, Account::nxr_to_base(10));
    h.validator_sends(
        0,
        StakingCall::ProposeAnchorChange {
            validator: near,
            change: AnchorChange::Remove(anchor_key(0).public_key()),
        },
    );
    h.step();
    let (id, _) = h
        .chain
        .validators
        .attestation
        .proposals()
        .next()
        .map(|(id, p)| (*id, p.clone()))
        .unwrap();
    for v in [1, 2] {
        let validator = vid(&h, v);
        h.validator_sends(
            v,
            StakingCall::VoteAnchorChange {
                validator,
                proposal: id,
                approve: true,
            },
        );
    }
    h.finish_epoch();
    h.step();
    let attestation = &h.chain.validators.attestation;
    assert!(attestation.anchor(&anchor_key(0).public_key()).is_none());
    let bond = attestation.bond(&anchor_key(0).public_key()).unwrap();
    assert_eq!(bond.bonded, 0);
    assert_eq!(bond.unbonding, Account::nxr_to_base(10));

    let epoch = h.next_epoch();
    let report = AnchorReport::sign(&anchor_key(0), &chain_id, epoch, vec![]);
    h.anchor_sends(0, StakingCall::Attest(report), 0);
    h.step();
    let receipts = h
        .chain
        .receipts_by_height(h.chain.height())
        .unwrap()
        .unwrap();
    assert!(receipts.iter().any(|r| r
        .error
        .as_deref()
        .is_some_and(|e| e.contains("registered anchor"))));
}
