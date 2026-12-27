//! Golden test vectors for every consensus-critical byte string and hash.
//!
//! All inputs are fixed (keys from constant seeds, constant timestamps), and
//! Ed25519 signing is deterministic, so every value below is reproducible.
//! Results are compared against `tests/golden/vectors.json`.
//!
//! A failure here means the change would fork the chain: nodes on the old and
//! new code would disagree on hashes. If the change is intentional, bump the
//! affected domain tag version (`src/encoding.rs`), then regenerate with:
//!
//! ```text
//! NEXORA_UPDATE_GOLDEN=1 cargo test --test golden_vectors
//! ```
//!
//! and review the JSON diff before committing.

use nexora::attestation::{challenge_message, AnchorReport, Observation};
use nexora::chain::{vrf_input, Blockchain};
use nexora::config::ChainConfig;
use nexora::consensus::finality::vote_sign_bytes;
use nexora::consensus::machine::{proposal_sign_bytes, ProposerSchedule};
use nexora::consensus::{ActivityScorer, RandomnessBeacon, SlotScheduler, Vote, VoteType};
use nexora::consensus::{StakeWeightedSchedule, VoterSet};
use nexora::crypto::hash::merkle_root;
use nexora::crypto::{Address, Hash, PrivateKey};
use nexora::execution::{ExecutionEngine, TransactionReceipt};
use nexora::genesis::GenesisConfig;
use nexora::node::attest::Challenge;
use nexora::staking::{pop_message, staking_address, StakingCall};
use nexora::state::WorldState;
use nexora::types::account::Account;
use nexora::types::activity::{ActivityProof, ClusterScore};
use nexora::types::block::{
    commit_hash, evidence_root, BlockHeader, CommitInfo, CommitSignature, Evidence, VrfProof,
};
use nexora::types::cluster::ClusterId;
use nexora::types::transaction::TransactionBuilder;
use nexora::types::validator::{ValidatorId, ValidatorInfo, ValidatorStatus};
use std::collections::BTreeMap;
use std::path::PathBuf;

const CHAIN_ID: &str = "nexora-golden";

fn key(seed: u8) -> PrivateKey {
    PrivateKey::from_bytes(&[seed; 32])
}

fn addr(seed: u8) -> Address {
    Address::from_public_key(&key(seed).public_key())
}

fn h(label: &str) -> Hash {
    Hash::compute(label.as_bytes())
}

fn score(cluster_id: ClusterId, tx_count: u64, normalized_score: u64) -> ClusterScore {
    ClusterScore {
        cluster_id,
        tx_count,
        tx_value: tx_count as u128 * 1_000_000_000,
        unique_signers: tx_count / 2,
        contract_calls: 1,
        cross_cluster_tx: 2,
        raw_score: ClusterScore::compute_raw_score(
            tx_count,
            tx_count as u128 * 1_000_000_000,
            tx_count / 2,
            1,
            2,
        ),
        normalized_score,
    }
}

fn compute_vectors() -> BTreeMap<String, String> {
    let mut v = BTreeMap::new();
    let mut put = |name: &str, value: String| {
        assert!(
            v.insert(name.to_string(), value).is_none(),
            "duplicate {name}"
        );
    };

    // --- crypto ---------------------------------------------------------
    put("crypto.sha256_hello", h("hello").to_hex());
    put(
        "crypto.public_key_seed1",
        hex::encode(key(1).public_key().to_bytes()),
    );
    put("crypto.address_seed1", addr(1).to_hex());
    put(
        "crypto.ed25519_sig_seed1",
        hex::encode(key(1).sign(b"nexora").to_bytes()),
    );

    // --- merkle ---------------------------------------------------------
    let leaves: Vec<Hash> = (0u8..5).map(|i| Hash::compute(&[i])).collect();
    for n in [0, 1, 2, 3, 5] {
        put(
            &format!("merkle.root_{n}_leaves"),
            merkle_root(&leaves[..n]).to_hex(),
        );
    }

    // --- transaction ----------------------------------------------------
    let tx = TransactionBuilder::new(7, ClusterId::ASIA)
        .chain_id(CHAIN_ID)
        .to(addr(2))
        .value(123_456_789)
        .gas_limit(21_000)
        .gas_price(3)
        .data(vec![0xde, 0xad, 0xbe, 0xef])
        .sign(&key(1));
    put("tx.signable_bytes", hex::encode(tx.signable_bytes()));
    put("tx.hash", tx.hash().to_hex());
    put("tx.signature", hex::encode(tx.signature.to_bytes()));
    let contract_creation = TransactionBuilder::new(0, ClusterId::AFRICA)
        .chain_id(CHAIN_ID)
        .sign(&key(1));
    put("tx.hash_no_recipient", contract_creation.hash().to_hex());

    // --- account & state ------------------------------------------------
    let full_account = Account {
        nonce: 3,
        balance: 1_000_000_000_000,
        code_hash: Some(h("code")),
        storage_root: h("storage"),
        home_cluster: Some(ClusterId::EUROPE),
    };
    put(
        "account.state_hash_full",
        full_account.state_hash().to_hex(),
    );
    put(
        "account.state_hash_new",
        Account::new(5).state_hash().to_hex(),
    );
    let mut state = WorldState::new();
    state.set_account(addr(1), Account::new(500));
    state.set_account(addr(2), full_account);
    put("state.root_two_accounts", state.state_root().to_hex());

    // --- activity -------------------------------------------------------
    put(
        "activity.raw_score",
        ClusterScore::compute_raw_score(100, 50_000_000_000, 30, 10, 5).to_string(),
    );
    let scores = vec![
        score(ClusterId::AFRICA, 0, 0),
        score(ClusterId::EUROPE, 40, 10_000),
        score(ClusterId::ASIA, 80, 12_500),
        score(ClusterId::AMERICAS, 60, 30_000),
    ];
    put("activity.cluster_score_hash", scores[1].hash().to_hex());
    let proof = ActivityProof::new(4, scores.clone(), h("seed"));
    put(
        "activity.score_merkle_root",
        proof.score_merkle_root.to_hex(),
    );

    // --- receipts -------------------------------------------------------
    let receipts = vec![
        TransactionReceipt {
            tx_hash: h("tx1"),
            success: true,
            gas_used: 21_000,
            error: None,
        },
        TransactionReceipt {
            tx_hash: h("tx2"),
            success: false,
            gas_used: 0,
            error: Some("ignored by the hash".to_string()),
        },
    ];
    put(
        "receipts.root",
        ExecutionEngine::receipts_root(&receipts).to_hex(),
    );

    // --- selection ------------------------------------------------------
    let scorer = ActivityScorer::new(ChainConfig::default(), &[]);
    let weights = scorer.selection_weights(&scores);
    put(
        "selection.weights",
        weights
            .iter()
            .map(|(c, w)| format!("{}:{w}", c.0))
            .collect::<Vec<_>>()
            .join(","),
    );
    let randomness = h("epoch-randomness");
    let slot_seed = SlotScheduler::compute_slot_seed(42, &randomness);
    put("selection.slot_seed_42", slot_seed.to_hex());
    let picks: Vec<String> = (0..16u64)
        .map(|slot| {
            let seed = SlotScheduler::compute_slot_seed(slot, &randomness);
            SlotScheduler::select_cluster(&weights, &seed)
                .unwrap()
                .0
                .to_string()
        })
        .collect();
    put("selection.clusters_slots_0_15", picks.join(","));

    let validators: Vec<ValidatorInfo> = (10u8..14)
        .map(|seed| {
            let mut info = ValidatorInfo::from_key(
                &key(seed),
                ClusterId::AFRICA,
                ValidatorInfo::MIN_STAKE * (seed as u128 - 9),
                0,
            );
            info.status = ValidatorStatus::Bonded;
            info
        })
        .collect();
    let refs: Vec<&ValidatorInfo> = validators.iter().collect();
    let picked = SlotScheduler::select_validator(&refs, &slot_seed).unwrap();
    put("selection.validator_slot_42", picked.0.to_hex());

    // --- beacon ---------------------------------------------------------
    let mut beacon = RandomnessBeacon::new(&h("genesis"));
    put("beacon.epoch0", beacon.randomness().to_hex());
    beacon.absorb(&h("vrf-a"));
    beacon.absorb(&h("vrf-b"));
    beacon.advance_to(2);
    put("beacon.epoch2_after_absorb", beacon.randomness().to_hex());
    beacon.advance_to(1_000);
    put("beacon.epoch1000_skip", beacon.randomness().to_hex());

    // --- vrf ------------------------------------------------------------
    let input = vrf_input(CHAIN_ID, 42, &randomness);
    put("vrf.input", hex::encode(&input));
    let vrf_key = key(10).vrf_key();
    put(
        "vrf.public_key",
        hex::encode(vrf_key.public_key().to_bytes()),
    );
    let (vrf_out, vrf_proof) = vrf_key.prove(&input);
    put("vrf.proof", hex::encode(&vrf_proof));
    put("vrf.output", vrf_out.to_hex());
    assert_eq!(
        vrf_key.public_key().verify(&input, &vrf_proof),
        Some(vrf_out)
    );

    // --- staking --------------------------------------------------------
    put("staking.address", staking_address().to_hex());
    put(
        "staking.pop_message",
        hex::encode(pop_message(
            CHAIN_ID,
            &addr(20),
            &vrf_key.public_key(),
            ClusterId::EUROPE,
        )),
    );
    let register = StakingCall::register(CHAIN_ID, &key(10), addr(20), ClusterId::EUROPE);
    put("staking.register_call", hex::encode(register.encode()));
    put(
        "staking.unbond_call",
        hex::encode(
            StakingCall::Unbond {
                validator: ValidatorId::from_address(addr(10)),
            }
            .encode(),
        ),
    );

    // --- region attestation ---------------------------------------------
    put(
        "attest.challenge_message",
        hex::encode(challenge_message(
            CHAIN_ID,
            &key(30).public_key(),
            7,
            &[9; 32],
        )),
    );
    let report = AnchorReport::sign(
        &key(30),
        CHAIN_ID,
        7,
        vec![Observation {
            validator: ValidatorId::from_address(addr(10)),
            median_rtt_us: 18_250,
            samples: 10,
            asn: 37_100,
        }],
    );
    put(
        "attest.report_signing_bytes",
        hex::encode(report.signing_bytes(CHAIN_ID)),
    );
    put(
        "attest.report_signature",
        hex::encode(report.signature.to_bytes()),
    );
    put(
        "staking.attest_call",
        hex::encode(StakingCall::Attest(report).encode()),
    );
    put(
        "staking.set_endpoint_call",
        hex::encode(
            StakingCall::SetEndpoint {
                validator: ValidatorId::from_address(addr(10)),
                endpoint: "41.0.0.7:9944".into(),
            }
            .encode(),
        ),
    );
    // Staked anchors (protocol v3).
    put(
        "staking.anchor_pop_message",
        hex::encode(nexora::attestation::anchor_pop_message(CHAIN_ID, &addr(11))),
    );
    put(
        "staking.bond_anchor_call",
        hex::encode(StakingCall::bond_anchor(CHAIN_ID, &key(30), addr(11)).encode()),
    );
    put(
        "staking.unbond_anchor_call",
        hex::encode(
            StakingCall::UnbondAnchor {
                anchor: key(30).public_key(),
            }
            .encode(),
        ),
    );
    put(
        "staking.report_anchor_call",
        hex::encode(
            StakingCall::ReportAnchor {
                first: AnchorReport::sign(&key(30), CHAIN_ID, 7, vec![]),
                second: AnchorReport::sign(
                    &key(30),
                    CHAIN_ID,
                    7,
                    vec![Observation {
                        validator: ValidatorId::from_address(addr(10)),
                        median_rtt_us: 300_000,
                        samples: 10,
                        asn: 0,
                    }],
                ),
            }
            .encode(),
        ),
    );
    // Anchor governance (protocol v4).
    put(
        "staking.propose_anchor_add_call",
        hex::encode(
            StakingCall::ProposeAnchorChange {
                validator: ValidatorId::from_address(addr(10)),
                change: nexora::attestation::AnchorChange::Add(nexora::attestation::AnchorInfo {
                    public_key: key(31).public_key(),
                    cluster_id: ClusterId::AFRICA,
                    name: "lagos-2".into(),
                }),
            }
            .encode(),
        ),
    );
    put(
        "staking.propose_anchor_remove_call",
        hex::encode(
            StakingCall::ProposeAnchorChange {
                validator: ValidatorId::from_address(addr(10)),
                change: nexora::attestation::AnchorChange::Remove(key(30).public_key()),
            }
            .encode(),
        ),
    );
    put(
        "staking.vote_anchor_change_call",
        hex::encode(
            StakingCall::VoteAnchorChange {
                validator: ValidatorId::from_address(addr(10)),
                proposal: h("proposal"),
                approve: true,
            }
            .encode(),
        ),
    );
    put(
        "attest.wire_challenge",
        hex::encode(
            Challenge {
                epoch: 7,
                nonce: [9; 32],
                anchor: key(30).public_key(),
            }
            .encode(),
        ),
    );

    // --- votes & commits ------------------------------------------------
    let vote_bytes = vote_sign_bytes(CHAIN_ID, VoteType::Precommit, 9, 1, &h("block9"), 77);
    put("vote.sign_bytes", hex::encode(&vote_bytes));
    let vote = Vote::sign(
        &key(10),
        CHAIN_ID,
        VoteType::Precommit,
        9,
        1,
        h("block9"),
        77,
    );
    put("vote.signature", hex::encode(vote.signature.to_bytes()));
    let commit = CommitInfo {
        height: 9,
        round: 1,
        block_hash: h("block9"),
        signatures: vec![CommitSignature {
            validator: vote.validator,
            signature: vote.signature,
            timestamp: 77,
        }],
    };
    put("commit.hash", commit_hash(Some(&commit)).to_hex());
    put("commit.hash_none", commit_hash(None).to_hex());

    // --- evidence -------------------------------------------------------
    let conflicting = Vote::sign(
        &key(10),
        CHAIN_ID,
        VoteType::Precommit,
        9,
        1,
        h("block9-fork"),
        78,
    );
    let evidence = vec![Evidence::DoubleVote {
        first: vote.clone(),
        second: conflicting,
    }];
    put("evidence.double_vote_hash", evidence[0].hash().to_hex());
    put(
        "evidence.double_vote_offence",
        evidence[0].offence_key().to_hex(),
    );
    put("evidence.root", evidence_root(&evidence).to_hex());
    put("evidence.root_empty", evidence_root(&[]).to_hex());

    // --- proposals & proposer selection --------------------------------
    put(
        "proposal.sign_bytes",
        hex::encode(proposal_sign_bytes(
            CHAIN_ID,
            9,
            2,
            &h("block9"),
            Some(1),
            77,
        )),
    );
    put(
        "proposal.sign_bytes_fresh",
        hex::encode(proposal_sign_bytes(CHAIN_ID, 9, 0, &h("block9"), None, 77)),
    );
    let voters = VoterSet::new([
        (ValidatorId(addr(1)), 10),
        (ValidatorId(addr(2)), 30),
        (ValidatorId(addr(3)), 60),
    ]);
    let schedule = StakeWeightedSchedule::new(CHAIN_ID);
    let proposers: Vec<String> = (0..8)
        .map(|round| {
            let p = schedule.proposer(5, round, &voters).expect("non-empty set");
            (1..=3u8)
                .find(|i| ValidatorId(addr(*i)) == p)
                .expect("known validator")
                .to_string()
        })
        .collect();
    put("proposer.height5_rounds0to7", proposers.join(","));

    // --- block header ---------------------------------------------------
    let mut header = BlockHeader {
        version: 1,
        chain_id: CHAIN_ID.to_string(),
        height: 10,
        slot: 42,
        timestamp: 1_700_000_000_000,
        parent_hash: h("block9"),
        state_root: state.state_root(),
        tx_root: merkle_root(&[tx.hash()]),
        receipts_root: ExecutionEngine::receipts_root(&receipts),
        last_commit_hash: commit_hash(Some(&commit)),
        evidence_root: evidence_root(&evidence),
        consensus_root: h("consensus"),
        base_fee: 7,
        gas_used: 21_000,
        activity_proof: proof,
        producer: ValidatorId::from_address(addr(10)),
        producer_cluster: ClusterId::AFRICA,
        vrf_proof: VrfProof {
            output: vrf_out,
            proof: vrf_proof,
        },
        signature: nexora::crypto::Signature::zero(),
    };
    header.signature = key(10).sign(&header.signable_bytes());
    put("header.hash", header.hash().to_hex());
    put("header.signature", hex::encode(header.signature.to_bytes()));

    // --- economics -------------------------------------------------------
    let econ = ChainConfig::default();
    let target = nexora::economics::gas_target(&econ);
    put(
        "economics.base_fee_full_empty_half",
        format!(
            "{},{},{}",
            nexora::economics::next_base_fee(&econ, 1_000_000, 2 * target),
            nexora::economics::next_base_fee(&econ, 1_000_000, 0),
            nexora::economics::next_base_fee(&econ, 1_000_000, target),
        ),
    );
    let interval = econ.halving_interval_blocks;
    put(
        "economics.reward_at_1_interval_interval+1",
        format!(
            "{},{},{}",
            nexora::economics::block_reward(&econ, 1),
            nexora::economics::block_reward(&econ, interval),
            nexora::economics::block_reward(&econ, interval + 1),
        ),
    );

    // --- end to end: genesis and first block ----------------------------
    // Covers bootstrap, execution, rewards, scoring, beacon and producer
    // selection together.
    let mut config = ChainConfig::dev();
    config.chain_id = CHAIN_ID.to_string();
    // Pinned to protocol v1: a chain started under v1 must replay exactly
    // as it was made, whatever later versions change (`crate::protocol`).
    config.version = 1;
    let genesis = GenesisConfig::new(CHAIN_ID, 1_000)
        .with_account(addr(1), Account::nxr_to_base(10_000))
        .with_validator_key(&key(10), ClusterId::AFRICA, ValidatorInfo::MIN_STAKE)
        .with_validator_key(&key(11), ClusterId::AFRICA, ValidatorInfo::MIN_STAKE)
        .with_validator_key(&key(12), ClusterId::EUROPE, ValidatorInfo::MIN_STAKE);
    let mut chain = Blockchain::new(config, genesis).unwrap();
    put("chain.genesis_hash", chain.tip().hash().to_hex());
    put(
        "chain.genesis_state_root",
        chain.state.state_root().to_hex(),
    );

    let transfer = TransactionBuilder::new(0, ClusterId::AFRICA)
        .chain_id(CHAIN_ID)
        .to(addr(2))
        .value(Account::nxr_to_base(25))
        .sign(&key(1));
    chain.add_transaction(transfer).unwrap();

    // Produce at the first slot whose leader is in AFRICA, so the transfer
    // is included.
    let (slot, producer) = (1..100)
        .find_map(|slot| {
            let (cluster, producer) = chain.expected_producer(slot)?;
            (cluster == ClusterId::AFRICA).then_some((slot, producer))
        })
        .unwrap();
    let producer_key = (10u8..13)
        .map(key)
        .find(|k| ValidatorId::from_address(Address::from_public_key(&k.public_key())) == producer)
        .unwrap();
    let block = chain
        .produce_next_block(&producer_key, chain.slot_start(slot))
        .unwrap();
    put("chain.block1_slot", slot.to_string());
    put("chain.block1_producer", producer.0.to_hex());
    put("chain.block1_hash", block.hash().to_hex());
    put("chain.block1_state_root", block.header.state_root.to_hex());
    put(
        "chain.block1_consensus_root",
        block.header.consensus_root.to_hex(),
    );
    chain.apply_block(block).unwrap();
    put(
        "chain.block1_total_burned",
        chain.total_burned().to_string(),
    );

    v
}

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden/vectors.json")
}

#[test]
fn golden_vectors_match() {
    let computed = compute_vectors();
    let path = vectors_path();

    if std::env::var_os("NEXORA_UPDATE_GOLDEN").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let json = serde_json::to_string_pretty(&computed).unwrap();
        std::fs::write(&path, json + "\n").unwrap();
        eprintln!("wrote {} vectors to {}", computed.len(), path.display());
        return;
    }

    let raw = std::fs::read_to_string(&path).unwrap_or_else(|err| {
        panic!(
            "cannot read {}: {err}. Generate with NEXORA_UPDATE_GOLDEN=1",
            path.display()
        )
    });
    let expected: BTreeMap<String, String> = serde_json::from_str(&raw).unwrap();

    let mut problems = Vec::new();
    for (name, value) in &computed {
        match expected.get(name) {
            None => problems.push(format!("  {name}: missing from vectors.json")),
            Some(want) if want != value => problems.push(format!(
                "  {name}:\n    expected {want}\n    computed {value}"
            )),
            Some(_) => {}
        }
    }
    for name in expected.keys().filter(|name| !computed.contains_key(*name)) {
        problems.push(format!("  {name}: in vectors.json but no longer computed"));
    }

    assert!(
        problems.is_empty(),
        "consensus-critical output changed; this would fork the chain.\n{}\n\
         If intentional, bump the domain tag version and regenerate \
         (see the header of tests/golden_vectors.rs).",
        problems.join("\n")
    );
}
