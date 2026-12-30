//! Every fuzz target (`nexora::fuzzing`) over valid inputs, random bytes and
//! thousands of mutations of the valid inputs. Deterministic and quick, so
//! it runs on every CI build; the open-ended runs are `fuzz/` with
//! cargo-fuzz.
//!
//! `soak` (ignored) is the long run for machines without cargo-fuzz: the
//! same mutations, stacked, round-robin over every target until a deadline,
//! saving any input that panics. It is not coverage-guided, so it is weaker
//! than libFuzzer per hour. Run it optimized but with overflow checks on:
//! `CARGO_PROFILE_DEV_OPT_LEVEL=3 NEXORA_FUZZ_SECONDS=86400 cargo test
//! --test fuzz_smoke soak -- --ignored --nocapture`.

use nexora::chain::Blockchain;
use nexora::crypto::{Address, PrivateKey};
use nexora::fuzzing;
use nexora::node::attest::{Answer, Challenge};
use nexora::node::network::{encode_gossip, WireRequest, WireResponse};
use nexora::node::rpc::TransactionJson;
use nexora::node::{dev, NetMessage, SyncResponse};
use nexora::staking::StakingCall;
use nexora::types::account::Account;
use nexora::types::cluster::ClusterId;
use nexora::types::transaction::TransactionBuilder;
use nexora::types::validator::ValidatorId;

/// Must match `nexora::fuzzing`'s chain, so the block seed is valid there.
const GENESIS_MS: u64 = 1_700_000_000_000;

/// A small deterministic generator (no dependency on `rand`'s versions).
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 11
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }

    /// One to four random edits of `seed`.
    fn mutate(&mut self, seed: &[u8]) -> Vec<u8> {
        let mut data = seed.to_vec();
        for _ in 0..1 + self.below(4) {
            match self.below(6) {
                0 if !data.is_empty() => {
                    let i = self.below(data.len());
                    data[i] ^= 1 << self.below(8);
                }
                1 if !data.is_empty() => {
                    let i = self.below(data.len());
                    data[i] = self.next() as u8;
                }
                2 => data.truncate(self.below(data.len() + 1)),
                3 => {
                    let at = self.below(data.len() + 1);
                    let len = 1 + self.below(16);
                    let extra = self.bytes(len);
                    data.splice(at..at, extra);
                }
                4 if !data.is_empty() => {
                    // Interesting values for length prefixes and integers.
                    let i = self.below(data.len());
                    data[i] = [0x00, 0x01, 0x7f, 0x80, 0xff][self.below(5)];
                }
                _ if data.len() > 1 => {
                    let a = self.below(data.len());
                    let b = a + self.below(data.len() - a);
                    let chunk = data[a..b].to_vec();
                    data.extend_from_slice(&chunk);
                }
                _ => {}
            }
        }
        data
    }
}

fn run(name: &str, target: fn(&[u8]), seeds: &[Vec<u8>], iterations: usize) {
    let mut rng = Lcg(name.bytes().fold(7, |h, b| h * 31 + u64::from(b)));
    target(&[]);
    for seed in seeds {
        target(seed);
    }
    for _ in 0..iterations {
        let input = if seeds.is_empty() || rng.below(4) == 0 {
            let len = rng.below(600);
            rng.bytes(len)
        } else {
            let seed = &seeds[rng.below(seeds.len())];
            rng.mutate(seed)
        };
        target(&input);
    }
}

fn dev_chain_with_block() -> (Blockchain, nexora::types::block::Block) {
    let (config, genesis) = dev::genesis(GENESIS_MS).into_parts().unwrap();
    let mut chain = Blockchain::new(config, genesis).unwrap();
    let tx = TransactionBuilder::new(0, ClusterId::AFRICA)
        .chain_id(chain.config.chain_id.clone())
        .to(Address::from_public_key(
            &PrivateKey::from_bytes(&[9; 32]).public_key(),
        ))
        .value(Account::nxr_to_base(1))
        .sign(&dev::faucet_key());
    chain.add_transaction(tx).unwrap();
    let block = chain
        .produce_next_block(&dev::validator_key(), chain.slot_start(1))
        .unwrap();
    (chain, block)
}

fn wire_seeds() -> Vec<Vec<u8>> {
    let (_, block) = dev_chain_with_block();
    let seeds = vec![
        serde_json::to_vec(&WireRequest::Gossip(Box::new(NetMessage::Status {
            height: 5,
        })))
        .unwrap(),
        serde_json::to_vec(&WireResponse::Sync(SyncResponse {
            blocks: vec![block],
            commit: None,
        }))
        .unwrap(),
        serde_json::to_vec(&WireResponse::Ack).unwrap(),
    ];
    seeds
}

#[test]
fn wire_messages() {
    run("wire", fuzzing::wire_message, &wire_seeds(), 3_000);
}

fn gossip_seeds() -> Vec<Vec<u8>> {
    let (chain, block) = dev_chain_with_block();
    let tx = block.transactions[0].clone();
    let key = dev::validator_key();
    let chain_id = chain.config.chain_id.clone();
    let vote = nexora::consensus::Vote::sign(
        &key,
        &chain_id,
        nexora::consensus::VoteType::Prevote,
        1,
        0,
        block.hash(),
        0,
    );
    let proposal =
        nexora::consensus::machine::Proposal::sign(&key, &chain_id, 1, 0, block.hash(), None, 0);
    let seeds = vec![
        encode_gossip(&NetMessage::Vote(vote.clone())),
        encode_gossip(&NetMessage::Transaction(tx)),
        encode_gossip(&NetMessage::Polka {
            proposal,
            block,
            prevotes: vec![vote],
        }),
    ];
    seeds
}

#[test]
fn gossip_messages() {
    run("gossip", fuzzing::gossip_message, &gossip_seeds(), 3_000);
}

fn block_seeds() -> Vec<Vec<u8>> {
    let (_, block) = dev_chain_with_block();
    let mut seeds = vec![serde_json::to_vec(&block).unwrap()];
    // Structurally valid variants reach deeper checks than byte noise.
    let mut wrong_height = block.clone();
    wrong_height.header.height = u64::MAX;
    let mut no_txs = block.clone();
    no_txs.transactions.clear();
    let mut far_slot = block.clone();
    far_slot.header.slot = u64::MAX;
    far_slot.header.timestamp = u64::MAX;
    for variant in [wrong_height, no_txs, far_slot] {
        seeds.push(serde_json::to_vec(&variant).unwrap());
    }
    seeds
}

#[test]
fn blocks() {
    run("block", fuzzing::block, &block_seeds(), 2_000);
}

fn snapshot_seeds() -> Vec<Vec<u8>> {
    let (mut chain, block) = dev_chain_with_block();
    chain.apply_block(block).unwrap();
    let seeds = vec![chain.snapshot().encode()];
    seeds
}

#[test]
fn snapshots() {
    run("snapshot", fuzzing::snapshot, &snapshot_seeds(), 3_000);
}

fn staking_seeds() -> Vec<Vec<u8>> {
    let id = ValidatorId(Address([3; 20]));
    let key = PrivateKey::from_bytes(&[4; 32]);
    let seeds = vec![
        StakingCall::AddStake { validator: id }.encode(),
        StakingCall::Unjail { validator: id }.encode(),
        StakingCall::SetEndpoint {
            validator: id,
            endpoint: "10.0.0.1:9944".into(),
        }
        .encode(),
        StakingCall::Register {
            consensus_key: key.public_key(),
            vrf_key: key.vrf_key().public_key(),
            cluster: ClusterId::EUROPE,
            proof_of_possession: key.sign(b"pop"),
        }
        .encode(),
        StakingCall::bond_anchor("fuzz", &key, Address([5; 20])).encode(),
        StakingCall::UnbondAnchor {
            anchor: key.public_key(),
        }
        .encode(),
        StakingCall::ReportAnchor {
            first: nexora::attestation::AnchorReport::sign(&key, "fuzz", 1, vec![]),
            second: nexora::attestation::AnchorReport::sign(&key, "fuzz", 2, vec![]),
        }
        .encode(),
        StakingCall::ProposeAnchorChange {
            validator: id,
            change: nexora::attestation::AnchorChange::Add(nexora::attestation::AnchorInfo {
                public_key: key.public_key(),
                cluster_id: ClusterId::ASIA,
                name: "tokyo-1".into(),
            }),
        }
        .encode(),
        StakingCall::VoteAnchorChange {
            validator: id,
            proposal: nexora::crypto::Hash::compute(b"p"),
            approve: false,
        }
        .encode(),
    ];
    seeds
}

#[test]
fn staking_calls() {
    run("staking", fuzzing::staking_call, &staking_seeds(), 5_000);
}

fn attest_seeds() -> Vec<Vec<u8>> {
    let key = PrivateKey::from_bytes(&[5; 32]);
    let seeds = vec![
        Challenge {
            epoch: 7,
            nonce: [1; 32],
            anchor: key.public_key(),
        }
        .encode()
        .to_vec(),
        Answer {
            nonce: [2; 32],
            validator: key.public_key(),
            signature: key.sign(b"answer"),
        }
        .encode()
        .to_vec(),
    ];
    seeds
}

#[test]
fn attest_packets() {
    run("attest", fuzzing::attest_packet, &attest_seeds(), 5_000);
}

fn tx_seeds() -> Vec<Vec<u8>> {
    let tx = TransactionBuilder::new(3, ClusterId::ASIA)
        .chain_id("nexora-dev")
        .to(Address([8; 20]))
        .value(42)
        .data(vec![1, 2, 3])
        .sign(&PrivateKey::from_bytes(&[6; 32]));
    let seeds = vec![serde_json::to_vec(&TransactionJson::from(&tx)).unwrap()];
    seeds
}

#[test]
fn transaction_json() {
    run("tx", fuzzing::transaction_json, &tx_seeds(), 5_000);
}

fn light_seeds() -> Vec<Vec<u8>> {
    let (mut chain, block) = dev_chain_with_block();
    chain.apply_block(block).unwrap();
    let tip = chain.tip().clone();
    let seed = nexora::light::LightBlock {
        header: tip.header.clone(),
        commit: nexora::types::block::CommitInfo {
            height: tip.header.height,
            round: 0,
            block_hash: tip.hash(),
            signatures: Vec::new(),
        },
        voters: chain.tip_voters().clone(),
        next_validators: chain.validators.commitment(),
        scorer: nexora::crypto::Hash::ZERO,
        beacon: nexora::crypto::Hash::ZERO,
        total_burned: chain.total_burned(),
    };
    vec![seed.encode()]
}

#[test]
fn light_blocks() {
    run("light", fuzzing::light_block, &light_seeds(), 3_000);
}

/// Runs every target until `NEXORA_FUZZ_SECONDS` (default 60) pass. Inputs
/// that panic go to `NEXORA_FUZZ_OUT` (default `fuzz-crashes`), named by
/// target and hash; the run fails at the end if there were any. Seeded by
/// `NEXORA_FUZZ_SEED`, else the clock, and the seed is printed so a run can
/// be repeated.
#[test]
#[ignore]
fn soak() {
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    let env = |name: &str| std::env::var(name).ok();
    let seconds: u64 = env("NEXORA_FUZZ_SECONDS").map_or(60, |s| s.parse().unwrap());
    let out = std::path::PathBuf::from(env("NEXORA_FUZZ_OUT").unwrap_or("fuzz-crashes".into()));
    let seed: u64 = env("NEXORA_FUZZ_SEED").map_or_else(
        || {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos() as u64
        },
        |s| s.parse().unwrap(),
    );
    println!(
        "soak: seed {seed}, {seconds} s, crashes to {}",
        out.display()
    );

    type Target = (&'static str, fn(&[u8]), Vec<Vec<u8>>);
    let targets: Vec<Target> = vec![
        ("wire", fuzzing::wire_message, wire_seeds()),
        ("gossip", fuzzing::gossip_message, gossip_seeds()),
        ("block", fuzzing::block, block_seeds()),
        ("snapshot", fuzzing::snapshot, snapshot_seeds()),
        ("staking", fuzzing::staking_call, staking_seeds()),
        ("attest", fuzzing::attest_packet, attest_seeds()),
        ("tx", fuzzing::transaction_json, tx_seeds()),
        ("light", fuzzing::light_block, light_seeds()),
    ];

    // Panics are recorded, not printed: one bug would otherwise flood the log.
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));

    let mut rng = Lcg(seed | 1);
    let mut runs = vec![0u64; targets.len()];
    let mut crashes = 0u64;
    // Recent mutants per target, so edits stack deeper than one round.
    let mut recent: Vec<Vec<Vec<u8>>> = vec![Vec::new(); targets.len()];
    let start = Instant::now();
    let deadline = start + Duration::from_secs(seconds);
    let mut report = start + Duration::from_secs(600);
    while Instant::now() < deadline {
        for (i, (name, target, seeds)) in targets.iter().enumerate() {
            for _ in 0..200 {
                let input = match rng.below(8) {
                    0 => {
                        let len = rng.below(2_000);
                        rng.bytes(len)
                    }
                    1 | 2 if !recent[i].is_empty() => {
                        let base = recent[i][rng.below(recent[i].len())].clone();
                        rng.mutate(&base)
                    }
                    _ => {
                        let pick = rng.below(seeds.len());
                        rng.mutate(&seeds[pick])
                    }
                };
                let call = std::panic::AssertUnwindSafe(|| target(&input));
                if std::panic::catch_unwind(call).is_err() {
                    crashes += 1;
                    std::fs::create_dir_all(&out).unwrap();
                    let hash = nexora::crypto::Hash::compute(&input);
                    let path = out.join(format!("{name}-{}", &hash.to_hex()[..16]));
                    std::fs::write(&path, &input).unwrap();
                    println!("soak: {name} panicked, input saved to {}", path.display());
                }
                runs[i] += 1;
                if recent[i].len() < 64 {
                    recent[i].push(input);
                } else {
                    let slot = rng.below(64);
                    recent[i][slot] = input;
                }
            }
        }
        if Instant::now() >= report {
            report += Duration::from_secs(600);
            let total: u64 = runs.iter().sum();
            println!(
                "soak: {} min, {total} inputs, {crashes} crashes",
                start.elapsed().as_secs() / 60
            );
        }
    }
    std::panic::set_hook(hook);

    for ((name, _, _), n) in targets.iter().zip(&runs) {
        println!("soak: {name}: {n} inputs");
    }
    assert_eq!(crashes, 0, "inputs that panic are in {}", out.display());
}
