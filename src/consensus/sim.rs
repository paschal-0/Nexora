//! Deterministic consensus simulator.
//!
//! Runs N in-process [`ConsensusState`] nodes against a virtual clock and a
//! hostile network model: messages are dropped, delayed, duplicated, reordered
//! and partitioned until the global stabilisation time (GST), and delivered
//! within a bounded delay afterwards. Some validators are Byzantine (silent,
//! equivocating, voting for invalid blocks, or late), always holding less than
//! ⅓ of the voting power.
//!
//! Everything derives from one `u64` seed, so any failure replays exactly:
//! `nexora simulate --seed <seed>`.
//!
//! Invariants are checked as the run proceeds:
//! - **Agreement:** no two honest nodes commit different blocks at a height.
//! - **Validity:** honest nodes never commit a block marked invalid.
//! - **Certificates:** every commit carries signed precommits from more than
//!   ⅔ of the voting power.
//! - **Accountability:** no honest validator is ever reported as equivocating.
//! - **Liveness:** after GST, every honest node decides `heights_after_gst`
//!   more heights before the deadline.
//!
//! The node wrapper here stands in for the P3 network layer, and does the two
//! things gossip must: every node periodically re-sends its own messages for
//! its current and previous round (so drops before GST are eventually
//! repaired), and a node that hears from a peer stuck at an old height sends
//! it that height's commit certificate, as block sync would.

use crate::consensus::finality::{vote_sign_bytes, Vote, VoteType};
use crate::consensus::machine::{
    Action, ConsensusConfig, ConsensusState, Event, Message, Proposal, StakeWeightedSchedule,
    Timeout, VoterSet, NIL,
};
use crate::crypto::hash::Hash;
use crate::crypto::keys::PrivateKey;
use crate::crypto::Address;
use crate::encoding::Encoder;
use crate::types::block::CommitInfo;
use crate::types::validator::ValidatorId;
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::Arc;

const SIM_DOMAIN: &str = "nexora/sim/v1";

// ── Configuration ───────────────────────────────────────────────────────────

/// How a simulated validator behaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Behavior {
    Honest,
    /// Never sends anything.
    Silent,
    /// Sends conflicting proposals and votes to different halves of the
    /// network.
    Equivocator,
    /// Proposes invalid blocks and votes for invalid blocks.
    InvalidVoter,
    /// Follows the protocol, but its messages arrive far too late.
    Late,
}

impl Behavior {
    pub fn is_byzantine(self) -> bool {
        self != Behavior::Honest
    }
}

/// Link behaviour for one phase of the run.
#[derive(Debug, Clone, PartialEq)]
pub struct LinkParams {
    pub drop: f64,
    pub duplicate: f64,
    pub min_delay_ms: u64,
    pub max_delay_ms: u64,
}

/// Between `start_ms` and `end_ms`, nodes in different groups cannot talk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Partition {
    pub start_ms: u64,
    pub end_ms: u64,
    pub groups: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct SimConfig {
    pub seed: u64,
    pub stakes: Vec<u128>,
    pub behaviors: Vec<Behavior>,
    pub gst_ms: u64,
    pub before_gst: LinkParams,
    pub after_gst: LinkParams,
    /// Partitions; all heal by GST.
    pub partitions: Vec<Partition>,
    /// Extra delay, up to this much, on every message a `Late` node sends.
    pub late_extra_ms: u64,
    pub gossip_interval_ms: u64,
    /// Heights every honest node must decide after GST.
    pub heights_after_gst: u64,
    /// ...within this long after GST.
    pub liveness_budget_ms: u64,
    pub max_events: u64,
    pub consensus: ConsensusConfig,
}

impl SimConfig {
    /// A randomised scenario. Byzantine voting power is always below ⅓.
    pub fn random(seed: u64) -> Self {
        let mut rng = StdRng::seed_from_u64(seed);
        let n = rng.gen_range(4..=10);
        let stakes: Vec<u128> = (0..n).map(|_| rng.gen_range(1..=100)).collect();
        let total: u128 = stakes.iter().sum();

        let mut behaviors = vec![Behavior::Honest; n];
        if rng.gen_bool(0.9) {
            let mut order: Vec<usize> = (0..n).collect();
            order.shuffle(&mut rng);
            let mut byzantine = 0u128;
            for i in order {
                if (byzantine + stakes[i]) * 3 < total && rng.gen_bool(0.7) {
                    byzantine += stakes[i];
                    behaviors[i] = *[
                        Behavior::Silent,
                        Behavior::Equivocator,
                        Behavior::InvalidVoter,
                        Behavior::Late,
                    ]
                    .choose(&mut rng)
                    .expect("non-empty");
                }
            }
        }

        let gst_ms = rng.gen_range(0..=20_000);
        let before_gst = LinkParams {
            drop: rng.gen_range(0.0..0.4),
            duplicate: rng.gen_range(0.0..0.1),
            min_delay_ms: 0,
            max_delay_ms: rng.gen_range(200..=3_000),
        };
        let after_gst = LinkParams {
            drop: 0.0,
            duplicate: rng.gen_range(0.0..0.05),
            min_delay_ms: 1,
            max_delay_ms: rng.gen_range(20..=150),
        };
        let partitions = (0..rng.gen_range(0..=3))
            .filter(|_| gst_ms > 0)
            .map(|_| {
                let start_ms = rng.gen_range(0..gst_ms);
                let end_ms = (start_ms + rng.gen_range(500..=10_000)).min(gst_ms);
                let groups_n = rng.gen_range(2..=3);
                Partition {
                    start_ms,
                    end_ms,
                    groups: (0..n).map(|_| rng.gen_range(0..groups_n)).collect(),
                }
            })
            .collect();

        SimConfig {
            seed,
            stakes,
            behaviors,
            gst_ms,
            before_gst,
            after_gst,
            partitions,
            late_extra_ms: rng.gen_range(300..=3_000),
            gossip_interval_ms: 500,
            heights_after_gst: 3,
            liveness_budget_ms: 120_000,
            max_events: 3_000_000,
            consensus: ConsensusConfig {
                chain_id: "nexora-sim".into(),
                timeout_propose_ms: 500,
                timeout_propose_delta_ms: 100,
                timeout_prevote_ms: 200,
                timeout_prevote_delta_ms: 100,
                timeout_precommit_ms: 200,
                timeout_precommit_delta_ms: 100,
            },
        }
    }

    pub fn total_power(&self) -> u128 {
        self.stakes.iter().sum()
    }

    pub fn byzantine_power(&self) -> u128 {
        self.stakes
            .iter()
            .zip(&self.behaviors)
            .filter(|(_, b)| b.is_byzantine())
            .map(|(s, _)| s)
            .sum()
    }
}

// ── Results ─────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Violation {
    ConflictingCommits {
        height: u64,
        first: Hash,
        second: Hash,
    },
    InvalidBlockCommitted {
        height: u64,
        block_hash: Hash,
    },
    BadCommitCertificate {
        height: u64,
        reason: String,
    },
    FalseEvidence {
        validator: usize,
    },
    NoProgress {
        deadline_ms: u64,
        target_height: u64,
        honest_heights: Vec<u64>,
    },
    EventBudgetExhausted {
        events: u64,
    },
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Violation::ConflictingCommits {
                height,
                first,
                second,
            } => write!(
                f,
                "SAFETY: height {height} committed as both {first} and {second}"
            ),
            Violation::InvalidBlockCommitted { height, block_hash } => {
                write!(
                    f,
                    "VALIDITY: invalid block {block_hash} committed at height {height}"
                )
            }
            Violation::BadCommitCertificate { height, reason } => {
                write!(f, "CERTIFICATE: bad commit at height {height}: {reason}")
            }
            Violation::FalseEvidence { validator } => {
                write!(
                    f,
                    "ACCOUNTABILITY: honest validator {validator} reported as equivocating"
                )
            }
            Violation::NoProgress {
                deadline_ms,
                target_height,
                honest_heights,
            } => write!(
                f,
                "LIVENESS: honest nodes at heights {honest_heights:?}, \
                 not all at {target_height} by {deadline_ms} ms"
            ),
            Violation::EventBudgetExhausted { events } => {
                write!(f, "LIVENESS: event budget exhausted after {events} events")
            }
        }
    }
}

/// Summary of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimReport {
    pub seed: u64,
    pub validators: usize,
    pub byzantine: usize,
    /// Byzantine share of voting power, in basis points.
    pub byzantine_power_bps: u128,
    /// Lowest height every honest node has decided.
    pub honest_height: u64,
    pub max_commit_round: u32,
    pub end_ms: u64,
    pub events: u64,
    pub messages_sent: u64,
    pub messages_dropped: u64,
    pub equivocations_reported: u64,
    /// Digest of every honest commit `(time, node, height, block)`, in order.
    /// Equal digests mean identical runs.
    pub digest: Hash,
}

#[derive(Debug, Clone)]
pub struct SimFailure {
    pub violation: Violation,
    pub report: SimReport,
    /// Each node's behaviour and consensus state when the run stopped.
    pub nodes: Vec<String>,
}

impl fmt::Display for SimFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "seed {}: {}", self.report.seed, self.violation)
    }
}

/// Run one scenario to completion.
pub fn run(config: &SimConfig) -> Result<SimReport, Box<SimFailure>> {
    let mut sim = Sim::new(config.clone());
    let outcome = sim.run();
    let report = sim.report();
    match outcome {
        Ok(()) => Ok(report),
        Err(violation) => Err(Box::new(SimFailure {
            violation,
            report,
            nodes: sim
                .nodes
                .iter()
                .map(|n| format!("{:?} decided={} {:?}", n.behavior, n.decided, n.machine))
                .collect(),
        })),
    }
}

/// Aggregate over many seeds.
#[derive(Debug, Clone, Default)]
pub struct BatchSummary {
    pub runs: u64,
    pub failures: Vec<SimFailure>,
    pub runs_with_byzantine: u64,
    pub max_byzantine_power_bps: u128,
    pub partitioned_runs: u64,
    pub heights_decided: u64,
    pub max_commit_round: u32,
    pub events: u64,
    pub messages_sent: u64,
    pub messages_dropped: u64,
    pub equivocations_reported: u64,
}

impl BatchSummary {
    fn add(&mut self, cfg: &SimConfig, result: Result<SimReport, Box<SimFailure>>) {
        self.runs += 1;
        if cfg.byzantine_power() > 0 {
            self.runs_with_byzantine += 1;
        }
        if !cfg.partitions.is_empty() {
            self.partitioned_runs += 1;
        }
        let report = match result {
            Ok(report) => report,
            Err(failure) => {
                let report = failure.report.clone();
                self.failures.push(*failure);
                report
            }
        };
        self.max_byzantine_power_bps = self.max_byzantine_power_bps.max(report.byzantine_power_bps);
        self.heights_decided += report.honest_height;
        self.max_commit_round = self.max_commit_round.max(report.max_commit_round);
        self.events += report.events;
        self.messages_sent += report.messages_sent;
        self.messages_dropped += report.messages_dropped;
        self.equivocations_reported += report.equivocations_reported;
    }

    fn merge(&mut self, other: BatchSummary) {
        self.runs += other.runs;
        self.failures.extend(other.failures);
        self.runs_with_byzantine += other.runs_with_byzantine;
        self.max_byzantine_power_bps = self
            .max_byzantine_power_bps
            .max(other.max_byzantine_power_bps);
        self.partitioned_runs += other.partitioned_runs;
        self.heights_decided += other.heights_decided;
        self.max_commit_round = self.max_commit_round.max(other.max_commit_round);
        self.events += other.events;
        self.messages_sent += other.messages_sent;
        self.messages_dropped += other.messages_dropped;
        self.equivocations_reported += other.equivocations_reported;
    }
}

/// Run `SimConfig::random(seed)` for every seed in `seeds`, on `threads`
/// threads. Failures are sorted by seed.
pub fn run_seeds(seeds: std::ops::Range<u64>, threads: usize) -> BatchSummary {
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
    let next = AtomicU64::new(seeds.start);
    let end = seeds.end;
    let mut total = BatchSummary::default();
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..threads.max(1))
            .map(|_| {
                scope.spawn(|| {
                    let mut local = BatchSummary::default();
                    loop {
                        let seed = next.fetch_add(1, AtomicOrdering::Relaxed);
                        if seed >= end {
                            return local;
                        }
                        let cfg = SimConfig::random(seed);
                        local.add(&cfg, run(&cfg));
                    }
                })
            })
            .collect();
        for worker in workers {
            total.merge(worker.join().expect("simulation thread panicked"));
        }
    });
    total.failures.sort_by_key(|f| f.report.seed);
    total
}

// ── Engine ──────────────────────────────────────────────────────────────────

/// What travels between simulated nodes: consensus messages, and the commit
/// certificates block sync hands to nodes that fell behind.
#[derive(Clone)]
enum Wire {
    Msg(Message),
    Polka {
        proposal: Proposal,
        prevotes: Vec<Vote>,
    },
    Commit(CommitInfo),
}

enum Payload {
    Deliver { from: usize, to: usize, wire: Wire },
    Timer { node: usize, timeout: Timeout },
    Gossip { node: usize },
    Gst,
}

struct Scheduled {
    at: u64,
    seq: u64,
    payload: Payload,
}

impl PartialEq for Scheduled {
    fn eq(&self, other: &Self) -> bool {
        (self.at, self.seq) == (other.at, other.seq)
    }
}
impl Eq for Scheduled {}
impl PartialOrd for Scheduled {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Scheduled {
    /// Reversed: `BinaryHeap` is a max-heap and we want the earliest first.
    fn cmp(&self, other: &Self) -> Ordering {
        (other.at, other.seq).cmp(&(self.at, self.seq))
    }
}

struct Node {
    key: PrivateKey,
    behavior: Behavior,
    machine: ConsensusState,
    /// What we sent at the current height, and to whom (`None`: everyone).
    sent: Vec<(Option<usize>, Message)>,
    /// The certificate for each height we decided, for catching peers up.
    commits: BTreeMap<u64, CommitInfo>,
    decided: u64,
    last_catchup: HashMap<(usize, u64), u64>,
}

struct Sim {
    cfg: SimConfig,
    rng: StdRng,
    now: u64,
    seq: u64,
    queue: BinaryHeap<Scheduled>,
    nodes: Vec<Node>,
    voters: VoterSet,
    index: HashMap<ValidatorId, usize>,
    invalid: HashSet<Hash>,
    decisions: BTreeMap<u64, Hash>,
    target: Option<u64>,
    // Counters.
    events: u64,
    sent: u64,
    dropped: u64,
    equivocations: u64,
    max_round: u32,
    digest: Hash,
}

fn tagged_hash(parts: &[u64], extra: &Hash) -> Hash {
    let mut e = Encoder::new(SIM_DOMAIN);
    for p in parts {
        e.u64(*p);
    }
    e.hash(extra);
    e.digest()
}

impl Sim {
    fn new(cfg: SimConfig) -> Self {
        // Separate stream from `SimConfig::random`, so tweaking a config by
        // hand does not reshuffle the network.
        let rng = StdRng::seed_from_u64(cfg.seed ^ 0x9e37_79b9_7f4a_7c15);
        let keys: Vec<PrivateKey> = (0..cfg.stakes.len())
            .map(|i| PrivateKey::from_bytes(tagged_hash(&[cfg.seed, i as u64], &NIL).as_bytes()))
            .collect();
        let ids: Vec<ValidatorId> = keys
            .iter()
            .map(|k| ValidatorId::from_address(Address::from_public_key(&k.public_key())))
            .collect();
        let voters = VoterSet::new(ids.iter().copied().zip(cfg.stakes.iter().copied()));
        let schedule = Arc::new(StakeWeightedSchedule::new(cfg.consensus.chain_id.clone()));
        let nodes = keys
            .into_iter()
            .zip(&cfg.behaviors)
            .map(|(key, behavior)| Node {
                machine: ConsensusState::new(
                    cfg.consensus.clone(),
                    Some(key.clone()),
                    schedule.clone(),
                ),
                key,
                behavior: *behavior,
                sent: Vec::new(),
                commits: BTreeMap::new(),
                decided: 0,
                last_catchup: HashMap::new(),
            })
            .collect();
        Sim {
            index: ids.iter().enumerate().map(|(i, id)| (*id, i)).collect(),
            cfg,
            rng,
            now: 0,
            seq: 0,
            queue: BinaryHeap::new(),
            nodes,
            voters,
            invalid: HashSet::new(),
            decisions: BTreeMap::new(),
            target: None,
            events: 0,
            sent: 0,
            dropped: 0,
            equivocations: 0,
            max_round: 0,
            digest: NIL,
        }
    }

    fn schedule(&mut self, at: u64, payload: Payload) {
        self.seq += 1;
        self.queue.push(Scheduled {
            at,
            seq: self.seq,
            payload,
        });
    }

    fn honest(&self) -> impl Iterator<Item = &Node> {
        self.nodes.iter().filter(|n| n.behavior == Behavior::Honest)
    }

    fn run(&mut self) -> Result<(), Violation> {
        for i in 0..self.nodes.len() {
            if self.nodes[i].behavior == Behavior::Silent {
                continue;
            }
            let voters = self.voters.clone();
            self.feed(i, Event::NewHeight { height: 1, voters })?;
            let first = self.rng.gen_range(0..self.cfg.gossip_interval_ms);
            self.schedule(first, Payload::Gossip { node: i });
        }
        self.schedule(self.cfg.gst_ms, Payload::Gst);
        let deadline = self.cfg.gst_ms + self.cfg.liveness_budget_ms;

        while let Some(next) = self.queue.pop() {
            self.now = next.at;
            self.events += 1;
            if self.events > self.cfg.max_events {
                return Err(Violation::EventBudgetExhausted {
                    events: self.events,
                });
            }
            if let Some(target) = self.target {
                if self.honest().all(|n| n.decided >= target) {
                    return Ok(());
                }
                if self.now > deadline {
                    return Err(Violation::NoProgress {
                        deadline_ms: deadline,
                        target_height: target,
                        honest_heights: self.honest().map(|n| n.decided).collect(),
                    });
                }
            }
            match next.payload {
                Payload::Deliver { from, to, wire } => self.deliver(from, to, wire)?,
                Payload::Timer { node, timeout } => self.feed(node, Event::Timeout(timeout))?,
                Payload::Gossip { node } => {
                    self.gossip(node);
                    let at = self.now + self.cfg.gossip_interval_ms;
                    self.schedule(at, Payload::Gossip { node });
                }
                Payload::Gst => {
                    let top = self.honest().map(|n| n.decided).max().unwrap_or(0);
                    self.target = Some(top + self.cfg.heights_after_gst);
                }
            }
        }
        unreachable!("gossip timers keep the queue non-empty")
    }

    /// Step node `i`'s machine and carry out everything that follows.
    fn feed(&mut self, i: usize, event: Event) -> Result<(), Violation> {
        let mut work: VecDeque<Action> = self.nodes[i].machine.step(self.now, event).into();
        while let Some(action) = work.pop_front() {
            match action {
                Action::Broadcast(msg) => self.broadcast(i, msg),
                Action::RequestValue { height, round } => {
                    let block_hash = if self.nodes[i].behavior == Behavior::InvalidVoter {
                        self.bad_value(height, round, i)
                    } else {
                        tagged_hash(&[1, height, round as u64, i as u64], &NIL)
                    };
                    let event = Event::ProposeValue {
                        height,
                        round,
                        block_hash,
                    };
                    work.extend(self.nodes[i].machine.step(self.now, event));
                }
                Action::SetTimer { timeout, after_ms } => {
                    self.schedule(self.now + after_ms, Payload::Timer { node: i, timeout })
                }
                Action::Commit {
                    height,
                    block_hash,
                    commit,
                } => {
                    self.on_commit(i, height, block_hash, &commit)?;
                    let voters = self.voters.clone();
                    let event = Event::NewHeight {
                        height: height + 1,
                        voters,
                    };
                    work.extend(self.nodes[i].machine.step(self.now, event));
                }
                Action::Equivocation(evidence) => {
                    if self.nodes[i].behavior == Behavior::Honest {
                        self.equivocations += 1;
                        let offender = self.index[&evidence.offender()];
                        // Byzantine nodes may well have signed twice (an
                        // invalid-voter's machine signs the honest vote it
                        // then replaces); only honest ones must never be.
                        if self.nodes[offender].behavior == Behavior::Honest {
                            return Err(Violation::FalseEvidence {
                                validator: offender,
                            });
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn bad_value(&mut self, height: u64, round: u32, i: usize) -> Hash {
        let hash = tagged_hash(&[2, height, round as u64, i as u64], &NIL);
        self.invalid.insert(hash);
        hash
    }

    fn on_commit(
        &mut self,
        i: usize,
        height: u64,
        block_hash: Hash,
        commit: &CommitInfo,
    ) -> Result<(), Violation> {
        let node = &mut self.nodes[i];
        node.commits.insert(height, commit.clone());
        node.decided = height;
        node.sent.clear();
        if node.behavior != Behavior::Honest {
            return Ok(());
        }

        self.max_round = self.max_round.max(commit.round);
        self.digest = Hash::combine(
            &self.digest,
            &tagged_hash(&[3, self.now, i as u64, height], &block_hash),
        );
        if self.invalid.contains(&block_hash) {
            return Err(Violation::InvalidBlockCommitted { height, block_hash });
        }
        match self.decisions.get(&height) {
            Some(first) if *first != block_hash => Err(Violation::ConflictingCommits {
                height,
                first: *first,
                second: block_hash,
            }),
            Some(_) => Ok(()),
            None => {
                self.check_certificate(commit)?;
                self.decisions.insert(height, block_hash);
                Ok(())
            }
        }
    }

    /// Every signature valid, no duplicate signer, more than ⅔ of the power.
    fn check_certificate(&self, commit: &CommitInfo) -> Result<(), Violation> {
        let bad = |reason: &str| Violation::BadCommitCertificate {
            height: commit.height,
            reason: reason.into(),
        };
        let mut seen = HashSet::new();
        let mut power = 0u128;
        for sig in &commit.signatures {
            if !seen.insert(sig.validator) {
                return Err(bad("duplicate signer"));
            }
            let Some(&i) = self.index.get(&sig.validator) else {
                return Err(bad("unknown signer"));
            };
            let bytes = vote_sign_bytes(
                &self.cfg.consensus.chain_id,
                VoteType::Precommit,
                commit.height,
                commit.round,
                &commit.block_hash,
                sig.timestamp,
            );
            if !self.nodes[i]
                .key
                .public_key()
                .verify(&bytes, &sig.signature)
            {
                return Err(bad("invalid signature"));
            }
            power += self.voters.power(&sig.validator);
        }
        if !self.voters.is_quorum(power) {
            return Err(bad("insufficient voting power"));
        }
        Ok(())
    }

    /// Send our own message, twisted according to our behaviour.
    fn broadcast(&mut self, i: usize, msg: Message) {
        let chain_id = self.cfg.consensus.chain_id.clone();
        match self.nodes[i].behavior {
            Behavior::Silent => {}
            Behavior::Honest | Behavior::Late => {
                self.nodes[i].sent.push((None, msg.clone()));
                self.send_all(i, &msg);
            }
            Behavior::InvalidVoter => {
                let msg = match msg {
                    Message::Vote(v) => {
                        let bad = self.bad_value(v.height, v.round, i);
                        let key = &self.nodes[i].key;
                        Message::Vote(Vote::sign(
                            key,
                            &chain_id,
                            v.vote_type,
                            v.height,
                            v.round,
                            bad,
                            v.timestamp,
                        ))
                    }
                    proposal => proposal,
                };
                self.nodes[i].sent.push((None, msg.clone()));
                self.send_all(i, &msg);
            }
            Behavior::Equivocator => {
                let key = self.nodes[i].key.clone();
                let alt = |hash: &Hash| tagged_hash(&[4, i as u64], hash);
                let twin = match &msg {
                    Message::Vote(v) => Message::Vote(Vote::sign(
                        &key,
                        &chain_id,
                        v.vote_type,
                        v.height,
                        v.round,
                        alt(&v.block_hash),
                        v.timestamp,
                    )),
                    Message::Proposal(p) => Message::Proposal(Proposal::sign(
                        &key,
                        &chain_id,
                        p.height,
                        p.round,
                        alt(&p.block_hash),
                        p.pol_round,
                        p.timestamp,
                    )),
                };
                for to in 0..self.nodes.len() {
                    if to == i {
                        continue;
                    }
                    let m = if self.rng.gen_bool(0.5) { &msg } else { &twin };
                    self.nodes[i].sent.push((Some(to), m.clone()));
                    self.send(i, to, m.clone());
                }
            }
        }
    }

    fn send_all(&mut self, from: usize, msg: &Message) {
        for to in 0..self.nodes.len() {
            if to != from {
                self.send(from, to, msg.clone());
            }
        }
    }

    /// Put one message on the wire, subject to the network model.
    fn send(&mut self, from: usize, to: usize, msg: Message) {
        self.transmit(from, to, Wire::Msg(msg));
    }

    fn transmit(&mut self, from: usize, to: usize, wire: Wire) {
        self.sent += 1;
        let before_gst = self.now < self.cfg.gst_ms;
        let link = if before_gst {
            &self.cfg.before_gst
        } else {
            &self.cfg.after_gst
        };
        let (drop, duplicate, lo, hi) = (
            link.drop,
            link.duplicate,
            link.min_delay_ms,
            link.max_delay_ms,
        );
        let now = self.now;
        let cut = before_gst
            && self
                .cfg
                .partitions
                .iter()
                .any(|p| p.start_ms <= now && now < p.end_ms && p.groups[from] != p.groups[to]);
        if cut || self.rng.gen_bool(drop) {
            self.dropped += 1;
            return;
        }
        let copies = if self.rng.gen_bool(duplicate) { 2 } else { 1 };
        for _ in 0..copies {
            let mut delay = self.rng.gen_range(lo..=hi);
            if self.nodes[from].behavior == Behavior::Late {
                delay += self.rng.gen_range(0..=self.cfg.late_extra_ms);
            }
            self.schedule(
                now + delay,
                Payload::Deliver {
                    from,
                    to,
                    wire: wire.clone(),
                },
            );
        }
    }

    fn deliver(&mut self, from: usize, to: usize, wire: Wire) -> Result<(), Violation> {
        if self.nodes[to].behavior == Behavior::Silent {
            return Ok(());
        }
        let msg = match wire {
            Wire::Commit(commit) => return self.feed(to, Event::Commit(commit)),
            Wire::Polka { proposal, prevotes } => {
                let valid = !self.invalid.contains(&proposal.block_hash);
                let event = Event::Polka {
                    proposal,
                    valid,
                    prevotes,
                };
                return self.feed(to, event);
            }
            Wire::Msg(msg) => msg,
        };
        let height = msg.height();
        if height < self.nodes[to].machine.height() {
            self.catch_up(to, from, height);
            return Ok(());
        }
        let event = match msg {
            Message::Proposal(proposal) => Event::Proposal {
                valid: !self.invalid.contains(&proposal.block_hash),
                proposal,
            },
            Message::Vote(vote) => Event::Vote(vote),
        };
        self.feed(to, event)
    }

    /// `peer` is still at `height`, which node `i` has decided: send it that
    /// height's commit certificate, at most once per gossip interval.
    fn catch_up(&mut self, i: usize, peer: usize, height: u64) {
        let interval = self.cfg.gossip_interval_ms;
        let now = self.now;
        let Some(commit) = self.nodes[i].commits.get(&height).cloned() else {
            return;
        };
        let last = self.nodes[i].last_catchup.get(&(peer, height)).copied();
        if last.is_some_and(|t| now < t + interval) {
            return;
        }
        self.nodes[i].last_catchup.insert((peer, height), now);
        self.transmit(i, peer, Wire::Commit(commit));
    }

    /// Re-send our messages for the current and the previous round, and the
    /// proof of lock behind our valid value.
    ///
    /// The previous round matters: peers still in it need our votes there to
    /// reach the quorum that lets them leave it. Two rounds back is never
    /// needed, because a node only gets two rounds ahead of peers through a
    /// quorum whose honest part (more than ⅓) also pulls those peers forward
    /// (line 55). The proof of lock carries what older rounds still matter
    /// for: which block a locked node will accept.
    fn gossip(&mut self, i: usize) {
        let node = &self.nodes[i];
        let round = node.machine.round();
        let out: Vec<(Option<usize>, Message)> = node
            .sent
            .iter()
            .filter(|(_, m)| m.round() + 1 >= round)
            .cloned()
            .collect();
        let polka = node.machine.proof_of_lock();
        for (to, msg) in out {
            match to {
                Some(to) => self.send(i, to, msg),
                None => self.send_all(i, &msg),
            }
        }
        if let Some((proposal, prevotes)) = polka {
            for to in 0..self.nodes.len() {
                if to != i {
                    let wire = Wire::Polka {
                        proposal: proposal.clone(),
                        prevotes: prevotes.clone(),
                    };
                    self.transmit(i, to, wire);
                }
            }
        }
    }

    fn report(&self) -> SimReport {
        let total = self.cfg.total_power();
        SimReport {
            seed: self.cfg.seed,
            validators: self.nodes.len(),
            byzantine: self
                .cfg
                .behaviors
                .iter()
                .filter(|b| b.is_byzantine())
                .count(),
            byzantine_power_bps: if total == 0 {
                0
            } else {
                self.cfg.byzantine_power() * 10_000 / total
            },
            honest_height: self.honest().map(|n| n.decided).min().unwrap_or(0),
            max_commit_round: self.max_round,
            end_ms: self.now,
            events: self.events,
            messages_sent: self.sent,
            messages_dropped: self.dropped,
            equivocations_reported: self.equivocations,
            digest: self.digest,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn calm(seed: u64, behaviors: Vec<Behavior>) -> SimConfig {
        let mut cfg = SimConfig::random(seed);
        cfg.stakes = vec![10; behaviors.len()];
        cfg.behaviors = behaviors;
        cfg.gst_ms = 0;
        cfg.partitions.clear();
        cfg
    }

    #[test]
    fn honest_network_decides() {
        let report = run(&calm(1, vec![Behavior::Honest; 4])).unwrap();
        assert!(report.honest_height >= 3, "{report:?}");
        assert_eq!(report.byzantine, 0);
    }

    #[test]
    fn same_seed_same_run() {
        let a = run(&SimConfig::random(42)).unwrap();
        let b = run(&SimConfig::random(42)).unwrap();
        assert_eq!(a, b);
        let c = run(&SimConfig::random(43)).unwrap();
        assert_ne!(a.digest, c.digest);
    }

    #[test]
    fn random_configs_keep_byzantine_power_below_a_third() {
        for seed in 0..500 {
            let cfg = SimConfig::random(seed);
            assert!(cfg.byzantine_power() * 3 < cfg.total_power(), "seed {seed}");
            assert!(cfg.partitions.iter().all(|p| p.end_ms <= cfg.gst_ms));
        }
    }

    #[test]
    fn each_byzantine_behaviour_is_survived() {
        use Behavior::*;
        for (seed, bad) in [Silent, Equivocator, InvalidVoter, Late]
            .into_iter()
            .enumerate()
        {
            let cfg = calm(seed as u64, vec![Honest, Honest, Honest, bad]);
            let report = run(&cfg).unwrap_or_else(|f| panic!("{bad:?}: {f}"));
            assert!(report.honest_height >= 3);
        }
    }

    #[test]
    fn equivocation_is_detected() {
        use Behavior::*;
        let reported: u64 = (0..5)
            .map(|seed| {
                let cfg = calm(seed, vec![Honest, Honest, Honest, Equivocator]);
                run(&cfg).unwrap().equivocations_reported
            })
            .sum();
        assert!(reported > 0);
    }

    #[test]
    fn a_third_byzantine_power_breaks_liveness_as_expected() {
        // Sanity check of the checker: with exactly ⅓ silent, the honest ⅔ is
        // not a quorum and nothing can be decided.
        use Behavior::*;
        let mut cfg = calm(7, vec![Honest, Honest, Silent]);
        cfg.liveness_budget_ms = 20_000;
        let failure = run(&cfg).unwrap_err();
        assert!(matches!(failure.violation, Violation::NoProgress { .. }));
    }

    #[test]
    fn random_seeds_hold_every_invariant() {
        // CI runs thousands more in release mode: `nexora simulate`.
        let summary = run_seeds(0..48, 4);
        if let Some(failure) = summary.failures.first() {
            panic!("{failure}\n{:?}\n{:#?}", failure.report, failure.nodes);
        }
        assert_eq!(summary.runs, 48);
        assert!(summary.runs_with_byzantine > 0 && summary.partitioned_runs > 0);
    }
}
