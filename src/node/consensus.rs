//! The consensus driver: runs the P2 state machine against the real chain.
//!
//! [`Driver`] owns a [`ConsensusState`] and does everything the state machine
//! leaves to its caller, exactly as `consensus::sim` does in-process:
//!
//! - **Authenticates** every proposal and vote against the validator set
//!   before the machine sees it.
//! - **Validates** proposed blocks with the chain, building ours when we lead.
//! - **Runs timers** and paces heights: after a commit it waits
//!   `commit_wait_ms` before starting the next height, which sets block time.
//! - **Gossips**: it re-sends its messages for the current and previous round
//!   and its proof of lock, and announces its height.
//! - **Syncs**: a node that falls behind fetches blocks with their commits.
//!
//! It does no I/O. Inputs are method calls stamped with the current time;
//! outputs are [`Outbound`] messages the caller delivers. The network service
//! (`node::network`) and the in-memory test network both drive it this way.
//! `P` identifies a peer, whatever the transport calls it.
//!
//! ## Slots and rounds
//!
//! Round `r` of the next height is proposed by the PoRA leader of slot
//! `tip.slot + 1 + r` (see `Blockchain::leader_for_round`): a failed round
//! hands over to the next slot's leader.

use crate::chain::Blockchain;
use crate::consensus::machine::{
    Action, ConsensusConfig, ConsensusState, Event, Message, Proposal, ProposerSchedule, Timeout,
    VoterSet,
};
use crate::consensus::{Vote, VoteType};
use crate::crypto::{Hash, PrivateKey, PublicKey, Signature};
use crate::node::metrics::{FinalizedBlock, Metrics};
use crate::node::runtime::SharedChain;
use crate::signer::{GuardStatus, LocalSigner, Observation, SignRequest, Signed, Signer};
use crate::storage::Storage;
use crate::types::block::{Block, CommitInfo};
use crate::types::transaction::SignedTransaction;
use crate::types::validator::ValidatorId;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::fmt::Debug;
use std::hash::Hash as StdHash;
use std::sync::{Arc, Mutex, MutexGuard};

/// Most blocks one sync response carries.
pub const MAX_SYNC_BLOCKS: u32 = 64;

/// Proposals for the height after next that we hold until we get there.
const MAX_EARLY_MESSAGES: usize = 256;
/// Bound on relayed-message keys kept per height.
const MAX_RELAYED_PER_HEIGHT: usize = 65_536;

// ── Wire types ──────────────────────────────────────────────────────────────

/// Gossip between nodes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum NetMessage {
    /// A proposal, with the block it proposes.
    Proposal {
        proposal: Proposal,
        block: Block,
    },
    Vote(Vote),
    /// A proof of lock (see `consensus::machine::Event::Polka`).
    Polka {
        proposal: Proposal,
        block: Block,
        prevotes: Vec<Vote>,
    },
    /// The sender's last committed height.
    Status {
        height: u64,
    },
    Transaction(SignedTransaction),
}

impl NetMessage {
    fn round(&self) -> Option<u32> {
        match self {
            NetMessage::Proposal { proposal, .. } | NetMessage::Polka { proposal, .. } => {
                Some(proposal.round)
            }
            NetMessage::Vote(vote) => Some(vote.round),
            _ => None,
        }
    }
}

/// Ask a peer for committed blocks starting at `from_height`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncRequest {
    pub from_height: u64,
    pub max_blocks: u32,
}

/// Committed blocks in height order. Each block's commit is in the next
/// block's `last_commit`; `commit` proves the last one.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SyncResponse {
    pub blocks: Vec<Block>,
    pub commit: Option<CommitInfo>,
}

/// What the driver wants sent.
#[derive(Debug, Clone)]
pub enum Outbound<P> {
    Broadcast(NetMessage),
    Send(P, NetMessage),
    Sync(P, SyncRequest),
    /// Forward a peer's message to every other peer (relaying nodes only).
    Relay(P, NetMessage),
}

/// What a received message turned out to be, for gossip validation and
/// peer scoring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Authentic and for the height in progress: worth forwarding.
    Accept,
    /// Harmless but not worth forwarding: a duplicate, another height, an
    /// unknown signer (the validator set may have changed), a status.
    Ignore,
    /// Provably bad: a forged signature or a block that does not match its
    /// proposal. Whoever sent it is misbehaving or forwarding garbage.
    Reject,
}

// ── Configuration ───────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverConfig {
    pub consensus: ConsensusConfig,
    /// Pause after a commit before the next height starts: the block time.
    pub commit_wait_ms: u64,
    pub gossip_interval_ms: u64,
    /// Sync from a peer that is exactly one height ahead only once we have
    /// been stuck this long (one height ahead is normal: it committed first).
    pub sync_patience_ms: u64,
    /// Forward other nodes' proposals, votes and transactions to our other
    /// peers, once each. Off in the validator full mesh, where every message
    /// arrives in one hop; on for sentries, which stand between their
    /// validator and the rest of the network.
    pub relay: bool,
}

impl DriverConfig {
    /// Timeouts derived from the chain's slot duration.
    pub fn for_chain(chain_id: &str, slot_duration_ms: u64) -> Self {
        let slot = slot_duration_ms.max(100);
        DriverConfig {
            consensus: ConsensusConfig {
                chain_id: chain_id.to_string(),
                timeout_propose_ms: slot,
                timeout_propose_delta_ms: slot / 2,
                timeout_prevote_ms: slot / 2,
                timeout_prevote_delta_ms: slot / 4,
                timeout_precommit_ms: slot / 2,
                timeout_precommit_delta_ms: slot / 4,
            },
            commit_wait_ms: slot,
            gossip_interval_ms: (slot / 2).clamp(100, 1_000),
            sync_patience_ms: slot * 4,
            relay: false,
        }
    }
}

// ── Proposer schedule ───────────────────────────────────────────────────────

/// PoRA proposer for `(height, round)`, read from the chain and cached.
struct PoraSchedule<S: Storage> {
    chain: SharedChain<S>,
    cache: Mutex<(u64, HashMap<u32, Option<ValidatorId>>)>,
}

impl<S: Storage + Send + 'static> ProposerSchedule for PoraSchedule<S> {
    fn proposer(&self, height: u64, round: u32, _voters: &VoterSet) -> Option<ValidatorId> {
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.0 != height {
            *cache = (height, HashMap::new());
        }
        if let Some(leader) = cache.1.get(&round) {
            return *leader;
        }
        let chain = self.chain.lock().unwrap_or_else(|e| e.into_inner());
        if chain.height() + 1 != height {
            // Not our next height: don't cache a guess.
            return None;
        }
        let leader = chain.leader_for_round(round);
        drop(chain);
        cache.1.insert(round, leader);
        leader
    }
}

/// How often a refused signature is retried while its round lasts.
const SIGN_RETRY_MS: u64 = 250;

/// How often a node that needs upgrading says so.
const UPGRADE_WARN_MS: u64 = 30_000;

/// Logs and counts what the signer refuses (the machine just sits those
/// steps out).
struct Reporting {
    inner: Arc<dyn Signer>,
    metrics: Arc<Metrics>,
    /// The last refusal logged, and when: a signer that is down refuses
    /// every step, which is worth one line every few seconds, not each.
    last_logged: Mutex<Option<(String, std::time::Instant)>>,
}

impl Reporting {
    fn log_refusal(&self, request: &SignRequest, reason: &str) {
        let mut last = self.last_logged.lock().unwrap_or_else(|e| e.into_inner());
        let repeat = last.as_ref().is_some_and(|(r, at)| {
            r == reason && at.elapsed() < std::time::Duration::from_secs(10)
        });
        if !repeat {
            log::warn!("not signing {}: {reason}", describe(request));
            *last = Some((reason.to_string(), std::time::Instant::now()));
        }
    }
}

impl Signer for Reporting {
    fn public_key(&self) -> PublicKey {
        self.inner.public_key()
    }

    fn sign(&self, request: &SignRequest) -> Result<Signed, String> {
        self.inner.sign(request).inspect_err(|reason| {
            self.log_refusal(request, reason);
            self.metrics.sign_refused();
        })
    }

    fn observe(&self, observation: &Observation) -> Result<GuardStatus, String> {
        self.inner.observe(observation)
    }
}

fn describe(request: &SignRequest) -> String {
    match request {
        SignRequest::Proposal { height, round, .. } => {
            format!("proposal at height {height} round {round}")
        }
        SignRequest::Vote {
            vote_type,
            height,
            round,
            ..
        } => format!("{vote_type:?} at height {height} round {round}"),
        SignRequest::Header(header) => format!("block header at height {}", header.height),
        SignRequest::Vrf { slot, .. } => format!("VRF proof for slot {slot}"),
        SignRequest::Attestation { epoch, .. } => format!("attestation answer (epoch {epoch})"),
    }
}

// ── Driver ──────────────────────────────────────────────────────────────────

pub struct Driver<S: Storage, P> {
    chain: SharedChain<S>,
    /// Signs with our validator key: in this process or a remote signer.
    signer: Option<Arc<dyn Signer>>,
    machine: ConsensusState,
    config: DriverConfig,

    /// Blocks proposed at the current height, by hash.
    blocks: HashMap<Hash, Block>,
    validity: HashMap<Hash, bool>,
    /// Digests of messages whose signatures we already checked.
    verified: HashSet<Hash>,
    /// Proposals for a later height, replayed when we get there.
    early: Vec<(P, NetMessage)>,
    /// A decision whose block we have not received yet.
    pending_commit: Option<CommitInfo>,

    timers: BinaryHeap<Reverse<(u64, u64, Timeout)>>,
    timer_seq: u64,
    /// When the next height starts (during the commit wait).
    next_height_at: Option<u64>,
    next_gossip: u64,
    /// Our messages at the current height.
    sent: Vec<NetMessage>,

    peer_heights: HashMap<P, u64>,
    height_since: u64,
    sync_in_flight: Option<u64>,
    /// Who the sync request in flight went to.
    sync_target: Option<P>,
    /// Peers that answered a sync request from our height with nothing
    /// (they pruned those blocks), keyed to that height: skipped until we
    /// move on.
    sync_gaps: HashMap<P, u64>,
    /// The height we last warned that no peer can serve.
    sync_stuck_warned: u64,

    outbox: Vec<Outbound<P>>,
    metrics: Arc<Metrics>,
    /// Messages relayed at `relayed_height` (see `DriverConfig::relay`).
    relayed: HashSet<Vec<u8>>,
    relayed_height: u64,
    /// Our validator id, if we hold a key.
    me: Option<ValidatorId>,
    /// The double-sign guard's state, as the signer last reported it.
    guard_status: GuardStatus,
    /// A block we failed to build for our own proposal, `(height, round)`.
    value_wanted: Option<(u64, u32)>,
    /// When to retry what the signer refused (a proposal block, or the
    /// machine's unsigned step); `None` when nothing waits or at once.
    retry_at: Option<u64>,
    /// When we last said this release cannot follow the chain's protocol.
    upgrade_warned_at: Option<u64>,
}

impl<S, P> Driver<S, P>
where
    S: Storage + Send + 'static,
    P: Clone + Eq + StdHash + Debug,
{
    /// `key` is our validator key, or `None` for a node that follows
    /// consensus without voting.
    pub fn new(chain: SharedChain<S>, key: Option<PrivateKey>, config: DriverConfig) -> Self {
        let chain_id = config.consensus.chain_id.clone();
        let signer =
            key.map(|key| Arc::new(LocalSigner::in_memory(key, &chain_id)) as Arc<dyn Signer>);
        Self::with_signer(chain, signer, config)
    }

    /// `signer` signs with our validator key (`None` for an observer). It
    /// guards against double signing itself (see `crate::signer`).
    pub fn with_signer(
        chain: SharedChain<S>,
        signer: Option<Arc<dyn Signer>>,
        config: DriverConfig,
    ) -> Self {
        let schedule = PoraSchedule {
            chain: chain.clone(),
            cache: Mutex::new((0, HashMap::new())),
        };
        let metrics = Arc::new(Metrics::new());
        let me = signer.as_ref().map(|s| s.validator_id());
        let signer = signer.map(|inner| {
            Arc::new(Reporting {
                inner,
                metrics: metrics.clone(),
                last_logged: Mutex::new(None),
            }) as Arc<dyn Signer>
        });
        let guard_status = signer
            .as_ref()
            .and_then(|s| s.observe(&Observation::Status).ok())
            .unwrap_or_default();
        let machine = ConsensusState::with_signer(
            config.consensus.clone(),
            signer.clone(),
            std::sync::Arc::new(schedule),
        );
        Driver {
            chain,
            signer,
            machine,
            config,
            blocks: HashMap::new(),
            validity: HashMap::new(),
            verified: HashSet::new(),
            early: Vec::new(),
            pending_commit: None,
            timers: BinaryHeap::new(),
            timer_seq: 0,
            next_height_at: None,
            next_gossip: 0,
            sent: Vec::new(),
            peer_heights: HashMap::new(),
            height_since: 0,
            sync_in_flight: None,
            sync_target: None,
            sync_gaps: HashMap::new(),
            sync_stuck_warned: 0,
            outbox: Vec::new(),
            metrics,
            relayed: HashSet::new(),
            relayed_height: 0,
            me,
            guard_status,
            value_wanted: None,
            retry_at: None,
            upgrade_warned_at: None,
        }
    }

    /// Whether a refused signature waits to be retried.
    fn signing_pending(&self) -> bool {
        let wanted = self
            .value_wanted
            .is_some_and(|w| w == (self.machine.height(), self.machine.round()));
        wanted || self.machine.has_unsigned()
    }

    /// Retry what the signer refused, while it is still for the current
    /// round. Without this, a validator whose signer blinked would sit the
    /// round out, and a lone validator would stall for good.
    fn retry_signing(&mut self, now: u64) {
        if !self.signing_pending() {
            self.value_wanted = None;
            self.retry_at = None;
            return;
        }
        if self.retry_at.is_some_and(|at| now < at) {
            return;
        }
        if let Some((height, round)) = self.value_wanted.take() {
            if (height, round) == (self.machine.height(), self.machine.round()) {
                self.run_actions(now, vec![Action::RequestValue { height, round }]);
            }
        }
        if self.machine.has_unsigned() {
            self.step(now, Event::RetrySigning);
        }
        self.retry_at = self.signing_pending().then_some(now + SIGN_RETRY_MS);
    }

    /// Every 30 s while the next block needs a protocol version this
    /// release does not implement: the node cannot go on until upgraded.
    fn warn_if_upgrade_needed(&mut self, now: u64) {
        if self
            .upgrade_warned_at
            .is_some_and(|at| now < at + UPGRADE_WARN_MS)
        {
            return;
        }
        let unsupported = {
            let chain = self.lock();
            crate::protocol::check_supported(&chain.config, chain.height() + 1).err()
        };
        if let Some(err) = unsupported {
            log::error!("{err}");
            self.upgrade_warned_at = Some(now);
        }
    }

    /// Whether our signing is held back by the double-sign guard.
    pub fn signing_paused(&self) -> bool {
        self.guard_status.paused
    }

    /// Tell the double-sign guard what we saw, and keep its status.
    fn tell_guard(&mut self, observation: Observation) {
        let Some(signer) = &self.signer else { return };
        match signer.observe(&observation) {
            Ok(status) => {
                if let Some(alert) = &status.alert {
                    log::error!("{alert}: is this validator running somewhere else?");
                }
                self.guard_status = status;
            }
            Err(err) => log::warn!("cannot reach the signer: {err}"),
        }
    }

    /// What this driver records for Prometheus.
    pub fn metrics(&self) -> Arc<Metrics> {
        self.metrics.clone()
    }

    pub fn chain(&self) -> SharedChain<S> {
        self.chain.clone()
    }

    pub fn machine(&self) -> &ConsensusState {
        &self.machine
    }

    fn lock(&self) -> MutexGuard<'_, Blockchain<S>> {
        self.chain.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Begin consensus on the height after our tip.
    pub fn start(&mut self, now: u64) {
        self.height_since = now;
        self.start_next_height(now);
    }

    /// Messages to deliver, in order.
    pub fn take_outbox(&mut self) -> Vec<Outbound<P>> {
        std::mem::take(&mut self.outbox)
    }

    /// The earliest time `tick` has work to do.
    pub fn next_wakeup(&self) -> u64 {
        let timer = self.timers.peek().map(|Reverse((at, _, _))| *at);
        let retry = self.signing_pending().then_some(self.retry_at.unwrap_or(0));
        [timer, self.next_height_at, Some(self.next_gossip), retry]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(u64::MAX)
    }

    /// A new peer: tell it where we are.
    pub fn peer_connected(&mut self, peer: P) {
        let height = self.lock().height();
        self.outbox
            .push(Outbound::Send(peer, NetMessage::Status { height }));
    }

    pub fn peer_disconnected(&mut self, peer: &P) {
        self.peer_heights.remove(peer);
        self.sync_gaps.remove(peer);
    }

    /// Add a transaction to our mempool and gossip it.
    pub fn submit_transaction(&mut self, tx: SignedTransaction) -> Result<Hash, String> {
        let hash = self.lock().add_transaction(tx.clone())?;
        self.outbox
            .push(Outbound::Broadcast(NetMessage::Transaction(tx)));
        Ok(hash)
    }

    /// Forward a transaction already in our mempool (accepted by RPC).
    pub fn gossip_transaction(&mut self, tx: SignedTransaction) {
        self.outbox
            .push(Outbound::Broadcast(NetMessage::Transaction(tx)));
    }

    /// Fire due timers, start the next height, gossip, and sync if behind.
    pub fn tick(&mut self, now: u64) {
        self.metrics.set_signing_paused(self.signing_paused());
        while let Some(Reverse((at, _, timeout))) = self.timers.peek().copied() {
            if at > now {
                break;
            }
            self.timers.pop();
            self.step(now, Event::Timeout(timeout));
        }
        if self.next_height_at.is_some_and(|at| at <= now) {
            self.start_next_height(now);
        }
        if now >= self.next_gossip {
            self.gossip();
            self.next_gossip = now + self.config.gossip_interval_ms;
        }
        self.retry_signing(now);
        self.warn_if_upgrade_needed(now);
        self.maybe_sync(now);
    }

    // ── Incoming ────────────────────────────────────────────────────────────

    pub fn handle_message(&mut self, now: u64, from: P, msg: NetMessage) -> Verdict {
        match msg {
            NetMessage::Status { height } => {
                self.peer_heights.insert(from, height);
                self.maybe_sync(now);
                Verdict::Ignore
            }
            NetMessage::Transaction(tx) => {
                if !tx.verify_signature() {
                    return Verdict::Reject;
                }
                // Duplicates and transactions we cannot take are refused.
                let added = self.lock().add_transaction(tx.clone()).is_ok();
                if !added {
                    return Verdict::Ignore;
                }
                if self.config.relay {
                    self.outbox
                        .push(Outbound::Relay(from, NetMessage::Transaction(tx)));
                }
                Verdict::Accept
            }
            NetMessage::Vote(vote) => {
                if Some(vote.validator) == self.me {
                    self.tell_guard(Observation::OwnVote {
                        height: vote.height,
                        round: vote.round,
                        vote_type: vote.vote_type,
                        block_hash: vote.block_hash,
                    });
                }
                let tip = self.lock().height();
                if vote.height == tip && vote.vote_type == VoteType::Precommit {
                    return self.late_precommit(from, vote);
                }
                if vote.height != tip + 1 {
                    // Votes for other heights can only be checked against
                    // the validator set of that height.
                    return Verdict::Ignore;
                }
                match self.check_vote(&vote) {
                    Verdict::Accept => {
                        self.relay(from, vote.height, || NetMessage::Vote(vote.clone()));
                        self.step(now, Event::Vote(vote));
                        Verdict::Accept
                    }
                    verdict => verdict,
                }
            }
            NetMessage::Proposal { proposal, block } => {
                let next = self.lock().height() + 1;
                if proposal.height > next {
                    self.hold_early(from, NetMessage::Proposal { proposal, block });
                    return Verdict::Ignore;
                }
                if block.hash() != proposal.block_hash {
                    return Verdict::Reject;
                }
                if proposal.height < next {
                    return Verdict::Ignore;
                }
                let verdict = self.check_proposal(&proposal);
                if verdict != Verdict::Accept {
                    return verdict;
                }
                self.relay(from, proposal.height, || NetMessage::Proposal {
                    proposal: proposal.clone(),
                    block: block.clone(),
                });
                let valid = self.check_proposed_block(now, &proposal, &block);
                self.remember_block(now, block);
                self.step(now, Event::Proposal { proposal, valid });
                Verdict::Accept
            }
            NetMessage::Polka {
                proposal,
                block,
                prevotes,
            } => {
                let next = self.lock().height() + 1;
                if proposal.height > next {
                    let msg = NetMessage::Polka {
                        proposal,
                        block,
                        prevotes,
                    };
                    self.hold_early(from, msg);
                    return Verdict::Ignore;
                }
                if block.hash() != proposal.block_hash {
                    return Verdict::Reject;
                }
                if proposal.height < next {
                    return Verdict::Ignore;
                }
                let mut verdict = self.check_proposal(&proposal);
                for vote in &prevotes {
                    if verdict != Verdict::Accept {
                        break;
                    }
                    verdict = if vote.height == proposal.height {
                        self.check_vote(vote)
                    } else {
                        Verdict::Reject
                    };
                }
                if verdict != Verdict::Accept {
                    if verdict == Verdict::Reject {
                        self.metrics.message_rejected();
                    }
                    return verdict;
                }
                self.relay(from, proposal.height, || NetMessage::Polka {
                    proposal: proposal.clone(),
                    block: block.clone(),
                    prevotes: prevotes.clone(),
                });
                let valid = self.check_proposed_block(now, &proposal, &block);
                self.remember_block(now, block);
                self.step(
                    now,
                    Event::Polka {
                        proposal,
                        valid,
                        prevotes,
                    },
                );
                Verdict::Accept
            }
        }
    }

    /// Serve a peer's sync request from our chain.
    pub fn handle_sync_request(&self, request: &SyncRequest) -> SyncResponse {
        let chain = self.lock();
        let tip = chain.height();
        let first = request.from_height.max(1);
        if first > tip {
            return SyncResponse::default();
        }
        let count = request.max_blocks.clamp(1, MAX_SYNC_BLOCKS) as u64;
        let last = tip.min(first + count - 1);
        let mut blocks = Vec::new();
        for height in first..=last {
            match chain.block_by_height(height) {
                Ok(Some(block)) => blocks.push(block),
                _ => break,
            }
        }
        let Some(last_block) = blocks.last() else {
            return SyncResponse::default();
        };
        let last_height = last_block.header.height;
        let commit = if last_height == tip {
            chain.tip_commit().cloned()
        } else {
            chain
                .block_by_height(last_height + 1)
                .ok()
                .flatten()
                .and_then(|b| b.last_commit)
        };
        SyncResponse { blocks, commit }
    }

    /// Import synced blocks. A block is imported only together with a
    /// verified commit for it, so sync can never put an undecided block on
    /// our chain.
    pub fn handle_sync_response(&mut self, now: u64, response: SyncResponse) {
        self.sync_in_flight = None;
        let target = self.sync_target.take();
        let before = self.lock().height();
        if response.blocks.is_empty() {
            // It is ahead of us but holds nothing from our height: pruned.
            if let Some(peer) = target {
                if self.peer_heights.get(&peer).is_some_and(|h| *h > before) {
                    self.sync_gaps.insert(peer, before);
                }
            }
            return;
        }
        let count = response.blocks.len();
        for (i, block) in response.blocks.iter().enumerate() {
            let commit = if i + 1 < count {
                response.blocks[i + 1].last_commit.clone()
            } else {
                response.commit.clone()
            };
            let Some(commit) = commit else { break };
            if !self.import_committed(now, block.clone(), commit, false) {
                break;
            }
        }
        let after = self.lock().height();
        if after > before {
            log::info!("synced heights {}..={}", before + 1, after);
            self.start_next_height(now);
        }
    }

    // ── Machine plumbing ────────────────────────────────────────────────────

    fn step(&mut self, now: u64, event: Event) {
        self.refresh_watch();
        let actions = self.machine.step(now, event);
        self.run_actions(now, actions);
    }

    fn run_actions(&mut self, now: u64, actions: Vec<Action>) {
        let mut work: std::collections::VecDeque<Action> = actions.into();
        while let Some(action) = work.pop_front() {
            match action {
                Action::Broadcast(Message::Vote(vote)) => {
                    let msg = NetMessage::Vote(vote);
                    self.sent.push(msg.clone());
                    self.outbox.push(Outbound::Broadcast(msg));
                }
                Action::Broadcast(Message::Proposal(proposal)) => {
                    let Some(block) = self.blocks.get(&proposal.block_hash).cloned() else {
                        log::error!("proposing a block we do not hold: {}", proposal.block_hash);
                        continue;
                    };
                    let msg = NetMessage::Proposal { proposal, block };
                    self.sent.push(msg.clone());
                    self.outbox.push(Outbound::Broadcast(msg));
                }
                Action::RequestValue { height, round } => {
                    let Some(signer) = self.signer.clone() else {
                        continue;
                    };
                    let built = self.lock().propose_block_with(&*signer, round, now);
                    match built {
                        Ok(block) => {
                            let block_hash = block.hash();
                            log::debug!(
                                "proposing block {block_hash} at height {height} round {round}"
                            );
                            self.metrics.proposal_made();
                            self.validity.insert(block_hash, true);
                            self.remember_block(now, block);
                            work.extend(self.machine.step(
                                now,
                                Event::ProposeValue {
                                    height,
                                    round,
                                    block_hash,
                                },
                            ));
                        }
                        Err(err) => {
                            log::warn!("cannot propose at round {round}: {err}");
                            // Retried while the round lasts (the signer may
                            // be back in a moment).
                            self.value_wanted = Some((height, round));
                        }
                    }
                }
                Action::SetTimer { timeout, after_ms } => {
                    self.timer_seq += 1;
                    self.timers
                        .push(Reverse((now + after_ms, self.timer_seq, timeout)));
                }
                Action::Commit {
                    height,
                    block_hash,
                    commit,
                } => match self.blocks.get(&block_hash).cloned() {
                    Some(block) => {
                        if self.import_committed(now, block, commit, true) {
                            self.next_height_at = Some(now + self.config.commit_wait_ms);
                        }
                    }
                    None => {
                        log::info!("decided height {height} without its block; syncing it");
                        self.pending_commit = Some(commit);
                        self.request_sync(now, true);
                    }
                },
                Action::Equivocation(equivocation) => {
                    log::warn!("validator {:?} equivocated", equivocation.offender());
                    self.metrics.equivocation();
                    // Queue it for a block: whoever proposes next slashes it.
                    if let Err(err) = self.lock().add_evidence(equivocation.into()) {
                        log::debug!("equivocation evidence not queued: {err}");
                    }
                }
            }
        }
        self.metrics
            .consensus_position(self.machine.height(), self.machine.round());
    }

    /// Apply `block` with its verified `commit` if it is our next block.
    /// `live` says our own consensus decided it (rather than sync).
    fn import_committed(&mut self, now: u64, block: Block, commit: CommitInfo, live: bool) -> bool {
        let mut chain = self.lock();
        if block.header.height != chain.height() + 1 || commit.block_hash != block.hash() {
            return false;
        }
        let height = block.header.height;
        let txs = block.transactions.len();
        let round = commit.round;
        // `apply_block` checks the parent commit inside `block`; the block's
        // own commit is checked by `record_commit`. A block whose commit
        // fails is still the valid next block, but we only take it decided.
        if let Err(err) =
            crate::consensus::verify_commit(&commit, &chain.config.chain_id, &chain.validators)
        {
            log::warn!("refusing block {height}: bad commit: {err}");
            return false;
        }
        // Fully validated, but not against our clock: a block with a quorum
        // commit is decided, and refusing it because our clock disagrees
        // would stall us for good. Clock drift is checked when voting
        // (`check_proposed_block`), which is where it matters.
        // For the dashboard: whose rounds failed before this one decided.
        let missed_clusters = (0..commit.round)
            .filter_map(|r| chain.leader_for_round(r))
            .filter_map(|id| chain.validators.get(&id).map(|v| v.cluster_id))
            .collect();
        let finalized = FinalizedBlock {
            producer_cluster: block.header.producer_cluster,
            missed_clusters,
            round,
            timestamp_ms: block.header.timestamp,
            parent_timestamp_ms: chain.tip().header.timestamp,
            live,
        };
        if let Err(err) = chain.apply_block(block) {
            log::warn!("refusing block {height}: {err}");
            return false;
        }
        let seen = self.me.map(|me| Observation::Finalized {
            height: commit.height,
            round: commit.round,
            block_hash: commit.block_hash,
            signed_by_us: commit.signatures.iter().any(|s| s.validator == me),
        });
        if let Err(err) = chain.record_commit(commit) {
            log::error!("block {height} applied but its commit was refused: {err}");
            return false;
        }
        drop(chain);
        if let Some(observation) = seen {
            self.tell_guard(observation);
        }
        self.metrics.block_finalized(now, &finalized);
        log::info!("finalized height {height} (round {round}, {txs} txs)");
        self.height_since = now;
        self.pending_commit = None;
        self.outbox
            .push(Outbound::Broadcast(NetMessage::Status { height }));
        true
    }

    /// A precommit for the block we just finalized: add it to the commit
    /// the next block will carry, so a slow voter is not counted as down.
    fn late_precommit(&mut self, from: P, vote: Vote) -> Verdict {
        let added = self.lock().add_late_precommit(&vote);
        match added {
            Ok(true) => {
                self.metrics.late_precommit();
                if self.config.relay {
                    self.outbox
                        .push(Outbound::Relay(from, NetMessage::Vote(vote)));
                }
                Verdict::Accept
            }
            Ok(false) => Verdict::Ignore,
            Err(err) => {
                log::debug!("refusing a late precommit: {err}");
                self.metrics.message_rejected();
                Verdict::Reject
            }
        }
    }

    fn start_next_height(&mut self, now: u64) {
        self.next_height_at = None;
        self.sent.clear();
        self.timers.clear();
        self.verified.clear();
        let (height, voters) = {
            let chain = self.lock();
            (
                chain.height() + 1,
                VoterSet::from_validator_set(&chain.validators),
            )
        };
        // Proposals for this height may have arrived during the commit wait.
        self.blocks.retain(|_, b| b.header.height == height);
        let blocks = &self.blocks;
        self.validity.retain(|hash, _| blocks.contains_key(hash));
        self.step(now, Event::NewHeight { height, voters });
        let early = std::mem::take(&mut self.early);
        for (from, msg) in early {
            self.handle_message(now, from, msg);
        }
    }

    // ── Checks ──────────────────────────────────────────────────────────────

    fn public_key(&self, id: &ValidatorId) -> Option<PublicKey> {
        self.lock().validators.get(id).map(|v| v.public_key)
    }

    /// Verify a signature once: gossip repeats messages, and Ed25519
    /// verification dominates the cost of handling them. The digest covers
    /// the signed bytes, the signature and the signer, so a known signature
    /// cannot vouch for different content.
    fn verify_once(&mut self, signer: &ValidatorId, bytes: Vec<u8>, sig: &Signature) -> bool {
        let signed_len = bytes.len();
        let mut material = bytes;
        material.extend_from_slice(&sig.to_bytes());
        material.extend_from_slice(&signer.0 .0);
        let digest = Hash::compute(&material);
        if self.verified.contains(&digest) {
            return true;
        }
        let ok = self
            .public_key(signer)
            .is_some_and(|key| key.verify(&material[..signed_len], sig));
        if ok {
            self.verified.insert(digest);
        }
        ok
    }

    /// Stop watching for another instance of our key once that is pointless.
    fn refresh_watch(&mut self) {
        if self.guard_status.watching && self.nothing_to_watch() {
            self.tell_guard(Observation::SkipWatch);
        }
    }

    /// Whether watching for another instance of our key is pointless: the
    /// network is at genesis (every peer we hear from is too, so nobody can
    /// have signed with our key), or we hold over a third of the power, so
    /// nothing finalizes without us.
    fn nothing_to_watch(&self) -> bool {
        let Some(me) = self.me else {
            return false;
        };
        let chain = self.lock();
        let at_genesis = chain.height() == 0
            && !self.peer_heights.is_empty()
            && self.peer_heights.values().all(|h| *h == 0);
        if at_genesis {
            log::info!("sign guard: the network is at genesis, signing without watching");
            return true;
        }
        let voters = VoterSet::from_validator_set(&chain.validators);
        if voters.exceeds_one_third(voters.power(&me)) {
            log::warn!(
                "sign guard: not watching for another instance, as this validator holds over a third of the power"
            );
            return true;
        }
        false
    }

    /// Accept a correctly signed vote by a known validator, reject a forged
    /// one, ignore one by a signer we do not know.
    fn check_vote(&mut self, vote: &Vote) -> Verdict {
        let bytes = vote.sign_bytes(&self.config.consensus.chain_id);
        self.check_signed(&vote.validator, bytes, &vote.signature)
    }

    fn check_proposal(&mut self, proposal: &Proposal) -> Verdict {
        let bytes = proposal.sign_bytes(&self.config.consensus.chain_id);
        self.check_signed(&proposal.proposer, bytes, &proposal.signature)
    }

    fn check_signed(&mut self, signer: &ValidatorId, bytes: Vec<u8>, sig: &Signature) -> Verdict {
        if self.public_key(signer).is_none() {
            return Verdict::Ignore;
        }
        if self.verify_once(signer, bytes, sig) {
            Verdict::Accept
        } else {
            self.metrics.message_rejected();
            Verdict::Reject
        }
    }

    /// Is `block` a valid proposal in `proposal.round`? A fresh block must be
    /// for that round's slot; a re-proposed one (with a proof of lock) was
    /// built in an earlier round, so its slot may be earlier.
    fn check_proposed_block(&mut self, now: u64, proposal: &Proposal, block: &Block) -> bool {
        let hash = block.hash();
        let chain = self.lock();
        let round_slot = chain.slot_for_round(proposal.round);
        let slot_ok = match proposal.pol_round {
            None => block.header.slot == round_slot,
            Some(_) => block.header.slot <= round_slot,
        };
        let drift_ok = block.header.timestamp <= now + chain.config.slot_duration_ms;
        let cached = self.validity.get(&hash).copied();
        let valid = slot_ok
            && drift_ok
            && cached.unwrap_or_else(|| match chain.validate_block(block) {
                Ok(()) => true,
                Err(err) => {
                    log::debug!("invalid proposal {hash}: {err}");
                    false
                }
            });
        // A signed proposal with false activity scores is slashable.
        let fraud = if !valid && cached.is_none() {
            chain.activity_fraud(block)
        } else {
            None
        };
        drop(chain);
        if let Some(evidence) = fraud {
            log::warn!(
                "validator {:?} proposed false activity scores",
                evidence.offender()
            );
            if let Err(err) = self.lock().add_evidence(evidence) {
                log::debug!("activity evidence not queued: {err}");
            }
        }
        if cached.is_none() && slot_ok && drift_ok {
            self.validity.insert(hash, valid);
        }
        valid
    }

    /// Keep a proposed block; if it is the one we already decided, apply it.
    fn remember_block(&mut self, now: u64, block: Block) {
        let hash = block.hash();
        if self
            .pending_commit
            .as_ref()
            .is_some_and(|c| c.block_hash == hash)
        {
            let commit = self.pending_commit.take().expect("checked");
            if self.import_committed(now, block, commit, true) {
                self.next_height_at = Some(now + self.config.commit_wait_ms);
            }
            return;
        }
        self.blocks.insert(hash, block);
    }

    /// Forward an authentic message for the height in progress to our other
    /// peers, the first time we see it.
    fn relay(&mut self, from: P, height: u64, msg: impl FnOnce() -> NetMessage) {
        if !self.config.relay || height != self.lock().height() + 1 {
            return;
        }
        if self.relayed_height != height || self.relayed.len() >= MAX_RELAYED_PER_HEIGHT {
            self.relayed.clear();
            self.relayed_height = height;
        }
        let msg = msg();
        let key = match &msg {
            NetMessage::Vote(vote) => [b"v".as_slice(), &vote.signature.to_bytes()].concat(),
            NetMessage::Proposal { proposal, .. } => {
                [b"p".as_slice(), &proposal.signature.to_bytes()].concat()
            }
            // A polka with more prevotes is worth forwarding again.
            NetMessage::Polka {
                proposal, prevotes, ..
            } => [
                b"l".as_slice(),
                &proposal.signature.to_bytes(),
                &(prevotes.len() as u64).to_le_bytes(),
            ]
            .concat(),
            NetMessage::Status { .. } | NetMessage::Transaction(_) => return,
        };
        if self.relayed.insert(key) {
            self.outbox.push(Outbound::Relay(from, msg));
        }
    }

    fn hold_early(&mut self, from: P, msg: NetMessage) {
        if self.early.len() < MAX_EARLY_MESSAGES {
            self.early.push((from, msg));
        }
    }

    // ── Gossip and sync ─────────────────────────────────────────────────────

    fn gossip(&mut self) {
        let round = self.machine.round();
        let resend: Vec<NetMessage> = self
            .sent
            .iter()
            .filter(|m| m.round().is_some_and(|r| r + 1 >= round))
            .cloned()
            .collect();
        for msg in resend {
            self.outbox.push(Outbound::Broadcast(msg));
        }
        if let Some((proposal, prevotes)) = self.machine.proof_of_lock() {
            if let Some(block) = self.blocks.get(&proposal.block_hash).cloned() {
                self.outbox.push(Outbound::Broadcast(NetMessage::Polka {
                    proposal,
                    block,
                    prevotes,
                }));
            }
        }
        let height = self.lock().height();
        self.outbox
            .push(Outbound::Broadcast(NetMessage::Status { height }));
    }

    fn maybe_sync(&mut self, now: u64) {
        let ours = self.lock().height();
        let behind = self.peer_heights.values().any(|h| *h > ours + 1)
            || (self.peer_heights.values().any(|h| *h > ours)
                && now >= self.height_since + self.config.sync_patience_ms);
        if behind {
            self.request_sync(now, false);
        }
    }

    fn request_sync(&mut self, now: u64, urgent: bool) {
        if self
            .sync_in_flight
            .is_some_and(|since| now < since + 2 * self.config.gossip_interval_ms.max(500))
        {
            return;
        }
        let ours = self.lock().height();
        self.sync_gaps.retain(|_, at| *at == ours);
        // The most advanced peer, or any peer if we only need one block,
        // passing over those that lack the blocks we need.
        let candidates = || {
            self.peer_heights
                .iter()
                .filter(move |(_, h)| urgent || **h > ours)
        };
        let peer = candidates()
            .filter(|(p, _)| !self.sync_gaps.contains_key(*p))
            .max_by_key(|(_, h)| **h)
            .map(|(p, _)| p.clone());
        let Some(peer) = peer else {
            if candidates().next().is_some() && self.sync_stuck_warned != ours {
                self.sync_stuck_warned = ours;
                log::warn!(
                    "no peer holds block {}: they have pruned it. Restore from a snapshot \
                     (--snapshot-from with --trusted-block) or add an archive node with --peer",
                    ours + 1
                );
            }
            return;
        };
        self.sync_in_flight = Some(now);
        self.sync_target = Some(peer.clone());
        self.outbox.push(Outbound::Sync(
            peer,
            SyncRequest {
                from_height: ours + 1,
                max_blocks: MAX_SYNC_BLOCKS,
            },
        ));
    }
}
