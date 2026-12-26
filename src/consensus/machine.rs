//! Tendermint BFT consensus as a pure state machine.
//!
//! [`ConsensusState::step`] takes one [`Event`] and returns the [`Action`]s the
//! caller must perform. It does no I/O, opens no sockets and reads no clock:
//! the current time is an argument, timers are actions, and their expiry comes
//! back as an event. The same code therefore runs unchanged in the
//! deterministic simulator (`consensus::sim`) and, from P3, in the networked
//! node.
//!
//! The algorithm follows Buchman, Kwon & Milosevic, *The latest gossip on BFT
//! consensus* (2018), Algorithm 1. Comments cite its line numbers.
//!
//! # What the caller guarantees
//!
//! - **Authentication.** Every `Proposal` and `Vote` handed in has a valid
//!   signature from the validator it names. The machine does not verify
//!   signatures; the network layer does, once, before anything reaches here.
//! - **Validity.** `Event::Proposal::valid` says whether the proposed block is
//!   valid, which only the chain can decide.
//! - **Block bodies.** The machine agrees on block *hashes*. A node can decide
//!   a block it never received (on a precommit quorum alone, which is safe
//!   because more than ⅓ of honest voting power validated it); fetching the
//!   body is then the caller's job.
//!
//! A nil vote is a vote for [`NIL`] (`Hash::ZERO`).

use crate::consensus::finality::{Vote, VoteType};
use crate::crypto::hash::Hash;
use crate::crypto::keys::{PrivateKey, PublicKey, Signature};
use crate::crypto::Address;
use crate::encoding::{domain, Encoder};
use crate::signer::{LocalSigner, SignRequest, Signer};
use crate::types::block::{CommitInfo, CommitSignature};
use crate::types::validator::ValidatorId;
use crate::validators::ValidatorSet;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

/// The block hash a nil vote carries.
pub const NIL: Hash = Hash::ZERO;

/// Votes for rounds further than this ahead of our own are dropped, which
/// bounds the memory a Byzantine validator can make us spend.
pub const MAX_ROUNDS_AHEAD: u32 = 10_000;

/// At most this many next-height messages are buffered.
pub const MAX_FUTURE_MESSAGES: usize = 10_000;

// ── Voting power ────────────────────────────────────────────────────────────

/// The validators voting at one height, with their voting power.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VoterSet {
    powers: BTreeMap<ValidatorId, u128>,
    total: u128,
}

impl VoterSet {
    /// Build from `(validator, power)` pairs. Zero-power entries are skipped.
    pub fn new(powers: impl IntoIterator<Item = (ValidatorId, u128)>) -> Self {
        let powers: BTreeMap<_, _> = powers.into_iter().filter(|(_, p)| *p > 0).collect();
        let total = powers.values().fold(0u128, |acc, p| acc.saturating_add(*p));
        VoterSet { powers, total }
    }

    /// The eligible validators of a `ValidatorSet`, weighted by stake.
    pub fn from_validator_set(set: &ValidatorSet) -> Self {
        VoterSet::new(set.eligible().into_iter().map(|v| (v.id, v.stake)))
    }

    pub fn power(&self, id: &ValidatorId) -> u128 {
        self.powers.get(id).copied().unwrap_or(0)
    }

    pub fn contains(&self, id: &ValidatorId) -> bool {
        self.powers.contains_key(id)
    }

    pub fn total(&self) -> u128 {
        self.total
    }

    pub fn len(&self) -> usize {
        self.powers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.powers.is_empty()
    }

    /// Validators in ascending id order.
    pub fn iter(&self) -> impl Iterator<Item = (&ValidatorId, &u128)> {
        self.powers.iter()
    }

    /// `power > ⅔ total`: the paper's "2f + 1".
    pub fn is_quorum(&self, power: u128) -> bool {
        self.total > 0 && power.saturating_mul(3) > self.total.saturating_mul(2)
    }

    /// `power > ⅓ total`: the paper's "f + 1".
    pub fn exceeds_one_third(&self, power: u128) -> bool {
        self.total > 0 && power.saturating_mul(3) > self.total
    }
}

// ── Proposer selection ──────────────────────────────────────────────────────

/// Who proposes at `(height, round)`. Must be deterministic: every node has to
/// reach the same answer.
pub trait ProposerSchedule: Send + Sync {
    fn proposer(&self, height: u64, round: u32, voters: &VoterSet) -> Option<ValidatorId>;
}

/// Stake-weighted pseudo-random proposer per `(height, round)`.
///
/// The P2 stand-in for PoRA. When the machine is wired to the chain in P3,
/// round `r` of a height is proposed by the PoRA leader of the `r`-th slot
/// after the parent's, so a failed round hands over to the next slot's leader.
#[derive(Debug, Clone)]
pub struct StakeWeightedSchedule {
    chain_id: String,
}

impl StakeWeightedSchedule {
    pub fn new(chain_id: impl Into<String>) -> Self {
        StakeWeightedSchedule {
            chain_id: chain_id.into(),
        }
    }
}

impl ProposerSchedule for StakeWeightedSchedule {
    fn proposer(&self, height: u64, round: u32, voters: &VoterSet) -> Option<ValidatorId> {
        if voters.total() == 0 {
            return None;
        }
        let mut e = Encoder::new(domain::PROPOSER_SEED);
        e.str(&self.chain_id).u64(height).u32(round);
        let seed = e.digest();
        let mut head = [0u8; 16];
        head.copy_from_slice(&seed.as_bytes()[..16]);
        let mut target = u128::from_be_bytes(head) % voters.total();
        for (id, power) in voters.iter() {
            if target < *power {
                return Some(*id);
            }
            target -= power;
        }
        None
    }
}

// ── Messages ────────────────────────────────────────────────────────────────

/// Canonical bytes a proposer signs.
pub fn proposal_sign_bytes(
    chain_id: &str,
    height: u64,
    round: u32,
    block_hash: &Hash,
    pol_round: Option<u32>,
    timestamp: u64,
) -> Vec<u8> {
    let mut e = Encoder::new(domain::PROPOSAL);
    e.str(chain_id).u64(height).u32(round).hash(block_hash);
    match pol_round {
        Some(r) => e.bool(true).u32(r),
        None => e.bool(false),
    };
    e.u64(timestamp);
    e.finish()
}

/// A signed block proposal for `(height, round)`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Proposal {
    pub height: u64,
    pub round: u32,
    pub block_hash: Hash,
    /// The round whose prevote quorum ("proof of lock") justifies re-proposing
    /// this block; `None` for a fresh block.
    pub pol_round: Option<u32>,
    pub proposer: ValidatorId,
    pub timestamp: u64,
    pub signature: Signature,
}

impl Proposal {
    pub fn sign(
        key: &PrivateKey,
        chain_id: &str,
        height: u64,
        round: u32,
        block_hash: Hash,
        pol_round: Option<u32>,
        timestamp: u64,
    ) -> Proposal {
        let bytes = proposal_sign_bytes(chain_id, height, round, &block_hash, pol_round, timestamp);
        Proposal {
            height,
            round,
            block_hash,
            pol_round,
            proposer: validator_id(key),
            timestamp,
            signature: key.sign(&bytes),
        }
    }

    pub fn sign_bytes(&self, chain_id: &str) -> Vec<u8> {
        proposal_sign_bytes(
            chain_id,
            self.height,
            self.round,
            &self.block_hash,
            self.pol_round,
            self.timestamp,
        )
    }

    pub fn verify(&self, chain_id: &str, key: &PublicKey) -> bool {
        key.verify(&self.sign_bytes(chain_id), &self.signature)
    }
}

/// Anything validators send each other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Proposal(Proposal),
    Vote(Vote),
}

impl Message {
    pub fn height(&self) -> u64 {
        match self {
            Message::Proposal(p) => p.height,
            Message::Vote(v) => v.height,
        }
    }

    pub fn round(&self) -> u32 {
        match self {
            Message::Proposal(p) => p.round,
            Message::Vote(v) => v.round,
        }
    }

    pub fn sender(&self) -> ValidatorId {
        match self {
            Message::Proposal(p) => p.proposer,
            Message::Vote(v) => v.validator,
        }
    }
}

/// Two conflicting signed messages from one validator for the same
/// `(height, round, kind)`: slashable evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Equivocation {
    Proposal { first: Proposal, second: Proposal },
    Vote { first: Vote, second: Vote },
}

impl Equivocation {
    pub fn offender(&self) -> ValidatorId {
        match self {
            Equivocation::Proposal { first, .. } => first.proposer,
            Equivocation::Vote { first, .. } => first.validator,
        }
    }
}

fn validator_id(key: &PrivateKey) -> ValidatorId {
    ValidatorId::from_address(Address::from_public_key(&key.public_key()))
}

// ── Events, actions, configuration ─────────────────────────────────────────

/// Which of the three per-round timeouts fired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TimeoutKind {
    Propose,
    Prevote,
    Precommit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timeout {
    pub height: u64,
    pub round: u32,
    pub kind: TimeoutKind,
}

/// Inputs to the state machine.
#[derive(Debug, Clone)]
pub enum Event {
    /// Start `height` with these voters. Also the very first event.
    NewHeight { height: u64, voters: VoterSet },
    /// The caller's answer to `Action::RequestValue`: the block we propose.
    ProposeValue {
        height: u64,
        round: u32,
        block_hash: Hash,
    },
    /// A proposal from the network, with the caller's verdict on the block.
    Proposal { proposal: Proposal, valid: bool },
    /// A vote from the network.
    Vote(Vote),
    /// A timer set by `Action::SetTimer` expired.
    Timeout(Timeout),
    /// A proof of lock: a proposal plus a prevote quorum for its block in its
    /// round, gossiped so that nodes which missed the polka learn the block
    /// they should re-propose. The caller has verified the signatures.
    /// Votes inside it count even if they conflict with ones already seen.
    Polka {
        proposal: Proposal,
        valid: bool,
        prevotes: Vec<Vote>,
    },
    /// A commit certificate for the current height, as block sync delivers
    /// it to a node that fell behind. The caller has verified its signatures;
    /// the machine checks the signers hold a quorum, then decides.
    Commit(CommitInfo),
    /// Try again to sign what the signer refused earlier in this round
    /// (see [`ConsensusState::has_unsigned`]).
    RetrySigning,
}

/// A proposal or vote we meant to send in the current round but could not
/// sign (the signer was unreachable, or the double-sign guard still held
/// back). Without a retry a lone validator would wait forever for votes
/// that never come, its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unsigned {
    Proposal {
        block_hash: Hash,
        pol_round: Option<u32>,
    },
    Vote {
        kind: VoteType,
        block_hash: Hash,
    },
}

/// Outputs of the state machine, to be carried out in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Send to every validator. Our own vote has already been counted.
    Broadcast(Message),
    /// We propose at `(height, round)`: build a block, answer with
    /// `Event::ProposeValue`.
    RequestValue { height: u64, round: u32 },
    /// Deliver `Event::Timeout(timeout)` after `after_ms`.
    SetTimer { timeout: Timeout, after_ms: u64 },
    /// `block_hash` is final at `height`. Apply it, then send
    /// `Event::NewHeight` for the next height.
    Commit {
        height: u64,
        block_hash: Hash,
        commit: CommitInfo,
    },
    /// A validator signed two conflicting messages.
    Equivocation(Equivocation),
}

/// Round timeouts: `base + delta × round`, so that after GST rounds
/// eventually last long enough for honest messages to arrive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsensusConfig {
    pub chain_id: String,
    pub timeout_propose_ms: u64,
    pub timeout_propose_delta_ms: u64,
    pub timeout_prevote_ms: u64,
    pub timeout_prevote_delta_ms: u64,
    pub timeout_precommit_ms: u64,
    pub timeout_precommit_delta_ms: u64,
}

impl ConsensusConfig {
    pub fn new(chain_id: impl Into<String>) -> Self {
        ConsensusConfig {
            chain_id: chain_id.into(),
            timeout_propose_ms: 3_000,
            timeout_propose_delta_ms: 500,
            timeout_prevote_ms: 1_000,
            timeout_prevote_delta_ms: 500,
            timeout_precommit_ms: 1_000,
            timeout_precommit_delta_ms: 500,
        }
    }

    pub fn timeout_ms(&self, kind: TimeoutKind, round: u32) -> u64 {
        let (base, delta) = match kind {
            TimeoutKind::Propose => (self.timeout_propose_ms, self.timeout_propose_delta_ms),
            TimeoutKind::Prevote => (self.timeout_prevote_ms, self.timeout_prevote_delta_ms),
            TimeoutKind::Precommit => (self.timeout_precommit_ms, self.timeout_precommit_delta_ms),
        };
        base.saturating_add(delta.saturating_mul(round as u64))
    }
}

/// Where the machine is within a height.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Step {
    /// Waiting for `NewHeight`: before the first height, or after deciding.
    Idle,
    Propose,
    Prevote,
    Precommit,
}

// ── State ───────────────────────────────────────────────────────────────────

/// Every vote of one kind in one round, per validator.
///
/// Tallies are per value, as in the paper: "2f + 1 PREVOTE(h, r, id(v))"
/// counts distinct senders of *that* message, so an equivocator counts toward
/// each value it voted for. Keeping only a validator's first vote would be
/// wrong: an honest node that saw the equivocator's other vote first could
/// then never verify a proof-of-lock that relies on it, and the honest nodes
/// locked on that block would stall the chain forever.
#[derive(Debug, Clone, Default)]
struct VoteSlots {
    /// First vote first; any later entries conflict with it.
    by_validator: BTreeMap<ValidatorId, Vec<Vote>>,
}

impl VoteSlots {
    fn power_for(&self, hash: &Hash, voters: &VoterSet) -> u128 {
        self.by_validator
            .iter()
            .filter(|(_, votes)| votes.iter().any(|v| v.block_hash == *hash))
            .map(|(id, _)| voters.power(id))
            .sum()
    }

    /// Distinct validators that sent at least one vote: "2f + 1 PREVOTE(h, r, ∗)".
    fn power_any(&self, voters: &VoterSet) -> u128 {
        self.by_validator.keys().map(|id| voters.power(id)).sum()
    }

    fn votes_for<'a>(&'a self, hash: &'a Hash) -> impl Iterator<Item = &'a Vote> + 'a {
        self.by_validator
            .values()
            .filter_map(move |votes| votes.iter().find(|v| v.block_hash == *hash))
    }

    /// A non-nil hash holding a quorum, if any.
    fn quorum_value(&self, voters: &VoterSet) -> Option<Hash> {
        let mut tally: Vec<(Hash, u128)> = Vec::new();
        for (id, votes) in &self.by_validator {
            for vote in votes.iter().filter(|v| v.block_hash != NIL) {
                let power = voters.power(id);
                match tally.iter_mut().find(|(h, _)| *h == vote.block_hash) {
                    Some((_, p)) => *p += power,
                    None => tally.push((vote.block_hash, power)),
                }
            }
        }
        tally
            .into_iter()
            .find(|(_, p)| voters.is_quorum(*p))
            .map(|(h, _)| h)
    }
}

#[derive(Debug, Clone, Default)]
struct RoundVotes {
    prevotes: VoteSlots,
    precommits: VoteSlots,
    /// Everyone who sent any message for this round (line 55).
    senders: BTreeSet<ValidatorId>,
}

impl RoundVotes {
    fn sender_power(&self, voters: &VoterSet) -> u128 {
        self.senders.iter().map(|id| voters.power(id)).sum()
    }
}

/// One node's Tendermint state.
pub struct ConsensusState {
    config: ConsensusConfig,
    /// Signs our proposals and votes. A refusal (the double-sign guard, an
    /// unreachable remote signer) makes us sit that step out, as if we had
    /// no key: nothing is signed, sent or counted.
    signer: Option<Arc<dyn Signer>>,
    me: Option<ValidatorId>,
    schedule: Arc<dyn ProposerSchedule>,

    voters: VoterSet,
    height: u64,
    round: u32,
    step: Step,
    started: bool,

    locked: Option<(u32, Hash)>,
    valid: Option<(u32, Hash)>,
    decision: Option<Hash>,

    /// Proposals from each round's proposer, with their validity. The first
    /// is what the proposer sent us; a conflicting one is added only when a
    /// proof of lock vouches for it.
    proposals: BTreeMap<u32, Vec<(Proposal, bool)>>,
    votes: BTreeMap<u32, RoundVotes>,

    // "For the first time" flags, reset each round.
    awaiting_value: bool,
    prevote_timer_set: bool,
    precommit_timer_set: bool,
    polka_handled: bool,

    /// Next-height messages, replayed on `NewHeight`.
    future: Vec<Event>,
    /// What we could not sign in the current round, to retry.
    unsigned: Option<Unsigned>,
    /// `(validator, round, kind)` already reported as equivocating.
    reported: BTreeSet<(ValidatorId, u32, u8)>,
}

impl fmt::Debug for ConsensusState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsensusState")
            .field("me", &self.me)
            .field("height", &self.height)
            .field("round", &self.round)
            .field("step", &self.step)
            .field("locked", &self.locked)
            .field("valid", &self.valid)
            .field("decision", &self.decision)
            .finish_non_exhaustive()
    }
}

impl ConsensusState {
    /// `key` is `None` for a non-validating observer, which follows consensus
    /// and decides but never votes.
    pub fn new(
        config: ConsensusConfig,
        key: Option<PrivateKey>,
        schedule: Arc<dyn ProposerSchedule>,
    ) -> Self {
        let signer = key
            .map(|key| Arc::new(LocalSigner::unguarded(key, &config.chain_id)) as Arc<dyn Signer>);
        Self::with_signer(config, signer, schedule)
    }

    /// `signer` is `None` for a non-validating observer.
    pub fn with_signer(
        config: ConsensusConfig,
        signer: Option<Arc<dyn Signer>>,
        schedule: Arc<dyn ProposerSchedule>,
    ) -> Self {
        let me = signer.as_ref().map(|s| s.validator_id());
        ConsensusState {
            config,
            signer,
            me,
            schedule,
            voters: VoterSet::default(),
            height: 0,
            round: 0,
            step: Step::Idle,
            started: false,
            locked: None,
            valid: None,
            decision: None,
            proposals: BTreeMap::new(),
            votes: BTreeMap::new(),
            awaiting_value: false,
            prevote_timer_set: false,
            precommit_timer_set: false,
            polka_handled: false,
            future: Vec::new(),
            unsigned: None,
            reported: BTreeSet::new(),
        }
    }

    /// Whether something we meant to sign this round was refused and waits
    /// for `Event::RetrySigning`.
    pub fn has_unsigned(&self) -> bool {
        self.unsigned.is_some()
    }

    pub fn height(&self) -> u64 {
        self.height
    }

    pub fn round(&self) -> u32 {
        self.round
    }

    pub fn current_step(&self) -> Step {
        self.step
    }

    pub fn locked(&self) -> Option<(u32, Hash)> {
        self.locked
    }

    pub fn valid(&self) -> Option<(u32, Hash)> {
        self.valid
    }

    pub fn decision(&self) -> Option<Hash> {
        self.decision
    }

    pub fn me(&self) -> Option<ValidatorId> {
        self.me
    }

    pub fn voters(&self) -> &VoterSet {
        &self.voters
    }

    pub fn config(&self) -> &ConsensusConfig {
        &self.config
    }

    /// Who proposes at `round` of the current height.
    pub fn proposer(&self, round: u32) -> Option<ValidatorId> {
        self.schedule.proposer(self.height, round, &self.voters)
    }

    /// The prevotes for `hash` at `round` of the current height: the
    /// "proof of lock" a proposer re-proposing that block forwards.
    pub fn prevotes_for(&self, round: u32, hash: &Hash) -> Vec<Vote> {
        self.votes
            .get(&round)
            .map(|rv| rv.prevotes.votes_for(hash).cloned().collect())
            .unwrap_or_default()
    }

    /// The proposal and prevote quorum behind our valid value, for gossip:
    /// see `Event::Polka`.
    pub fn proof_of_lock(&self) -> Option<(Proposal, Vec<Vote>)> {
        let (round, value) = self.valid?;
        let proposal = self
            .proposals
            .get(&round)?
            .iter()
            .find(|(p, _)| p.block_hash == value)?
            .0
            .clone();
        Some((proposal, self.prevotes_for(round, &value)))
    }

    /// Process one event. Pure: the result depends only on the state, `now`
    /// and `event`.
    pub fn step(&mut self, now: u64, event: Event) -> Vec<Action> {
        let mut out = Vec::new();
        match event {
            Event::NewHeight { height, voters } => {
                self.on_new_height(now, height, voters, &mut out)
            }
            Event::ProposeValue {
                height,
                round,
                block_hash,
            } => {
                if height == self.height
                    && round == self.round
                    && self.step == Step::Propose
                    && self.awaiting_value
                    && block_hash != NIL
                {
                    self.awaiting_value = false;
                    self.send_proposal(now, block_hash, None, &mut out);
                }
            }
            Event::Proposal { proposal, valid } => self.on_proposal(proposal, valid, &mut out),
            Event::Vote(vote) => self.on_vote(vote, &mut out),
            Event::Timeout(timeout) => self.on_timeout(now, timeout, &mut out),
            Event::Polka {
                proposal,
                valid,
                prevotes,
            } => self.on_polka(proposal, valid, prevotes, &mut out),
            Event::Commit(commit) => self.on_commit_certificate(commit, &mut out),
            Event::RetrySigning => match self.unsigned.take() {
                Some(Unsigned::Proposal {
                    block_hash,
                    pol_round,
                }) => self.send_proposal(now, block_hash, pol_round, &mut out),
                Some(Unsigned::Vote { kind, block_hash }) => {
                    self.cast_vote(now, kind, block_hash, &mut out)
                }
                None => {}
            },
        }
        self.run_rules(now, &mut out);
        out
    }

    // ── Event handlers ──────────────────────────────────────────────────────

    fn on_new_height(&mut self, now: u64, height: u64, voters: VoterSet, out: &mut Vec<Action>) {
        if self.started && height <= self.height {
            return;
        }
        self.started = true;
        self.height = height;
        self.voters = voters;
        self.locked = None;
        self.valid = None;
        self.decision = None;
        self.proposals.clear();
        self.votes.clear();
        self.reported.clear();

        let buffered = std::mem::take(&mut self.future);
        self.start_round(now, 0, out);
        for event in buffered {
            match event {
                Event::Proposal { proposal, valid } if proposal.height == height => {
                    self.on_proposal(proposal, valid, out)
                }
                Event::Vote(vote) if vote.height == height => self.on_vote(vote, out),
                _ => {}
            }
        }
    }

    /// Accept a message for the current height, buffer one for the next, and
    /// drop the rest. Returns true if it is for the current height.
    fn admit(&mut self, height: u64, round: u32, event: &Event) -> bool {
        // Before the first `NewHeight` we do not know which height comes
        // next, so everything is buffered and filtered on replay.
        if !self.started || height == self.height + 1 {
            if self.future.len() < MAX_FUTURE_MESSAGES {
                self.future.push(event.clone());
            }
            return false;
        }
        height == self.height
            && self.step != Step::Idle
            && round <= self.round.saturating_add(MAX_ROUNDS_AHEAD)
    }

    fn on_proposal(&mut self, proposal: Proposal, valid: bool, out: &mut Vec<Action>) {
        let event = Event::Proposal {
            proposal: proposal.clone(),
            valid,
        };
        if !self.admit(proposal.height, proposal.round, &event) {
            return;
        }
        if self.proposer(proposal.round) != Some(proposal.proposer) || proposal.block_hash == NIL {
            return;
        }
        let round = proposal.round;
        self.votes
            .entry(round)
            .or_default()
            .senders
            .insert(proposal.proposer);
        let entries = self.proposals.entry(round).or_default();
        match entries.first() {
            None => entries.push((proposal, valid)),
            Some((first, _)) if *first == proposal => {}
            Some((first, _)) => {
                let first = first.clone();
                if self.reported.insert((proposal.proposer, round, 0)) {
                    out.push(Action::Equivocation(Equivocation::Proposal {
                        first,
                        second: proposal,
                    }));
                }
            }
        }
    }

    fn on_polka(
        &mut self,
        proposal: Proposal,
        valid: bool,
        prevotes: Vec<Vote>,
        out: &mut Vec<Action>,
    ) {
        let event = Event::Polka {
            proposal: proposal.clone(),
            valid,
            prevotes: prevotes.clone(),
        };
        if !self.admit(proposal.height, proposal.round, &event) {
            return;
        }
        let (round, value) = (proposal.round, proposal.block_hash);
        if value == NIL || self.proposer(round) != Some(proposal.proposer) {
            return;
        }
        let mut signers = BTreeSet::new();
        for vote in &prevotes {
            if vote.vote_type != VoteType::Prevote
                || vote.height != self.height
                || vote.round != round
                || vote.block_hash != value
                || !self.voters.contains(&vote.validator)
                || !signers.insert(vote.validator)
            {
                return;
            }
        }
        let power = signers.iter().map(|id| self.voters.power(id)).sum();
        if !self.voters.is_quorum(power) {
            return;
        }

        let entries = self.proposals.entry(round).or_default();
        if !entries.iter().any(|(p, _)| p.block_hash == value) {
            let first = entries.first().map(|(p, _)| p.clone());
            entries.push((proposal.clone(), valid));
            if let Some(first) = first {
                if self.reported.insert((proposal.proposer, round, 0)) {
                    out.push(Action::Equivocation(Equivocation::Proposal {
                        first,
                        second: proposal.clone(),
                    }));
                }
            }
        }
        self.votes
            .entry(round)
            .or_default()
            .senders
            .insert(proposal.proposer);
        for vote in prevotes {
            self.record_vote(vote, true, out);
        }
    }

    fn on_vote(&mut self, vote: Vote, out: &mut Vec<Action>) {
        let event = Event::Vote(vote.clone());
        if !self.admit(vote.height, vote.round, &event) {
            return;
        }
        if !self.voters.contains(&vote.validator) {
            return;
        }
        self.record_vote(vote, false, out);
    }

    /// Count `vote`. A vote conflicting with one already held from the same
    /// validator is reported, and kept if `vouched` (it came in a verified
    /// proof of lock), if it is nil, or if it is for a block proposed at this
    /// height. That bounds what an equivocator can make us store while still
    /// counting every vote that can matter.
    fn record_vote(&mut self, vote: Vote, vouched: bool, out: &mut Vec<Action>) {
        let kind_tag = match vote.vote_type {
            VoteType::Prevote => 1,
            VoteType::Precommit => 2,
        };
        let keep = vouched
            || vote.block_hash == NIL
            || self
                .proposals
                .values()
                .flatten()
                .any(|(p, _)| p.block_hash == vote.block_hash);
        let round_votes = self.votes.entry(vote.round).or_default();
        round_votes.senders.insert(vote.validator);
        let slots = match vote.vote_type {
            VoteType::Prevote => &mut round_votes.prevotes,
            VoteType::Precommit => &mut round_votes.precommits,
        };
        let votes = slots.by_validator.entry(vote.validator).or_default();
        if votes.iter().any(|v| v.block_hash == vote.block_hash) {
            return;
        }
        let Some(first) = votes.first().cloned() else {
            votes.push(vote);
            return;
        };
        let key = (vote.validator, vote.round, kind_tag);
        if keep {
            votes.push(vote.clone());
        }
        if self.reported.insert(key) {
            out.push(Action::Equivocation(Equivocation::Vote {
                first,
                second: vote,
            }));
        }
    }

    fn on_commit_certificate(&mut self, commit: CommitInfo, out: &mut Vec<Action>) {
        if !self.started
            || commit.height != self.height
            || self.step == Step::Idle
            || commit.block_hash == NIL
        {
            return;
        }
        let mut signers = BTreeSet::new();
        for sig in &commit.signatures {
            if !self.voters.contains(&sig.validator) || !signers.insert(sig.validator) {
                return;
            }
        }
        let power = signers.iter().map(|id| self.voters.power(id)).sum();
        if self.voters.is_quorum(power) {
            self.finish(commit, out);
        }
    }

    fn on_timeout(&mut self, now: u64, timeout: Timeout, out: &mut Vec<Action>) {
        if timeout.height != self.height || timeout.round != self.round {
            return;
        }
        match (timeout.kind, self.step) {
            // Line 57.
            (TimeoutKind::Propose, Step::Propose) => {
                self.cast_vote(now, VoteType::Prevote, NIL, out);
                self.step = Step::Prevote;
            }
            // Line 61.
            (TimeoutKind::Prevote, Step::Prevote) => {
                self.cast_vote(now, VoteType::Precommit, NIL, out);
                self.step = Step::Precommit;
            }
            // Line 65.
            (TimeoutKind::Precommit, step) if step != Step::Idle => {
                self.start_round(now, self.round + 1, out);
            }
            _ => {}
        }
    }

    // ── Transitions ─────────────────────────────────────────────────────────

    /// Line 11.
    fn start_round(&mut self, now: u64, round: u32, out: &mut Vec<Action>) {
        self.round = round;
        self.step = Step::Propose;
        self.unsigned = None;
        self.awaiting_value = false;
        self.prevote_timer_set = false;
        self.precommit_timer_set = false;
        self.polka_handled = false;

        if self.me.is_some() && self.proposer(round) == self.me {
            match self.valid {
                Some((valid_round, value)) => {
                    self.send_proposal(now, value, Some(valid_round), out)
                }
                None => {
                    self.awaiting_value = true;
                    out.push(Action::RequestValue {
                        height: self.height,
                        round,
                    });
                }
            }
        }
        // Set even when we propose, so a caller that never answers
        // `RequestValue` cannot stall us.
        self.set_timer(TimeoutKind::Propose, out);
    }

    fn set_timer(&self, kind: TimeoutKind, out: &mut Vec<Action>) {
        out.push(Action::SetTimer {
            timeout: Timeout {
                height: self.height,
                round: self.round,
                kind,
            },
            after_ms: self.config.timeout_ms(kind, self.round),
        });
    }

    fn send_proposal(
        &mut self,
        now: u64,
        block_hash: Hash,
        pol_round: Option<u32>,
        out: &mut Vec<Action>,
    ) {
        let (Some(signer), Some(me)) = (&self.signer, self.me) else {
            return;
        };
        let request = SignRequest::Proposal {
            height: self.height,
            round: self.round,
            block_hash,
            pol_round,
            timestamp: now,
        };
        let Ok(signature) = signer.signature(&request) else {
            self.unsigned = Some(Unsigned::Proposal {
                block_hash,
                pol_round,
            });
            return;
        };
        let proposal = Proposal {
            height: self.height,
            round: self.round,
            block_hash,
            pol_round,
            proposer: me,
            timestamp: now,
            signature,
        };
        self.on_proposal(proposal.clone(), true, out);
        out.push(Action::Broadcast(Message::Proposal(proposal)));
    }

    fn cast_vote(&mut self, now: u64, kind: VoteType, block_hash: Hash, out: &mut Vec<Action>) {
        let (Some(signer), Some(me)) = (&self.signer, self.me) else {
            return;
        };
        if !self.voters.contains(&me) {
            return;
        }
        let request = SignRequest::Vote {
            vote_type: kind,
            height: self.height,
            round: self.round,
            block_hash,
            timestamp: now,
        };
        let Ok(signature) = signer.signature(&request) else {
            self.unsigned = Some(Unsigned::Vote { kind, block_hash });
            return;
        };
        let vote = Vote {
            vote_type: kind,
            height: self.height,
            round: self.round,
            block_hash,
            validator: me,
            signature,
            timestamp: now,
        };
        self.on_vote(vote.clone(), out);
        out.push(Action::Broadcast(Message::Vote(vote)));
    }

    /// Apply the upon-rules until none fires.
    fn run_rules(&mut self, now: u64, out: &mut Vec<Action>) {
        while self.apply_one_rule(now, out) {}
    }

    fn apply_one_rule(&mut self, now: u64, out: &mut Vec<Action>) -> bool {
        if self.step == Step::Idle {
            return false;
        }
        let round = self.round;

        // Line 49: a precommit quorum for a block, in any round, decides it.
        let decided = self
            .votes
            .iter()
            .find_map(|(r, rv)| rv.precommits.quorum_value(&self.voters).map(|h| (*r, h)));
        if let Some((r, hash)) = decided {
            self.decide(r, hash, out);
            return true;
        }

        // Line 55: more than ⅓ of power is already in a later round.
        let skip_to = self
            .votes
            .range(round + 1..)
            .rev()
            .find(|(_, rv)| self.voters.exceeds_one_third(rv.sender_power(&self.voters)))
            .map(|(r, _)| *r);
        if let Some(r) = skip_to {
            self.start_round(now, r, out);
            return true;
        }

        let proposals = self.proposals.get(&round).cloned().unwrap_or_default();

        // Lines 22 and 28: respond to this round's proposal.
        if self.step == Step::Propose {
            let vote = proposals.iter().find_map(|(p, valid)| {
                let v = p.block_hash;
                match p.pol_round {
                    None => {
                        let free = match self.locked {
                            None => true,
                            Some((_, locked_value)) => locked_value == v,
                        };
                        Some(if *valid && free { v } else { NIL })
                    }
                    Some(vr) if vr < round && self.has_prevote_quorum(vr, &v) => {
                        let free = match self.locked {
                            None => true,
                            Some((locked_round, locked_value)) => {
                                locked_round <= vr || locked_value == v
                            }
                        };
                        Some(if *valid && free { v } else { NIL })
                    }
                    // Waiting for the proof-of-lock prevotes, or a malformed
                    // pol_round: the propose timeout settles it.
                    Some(_) => None,
                }
            });
            if let Some(target) = vote {
                self.cast_vote(now, VoteType::Prevote, target, out);
                self.step = Step::Prevote;
                return true;
            }
        }

        // Line 36: a valid proposal with a prevote quorum ("polka").
        if self.step >= Step::Prevote && !self.polka_handled {
            let polka = proposals
                .iter()
                .find(|(p, valid)| *valid && self.has_prevote_quorum(round, &p.block_hash))
                .map(|(p, _)| p.block_hash);
            if let Some(v) = polka {
                self.polka_handled = true;
                if self.step == Step::Prevote {
                    self.locked = Some((round, v));
                    self.cast_vote(now, VoteType::Precommit, v, out);
                    self.step = Step::Precommit;
                }
                self.valid = Some((round, v));
                return true;
            }
        }

        // A polka from an earlier round we were no longer in. The paper
        // updates validValue only in the current round; doing it for earlier
        // rounds too is safe, because validValue only changes what we propose
        // and every receiver checks the proof of lock itself. It is what lets
        // nodes that missed a polka re-propose the block a peer is locked on,
        // instead of fresh blocks that peer must refuse forever.
        let earlier = self
            .proposals
            .range(..round)
            .rev()
            .find_map(|(r, entries)| {
                entries
                    .iter()
                    .find(|(p, valid)| *valid && self.has_prevote_quorum(*r, &p.block_hash))
                    .map(|(p, _)| (*r, p.block_hash))
            });
        if let Some((r, v)) = earlier {
            if self.valid.is_none_or(|(valid_round, _)| r > valid_round) {
                self.valid = Some((r, v));
                return true;
            }
        }

        let rv = self.votes.get(&round);

        // Line 44: a prevote quorum for nil.
        if self.step == Step::Prevote && self.has_prevote_quorum(round, &NIL) {
            self.cast_vote(now, VoteType::Precommit, NIL, out);
            self.step = Step::Precommit;
            return true;
        }

        // Line 34: a prevote quorum for anything starts the prevote timer.
        if self.step == Step::Prevote && !self.prevote_timer_set {
            let any = rv.map_or(0, |rv| rv.prevotes.power_any(&self.voters));
            if self.voters.is_quorum(any) {
                self.prevote_timer_set = true;
                self.set_timer(TimeoutKind::Prevote, out);
                return true;
            }
        }

        // Line 47: a precommit quorum for anything starts the precommit timer.
        if !self.precommit_timer_set {
            let any = rv.map_or(0, |rv| rv.precommits.power_any(&self.voters));
            if self.voters.is_quorum(any) {
                self.precommit_timer_set = true;
                self.set_timer(TimeoutKind::Precommit, out);
                return true;
            }
        }

        false
    }

    fn has_prevote_quorum(&self, round: u32, hash: &Hash) -> bool {
        self.votes.get(&round).is_some_and(|rv| {
            self.voters
                .is_quorum(rv.prevotes.power_for(hash, &self.voters))
        })
    }

    fn decide(&mut self, round: u32, block_hash: Hash, out: &mut Vec<Action>) {
        let signatures = self.votes[&round]
            .precommits
            .votes_for(&block_hash)
            .map(|v| CommitSignature {
                validator: v.validator,
                signature: v.signature,
                timestamp: v.timestamp,
            })
            .collect();
        let commit = CommitInfo {
            height: self.height,
            round,
            block_hash,
            signatures,
        };
        self.finish(commit, out);
    }

    fn finish(&mut self, commit: CommitInfo, out: &mut Vec<Action>) {
        self.decision = Some(commit.block_hash);
        self.step = Step::Idle;
        out.push(Action::Commit {
            height: self.height,
            block_hash: commit.block_hash,
            commit,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::finality::verify_commit;
    use crate::types::cluster::ClusterId;
    use crate::types::validator::ValidatorInfo;

    const CHAIN: &str = "machine-test";

    fn key(i: u8) -> PrivateKey {
        PrivateKey::from_bytes(&[i + 1; 32])
    }

    fn id(i: u8) -> ValidatorId {
        validator_id(&key(i))
    }

    fn voters(n: u8) -> VoterSet {
        VoterSet::new((0..n).map(|i| (id(i), 10)))
    }

    /// Round-robin by validator index, so tests know who proposes.
    struct Fixed(Vec<ValidatorId>);

    impl ProposerSchedule for Fixed {
        fn proposer(&self, height: u64, round: u32, _: &VoterSet) -> Option<ValidatorId> {
            let n = self.0.len() as u64;
            Some(self.0[((height + round as u64) % n) as usize])
        }
    }

    fn config() -> ConsensusConfig {
        ConsensusConfig {
            chain_id: CHAIN.into(),
            timeout_propose_ms: 100,
            timeout_propose_delta_ms: 10,
            timeout_prevote_ms: 50,
            timeout_prevote_delta_ms: 10,
            timeout_precommit_ms: 50,
            timeout_precommit_delta_ms: 10,
        }
    }

    /// Node `me` of a 4-validator set where validator `(h + r) % 4` proposes.
    fn node(me: u8) -> ConsensusState {
        let schedule = Arc::new(Fixed((0..4).map(id).collect()));
        ConsensusState::new(config(), Some(key(me)), schedule)
    }

    fn block(tag: u8) -> Hash {
        Hash::compute(&[tag])
    }

    fn vote(i: u8, kind: VoteType, height: u64, round: u32, hash: Hash) -> Event {
        Event::Vote(Vote::sign(&key(i), CHAIN, kind, height, round, hash, 0))
    }

    fn proposal(i: u8, height: u64, round: u32, hash: Hash, pol: Option<u32>) -> Event {
        Event::Proposal {
            proposal: Proposal::sign(&key(i), CHAIN, height, round, hash, pol, 0),
            valid: true,
        }
    }

    fn broadcasts(actions: &[Action]) -> Vec<(VoteType, Hash)> {
        actions
            .iter()
            .filter_map(|a| match a {
                Action::Broadcast(Message::Vote(v)) => Some((v.vote_type, v.block_hash)),
                _ => None,
            })
            .collect()
    }

    fn commit(actions: &[Action]) -> Option<&CommitInfo> {
        actions.iter().find_map(|a| match a {
            Action::Commit { commit, .. } => Some(commit),
            _ => None,
        })
    }

    #[test]
    fn quorum_thresholds_are_strict() {
        let v = voters(3);
        assert!(!v.is_quorum(20));
        assert!(v.is_quorum(21));
        assert!(!v.exceeds_one_third(10));
        assert!(v.exceeds_one_third(11));
        assert!(!VoterSet::default().is_quorum(0));
    }

    #[test]
    fn stake_weighted_schedule_is_deterministic_and_weighted() {
        let schedule = StakeWeightedSchedule::new(CHAIN);
        let set = VoterSet::new([(id(0), 1), (id(1), 3)]);
        let mut wins = [0u32; 2];
        for round in 0..4000 {
            let p = schedule.proposer(1, round, &set).unwrap();
            assert_eq!(Some(p), schedule.proposer(1, round, &set));
            wins[usize::from(p == id(1))] += 1;
        }
        assert!((2800..3200).contains(&wins[1]), "{wins:?}");
    }

    #[test]
    fn proposer_requests_a_value_and_proposes_it() {
        let mut n = node(1); // height 1, round 0 → validator 1 proposes
        let actions = n.step(
            0,
            Event::NewHeight {
                height: 1,
                voters: voters(4),
            },
        );
        assert!(actions.contains(&Action::RequestValue {
            height: 1,
            round: 0
        }));

        let actions = n.step(
            5,
            Event::ProposeValue {
                height: 1,
                round: 0,
                block_hash: block(1),
            },
        );
        // Proposes, and as a validator immediately prevotes its own block.
        assert!(matches!(
            &actions[0],
            Action::Broadcast(Message::Proposal(p)) if p.block_hash == block(1) && p.pol_round.is_none()
        ));
        assert_eq!(broadcasts(&actions), vec![(VoteType::Prevote, block(1))]);
    }

    #[test]
    fn happy_path_decides_with_a_verifiable_commit() {
        let mut n = node(0);
        n.step(
            0,
            Event::NewHeight {
                height: 1,
                voters: voters(4),
            },
        );
        let actions = n.step(1, proposal(1, 1, 0, block(7), None));
        assert_eq!(broadcasts(&actions), vec![(VoteType::Prevote, block(7))]);

        n.step(2, vote(1, VoteType::Prevote, 1, 0, block(7)));
        let actions = n.step(3, vote(2, VoteType::Prevote, 1, 0, block(7)));
        assert_eq!(broadcasts(&actions), vec![(VoteType::Precommit, block(7))]);
        assert_eq!(n.locked(), Some((0, block(7))));

        assert!(commit(&n.step(4, vote(1, VoteType::Precommit, 1, 0, block(7)))).is_none());
        let actions = n.step(5, vote(3, VoteType::Precommit, 1, 0, block(7)));
        let c = commit(&actions).expect("decided").clone();
        assert_eq!((c.height, c.round, c.block_hash), (1, 0, block(7)));
        assert_eq!(n.current_step(), Step::Idle);

        // The commit verifies against a real validator set with equal stakes.
        let mut set = ValidatorSet::new();
        for i in 0..4 {
            let vid = set
                .register(ValidatorInfo::from_key(
                    &key(i),
                    ClusterId::AFRICA,
                    ValidatorInfo::MIN_STAKE,
                    0,
                ))
                .unwrap();
            set.bond(vid).unwrap();
        }
        assert_eq!(VoterSet::from_validator_set(&set).len(), 4);
        verify_commit(&c, CHAIN, &set).unwrap();
    }

    #[test]
    fn invalid_proposal_gets_a_nil_prevote() {
        let mut n = node(0);
        n.step(
            0,
            Event::NewHeight {
                height: 1,
                voters: voters(4),
            },
        );
        let actions = n.step(
            1,
            Event::Proposal {
                proposal: Proposal::sign(&key(1), CHAIN, 1, 0, block(1), None, 0),
                valid: false,
            },
        );
        assert_eq!(broadcasts(&actions), vec![(VoteType::Prevote, NIL)]);
    }

    #[test]
    fn proposal_from_the_wrong_proposer_is_ignored() {
        let mut n = node(0);
        n.step(
            0,
            Event::NewHeight {
                height: 1,
                voters: voters(4),
            },
        );
        let actions = n.step(1, proposal(2, 1, 0, block(1), None));
        assert!(broadcasts(&actions).is_empty());
        assert_eq!(n.current_step(), Step::Propose);
    }

    #[test]
    fn timeouts_drive_nil_votes_and_the_next_round() {
        let mut n = node(0);
        n.step(
            0,
            Event::NewHeight {
                height: 1,
                voters: voters(4),
            },
        );
        let t = |round, kind| {
            Event::Timeout(Timeout {
                height: 1,
                round,
                kind,
            })
        };

        let actions = n.step(100, t(0, TimeoutKind::Propose));
        assert_eq!(broadcasts(&actions), vec![(VoteType::Prevote, NIL)]);

        n.step(101, vote(1, VoteType::Prevote, 1, 0, block(1)));
        let actions = n.step(102, vote(2, VoteType::Prevote, 1, 0, block(2)));
        // A quorum of prevotes, but for nothing in particular: timer, not vote.
        assert!(actions.iter().any(|a| matches!(
            a,
            Action::SetTimer {
                timeout: Timeout {
                    kind: TimeoutKind::Prevote,
                    ..
                },
                ..
            }
        )));
        assert!(broadcasts(&actions).is_empty());

        let actions = n.step(200, t(0, TimeoutKind::Prevote));
        assert_eq!(broadcasts(&actions), vec![(VoteType::Precommit, NIL)]);

        // A stale timeout does nothing.
        assert!(n.step(201, t(0, TimeoutKind::Propose)).is_empty());

        n.step(202, vote(1, VoteType::Precommit, 1, 0, NIL));
        n.step(203, vote(2, VoteType::Precommit, 1, 0, NIL));
        n.step(300, t(0, TimeoutKind::Precommit));
        assert_eq!(n.round(), 1);
        assert_eq!(n.current_step(), Step::Propose);
    }

    #[test]
    fn nil_prevote_quorum_precommits_nil() {
        let mut n = node(0);
        n.step(
            0,
            Event::NewHeight {
                height: 1,
                voters: voters(4),
            },
        );
        n.step(
            100,
            Event::Timeout(Timeout {
                height: 1,
                round: 0,
                kind: TimeoutKind::Propose,
            }),
        );
        n.step(101, vote(1, VoteType::Prevote, 1, 0, NIL));
        let actions = n.step(102, vote(2, VoteType::Prevote, 1, 0, NIL));
        assert_eq!(broadcasts(&actions), vec![(VoteType::Precommit, NIL)]);
    }

    #[test]
    fn locked_node_rejects_a_different_block_without_a_newer_polka() {
        let mut n = node(0);
        n.step(
            0,
            Event::NewHeight {
                height: 1,
                voters: voters(4),
            },
        );
        // Round 0: lock on A.
        n.step(1, proposal(1, 1, 0, block(0xA), None));
        n.step(2, vote(1, VoteType::Prevote, 1, 0, block(0xA)));
        n.step(3, vote(2, VoteType::Prevote, 1, 0, block(0xA)));
        assert_eq!(n.locked(), Some((0, block(0xA))));

        // Round 1 (proposer 2) proposes B fresh: we stay locked, prevote nil.
        n.step(4, vote(2, VoteType::Precommit, 1, 0, NIL));
        n.step(5, vote(3, VoteType::Precommit, 1, 0, NIL));
        n.step(
            50,
            Event::Timeout(Timeout {
                height: 1,
                round: 0,
                kind: TimeoutKind::Precommit,
            }),
        );
        assert_eq!(n.round(), 1);
        let actions = n.step(51, proposal(2, 1, 1, block(0xB), None));
        assert_eq!(broadcasts(&actions), vec![(VoteType::Prevote, NIL)]);
    }

    #[test]
    fn proof_of_lock_from_a_later_round_unlocks() {
        let mut n = node(0);
        n.step(
            0,
            Event::NewHeight {
                height: 1,
                voters: voters(4),
            },
        );
        // Lock on A in round 0.
        n.step(1, proposal(1, 1, 0, block(0xA), None));
        n.step(2, vote(1, VoteType::Prevote, 1, 0, block(0xA)));
        n.step(3, vote(2, VoteType::Prevote, 1, 0, block(0xA)));
        // Round 1 saw a polka for B that we missed.
        for i in 1..4 {
            n.step(4, vote(i, VoteType::Prevote, 1, 1, block(0xB)));
        }
        // Skip to round 2 via f+1 messages there (line 55).
        n.step(5, vote(2, VoteType::Precommit, 1, 2, NIL));
        n.step(6, vote(3, VoteType::Precommit, 1, 2, NIL));
        assert_eq!(n.round(), 2);
        // Round 2's proposer (3) re-proposes B with pol_round 1: we follow it.
        let actions = n.step(7, proposal(3, 1, 2, block(0xB), Some(1)));
        assert_eq!(broadcasts(&actions), vec![(VoteType::Prevote, block(0xB))]);
    }

    #[test]
    fn decides_on_a_precommit_quorum_without_the_proposal() {
        let mut n = node(0);
        n.step(
            0,
            Event::NewHeight {
                height: 1,
                voters: voters(4),
            },
        );
        n.step(1, vote(1, VoteType::Precommit, 1, 3, block(9)));
        n.step(2, vote(2, VoteType::Precommit, 1, 3, block(9)));
        let actions = n.step(3, vote(3, VoteType::Precommit, 1, 3, block(9)));
        let c = commit(&actions).expect("decided");
        assert_eq!((c.round, c.block_hash), (3, block(9)));
    }

    #[test]
    fn equivocation_is_reported_once_and_first_vote_kept() {
        let mut n = node(0);
        n.step(
            0,
            Event::NewHeight {
                height: 1,
                voters: voters(4),
            },
        );
        n.step(1, vote(2, VoteType::Prevote, 1, 0, block(1)));
        let actions = n.step(2, vote(2, VoteType::Prevote, 1, 0, block(2)));
        assert!(matches!(
            &actions[..],
            [Action::Equivocation(e)] if e.offender() == id(2)
        ));
        assert!(n
            .step(3, vote(2, VoteType::Prevote, 1, 0, block(3)))
            .is_empty());
        assert_eq!(n.prevotes_for(0, &block(1)).len(), 1);

        let actions = n.step(4, proposal(1, 1, 0, block(5), None));
        assert!(!actions.iter().any(|a| matches!(a, Action::Equivocation(_))));
        let actions = n.step(5, proposal(1, 1, 0, block(6), None));
        assert!(matches!(
            &actions[..],
            [Action::Equivocation(Equivocation::Proposal { .. })]
        ));
    }

    #[test]
    fn equivocators_vote_still_counts_toward_a_proposed_block() {
        let mut n = node(0);
        n.step(
            0,
            Event::NewHeight {
                height: 1,
                voters: voters(4),
            },
        );
        // Validator 3 equivocates: we see its prevote for X first.
        n.step(1, vote(3, VoteType::Prevote, 1, 0, block(0xE)));
        n.step(2, proposal(1, 1, 0, block(0xA), None)); // we prevote A
        n.step(3, vote(1, VoteType::Prevote, 1, 0, block(0xA)));
        assert_eq!(n.locked(), None);
        // Its prevote for the proposed block A is reported but still counted:
        // 0, 1 and 3 make a polka.
        let actions = n.step(4, vote(3, VoteType::Prevote, 1, 0, block(0xA)));
        assert!(actions.iter().any(|a| matches!(a, Action::Equivocation(_))));
        assert_eq!(n.locked(), Some((0, block(0xA))));
        assert_eq!(n.prevotes_for(0, &block(0xA)).len(), 3);
    }

    #[test]
    fn proof_of_lock_from_an_earlier_round_sets_the_valid_value() {
        let mut n = node(0);
        n.step(
            0,
            Event::NewHeight {
                height: 1,
                voters: voters(4),
            },
        );
        // Validator 3 equivocated in round 1: we saw its prevote for C first.
        n.step(1, vote(3, VoteType::Prevote, 1, 1, block(0xC)));
        // Jump to round 3 (f + 1 messages there). We propose in round 3, but
        // have nothing locked or valid: we ask for a fresh block.
        n.step(2, vote(1, VoteType::Precommit, 1, 3, NIL));
        let actions = n.step(3, vote(2, VoteType::Precommit, 1, 3, NIL));
        assert_eq!(n.round(), 3);
        assert!(actions.contains(&Action::RequestValue {
            height: 1,
            round: 3
        }));

        // A proof of lock for B in round 1 arrives.
        let prevotes: Vec<Vote> = [1, 2, 3]
            .iter()
            .map(|i| Vote::sign(&key(*i), CHAIN, VoteType::Prevote, 1, 1, block(0xB), 0))
            .collect();
        let proposal = Proposal::sign(&key(2), CHAIN, 1, 1, block(0xB), None, 0);
        let actions = n.step(
            4,
            Event::Polka {
                proposal: proposal.clone(),
                valid: true,
                prevotes: prevotes.clone(),
            },
        );
        assert!(actions.iter().any(|a| matches!(a, Action::Equivocation(_))));
        assert_eq!(n.valid(), Some((1, block(0xB))));
        assert_eq!(n.locked(), None, "valid, not locked");
        let (pol_proposal, pol_votes) = n.proof_of_lock().unwrap();
        assert_eq!((pol_proposal, pol_votes.len()), (proposal, 3));

        // Next time we propose (round 7), we re-propose B with its proof.
        n.step(5, vote(1, VoteType::Precommit, 1, 7, NIL));
        let actions = n.step(6, vote(2, VoteType::Precommit, 1, 7, NIL));
        assert!(actions.iter().any(|a| matches!(
            a,
            Action::Broadcast(Message::Proposal(p))
                if p.round == 7 && p.block_hash == block(0xB) && p.pol_round == Some(1)
        )));
    }

    #[test]
    fn polka_without_a_quorum_is_ignored() {
        let mut n = node(0);
        n.step(
            0,
            Event::NewHeight {
                height: 1,
                voters: voters(4),
            },
        );
        let prevotes = [1, 2]
            .iter()
            .map(|i| Vote::sign(&key(*i), CHAIN, VoteType::Prevote, 1, 1, block(0xB), 0))
            .collect();
        let proposal = Proposal::sign(&key(2), CHAIN, 1, 1, block(0xB), None, 0);
        n.step(
            1,
            Event::Polka {
                proposal,
                valid: true,
                prevotes,
            },
        );
        assert_eq!(n.valid(), None);
        assert!(n.proof_of_lock().is_none());
    }

    #[test]
    fn next_height_messages_are_buffered_until_new_height() {
        let mut n = node(0);
        n.step(
            0,
            Event::NewHeight {
                height: 1,
                voters: voters(4),
            },
        );
        // Height-2 precommits arrive early.
        for i in 1..4 {
            n.step(1, vote(i, VoteType::Precommit, 2, 0, block(2)));
        }
        // Height-3 messages are not buffered.
        n.step(1, vote(1, VoteType::Precommit, 3, 0, block(3)));
        let actions = n.step(
            2,
            Event::NewHeight {
                height: 2,
                voters: voters(4),
            },
        );
        let c = commit(&actions).expect("decided from the buffer");
        assert_eq!((c.height, c.block_hash), (2, block(2)));
    }

    #[test]
    fn commit_certificate_decides_only_with_a_quorum_of_known_signers() {
        let signed = |signers: &[u8]| CommitInfo {
            height: 1,
            round: 4,
            block_hash: block(3),
            signatures: signers
                .iter()
                .map(|i| {
                    let v = Vote::sign(&key(*i), CHAIN, VoteType::Precommit, 1, 4, block(3), 0);
                    CommitSignature {
                        validator: v.validator,
                        signature: v.signature,
                        timestamp: 0,
                    }
                })
                .collect(),
        };
        let mut n = node(0);
        n.step(
            0,
            Event::NewHeight {
                height: 1,
                voters: voters(4),
            },
        );
        assert!(n.step(1, Event::Commit(signed(&[1, 2]))).is_empty());
        assert!(n.step(1, Event::Commit(signed(&[1, 1, 2]))).is_empty());
        assert!(n.step(1, Event::Commit(signed(&[1, 2, 9]))).is_empty());
        let actions = n.step(2, Event::Commit(signed(&[1, 2, 3])));
        let c = commit(&actions).expect("decided");
        assert_eq!((c.round, c.block_hash), (4, block(3)));
        assert_eq!(n.decision(), Some(block(3)));
    }

    #[test]
    fn observer_decides_but_never_votes() {
        let schedule = Arc::new(Fixed((0..4).map(id).collect()));
        let mut n = ConsensusState::new(config(), None, schedule);
        n.step(
            0,
            Event::NewHeight {
                height: 1,
                voters: voters(4),
            },
        );
        let mut all = n.step(1, proposal(1, 1, 0, block(1), None));
        for i in 0..3 {
            all.extend(n.step(2, vote(i, VoteType::Prevote, 1, 0, block(1))));
            all.extend(n.step(3, vote(i, VoteType::Precommit, 1, 0, block(1))));
        }
        assert!(broadcasts(&all).is_empty());
        assert!(commit(&all).is_some());
    }

    #[test]
    fn non_voter_votes_are_ignored() {
        let mut n = node(0);
        n.step(
            0,
            Event::NewHeight {
                height: 1,
                voters: voters(4),
            },
        );
        // Validator 9 is not in the set; three of its votes change nothing.
        n.step(1, vote(9, VoteType::Precommit, 1, 0, block(1)));
        let actions = n.step(2, vote(9, VoteType::Precommit, 1, 1, block(1)));
        assert!(actions.is_empty());
        assert_eq!(n.round(), 0);
    }

    #[test]
    fn step_is_deterministic() {
        let script = || {
            let mut n = node(1);
            let mut all = n.step(
                0,
                Event::NewHeight {
                    height: 1,
                    voters: voters(4),
                },
            );
            all.extend(n.step(
                1,
                Event::ProposeValue {
                    height: 1,
                    round: 0,
                    block_hash: block(4),
                },
            ));
            for i in [0, 2, 3] {
                all.extend(n.step(2, vote(i, VoteType::Prevote, 1, 0, block(4))));
                all.extend(n.step(3, vote(i, VoteType::Precommit, 1, 0, block(4))));
            }
            all
        };
        assert_eq!(script(), script());
    }
}
