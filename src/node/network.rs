//! Peer-to-peer networking: connects the consensus [`Driver`] to other nodes.
//!
//! Transport is libp2p over TCP, encrypted with Noise and multiplexed with
//! Yamux. Three channels, deliberately separate (ROADMAP §P3):
//!
//! - **Gossipsub** carries proposals, votes and transactions to everyone,
//!   on two topics per chain (`nexora/<chain>/consensus/1` and
//!   `nexora/<chain>/tx/1`). Messages are bincode-encoded and addressed by
//!   their hash, so the same vote published by two nodes is one message.
//!   The driver validates every message (signatures, height) before it is
//!   forwarded, and senders of invalid ones lose score. Publishing floods
//!   our own messages to every subscribed peer, so validators connected to
//!   each other still hear each other in one hop.
//! - **Direct requests** on `/nexora/consensus/1`: status, block sync, and
//!   periodic resends of our own messages (votes to every peer, proposals
//!   to the configured peers, `--peer`). Configured peers are also gossipsub
//!   *explicit peers*: always forwarded to, never scored. For the validator
//!   mesh and sentry links.
//! - **Kademlia** (`/nexora/<chain>/kad/1`) discovers peers beyond the
//!   configured ones. Configured peers double as bootnodes; the node keeps
//!   dialling discovered peers until it has `max_peers / 2` connections.
//!
//! **Abuse.** Connections are capped (`max_peers` each way, two per peer).
//! Each peer that is not configured has a request budget (token buckets
//! for gossip and sync requests) and a penalty score: dropped requests and
//! invalid messages add points, points decay over time, and a peer
//! reaching [`BAN_POINTS`] is banned for [`BAN_DURATION`]. Configured peers
//! are trusted links and are never limited or banned.
//!
//! **Sentries.** A validator can hide behind sentry nodes: it connects only
//! to its own sentries (`reserved_only`, which also refuses every other
//! inbound connection and turns discovery off) and the sentries face the
//! network. A reserved-only node does not speak Kademlia, so sentries never
//! put it in their routing tables, and gossipsub peer exchange is off.
//!
//! Every connection is also pinged every few seconds; the round-trip times,
//! labelled with each peer's node name (sent in identify), feed the RTT
//! matrix on the devnet dashboard.

use super::consensus::{Driver, NetMessage, Outbound, SyncRequest, SyncResponse, Verdict};
use super::metrics::Metrics;
use super::now_ms;
use crate::crypto::Hash;
use crate::storage::Storage;
use crate::types::transaction::SignedTransaction;
use bincode::Options;
use futures::StreamExt;
use libp2p::identity::Keypair;
use libp2p::multiaddr::Protocol;
use libp2p::request_response::{self, ProtocolSupport};
use libp2p::swarm::behaviour::toggle::Toggle;
use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{
    allow_block_list, connection_limits, gossipsub, identify, kad, noise, ping, tcp, yamux,
    Multiaddr, PeerId, StreamProtocol, Swarm,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

const PROTOCOL: &str = "/nexora/consensus/1";
const IDENTIFY_PROTOCOL: &str = "/nexora/id/1";
const MAX_REQUEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_RESPONSE_BYTES: u64 = 64 * 1024 * 1024;
/// Largest gossip message: a full block with its proposal fits.
pub const MAX_GOSSIP_BYTES: usize = 4 * 1024 * 1024;
const REDIAL_INTERVAL: Duration = Duration::from_secs(3);
const PING_INTERVAL: Duration = Duration::from_secs(5);
/// How often to walk the DHT while short of the target.
const DISCOVERY_INTERVAL: Duration = Duration::from_secs(30);
/// Identify's agent version is `nexora/<version>/<node name>`.
const AGENT_PREFIX: &str = "nexora/";

/// Connections accepted (and dialled) at most, each way.
pub const DEFAULT_MAX_PEERS: usize = 50;
/// Penalty at which a peer is banned.
pub const BAN_POINTS: f64 = 100.0;
pub const BAN_DURATION: Duration = Duration::from_secs(600);
/// Penalty points forgotten per second.
const POINTS_DECAY_PER_SEC: f64 = 1.0;
/// Penalty for a request over budget, and for an invalid message: two
/// invalid messages ban, as gossipsub itself graylists a peer after two.
const LIMITED_POINTS: f64 = 1.0;
const INVALID_POINTS: f64 = 50.0;
/// Gossipsub score under which a peer's messages are ignored; we ban it.
const GRAYLIST_THRESHOLD: f64 = -200.0;
/// Request budgets of a peer that is not configured: (per second, burst).
/// An honest validator resends its few messages for the round plus a status
/// every gossip interval (as short as 100 ms), to whoever it configured:
/// well under 100 a second.
const GOSSIP_BUDGET: (f64, f64) = (100.0, 300.0);
const SYNC_BUDGET: (f64, f64) = (4.0, 20.0);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WireRequest {
    Gossip(Box<NetMessage>),
    Sync(SyncRequest),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WireResponse {
    Ack,
    Sync(SyncResponse),
}

#[derive(NetworkBehaviour)]
struct Behaviour {
    limits: connection_limits::Behaviour,
    blocked: allow_block_list::Behaviour<allow_block_list::BlockedPeers>,
    identify: identify::Behaviour,
    ping: ping::Behaviour,
    consensus: request_response::json::Behaviour<WireRequest, WireResponse>,
    gossipsub: gossipsub::Behaviour,
    kad: Toggle<kad::Behaviour<kad::store::MemoryStore>>,
}

/// Transactions accepted by RPC, to be gossiped.
pub type TxGossip = mpsc::UnboundedSender<SignedTransaction>;

pub struct NetworkConfig {
    pub identity: Keypair,
    /// Names the gossip topics and the DHT, so chains never mix.
    pub chain_id: String,
    pub listen: Vec<Multiaddr>,
    /// Peers to keep connected to (redialled while disconnected). They are
    /// trusted links: bootnodes, the validator mesh, sentries.
    pub peers: Vec<Multiaddr>,
    /// Human-readable name other nodes see in identify and label our RTT
    /// with, e.g. `af-1`. Empty to use the peer id.
    pub node_name: String,
    /// Talk only to `peers`: connections from anyone else are closed at
    /// once, and discovery is off. For a validator behind sentries.
    pub reserved_only: bool,
    /// Find more peers through Kademlia (ignored when `reserved_only`).
    pub discovery: bool,
    /// Most connections each way.
    pub max_peers: usize,
}

impl NetworkConfig {
    /// Defaults: discovery on, [`DEFAULT_MAX_PEERS`], no listen addresses,
    /// no peers.
    pub fn new(identity: Keypair, chain_id: &str) -> Self {
        NetworkConfig {
            identity,
            chain_id: chain_id.to_string(),
            listen: Vec::new(),
            peers: Vec::new(),
            node_name: String::new(),
            reserved_only: false,
            discovery: true,
            max_peers: DEFAULT_MAX_PEERS,
        }
    }
}

fn agent_version(node_name: &str) -> String {
    format!("{AGENT_PREFIX}{}/{node_name}", env!("CARGO_PKG_VERSION"))
}

/// The node name in a peer's agent version, if it is a named Nexora node.
fn node_name_of(agent: &str) -> Option<&str> {
    let rest = agent.strip_prefix(AGENT_PREFIX)?;
    let (_, name) = rest.split_once('/')?;
    (!name.is_empty()).then_some(name)
}

/// Load this node's network identity from `path`, creating it if missing.
/// It is separate from the validator key: rotating one never touches the
/// other.
pub fn load_or_create_identity(path: &Path) -> Result<Keypair, String> {
    let mut seed = match std::fs::read_to_string(path) {
        Ok(text) => {
            let bytes = hex::decode(text.trim())
                .map_err(|e| format!("{}: not hex: {e}", path.display()))?;
            <[u8; 32]>::try_from(bytes.as_slice())
                .map_err(|_| format!("{}: expected 32 bytes", path.display()))?
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let seed: [u8; 32] = rand::random();
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
            }
            std::fs::write(path, hex::encode(seed)).map_err(|e| e.to_string())?;
            seed
        }
        Err(err) => return Err(format!("{}: {err}", path.display())),
    };
    Keypair::ed25519_from_bytes(&mut seed).map_err(|e| e.to_string())
}

// ── Gossip encoding and topics ──────────────────────────────────────────────

fn gossip_codec() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_GOSSIP_BYTES as u64)
        .reject_trailing_bytes()
}

/// A gossip message's bytes on the wire.
pub fn encode_gossip(msg: &NetMessage) -> Vec<u8> {
    gossip_codec()
        .serialize(msg)
        .expect("gossip messages serialize")
}

/// Decode untrusted gossip bytes. Decoding never reads past `bytes`, so a
/// lying length prefix fails instead of allocating.
pub fn decode_gossip(bytes: &[u8]) -> Result<NetMessage, String> {
    if bytes.len() > MAX_GOSSIP_BYTES {
        return Err("gossip message too large".into());
    }
    gossip_codec()
        .deserialize(bytes)
        .map_err(|e| format!("bad gossip message: {e}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TopicKind {
    Consensus,
    Transactions,
}

struct Topics {
    consensus: gossipsub::IdentTopic,
    transactions: gossipsub::IdentTopic,
}

impl Topics {
    fn new(chain_id: &str) -> Self {
        Topics {
            consensus: gossipsub::IdentTopic::new(format!("nexora/{chain_id}/consensus/1")),
            transactions: gossipsub::IdentTopic::new(format!("nexora/{chain_id}/tx/1")),
        }
    }

    fn kind(&self, hash: &gossipsub::TopicHash) -> Option<TopicKind> {
        if *hash == self.consensus.hash() {
            Some(TopicKind::Consensus)
        } else if *hash == self.transactions.hash() {
            Some(TopicKind::Transactions)
        } else {
            None
        }
    }
}

/// Which topic a message travels on; status messages never gossip.
fn topic_of(msg: &NetMessage) -> Option<TopicKind> {
    match msg {
        NetMessage::Proposal { .. } | NetMessage::Vote(_) | NetMessage::Polka { .. } => {
            Some(TopicKind::Consensus)
        }
        NetMessage::Transaction(_) => Some(TopicKind::Transactions),
        NetMessage::Status { .. } => None,
    }
}

fn score_params(topics: &Topics) -> gossipsub::PeerScoreParams {
    let topic = gossipsub::TopicScoreParams {
        topic_weight: 1.0,
        // A little credit for staying in the mesh and for delivering
        // messages first, capped so that it cannot outweigh misbehaviour.
        time_in_mesh_weight: 0.1,
        time_in_mesh_quantum: Duration::from_secs(1),
        time_in_mesh_cap: 60.0,
        first_message_deliveries_weight: 1.0,
        first_message_deliveries_decay: 0.9,
        first_message_deliveries_cap: 50.0,
        // Quiet topics are normal (few transactions, one proposal a slot):
        // no penalty for delivering little.
        mesh_message_deliveries_weight: 0.0,
        mesh_failure_penalty_weight: 0.0,
        // Invalid messages hurt, quadratically: two forged votes push a
        // peer under the graylist threshold.
        invalid_message_deliveries_weight: -100.0,
        invalid_message_deliveries_decay: 0.99,
        ..Default::default()
    };
    let mut params = gossipsub::PeerScoreParams::default();
    params.topics.insert(topics.consensus.hash(), topic.clone());
    params.topics.insert(topics.transactions.hash(), topic);
    params.topic_score_cap = 100.0;
    params
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

fn build_swarm(config: &NetworkConfig, topics: &Topics) -> Result<Swarm<Behaviour>, String> {
    let discovery = config.discovery && !config.reserved_only;
    let kad_protocol = StreamProtocol::try_from_owned(format!("/nexora/{}/kad/1", config.chain_id))
        .map_err(|e| e.to_string())?;
    let max_peers = config.max_peers.max(1) as u32;
    let node_name = config.node_name.clone();
    let mut swarm = libp2p::SwarmBuilder::with_existing_identity(config.identity.clone())
        .with_tokio()
        .with_tcp(
            tcp::Config::default().nodelay(true),
            noise::Config::new,
            yamux::Config::default,
        )
        .map_err(|e| e.to_string())?
        .with_behaviour(|key| -> Result<Behaviour, BoxError> {
            let codec = request_response::json::codec::Codec::default()
                .set_request_size_maximum(MAX_REQUEST_BYTES)
                .set_response_size_maximum(MAX_RESPONSE_BYTES);
            let gossip_config = gossipsub::ConfigBuilder::default()
                .validation_mode(gossipsub::ValidationMode::Anonymous)
                .validate_messages()
                .message_id_fn(|m: &gossipsub::Message| {
                    gossipsub::MessageId::from(Hash::compute(&m.data).0.to_vec())
                })
                .max_transmit_size(MAX_GOSSIP_BYTES)
                .build()?;
            let mut gossipsub = gossipsub::Behaviour::new(
                gossipsub::MessageAuthenticity::Anonymous,
                gossip_config,
            )?;
            gossipsub.with_peer_score(
                score_params(topics),
                gossipsub::PeerScoreThresholds {
                    gossip_threshold: -50.0,
                    publish_threshold: -100.0,
                    graylist_threshold: GRAYLIST_THRESHOLD,
                    ..Default::default()
                },
            )?;
            let peer_id = key.public().to_peer_id();
            let kad = discovery.then(|| {
                let mut kad = kad::Behaviour::with_config(
                    peer_id,
                    kad::store::MemoryStore::new(peer_id),
                    kad::Config::new(kad_protocol.clone()),
                );
                kad.set_mode(Some(kad::Mode::Server));
                kad
            });
            let limits = connection_limits::ConnectionLimits::default()
                .with_max_established_incoming(Some(max_peers))
                .with_max_established_outgoing(Some(max_peers))
                .with_max_established_per_peer(Some(2))
                .with_max_pending_incoming(Some(64));
            Ok(Behaviour {
                limits: connection_limits::Behaviour::new(limits),
                blocked: allow_block_list::Behaviour::default(),
                identify: identify::Behaviour::new(
                    identify::Config::new(IDENTIFY_PROTOCOL.to_string(), key.public())
                        .with_agent_version(agent_version(&node_name)),
                ),
                ping: ping::Behaviour::new(ping::Config::new().with_interval(PING_INTERVAL)),
                consensus: request_response::Behaviour::with_codec(
                    codec,
                    [(StreamProtocol::new(PROTOCOL), ProtocolSupport::Full)],
                    request_response::Config::default()
                        .with_request_timeout(Duration::from_secs(20)),
                ),
                gossipsub,
                kad: Toggle::from(kad),
            })
        })
        .map_err(|e| e.to_string())?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(3600)))
        .build();
    for topic in [&topics.consensus, &topics.transactions] {
        swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(topic)
            .map_err(|e| e.to_string())?;
    }
    Ok(swarm)
}

/// The peer id in a `/p2p/…` suffix, if the address has one.
fn peer_of(addr: &Multiaddr) -> Option<PeerId> {
    addr.iter().find_map(|p| match p {
        Protocol::P2p(id) => Some(id),
        _ => None,
    })
}

// ── Per-peer budgets and penalties ──────────────────────────────────────────

/// Refills at `rate` per second up to `burst`.
#[derive(Debug, Clone)]
struct TokenBucket {
    tokens: f64,
    rate: f64,
    burst: f64,
    at: Instant,
}

impl TokenBucket {
    fn new((rate, burst): (f64, f64), now: Instant) -> Self {
        TokenBucket {
            tokens: burst,
            rate,
            burst,
            at: now,
        }
    }

    fn take(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.at).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
        self.at = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestKind {
    Gossip,
    Sync,
}

/// What we hold against one peer.
#[derive(Debug, Clone)]
struct PeerGuard {
    gossip: TokenBucket,
    sync: TokenBucket,
    points: f64,
    at: Instant,
}

impl PeerGuard {
    fn new(now: Instant) -> Self {
        PeerGuard {
            gossip: TokenBucket::new(GOSSIP_BUDGET, now),
            sync: TokenBucket::new(SYNC_BUDGET, now),
            points: 0.0,
            at: now,
        }
    }

    fn allow(&mut self, kind: RequestKind, now: Instant) -> bool {
        match kind {
            RequestKind::Gossip => self.gossip.take(now),
            RequestKind::Sync => self.sync.take(now),
        }
    }

    /// Current penalty, after decay.
    fn points(&mut self, now: Instant) -> f64 {
        let elapsed = now.saturating_duration_since(self.at).as_secs_f64();
        self.points = (self.points - elapsed * POINTS_DECAY_PER_SEC).max(0.0);
        self.at = now;
        self.points
    }

    /// Add `points`; returns the new total.
    fn penalize(&mut self, points: f64, now: Instant) -> f64 {
        self.points(now);
        self.points += points;
        self.points
    }
}

/// A running network node. Call [`NetworkService::run`] to drive it.
pub struct NetworkService<S: Storage> {
    swarm: Swarm<Behaviour>,
    driver: Driver<S, PeerId>,
    peers: Vec<Multiaddr>,
    connected: HashSet<PeerId>,
    /// Which configured address reached which peer.
    reached: HashMap<Multiaddr, PeerId>,
    /// Outstanding sync requests.
    syncs: HashSet<request_response::OutboundRequestId>,
    /// Peers' node names, learned from identify.
    names: HashMap<PeerId, String>,
    metrics: Arc<Metrics>,
    reserved_only: bool,
    topics: Topics,
    kad_protocol: String,
    /// Connections to aim for through discovery.
    target_peers: usize,
    next_walk: Instant,
    guards: HashMap<PeerId, PeerGuard>,
    /// Banned peers and when their ban ends.
    bans: HashMap<PeerId, Instant>,
}

impl<S: Storage + Send + 'static> NetworkService<S> {
    /// Bind the listen addresses. Returns the service and the addresses
    /// actually bound (useful with port 0).
    pub async fn start(
        config: NetworkConfig,
        driver: Driver<S, PeerId>,
    ) -> Result<(Self, Vec<Multiaddr>), String> {
        let topics = Topics::new(&config.chain_id);
        let mut swarm = build_swarm(&config, &topics)?;
        for addr in &config.listen {
            swarm.listen_on(addr.clone()).map_err(|e| e.to_string())?;
        }
        // Wait until every listener reports its address.
        let mut bound = Vec::new();
        while bound.len() < config.listen.len() {
            if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
                bound.push(address);
            }
        }
        let local = *swarm.local_peer_id();
        for addr in &bound {
            log::info!(
                "p2p listening on {}",
                addr.clone().with(Protocol::P2p(local))
            );
        }
        // Configured peers with a known id seed the DHT.
        if let Some(kad) = swarm.behaviour_mut().kad.as_mut() {
            for addr in &config.peers {
                if let Some(peer) = peer_of(addr) {
                    kad.add_address(&peer, addr.clone());
                }
            }
            let _ = kad.bootstrap();
        }
        let metrics = driver.metrics();
        let mut service = NetworkService {
            swarm,
            driver,
            names: HashMap::new(),
            metrics,
            peers: config.peers,
            connected: HashSet::new(),
            reached: HashMap::new(),
            syncs: HashSet::new(),
            reserved_only: config.reserved_only,
            topics,
            kad_protocol: format!("/nexora/{}/kad/1", config.chain_id),
            target_peers: (config.max_peers / 2).max(1),
            next_walk: Instant::now(),
            guards: HashMap::new(),
            bans: HashMap::new(),
        };
        service.dial_missing();
        Ok((service, bound))
    }

    pub fn local_peer_id(&self) -> PeerId {
        *self.swarm.local_peer_id()
    }

    /// Keep `addr` connected too.
    pub fn add_peer(&mut self, addr: Multiaddr) {
        self.peers.push(addr);
        self.dial_missing();
    }

    pub fn chain(&self) -> super::SharedChain<S> {
        self.driver.chain()
    }

    pub fn metrics(&self) -> Arc<Metrics> {
        self.metrics.clone()
    }

    /// Whether `peer` is one of the configured peers.
    fn is_reserved(&self, peer: &PeerId) -> bool {
        self.peers
            .iter()
            .any(|addr| peer_of(addr).or_else(|| self.reached.get(addr).copied()) == Some(*peer))
    }

    /// How a peer is labelled in metrics and logs.
    fn peer_name(&self, peer: &PeerId) -> String {
        self.names
            .get(peer)
            .cloned()
            .unwrap_or_else(|| peer.to_string())
    }

    /// Run until `shutdown` resolves. `txs` carries transactions RPC
    /// accepted, for gossip.
    pub async fn run(
        mut self,
        mut txs: mpsc::UnboundedReceiver<SignedTransaction>,
        shutdown: impl Future<Output = ()>,
    ) {
        tokio::pin!(shutdown);
        self.driver.start(now_ms());
        self.flush();
        let mut redial = tokio::time::interval(REDIAL_INTERVAL);
        loop {
            let wait = self.driver.next_wakeup().saturating_sub(now_ms());
            let sleep = tokio::time::sleep(Duration::from_millis(wait.clamp(1, 1_000)));
            tokio::select! {
                _ = &mut shutdown => break,
                _ = sleep => self.driver.tick(now_ms()),
                _ = redial.tick() => {
                    self.dial_missing();
                    self.discover();
                    self.ban_graylisted();
                    self.expire_bans();
                }
                Some(tx) = txs.recv() => {
                    self.driver.gossip_transaction(tx);
                }
                event = self.swarm.select_next_some() => self.on_swarm_event(event),
            }
            // The sleep above is rebuilt every iteration, so a busy swarm
            // (an event always ready) would starve it: consensus timers
            // would never fire. Run them whenever they are due.
            let now = now_ms();
            if self.driver.next_wakeup() <= now {
                self.driver.tick(now);
            }
            self.flush();
        }
    }

    fn dial_missing(&mut self) {
        let local = *self.swarm.local_peer_id();
        for addr in self.peers.clone() {
            let known = peer_of(&addr).or_else(|| self.reached.get(&addr).copied());
            if known.is_some_and(|p| p == local || self.connected.contains(&p)) {
                continue;
            }
            // Dial from a fresh ephemeral port. libp2p otherwise dials from
            // our listen port, so two nodes dialling each other at once
            // both claim the same address pair, and the OS refuses one of
            // them for good (seen on Windows as error 10048: the pair never
            // connected). Port reuse only helps NAT hole punching.
            let opts = match peer_of(&addr) {
                Some(peer) => DialOpts::peer_id(peer)
                    .addresses(vec![addr.clone()])
                    .condition(PeerCondition::DisconnectedAndNotDialing)
                    .allocate_new_port()
                    .build(),
                None => DialOpts::unknown_peer_id()
                    .address(addr.clone())
                    .allocate_new_port()
                    .build(),
            };
            if let Err(err) = self.swarm.dial(opts) {
                log::debug!("dial {addr}: {err}");
            }
        }
    }

    /// Dial peers from the routing table while short of the target, and
    /// walk the DHT now and then to fill it.
    fn discover(&mut self) {
        let missing = self.target_peers.saturating_sub(self.connected.len());
        if missing == 0 {
            return;
        }
        let local = *self.swarm.local_peer_id();
        let connected = &self.connected;
        let bans = &self.bans;
        let Some(kad) = self.swarm.behaviour_mut().kad.as_mut() else {
            return;
        };
        let candidates: Vec<(PeerId, Vec<Multiaddr>)> = kad
            .kbuckets()
            .flat_map(|bucket| {
                bucket
                    .iter()
                    .map(|entry| {
                        (
                            *entry.node.key.preimage(),
                            entry.node.value.iter().cloned().collect::<Vec<_>>(),
                        )
                    })
                    .collect::<Vec<_>>()
            })
            .filter(|(peer, _)| {
                *peer != local && !connected.contains(peer) && !bans.contains_key(peer)
            })
            .take(missing)
            .collect();
        if Instant::now() >= self.next_walk {
            kad.get_closest_peers(PeerId::random());
            self.next_walk = Instant::now() + DISCOVERY_INTERVAL;
        }
        for (peer, addresses) in candidates {
            let opts = DialOpts::peer_id(peer)
                .addresses(addresses)
                .condition(PeerCondition::DisconnectedAndNotDialing)
                .allocate_new_port()
                .build();
            if let Err(err) = self.swarm.dial(opts) {
                log::debug!("dial discovered {peer}: {err}");
            }
        }
    }

    /// Ban peers gossipsub already ignores (invalid messages, broken
    /// promises, spam), so they stop holding a connection slot.
    fn ban_graylisted(&mut self) {
        let graylisted: Vec<PeerId> = self
            .connected
            .iter()
            .copied()
            .filter(|peer| {
                self.swarm
                    .behaviour()
                    .gossipsub
                    .peer_score(peer)
                    .is_some_and(|score| score < GRAYLIST_THRESHOLD)
            })
            .collect();
        for peer in graylisted {
            self.penalize(peer, BAN_POINTS);
        }
    }

    fn expire_bans(&mut self) {
        let now = Instant::now();
        let expired: Vec<PeerId> = self
            .bans
            .iter()
            .filter(|(_, until)| **until <= now)
            .map(|(peer, _)| *peer)
            .collect();
        for peer in expired {
            self.bans.remove(&peer);
            self.swarm.behaviour_mut().blocked.unblock_peer(peer);
            log::info!("ban on {peer} lifted");
        }
        // Forget departed peers once nothing is held against them.
        let connected = &self.connected;
        self.guards
            .retain(|peer, guard| connected.contains(peer) || guard.points(now) > 0.0);
    }

    /// Whether a request from `peer` fits its budget. Configured peers have
    /// no budget.
    fn allow(&mut self, peer: PeerId, kind: RequestKind) -> bool {
        if self.is_reserved(&peer) {
            return true;
        }
        let now = Instant::now();
        let allowed = self
            .guards
            .entry(peer)
            .or_insert_with(|| PeerGuard::new(now))
            .allow(kind, now);
        if !allowed {
            self.metrics.request_limited();
            self.penalize(peer, LIMITED_POINTS);
        }
        allowed
    }

    /// Hold `points` against `peer`; ban it at [`BAN_POINTS`].
    fn penalize(&mut self, peer: PeerId, points: f64) {
        if self.is_reserved(&peer) {
            log::warn!("configured peer {} misbehaved", self.peer_name(&peer));
            return;
        }
        let now = Instant::now();
        let total = self
            .guards
            .entry(peer)
            .or_insert_with(|| PeerGuard::new(now))
            .penalize(points, now);
        if total >= BAN_POINTS && !self.bans.contains_key(&peer) {
            log::warn!(
                "banning {} for {} s (penalty {total:.0})",
                self.peer_name(&peer),
                BAN_DURATION.as_secs()
            );
            self.bans.insert(peer, now + BAN_DURATION);
            self.metrics.peer_banned();
            self.swarm.behaviour_mut().blocked.block_peer(peer);
        }
    }

    fn on_gossip(
        &mut self,
        now: u64,
        source: PeerId,
        id: gossipsub::MessageId,
        message: gossipsub::Message,
    ) {
        let topic = self.topics.kind(&message.topic);
        let verdict = match decode_gossip(&message.data) {
            Ok(msg) if topic.is_some() && topic == topic_of(&msg) => {
                self.driver.handle_message(now, source, msg)
            }
            _ => Verdict::Reject,
        };
        let acceptance = match verdict {
            Verdict::Accept => gossipsub::MessageAcceptance::Accept,
            Verdict::Ignore => gossipsub::MessageAcceptance::Ignore,
            Verdict::Reject => gossipsub::MessageAcceptance::Reject,
        };
        self.swarm
            .behaviour_mut()
            .gossipsub
            .report_message_validation_result(&id, &source, acceptance);
        if verdict == Verdict::Reject {
            self.penalize(source, INVALID_POINTS);
        }
    }

    fn on_request(
        &mut self,
        now: u64,
        peer: PeerId,
        request: WireRequest,
        channel: request_response::ResponseChannel<WireResponse>,
    ) {
        let kind = match &request {
            WireRequest::Gossip(_) => RequestKind::Gossip,
            WireRequest::Sync(_) => RequestKind::Sync,
        };
        if !self.allow(peer, kind) {
            // Dropping the channel tells the peer only that it failed.
            return;
        }
        let response = match request {
            WireRequest::Gossip(msg) => {
                if self.driver.handle_message(now, peer, *msg) == Verdict::Reject {
                    self.penalize(peer, INVALID_POINTS);
                }
                WireResponse::Ack
            }
            WireRequest::Sync(req) => WireResponse::Sync(self.driver.handle_sync_request(&req)),
        };
        let _ = self
            .swarm
            .behaviour_mut()
            .consensus
            .send_response(channel, response);
    }

    fn on_swarm_event(&mut self, event: SwarmEvent<BehaviourEvent>) {
        let now = now_ms();
        match event {
            SwarmEvent::ConnectionEstablished {
                peer_id, endpoint, ..
            } => {
                if endpoint.is_dialer() {
                    self.reached
                        .insert(endpoint.get_remote_address().clone(), peer_id);
                }
                let reserved = self.is_reserved(&peer_id);
                if self.reserved_only && !reserved {
                    log::info!("refusing connection from unlisted peer {peer_id}");
                    let _ = self.swarm.disconnect_peer_id(peer_id);
                    return;
                }
                if reserved {
                    self.swarm
                        .behaviour_mut()
                        .gossipsub
                        .add_explicit_peer(&peer_id);
                }
                if self.connected.insert(peer_id) {
                    log::info!("peer connected: {peer_id}");
                    self.metrics.set_peers(self.connected.len());
                    self.driver.peer_connected(peer_id);
                }
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                num_established: 0,
                ..
            } => {
                if self.connected.remove(&peer_id) {
                    log::info!("peer disconnected: {}", self.peer_name(&peer_id));
                    self.metrics.set_peers(self.connected.len());
                    self.metrics.peer_gone(&self.peer_name(&peer_id));
                    self.driver.peer_disconnected(&peer_id);
                }
            }
            SwarmEvent::Behaviour(BehaviourEvent::Identify(identify::Event::Received {
                peer_id,
                info,
                ..
            })) => {
                if let Some(name) = node_name_of(&info.agent_version) {
                    if self.names.get(&peer_id).map(String::as_str) != Some(name) {
                        log::info!("peer {peer_id} is {name}");
                        // Re-key any RTT already recorded under the peer id.
                        self.metrics.peer_gone(&peer_id.to_string());
                        self.names.insert(peer_id, name.to_string());
                    }
                }
                let speaks_kad = info
                    .protocols
                    .iter()
                    .any(|p| p.as_ref() == self.kad_protocol);
                if let (true, Some(kad)) = (speaks_kad, self.swarm.behaviour_mut().kad.as_mut()) {
                    for addr in info.listen_addrs {
                        kad.add_address(&peer_id, addr);
                    }
                }
            }
            SwarmEvent::Behaviour(BehaviourEvent::Ping(ping::Event { peer, result, .. })) => {
                match result {
                    Ok(rtt) => self.metrics.peer_rtt(&self.peer_name(&peer), rtt),
                    Err(err) => log::debug!("ping {}: {err}", self.peer_name(&peer)),
                }
            }
            SwarmEvent::Behaviour(BehaviourEvent::Gossipsub(gossipsub::Event::Message {
                propagation_source,
                message_id,
                message,
            })) => {
                if !self.reserved_only || self.connected.contains(&propagation_source) {
                    self.on_gossip(now, propagation_source, message_id, message);
                }
            }
            SwarmEvent::Behaviour(BehaviourEvent::Consensus(
                request_response::Event::Message { peer, .. },
            )) if self.reserved_only && !self.connected.contains(&peer) => {
                // An unlisted peer's request, before its connection closed.
            }
            SwarmEvent::Behaviour(BehaviourEvent::Consensus(event)) => match event {
                request_response::Event::Message { peer, message, .. } => match message {
                    request_response::Message::Request {
                        request, channel, ..
                    } => self.on_request(now, peer, request, channel),
                    request_response::Message::Response {
                        request_id,
                        response,
                    } => {
                        self.syncs.remove(&request_id);
                        if let WireResponse::Sync(resp) = response {
                            self.driver.handle_sync_response(now, resp);
                        }
                    }
                },
                request_response::Event::OutboundFailure {
                    peer,
                    request_id,
                    error,
                    ..
                } => {
                    self.syncs.remove(&request_id);
                    self.metrics.request_failed();
                    log::debug!("request to {peer} failed: {error}");
                }
                request_response::Event::InboundFailure { peer, error, .. } => {
                    log::debug!("request from {peer} failed: {error}");
                }
                _ => {}
            },
            SwarmEvent::OutgoingConnectionError { error, .. } => {
                log::debug!("outgoing connection failed: {error}");
            }
            _ => {}
        }
    }

    /// Publish on the message's topic. Fails for a message gossip already
    /// carried (our periodic resends) and while no peer has subscribed.
    fn publish(&mut self, msg: &NetMessage) -> Result<(), gossipsub::PublishError> {
        let topic = match topic_of(msg) {
            Some(TopicKind::Consensus) => self.topics.consensus.clone(),
            Some(TopicKind::Transactions) => self.topics.transactions.clone(),
            None => return Err(gossipsub::PublishError::NoPeersSubscribedToTopic),
        };
        self.swarm
            .behaviour_mut()
            .gossipsub
            .publish(topic, encode_gossip(msg))
            .map(|_| ())
    }

    fn send_direct(&mut self, peer: PeerId, msg: NetMessage) {
        self.swarm
            .behaviour_mut()
            .consensus
            .send_request(&peer, WireRequest::Gossip(Box::new(msg)));
    }

    /// Connected configured peers, except `skip`.
    fn reserved_peers(&self, skip: Option<PeerId>) -> Vec<PeerId> {
        self.connected
            .iter()
            .copied()
            .filter(|p| Some(*p) != skip && self.is_reserved(p))
            .collect()
    }

    fn flush(&mut self) {
        for out in self.driver.take_outbox() {
            match out {
                Outbound::Broadcast(msg @ NetMessage::Status { .. }) => {
                    for peer in self.connected.iter().copied().collect::<Vec<_>>() {
                        self.send_direct(peer, msg.clone());
                    }
                }
                Outbound::Broadcast(msg) => {
                    // New messages go out on gossip. Gossip refuses our
                    // periodic resends as duplicates, yet a peer that
                    // subscribed after the first publish never got the
                    // message (and Tendermint cannot time out a round
                    // without ⅔ of the prevotes). So resends, and anything
                    // sent before gossip is up, go direct: small votes to
                    // every peer, whole blocks to the configured ones.
                    if self.publish(&msg).is_err() {
                        let peers = match msg {
                            NetMessage::Vote(_) | NetMessage::Transaction(_) => {
                                self.connected.iter().copied().collect()
                            }
                            _ => self.reserved_peers(None),
                        };
                        for peer in peers {
                            self.send_direct(peer, msg.clone());
                        }
                    }
                }
                Outbound::Relay(from, msg) => {
                    let _ = self.publish(&msg);
                    for peer in self.reserved_peers(Some(from)) {
                        self.send_direct(peer, msg.clone());
                    }
                }
                Outbound::Send(peer, msg) => {
                    if self.connected.contains(&peer) {
                        self.send_direct(peer, msg);
                    }
                }
                Outbound::Sync(peer, req) => {
                    if self.connected.contains(&peer) {
                        let id = self
                            .swarm
                            .behaviour_mut()
                            .consensus
                            .send_request(&peer, WireRequest::Sync(req));
                        self.syncs.insert(id);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::Blockchain;
    use crate::consensus::machine::Proposal;
    use crate::consensus::{Vote, VoteType};
    use crate::crypto::PrivateKey;
    use crate::node::dev;
    use crate::types::cluster::ClusterId;
    use crate::types::transaction::TransactionBuilder;

    #[test]
    fn budgets_refill_and_penalties_decay() {
        let start = Instant::now();
        let mut guard = PeerGuard::new(start);
        // The burst is spent at once, then the budget refills at its rate.
        let burst = GOSSIP_BUDGET.1 as usize;
        assert!((0..burst).all(|_| guard.allow(RequestKind::Gossip, start)));
        assert!(!guard.allow(RequestKind::Gossip, start));
        // Sync has its own bucket.
        assert!(guard.allow(RequestKind::Sync, start));
        let later = start + Duration::from_secs_f64(2.5 / GOSSIP_BUDGET.0);
        assert!(guard.allow(RequestKind::Gossip, later)); // 2.5 tokens refilled
        assert!(guard.allow(RequestKind::Gossip, later));
        assert!(!guard.allow(RequestKind::Gossip, later));

        // Two invalid messages ban; the same two minutes apart do not.
        assert!(guard.penalize(INVALID_POINTS, start) < BAN_POINTS);
        assert!(guard.penalize(INVALID_POINTS, start) >= BAN_POINTS);
        let mut patient = PeerGuard::new(start);
        let mut worst: f64 = 0.0;
        for i in 0..4u64 {
            let at = start + Duration::from_secs(60 * i);
            worst = worst.max(patient.penalize(INVALID_POINTS, at));
        }
        assert!(worst < BAN_POINTS);
        assert_eq!(patient.points(start + Duration::from_secs(1_000)), 0.0);
    }

    /// Gossip bytes decode to the message and re-encode to the same bytes:
    /// messages are addressed by hash, so the encoding must be canonical.
    #[test]
    fn gossip_encoding_is_canonical_and_bounded() {
        let (config, genesis) = dev::genesis(1_000).into_parts().unwrap();
        let chain = Blockchain::new(config, genesis).unwrap();
        let key = dev::validator_key();
        let block = chain.propose_block(&key, 0, 2_000).unwrap();
        let chain_id = &chain.config.chain_id;
        let vote = Vote::sign(&key, chain_id, VoteType::Precommit, 1, 3, block.hash(), 7);
        let proposal = Proposal::sign(&key, chain_id, 1, 3, block.hash(), Some(2), 7);
        let tx = TransactionBuilder::new(0, ClusterId::ASIA)
            .value(u128::MAX)
            .sign(&PrivateKey::from_bytes(&[3; 32]));
        let messages = vec![
            NetMessage::Vote(vote.clone()),
            NetMessage::Proposal {
                proposal: proposal.clone(),
                block: block.clone(),
            },
            NetMessage::Polka {
                proposal,
                block,
                prevotes: vec![vote],
            },
            NetMessage::Transaction(tx),
        ];
        for msg in messages {
            let bytes = encode_gossip(&msg);
            let back = decode_gossip(&bytes).unwrap();
            assert_eq!(encode_gossip(&back), bytes);
            assert_eq!(format!("{back:?}"), format!("{msg:?}"));
            assert!(topic_of(&msg).is_some());
            // Truncated or padded bytes are refused.
            assert!(decode_gossip(&bytes[..bytes.len() - 1]).is_err());
            let mut padded = bytes.clone();
            padded.push(0);
            assert!(decode_gossip(&padded).is_err());
        }
        assert_eq!(topic_of(&NetMessage::Status { height: 1 }), None);
        // A length prefix claiming gigabytes fails without allocating.
        let mut lying = vec![1u8, 0, 0, 0];
        lying.extend_from_slice(&u64::MAX.to_le_bytes());
        assert!(decode_gossip(&lying).is_err());
    }

    #[test]
    fn node_names_round_trip_through_the_agent_version() {
        assert_eq!(node_name_of(&agent_version("af-1")), Some("af-1"));
        assert_eq!(node_name_of(&agent_version("")), None);
        assert_eq!(node_name_of("rust-libp2p/0.1"), None);
    }

    /// Every message must survive the wire codec unchanged. A codec that
    /// mishandles one of our types does not fail loudly: the peer just drops
    /// the stream and consensus stalls, which is how this test came about.
    #[test]
    fn every_wire_message_round_trips_through_json() {
        let (config, genesis) = dev::genesis(1_000).into_parts().unwrap();
        let chain = Blockchain::new(config, genesis).unwrap();
        let key = dev::validator_key();
        let block = chain.propose_block(&key, 0, 2_000).unwrap();
        let chain_id = &chain.config.chain_id;
        let vote = Vote::sign(&key, chain_id, VoteType::Precommit, 1, 3, block.hash(), 7);
        let proposal = Proposal::sign(&key, chain_id, 1, 3, block.hash(), Some(2), 7);
        let tx = TransactionBuilder::new(0, ClusterId::ASIA)
            .value(u128::MAX)
            .sign(&PrivateKey::from_bytes(&[3; 32]));

        let requests = vec![
            WireRequest::Gossip(Box::new(NetMessage::Vote(vote.clone()))),
            WireRequest::Gossip(Box::new(NetMessage::Proposal {
                proposal: proposal.clone(),
                block: block.clone(),
            })),
            WireRequest::Gossip(Box::new(NetMessage::Polka {
                proposal,
                block: block.clone(),
                prevotes: vec![vote],
            })),
            WireRequest::Gossip(Box::new(NetMessage::Status { height: 9 })),
            WireRequest::Gossip(Box::new(NetMessage::Transaction(tx))),
            WireRequest::Sync(SyncRequest {
                from_height: 1,
                max_blocks: 64,
            }),
        ];
        for request in requests {
            let bytes = serde_json::to_vec(&request).unwrap();
            let back: WireRequest = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(format!("{back:?}"), format!("{request:?}"));
        }
        let responses = vec![
            WireResponse::Ack,
            WireResponse::Sync(SyncResponse {
                blocks: vec![block],
                commit: None,
            }),
        ];
        for response in responses {
            let bytes = serde_json::to_vec(&response).unwrap();
            let back: WireResponse = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(format!("{back:?}"), format!("{response:?}"));
        }
    }
}
