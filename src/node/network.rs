//! Peer-to-peer networking: connects the consensus [`Driver`] to other nodes.
//!
//! Transport is libp2p over TCP, encrypted with Noise and multiplexed with
//! Yamux. Validators connect to each other directly, as a full mesh: at up to
//! about a hundred validators that is small, and it delivers every vote in one
//! hop instead of the two or more a gossip mesh needs, which matters for a
//! 3-second slot (see ROADMAP §P3). Every message is a request on the
//! `/nexora/consensus/1` protocol:
//!
//! - `Gossip(NetMessage)`, answered with `Ack`;
//! - `Sync(SyncRequest)`, answered with committed blocks.
//!
//! The service owns the driver and runs one loop: wait for a swarm event, an
//! incoming transaction from RPC, or the driver's next timer; hand it to the
//! driver; deliver whatever the driver wants sent.
//!
//! Not yet here (later in P3): peer discovery (Kademlia), gossipsub for
//! non-validator peers, peer scoring and rate limits.

use super::consensus::{Driver, NetMessage, Outbound, SyncRequest, SyncResponse};
use super::now_ms;
use crate::storage::Storage;
use crate::types::transaction::SignedTransaction;
use futures::StreamExt;
use libp2p::identity::Keypair;
use libp2p::multiaddr::Protocol;
use libp2p::request_response::{self, ProtocolSupport};
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{identify, noise, tcp, yamux, Multiaddr, PeerId, StreamProtocol, Swarm};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::path::Path;
use std::time::Duration;
use tokio::sync::mpsc;

const PROTOCOL: &str = "/nexora/consensus/1";
const IDENTIFY_PROTOCOL: &str = "/nexora/id/1";
const MAX_REQUEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_RESPONSE_BYTES: u64 = 64 * 1024 * 1024;
const REDIAL_INTERVAL: Duration = Duration::from_secs(3);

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
    identify: identify::Behaviour,
    consensus: request_response::json::Behaviour<WireRequest, WireResponse>,
}

/// Transactions accepted by RPC, to be gossiped.
pub type TxGossip = mpsc::UnboundedSender<SignedTransaction>;

pub struct NetworkConfig {
    pub identity: Keypair,
    pub listen: Vec<Multiaddr>,
    /// Peers to keep connected to (redialled while disconnected).
    pub peers: Vec<Multiaddr>,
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

fn build_swarm(identity: Keypair) -> Result<Swarm<Behaviour>, String> {
    let swarm = libp2p::SwarmBuilder::with_existing_identity(identity)
        .with_tokio()
        .with_tcp(
            tcp::Config::default().nodelay(true),
            noise::Config::new,
            yamux::Config::default,
        )
        .map_err(|e| e.to_string())?
        .with_behaviour(|key| {
            let codec = request_response::json::codec::Codec::default()
                .set_request_size_maximum(MAX_REQUEST_BYTES)
                .set_response_size_maximum(MAX_RESPONSE_BYTES);
            Behaviour {
                identify: identify::Behaviour::new(identify::Config::new(
                    IDENTIFY_PROTOCOL.to_string(),
                    key.public(),
                )),
                consensus: request_response::Behaviour::with_codec(
                    codec,
                    [(StreamProtocol::new(PROTOCOL), ProtocolSupport::Full)],
                    request_response::Config::default()
                        .with_request_timeout(Duration::from_secs(20)),
                ),
            }
        })
        .map_err(|e| e.to_string())?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(3600)))
        .build();
    Ok(swarm)
}

/// The peer id in a `/p2p/…` suffix, if the address has one.
fn peer_of(addr: &Multiaddr) -> Option<PeerId> {
    addr.iter().find_map(|p| match p {
        Protocol::P2p(id) => Some(id),
        _ => None,
    })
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
}

impl<S: Storage + Send + 'static> NetworkService<S> {
    /// Bind the listen addresses. Returns the service and the addresses
    /// actually bound (useful with port 0).
    pub async fn start(
        config: NetworkConfig,
        driver: Driver<S, PeerId>,
    ) -> Result<(Self, Vec<Multiaddr>), String> {
        let mut swarm = build_swarm(config.identity)?;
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
        let mut service = NetworkService {
            swarm,
            driver,
            peers: config.peers,
            connected: HashSet::new(),
            reached: HashMap::new(),
            syncs: HashSet::new(),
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
                _ = redial.tick() => self.dial_missing(),
                Some(tx) = txs.recv() => {
                    self.driver.gossip_transaction(tx);
                }
                event = self.swarm.select_next_some() => self.on_swarm_event(event),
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
            if let Err(err) = self.swarm.dial(addr.clone()) {
                log::debug!("dial {addr}: {err}");
            }
        }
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
                if self.connected.insert(peer_id) {
                    log::info!("peer connected: {peer_id}");
                    self.driver.peer_connected(peer_id);
                }
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                num_established: 0,
                ..
            } => {
                if self.connected.remove(&peer_id) {
                    log::info!("peer disconnected: {peer_id}");
                    self.driver.peer_disconnected(&peer_id);
                }
            }
            SwarmEvent::Behaviour(BehaviourEvent::Consensus(event)) => match event {
                request_response::Event::Message { peer, message, .. } => match message {
                    request_response::Message::Request {
                        request, channel, ..
                    } => {
                        let response = match request {
                            WireRequest::Gossip(msg) => {
                                self.driver.handle_message(now, peer, *msg);
                                WireResponse::Ack
                            }
                            WireRequest::Sync(req) => {
                                WireResponse::Sync(self.driver.handle_sync_request(&req))
                            }
                        };
                        let _ = self
                            .swarm
                            .behaviour_mut()
                            .consensus
                            .send_response(channel, response);
                    }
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

    fn flush(&mut self) {
        for out in self.driver.take_outbox() {
            match out {
                Outbound::Broadcast(msg) => {
                    for peer in self.connected.iter().copied().collect::<Vec<_>>() {
                        self.swarm
                            .behaviour_mut()
                            .consensus
                            .send_request(&peer, WireRequest::Gossip(Box::new(msg.clone())));
                    }
                }
                Outbound::Send(peer, msg) => {
                    if self.connected.contains(&peer) {
                        self.swarm
                            .behaviour_mut()
                            .consensus
                            .send_request(&peer, WireRequest::Gossip(Box::new(msg)));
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
