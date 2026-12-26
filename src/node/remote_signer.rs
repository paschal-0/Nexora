//! A validator key held by a separate process: `nexora signer`.
//!
//! The node listens (`--remote-signer`); the signer dials it, so the
//! signer's machine needs no open ports. Each connection runs a Noise XX
//! handshake (X25519, ChaCha20-Poly1305, SHA-256) with fresh keys, then
//! both sides prove who they are by signing the handshake hash:
//!
//! - the signer with the validator key, which the node checks against
//!   `--signer-key`;
//! - the node with its p2p identity (`node.key`), which the signer checks
//!   against `--node-peer-id` (what `nexora peer-id` prints).
//!
//! The signatures are over the hash of this very handshake, so a
//! man in the middle can neither replay nor relay them. After that every
//! frame is encrypted and authenticated.
//!
//! The node sends [`SignRequest`]s and [`Observation`]s, one at a time, and
//! waits for each answer. The signer answers from a [`LocalSigner`] whose
//! double-sign guard (and `sign_state.json`) lives on the signer's side.
//!
//! Frames are a 2-byte big-endian length and one Noise message (at most
//! 65,535 bytes), holding a bincode [`Envelope`].

use crate::crypto::{PublicKey, Signature};
use crate::encoding::{domain, Encoder};
use crate::signer::{GuardStatus, LocalSigner, Observation, SignRequest, Signed, Signer};
use libp2p::identity::Keypair;
use libp2p::PeerId;
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const NOISE_PARAMS: &str = "Noise_XX_25519_ChaChaPoly_SHA256";
const MAX_MESSAGE: usize = 65_535;
/// Noise's authentication tag on every transport message.
const TAG: usize = 16;
/// How long a connecting peer has to finish the handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the node waits for each answer. Signing is fast; anything
/// slower than this would cost the round anyway.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(1);

/// What one side signs to prove its identity on a link.
fn auth_message(role: &str, chain_id: &str, handshake_hash: &[u8]) -> Vec<u8> {
    let mut e = Encoder::new(domain::SIGNER_AUTH);
    e.str(role).str(chain_id).fixed(handshake_hash);
    e.finish()
}

/// The signer's proof, the first message after the handshake.
#[derive(Serialize, Deserialize)]
struct SignerHello {
    chain_id: String,
    validator: PublicKey,
    signature: Signature,
}

/// The node's proof, in reply.
#[derive(Serialize, Deserialize)]
struct NodeHello {
    /// The node's p2p public key, protobuf-encoded (as libp2p does).
    node_key: Vec<u8>,
    signature: Vec<u8>,
}

/// The signer's last handshake word: it checked the node and serves it.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Ready {
    Serving,
}

#[derive(Debug, Serialize, Deserialize)]
enum Request {
    Sign(SignRequest),
    Observe(Observation),
}

#[derive(Debug, Serialize, Deserialize)]
enum Reply {
    Signed(Signed),
    Status(GuardStatus),
}

#[derive(Serialize, Deserialize)]
struct Envelope<T> {
    id: u64,
    body: T,
}

fn bincode_opts() -> impl bincode::Options {
    use bincode::Options;
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_MESSAGE as u64)
        .reject_trailing_bytes()
}

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    use bincode::Options;
    bincode_opts().serialize(value).map_err(|e| e.to_string())
}

fn decode<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, String> {
    use bincode::Options;
    bincode_opts().deserialize(bytes).map_err(|e| e.to_string())
}

fn noise_err(e: snow::Error) -> String {
    format!("noise: {e}")
}

fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

fn write_frame(stream: &mut TcpStream, frame: &[u8]) -> io::Result<()> {
    let mut out = Vec::with_capacity(frame.len() + 2);
    out.extend_from_slice(&(frame.len() as u16).to_be_bytes());
    out.extend_from_slice(frame);
    stream.write_all(&out)
}

/// Read one frame. With `idle_ok`, a timeout before any byte arrives is
/// `Ok(None)` (nothing to do yet); once a frame has begun it is read to the
/// end.
fn read_frame(stream: &mut TcpStream, idle_ok: bool) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 2];
    let mut got = 0;
    while got < 2 {
        match stream.read(&mut len[got..]) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => got += n,
            Err(e) if is_timeout(&e) && got == 0 && idle_ok => return Ok(None),
            Err(e) if is_timeout(&e) && got > 0 => continue,
            Err(e) => return Err(e),
        }
    }
    let mut frame = vec![0u8; u16::from_be_bytes(len) as usize];
    let mut got = 0;
    while got < frame.len() {
        match stream.read(&mut frame[got..]) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => got += n,
            Err(e) if is_timeout(&e) => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(Some(frame))
}

/// An authenticated, encrypted link.
struct Link {
    stream: TcpStream,
    noise: snow::TransportState,
}

impl Link {
    fn send<T: Serialize>(&mut self, value: &T) -> Result<(), String> {
        let plain = encode(value)?;
        if plain.len() + TAG > MAX_MESSAGE {
            return Err("message too large for the signer link".to_string());
        }
        let mut frame = vec![0u8; plain.len() + TAG];
        let n = self
            .noise
            .write_message(&plain, &mut frame)
            .map_err(noise_err)?;
        write_frame(&mut self.stream, &frame[..n]).map_err(|e| e.to_string())
    }

    /// The next message, or `None` on an idle timeout (when `idle_ok`).
    fn recv<T: for<'de> Deserialize<'de>>(&mut self, idle_ok: bool) -> Result<Option<T>, String> {
        let Some(frame) = read_frame(&mut self.stream, idle_ok).map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let mut plain = vec![0u8; frame.len()];
        let n = self
            .noise
            .read_message(&frame, &mut plain)
            .map_err(noise_err)?;
        decode(&plain[..n]).map(Some)
    }

    fn recv_now<T: for<'de> Deserialize<'de>>(&mut self) -> Result<T, String> {
        self.recv(false)?
            .ok_or_else(|| "signer link: timed out".to_string())
    }
}

/// Run the Noise XX handshake; returns the transport and handshake hash.
fn handshake(mut stream: TcpStream, initiator: bool) -> Result<(Link, Vec<u8>), String> {
    let builder = snow::Builder::new(NOISE_PARAMS.parse().map_err(noise_err)?);
    let keys = builder.generate_keypair().map_err(noise_err)?;
    let builder = builder
        .local_private_key(&keys.private)
        .map_err(noise_err)?;
    let mut state = if initiator {
        builder.build_initiator()
    } else {
        builder.build_responder()
    }
    .map_err(noise_err)?;
    let mut buf = vec![0u8; MAX_MESSAGE];
    let mut payload = vec![0u8; MAX_MESSAGE];
    // XX: -> e; <- e, ee, s, es; -> s, se.
    for turn in 0..3 {
        let ours = (turn % 2 == 0) == initiator;
        if ours {
            let n = state.write_message(&[], &mut buf).map_err(noise_err)?;
            write_frame(&mut stream, &buf[..n]).map_err(|e| e.to_string())?;
        } else {
            let frame = read_frame(&mut stream, false)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "handshake timed out".to_string())?;
            state
                .read_message(&frame, &mut payload)
                .map_err(noise_err)?;
        }
    }
    let hash = state.get_handshake_hash().to_vec();
    let noise = state.into_transport_mode().map_err(noise_err)?;
    Ok((Link { stream, noise }, hash))
}

// ── Node side ───────────────────────────────────────────────────────────────

/// The node's end: a [`Signer`] that forwards to `nexora signer`.
pub struct RemoteSigner {
    expected: PublicKey,
    link: Mutex<Option<Link>>,
    connected: AtomicBool,
    next_id: AtomicU64,
    timeout: Duration,
}

/// How the node accepts its signer.
pub struct RemoteSignerConfig {
    pub listen: SocketAddr,
    pub chain_id: String,
    /// The validator key the signer must hold (`--signer-key`).
    pub expected: PublicKey,
    /// The node's p2p identity, which it proves to the signer.
    pub identity: Keypair,
}

impl RemoteSigner {
    /// Listen for the signer on `config.listen`, accepting (re)connections
    /// in the background. Returns at once, with the bound address.
    pub fn listen(config: RemoteSignerConfig) -> Result<(Arc<Self>, SocketAddr), String> {
        let listener = TcpListener::bind(config.listen)
            .map_err(|e| format!("cannot listen for the signer on {}: {e}", config.listen))?;
        let bound = listener.local_addr().map_err(|e| e.to_string())?;
        let signer = Arc::new(RemoteSigner {
            expected: config.expected,
            link: Mutex::new(None),
            connected: AtomicBool::new(false),
            next_id: AtomicU64::new(0),
            timeout: REQUEST_TIMEOUT,
        });
        let accepting = Arc::downgrade(&signer);
        std::thread::Builder::new()
            .name("remote-signer".into())
            .spawn(move || {
                for stream in listener.incoming() {
                    let Some(signer) = accepting.upgrade() else {
                        return;
                    };
                    let Ok(stream) = stream else { continue };
                    let from = stream
                        .peer_addr()
                        .map(|a| a.to_string())
                        .unwrap_or_default();
                    match accept(stream, &config.chain_id, &config.expected, &config.identity) {
                        Ok(link) => {
                            *signer.lock() = Some(link);
                            signer.connected.store(true, Ordering::SeqCst);
                            log::info!("remote signer connected from {from}");
                        }
                        Err(err) => log::warn!("refused a signer connection from {from}: {err}"),
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        Ok((signer, bound))
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Link>> {
        self.link.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn call(&self, request: Request) -> Result<Reply, String> {
        let mut guard = self.lock();
        let Some(link) = guard.as_mut() else {
            return Err("no remote signer connected".to_string());
        };
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let result = (|| {
            link.stream
                .set_read_timeout(Some(self.timeout))
                .map_err(|e| e.to_string())?;
            link.send(&Envelope { id, body: request })?;
            let answer: Envelope<Result<Reply, String>> = link.recv_now()?;
            if answer.id != id {
                return Err("signer link out of step".to_string());
            }
            Ok(answer.body)
        })();
        match result {
            Ok(answer) => answer,
            Err(err) => {
                // The link may be out of step now: drop it; the signer
                // reconnects.
                *guard = None;
                self.connected.store(false, Ordering::SeqCst);
                log::warn!("remote signer link lost: {err}");
                Err(format!("remote signer: {err}"))
            }
        }
    }
}

/// Check a connecting signer and prove ourselves to it.
fn accept(
    stream: TcpStream,
    chain_id: &str,
    expected: &PublicKey,
    identity: &Keypair,
) -> Result<Link, String> {
    stream
        .set_read_timeout(Some(HANDSHAKE_TIMEOUT))
        .map_err(|e| e.to_string())?;
    stream.set_nodelay(true).map_err(|e| e.to_string())?;
    let (mut link, hash) = handshake(stream, false)?;
    let hello: SignerHello = link.recv_now()?;
    if hello.chain_id != chain_id {
        return Err(format!("signer is for chain {}", hello.chain_id));
    }
    if hello.validator != *expected {
        return Err("signer holds a different validator key than --signer-key".to_string());
    }
    if !hello
        .validator
        .verify(&auth_message("signer", chain_id, &hash), &hello.signature)
    {
        return Err("signer's proof of key does not verify".to_string());
    }
    let signature = identity
        .sign(&auth_message("node", chain_id, &hash))
        .map_err(|e| e.to_string())?;
    link.send(&NodeHello {
        node_key: identity.public().encode_protobuf(),
        signature,
    })?;
    // The signer checks us in turn and says so before it takes requests.
    let ready: Ready = link.recv_now().map_err(|e| {
        format!("the signer did not accept this node ({e}); check its --node-peer-id")
    })?;
    if ready != Ready::Serving {
        return Err("signer refused this node".to_string());
    }
    Ok(link)
}

impl Signer for RemoteSigner {
    fn public_key(&self) -> PublicKey {
        self.expected
    }

    fn sign(&self, request: &SignRequest) -> Result<Signed, String> {
        match self.call(Request::Sign(request.clone()))? {
            Reply::Signed(signed) => Ok(signed),
            Reply::Status(_) => Err("remote signer answered out of turn".to_string()),
        }
    }

    fn observe(&self, observation: &Observation) -> Result<GuardStatus, String> {
        match self.call(Request::Observe(observation.clone()))? {
            Reply::Status(status) => Ok(status),
            Reply::Signed(_) => Err("remote signer answered out of turn".to_string()),
        }
    }
}

// ── Signer side ─────────────────────────────────────────────────────────────

/// How `nexora signer` reaches its node.
pub struct SignerConfig {
    /// The node's `--remote-signer` address, `host:port`.
    pub node: String,
    /// The node's p2p identity (`nexora peer-id` on the node).
    pub node_peer_id: PeerId,
    pub signer: Arc<LocalSigner>,
}

/// Connect to the node and answer its requests until the link ends or
/// `stop` is set.
pub fn serve(config: &SignerConfig, stop: &AtomicBool) -> Result<(), String> {
    let stream = TcpStream::connect(&config.node)
        .map_err(|e| format!("cannot reach the node at {}: {e}", config.node))?;
    stream
        .set_read_timeout(Some(HANDSHAKE_TIMEOUT))
        .map_err(|e| e.to_string())?;
    stream.set_nodelay(true).map_err(|e| e.to_string())?;
    let (mut link, hash) = handshake(stream, true)?;
    let chain_id = config.signer.chain_id().to_string();
    link.send(&SignerHello {
        chain_id: chain_id.clone(),
        validator: config.signer.public_key(),
        signature: config
            .signer
            .sign_link_auth(&auth_message("signer", &chain_id, &hash)),
    })?;
    let hello: NodeHello = link.recv_now()?;
    let node_key = libp2p::identity::PublicKey::try_decode_protobuf(&hello.node_key)
        .map_err(|e| format!("bad node key: {e}"))?;
    if node_key.to_peer_id() != config.node_peer_id {
        return Err(format!(
            "the node at {} is {}, not --node-peer-id {}",
            config.node,
            node_key.to_peer_id(),
            config.node_peer_id
        ));
    }
    if !node_key.verify(&auth_message("node", &chain_id, &hash), &hello.signature) {
        return Err("the node's proof of identity does not verify".to_string());
    }
    link.send(&Ready::Serving)?;
    log::info!("serving node {} at {}", config.node_peer_id, config.node);

    // Short reads so `stop` is noticed.
    link.stream
        .set_read_timeout(Some(Duration::from_millis(200)))
        .map_err(|e| e.to_string())?;
    let mut last_alert = None::<(String, Instant)>;
    while !stop.load(Ordering::SeqCst) {
        let Some(request) = link.recv::<Envelope<Request>>(true)? else {
            continue;
        };
        let body = match &request.body {
            Request::Sign(sign) => config.signer.sign(sign).map(Reply::Signed),
            Request::Observe(observation) => config.signer.observe(observation).map(|status| {
                if let Some(alert) = &status.alert {
                    let repeat = last_alert.as_ref().is_some_and(|(a, at)| {
                        a == alert && at.elapsed() < Duration::from_secs(10)
                    });
                    if !repeat {
                        log::error!("{alert}: is this validator running somewhere else?");
                        last_alert = Some((alert.clone(), Instant::now()));
                    }
                }
                Reply::Status(status)
            }),
        };
        if let (Request::Sign(sign), Err(reason)) = (&request.body, &body) {
            log::warn!("refused to sign {sign:?}: {reason}");
        }
        link.send(&Envelope {
            id: request.id,
            body,
        })?;
    }
    Ok(())
}

/// `serve`, reconnecting after every failure, until `stop` is set.
pub fn run(config: &SignerConfig, stop: &AtomicBool) {
    while !stop.load(Ordering::SeqCst) {
        match serve(config, stop) {
            Ok(()) => {}
            Err(err) => log::warn!("signer link: {err}; retrying"),
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::VoteType;
    use crate::crypto::{Hash, PrivateKey};

    const CHAIN: &str = "nexora-test";

    fn validator() -> PrivateKey {
        PrivateKey::from_bytes(&[8; 32])
    }

    /// A node end on a free port and a signer thread serving it. Dropping
    /// the returned stop flag's owner (setting it) ends the signer.
    fn pair(
        node_identity: Keypair,
        signer_key: PrivateKey,
        expected: PublicKey,
        trusted_node: PeerId,
    ) -> (Arc<RemoteSigner>, Arc<AtomicBool>) {
        let (remote, addr) = RemoteSigner::listen(RemoteSignerConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            chain_id: CHAIN.into(),
            expected,
            identity: node_identity,
        })
        .unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let config = SignerConfig {
            node: addr.to_string(),
            node_peer_id: trusted_node,
            signer: Arc::new(LocalSigner::in_memory(signer_key, CHAIN)),
        };
        let stopping = stop.clone();
        std::thread::spawn(move || run(&config, &stopping));
        (remote, stop)
    }

    fn wait_connected(remote: &RemoteSigner, within: Duration) -> bool {
        let start = Instant::now();
        while start.elapsed() < within {
            if remote.is_connected() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    fn vote(block: u8) -> SignRequest {
        SignRequest::Vote {
            vote_type: VoteType::Precommit,
            height: 4,
            round: 1,
            block_hash: Hash([block; 32]),
            timestamp: 9,
        }
    }

    #[test]
    fn signs_over_the_link_with_the_guard_on_the_signer_side() {
        let node = Keypair::generate_ed25519();
        let peer = node.public().to_peer_id();
        let (remote, stop) = pair(node, validator(), validator().public_key(), peer);
        assert!(wait_connected(&remote, Duration::from_secs(5)));

        let local = LocalSigner::unguarded(validator(), CHAIN);
        assert_eq!(
            remote.signature(&vote(1)).unwrap(),
            local.signature(&vote(1)).unwrap()
        );
        let (output, proof) = remote.vrf(3, Hash([2; 32])).unwrap();
        assert_eq!((output, proof), local.vrf(3, Hash([2; 32])).unwrap());
        // The signer's guard refuses a second block at the same step, and
        // the refusal comes back as an error without breaking the link.
        let refused = remote.sign(&vote(2)).unwrap_err();
        assert!(refused.contains("already signed"), "{refused}");
        assert!(remote.is_connected());
        let status = remote.observe(&Observation::Status).unwrap();
        assert!(!status.paused);
        stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn a_signer_with_another_key_is_turned_away() {
        let node = Keypair::generate_ed25519();
        let peer = node.public().to_peer_id();
        let other = PrivateKey::from_bytes(&[9; 32]);
        let (remote, stop) = pair(node, other, validator().public_key(), peer);
        assert!(!wait_connected(&remote, Duration::from_millis(1_500)));
        assert!(remote.sign(&vote(1)).is_err());
        stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn a_signer_will_not_serve_a_node_it_does_not_trust() {
        let node = Keypair::generate_ed25519();
        let impostor_of = Keypair::generate_ed25519().public().to_peer_id();
        let (remote, stop) = pair(node, validator(), validator().public_key(), impostor_of);
        assert!(!wait_connected(&remote, Duration::from_millis(1_500)));
        stop.store(true, Ordering::SeqCst);
    }
}
