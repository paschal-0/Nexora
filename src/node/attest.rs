//! Region attestation over the wire: the challenge a validator answers and
//! the probe an anchor times (see `crate::attestation` for the protocol).
//!
//! One UDP datagram each way, so the measured time is one network round trip
//! plus a signature:
//!
//! ```text
//! challenge (anchor → validator, 140 bytes)
//!   "NXA1" | epoch: u64 BE | nonce: 32 | anchor public key: 32 | zero padding
//! answer (validator → anchor, 132 bytes)
//!   "NXA1" | nonce: 32 | validator public key: 32 | signature: 64
//! ```
//!
//! The challenge is padded to be larger than the answer, so a responder can
//! never be used to amplify traffic toward a spoofed source. The signature
//! is over [`challenge_message`]; only the holder of the consensus key can
//! produce it. Responders answer only registered anchors, at a bounded rate.

use crate::attestation::challenge_message;
use crate::crypto::{PrivateKey, PublicKey, Signature};
use crate::signer::{SignRequest, Signer};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

const MAGIC: &[u8; 4] = b"NXA1";
/// Bytes in a challenge datagram.
pub const CHALLENGE_LEN: usize = 140;
/// Bytes in an answer datagram.
pub const ANSWER_LEN: usize = 132;

/// An anchor's challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    pub epoch: u64,
    pub nonce: [u8; 32],
    pub anchor: PublicKey,
}

impl Challenge {
    pub fn encode(&self) -> [u8; CHALLENGE_LEN] {
        let mut out = [0u8; CHALLENGE_LEN];
        out[..4].copy_from_slice(MAGIC);
        out[4..12].copy_from_slice(&self.epoch.to_be_bytes());
        out[12..44].copy_from_slice(&self.nonce);
        out[44..76].copy_from_slice(&self.anchor.to_bytes());
        out
    }

    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.len() != CHALLENGE_LEN || &data[..4] != MAGIC {
            return None;
        }
        Some(Challenge {
            epoch: u64::from_be_bytes(data[4..12].try_into().ok()?),
            nonce: data[12..44].try_into().ok()?,
            anchor: PublicKey::from_bytes(&data[44..76].try_into().ok()?).ok()?,
        })
    }
}

/// A validator's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub nonce: [u8; 32],
    pub validator: PublicKey,
    pub signature: Signature,
}

impl Answer {
    pub fn encode(&self) -> [u8; ANSWER_LEN] {
        let mut out = [0u8; ANSWER_LEN];
        out[..4].copy_from_slice(MAGIC);
        out[4..36].copy_from_slice(&self.nonce);
        out[36..68].copy_from_slice(&self.validator.to_bytes());
        out[68..132].copy_from_slice(&self.signature.to_bytes());
        out
    }

    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.len() != ANSWER_LEN || &data[..4] != MAGIC {
            return None;
        }
        Some(Answer {
            nonce: data[4..36].try_into().ok()?,
            validator: PublicKey::from_bytes(&data[36..68].try_into().ok()?).ok()?,
            signature: Signature::from_bytes(&data[68..132].try_into().ok()?),
        })
    }
}

/// How a validator node answers challenges.
pub struct ResponderConfig {
    pub chain_id: String,
    /// Signs the answers with our consensus key.
    pub signer: Arc<dyn Signer>,
    /// Most answers per second (beyond it challenges are dropped).
    pub max_per_second: u32,
    /// Extra delay before each answer. Zero in production; tests use it to
    /// stand in for distance.
    pub delay: Duration,
}

/// Answer anchors' challenges on `socket` until the task is dropped.
/// `is_anchor` says whether a key belongs to a registered anchor.
pub async fn run_responder<F>(socket: UdpSocket, config: ResponderConfig, is_anchor: F)
where
    F: Fn(&PublicKey) -> bool + Send + Sync + 'static,
{
    let socket = Arc::new(socket);
    let config = Arc::new(config);
    let mut buf = [0u8; 512];
    let mut window = Instant::now();
    let mut answered = 0u32;
    loop {
        let Ok((len, from)) = socket.recv_from(&mut buf).await else {
            continue;
        };
        let Some(challenge) = Challenge::decode(&buf[..len]) else {
            continue;
        };
        if window.elapsed() >= Duration::from_secs(1) {
            window = Instant::now();
            answered = 0;
        }
        if answered >= config.max_per_second || !is_anchor(&challenge.anchor) {
            continue;
        }
        answered += 1;
        let request = SignRequest::Attestation {
            anchor: challenge.anchor,
            epoch: challenge.epoch,
            nonce: challenge.nonce,
        };
        let signature = match config.signer.signature(&request) {
            Ok(signature) => signature,
            Err(err) => {
                log::warn!("cannot answer an attestation challenge: {err}");
                continue;
            }
        };
        let answer = Answer {
            nonce: challenge.nonce,
            validator: config.signer.public_key(),
            signature,
        }
        .encode();
        if config.delay.is_zero() {
            let _ = socket.send_to(&answer, from).await;
        } else {
            let (socket, delay) = (socket.clone(), config.delay);
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = socket.send_to(&answer, from).await;
            });
        }
    }
}

/// What an anchor measured for one validator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeResult {
    /// Median round trip of the verified answers, in microseconds
    /// (`u32::MAX` if none verified).
    pub median_rtt_us: u32,
    /// Answers that verified.
    pub samples: u32,
}

/// How an anchor probes.
#[derive(Debug, Clone)]
pub struct ProbeConfig {
    pub samples: u32,
    /// Pause between challenges.
    pub spacing: Duration,
    /// How long to wait for each answer.
    pub timeout: Duration,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        ProbeConfig {
            samples: 10,
            spacing: Duration::from_millis(100),
            timeout: Duration::from_millis(1_000),
        }
    }
}

/// Time `config.samples` challenges to the validator with `validator` key at
/// `target`. Only answers carrying the right nonce and a valid signature by
/// that key count.
pub async fn probe(
    target: SocketAddr,
    validator: &PublicKey,
    chain_id: &str,
    anchor: &PrivateKey,
    epoch: u64,
    config: &ProbeConfig,
) -> ProbeResult {
    let bind: SocketAddr = if target.is_ipv4() {
        "0.0.0.0:0".parse().expect("valid")
    } else {
        "[::]:0".parse().expect("valid")
    };
    let mut rtts = Vec::new();
    let Ok(socket) = UdpSocket::bind(bind).await else {
        return ProbeResult {
            median_rtt_us: u32::MAX,
            samples: 0,
        };
    };
    if socket.connect(target).await.is_err() {
        return ProbeResult {
            median_rtt_us: u32::MAX,
            samples: 0,
        };
    }
    let mut buf = [0u8; 512];
    for i in 0..config.samples {
        if i > 0 {
            tokio::time::sleep(config.spacing).await;
        }
        let nonce: [u8; 32] = rand::random();
        let challenge = Challenge {
            epoch,
            nonce,
            anchor: anchor.public_key(),
        };
        let sent = Instant::now();
        if socket.send(&challenge.encode()).await.is_err() {
            continue;
        }
        let deadline = sent + config.timeout;
        // Late answers to earlier challenges are skipped, not miscounted.
        let answer = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(left, socket.recv(&mut buf)).await {
                Ok(Ok(len)) => match Answer::decode(&buf[..len]) {
                    Some(a) if a.nonce == nonce => break Some((a, sent.elapsed())),
                    _ => continue,
                },
                _ => break None,
            }
        };
        let Some((answer, rtt)) = answer else {
            continue;
        };
        let message = challenge_message(chain_id, &anchor.public_key(), epoch, &nonce);
        if answer.validator == *validator && validator.verify(&message, &answer.signature) {
            rtts.push(rtt.as_micros().min(u32::MAX as u128) as u32);
        }
    }
    if rtts.is_empty() {
        return ProbeResult {
            median_rtt_us: u32::MAX,
            samples: 0,
        };
    }
    rtts.sort_unstable();
    ProbeResult {
        median_rtt_us: rtts[rtts.len() / 2],
        samples: rtts.len() as u32,
    }
}

/// IP prefix → autonomous system number, longest prefix wins. Loaded from a
/// text file of `prefix/len asn` lines (e.g. exported from a routing table
/// dump); `#` starts a comment.
#[derive(Debug, Clone, Default)]
pub struct AsnMap {
    v4: Vec<(u32, u8, u32)>,
    v6: Vec<(u128, u8, u32)>,
}

impl AsnMap {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut map = AsnMap::default();
        for (n, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let err = |what: &str| format!("ASN map line {}: {what}: {line:?}", n + 1);
            let mut parts = line.split_whitespace();
            let (prefix, asn) = match (parts.next(), parts.next(), parts.next()) {
                (Some(p), Some(a), None) => (p, a),
                _ => return Err(err("expected `prefix/len asn`")),
            };
            let asn: u32 = asn
                .trim_start_matches("AS")
                .parse()
                .map_err(|_| err("bad ASN"))?;
            let (ip, len) = prefix.split_once('/').ok_or_else(|| err("missing /len"))?;
            let len: u8 = len.parse().map_err(|_| err("bad prefix length"))?;
            match ip.parse::<IpAddr>().map_err(|_| err("bad address"))? {
                IpAddr::V4(ip) if len <= 32 => map.v4.push((u32::from(ip), len, asn)),
                IpAddr::V6(ip) if len <= 128 => map.v6.push((u128::from(ip), len, asn)),
                _ => return Err(err("prefix length out of range")),
            }
        }
        Ok(map)
    }

    /// The ASN announcing `ip`, or 0 if unknown.
    pub fn lookup(&self, ip: IpAddr) -> u32 {
        fn best<T: Copy + std::ops::Shr<u32, Output = T> + PartialEq>(
            entries: &[(T, u8, u32)],
            ip: T,
            bits: u32,
        ) -> u32 {
            entries
                .iter()
                .filter(|(net, len, _)| {
                    let shift = bits - *len as u32;
                    *len == 0 || (shift < bits && (ip >> shift) == (*net >> shift))
                })
                .max_by_key(|(_, len, _)| *len)
                .map(|(_, _, asn)| *asn)
                .unwrap_or(0)
        }
        match ip {
            IpAddr::V4(ip) => best(&self.v4, u32::from(ip), 32),
            IpAddr::V6(ip) => best(&self.v6, u128::from(ip), 128),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> PrivateKey {
        PrivateKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn wire_formats_roundtrip_and_do_not_amplify() {
        let c = Challenge {
            epoch: 9,
            nonce: [7; 32],
            anchor: key(1).public_key(),
        };
        assert_eq!(Challenge::decode(&c.encode()), Some(c));
        let a = Answer {
            nonce: [7; 32],
            validator: key(2).public_key(),
            signature: key(2).sign(b"x"),
        };
        assert_eq!(Answer::decode(&a.encode()), Some(a));
        const { assert!(CHALLENGE_LEN > ANSWER_LEN) };
        assert!(Challenge::decode(&[0; CHALLENGE_LEN]).is_none());
        assert!(Answer::decode(&[0; 10]).is_none());
    }

    #[test]
    fn asn_map_longest_prefix_wins() {
        let map = AsnMap::parse("# test\n10.0.0.0/8 AS100\n10.1.0.0/16 200\n2001:db8::/32 300\n")
            .unwrap();
        assert_eq!(map.lookup("10.2.3.4".parse().unwrap()), 100);
        assert_eq!(map.lookup("10.1.3.4".parse().unwrap()), 200);
        assert_eq!(map.lookup("11.0.0.1".parse().unwrap()), 0);
        assert_eq!(map.lookup("2001:db8::1".parse().unwrap()), 300);
        assert!(AsnMap::parse("10.0.0.0 100").is_err());
        assert!(AsnMap::parse("10.0.0.0/33 100").is_err());
    }

    async fn responder(delay_ms: u64, anchor: PublicKey) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let config = ResponderConfig {
            chain_id: "c".into(),
            signer: Arc::new(crate::signer::LocalSigner::unguarded(key(5), "c")),
            max_per_second: 1_000,
            delay: Duration::from_millis(delay_ms),
        };
        tokio::spawn(run_responder(socket, config, move |k| *k == anchor));
        addr
    }

    fn quick() -> ProbeConfig {
        ProbeConfig {
            samples: 5,
            spacing: Duration::from_millis(5),
            timeout: Duration::from_millis(500),
        }
    }

    #[tokio::test]
    async fn probe_measures_the_delay_and_checks_the_key() {
        let anchor = key(1);
        let near = responder(0, anchor.public_key()).await;
        let far = responder(80, anchor.public_key()).await;
        let validator = key(5).public_key();

        let r = probe(near, &validator, "c", &anchor, 3, &quick()).await;
        assert_eq!(r.samples, 5);
        assert!(r.median_rtt_us < 40_000, "{r:?}");
        let r = probe(far, &validator, "c", &anchor, 3, &quick()).await;
        assert_eq!(r.samples, 5);
        assert!(r.median_rtt_us >= 80_000, "{r:?}");

        // Answers signed by another key, or for another chain, do not count.
        let r = probe(near, &key(6).public_key(), "c", &anchor, 3, &quick()).await;
        assert_eq!(r.samples, 0);
        let r = probe(near, &validator, "other", &anchor, 3, &quick()).await;
        assert_eq!(r.samples, 0);
        // Non-anchors get no answer at all.
        let mut q = quick();
        q.timeout = Duration::from_millis(50);
        let r = probe(near, &validator, "c", &key(9), 3, &q).await;
        assert_eq!(r.samples, 0);
        assert_eq!(r.median_rtt_us, u32::MAX);
    }
}
