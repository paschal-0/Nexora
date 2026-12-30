//! Prometheus metrics: what the devnet dashboard shows (ROADMAP §P4).
//!
//! Counters and histograms are recorded by the consensus driver and the
//! network service as things happen; chain-derived gauges (height, mempool,
//! validators) are read from the chain at scrape time. [`serve`] exposes
//! them as Prometheus text on `GET /metrics`.
//!
//! The panel that matters most is **slot wins per cluster**
//! (`nexora_blocks_finalized_total{cluster}`): the live evidence for PoRA,
//! including whether each cluster's 5% floor holds. Every node counts every
//! block it imports, so ratios between clusters are meaningful on any node.

use super::runtime::{now_ms, SharedChain};
use crate::storage::Storage;
use crate::types::cluster::ClusterId;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Seconds: finality lag (block timestamp to local commit).
const LAG_BUCKETS: &[f64] = &[0.25, 0.5, 1.0, 1.5, 2.0, 3.0, 5.0, 10.0, 30.0];
/// Seconds between consecutive block timestamps.
const INTERVAL_BUCKETS: &[f64] = &[0.5, 1.0, 2.0, 3.0, 4.0, 6.0, 10.0, 30.0];
/// Consensus round a height was decided in (0 = first try).
const ROUND_BUCKETS: &[f64] = &[0.0, 1.0, 2.0, 3.0, 5.0, 10.0];

#[derive(Debug, Clone)]
struct Histogram {
    bounds: &'static [f64],
    counts: Vec<u64>,
    sum: f64,
    count: u64,
}

impl Histogram {
    fn new(bounds: &'static [f64]) -> Self {
        Histogram {
            bounds,
            counts: vec![0; bounds.len()],
            sum: 0.0,
            count: 0,
        }
    }

    fn observe(&mut self, value: f64) {
        for (bound, count) in self.bounds.iter().zip(&mut self.counts) {
            if value <= *bound {
                *count += 1;
            }
        }
        self.sum += value;
        self.count += 1;
    }

    fn render(&self, out: &mut String, name: &str, help: &str) {
        header(out, name, "histogram", help);
        for (bound, count) in self.bounds.iter().zip(&self.counts) {
            let _ = writeln!(out, "{name}_bucket{{le=\"{bound}\"}} {count}");
        }
        let _ = writeln!(out, "{name}_bucket{{le=\"+Inf\"}} {}", self.count);
        let _ = writeln!(out, "{name}_sum {}", self.sum);
        let _ = writeln!(out, "{name}_count {}", self.count);
    }
}

#[derive(Debug, Clone)]
struct Inner {
    blocks_by_cluster: BTreeMap<String, u64>,
    missed_by_cluster: BTreeMap<String, u64>,
    finality_lag: Histogram,
    block_interval: Histogram,
    commit_round: Histogram,
    synced_blocks: u64,
    proposals_made: u64,
    equivocations: u64,
    rejected_messages: u64,
    consensus_height: u64,
    consensus_round: u32,
    peers: u64,
    /// Round-trip time to each peer, in seconds, keyed by peer name.
    peer_rtt: BTreeMap<String, f64>,
    request_failures: u64,
    requests_limited: u64,
    peers_banned: u64,
    sign_refusals: u64,
    late_precommits: u64,
    signing_paused: bool,
    blocks_pruned: u64,
    blocks_backfilled: u64,
}

/// A finalized block, as the metrics see it.
#[derive(Debug, Clone)]
pub struct FinalizedBlock {
    pub producer_cluster: ClusterId,
    /// Clusters whose leaders' rounds failed before this block was decided.
    pub missed_clusters: Vec<ClusterId>,
    pub round: u32,
    pub timestamp_ms: u64,
    pub parent_timestamp_ms: u64,
    /// Decided by our own consensus (not fetched by sync).
    pub live: bool,
}

/// Static facts about this node, exported as `nexora_node_info`.
#[derive(Debug, Clone, Default)]
pub struct NodeInfo {
    pub name: String,
    pub version: String,
    /// The cluster of our validator key, if we are a validator.
    pub cluster: Option<ClusterId>,
}

/// Lower-case cluster label: `africa`, `europe`, ….
pub fn cluster_label(cluster: ClusterId) -> String {
    match cluster.name() {
        "Unknown" => format!("cluster{}", cluster.0),
        name => name.to_ascii_lowercase(),
    }
}

pub struct Metrics {
    inner: Mutex<Inner>,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    pub fn new() -> Self {
        let mut blocks_by_cluster = BTreeMap::new();
        let mut missed_by_cluster = BTreeMap::new();
        // Pre-seed the default clusters so a cluster that never wins shows
        // as 0 rather than missing — a missing series hides exactly the
        // failure the dashboard is for.
        for cluster in ClusterId::default_clusters() {
            blocks_by_cluster.insert(cluster_label(cluster), 0);
            missed_by_cluster.insert(cluster_label(cluster), 0);
        }
        Metrics {
            inner: Mutex::new(Inner {
                blocks_by_cluster,
                missed_by_cluster,
                finality_lag: Histogram::new(LAG_BUCKETS),
                block_interval: Histogram::new(INTERVAL_BUCKETS),
                commit_round: Histogram::new(ROUND_BUCKETS),
                synced_blocks: 0,
                proposals_made: 0,
                equivocations: 0,
                rejected_messages: 0,
                consensus_height: 0,
                consensus_round: 0,
                peers: 0,
                peer_rtt: BTreeMap::new(),
                request_failures: 0,
                requests_limited: 0,
                peers_banned: 0,
                sign_refusals: 0,
                late_precommits: 0,
                signing_paused: false,
                blocks_pruned: 0,
                blocks_backfilled: 0,
            }),
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut Inner) -> R) -> R {
        f(&mut self.inner.lock().unwrap_or_else(|e| e.into_inner()))
    }

    pub fn block_finalized(&self, now_ms: u64, block: &FinalizedBlock) {
        self.with(|m| {
            *m.blocks_by_cluster
                .entry(cluster_label(block.producer_cluster))
                .or_default() += 1;
            for cluster in &block.missed_clusters {
                *m.missed_by_cluster
                    .entry(cluster_label(*cluster))
                    .or_default() += 1;
            }
            m.commit_round.observe(block.round as f64);
            let interval = block.timestamp_ms.saturating_sub(block.parent_timestamp_ms);
            m.block_interval.observe(interval as f64 / 1000.0);
            if block.live {
                let lag = now_ms.saturating_sub(block.timestamp_ms);
                m.finality_lag.observe(lag as f64 / 1000.0);
            } else {
                m.synced_blocks += 1;
            }
        });
    }

    pub fn proposal_made(&self) {
        self.with(|m| m.proposals_made += 1);
    }

    pub fn equivocation(&self) {
        self.with(|m| m.equivocations += 1);
    }

    pub fn message_rejected(&self) {
        self.with(|m| m.rejected_messages += 1);
    }

    pub fn consensus_position(&self, height: u64, round: u32) {
        self.with(|m| {
            m.consensus_height = height;
            m.consensus_round = round;
        });
    }

    pub fn set_peers(&self, count: usize) {
        self.with(|m| m.peers = count as u64);
    }

    pub fn peer_rtt(&self, peer: &str, rtt: std::time::Duration) {
        self.with(|m| {
            m.peer_rtt.insert(peer.to_string(), rtt.as_secs_f64());
        });
    }

    pub fn peer_gone(&self, peer: &str) {
        self.with(|m| {
            m.peer_rtt.remove(peer);
        });
    }

    pub fn request_failed(&self) {
        self.with(|m| m.request_failures += 1);
    }

    pub fn request_limited(&self) {
        self.with(|m| m.requests_limited += 1);
    }

    pub fn peer_banned(&self) {
        self.with(|m| m.peers_banned += 1);
    }

    pub fn sign_refused(&self) {
        self.with(|m| m.sign_refusals += 1);
    }

    pub fn late_precommit(&self) {
        self.with(|m| m.late_precommits += 1);
    }

    pub fn set_signing_paused(&self, paused: bool) {
        self.with(|m| m.signing_paused = paused);
    }

    pub fn blocks_pruned(&self, count: u64) {
        self.with(|m| m.blocks_pruned += count);
    }

    pub fn blocks_backfilled(&self, count: u64) {
        self.with(|m| m.blocks_backfilled += count);
    }

    /// Blocks history backfill has stored since this process started.
    pub fn backfilled(&self) -> u64 {
        self.with(|m| m.blocks_backfilled)
    }

    /// Blocks finalized per producer cluster since this process started.
    pub fn blocks_by_cluster(&self) -> BTreeMap<String, u64> {
        self.with(|m| m.blocks_by_cluster.clone())
    }

    /// Precommits added to commits after their block was decided.
    pub fn late_precommits(&self) -> u64 {
        self.with(|m| m.late_precommits)
    }

    /// Prometheus text exposition (format 0.0.4).
    pub fn render<S: Storage>(&self, chain: &SharedChain<S>, info: &NodeInfo) -> String {
        let (
            height,
            finalized,
            tip_ms,
            slot,
            mempool,
            chain_id,
            validators,
            staked,
            evidence,
            (reports, anchor_bonds, retired_anchors, proposals),
            (protocol_now, next_upgrade),
        ) = {
            let chain = chain.lock().unwrap_or_else(|e| e.into_inner());
            let mut validators: BTreeMap<String, [u64; 5]> = BTreeMap::new();
            for v in chain.validators.all() {
                let entry = validators.entry(cluster_label(v.cluster_id)).or_default();
                entry[0] += 1;
                if v.is_eligible() {
                    entry[1] += 1;
                }
                if v.is_jailed() {
                    entry[2] += 1;
                }
                if v.failed_attestations > 0 {
                    entry[3] += 1;
                }
                if v.asn_capped {
                    entry[4] += 1;
                }
            }
            (
                chain.height(),
                chain.finalized_height(),
                chain.tip().header.timestamp,
                chain.config.slot_duration_ms,
                chain.mempool.len(),
                chain.config.chain_id.clone(),
                validators,
                chain.validators.total_stake(),
                chain.pending_evidence().len(),
                (
                    chain.validators.attestation.report_count(),
                    chain.validators.attestation.total_bonded(),
                    chain.validators.attestation.retired_count(),
                    chain.validators.attestation.proposals().count(),
                ),
                (
                    crate::protocol::version_at(&chain.config, chain.height() + 1),
                    crate::protocol::next_upgrade(&chain.config, chain.height()),
                ),
            )
        };
        let m = self.with(|m| m.clone());
        let mut out = String::with_capacity(4096);

        header(&mut out, "nexora_node_info", "gauge", "Static node facts.");
        let cluster = info.cluster.map(cluster_label).unwrap_or_default();
        let _ = writeln!(
            out,
            "nexora_node_info{{node=\"{}\",version=\"{}\",chain_id=\"{}\",cluster=\"{}\"}} 1",
            escape(&info.name),
            escape(&info.version),
            escape(&chain_id),
            cluster
        );
        gauge(
            &mut out,
            "nexora_height",
            "Height of the chain tip.",
            height,
        );
        gauge(
            &mut out,
            "nexora_protocol_version",
            "Protocol version in force for the next block.",
            u64::from(protocol_now),
        );
        gauge(
            &mut out,
            "nexora_protocol_version_supported",
            "Highest protocol version this release implements.",
            u64::from(crate::protocol::CURRENT),
        );
        gauge(
            &mut out,
            "nexora_protocol_next_version",
            "Version of the next scheduled upgrade (0 when none).",
            next_upgrade.map_or(0, |u| u64::from(u.version)),
        );
        gauge(
            &mut out,
            "nexora_protocol_next_upgrade_height",
            "Height the next scheduled upgrade activates at (0 when none).",
            next_upgrade.map_or(0, |u| u.height),
        );
        gauge(
            &mut out,
            "nexora_finalized_height",
            "Highest height with a recorded BFT commit.",
            finalized,
        );
        gauge(
            &mut out,
            "nexora_tip_age_seconds",
            "Seconds since the tip block's timestamp; grows while the chain is stalled.",
            now_ms().saturating_sub(tip_ms) as f64 / 1000.0,
        );
        gauge(
            &mut out,
            "nexora_slot_duration_seconds",
            "Configured slot duration.",
            slot as f64 / 1000.0,
        );
        gauge(
            &mut out,
            "nexora_mempool_transactions",
            "Transactions waiting in the mempool.",
            mempool,
        );
        gauge(
            &mut out,
            "nexora_consensus_height",
            "Height consensus is working on.",
            m.consensus_height,
        );
        gauge(
            &mut out,
            "nexora_consensus_round",
            "Round consensus is in at that height.",
            m.consensus_round,
        );
        header(
            &mut out,
            "nexora_validators",
            "gauge",
            "Validators per cluster (state=eligible counts only those that can be selected; \
             state=jailed those slashed and not yet unjailed; state=failing_attestation \
             those whose last region attestation failed; state=asn_capped those \
             sitting out for sharing a network with too many cluster peers).",
        );
        for (cluster, [all, eligible, jailed, failing, capped]) in &validators {
            let _ = writeln!(
                out,
                "nexora_validators{{cluster=\"{cluster}\",state=\"all\"}} {all}"
            );
            let _ = writeln!(
                out,
                "nexora_validators{{cluster=\"{cluster}\",state=\"eligible\"}} {eligible}"
            );
            let _ = writeln!(
                out,
                "nexora_validators{{cluster=\"{cluster}\",state=\"jailed\"}} {jailed}"
            );
            let _ = writeln!(
                out,
                "nexora_validators{{cluster=\"{cluster}\",state=\"failing_attestation\"}} {failing}"
            );
            let _ = writeln!(
                out,
                "nexora_validators{{cluster=\"{cluster}\",state=\"asn_capped\"}} {capped}"
            );
        }
        gauge(
            &mut out,
            "nexora_attestation_reports",
            "Region anchor reports collected so far this epoch.",
            reports,
        );
        gauge(
            &mut out,
            "nexora_anchor_bonded_nxr",
            "NXR bonded by region anchors, unbonding included, in NXR.",
            anchor_bonds as f64 / 1e9,
        );
        gauge(
            &mut out,
            "nexora_anchors_retired",
            "Region anchors retired for signing two reports for one epoch.",
            retired_anchors,
        );
        gauge(
            &mut out,
            "nexora_anchor_proposals",
            "Open proposals to add or remove region anchors.",
            proposals,
        );
        gauge(
            &mut out,
            "nexora_staked_nxr",
            "Stake bonded across all validators, in NXR.",
            staked as f64 / 1e9,
        );
        gauge(
            &mut out,
            "nexora_evidence_pending",
            "Misbehaviour evidence waiting to be included in a block.",
            evidence,
        );
        labelled(
            &mut out,
            "nexora_blocks_finalized_total",
            "counter",
            "Blocks finalized, by the producer's cluster: slot wins per cluster.",
            "cluster",
            m.blocks_by_cluster.iter().map(|(k, v)| (k, *v as f64)),
        );
        labelled(
            &mut out,
            "nexora_slots_missed_total",
            "counter",
            "Rounds that failed before a block was decided, by the cluster of that round's leader.",
            "cluster",
            m.missed_by_cluster.iter().map(|(k, v)| (k, *v as f64)),
        );
        m.finality_lag.render(
            &mut out,
            "nexora_finality_lag_seconds",
            "Block timestamp to local commit, for blocks decided live.",
        );
        m.block_interval.render(
            &mut out,
            "nexora_block_interval_seconds",
            "Time between consecutive block timestamps.",
        );
        m.commit_round.render(
            &mut out,
            "nexora_commit_round",
            "Consensus round each height was decided in.",
        );
        counter(
            &mut out,
            "nexora_synced_blocks_total",
            "Blocks imported by sync rather than live consensus.",
            m.synced_blocks,
        );
        counter(
            &mut out,
            "nexora_proposals_total",
            "Blocks this node proposed.",
            m.proposals_made,
        );
        counter(
            &mut out,
            "nexora_equivocations_total",
            "Equivocations observed.",
            m.equivocations,
        );
        counter(
            &mut out,
            "nexora_rejected_messages_total",
            "Consensus messages refused for a bad signature or a forged block.",
            m.rejected_messages,
        );
        gauge(&mut out, "nexora_peers", "Connected peers.", m.peers);
        labelled(
            &mut out,
            "nexora_peer_rtt_seconds",
            "gauge",
            "Last measured round-trip time to each connected peer.",
            "peer",
            m.peer_rtt.iter().map(|(k, v)| (k, *v)),
        );
        counter(
            &mut out,
            "nexora_p2p_request_failures_total",
            "Peer requests that failed or timed out.",
            m.request_failures,
        );
        counter(
            &mut out,
            "nexora_p2p_requests_limited_total",
            "Peer requests dropped by the per-peer rate limit.",
            m.requests_limited,
        );
        counter(
            &mut out,
            "nexora_p2p_peers_banned_total",
            "Peers banned for flooding or sending invalid messages.",
            m.peers_banned,
        );
        counter(
            &mut out,
            "nexora_sign_refusals_total",
            "Votes and proposals the double-sign guard refused to sign.",
            m.sign_refusals,
        );
        counter(
            &mut out,
            "nexora_late_precommits_total",
            "Precommits added to a commit after the block was decided.",
            m.late_precommits,
        );
        gauge(
            &mut out,
            "nexora_signing_paused",
            "1 while the double-sign guard holds our signatures back.",
            u64::from(m.signing_paused),
        );
        counter(
            &mut out,
            "nexora_blocks_pruned_total",
            "Old blocks deleted by --prune-blocks.",
            m.blocks_pruned,
        );
        counter(
            &mut out,
            "nexora_blocks_backfilled_total",
            "Blocks below a restored snapshot fetched by history backfill.",
            m.blocks_backfilled,
        );
        out
    }
}

fn header(out: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {kind}");
}

fn gauge(out: &mut String, name: &str, help: &str, value: impl std::fmt::Display) {
    header(out, name, "gauge", help);
    let _ = writeln!(out, "{name} {value}");
}

fn counter(out: &mut String, name: &str, help: &str, value: u64) {
    header(out, name, "counter", help);
    let _ = writeln!(out, "{name} {value}");
}

fn labelled<'a>(
    out: &mut String,
    name: &str,
    kind: &str,
    help: &str,
    label: &str,
    values: impl Iterator<Item = (&'a String, f64)>,
) {
    header(out, name, kind, help);
    for (key, value) in values {
        let _ = writeln!(out, "{name}{{{label}=\"{}\"}} {value}", escape(key));
    }
}

fn escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// Serve `GET /metrics` on `addr` until the task is dropped. Returns the
/// bound address.
pub async fn serve<S: Storage + Send + 'static>(
    addr: SocketAddr,
    metrics: Arc<Metrics>,
    chain: SharedChain<S>,
    info: NodeInfo,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(addr).await?;
    let bound = listener.local_addr()?;
    let info = Arc::new(info);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            let metrics = metrics.clone();
            let chain = chain.clone();
            let info = info.clone();
            tokio::spawn(async move {
                // Read just the request line; nothing else matters here.
                let mut buf = [0u8; 1024];
                let n = match tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    stream.read(&mut buf),
                )
                .await
                {
                    Ok(Ok(n)) => n,
                    _ => return,
                };
                let request = String::from_utf8_lossy(&buf[..n]);
                let path = request.split_whitespace().nth(1).unwrap_or("");
                let (status, body, kind) = if request.starts_with("GET ")
                    && (path == "/metrics" || path.starts_with("/metrics?"))
                {
                    (
                        "200 OK",
                        metrics.render(&chain, &info),
                        "text/plain; version=0.0.4; charset=utf-8",
                    )
                } else {
                    ("404 Not Found", "not found\n".to_string(), "text/plain")
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    Ok((bound, task))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::Blockchain;
    use crate::node::dev;
    use std::sync::Arc;

    fn chain() -> SharedChain<crate::storage::InMemoryStorage> {
        let (config, genesis) = dev::genesis(1_000).into_parts().unwrap();
        Arc::new(Mutex::new(Blockchain::new(config, genesis).unwrap()))
    }

    /// Every sample line is `name{labels} value` with a parseable value, and
    /// every metric has HELP and TYPE.
    #[test]
    fn renders_valid_exposition_format() {
        let metrics = Metrics::new();
        metrics.block_finalized(
            5_000,
            &FinalizedBlock {
                producer_cluster: ClusterId::ASIA,
                missed_clusters: vec![ClusterId::EUROPE],
                round: 1,
                timestamp_ms: 4_000,
                parent_timestamp_ms: 1_000,
                live: true,
            },
        );
        metrics.peer_rtt("eu-1", std::time::Duration::from_millis(95));
        metrics.set_peers(3);
        let text = metrics.render(
            &chain(),
            &NodeInfo {
                name: "node \"0\"".into(),
                version: "0.1.0".into(),
                cluster: Some(ClusterId::AFRICA),
            },
        );

        let mut typed = std::collections::HashSet::new();
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("# TYPE ") {
                typed.insert(rest.split(' ').next().unwrap().to_string());
                continue;
            }
            if line.starts_with('#') {
                continue;
            }
            let (series, value) = line.rsplit_once(' ').unwrap();
            assert!(value.parse::<f64>().is_ok(), "bad value in {line}");
            let name = series.split('{').next().unwrap();
            let family = ["_bucket", "_sum", "_count"]
                .iter()
                .find_map(|s| name.strip_suffix(s).filter(|f| typed.contains(*f)))
                .unwrap_or(name);
            assert!(typed.contains(family), "{name} has no TYPE");
        }

        assert!(text.contains("nexora_blocks_finalized_total{cluster=\"asia\"} 1"));
        assert!(text.contains("nexora_blocks_finalized_total{cluster=\"africa\"} 0"));
        assert!(text.contains("nexora_slots_missed_total{cluster=\"europe\"} 1"));
        assert!(text.contains("nexora_peer_rtt_seconds{peer=\"eu-1\"} 0.095"));
        assert!(text.contains("nexora_finality_lag_seconds_bucket{le=\"1\"} 1"));
        assert!(text.contains("nexora_finality_lag_seconds_bucket{le=\"0.5\"} 0"));
        assert!(text.contains("nexora_block_interval_seconds_sum 3"));
        assert!(text.contains("node=\"node \\\"0\\\"\""));
        assert!(text.contains("cluster=\"africa\"} 1"));
    }

    #[tokio::test]
    async fn serves_metrics_over_http() {
        let (addr, task) = serve(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(Metrics::new()),
            chain(),
            NodeInfo::default(),
        )
        .await
        .unwrap();
        let get = |path: &'static str| async move {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            stream
                .write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).await.unwrap();
            response
        };
        let ok = get("/metrics").await;
        assert!(ok.starts_with("HTTP/1.1 200 OK"));
        assert!(ok.contains("nexora_height 0"));
        assert!(get("/").await.starts_with("HTTP/1.1 404"));
        task.abort();
    }
}
