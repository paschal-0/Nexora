//! The region anchor service (`nexora anchor`): once per epoch, probe every
//! validator claiming this anchor's cluster and publish a signed report
//! (see `crate::attestation`).
//!
//! The anchor follows the chain through a node's JSON-RPC API, so it needs no
//! chain storage of its own. Its key signs the reports and its account pays
//! for the transactions that carry them, so the account must hold a little
//! NXR.

use super::attest::{probe, AsnMap, ProbeConfig};
use super::client::RpcClient;
use super::rpc::ValidatorJson;
use crate::attestation::{AnchorReport, Observation};
use crate::crypto::{Address, PrivateKey};
use crate::staking::{staking_address, StakingCall};
use crate::types::cluster::ClusterId;
use crate::types::validator::ValidatorId;
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

pub struct AnchorConfig {
    pub key: PrivateKey,
    /// A node's JSON-RPC URL.
    pub rpc: String,
    pub probe: ProbeConfig,
    /// Maps validators' addresses to their networks for the ASN cap.
    pub asn_map: Option<AsnMap>,
    pub gas_price: u64,
}

/// Probe each validator in `validators` that claims `cluster` and is in the
/// set, concurrently.
pub async fn measure_cluster(
    validators: &[ValidatorJson],
    cluster: ClusterId,
    chain_id: &str,
    key: &PrivateKey,
    epoch: u64,
    config: &ProbeConfig,
    asn_map: Option<&AsnMap>,
) -> Vec<Observation> {
    let cluster_name = cluster.name().to_lowercase();
    let targets: Vec<&ValidatorJson> = validators
        .iter()
        .filter(|v| v.cluster == cluster_name && matches!(v.status.as_str(), "bonded" | "active"))
        .collect();
    let probes = targets.iter().map(|v| async move {
        let id = ValidatorId(super::format::parse_address(&v.id).ok()?);
        let public_key = super::format::parse_public_key(&v.public_key).ok()?;
        let unreachable = Observation {
            validator: id,
            median_rtt_us: u32::MAX,
            samples: 0,
            asn: 0,
        };
        let Some(endpoint) = &v.attest_endpoint else {
            return Some(unreachable);
        };
        let Some(addr) = resolve(endpoint).await else {
            log::debug!("cannot resolve {endpoint} for {}", v.id);
            return Some(unreachable);
        };
        let result = probe(addr, &public_key, chain_id, key, epoch, config).await;
        Some(Observation {
            validator: id,
            median_rtt_us: result.median_rtt_us,
            samples: result.samples,
            asn: asn_map.map_or(0, |m| m.lookup(addr.ip())),
        })
    });
    futures::future::join_all(probes)
        .await
        .into_iter()
        .flatten()
        .collect()
}

async fn resolve(endpoint: &str) -> Option<SocketAddr> {
    tokio::net::lookup_host(endpoint).await.ok()?.next()
}

/// Run until `shutdown` completes.
pub async fn run_anchor(
    config: AnchorConfig,
    shutdown: impl Future<Output = ()>,
) -> Result<(), String> {
    tokio::pin!(shutdown);
    tokio::select! {
        result = anchor_loop(&config) => result,
        _ = &mut shutdown => Ok(()),
    }
}

async fn anchor_loop(config: &AnchorConfig) -> Result<(), String> {
    let client = RpcClient::new(&config.rpc)?;
    let me = Address::from_public_key(&config.key.public_key()).to_hex();
    let mut done: Option<u64> = None;
    loop {
        let head = match client.head().await {
            Ok(head) => head,
            Err(err) => {
                log::warn!("{err}");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        let spe = head.slots_per_epoch.max(1);
        let slot_wait = Duration::from_millis(head.slot_duration_ms.clamp(100, 5_000));
        // The next block, which would carry our report, is at least one slot
        // after the tip.
        let next = head.slot + 1;
        let epoch = next / spe;
        let slots_left = spe - next % spe;
        if done == Some(epoch) || slots_left < 2 {
            tokio::time::sleep(slot_wait).await;
            continue;
        }

        let anchors = client.anchors().await?;
        let Some(anchor) = anchors.iter().find(|a| a.id == me) else {
            return Err(format!(
                "{me} is not a registered anchor on {}",
                head.chain_id
            ));
        };
        let cluster: ClusterId = anchor.cluster.parse()?;
        let validators = client.validators().await?;
        let observations = measure_cluster(
            &validators,
            cluster,
            &head.chain_id,
            &config.key,
            epoch,
            &config.probe,
            config.asn_map.as_ref(),
        )
        .await;
        done = Some(epoch);

        let now = client.head().await?;
        if (now.slot + 1) / spe != epoch {
            log::warn!("epoch {epoch} ended while measuring; report dropped");
            continue;
        }
        let passing = observations.iter().filter(|o| o.samples > 0).count();
        let report = AnchorReport::sign(&config.key, &head.chain_id, epoch, observations);
        let count = report.observations.len();
        match client
            .submit(
                &config.key,
                staking_address(),
                0,
                StakingCall::Attest(report).encode(),
                cluster,
                config.gas_price,
            )
            .await
        {
            Ok(hash) => log::info!(
                "epoch {epoch}: reported {count} validators ({passing} answered), tx {hash}"
            ),
            Err(err) => log::warn!("epoch {epoch}: report not accepted: {err}"),
        }
    }
}
