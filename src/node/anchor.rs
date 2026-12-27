//! The region anchor service (`nexora anchor`): once per epoch, probe every
//! validator claiming this anchor's cluster and publish a signed report
//! (see `crate::attestation`).
//!
//! The anchor follows the chain through a node's JSON-RPC API, so it needs no
//! chain storage of its own. Its key signs the reports and its account pays
//! for the transactions that carry them, so the account must hold a little
//! NXR.
//!
//! Signing two different reports for one epoch is provable equivocation and
//! costs a staked anchor its bond (protocol v3). So the anchor records each
//! report on disk ([`ReportLog`]) before sending it, signs only for epochs
//! after the last one recorded, and after a restart sends the recorded
//! report again instead of measuring anew.

use super::attest::{probe, AsnMap, ProbeConfig};
use super::client::RpcClient;
use super::rpc::ValidatorJson;
use crate::attestation::{AnchorReport, Observation};
use crate::crypto::{Address, PrivateKey};
use crate::staking::{staking_address, StakingCall};
use crate::types::cluster::ClusterId;
use crate::types::validator::ValidatorId;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

pub struct AnchorConfig {
    pub key: PrivateKey,
    /// A node's JSON-RPC URL.
    pub rpc: String,
    pub probe: ProbeConfig,
    /// Maps validators' addresses to their networks for the ASN cap.
    pub asn_map: Option<AsnMap>,
    pub gas_price: u64,
    /// Where the last signed report is kept ([`ReportLog`]).
    pub state_path: PathBuf,
}

/// The last report an anchor signed, kept so it never signs another for
/// the same epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportLog {
    pub chain_id: String,
    /// The anchor's address, so a log is never used with another key.
    pub anchor: String,
    pub epoch: u64,
    /// The `Attest` staking call carrying the report, hex.
    pub call: String,
}

impl ReportLog {
    /// The log at `path`, if one was written. A log that cannot be read is
    /// an error: guessing could mean signing an epoch twice.
    pub fn load(path: &std::path::Path) -> Result<Option<Self>, String> {
        match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|e| format!("{} is damaged ({e}); refusing to sign", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("cannot read {}: {e}", path.display())),
        }
    }

    /// Write durably (temporary file, fsync, rename) before the report it
    /// records leaves the process.
    pub fn store(&self, path: &std::path::Path) -> Result<(), String> {
        let tmp = path.with_extension("json.tmp");
        let json = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        let write = || -> std::io::Result<()> {
            if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
                std::fs::create_dir_all(dir)?;
            }
            let mut file = std::fs::File::create(&tmp)?;
            file.write_all(&json)?;
            file.sync_all()?;
            std::fs::rename(&tmp, path)
        };
        write().map_err(|e| format!("cannot record the report in {}: {e}", path.display()))
    }

    /// Check the log belongs to this chain and key.
    fn check(&self, chain_id: &str, anchor: &str) -> Result<(), String> {
        if self.chain_id != chain_id || self.anchor != anchor {
            return Err(format!(
                "the report log is for anchor {} on {}, not {anchor} on {chain_id}: \
                 point --state at this anchor's own log",
                self.anchor, self.chain_id
            ));
        }
        Ok(())
    }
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
    let mut log = ReportLog::load(&config.state_path)?;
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
        if let Some(log) = &log {
            log.check(&head.chain_id, &me)?;
            if log.epoch >= epoch {
                // Signed already (before a restart): send that report again,
                // never a new one.
                done = Some(epoch);
                if log.epoch == epoch {
                    resend(&client, config, log, epoch).await;
                }
                continue;
            }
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
        let call = StakingCall::Attest(report).encode();
        let record = ReportLog {
            chain_id: head.chain_id.clone(),
            anchor: me.clone(),
            epoch,
            call: hex::encode(&call),
        };
        record.store(&config.state_path)?;
        log = Some(record);
        match client
            .submit(
                &config.key,
                staking_address(),
                0,
                call,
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

/// Send the report recorded in `log` (for `epoch`) again.
async fn resend(client: &RpcClient, config: &AnchorConfig, log: &ReportLog, epoch: u64) {
    let call = match hex::decode(&log.call) {
        Ok(call) => call,
        Err(err) => {
            log::warn!("epoch {epoch}: recorded report is not hex: {err}");
            return;
        }
    };
    let cluster = match client.anchors().await {
        Ok(anchors) => anchors
            .iter()
            .find(|a| a.id == log.anchor)
            .and_then(|a| a.cluster.parse::<ClusterId>().ok()),
        Err(err) => {
            log::warn!("{err}");
            None
        }
    };
    let Some(cluster) = cluster else {
        return;
    };
    match client
        .submit(
            &config.key,
            staking_address(),
            0,
            call,
            cluster,
            config.gas_price,
        )
        .await
    {
        Ok(hash) => log::info!("epoch {epoch}: sent the recorded report again, tx {hash}"),
        Err(err) => log::info!("epoch {epoch}: recorded report not resent: {err}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_log_survives_a_restart_and_refuses_damage_or_another_key() {
        let dir = std::env::temp_dir().join(format!("nexora-anchor-log-{}", std::process::id()));
        let path = dir.join("reports.json");
        assert_eq!(ReportLog::load(&path).unwrap(), None);
        let log = ReportLog {
            chain_id: "c".into(),
            anchor: "0xaa".into(),
            epoch: 7,
            call: "00ff".into(),
        };
        log.store(&path).unwrap();
        assert_eq!(ReportLog::load(&path).unwrap(), Some(log.clone()));
        assert!(log.check("c", "0xaa").is_ok());
        assert!(log.check("c", "0xbb").is_err());
        assert!(log.check("d", "0xaa").is_err());
        std::fs::write(&path, b"{ half").unwrap();
        assert!(ReportLog::load(&path).unwrap_err().contains("damaged"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
