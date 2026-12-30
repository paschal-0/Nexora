//! Nexora node binary.
//!
//! ```text
//! nexora --dev                      # one-validator dev chain, RPC on :8545
//! nexora --genesis genesis.json --validator-key key.hex
//! nexora status                     # query a running node
//! nexora snapshots --rpc http://peer:8545       # snapshots a node serves
//! nexora --genesis genesis.json --snapshot-from http://peer:8545 --trusted-block 1200:0x…
//! nexora transfer --key <hex> --to 0x… --amount 1.5
//! nexora keygen --out key.hex
//! nexora validator register --key operator.key --validator-key validator.key --cluster europe --stake 1000
//! nexora validator list
//! nexora validator gentx --validator-key key.hex --operator 0x… --cluster africa --chain-id … --name …
//! nexora genesis new --chain-id nexora-testnet-1 && nexora genesis add-gentx gentx/*.json
//! nexora anchor --key anchor.key                # region anchor service
//! nexora faucet --key faucet.key --listen 0.0.0.0:8080   # testnet faucet
//! nexora explorer --listen 0.0.0.0:8081         # block explorer
//! nexora testnet --validators 4                 # local multi-node network
//! nexora testnet --validators 4 --sentries      # each validator behind a sentry
//! nexora testnet --hosts hosts.txt --out devnet # one node per machine
//! ```

use clap::{Args, Parser, Subcommand};
use jsonrpsee::core::client::ClientT;
use jsonrpsee::http_client::{HttpClient, HttpClientBuilder};
use jsonrpsee::rpc_params;
use libp2p::Multiaddr;
use nexora::chain::Blockchain;
use nexora::crypto::{Address, PrivateKey};
use nexora::node::anchor::{run_anchor, AnchorConfig};
use nexora::node::attest::{run_responder, AsnMap, ProbeConfig, ResponderConfig};
use nexora::node::client::RpcClient;
use nexora::node::format::{
    format_nxr, hex0x, load_private_key, parse_address, parse_nxr, parse_private_key,
    parse_public_key,
};
use nexora::node::network::{load_or_create_identity, NetworkConfig, NetworkService};
use nexora::node::remote_signer::{self, RemoteSigner, RemoteSignerConfig, SignerConfig};
use nexora::node::rpc::{HeadJson, ValidatorJson};
use nexora::node::rpc_limits::RpcLimits;
use nexora::node::signguard::{SignGuard, DEFAULT_CHECK_BLOCKS};
use nexora::node::snapshots::{self, SnapshotCache};
use nexora::node::{
    dev, metrics, now_ms, rpc, testnet, Driver, DriverConfig, GenesisFile, NodeInfo, SharedChain,
};
use nexora::protocol;
use nexora::signer::{LocalSigner, Signer};
use nexora::staking::{staking_address, StakingCall};
use nexora::storage::{Backend, RedbStorage, Storage};
use nexora::types::cluster::ClusterId;
use nexora::types::validator::ValidatorId;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

const DEFAULT_RPC: &str = "http://127.0.0.1:8545";

/// The release and the highest protocol version it implements.
static VERSION: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    format!(
        "{} (protocol v{})",
        env!("CARGO_PKG_VERSION"),
        protocol::CURRENT
    )
});

#[derive(Parser)]
#[command(
    name = "nexora",
    version = VERSION.as_str(),
    about = "Nexora — Proof of Regional Activity blockchain node"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    #[command(flatten)]
    run: RunArgs,
}

/// Running a node (the default when no subcommand is given).
#[derive(Args)]
struct RunArgs {
    /// Run a single-validator development chain with well-known keys.
    #[arg(long)]
    dev: bool,

    /// Genesis file. Required the first time a non-dev data directory is used.
    #[arg(long)]
    genesis: Option<PathBuf>,

    /// Where the chain database lives [default: .nexora, or .nexora-dev with --dev].
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Storage backend for a new data directory: redb [default] or rocksdb
    /// (needs a build with --features rocksdb-storage). An existing
    /// directory keeps the backend it was made with.
    #[arg(long, value_parser = parse_backend)]
    storage: Option<Backend>,

    /// Memory for the database's cache, in MiB: redb's page cache, or
    /// RocksDB's block cache. The world state adds a fixed ~10 MB on top.
    #[arg(long, default_value_t = nexora::storage::DEFAULT_CACHE_BYTES >> 20)]
    db_cache_mb: usize,

    /// Keep the state of this many finalized blocks below the tip, so
    /// `nexora_getAccountProof` can prove accounts at those heights. Held
    /// in memory (what later blocks changed) and lost on restart; 0 proves
    /// the tip only.
    #[arg(long, default_value_t = nexora::chain::DEFAULT_STATE_HISTORY)]
    state_history: usize,

    /// File holding this node's validator key (32-byte hex seed).
    #[arg(long)]
    validator_key: Option<PathBuf>,

    /// Keep the validator key in a separate `nexora signer` process instead:
    /// listen for it on this address (e.g. 127.0.0.1:26659, or a private
    /// interface the signer's machine can reach). Needs --signer-key.
    #[arg(long, requires = "signer_key", conflicts_with_all = ["validator_key", "dev"])]
    remote_signer: Option<SocketAddr>,

    /// The validator public key (0x…) the remote signer must hold.
    #[arg(long, requires = "remote_signer")]
    signer_key: Option<String>,

    /// JSON-RPC listen address.
    #[arg(long, default_value = "127.0.0.1:8545")]
    rpc_addr: SocketAddr,

    /// Open RPC connections allowed in total.
    #[arg(long, default_value_t = 100)]
    rpc_max_connections: u32,

    /// Open RPC connections allowed per client IP (loopback is exempt).
    #[arg(long, default_value_t = 16)]
    rpc_max_connections_per_ip: u32,

    /// RPC calls per second per client IP, with bursts of twice that; 0
    /// disables. Every call in a batch and every WebSocket message counts.
    /// Loopback is exempt. Behind a reverse proxy, limit there and pass 0.
    #[arg(long, default_value_t = 50)]
    rpc_rate_limit: u32,

    /// Most calls in one JSON-RPC batch.
    #[arg(long, default_value_t = 32)]
    rpc_max_batch: u32,

    /// Peer-to-peer listen address.
    #[arg(long, default_value = "/ip4/0.0.0.0/tcp/30333")]
    p2p_listen: Multiaddr,

    /// A peer to stay connected to (repeatable), e.g.
    /// /ip4/10.0.0.2/tcp/30333/p2p/12D3KooW…
    #[arg(long = "peer")]
    peers: Vec<Multiaddr>,

    /// Name shown to peers and on dashboards, e.g. af-1 [default: the p2p peer id].
    #[arg(long, default_value = "")]
    node_name: String,

    /// Serve Prometheus metrics at http://<addr>/metrics, e.g. 0.0.0.0:9615.
    #[arg(long)]
    metrics_addr: Option<SocketAddr>,

    /// Answer region anchors' attestation challenges on this UDP address,
    /// e.g. 0.0.0.0:9944 (validators in attested clusters need it).
    #[arg(long)]
    attest_listen: Option<SocketAddr>,

    /// Run as a sentry: relay proposals, votes and transactions between the
    /// validator behind this node and the rest of the network.
    #[arg(long)]
    sentry: bool,

    /// Talk only to the --peer nodes and refuse every other connection. For
    /// a validator behind sentries (list its sentries with --peer).
    #[arg(long)]
    reserved_only: bool,

    /// Most p2p connections each way. Discovery dials until half of this.
    #[arg(long, default_value_t = nexora::node::network::DEFAULT_MAX_PEERS)]
    max_peers: usize,

    /// Do not look for peers beyond --peer (no Kademlia).
    #[arg(long)]
    no_discovery: bool,

    /// A validator without a sign state (sign_state.json in the data
    /// directory: a new machine, a wiped or restored node) first watches
    /// this many finalized blocks and signs only once none carries its
    /// key, in case another instance is still running. 0 disables.
    #[arg(long, default_value_t = DEFAULT_CHECK_BLOCKS)]
    double_sign_check_blocks: u64,

    /// Keep only the last this many blocks (and genesis), deleting older
    /// ones as the chain grows. The node then cannot serve those blocks to
    /// syncing peers or answer RPC lookups for them. 0 keeps every block
    /// (an archive node).
    #[arg(long, default_value_t = 0)]
    prune_blocks: u64,

    /// Snapshot the chain every this many blocks and serve the snapshots
    /// over RPC, for fast sync (0 disables).
    #[arg(long, default_value_t = 1000)]
    snapshot_interval: u64,

    /// First run only: restore from a snapshot served by this node's RPC
    /// instead of replaying the chain from genesis. Needs --trusted-block.
    #[arg(long, requires = "trusted_block")]
    snapshot_from: Option<String>,

    /// The snapshot block, as height:0xhash, taken from a source you trust
    /// (see `nexora snapshots`). The snapshot is verified against it.
    #[arg(long, requires = "snapshot_from")]
    trusted_block: Option<String>,

    /// Fetch the blocks below the earliest one this node holds (a node
    /// restored from a snapshot holds none before it) from this node's RPC,
    /// so transaction lookups and address history reach back past the
    /// snapshot. Every block is verified; the peer need not be trusted.
    /// Defaults to --snapshot-from.
    #[arg(long, conflicts_with = "no_backfill")]
    backfill_from: Option<String>,

    /// Do not fetch the history below a restored snapshot.
    #[arg(long)]
    no_backfill: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a new key and print its address.
    Keygen {
        /// Write the key seed to this file instead of printing it.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Show a running node's chain head.
    Status {
        #[arg(long, default_value = DEFAULT_RPC)]
        rpc: String,
    },
    /// Read an account from a node and verify it: the balance must be in
    /// the state of a block finalized by validators you trust, given as
    /// their commitment (--voters, from `nexora status` on a node you
    /// trust) or as a second node to take it from (--trusted-rpc).
    ProveAccount {
        address: String,
        #[arg(long, default_value = DEFAULT_RPC)]
        rpc: String,
        /// The validator commitment you trust (0x…).
        #[arg(
            long,
            conflicts_with_all = ["trusted_rpc", "trust"],
            required_unless_present_any = ["trusted_rpc", "trust"]
        )]
        voters: Option<String>,
        /// Another node, run by someone else, to take the commitment from.
        #[arg(long, conflicts_with = "trust")]
        trusted_rpc: Option<String>,
        /// A light client's trust file (`nexora light`): brought up to the
        /// tip first, then used to check the read.
        #[arg(long)]
        trust: Option<PathBuf>,
        /// With --trust: the trusting period, in hours.
        #[arg(long, default_value_t = DEFAULT_TRUSTING_PERIOD_HOURS)]
        trusting_period_hours: u64,
        /// Read the account as of this finalized block instead of the tip
        /// (the node must still keep its state: `--state-history`).
        #[arg(long)]
        height: Option<u64>,
    },
    /// Follow the chain as a light client: keep one finalized block you
    /// trust in a file, and move it to the tip, checking each step against
    /// the validators you trusted before. The first run anchors on a
    /// validator commitment you trust (--voters or --trusted-rpc).
    Light {
        #[arg(long, default_value = DEFAULT_RPC)]
        rpc: String,
        /// Where the trusted block is kept.
        #[arg(long, default_value = "light-trust.json")]
        trust: PathBuf,
        /// First run only: the validator commitment you trust (0x…).
        #[arg(long, conflicts_with = "trusted_rpc")]
        voters: Option<String>,
        /// First run only: another node to take the commitment from.
        #[arg(long)]
        trusted_rpc: Option<String>,
        /// Keep following the tip.
        #[arg(long)]
        follow: bool,
        /// How long a trusted block stays good, in hours. Keep it well
        /// below the unbonding period (21 days), after which the
        /// validators you trust may have left with their stake.
        #[arg(long, default_value_t = DEFAULT_TRUSTING_PERIOD_HOURS)]
        trusting_period_hours: u64,
    },
    /// Print the node's p2p peer id, creating its network key in the data
    /// directory if there is none yet (for gentx --p2p and peers' --peer).
    PeerId {
        #[arg(long, default_value = ".nexora")]
        data_dir: PathBuf,
    },
    /// List the snapshots a node serves for fast sync.
    Snapshots {
        #[arg(long, default_value = DEFAULT_RPC)]
        rpc: String,
    },
    /// Sign and submit an NXR transfer to a running node.
    Transfer {
        /// Sender key: a 32-byte hex seed, or a path to a file containing one.
        #[arg(long)]
        key: String,
        /// Recipient address (0x…).
        #[arg(long)]
        to: String,
        /// Amount in NXR, e.g. 1.5
        #[arg(long)]
        amount: String,
        /// Cluster to submit through.
        #[arg(long, default_value = "africa")]
        cluster: ClusterId,
        /// Fee cap per gas, in base units; 0 takes the node's suggestion (nexora_suggestFee).
        #[arg(long, default_value_t = 0)]
        gas_price: u64,
        #[arg(long, default_value = DEFAULT_RPC)]
        rpc: String,
    },
    /// Run a region anchor: each epoch, measure the validators claiming this
    /// anchor's cluster and publish a signed report.
    Anchor {
        /// Anchor key (registered in genesis; its account pays for reports):
        /// a 32-byte hex seed, or a path to a file containing one.
        #[arg(long)]
        key: String,
        #[arg(long, default_value = DEFAULT_RPC)]
        rpc: String,
        /// Challenges per validator per epoch.
        #[arg(long, default_value_t = 10)]
        samples: u32,
        /// Pause between challenges, in ms.
        #[arg(long, default_value_t = 100)]
        spacing_ms: u64,
        /// How long to wait for each answer, in ms.
        #[arg(long, default_value_t = 1000)]
        timeout_ms: u64,
        /// `prefix/len asn` file mapping validator addresses to networks,
        /// for the ASN diversity cap.
        #[arg(long)]
        asn_map: Option<PathBuf>,
        /// Fee cap per gas, in base units; 0 takes the node's suggestion (nexora_suggestFee).
        #[arg(long, default_value_t = 0)]
        gas_price: u64,
        /// Where the last signed report is recorded, so a restart never
        /// signs a second, different report for an epoch (slashable for a
        /// staked anchor). Keep it with the key; one per anchor.
        #[arg(long, default_value = "anchor-reports.json")]
        state: PathBuf,
    },
    /// Hold a validator key for a node started with --remote-signer: dial
    /// the node, check it is the node you trust, and sign what it asks,
    /// behind the double-sign guard.
    Signer {
        /// The validator key: a 32-byte hex seed, or a file containing one.
        #[arg(long)]
        key: String,
        /// The chain to sign for (its chain id).
        #[arg(long)]
        chain_id: String,
        /// The node's --remote-signer address, host:port.
        #[arg(long)]
        node: String,
        /// The node's p2p peer id (`nexora peer-id` on the node). The signer
        /// serves only that node.
        #[arg(long)]
        node_peer_id: String,
        /// Where the double-sign guard keeps sign_state.json.
        #[arg(long, default_value = ".nexora-signer")]
        data_dir: PathBuf,
        /// Blocks to watch for another instance before the first signature,
        /// when there is no sign_state.json yet (0 disables).
        #[arg(long, default_value_t = DEFAULT_CHECK_BLOCKS)]
        double_sign_check_blocks: u64,
    },
    /// Serve a web faucet that sends testnet NXR from --key's account.
    Faucet {
        /// Faucet account key: a 32-byte hex seed, or a path to a file
        /// containing one.
        #[arg(long)]
        key: String,
        #[arg(long, default_value = DEFAULT_RPC)]
        rpc: String,
        #[arg(long, default_value = "0.0.0.0:8080")]
        listen: SocketAddr,
        /// NXR per claim.
        #[arg(long, default_value = "100")]
        amount: String,
        /// Hours before the same address or IP may claim again.
        #[arg(long, default_value_t = 24)]
        cooldown_hours: u64,
        /// Claims sent per hour, across everyone.
        #[arg(long, default_value_t = 500)]
        max_per_hour: usize,
        /// Cluster to submit through.
        #[arg(long, default_value = "africa")]
        cluster: ClusterId,
        /// Read the client IP from X-Forwarded-For (only behind a reverse
        /// proxy that sets it).
        #[arg(long)]
        trust_proxy: bool,
    },
    /// Serve a block explorer for the chain a node follows. Only read
    /// methods reach the node, so its RPC can stay private.
    Explorer {
        #[arg(long, default_value = DEFAULT_RPC)]
        rpc: String,
        #[arg(long, default_value = "0.0.0.0:8081")]
        listen: SocketAddr,
        /// API calls per second per client IP, with bursts of twice that;
        /// 0 disables. Loopback is exempt.
        #[arg(long, default_value_t = 20)]
        rate_limit: u32,
        /// Read the client IP from X-Forwarded-For (behind a reverse proxy).
        #[arg(long)]
        trust_proxy: bool,
    },
    /// Manage validators: staking calls signed by the operator account.
    #[command(subcommand)]
    Validator(ValidatorCommand),
    /// Staked region anchors (protocol v3): list them, bond for one, or
    /// report one that signed two reports for an epoch.
    #[command(subcommand)]
    Anchors(AnchorsCommand),
    /// Build a genesis file: accounts, anchors and validators' gentx files.
    #[command(subcommand)]
    Genesis(GenesisCommand),
    /// Create a multi-validator network: on this machine, or one node per
    /// host with --hosts.
    Testnet {
        /// Number of validators (local layout).
        #[arg(long, default_value_t = 4, conflicts_with = "hosts")]
        validators: usize,
        /// Hosts file, one `name address cluster` line per node: generate a
        /// devnet with one node per machine (see deploy/README.md).
        #[arg(long)]
        hosts: Option<PathBuf>,
        /// Output directory.
        #[arg(long, default_value = "testnet")]
        out: PathBuf,
        /// Chain id [default: nexora-local-testnet, or nexora-devnet-1 with --hosts].
        #[arg(long)]
        chain_id: Option<String>,
        /// Slot duration in ms [default: 1000 locally, 3000 with --hosts].
        #[arg(long)]
        slot_ms: Option<u64>,
        /// First node's p2p port; node i listens on this + i (local layout).
        #[arg(long, default_value_t = 30333)]
        p2p_port: u16,
        /// First node's RPC port; node i serves on this + i (local layout).
        #[arg(long, default_value_t = 8545)]
        rpc_port: u16,
        /// First node's metrics port; node i serves on this + i (local layout).
        #[arg(long, default_value_t = 9615)]
        metrics_port: u16,
        /// Region anchors per cluster (local layout; for the hosts layout,
        /// mark hosts `anchor` in the hosts file).
        #[arg(long, default_value_t = 0, conflicts_with = "hosts")]
        anchors: usize,
        /// Put a sentry in front of every validator (local layout; for the
        /// hosts layout, add `sentry:<validator>` hosts to the hosts file).
        #[arg(long, conflicts_with = "hosts")]
        sentries: bool,
    },
    /// Run the deterministic consensus simulator over many random seeds.
    Simulate {
        /// Replay one seed and print its scenario and per-node state.
        #[arg(long, conflicts_with_all = ["seeds", "start"])]
        seed: Option<u64>,
        /// How many seeds to run.
        #[arg(long, default_value_t = 1000)]
        seeds: u64,
        /// First seed.
        #[arg(long, default_value_t = 0)]
        start: u64,
        /// Worker threads (default: all cores).
        #[arg(long)]
        threads: Option<usize>,
    },
}

/// Operator key and node to submit through, shared by staking calls.
#[derive(Args)]
struct OperatorArgs {
    /// Operator key (owns the stake, pays and is refunded): a 32-byte hex
    /// seed, or a path to a file containing one.
    #[arg(long)]
    key: String,
    /// Fee cap per gas, in base units; 0 takes the node's suggestion (nexora_suggestFee).
    #[arg(long, default_value_t = 0)]
    gas_price: u64,
    #[arg(long, default_value = DEFAULT_RPC)]
    rpc: String,
}

#[derive(Subcommand)]
enum AnchorsCommand {
    /// List the chain's region anchors and their bonds.
    List {
        #[arg(long, default_value = DEFAULT_RPC)]
        rpc: String,
    },
    /// Bond NXR for an anchor. The first bond makes the sender the
    /// anchor's operator, so it needs the anchor's key to consent.
    Bond {
        #[command(flatten)]
        operator: OperatorArgs,
        /// The anchor's key (signs its consent; never leaves this machine):
        /// a 32-byte hex seed, or a path to a file containing one.
        #[arg(long)]
        anchor_key: String,
        /// Amount in NXR.
        #[arg(long)]
        amount: String,
    },
    /// Return an anchor's whole bond to its operator after the unbonding
    /// period. Its reports stop counting at once if the chain requires a
    /// bond.
    Unbond {
        #[command(flatten)]
        operator: OperatorArgs,
        /// The anchor's public key (0x hex).
        #[arg(long)]
        anchor: String,
    },
    /// Propose a new anchor (protocol v4), as the operator of an eligible
    /// validator, which votes yes. It is added once validators holding more
    /// than two thirds of the stake approve, at an epoch boundary.
    ProposeAdd {
        #[command(flatten)]
        operator: OperatorArgs,
        /// Your validator (0x id).
        #[arg(long)]
        validator: String,
        /// The new anchor's public key (0x hex).
        #[arg(long)]
        public_key: String,
        #[arg(long)]
        cluster: ClusterId,
        /// Its location, e.g. lagos-2.
        #[arg(long)]
        name: String,
    },
    /// Propose removing an anchor (protocol v4); its bond returns to its
    /// operator after the unbonding period.
    ProposeRemove {
        #[command(flatten)]
        operator: OperatorArgs,
        #[arg(long)]
        validator: String,
        /// The anchor's public key (0x hex).
        #[arg(long)]
        anchor: String,
    },
    /// Vote on an open anchor proposal; a later vote replaces an earlier one.
    Vote {
        #[command(flatten)]
        operator: OperatorArgs,
        #[arg(long)]
        validator: String,
        /// The proposal id (`nexora anchors proposals`).
        #[arg(long)]
        proposal: String,
        /// Vote yes (the default is no).
        #[arg(long)]
        yes: bool,
    },
    /// List open anchor proposals and the stake behind them.
    Proposals {
        #[arg(long, default_value = DEFAULT_RPC)]
        rpc: String,
    },
    /// Prove an anchor signed two different reports for one epoch: its bond
    /// is burned and it is retired. Each report is the hash of a transaction
    /// that carried it, or the hex data of an `Attest` staking call.
    ReportEquivocation {
        #[command(flatten)]
        operator: OperatorArgs,
        #[arg(long)]
        first: String,
        #[arg(long)]
        second: String,
    },
}

#[derive(Subcommand)]
enum ValidatorCommand {
    /// Apply to join a chain at genesis: writes a signed gentx file for the
    /// coordinator (only public keys and a proof of possession inside).
    Gentx {
        /// The node's validator (consensus) key file or hex seed.
        #[arg(long)]
        validator_key: String,
        /// Operator account that will own the stake (0x…); keep its key
        /// offline.
        #[arg(long)]
        operator: String,
        #[arg(long)]
        cluster: ClusterId,
        #[arg(long)]
        chain_id: String,
        /// Your display name, e.g. your organization.
        #[arg(long)]
        name: String,
        /// Stake in NXR.
        #[arg(long, default_value = "1000")]
        stake: String,
        /// UDP host:port where anchors reach your --attest-listen.
        #[arg(long)]
        endpoint: Option<String>,
        /// Public p2p address of your node or sentry, ending in
        /// /p2p/<peer id> (see the node's startup log).
        #[arg(long)]
        p2p: Option<String>,
        #[arg(long, default_value = "gentx.json")]
        out: PathBuf,
    },
    /// Register a new validator operated by --key. It joins at the next
    /// epoch boundary.
    Register {
        #[command(flatten)]
        operator: OperatorArgs,
        /// The node's validator (consensus) key file or hex seed. Only its
        /// public keys and a proof of possession go on chain.
        #[arg(long)]
        validator_key: String,
        #[arg(long)]
        cluster: ClusterId,
        /// Stake in NXR (at least 1000).
        #[arg(long)]
        stake: String,
    },
    /// Add stake to a validator you operate.
    AddStake {
        #[command(flatten)]
        operator: OperatorArgs,
        /// Validator id (0x address of its consensus key).
        #[arg(long)]
        validator: String,
        /// Amount in NXR.
        #[arg(long)]
        amount: String,
    },
    /// Leave the validator set at the next epoch boundary; the stake returns
    /// to the operator after the unbonding period.
    Unbond {
        #[command(flatten)]
        operator: OperatorArgs,
        #[arg(long)]
        validator: String,
    },
    /// Return a jailed validator to the set once its sentence is served.
    Unjail {
        #[command(flatten)]
        operator: OperatorArgs,
        #[arg(long)]
        validator: String,
    },
    /// Set where the validator answers region-attestation challenges.
    SetEndpoint {
        #[command(flatten)]
        operator: OperatorArgs,
        #[arg(long)]
        validator: String,
        /// UDP host:port the node serves --attest-listen on, as anchors
        /// reach it.
        #[arg(long)]
        endpoint: String,
    },
    /// List the chain's validators.
    List {
        #[arg(long, default_value = DEFAULT_RPC)]
        rpc: String,
    },
}

fn main() -> ExitCode {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let cli = Cli::parse();

    let runtime = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("error: cannot start async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(async {
        match cli.command {
            None => run_node(cli.run).await,
            Some(Command::Keygen { out }) => keygen(out.as_deref()),
            Some(Command::Status { rpc }) => status(&rpc).await,
            Some(Command::ProveAccount {
                address,
                rpc,
                voters,
                trusted_rpc,
                trust,
                trusting_period_hours,
                height,
            }) => match trust {
                Some(trust) => {
                    prove_account_trusted(
                        &address,
                        &rpc,
                        &trust,
                        hours_ms(trusting_period_hours),
                        height,
                    )
                    .await
                }
                None => {
                    prove_account(
                        &address,
                        &rpc,
                        voters.as_deref(),
                        trusted_rpc.as_deref(),
                        height,
                    )
                    .await
                }
            },
            Some(Command::Light {
                rpc,
                trust,
                voters,
                trusted_rpc,
                follow,
                trusting_period_hours,
            }) => {
                light(
                    &rpc,
                    &trust,
                    voters.as_deref(),
                    trusted_rpc.as_deref(),
                    follow,
                    hours_ms(trusting_period_hours),
                )
                .await
            }
            Some(Command::Snapshots { rpc }) => list_snapshots(&rpc).await,
            Some(Command::PeerId { data_dir }) => {
                std::fs::create_dir_all(&data_dir)
                    .map_err(|e| format!("cannot create {}: {e}", data_dir.display()))?;
                let identity = load_or_create_identity(&data_dir.join("node.key"))?;
                println!("{}", identity.public().to_peer_id());
                Ok(())
            }
            Some(Command::Transfer {
                key,
                to,
                amount,
                cluster,
                gas_price,
                rpc,
            }) => transfer(&key, &to, &amount, cluster, gas_price, &rpc).await,
            Some(Command::Signer {
                key,
                chain_id,
                node,
                node_peer_id,
                data_dir,
                double_sign_check_blocks,
            }) => run_signer(
                &key,
                &chain_id,
                node,
                &node_peer_id,
                &data_dir,
                double_sign_check_blocks,
            ),
            Some(Command::Faucet {
                key,
                rpc,
                listen,
                amount,
                cooldown_hours,
                max_per_hour,
                cluster,
                trust_proxy,
            }) => {
                let config = nexora::node::faucet::FaucetConfig {
                    key: read_key(&key)?,
                    rpc,
                    amount: parse_nxr(&amount)?,
                    cooldown: std::time::Duration::from_secs(cooldown_hours * 3600),
                    max_per_hour,
                    cluster,
                    trust_proxy,
                };
                nexora::node::faucet::serve(listen, config).await
            }
            Some(Command::Explorer {
                rpc,
                listen,
                rate_limit,
                trust_proxy,
            }) => {
                let limits = nexora::node::explorer::ExplorerLimits {
                    calls_per_second: rate_limit,
                    trust_proxy,
                };
                nexora::node::explorer::serve(listen, &rpc, limits).await
            }
            Some(Command::Validator(command)) => validator(command).await,
            Some(Command::Anchors(command)) => anchors(command).await,
            Some(Command::Genesis(command)) => genesis_command(command),
            Some(Command::Anchor {
                key,
                rpc,
                samples,
                spacing_ms,
                timeout_ms,
                asn_map,
                gas_price,
                state,
            }) => {
                anchor(
                    &key,
                    rpc,
                    ProbeConfig {
                        samples,
                        spacing: std::time::Duration::from_millis(spacing_ms),
                        timeout: std::time::Duration::from_millis(timeout_ms),
                    },
                    asn_map.as_deref(),
                    gas_price,
                    state,
                )
                .await
            }
            Some(Command::Testnet {
                validators,
                hosts,
                out,
                chain_id,
                slot_ms,
                p2p_port,
                rpc_port,
                metrics_port,
                anchors,
                sentries,
            }) => {
                let layout = match hosts {
                    Some(path) => {
                        let text = std::fs::read_to_string(&path)
                            .map_err(|e| format!("{}: {e}", path.display()));
                        text.and_then(|t| testnet::parse_hosts(&t))
                            .map(testnet::Layout::Hosts)
                    }
                    None => Ok(testnet::Layout::Local {
                        validators,
                        p2p_base_port: p2p_port,
                        rpc_base_port: rpc_port,
                        metrics_base_port: metrics_port,
                        anchors_per_cluster: anchors,
                        sentries,
                    }),
                };
                layout.and_then(|layout| testnet(&out, layout, chain_id.as_deref(), slot_ms))
            }
            Some(Command::Simulate {
                seed,
                seeds,
                start,
                threads,
            }) => simulate(seed, start, seeds, threads),
        }
    });

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// The protocol versions a chain moves through, for logs.
fn describe_schedule(config: &nexora::config::ChainConfig) -> String {
    let mut out = format!("v{} at genesis", config.version);
    for upgrade in &config.upgrades {
        out += &format!(", v{} at height {}", upgrade.version, upgrade.height);
    }
    out
}

/// Say which protocol version is in force and what comes next, and warn
/// early when this release cannot follow a scheduled upgrade.
fn report_protocol(config: &nexora::config::ChainConfig, height: u64) {
    let version = protocol::version_at(config, height + 1);
    log::info!(
        "protocol v{version} (this release implements up to v{}; schedule: {})",
        protocol::CURRENT,
        describe_schedule(config)
    );
    if let Err(err) = protocol::check_supported(config, height + 1) {
        log::error!("{err}");
        return;
    }
    if let Some(next) = protocol::next_upgrade(config, height) {
        if next.version > protocol::CURRENT {
            log::warn!(
                "protocol v{} activates at height {} and this release does not implement it: upgrade nexora before then, or this node stops there",
                next.version,
                next.height
            );
        } else {
            log::info!(
                "protocol v{} activates at height {}",
                next.version,
                next.height
            );
        }
    }
}

async fn run_node(args: RunArgs) -> Result<(), String> {
    if args.prune_blocks > 0 {
        nexora::node::pruner::check_keep(args.prune_blocks, args.snapshot_interval)?;
    }
    let data_dir = args
        .data_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from(if args.dev { ".nexora-dev" } else { ".nexora" }));
    let backend = Backend::choose(&data_dir, args.storage)?;
    std::fs::create_dir_all(&data_dir)
        .map_err(|e| format!("cannot create {}: {e}", data_dir.display()))?;
    let path = backend.path(&data_dir);
    let opened = |e: nexora::storage::StorageError| format!("{}: {e}", path.display());
    let cache = args.db_cache_mb.max(1) << 20;
    log::info!(
        "storage: {} at {} ({} MiB cache)",
        backend.name(),
        path.display(),
        cache >> 20
    );
    match backend {
        Backend::Redb => {
            let storage = RedbStorage::open_with_cache(&path, cache).map_err(opened)?;
            run_on(args, data_dir, storage).await
        }
        #[cfg(feature = "rocksdb-storage")]
        Backend::RocksDb => {
            let storage =
                nexora::storage::RocksDbStorage::open_with_cache(&path, cache).map_err(opened)?;
            run_on(args, data_dir, storage).await
        }
        #[cfg(not(feature = "rocksdb-storage"))]
        Backend::RocksDb => unreachable!("Backend::choose refuses unavailable backends"),
    }
}

fn parse_backend(value: &str) -> Result<Backend, String> {
    match value {
        "redb" => Ok(Backend::Redb),
        "rocksdb" => Ok(Backend::RocksDb),
        other => Err(format!(
            "unknown storage '{other}' (expected redb or rocksdb)"
        )),
    }
}

/// Run the node on an opened store.
async fn run_on<S: Storage + Send + 'static>(
    args: RunArgs,
    data_dir: PathBuf,
    storage: S,
) -> Result<(), String> {
    let genesis_copy = data_dir.join("genesis.json");
    let chain = if storage.is_initialized() {
        let mut genesis = GenesisFile::load(&genesis_copy)?;
        let mut offered = None;
        if let Some(path) = &args.genesis {
            let given = GenesisFile::load(path)?;
            if given.config.chain_id != genesis.config.chain_id {
                return Err(format!(
                    "{} is for chain '{}', but {} holds chain '{}'",
                    path.display(),
                    given.config.chain_id,
                    data_dir.display(),
                    genesis.config.chain_id
                ));
            }
            offered = Some((path.clone(), given.config.upgrades));
        }
        let mut chain = Blockchain::open(genesis.config.clone(), storage)?;
        if let Some((path, upgrades)) = offered {
            let adopted = protocol::adopt_schedule(&chain.config, &upgrades, chain.height())
                .map_err(|err| format!("{}: {err}", path.display()))?;
            if let Some(upgrades) = adopted {
                genesis.config.upgrades = upgrades.clone();
                genesis.save(&genesis_copy)?;
                chain.config.upgrades = upgrades;
                log::info!(
                    "adopted the upgrade schedule from {}: {}",
                    path.display(),
                    describe_schedule(&chain.config)
                );
            }
        }
        log::info!(
            "opened chain '{}' at height {} from {}",
            chain.config.chain_id,
            chain.height(),
            data_dir.display()
        );
        chain
    } else {
        let genesis = match (&args.genesis, args.dev) {
            (Some(path), _) => GenesisFile::load(path)?,
            (None, true) => dev::genesis(now_ms()),
            (None, false) => return Err("first run needs --genesis <file> (or --dev)".to_string()),
        };
        let (config, genesis_config) = genesis.clone().into_parts()?;
        let chain = match (&args.snapshot_from, &args.trusted_block) {
            (Some(url), Some(checkpoint)) => {
                let (height, trusted) = snapshots::parse_checkpoint(checkpoint)?;
                log::info!("fetching the snapshot at height {height} from {url}");
                let client = RpcClient::new(url)?;
                let bytes =
                    snapshots::fetch_bytes(&client, &config.chain_id, height, trusted).await?;
                let chain =
                    Blockchain::restore_encoded(config, genesis_config, storage, &bytes, trusted)?;
                log::info!(
                    "restored chain '{}' at height {} from a snapshot",
                    chain.config.chain_id,
                    chain.height()
                );
                chain
            }
            _ => {
                let chain = Blockchain::bootstrap(config, genesis_config, storage)?;
                log::info!(
                    "initialized chain '{}' in {}",
                    chain.config.chain_id,
                    data_dir.display()
                );
                chain
            }
        };
        // Only once the chain exists, so a failed restore can be retried.
        genesis.save(&genesis_copy)?;
        chain
    };
    let mut chain = chain;
    chain.set_state_history(args.state_history);
    report_protocol(&chain.config, chain.height());

    let key = match (&args.validator_key, args.dev) {
        (Some(path), _) => Some(load_private_key(path)?),
        (None, true) => Some(dev::validator_key()),
        (None, false) => None,
    };
    let signer_key = args
        .signer_key
        .as_deref()
        .map(nexora::node::format::parse_public_key)
        .transpose()?;
    let validator_key = key.as_ref().map(|k| k.public_key()).or(signer_key);
    let mut our_cluster = None;
    if let Some(public_key) = &validator_key {
        let id = Address::from_public_key(public_key);
        match chain.validators.get(&nexora::types::ValidatorId(id)) {
            Some(v) => our_cluster = Some(v.cluster_id),
            None => log::warn!("validator key {} is not in this chain's validator set", id),
        }
    }

    if args.dev {
        let faucet = dev::faucet_key();
        println!();
        println!("  Nexora dev chain — DO NOT USE THESE KEYS ON A REAL NETWORK");
        println!(
            "  faucet address : {}",
            Address::from_public_key(&faucet.public_key())
        );
        println!("  faucet key     : {}", hex::encode(faucet.to_bytes()));
        println!("  balance        : {} NXR at genesis", dev::DEV_FAUCET_NXR);
        println!("  rpc            : http://{}", args.rpc_addr);
        println!();
    }

    let mut driver_config =
        DriverConfig::for_chain(&chain.config.chain_id, chain.config.slot_duration_ms);
    driver_config.relay = args.sentry;
    let chain_id = chain.config.chain_id.clone();
    let identity = load_or_create_identity(&data_dir.join("node.key"))?;
    let signer: Option<Arc<dyn Signer>> = match (key, args.remote_signer, signer_key) {
        (Some(key), _, _) => Some(local_signer(
            key,
            &chain_id,
            &data_dir,
            args.double_sign_check_blocks,
        )?),
        (None, Some(listen), Some(expected)) => {
            Some(remote_signer(listen, &chain_id, expected, identity.clone()).await?)
        }
        _ => None,
    };
    if args.reserved_only && args.peers.is_empty() {
        return Err("--reserved-only needs at least one --peer (this node's sentries)".to_string());
    }
    if args.sentry && signer.is_some() && !args.dev {
        log::warn!("--sentry with a validator key: sentries normally hold no key");
    }
    let chain: SharedChain<_> = Arc::new(Mutex::new(chain));
    if let Some(addr) = args.attest_listen {
        let Some(signer) = signer.clone() else {
            return Err("--attest-listen needs a validator key".to_string());
        };
        let socket = tokio::net::UdpSocket::bind(addr)
            .await
            .map_err(|e| format!("cannot listen for attestation on {addr}: {e}"))?;
        let config = ResponderConfig {
            chain_id: chain_id.clone(),
            signer,
            max_per_second: 200,
            delay: std::time::Duration::ZERO,
        };
        let anchors = chain.clone();
        tokio::spawn(run_responder(socket, config, move |k| {
            let chain = anchors.lock().unwrap_or_else(|e| e.into_inner());
            chain.validators.attestation.anchor(k).is_some()
        }));
        log::info!("answering attestation challenges on udp://{addr}");
    }
    let driver = Driver::with_signer(chain.clone(), signer, driver_config);

    let (gossip_tx, gossip_rx) = tokio::sync::mpsc::unbounded_channel();
    let snapshot_cache = SnapshotCache::new();
    if args.snapshot_interval > 0 {
        tokio::spawn(snapshots::run_snapshotter(
            chain.clone(),
            snapshot_cache.clone(),
            args.snapshot_interval,
        ));
    }
    let (rpc_handle, rpc_addr) = rpc::start_with_limits(
        args.rpc_addr,
        chain,
        Some(gossip_tx),
        snapshot_cache,
        RpcLimits {
            max_connections: args.rpc_max_connections,
            max_connections_per_ip: args.rpc_max_connections_per_ip,
            calls_per_second: args.rpc_rate_limit,
            max_batch: args.rpc_max_batch,
            ..RpcLimits::default()
        },
    )
    .await
    .map_err(|e| format!("cannot start RPC on {}: {e}", args.rpc_addr))?;
    log::info!("JSON-RPC listening on http://{rpc_addr}");

    let node_name = if args.node_name.is_empty() {
        identity.public().to_peer_id().to_string()
    } else {
        args.node_name.clone()
    };
    let network = NetworkConfig {
        listen: vec![args.p2p_listen.clone()],
        peers: args.peers.clone(),
        node_name: node_name.clone(),
        reserved_only: args.reserved_only,
        discovery: !args.no_discovery,
        max_peers: args.max_peers,
        ..NetworkConfig::new(identity, &chain_id)
    };
    let (service, _) = NetworkService::start(network, driver)
        .await
        .map_err(|e| format!("cannot start p2p on {}: {e}", args.p2p_listen))?;
    log::info!("node {node_name}, id {}", service.local_peer_id());
    if args.prune_blocks > 0 {
        tokio::spawn(nexora::node::pruner::run_pruner(
            service.chain(),
            args.prune_blocks,
            service.metrics(),
        ));
    }
    let backfill_from = args.backfill_from.clone().or(args.snapshot_from.clone());
    if let Some(url) = backfill_from.filter(|_| !args.no_backfill) {
        let client = RpcClient::new(&url)?;
        tokio::spawn(nexora::node::backfill::run_backfiller(
            service.chain(),
            client,
            args.prune_blocks,
            service.metrics(),
        ));
    }

    let _metrics_task = match args.metrics_addr {
        Some(addr) => {
            let info = NodeInfo {
                name: node_name,
                version: env!("CARGO_PKG_VERSION").to_string(),
                cluster: our_cluster,
            };
            let (bound, task) = metrics::serve(addr, service.metrics(), service.chain(), info)
                .await
                .map_err(|e| format!("cannot serve metrics on {addr}: {e}"))?;
            log::info!("metrics on http://{bound}/metrics");
            Some(task)
        }
        None => None,
    };
    service
        .run(gossip_rx, async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await;

    log::info!("shutting down");
    let _ = rpc_handle.stop();
    rpc_handle.stopped().await;
    Ok(())
}

fn keygen(out: Option<&Path>) -> Result<(), String> {
    let key = PrivateKey::generate();
    let seed = hex::encode(key.to_bytes());
    println!(
        "address    : {}",
        Address::from_public_key(&key.public_key())
    );
    println!("public key : {}", hex0x(key.public_key().to_bytes()));
    match out {
        Some(path) => {
            if path.exists() {
                return Err(format!(
                    "{} already exists; refusing to overwrite",
                    path.display()
                ));
            }
            std::fs::write(path, seed + "\n").map_err(|e| e.to_string())?;
            println!("key written to {}", path.display());
        }
        None => println!("private key: {seed}"),
    }
    Ok(())
}

fn client(url: &str) -> Result<HttpClient, String> {
    HttpClientBuilder::default()
        .build(url)
        .map_err(|e| format!("bad RPC url {url}: {e}"))
}

/// Wait for `nexora signer` to connect on `listen`.
async fn remote_signer(
    listen: SocketAddr,
    chain_id: &str,
    expected: nexora::crypto::PublicKey,
    identity: libp2p::identity::Keypair,
) -> Result<Arc<dyn Signer>, String> {
    let peer_id = identity.public().to_peer_id();
    let (remote, bound) = RemoteSigner::listen(RemoteSignerConfig {
        listen,
        chain_id: chain_id.to_string(),
        expected,
        identity,
    })?;
    log::info!(
        "waiting for the remote signer on {bound} (run: nexora signer --node <this host>:{} --node-peer-id {peer_id} --chain-id {chain_id} --key …)",
        bound.port()
    );
    let mut waited = 0u64;
    while !remote.is_connected() {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        waited += 1;
        if waited.is_multiple_of(150) {
            log::info!("still waiting for the remote signer on {bound}");
        }
    }
    Ok(remote)
}

/// `nexora signer`: serve the node until interrupted.
fn run_signer(
    key: &str,
    chain_id: &str,
    node: String,
    node_peer_id: &str,
    data_dir: &Path,
    check_blocks: u64,
) -> Result<(), String> {
    let key = read_key(key)?;
    let node_peer_id: libp2p::PeerId = node_peer_id
        .parse()
        .map_err(|e| format!("bad --node-peer-id: {e}"))?;
    std::fs::create_dir_all(data_dir).map_err(|e| format!("{}: {e}", data_dir.display()))?;
    let path = data_dir.join("sign_state.json");
    let guard = SignGuard::open(&path, ValidatorId::of(&key.public_key()), check_blocks)?;
    match guard.last() {
        Some(last) => log::info!(
            "double-sign guard: last signed height {} round {} {:?}",
            last.height,
            last.round,
            last.step
        ),
        None => log::info!("double-sign guard: no sign state yet in {}", path.display()),
    }
    log::info!(
        "signing for validator {} on {chain_id}; dialing {node}",
        ValidatorId::of(&key.public_key()).0
    );
    let config = SignerConfig {
        node,
        node_peer_id,
        signer: Arc::new(LocalSigner::new(key, chain_id, guard)),
    };
    let stop = std::sync::atomic::AtomicBool::new(false);
    remote_signer::run(&config, &stop);
    Ok(())
}

/// A signer holding `key` in this process, with the double-sign guard's
/// state in `data_dir`.
fn local_signer(
    key: PrivateKey,
    chain_id: &str,
    data_dir: &std::path::Path,
    check_blocks: u64,
) -> Result<Arc<dyn Signer>, String> {
    let path = data_dir.join("sign_state.json");
    let guard = SignGuard::open(&path, ValidatorId::of(&key.public_key()), check_blocks)?;
    match guard.last() {
        Some(last) => log::info!(
            "double-sign guard: last signed height {} round {} {:?}",
            last.height,
            last.round,
            last.step
        ),
        None if check_blocks > 0 => log::info!(
            "double-sign guard: no sign state in {}; watching {check_blocks} block(s) for another instance before signing (unless at genesis)",
            path.display(),
        ),
        None => {}
    }
    Ok(Arc::new(LocalSigner::new(key, chain_id, guard)))
}

/// `nexora_getAccountProof`'s parameters: the address, then the height if
/// one is asked for.
fn proof_params(address: &str, height: Option<u64>) -> jsonrpsee::core::params::ArrayParams {
    match height {
        Some(height) => rpc_params![address, height],
        None => rpc_params![address],
    }
}

async fn prove_account(
    address: &str,
    url: &str,
    voters: Option<&str>,
    trusted_rpc: Option<&str>,
    height: Option<u64>,
) -> Result<(), String> {
    use nexora::node::rpc::AccountProofJson;
    let answer: AccountProofJson = client(url)?
        .request("nexora_getAccountProof", proof_params(address, height))
        .await
        .map_err(|e| format!("RPC {url}: {e}"))?;
    let proof = answer.decode()?;
    let (trusted, chain_id) = match (voters, trusted_rpc) {
        (Some(hash), _) => (
            nexora::node::format::parse_hash(hash)?,
            proof.header.chain_id.clone(),
        ),
        (None, Some(other)) => {
            let head: HeadJson = client(other)?
                .request("nexora_head", rpc_params![])
                .await
                .map_err(|e| format!("RPC {other}: {e}"))?;
            if head.voters_commitment.is_empty() {
                return Err(format!("{other} does not report a validator commitment"));
            }
            (
                nexora::node::format::parse_hash(&head.voters_commitment)?,
                head.chain_id,
            )
        }
        (None, None) => return Err("give --voters or --trusted-rpc".to_string()),
    };
    let account = proof.verify(&chain_id, &trusted).map_err(|err| {
        format!("{err} (if the nodes are at different epochs, their validators can differ: retry)")
    })?;
    println!(
        "verified  : finalized block {} ({})",
        answer.height, answer.block_hash
    );
    println!("address   : {}", proof.address);
    println!(
        "balance   : {} NXR",
        nexora::node::format::format_nxr(account.balance)
    );
    println!("nonce     : {}", account.nonce);
    Ok(())
}

/// Two thirds of the 21-day unbonding period.
const DEFAULT_TRUSTING_PERIOD_HOURS: u64 = 14 * 24;

fn hours_ms(hours: u64) -> u64 {
    hours.saturating_mul(3_600_000)
}

async fn fetch_light_block(url: &str) -> Result<nexora::light::LightBlock, String> {
    let answer: rpc::LightBlockJson = client(url)?
        .request("nexora_getLightBlock", rpc_params![])
        .await
        .map_err(|e| format!("RPC {url}: {e}"))?;
    answer.decode()
}

fn load_trust(path: &Path) -> Result<Option<nexora::light::TrustedState>, String> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| format!("{} is not a trust file: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}

fn store_trust(path: &Path, state: &nexora::light::TrustedState) -> Result<(), String> {
    let json = serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, json)
        .and_then(|()| std::fs::rename(&tmp, path))
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// The trusted state in `trust`, moved to the tip of `url`. Without a
/// trust file, anchor on `voters` or `trusted_rpc`'s commitment.
async fn light_step(
    url: &str,
    trust: &Path,
    voters: Option<&str>,
    trusted_rpc: Option<&str>,
    trusting_period_ms: u64,
) -> Result<nexora::light::TrustedState, String> {
    use nexora::light::{TrustedState, Update};
    let block = fetch_light_block(url).await?;
    let state = match load_trust(trust)? {
        Some(mut state) => {
            match state.update(&block, now_ms(), trusting_period_ms)? {
                Update::Unchanged => {}
                Update::Next => println!("trusted   : block {} (next block)", state.height),
                Update::Skipped { skipped } => println!(
                    "trusted   : block {} (skipped {skipped}, vouched for by the validators trusted before)",
                    state.height
                ),
            }
            state
        }
        None => {
            let (commitment, chain_id) = match (voters, trusted_rpc) {
                (Some(hash), _) => (
                    nexora::node::format::parse_hash(hash)?,
                    block.header.chain_id.clone(),
                ),
                (None, Some(other)) => {
                    let head: HeadJson = client(other)?
                        .request("nexora_head", rpc_params![])
                        .await
                        .map_err(|e| format!("RPC {other}: {e}"))?;
                    (
                        nexora::node::format::parse_hash(&head.voters_commitment)?,
                        head.chain_id,
                    )
                }
                (None, None) => {
                    return Err(format!(
                        "no trust file at {}: give --voters or --trusted-rpc to start",
                        trust.display()
                    ))
                }
            };
            let state = TrustedState::anchor(&block, &chain_id, &commitment).map_err(|err| {
                format!("{err} (if the nodes are at different epochs, their validators can differ: retry)")
            })?;
            println!(
                "anchored  : block {} on {}, {} validators",
                state.height,
                state.chain_id,
                state.voters.len()
            );
            state
        }
    };
    store_trust(trust, &state)?;
    Ok(state)
}

async fn light(
    url: &str,
    trust: &Path,
    voters: Option<&str>,
    trusted_rpc: Option<&str>,
    follow: bool,
    trusting_period_ms: u64,
) -> Result<(), String> {
    let state = light_step(url, trust, voters, trusted_rpc, trusting_period_ms).await?;
    println!(
        "validators: 0x{} ({} voting)",
        state.voters_commitment().to_hex(),
        state.voters.len()
    );
    if !follow {
        return Ok(());
    }
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => return Ok(()),
            _ = tokio::time::sleep(std::time::Duration::from_secs(3)) => {}
        }
        if let Err(err) = light_step(url, trust, None, None, trusting_period_ms).await {
            // A refused step leaves the trust file as it was.
            eprintln!("not moved: {err}");
        }
    }
}

async fn prove_account_trusted(
    address: &str,
    url: &str,
    trust: &Path,
    trusting_period_ms: u64,
    height: Option<u64>,
) -> Result<(), String> {
    use nexora::node::rpc::AccountProofJson;
    // The tip can move between the two reads; its validators rarely do.
    for attempt in 0..3 {
        let state = light_step(url, trust, None, None, trusting_period_ms).await?;
        let answer: AccountProofJson = client(url)?
            .request("nexora_getAccountProof", proof_params(address, height))
            .await
            .map_err(|e| format!("RPC {url}: {e}"))?;
        let proof = answer.decode()?;
        match proof.verify(&state.chain_id, &state.voters_commitment()) {
            Ok(account) => {
                println!(
                    "verified  : finalized block {} ({})",
                    answer.height, answer.block_hash
                );
                println!("address   : {}", proof.address);
                println!(
                    "balance   : {} NXR",
                    nexora::node::format::format_nxr(account.balance)
                );
                println!("nonce     : {}", account.nonce);
                return Ok(());
            }
            Err(err) if attempt < 2 => log::debug!("retrying: {err}"),
            Err(err) => return Err(err),
        }
    }
    unreachable!("the last attempt returns")
}

async fn status(url: &str) -> Result<(), String> {
    let head: HeadJson = client(url)?
        .request("nexora_head", rpc_params![])
        .await
        .map_err(|e| format!("RPC {url}: {e}"))?;
    println!("chain     : {}", head.chain_id);
    println!(
        "height    : {} (finalized {})",
        head.height, head.finalized_height
    );
    println!("slot      : {} (epoch {})", head.slot, head.epoch);
    println!("tip       : {}", head.hash);
    println!("mempool   : {} txs", head.mempool_size);
    if let Some(earliest) = head.earliest_block.filter(|h| *h > 1) {
        println!("blocks    : from {earliest} (older ones pruned or skipped by a snapshot)");
    }
    if !head.voters_commitment.is_empty() {
        println!(
            "validators: {} (for `nexora prove-account --voters`)",
            head.voters_commitment
        );
    }
    if head.protocol_version > 0 {
        println!(
            "protocol  : v{} (node implements up to v{})",
            head.protocol_version, head.protocol_supported
        );
    }
    if let Some(next) = head.next_upgrade {
        let note = if next.version > head.protocol_supported {
            " (this node must be upgraded before then)"
        } else {
            ""
        };
        println!(
            "upgrade   : v{} at height {}, in {} blocks{note}",
            next.version,
            next.height,
            next.height.saturating_sub(head.height)
        );
    }
    Ok(())
}

async fn list_snapshots(url: &str) -> Result<(), String> {
    let offered = RpcClient::new(url)?.snapshots().await?;
    if offered.is_empty() {
        println!("no snapshots served (yet); nodes take one every --snapshot-interval blocks");
        return Ok(());
    }
    println!("{:>10}  {:>12}  block hash", "height", "size");
    for s in offered {
        println!("{:>10}  {:>12}  {}", s.height, s.size, s.block_hash);
    }
    println!();
    println!("Check the hash with a source you trust before restoring:");
    println!(
        "  nexora --genesis genesis.json --snapshot-from {url} --trusted-block <height>:<hash>"
    );
    Ok(())
}

async fn transfer(
    key: &str,
    to: &str,
    amount: &str,
    cluster: ClusterId,
    gas_price: u64,
    url: &str,
) -> Result<(), String> {
    let key = read_key(key)?;
    let to = parse_address(to)?;
    let value = parse_nxr(amount)?;
    let from = Address::from_public_key(&key.public_key());
    let hash = submit(&key, to, value, Vec::new(), cluster, gas_price, url).await?;
    println!("sent {} NXR {} -> {}", format_nxr(value), from, to);
    println!("tx hash: {hash}");
    Ok(())
}

fn read_key(key: &str) -> Result<PrivateKey, String> {
    match parse_private_key(key) {
        Ok(key) => Ok(key),
        Err(_) => load_private_key(Path::new(key)),
    }
}

#[derive(Subcommand)]
enum GenesisCommand {
    /// Start a genesis file with the default (production) parameters.
    New {
        #[arg(long)]
        chain_id: String,
        /// Genesis time, Unix ms [default: now].
        #[arg(long)]
        time_ms: Option<u64>,
        /// Slot duration in ms [default: 3000].
        #[arg(long)]
        slot_ms: Option<u64>,
        #[arg(long, default_value = "genesis.json")]
        out: PathBuf,
    },
    /// Fund an account.
    AddAccount {
        #[arg(long, default_value = "genesis.json")]
        genesis: PathBuf,
        #[arg(long)]
        address: String,
        /// Balance in NXR.
        #[arg(long)]
        nxr: String,
    },
    /// Register a region anchor.
    AddAnchor {
        #[arg(long, default_value = "genesis.json")]
        genesis: PathBuf,
        /// The anchor key's public key (0x…).
        #[arg(long)]
        public_key: String,
        #[arg(long)]
        cluster: ClusterId,
        #[arg(long)]
        name: String,
    },
    /// Verify validators' gentx files and add them (all or none).
    AddGentx {
        #[arg(long, default_value = "genesis.json")]
        genesis: PathBuf,
        /// gentx.json files.
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Schedule a protocol upgrade: the block at --height is the first made
    /// under --version. Publish the file; nodes restarted with it adopt the
    /// schedule, and nodes whose release lacks the version stop there.
    AddUpgrade {
        #[arg(long, default_value = "genesis.json")]
        genesis: PathBuf,
        #[arg(long)]
        version: u32,
        #[arg(long)]
        height: u64,
    },
    /// Check a genesis file boots, and summarize it.
    Check {
        #[arg(long, default_value = "genesis.json")]
        genesis: PathBuf,
    },
}

fn genesis_command(command: GenesisCommand) -> Result<(), String> {
    use nexora::node::genesis_file::{GenesisAccountEntry, GenesisAnchorEntry};
    use nexora::node::gentx::{self, Gentx};
    match command {
        GenesisCommand::New {
            chain_id,
            time_ms,
            slot_ms,
            out,
        } => {
            if out.exists() {
                return Err(format!("{} already exists", out.display()));
            }
            let mut config = nexora::config::ChainConfig {
                chain_id: chain_id.clone(),
                ..Default::default()
            };
            if let Some(slot) = slot_ms {
                config.slot_duration_ms = slot;
                config.finality_timeout_ms = slot * 3;
            }
            let genesis =
                nexora::genesis::GenesisConfig::new(chain_id, time_ms.unwrap_or_else(now_ms));
            let mut file = GenesisFile::from_parts(config, &genesis);
            file.validators.clear();
            file.save(&out)?;
            println!(
                "wrote {}; add accounts, anchors and gentx files next",
                out.display()
            );
            Ok(())
        }
        GenesisCommand::AddAccount {
            genesis,
            address,
            nxr,
        } => {
            let mut file = GenesisFile::load(&genesis)?;
            let address = parse_address(&address)?;
            if file
                .accounts
                .iter()
                .any(|a| parse_address(&a.address).ok() == Some(address))
            {
                return Err(format!("{address} is already funded"));
            }
            file.accounts.push(GenesisAccountEntry {
                address: address.to_hex(),
                balance: parse_nxr(&nxr)?.to_string(),
            });
            file.save(&genesis)
        }
        GenesisCommand::AddAnchor {
            genesis,
            public_key,
            cluster,
            name,
        } => {
            let mut file = GenesisFile::load(&genesis)?;
            nexora::node::format::parse_public_key(&public_key)?;
            file.anchors.push(GenesisAnchorEntry {
                public_key,
                cluster: cluster.name().to_lowercase(),
                name,
            });
            file.save(&genesis)
        }
        GenesisCommand::AddGentx { genesis, files } => {
            let mut file = GenesisFile::load(&genesis)?;
            let mut gentxs = Vec::new();
            for path in &files {
                let text = std::fs::read_to_string(path)
                    .map_err(|e| format!("{}: {e}", path.display()))?;
                let gentx: Gentx = serde_json::from_str(&text)
                    .map_err(|e| format!("{}: not a gentx file: {e}", path.display()))?;
                gentxs.push(gentx);
            }
            gentx::add_gentxs(&mut file, &gentxs)?;
            file.save(&genesis)?;
            println!("added {} validator(s)", gentxs.len());
            let peers: Vec<&str> = gentxs
                .iter()
                .filter_map(|g| g.p2p_address.as_deref())
                .collect();
            if !peers.is_empty() {
                println!("\npeers to publish with the genesis (each node takes them as --peer):");
                for peer in peers {
                    println!("  {peer}");
                }
            }
            Ok(())
        }
        GenesisCommand::AddUpgrade {
            genesis,
            version,
            height,
        } => {
            let mut file = GenesisFile::load(&genesis)?;
            file.config
                .upgrades
                .push(protocol::ProtocolUpgrade { version, height });
            protocol::check_schedule(&file.config)?;
            file.save(&genesis)?;
            println!(
                "scheduled protocol v{version} at height {height} ({})",
                describe_schedule(&file.config)
            );
            if version > protocol::CURRENT {
                println!(
                    "note: this release implements up to v{}; nodes need a release with v{version} before height {height}",
                    protocol::CURRENT
                );
            }
            println!(
                "publish {}; each node adopts it when restarted with --genesis",
                genesis.display()
            );
            Ok(())
        }
        GenesisCommand::Check { genesis } => {
            let file = GenesisFile::load(&genesis)?;
            print!("{}", gentx::summarize(&file)?);
            Ok(())
        }
    }
}

async fn validator(command: ValidatorCommand) -> Result<(), String> {
    let (operator, call, value) = match command {
        ValidatorCommand::List { rpc } => return list_validators(&rpc).await,
        ValidatorCommand::Gentx {
            validator_key,
            operator,
            cluster,
            chain_id,
            name,
            stake,
            endpoint,
            p2p,
            out,
        } => {
            if out.exists() {
                return Err(format!("{} already exists", out.display()));
            }
            let key = read_key(&validator_key)?;
            let gentx = nexora::node::gentx::Gentx::create(
                &key,
                &chain_id,
                &name,
                parse_address(&operator)?,
                cluster,
                parse_nxr(&stake)?,
                endpoint,
                p2p,
            )?;
            gentx.verify(&chain_id)?;
            let json = serde_json::to_string_pretty(&gentx).map_err(|e| e.to_string())?;
            std::fs::write(&out, json + "\n").map_err(|e| format!("{}: {e}", out.display()))?;
            println!(
                "wrote {} for validator {}; send it to the network coordinator",
                out.display(),
                ValidatorId::of(&key.public_key()).0
            );
            return Ok(());
        }
        ValidatorCommand::Register {
            operator,
            validator_key,
            cluster,
            stake,
        } => {
            let op_key = read_key(&operator.key)?;
            let validator_key = read_key(&validator_key)?;
            let head: HeadJson = client(&operator.rpc)?
                .request("nexora_head", rpc_params![])
                .await
                .map_err(|e| format!("RPC {}: {e}", operator.rpc))?;
            let call = StakingCall::register(
                &head.chain_id,
                &validator_key,
                Address::from_public_key(&op_key.public_key()),
                cluster,
            );
            println!(
                "validator {} (cluster {})",
                ValidatorId::of(&validator_key.public_key()).0,
                cluster.name().to_lowercase()
            );
            (operator, call, parse_nxr(&stake)?)
        }
        ValidatorCommand::AddStake {
            operator,
            validator,
            amount,
        } => {
            let validator = ValidatorId(parse_address(&validator)?);
            (
                operator,
                StakingCall::AddStake { validator },
                parse_nxr(&amount)?,
            )
        }
        ValidatorCommand::Unbond {
            operator,
            validator,
        } => {
            let validator = ValidatorId(parse_address(&validator)?);
            (operator, StakingCall::Unbond { validator }, 0)
        }
        ValidatorCommand::Unjail {
            operator,
            validator,
        } => {
            let validator = ValidatorId(parse_address(&validator)?);
            (operator, StakingCall::Unjail { validator }, 0)
        }
        ValidatorCommand::SetEndpoint {
            operator,
            validator,
            endpoint,
        } => {
            nexora::staking::check_endpoint(&endpoint)?;
            let validator = ValidatorId(parse_address(&validator)?);
            (
                operator,
                StakingCall::SetEndpoint {
                    validator,
                    endpoint,
                },
                0,
            )
        }
    };
    let key = read_key(&operator.key)?;
    let hash = submit(
        &key,
        staking_address(),
        value,
        call.encode(),
        ClusterId::AFRICA,
        operator.gas_price,
        &operator.rpc,
    )
    .await?;
    println!("staking call sent; tx hash: {hash}");
    println!("takes effect at the next epoch boundary once included");
    Ok(())
}

async fn anchors(command: AnchorsCommand) -> Result<(), String> {
    let is_proposal = matches!(
        command,
        AnchorsCommand::ProposeAdd { .. } | AnchorsCommand::ProposeRemove { .. }
    );
    let (operator, call, value) = match command {
        AnchorsCommand::List { rpc } => return list_anchors(&rpc).await,
        AnchorsCommand::Proposals { rpc } => return list_anchor_proposals(&rpc).await,
        AnchorsCommand::ProposeAdd {
            operator,
            validator,
            public_key,
            cluster,
            name,
        } => {
            let change = nexora::attestation::AnchorChange::Add(nexora::attestation::AnchorInfo {
                public_key: parse_public_key(&public_key)?,
                cluster_id: cluster,
                name,
            });
            let validator = ValidatorId(parse_address(&validator)?);
            (
                operator,
                StakingCall::ProposeAnchorChange { validator, change },
                0,
            )
        }
        AnchorsCommand::ProposeRemove {
            operator,
            validator,
            anchor,
        } => {
            let change = nexora::attestation::AnchorChange::Remove(parse_public_key(&anchor)?);
            let validator = ValidatorId(parse_address(&validator)?);
            (
                operator,
                StakingCall::ProposeAnchorChange { validator, change },
                0,
            )
        }
        AnchorsCommand::Vote {
            operator,
            validator,
            proposal,
            yes,
        } => {
            let validator = ValidatorId(parse_address(&validator)?);
            let proposal = nexora::node::format::parse_hash(&proposal)?;
            (
                operator,
                StakingCall::VoteAnchorChange {
                    validator,
                    proposal,
                    approve: yes,
                },
                0,
            )
        }
        AnchorsCommand::Bond {
            operator,
            anchor_key,
            amount,
        } => {
            let op_key = read_key(&operator.key)?;
            let anchor_key = read_key(&anchor_key)?;
            let head: HeadJson = client(&operator.rpc)?
                .request("nexora_head", rpc_params![])
                .await
                .map_err(|e| format!("RPC {}: {e}", operator.rpc))?;
            let call = StakingCall::bond_anchor(
                &head.chain_id,
                &anchor_key,
                Address::from_public_key(&op_key.public_key()),
            );
            (operator, call, parse_nxr(&amount)?)
        }
        AnchorsCommand::Unbond { operator, anchor } => {
            let anchor = parse_public_key(&anchor)?;
            (operator, StakingCall::UnbondAnchor { anchor }, 0)
        }
        AnchorsCommand::ReportEquivocation {
            operator,
            first,
            second,
        } => {
            let first = fetch_report(&first, &operator.rpc).await?;
            let second = fetch_report(&second, &operator.rpc).await?;
            let head: HeadJson = client(&operator.rpc)?
                .request("nexora_head", rpc_params![])
                .await
                .map_err(|e| format!("RPC {}: {e}", operator.rpc))?;
            nexora::attestation::check_equivocation(&first, &second, &head.chain_id)?;
            println!(
                "anchor {} signed two reports for epoch {}",
                Address::from_public_key(&first.anchor),
                first.epoch
            );
            (operator, StakingCall::ReportAnchor { first, second }, 0)
        }
    };
    let key = read_key(&operator.key)?;
    let hash = submit(
        &key,
        staking_address(),
        value,
        call.encode(),
        ClusterId::AFRICA,
        operator.gas_price,
        &operator.rpc,
    )
    .await?;
    println!("staking call sent; tx hash: {hash}");
    if is_proposal {
        println!(
            "proposal id: {hash} (validators vote with `nexora anchors vote --proposal {hash}`)"
        );
    }
    Ok(())
}

async fn list_anchor_proposals(url: &str) -> Result<(), String> {
    let proposals: Vec<rpc::AnchorProposalJson> = client(url)?
        .request("nexora_getAnchorProposals", rpc_params![])
        .await
        .map_err(|e| format!("RPC {url}: {e}"))?;
    if proposals.is_empty() {
        println!("no open anchor proposals");
    }
    let pct = |part: &str, total: &str| {
        let (part, total) = (
            part.parse::<f64>().unwrap_or(0.0),
            total.parse::<f64>().unwrap_or(0.0),
        );
        if total > 0.0 {
            100.0 * part / total
        } else {
            0.0
        }
    };
    for p in proposals {
        let what = match (&p.cluster, &p.name) {
            (Some(cluster), Some(name)) => format!("add {name} ({cluster}) {}", p.public_key),
            _ => format!("remove {}", p.public_key),
        };
        println!("{}", p.id);
        println!("    {what}");
        println!(
            "    yes {:.1}%, no {:.1}% of eligible stake (passes above 66.7%); open through epoch {}",
            pct(&p.yes_stake, &p.total_stake),
            pct(&p.no_stake, &p.total_stake),
            p.expires_epoch
        );
        println!("    proposed by validator {}", p.proposer);
    }
    Ok(())
}

/// An anchor report: from the transaction with hash `source`, or from the
/// hex data of an `Attest` staking call.
async fn fetch_report(
    source: &str,
    url: &str,
) -> Result<nexora::attestation::AnchorReport, String> {
    let bytes = nexora::node::format::parse_hex_bytes(source)?;
    let data = if bytes.len() == 32 {
        let lookup: Option<rpc::TxLookupJson> = client(url)?
            .request("nexora_getTransaction", rpc_params![source])
            .await
            .map_err(|e| format!("RPC {url}: {e}"))?;
        let lookup = lookup.ok_or_else(|| format!("no transaction {source}"))?;
        nexora::node::format::parse_hex_bytes(&lookup.transaction.data)?
    } else {
        bytes
    };
    match StakingCall::decode(&data)? {
        StakingCall::Attest(report) => Ok(report),
        _ => Err(format!("{source} is not an anchor report")),
    }
}

async fn list_anchors(url: &str) -> Result<(), String> {
    let anchors: Vec<rpc::AnchorJson> = client(url)?
        .request("nexora_getAnchors", rpc_params![])
        .await
        .map_err(|e| format!("RPC {url}: {e}"))?;
    println!(
        "{:<16} {:<9} {:<44} {:>14} {:<8}",
        "anchor", "cluster", "id", "bonded (NXR)", "status"
    );
    let nxr = |s: &str| s.parse::<u128>().map(format_nxr).unwrap_or(s.to_string());
    for a in anchors {
        let status = if a.retired { "retired" } else { "active" };
        println!(
            "{:<16} {:<9} {:<44} {:>14} {:<8}",
            a.name,
            a.cluster,
            a.id,
            nxr(&a.bonded),
            status
        );
        if a.unbonding != "0" && !a.unbonding.is_empty() {
            println!(
                "    {} NXR unbonding, released at epoch {}",
                nxr(&a.unbonding),
                a.release_epoch
            );
        }
        if let Some(operator) = a.operator {
            println!("    operator {operator}");
        }
    }
    Ok(())
}

async fn list_validators(url: &str) -> Result<(), String> {
    let validators: Vec<ValidatorJson> = client(url)?
        .request("nexora_getValidators", rpc_params![])
        .await
        .map_err(|e| format!("RPC {url}: {e}"))?;
    println!(
        "{:<44} {:<9} {:>14} {:<10} {:>7} {:>7}",
        "validator", "cluster", "stake (NXR)", "status", "blocks", "missed"
    );
    for v in validators {
        let stake = v.stake.parse::<u128>().map(format_nxr).unwrap_or(v.stake);
        let mut status = v.status;
        if let Some(epoch) = v.until_epoch {
            status = format!("{status}→e{epoch}");
        }
        println!(
            "{:<44} {:<9} {:>14} {:<10} {:>7} {:>7}",
            v.id, v.cluster, stake, status, v.blocks_produced, v.slots_missed
        );
        if let Some(reason) = v.jail_reason {
            println!("    jailed for {reason}");
        }
    }
    Ok(())
}

/// Sign and submit a transaction from `key`, at its next nonce.
async fn submit(
    key: &PrivateKey,
    to: Address,
    value: u128,
    data: Vec<u8>,
    cluster: ClusterId,
    gas_price: u64,
    url: &str,
) -> Result<String, String> {
    RpcClient::new(url)?
        .submit(key, to, value, data, cluster, gas_price)
        .await
}

async fn anchor(
    key: &str,
    rpc: String,
    probe: ProbeConfig,
    asn_map: Option<&Path>,
    gas_price: u64,
    state_path: PathBuf,
) -> Result<(), String> {
    let asn_map = match asn_map {
        Some(path) => {
            let text =
                std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
            Some(AsnMap::parse(&text)?)
        }
        None => None,
    };
    let key = read_key(key)?;
    log::info!(
        "anchor {} following {rpc}",
        Address::from_public_key(&key.public_key())
    );
    run_anchor(
        AnchorConfig {
            key,
            rpc,
            probe,
            asn_map,
            gas_price,
            state_path,
        },
        async {
            let _ = tokio::signal::ctrl_c().await;
        },
    )
    .await
}

fn simulate(
    seed: Option<u64>,
    start: u64,
    count: u64,
    threads: Option<usize>,
) -> Result<(), String> {
    use nexora::consensus::sim;

    if let Some(seed) = seed {
        let config = sim::SimConfig::random(seed);
        println!(
            "seed {seed}: {} validators, stakes {:?}",
            config.stakes.len(),
            config.stakes
        );
        println!("behaviours: {:?}", config.behaviors);
        println!(
            "GST at {} ms; before: {:?}; after: {:?}",
            config.gst_ms, config.before_gst, config.after_gst
        );
        println!("partitions: {:?}", config.partitions);
        return match sim::run(&config) {
            Ok(report) => {
                println!("ok: {report:?}");
                Ok(())
            }
            Err(failure) => {
                println!("{:?}", failure.report);
                for node in &failure.nodes {
                    println!("  {node}");
                }
                Err(failure.to_string())
            }
        };
    }

    let threads = threads.unwrap_or_else(|| {
        std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get)
    });
    let started = std::time::Instant::now();
    let end = start
        .checked_add(count)
        .ok_or_else(|| "seed range overflows u64".to_string())?;
    let summary = sim::run_seeds(start..end, threads);
    let elapsed = started.elapsed();

    println!(
        "{} seeds ({start}..{end}) in {:.1}s on {threads} threads",
        summary.runs,
        elapsed.as_secs_f64()
    );
    println!(
        "  with Byzantine validators: {} (max {:.2}% of voting power)",
        summary.runs_with_byzantine,
        summary.max_byzantine_power_bps as f64 / 100.0
    );
    println!("  with partitions:           {}", summary.partitioned_runs);
    println!(
        "  heights decided:           {} (highest commit round {})",
        summary.heights_decided, summary.max_commit_round
    );
    println!(
        "  messages:                  {} sent, {} dropped",
        summary.messages_sent, summary.messages_dropped
    );
    println!(
        "  equivocations reported:    {}",
        summary.equivocations_reported
    );
    if summary.failures.is_empty() {
        println!("  violations:                0");
        return Ok(());
    }
    println!("  violations:                {}", summary.failures.len());
    for failure in summary.failures.iter().take(20) {
        println!("    {failure}");
    }
    Err(format!(
        "{} of {} seeds violated an invariant; replay one with `nexora simulate --seed <seed>`",
        summary.failures.len(),
        summary.runs
    ))
}

fn testnet(
    out: &Path,
    layout: testnet::Layout,
    chain_id: Option<&str>,
    slot_ms: Option<u64>,
) -> Result<(), String> {
    let net = testnet::generate(out, layout, chain_id, slot_ms, now_ms())?;
    for node in &net.nodes {
        let who = match &node.sentry_for {
            Some(validator) => format!("{:<42}", format!("sentry for {validator}")),
            None => node.address.to_string(),
        };
        println!(
            "{:<10} {} in {:<8} p2p {}",
            node.name,
            who,
            node.cluster.name(),
            node.p2p_addr,
        );
    }
    for anchor in &net.anchors {
        println!(
            "{:<10} {} anchor for {}",
            anchor.name,
            anchor.address,
            anchor.cluster.name(),
        );
    }
    println!();
    println!("genesis    : {}", net.genesis.display());
    println!("faucet key : {}", net.faucet_key.display());
    println!("inventory  : {}", out.join("inventory.tsv").display());

    if net.remote {
        println!();
        println!("Each host's directory holds its keys and a nexora.env (validators, sentries) or");
        println!("anchor.env (anchors) for the systemd units.");
        println!("Install them with deploy/fleet.sh (see deploy/README.md):");
        println!("  deploy/fleet.sh {} setup", out.display());
        return Ok(());
    }

    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let quote = |arg: &str| {
        if arg.contains(' ') {
            format!("\"{arg}\"")
        } else {
            arg.to_string()
        }
    };
    // POSIX shells treat `\` as an escape; Windows accepts `/` too.
    let sh_quote = |arg: &str| format!("'{}'", arg.replace('\\', "/").replace('\'', "'\\''"));
    let scripts: Vec<(String, Vec<String>)> = net
        .nodes
        .iter()
        .enumerate()
        .map(|(i, node)| (node.name.clone(), net.node_args(i)))
        .chain(net.anchors.iter().enumerate().map(|(i, anchor)| {
            let mut args = vec!["anchor".to_string()];
            args.extend(net.anchor_args(i));
            (anchor.name.clone(), args)
        }))
        .collect();
    for (name, args) in &scripts {
        let exe = exe.display().to_string();
        let line = |q: &dyn Fn(&str) -> String| {
            std::iter::once(exe.as_str())
                .chain(args.iter().map(String::as_str))
                .map(q)
                .collect::<Vec<_>>()
                .join(" ")
        };
        let cmd = out.join(format!("run-{name}.cmd"));
        std::fs::write(&cmd, format!("@echo off\r\n{}\r\n", line(&quote)))
            .map_err(|e| e.to_string())?;
        let sh = out.join(format!("run-{name}.sh"));
        std::fs::write(&sh, format!("#!/bin/sh\nexec {}\n", line(&sh_quote)))
            .map_err(|e| e.to_string())?;
    }
    for node in &net.nodes {
        println!(
            "{}: rpc http://{}, metrics http://{}/metrics",
            node.name, node.rpc_addr, node.metrics_addr
        );
    }
    println!(
        "start each node in its own terminal: {}",
        out.join("run-<node>.cmd (or .sh)").display()
    );
    Ok(())
}
