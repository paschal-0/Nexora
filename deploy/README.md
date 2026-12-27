# Running the cross-region devnet

This directory stands up the P4 devnet (ROADMAP §P4): validators in four AWS
regions, one cluster each, with Prometheus, Grafana and Loki watching them.

| Piece | What it does |
|---|---|
| `terraform/` | Validator VMs in Cape Town, Frankfurt, Singapore and Virginia, plus a monitoring VM in Frankfurt. Elastic IPs, security groups. |
| `nexora testnet --hosts` | Turns Terraform's host list into a genesis, keys and per-node arguments. |
| `fleet.sh` | Everything over SSH: host setup, building, first launch, rolling upgrades, status, logs, wipe. |
| `systemd/nexora.service` | The node as a hardened service. |
| `monitoring/` | Prometheus (with alert rules), Loki, Grafana with the devnet dashboard, and the Alloy log shipper for each validator. |

## What you need

- An AWS account with **`af-south-1` (Cape Town) enabled**. It is an opt-in
  region: Account → AWS Regions → Enable. The default Elastic IP quota (5 per
  region) is enough: Frankfurt uses exactly 5 (4 validators + monitor).
- Terraform ≥ 1.5 and AWS credentials (`aws configure` or environment).
- Bash ≥ 4 with `ssh` and `scp` (Linux, WSL or Git Bash; on macOS, `brew install bash`).
- The `nexora` binary for your own machine (`cargo build --release`), to generate the devnet.

Cost: about **$1,100–1,700 a month** for 16 validators plus the monitor
(ROADMAP §6), dominated by `af-south-1`. Start with one validator per
cluster to check the pipeline (the example `terraform.tfvars` does), then
scale to four.

## 1. Machines

```sh
cd deploy/terraform
cp terraform.tfvars.example terraform.tfvars   # set ssh_public_key, operator_cidrs
terraform init
terraform apply
terraform output -raw hosts_file > ../../devnet-hosts.txt
export MONITOR=$(terraform output -raw monitor_ip)
cd ../..
```

`devnet-hosts.txt` has one line per validator: `af-1 13.244.x.x africa`.

## 2. Keys and genesis

```sh
nexora testnet --hosts devnet-hosts.txt --out devnet
```

This writes `devnet/`: the genesis (3-second slots, the production value),
a faucet key, and per node its validator key, operator key, network
identity and `nexora.env`. **It holds every private key of the network**:
it is git-ignored; back it up somewhere safe. Override the defaults with
`--chain-id` and `--slot-ms`.

The validator key signs blocks and votes and goes to the host. The
operator key owns the stake, collects the rewards and alone can unbond or
unjail (`nexora validator unbond|unjail --key operator.key ...`). `fleet.sh`
never copies it; keep it offline.

### Region anchors (P6)

Region attestation needs anchors: measurement hosts **in** each region, in
different facilities and networks from the validators (ROADMAP §4). Mark them
in the hosts file with a fourth field:

```
lagos-anchor    41.x.x.x      africa   anchor
jnb-anchor      102.x.x.x     africa   anchor
```

Each anchor gets `anchor.key` (registered in genesis, its account pre-funded
to pay for reports) and `anchor.env`; `fleet.sh setup` installs the
`nexora-anchor` unit, which follows the RPC of a validator in its own
cluster. Validators answer challenges on UDP 9944 (`--attest-listen`), so open
it in their security group. A cluster without anchors is not attested. With
anchors, a validator that fewer than ⅔ of its cluster's anchors see within
`region_max_rtt_ms` (45 ms) for `attestation_fail_epochs` (3) epochs in a row
is slashed and jailed; the *RegionAttestationFailing* alert fires first. For
the ASN diversity cap, give anchors an IP-to-ASN table with `--asn-map`
(append it to `NEXORA_ANCHOR_ARGS`).

Each anchor records the report it signed last in
`/var/lib/nexora-anchor/anchor-reports.json`. After a restart it sends that
report again instead of signing a new one for the same epoch: from protocol
v3, two different reports for one epoch cost a staked anchor its bond. Move
the file with the key if an anchor changes machines, and never run two
copies of one anchor key. Anchors bond with `nexora anchors bond` when the
chain sets `anchor_min_bond`.

### Sentries (P7)

To take the validators off the public internet, set `sentries = true` in
`terraform.tfvars`. Terraform then starts one sentry per validator and lets a
validator take p2p connections only from its own sentry's address, and
attestation UDP only from `anchor_cidrs`. The hosts file it outputs marks each
sentry with its validator:

```
af-1-sentry     13.245.x.x    africa   sentry:af-1
```

`nexora testnet` gives sentries a network identity but no key. A validator
with sentries runs with `--reserved-only` and its sentries as its only peers,
so it refuses every other connection. Sentries run with `--sentry` and relay
proposals, votes and transactions between their validator and everyone else.
Sentries and unshielded validators form a mesh; anchors follow a sentry's RPC.
There is no peer exchange, so a validator's address is known only to its
sentries. Try it locally with `nexora testnet --validators 4 --sentries`.

## 3. Hosts, binary, launch

```sh
deploy/fleet.sh devnet setup      # user, dirs, keys, unit, chrony, node exporter, Alloy
deploy/fleet.sh devnet build      # builds on the monitor host -> deploy/.build/nexora
deploy/fleet.sh devnet deploy     # installs it everywhere and starts every node at once
deploy/fleet.sh devnet status
```

`build` compiles the committed `HEAD` on the monitor host, so no Linux
toolchain is needed locally; pass your own binary to `deploy`/`roll` instead
if you have one. `deploy` starts all nodes together because nothing can
finalize until more than two-thirds of the stake is online.

## 4. Monitoring

```sh
GRAFANA_ADMIN_PASSWORD='choose-one' deploy/fleet.sh devnet monitor-setup
```

Grafana is at `http://$MONITOR:3000`; the **Nexora devnet** dashboard opens
by default. Prometheus (with alert states) is at `http://$MONITOR:9090/alerts`.
Both are reachable only from `operator_cidrs`.

The dashboard, top to bottom:

- **Overview**: height, nodes up, block time, p95 finality lag, tip age,
  equivocations.
- **PoRA: slot wins per cluster**: each cluster's share of finalized blocks
  against the 5% floor, over time, and missed slots per cluster. This is the
  live evidence for the PoRA design.
- **Consensus**: height per node, finality lag p50/p95/p99, block interval,
  how often a height needs more than one round, sync activity.
- **Network**: the **RTT matrix** between every pair of nodes (libp2p ping),
  worst RTT and peer count per node, mempool depth, failed requests.
- **Hosts**: CPU, memory, clock offset (from node exporter).
- **Logs**: every node's journal, via Loki.

## Day to day

```sh
deploy/fleet.sh devnet status
deploy/fleet.sh devnet logs eu-2 500
deploy/fleet.sh devnet restart as-3
deploy/fleet.sh devnet ssh am-1

# Send a transfer through any node's RPC (reachable from operator_cidrs):
nexora transfer --rpc http://<node-ip>:8545 --key devnet/faucet.key --to 0x… --amount 5
```

**Upgrading** is one command once the code is committed:

```sh
deploy/fleet.sh devnet build && deploy/fleet.sh devnet roll
```

`roll` restarts one node at a time and waits until it has caught up and is
finalizing again before touching the next. If a node does not recover
within `ROLL_TIMEOUT` seconds (default 180), it stops there and leaves the
rest of the fleet on the old binary.

## Adding a node from a snapshot (P7)

Every node keeps a snapshot of its chain every `--snapshot-interval` blocks
(default 1000; 0 turns it off) and serves it over RPC. A new node can start
from a snapshot instead of replaying every block:

```sh
nexora snapshots --rpc http://<sentry-ip>:8545            # height and block hash
# Check that hash with a source you trust, e.g. another node:
#   curl -s <other-node>:8545 -d '{"jsonrpc":"2.0","id":1,"method":"nexora_getBlockByHeight","params":[<height>]}'
nexora --genesis devnet/genesis.json --data-dir /var/lib/nexora \
  --snapshot-from http://<sentry-ip>:8545 --trusted-block <height>:<hash> --peer …
```

The node checks the download against the trusted hash. The block header
commits to the accounts (`state_root`) and to the validator set, scores,
beacon and burn total (`consensus_root`). A peer that lies is caught before
anything is stored. The node then syncs the remaining blocks as usual. It does
not hold the blocks before the snapshot, so it cannot serve them to peers.

## Retuning the slot time

The slot duration is a genesis parameter; every timeout derives from it.
Read the RTT matrix and the finality-lag panels after a few days: a commit
needs about three one-way delays on the worst pair, plus processing. To try
a different slot, start a fresh chain on the same machines:

```sh
deploy/fleet.sh devnet wipe --yes
nexora testnet --hosts devnet-hosts.txt --slot-ms 2500 --chain-id nexora-devnet-2 --out devnet-2
deploy/fleet.sh devnet-2 setup
deploy/fleet.sh devnet-2 deploy
GRAFANA_ADMIN_PASSWORD=… deploy/fleet.sh devnet-2 monitor-setup
```

## Exit criterion (P4)

16 nodes on 4 continents finalizing for **7 unbroken days**, with each
cluster's slot share visible on the dashboard. The `ChainStalled` alert
must never have fired during those days.

## Tearing down

```sh
deploy/fleet.sh devnet stop
cd deploy/terraform && terraform destroy
```

## Ports

| Port | Service | Open to |
|---|---|---|
| 30333 | p2p (Noise-encrypted, authenticated) | everyone; with `sentries`, sentries only (validators: their own sentry) |
| 9944 | attestation (UDP) | everyone; with `sentries`, anchors only |
| 8545 | JSON-RPC and WebSocket subscriptions, snapshots | operators, anchors, monitor |
| 9615 | node metrics | monitor |
| 9100 | node exporter | monitor |
| 22 | SSH | operators |
| 3000 / 9090 | Grafana / Prometheus (monitor host) | operators |
| 3100 | Loki push (monitor host) | validators |
