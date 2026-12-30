# Running a Nexora validator

This guide is for people running a validator on the Nexora public testnet.
It covers the hardware you need, installing the node, applying for genesis,
joining later, and day-to-day operation.

Nexora is a Proof of Regional Activity chain. Every validator belongs to one
**cluster** (Africa, Europe, Asia, Americas) and must actually be in that
region: region anchors measure round-trip times every epoch, and a
validator that answers from too far away is slashed and jailed. Run the
machine in the region you register for.

## Hardware

> These are the testnet requirements. They will be revised from the devnet
> measurements before mainnet.

| Role | CPU | RAM | Disk | Network |
|---|---|---|---|---|
| Validator, minimum | 4 vCPU (x86-64 or ARM64) | 8 GB | 200 GB NVMe SSD | 100 Mbit/s, static public IPv4 |
| Validator, recommended | 8 vCPU | 16 GB | 500 GB NVMe SSD | 1 Gbit/s |
| Sentry | 2 vCPU | 4 GB | 200 GB SSD | 100 Mbit/s, public IPv4 |
| Region anchor | 2 vCPU | 2 GB | 40 GB | low-latency, in its region |

- **OS:** Ubuntu 22.04 or 24.04, or Debian 12. Release binaries need glibc
  2.35 or later.
- **Clock:** run chrony or systemd-timesyncd; the installer sets this up.
  Slots are 3 seconds long, so a skewed clock costs blocks.
- **Ports:** TCP 30333 (p2p) and UDP 9944 (region attestation) open to the
  internet. RPC (8545) and metrics (9615) stay on 127.0.0.1.
- **Where:** a data center or cloud region in your cluster's geography.
  Region anchors time you against a 45 ms round-trip limit.
- **Network diversity:** at most **two validators per ASN** (hosting
  network) in the testnet. On chain, a cluster's validators sharing one ASN
  are capped at a third of the cluster, and the rest sit out. Prefer smaller
  providers over the big three clouds where you can.

## 1. Install

On the validator machine:

```sh
curl -sSfL https://raw.githubusercontent.com/paschal-0/Nexora/main/deploy/install.sh \
  | sudo bash
```

This downloads the latest release binary and checks its SHA-256. It then:

- creates a `nexora` system user;
- generates `/etc/nexora/validator.key`;
- creates the node's p2p identity;
- installs a hardened systemd unit.

It does not start the node yet. At the end it prints your **peer id** and
the gentx command for step 2.

Use `--from-source` to build with cargo instead of downloading, or
`--binary ./nexora` to install a binary you built yourself.

**Back up `/etc/nexora/validator.key`** somewhere offline. It signs your
votes. Losing it means re-registering. If it leaks, someone can make you
double-sign, which burns your stake.

## 2. Apply for genesis (gentx)

Validators that start with the chain apply with a **gentx**. A gentx is a
signed file holding only public keys and a proof that you own them.

1. **Create an operator account on your own computer, not on the server.**
   The operator account owns the stake and receives rewards. Its key should
   never touch the validator machine.

   ```sh
   nexora keygen --out operator.key     # prints the address
   ```

2. **Sign the gentx on the validator**, using the command the installer
   printed:

   ```sh
   sudo -u nexora nexora validator gentx \
       --validator-key /etc/nexora/validator.key \
       --operator 0xYOUR_OPERATOR_ADDRESS \
       --cluster europe \
       --chain-id nexora-testnet-1 \
       --name "Your name or organization" \
       --endpoint 203.0.113.7:9944 \
       --p2p /ip4/203.0.113.7/tcp/30333/p2p/12D3KooW... \
       --out /tmp/gentx.json
   ```

   - `--endpoint` is where anchors reach your UDP attestation port.
   - `--p2p` is your public p2p address. If you run sentries, give your
     sentry's address here instead.

3. **Send `gentx.json` to the coordinator** through the channel in the
   testnet announcement. It holds no secrets.

## 3. Start with the published genesis

When the coordinator publishes `genesis.json`, its SHA-256 and the seed
peers, run the installer again:

```sh
curl -sSfL https://raw.githubusercontent.com/paschal-0/Nexora/main/deploy/install.sh \
  | sudo bash -s -- \
      --genesis-url https://…/genesis.json \
      --genesis-sha256 <hex> \
      --peer /ip4/…/tcp/30333/p2p/12D3KooW… \
      --peer /ip4/…/tcp/30333/p2p/12D3KooW…
```

The installer checks the genesis file, writes `/etc/nexora/nexora.env` and
starts the service. Check on the node with:

```sh
nexora status                # height, finalized height, base fee
journalctl -u nexora -f      # logs
```

Before the genesis time, the node waits. After it, the node produces and
votes.

## Joining after genesis

1. Install as in step 1, then start the node with the genesis and peers as
   in step 3. To skip replaying the chain, sync from a snapshot. Take the
   trusted block from a source you trust, such as the explorer or the
   announcement channel:

   ```sh
   … --snapshot-from http://<rpc of a trusted node>:8545 --trusted-block 120000:0x…
   ```

   The node starts at the snapshot block. In the background, it then
   fetches the older blocks from the same node, so transaction lookups
   and address history reach back to genesis. Every block is checked
   against the one above it, down from the trusted block, so the peer
   doesn't need to be trusted. If that node has pruned old blocks, name
   an archive node with `--backfill-from <rpc url>`. To skip this, pass
   `--no-backfill`. Under `--prune-blocks`, the node fetches only what it
   would keep. `nexora_blocks_backfilled_total` counts the blocks fetched.

2. Once the node has caught up, fund your operator account: use the faucet
   for fees, and the coordinator provides stake for incentivized
   participants. Then register from the machine holding the operator key:

   ```sh
   nexora validator register --key operator.key \
       --validator-key validator.key \
       --cluster europe --stake 1000 --rpc http://<your node>:8545
   nexora validator set-endpoint --key operator.key \
       --validator 0xYOUR_VALIDATOR_ID --endpoint 203.0.113.7:9944
   ```

   `register` needs the validator key to produce the proof of possession,
   but only public keys go on chain. If you would rather not copy the
   validator key, run `register` on the validator itself with the operator
   key on a USB stick, then remove it.

You join the active set at the next epoch boundary (5 minutes).

## Sentries (recommended)

A sentry is a keyless node that faces the internet while your validator
talks only to it. This keeps the validator's IP private and absorbs
connection floods.

- On each sentry: `install.sh --sentry --genesis-url … --peer …`
- On the validator: `install.sh --reserved-only --peer <sentry multiaddr> …`

Run sentries in the same region as the validator. Attestation answers come
from the validator's own `--attest-listen`, so its UDP port must stay
reachable by the anchors.

## Day-to-day

| Task | Command |
|---|---|
| Status | `nexora status` |
| Your validator | `nexora validator list` or the explorer |
| Add stake | `nexora validator add-stake --key operator.key --validator 0x… --amount 500` |
| Leave | `nexora validator unbond --key operator.key --validator 0x…` (stake returns after 21 days) |
| Back after jailing | `nexora validator unjail --key operator.key --validator 0x…` |
| Bond an anchor you run (protocol v3) | `nexora anchors bond --key operator.key --anchor-key anchor.key --amount 5000` |
| Propose or remove an anchor (protocol v4) | `nexora anchors propose-add --key operator.key --validator 0x… --public-key 0x… --cluster africa --name lagos-2` / `propose-remove … --anchor 0x…` |
| Vote on anchor proposals | `nexora anchors proposals`, then `nexora anchors vote --key operator.key --validator 0x… --proposal 0x… --yes` |
| Report an anchor that signed two reports for one epoch | `nexora anchors report-equivocation --key any.key --first <tx hash or call hex> --second <…>` |
| Upgrade | rerun `install.sh` (same flags; `--version vX.Y.Z` to pin a release) |
| Stop / start | `sudo systemctl stop nexora` / `start` |

**Protocol upgrades:** most releases can be installed whenever you like.
A release that changes the consensus rules comes with a new `genesis.json`
that schedules the change at a block height. Rerun `install.sh` with the
announced `--version`, `--genesis-url` and `--genesis-sha256` before that
height. The node adopts the schedule when it restarts. `nexora status`
shows the version in force and the next upgrade, and warns when your
release does not implement it. A node that has not been upgraded by the
activation height stops there, logging `upgrade nexora to follow the
chain` every 30 seconds, and misses blocks (downtime) until you upgrade it.
It does not fork off.

**What gets you slashed:**

- **Double signing.** Two votes or two proposals in the same round burn your
  stake. Never run two copies of the same validator key, not even briefly
  during a migration. Stop the old machine and make sure it is stopped
  before starting the new one. The node helps (see below), but it cannot
  catch every mistake.
- **False region claim.** Failing attestation for 3 epochs in a row burns 3%
  and jails you.
- **Downtime.** Missing `max_consecutive_missed_slots` commits in a row (50
  by default) burns 0.1% and jails you for a day. Unjail after the sentence. A
  precommit that arrives after the block was decided still counts: nodes
  add it to the commit until the next block is proposed
  (`nexora_late_precommits_total` counts these). Only a precommit that
  arrives later than the block time is missed.

**Double-sign protection:** before the node signs anything, it writes what
it signs (height, round, step, block) to `sign_state.json` in the data
directory, and it never signs an earlier step or a different block at the
same step. A restart therefore cannot make it contradict itself. A node with
no `sign_state.json` (a new machine, a wiped or restored data directory)
first watches `--double-sign-check-blocks` finalized blocks (default 3) and
signs only after that many blocks pass without your key in them. While your
key keeps showing up, another instance is still running, and the node stays
silent. If a vote it never signed appears under your key after it has
started signing, it stops signing until you restart it. The watch is skipped
when the network is still at genesis, and when your validator holds over a
third of the stake (nothing would finalize without it). Watch
`nexora_signing_paused` (1 while the node holds back) and
`nexora_sign_refusals_total`.

To move a validator: stop the old node and make sure it stays stopped
(disable the service), then copy the key and `sign_state.json` to the new
machine before starting it. Without the file, the new node waits its watch
period first. That is safe, but it costs a few blocks of rewards.

**Remote signer (optional):** the validator key can live in a separate
`nexora signer` process, on a machine that accepts no inbound connections,
instead of on the node. The signer dials the node. Both sides check who the
other is: the node accepts only a signer holding `--signer-key`, and the
signer serves only the node whose p2p peer id it was given. The link is
encrypted (Noise). The double-sign guard and `sign_state.json` move to the
signer.

1. On the node, print its peer id: `nexora peer-id --data-dir <node data dir>`.
2. Start the node without `--validator-key`:
   `nexora --remote-signer 10.0.0.5:26659 --signer-key 0x<validator public key> …`.
   Listen on a private interface or on 127.0.0.1, never on the internet.
   The node waits until a signer connects, and logs what to run.
3. On the signer machine:
   `nexora signer --key validator.key --chain-id <chain id> --node 10.0.0.5:26659 --node-peer-id 12D3KooW… --data-dir /var/lib/nexora-signer`.
   When you move an existing validator to a signer, copy its
   `sign_state.json` into the signer's `--data-dir` first.

If the signer goes away, the node keeps following the chain but signs
nothing. That counts as downtime, as with a stopped validator. When the
signer comes back it reconnects within a second, and signing resumes.
Keep the signer close to the node: attestation answers are signed by the
signer too, and anchors allow about 45 ms in total, so an extra network hop
of more than a few milliseconds can cost you attestations. Refused or
failed signing attempts count in `nexora_sign_refusals_total`, retries
included.

The signer protects the key, not the node: it refuses to sign anything that
would double-sign, and anything for another chain or another producer. It
does not re-execute blocks, so it trusts the node for block contents. A
compromised node can still make you propose an invalid block (for example
one with a bad activity proof), and that can be slashed. Secure the node as
well.

**Peers:** the node finds peers on its own (Kademlia), starting from the
`--peer` addresses, and keeps up to `--max-peers` (default 50) connections
each way. Peers that flood requests or send invalid messages are banned for
10 minutes (`nexora_p2p_peers_banned_total`). Peers you list with `--peer`
are trusted links: never rate-limited or banned. To add flags, edit
`NEXORA_ARGS` in `/etc/nexora/nexora.env` and restart the service.

**Disk and pruning:** by default a node keeps every block (an archive
node). `--prune-blocks N` keeps only the last N blocks (and genesis) and
deletes older ones in the background. Consensus is not affected: the
state, the validators and the tip live outside old blocks. What a pruned
node gives up is serving old blocks. Peers that fall further behind than N
blocks cannot sync from it, and RPC lookups of older blocks, transactions
and address history come back empty. N must be at least 1,000 and at least
twice `--snapshot-interval`, so a node restoring our latest snapshot can
fetch the blocks after it. A reasonable validator setting is
`--prune-blocks 100000` (about 3.5 days of 3-second blocks). Keep explorers,
and at least a few public nodes per region, as archive nodes. The database
stops growing once pruning catches up. Space freed by deleted blocks is
reused for new ones, not returned to the filesystem. `nexora status` and
`nexora_head` (`earliest_block`) show the oldest block still held, and
`nexora_blocks_pruned_total` counts deletions. A node whose peers have all
pruned past its height logs that it cannot sync. Restore it from a snapshot
(`--snapshot-from` with `--trusted-block`) or add an archive node with
`--peer`.

**Memory:** account state stays on disk. The node keeps a fixed slice of
the state tree in memory (about 10 MB, whatever the number of accounts)
plus a database cache of `--db-cache-mb` (default 64 MiB). That is redb's
page cache, or RocksDB's block cache, whose write buffers add more on
top. A bigger cache makes a first restore from a snapshot faster: with a
million accounts, a restore took 55 s at 64 MiB and 41 s at 1 GiB. Syncing
blocks was about the same speed either way.

The node also keeps the state of the last `--state-history` finalized
blocks (default 64, about a minute), so wallets can prove a balance at a
recent height. It holds only what later blocks changed, about 2 KB for
each account a block changes: some 20 MB at 150 changed accounts a block.
These states are lost on
restart and fill again as blocks arrive. `--state-history 0` proves the
tip only.

**Monitoring:** the node serves Prometheus metrics on `127.0.0.1:9615`. The
devnet dashboard and alert rules in `deploy/monitoring/` work for a single
node too.

## Uninstall

```sh
sudo bash install.sh --uninstall
```

This removes the service and the binary. Keys and chain data in
`/etc/nexora` and `/var/lib/nexora` stay until you delete them.
