# Nexora public testnet

This document has two parts:

- the rules of the incentivized testnet, for participants;
- the runbook for launching it, for the coordinator.

Operators should read [OPERATOR.md](OPERATOR.md). How fees and rewards work
is in [ECONOMICS.md](ECONOMICS.md).

**Exit criterion (ROADMAP §P8):** 30 days of public testnet with at least
half of the validators operated by people other than the core team.

---

## Part 1: Incentivized testnet rules

> **Decisions for the coordinator are marked TBD.** Fill them in before
> the announcement. Everything else describes how the chain measures
> participation.

### Who can take part

- Anyone who can run a validator to the [hardware spec](OPERATOR.md#hardware)
  in one of the four clusters.
- **Genesis set:** at least two validators per cluster, and at most two per
  ASN (hosting network) across the whole set.
  - The coordinator picks among applicants to meet these limits.
  - Location diversity inside a cluster counts in an applicant's favour.
- After genesis, anyone can join with `nexora validator register`.
- One operator account per participant. Validators run by the same operator
  are scored together.
- Eligibility, KYC and excluded jurisdictions: **TBD.**

### Timeline

| Phase | Dates | What happens |
|---|---|---|
| Applications | TBD | gentx files submitted |
| Genesis | TBD | chain starts with the selected set |
| Stable run | 30 days | uptime is scored |
| Challenge weeks | TBD, inside the run | upgrades, planned network splits, load tests |
| Wrap-up | TBD | scores published, rewards paid |

### What is scored

Every score below can be checked by anyone from public chain data, the
explorer or RPC. Nobody's word is needed.

| Measure | Source | Weight |
|---|---|---|
| Blocks produced vs. slots won | `blocks_produced`, `slots_missed` in `nexora_getValidators` | TBD |
| Never jailed for downtime | validator status history | TBD |
| Region attestation passed every epoch | `failed_attestations` stays 0 | TBD |
| Upgrade within N hours of a release | node version in metrics or logs | TBD |
| Challenge tasks (sentries, snapshot sync, transaction load) | per task | TBD |
| Bugs reported through [SECURITY.md](../SECURITY.md) | bug bounty | paid separately |

**Disqualification:**

- Slashed for double signing.
- A false region claim: running outside your cluster.
- Sybil operators: one person behind several "independent" participants.
- Attacking the network outside an announced challenge.

### Rewards

- **Pool, allocation formula and payout form (mainnet tokens, cash, grants):
  TBD.**
- Testnet NXR itself has no value and will not convert.

---

## Part 2: Coordinator runbook

### Before applications open

1. **Tag a release** (`git tag v0.8.0 && git push --tags`). The Release
   workflow publishes the Linux binaries and `install.sh`.
2. **Choose the chain id** (e.g. `nexora-testnet-1`) and announce:
   - the chain id;
   - the application deadline;
   - where to send gentx files;
   - links to OPERATOR.md and this document.
3. Fill in every TBD above.

### Assembling genesis

```sh
nexora genesis new --chain-id nexora-testnet-1 --time-ms <launch time, Unix ms>
# Validators: verify and merge every accepted gentx at once (all or nothing).
nexora genesis add-gentx gentx/*.json
# Region anchors: at least 3 per attested cluster, run by you or by trusted
# parties, on machines inside the region.
nexora genesis add-anchor --public-key 0x… --cluster africa --name af-anchor-1
# These are the first anchors. From protocol v4 the validators add and
# remove anchors by vote (`nexora anchors propose-add`, more than ⅔ of the
# stake), so the set can change without a new genesis.
# Optional: set "anchor_min_bond" (base units) in genesis.json's config so
# only bonded anchors' reports count. Anchors start unbonded: each operator
# runs `nexora anchors bond` in the first epoch, and until ⅔ of a cluster's
# anchors have bonded that cluster gives no verdicts (no one is slashed).
# Faucet, operator float, anchor fees and the reserve (see ECONOMICS.md).
nexora genesis add-account --address 0x<faucet> --nxr 50000000
nexora genesis add-account --address 0x<operator> --nxr 10000      # each operator
nexora genesis add-account --address 0x<anchor account> --nxr 1000  # each anchor
nexora genesis add-account --address 0x<reserve> --nxr 10000000
nexora genesis check
```

`nexora genesis check` prints the supply, the validators per cluster and
warnings. Fix every warning before publishing:

- a cluster below `min_validators_per_cluster`;
- one operator running several validators;
- a validator in an attested cluster with no endpoint.

The ASN limit is not visible in a gentx. Check each applicant's IP against
a whois/ASN lookup before accepting it.

Publish `genesis.json` and `sha256sum genesis.json`, together with the seed
peers. Use the `p2p_address` of a few well-connected validators, or your
own bootnodes. Then give operators at least 24 hours before the genesis
time.

### Public services

Run these on a machine of your own, next to a full node whose RPC stays on
127.0.0.1:

```sh
# Full node (not a validator)
nexora --genesis genesis.json --data-dir /var/lib/nexora --peer … --rpc-addr 127.0.0.1:8545

# Faucet: 100 NXR per address and IP per 24 h, at most 500 claims an hour
nexora faucet --key faucet.key --listen 127.0.0.1:8080 --trust-proxy

# Block explorer: forwards only read methods to the node, 20 calls/s per client
nexora explorer --listen 127.0.0.1:8081 --trust-proxy
```

Put a TLS reverse proxy (Caddy, nginx) in front of both. `--trust-proxy`
makes the faucet and the explorer read the client IP from
`X-Forwarded-For`. Use it only behind a proxy that sets that header. The
faucet sends from its own account. Refill that account from the reserve
when it runs low.

**A public RPC endpoint** (for wallets) is a full node with `--rpc-addr
0.0.0.0:8545`. Its built-in limits are on by default: 50 calls per second
per client IP with bursts of 100, where every call in a batch and every
WebSocket message counts. Also 16 open connections per IP and 100 in
total, batches of at most 32, and 1 MiB requests (`--rpc-rate-limit`,
`--rpc-max-connections-per-ip`, `--rpc-max-connections`,
`--rpc-max-batch`). Loopback clients are exempt, which is why the faucet
and the explorer limit their own clients. Behind a reverse proxy every call
comes from the proxy's address, so rate-limit at the proxy and pass
`--rpc-rate-limit 0`.

Wallets need not trust a public endpoint for balances.
`nexora_getAccountProof` returns the account with a proof against the
finalized tip, or against a recent finalized block when given its height
(`--height` on the command line; nodes keep 64 by default). `nexora prove-account <address> --rpc <endpoint>
--voters <hash>` checks it, where the hash is the `validators` line of
`nexora status` on a node you trust (or use `--trusted-rpc <another
node>`). It changes only when the validator set or a stake changes, so
publish it with the genesis file and at each epoch that changes it.

A client that stays online need not look the hash up again.
`nexora light --rpc <endpoint> --voters <hash>` anchors once and keeps the
trusted block in `light-trust.json`. Each later run (or `--follow`) moves
it to the tip and checks every step: exactly for the next block, and
otherwise only if validators holding over a third of the stake it trusted
signed the new block. `nexora prove-account <address> --trust
light-trust.json` then verifies against it. A trust file older than its
trusting period (14 days by default) is refused, because the validators it
names may have unbonded since. Anchor anew from a published hash.

### During the run

- Watch the dashboards in `deploy/monitoring/`. Point Prometheus at the
  validators that agree to expose metrics.
- Announce upgrades with a deadline. Operators rerun `install.sh`.
- **Rule changes are protocol upgrades.** Releases that only fix bugs or
  add features roll out whenever operators like. A release that changes
  what makes a block valid needs an activation height:
  1. Tag the release, with `protocol::CURRENT` raised to the new version.
     `nexora --version` prints it ("0.2.0 (protocol v3)"), and `nexora
     status` shows a running node's as "node implements up to v3".
  2. Pick a height at least a week of blocks ahead (`nexora status` gives
     the current height), and run
     `nexora genesis add-upgrade --genesis genesis.json --version N --height H`.
  3. Publish the new `genesis.json` and its SHA-256 with the release.
     Operators rerun `install.sh --genesis-url … --genesis-sha256 … --version vX.Y.Z`.
     Their node adopts the schedule on restart and refuses a file that
     rewrites an upgrade the chain has already passed.
  4. Track readiness: the `UpgradeRequired` alert lists nodes that would
     stop, and validators that expose metrics report
     `nexora_protocol_version_supported`. Activation needs more than ⅔ of
     the stake upgraded, or the chain halts at the height until it is.
     A node left behind stops at the height (alert `UpgradeMissed`), and
     catches up once upgraded. It never follows the chain under the old
     rules.
- Keep a public incident log: every halt, slash and upgrade, with its cause.
- Count external operators every week against the exit criterion.
