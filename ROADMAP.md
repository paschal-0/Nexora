# Nexora — Roadmap to a Live Cross-Region Network

Supersedes the phase ordering in `implementation_plan.md.resolved`. The protocol
design in that document still stands; what changes here is **sequence**, plus the
parts that only become real once validators run on physical machines in different
continents.

---

## 1. The sequencing change

The original roadmap is: primitives → storage → consensus → networking → API →
integration. That defers the two riskiest things — BFT correctness and real
network conditions — to the last third of the project.

That order fails predictably. In month 15 you finally run 16 nodes across four
continents and discover (a) consensus deadlocks under partition and (b) the 2-second
slot time is not physically achievable between Lagos and Singapore. Both findings
invalidate work already built on top of them.

**Replace it with a walking skeleton:** get a multi-node network producing and
finalizing blocks end-to-end as early as possible, then deepen each layer. Every
expensive assumption gets tested while it is still cheap to change.

Concretely, two phases move much earlier:

- **Consensus testing before consensus deployment.** Build the BFT state machine as
  a pure function and drive it with a deterministic network simulator. A global
  16-node network reproduces a partition bug about once a week. The simulator
  reproduces it a thousand times a minute, from a seed, in CI.
- **Cross-region deployment before feature completeness.** Stand up the real 16-VM
  fleet at week 15, not week 60, running a deliberately incomplete protocol. The
  purpose is to measure latency and operational reality, and to set slot timing
  from data rather than from a guess.

---

## 2. Three decisions to settle before P0

### 2.1 End state: permissionless or consortium?

This is the single biggest branch point.

- **Permissionless** (anyone can bond and validate) requires trustless region
  attestation — Phase 6, the hardest and least proven part of the whole project.
- **Consortium** (a known set of vetted operators per region) lets region membership
  be handled by governance and legal attestation. Phase 6 shrinks from four weeks of
  novel protocol work to a signed operator registry.

You can ship consortium first and add attestation later without rework, provided
the cluster-assignment interface is designed as a pluggable module from the start.
Recommend doing exactly that.

### 2.2 Who operates the VMs, and when that changes

While you operate all 16 machines, Nexora is a **distributed testbed, not a
decentralized network** — geographically distributed, but a single point of control.
That is the correct stage 1. Just don't conflate the two.

- Stage 1 (P4–P7): you run all validators. Devnet.
- Stage 2 (P8): external operators, ≥2 per cluster, recruited per region. Testnet.
- Stage 3: permissionless bonding with attestation and slashing. Mainnet.

Decentralization is a recruiting and documentation problem, not a code problem.
Budget real calendar time for it.

### 2.3 Slot time

See §5. The short answer: **change `slot_duration_ms` from 2000 to 3000 today.**

---

## 3. Phases

### Progress

| Phase | Status |
|---|---|
| P0 | **Done.** Canonical encoding, power-weighted quorum, golden vectors, CI (Linux + Windows). The GNU toolchain turned out to work; MSVC is not required. |
| P1 | **Done.** `nexora --dev` produces blocks, survives a hard kill, serves JSON-RPC. Storage defaults to **redb** (pure Rust); RocksDB remains behind `--features rocksdb-storage` and needs libclang to build (with MinGW GCC 13 or later, also `CXXFLAGS="-include cstdint"`: RocksDB 8.10 relies on headers that no longer include it). It now passes the same storage tests as redb, indexes and per-account state writes included, and a node built with the feature runs on it with `--storage rocksdb`. A data directory keeps the backend it was created with, and the node refuses to open it with the other one. |
| P2 | **Done.** `consensus::machine` (pure Tendermint state machine), `consensus::sim` (seeded simulator, Byzantine harness, continuous invariants). 10,000 seeds with up to ⅓ Byzantine power: zero violations. 1,000 seeds per push, 20,000 nightly. Not yet driving the node; that is P3. |
| P3 | **Core done.** `node::consensus::Driver` runs the P2 machine against the chain and real clock; `node::network` connects validators over libp2p (TCP + Noise + Yamux) as a direct full mesh; block sync with commit certificates; `nexora testnet`. Four local processes finalize ~1 block/s and recover from a hard kill. **Since added (after P8):** gossipsub carries proposals, votes and transactions to every node (validated by the driver before forwarding, bincode-encoded, addressed by hash), with direct one-hop links kept for configured peers; Kademlia discovery (`--max-peers`, `--no-discovery`); connection caps, per-peer request budgets, gossipsub peer scoring, and 10-minute bans for flooding or invalid messages (`tests/network.rs`: a validator hidden behind one full node is followed two hops away without sync, and a peer gossiping garbage is banned after two messages). **Still open:** the 24-hour run on separate VMs. |
| P4 | **Tooling done; awaiting the cloud run.** Prometheus metrics in the node (slot wins and missed slots per cluster, finality lag, block interval, RTT matrix via libp2p ping, peers, mempool). `nexora testnet --hosts` generates a multi-host devnet. `deploy/`: Terraform for 4 regions, systemd unit, `fleet.sh` (setup, build, deploy, rolling upgrade), Prometheus + Loki + Grafana with the devnet dashboard and alert rules. See `deploy/README.md`. **Open:** provision it, run 7 days, retune the slot from measured RTT. |
| P5 | **Done (in code; devnet run pending with P4).** sr25519 VRF (`schnorrkel`) proves every slot; separate hot consensus key and cold operator account. Staking calls as transactions (register with proof of possession, add stake, unbond, unjail); every set change applied at the epoch boundary, unbonding refunded after the period. Evidence in blocks (`evidence_root` in the header): double votes, double proposals, false activity proofs; burned and jailed at once, each offence punished once. Downtime: missing from `max_consecutive_missed_slots` consecutive commits. Rewards go to operators. **Exit, measured:** over 10,000 slots of a real chain the zero-activity cluster won 5.5% (`tests/pora.rs`); an equivocating validator on a live 4-node network is slashed automatically (`tests/node.rs`). |
| P6 | **Done (in code; needs real anchors on the devnet).** Anchors per cluster fixed in genesis; validators answer signed UDP challenges with their consensus key (`--attest-listen`); `nexora anchor` probes every validator claiming its cluster each epoch and publishes a signed report in a transaction. At each epoch boundary a claim holds if ≥⅔ of the cluster's anchors saw it under `region_max_rtt_ms` (45 ms); `attestation_fail_epochs` (3) failures in a row slash 3% and jail for a false region claim. Silent anchors give no verdict, never a slash. ASN diversity cap (⅓ by default) from anchor-reported networks. Testnet generator, `fleet.sh`, systemd unit, Terraform and alerts handle anchors. **Exit, measured:** a validator answering 120 ms away (Virginia–Lagos) is slashed after 3 epochs while an in-region one is untouched (`tests/attestation.rs`). **Since added (protocol v3):** staked anchors. Anchors bond NXR with their key's consent, reports need `anchor_min_bond`, and an anchor proven to have signed two different reports for one epoch loses its whole bond and is retired from the quorum (`nexora anchors bond/unbond/report-equivocation/list`; `tests/attestation.rs`). Chains whose anchors never bonded commit to the same consensus state as before, so their old blocks still replay. **Since added (protocol v4):** the validators govern the anchor set. An eligible validator's operator proposes adding or removing an anchor, and validators vote with their stake. A proposal that more than ⅔ of the eligible stake approves is applied at the next epoch boundary, or it expires after `anchor_vote_period_ms` (a week). A removed anchor's bond unbonds and stays slashable (`nexora anchors propose-add/propose-remove/vote/proposals`; `tests/attestation.rs`). |
| P7 | **Mostly done (in code); the timed exits need the devnet.** State root is an incremental, persistent binary sparse Merkle tree (`crate::smt`) with inclusion and absence proofs. Storage writes only the accounts a block changed, and keeps no past states. Durable stores keep the state on disk: memory holds a fixed-size top of the tree (at most about 10 MB) and the changes since the last commit (`crate::state::disk`). Headers commit to the consensus state (`consensus_root`). Nodes serve verifiable snapshots over RPC, and `--snapshot-from … --trusted-block h:hash` boots a fresh node from one. WebSocket subscriptions for new heads and blocks. Sentry mode: `--sentry` relays and `--reserved-only` shields a validator; testnet generator, `fleet.sh` and Terraform (`sentries = true`) support it. Six fuzz targets over every external decoder, a smoke run in CI and a nightly cargo-fuzz workflow; `cargo audit` was already in CI. **Measured:** a fresh node restored from a peer's snapshot and followed a live 2-validator + 2-sentry testnet within seconds. A shielded validator refuses an outsider over real libp2p (`tests/network.rs`). Validators behind relaying sentries finalize, but without relaying they cannot (`tests/node.rs`). **Since added:** double-sign protection. Every signature is recorded on disk (`sign_state.json`) before it leaves the consensus machine, so a restart cannot contradict an earlier signature. A validator without a sign state watches `--double-sign-check-blocks` blocks for its own key before signing, and stops signing if a vote it never made appears under its key (`tests/node.rs`: a second instance of a running validator follows the chain without signing anything, and takes over once the first is gone). **Measured since:** snapshot sync at scale (`snapshot_sync_at_scale` in `tests/node.rs`, ignored by default). On a 2014 dual-core laptop with 4 GB of RAM, a fresh node joins a chain of 1 million accounts in about 70 s: about 13 s to download, decode and verify the 78 MB snapshot over HTTP, 38 s to restore it into redb, and 17 s to sync 300 blocks of 50 transfers through the driver's sync path. That is well inside the 30-minute exit. Restore grows linearly (about 40 µs per account), and sync ran at about 17 blocks/s whatever the size. A decided block and its commit now land in one durable write instead of two, which took sync at 100k accounts from 16 to 23 blocks/s. **Open:** the 24-hour fuzz run. Accounts no longer live in memory. With a million of them, a running node's memory no longer grows with the state, and it restarts in 0.5 s instead of 8 s. Restores and genesis are streamed too: a node restored from a 1M-account snapshot adds about 150 MB at most while restoring. The database cache is bounded (64 MiB by default, `--db-cache-mb`). Remote signer is done: `nexora signer` holds the validator key and the double-sign guard in its own process and dials a node started with `--remote-signer`, over Noise with both sides authenticated (the signer by the validator key, the node by its peer id). Proposals, votes, headers, VRF proofs and attestation answers are all signed through it. A validator stops signing while its signer is away and resumes when it returns (`tests/node.rs`, and measured live with a 12-second outage). Block pruning is done (`--prune-blocks N` keeps the last N blocks; every store). A lagging node passes over peers that pruned the blocks it needs, and says so when none can serve them (`tests/node.rs`). The RPC surface is complete for wallets and explorers. Transaction lookup with receipts came in P8. Since then: each included transaction reports its fee (burned and tip), a pending-transaction subscription and list, `next_nonce` on accounts (counting transactions in flight), per-address history with paging (every store, RocksDB included; a snapshot-restored node backfills the blocks below the snapshot from a peer's RPC, each verified against the block above it, so its history reaches genesis), and `nexora_feeHistory` / `nexora_suggestFee`. The CLI, faucet and explorer use them. |
| P8 | **Code and material done; the testnet itself is a people task.** Headers carry an EIP-1559 `base_fee` and `gas_used`; the fee moves by at most ⅛ per block toward half-full blocks, base fees are burned and tips go to the producer. The block reward halves every `halving_interval_blocks` (4 years), so issuance is capped at 840.96 M NXR, and each reward is split 70% producer, 20% cluster peers, 10% burned (`docs/ECONOMICS.md`). Transaction index and `nexora_getTransaction`, with pending lookup. Genesis tooling: `nexora validator gentx` (signed applications with proof of possession) and `nexora genesis new/add-gentx/add-account/add-anchor/check`, which warns about thin clusters and multi-validator operators. `nexora faucet` (per-address and per-IP cooldown, hourly cap) and `nexora explorer` (single page; forwards only read RPC methods). `deploy/install.sh` one-command installer; tagged releases build Linux x86-64 and ARM64 binaries. `docs/OPERATOR.md` (with the hardware spec), `docs/TESTNET.md` (incentive rules, coordinator runbook) and `SECURITY.md` (bug bounty; amounts TBD). **Open, and not code:** recruit ≥2 external validators per cluster (≤2 per ASN), set the incentive pool and bounty amounts, and run 30 days with ≥50% external operators. **Since added:** coordinated protocol upgrades (`crate::protocol`). The genesis file's `config.upgrades` schedules versions by activation height. Headers carry the version in force, and changed rules check it, so old blocks replay under their own rules (the commit-inclusion reward is v2). `nexora genesis add-upgrade` writes the schedule. A node restarted with the new file adopts it, and refuses one that rewrites an upgrade it has passed. A release that does not implement a scheduled version stops at its height instead of forking, and catches up once upgraded (`tests/node.rs`). Reported by `nexora status`, `nexora --version`, the RPC head, metrics and two alerts. Fixed along the way: the activity scorer no longer stores the chain config, so adding a config field no longer makes databases and snapshots unreadable, and a store that fails to decode is reported as an error rather than treated as empty and bootstrapped over. Mempool admission is hardened for open gossip: at most 64 nonces ahead of the account, a sender's pending transactions must fit its balance together, replacements pay 10% more, and a full pool drops transactions that cannot execute before ones that can (a sender's last transaction only, so no gaps open). Transactions that never execute, and so never pay, can no longer crowd out paying ones. Public endpoints are limited: the RPC server caps open connections in total and per client IP, rate-limits calls per IP (every batch entry and WebSocket message counts), and bounds batches and request size. Loopback is exempt, so the explorer limits its own clients too (`--trust-proxy` behind a reverse proxy). Verifiable account reads (`crate::light`): `nexora_getAccountProof` returns the finalized tip's header, its commit, the voters' keys and stakes, and the account's state-tree path. A client checks it against a validator commitment it trusts (`voters_commitment` in `nexora_head`, `nexora prove-account`), so a node cannot misreport a balance without forging signatures from more than two thirds of the stake. Recent heights can be proven too: a node keeps the last `--state-history` finalized states (64 by default) as views of the store, which hold only what later blocks overwrote, and `nexora_getAccountProof` / `nexora prove-account --height` take a height (`src/chain.rs`, `tests/node.rs`). Older states are not kept, and the kept ones do not survive a restart. A light client now follows validator-set changes too. `nexora_getLightBlock` serves the finalized tip with the full set that voted on it, which the header's `consensus_root` commits to. `nexora light` keeps a trusted block in a file and moves it forward: to the next block exactly, since each header commits to the set that votes next. Further ahead, validators holding more than ⅓ of the trusted stake must have signed. A trusting period (14 days, below the 21-day unbonding) bounds that assumption. `nexora prove-account --trust` checks reads against the followed state. Tested across a jailing that changes the set, against an impostor chain with the same id, and over RPC; the decoder is a seventh fuzz target. |

Two places where the implementation deliberately goes beyond the paper, both
found by the simulator and explained in `consensus/machine.rs`: votes are
tallied per value (an equivocator counts toward each block it voted for), and
a node adopts the *valid value* from a proof of lock of any earlier round, not
just the current one. Without them, single locked honest nodes stalled the
chain in about 1 seed in 100.

### P0 — Foundations & determinism · 2 weeks

Everything here is cheap now and catastrophic to retrofit after launch.

- **Fix the build.** Neither toolchain currently links. Install VS Build Tools with
  the "Desktop development with C++" workload and `rustup default stable-msvc`.
  (The GNU toolchain fails for a different reason — no MinGW `dlltool.exe` — and
  MSVC is better supported for RocksDB anyway.)
- **CI from day one.** GitHub Actions on Linux + Windows: `cargo test`,
  `cargo clippy -D warnings`, `cargo fmt --check`, `cargo deny check`.
- **Purge `f64` from consensus.** `ClusterScore::compute_raw_score` and
  `SlashReason::penalty_fraction` are floating point. Floating point is not
  guaranteed bit-identical across platforms and compiler versions — two honest nodes
  can compute different scores and fork the chain. Rewrite in integer basis points.
- **Remove `StdRng` from the selection path.** `rand` explicitly does not guarantee
  value-stability of `StdRng` across versions; a dependency bump would silently split
  the network. Don't swap in another RNG — derive selection directly from the seed
  hash: interpret the first 16 bytes as a big-endian `u128` and take
  `target = seed % total_weight`. Zero dependency on any RNG's internals.
- **Canonical encoding.** Define one `Encode` trait for all consensus-visible types.
  Length-prefix every variable-length field. Ban `bincode` from consensus paths — its
  output is configuration-dependent. Add a domain-separation tag per message type so
  a transaction hash can never collide with a vote hash.
- **Add `chain_id` to every signed payload.** A transaction signed on testnet
  currently replays verbatim on mainnet.
- **Fix quorum accounting.** `CommitInfo::has_quorum` counts signatures rather than
  voting power and does not deduplicate validators — the existing test passes quorum
  using the same address twice.
- **Lock it down.** Property tests for encode/decode round-trips, plus a committed
  `test_vectors.json` of known-good hashes that must never change.

**Exit:** CI green on two platforms; golden test vectors committed and enforced.

---

### P1 — Node runtime & storage · 3 weeks

Today every module works in isolation and nothing calls anything else. This phase
makes it a program.

- `Blockchain` struct: genesis loading, block import, head tracking, linear chain.
- RocksDB store: blocks by height and by hash, headers, receipts, state, metadata.
  One atomic write batch per block.
- Block producer loop on tokio: slot ticker → drain mempool → execute → seal → import.
- `genesis.json`: chain id, initial validator set with clusters and stake, prefunded
  accounts, chain parameters.
- Minimal read-only RPC via `jsonrpsee`: `chain_head`, `get_block`, `get_balance`,
  `get_validators`, `submit_tx`. You need this to debug everything that follows.
- Fee and reward accounting. Fees currently vanish — nothing is credited to anyone
  and no block reward exists. Implement the 70/20/10 producer / cluster-peer / burn
  split so balances actually move.

**Exit:** `nexora --dev` produces blocks on a timer, survives restart with the chain
intact, and RPC reports a growing height.

---

### P2 — Consensus as a testable state machine · 5 weeks

The highest-value phase in the project. Do not skip the harness to save time; it
pays for itself several times over in P3–P8.

- **Pure state machine.** `fn step(state: &mut ConsensusState, event: Event) -> Vec<Action>`
  with no I/O, no sockets, and no clock. Events: `Propose`, `Prevote`, `Precommit`,
  `Timeout`, `NewHeight`. Actions: `Broadcast`, `SetTimer`, `Commit`.
- **Deterministic simulator.** N in-process nodes, a virtual clock, and a network
  model that drops, delays, duplicates, reorders, and partitions. Seeded — any
  failure reproduces exactly from its seed.
- **Byzantine harness.** Equivocating nodes, silent nodes, late nodes, nodes voting
  for invalid blocks.
- **Invariants checked continuously.** Safety: no two nodes ever commit different
  blocks at the same height. Liveness: with >⅔ honest voting power and eventual
  synchrony, height strictly increases.
- Thousands of seeds nightly in CI.

**Exit:** 10,000 randomized seeds with up to ⅓ Byzantine voting power, zero safety
violations, and liveness restored after every healed partition.

---

### P3 — Networking & multi-node · 4 weeks

- libp2p: Noise, Yamux, identify, Kademlia discovery.
- **Two separate channels, deliberately.** Gossipsub for transactions and block
  bodies; **direct full-mesh connections for consensus votes.** At ≤100 validators a
  full mesh is trivially small and cuts vote delivery from roughly two gossip-mesh
  hops to one. At a 300ms worst-case RTT that difference decides whether a 3-second
  slot works. This is what Tendermint does, and it matters here more than it does
  for most chains.
- Block sync: header-first, then bodies. Catch-up on restart.
- Wire the P2 state machine to the real network and real clock. **The state machine
  code itself does not change** — that is the point of building it pure.
- Peer scoring, rate limits, message size caps.

**Exit:** 4 nodes local, then 4 on separate cloud VMs, finalizing continuously for
24 hours. Kill a node; it rejoins and syncs unattended.

---

### P4 — First cross-region devnet · 3 weeks

Moved forward roughly 40 weeks from the original plan. The goal is to learn the
truth about latency and operations while both are still cheap to act on.

- Terraform: 16 validator VMs across 4 regions, 4 per region.
- Ansible or systemd + a deploy script. One command to roll a new binary fleet-wide.
- Prometheus + Grafana + Loki. Dashboards for height, finality lag, missed slots,
  mempool depth, peer count, the full inter-node RTT matrix, and — most importantly —
  **slot wins per cluster**. That last panel is the live proof of the entire PoRA
  thesis, including whether the 5% floor actually holds.
- Continuous RTT measurement between all 16 nodes.
- Retune `slot_duration_ms` and `finality_timeout_ms` from measured data.

**Exit:** 16 nodes on 4 continents finalizing for 7 unbroken days, with per-cluster
slot share visible on a dashboard.

---

### P5 — Making PoRA real · 6 weeks

Everything PoRA-specific in the codebase today is either a placeholder or a
simulation. This is where the consensus mechanism becomes the one described in the
spec.

- **Real VRF.** Adopt `schnorrkel` (sr25519 VRF, as used by Polkadot/BABE) rather
  than hand-rolling. Separate the consensus key from the account key. Add
  `vrf_output` and `vrf_proof` to the block header — the spec calls for this and the
  current `BlockHeader` has no such field, so nothing today lets a node verify that a
  producer was actually entitled to its slot.
- **Randomness beacon.** Accumulate VRF outputs across epoch N, hash them, and use
  the result at epoch **N+2**. The two-epoch delay prevents the last producer of an
  epoch from biasing the next one by choosing whether to publish.
- **Activity scoring from chain data.** Recompute scores from finalized blocks rather
  than from a passed-in transaction slice.
  - `UniqueSigners` must enforce the minimum bond. Today it counts any distinct
    sender, which means the Sybil resistance the spec is built on does not exist.
  - `CrossClusterTx` is currently a stub that counts any transfer with a recipient —
    15% of the score weight doing nothing. Implement it properly by resolving the
    recipient's cluster, which requires a cluster field on accounts or a registry.
- **Score agreement.** Every node recomputes independently; a producer whose
  `ActivityProof` disagrees has its block rejected and evidence recorded.
- **Validator lifecycle.** Register / bond / unbond / jail / unjail as real state
  transitions, with validator set changes applied at epoch boundaries. Today only the
  enum exists; nothing transitions.
- **Slashing.** Double-sign evidence collection, verification, stake burn, jailing.
  Downtime tracking against the missed-slot threshold.

**Exit:** over 10,000 slots on devnet, a zero-activity cluster wins ≈5% of slots
(the floor holds), and a deliberately equivocating validator is slashed
automatically.

**As built** (see Progress for status):

- The VRF key is derived from the validator's consensus seed, so a node keeps a
  single hot secret; only the VRF public key is registered. Proofs are
  deterministic (nonce bound to the key and input), so blocks are reproducible.
- `ValidatorId` stays the consensus key's address. The **operator** (an ordinary
  account) owns the stake, receives rewards and alone may unbond or unjail.
  Staking calls are transactions to a reserved address; stake leaves the
  operator's balance and is held by the validator set. Staking transactions
  earn no activity score.
- Downtime counts commits, not skipped slots: a validator whose precommit is
  missing from N consecutive commits is slashed. Counting skipped leader slots
  instead would slash everyone after a network-wide stall, and brick a
  one-validator dev chain after a restart. Skipped leader slots are still
  recorded (`slots_missed`) as a statistic.
- A proposer chooses which precommits its block's commit carries. Two
  measures keep that honest (added after P8). Nodes add precommits that
  arrive after the decision to the commit until the next block is proposed.
  Without that, consensus kept only the first quorum, and the slowest voter
  (typically the most distant region) was left out of every commit and
  slashed for downtime. And `commit_inclusion_bps` of the reward is paid in
  proportion to the stake the commit includes, so leaving a voter out costs
  the proposer. It still takes N proposers in a row to slash an honest
  validator, each paying for it.
- A false activity proof was provable only within the epoch it lies about,
  since scores for older epochs were not kept. A proof signed in an epoch's
  last slots could escape. **Since protocol v5** the scorer keeps the root
  of the previous epoch's scores, which the consensus state commits to, so
  evidence stays valid through the following epoch (and within
  `max_evidence_age_blocks`).

---

### P6 — Region attestation · 4 weeks

See §4. Skip or shrink this if §2.1 resolves to consortium.

**Exit:** a validator running in `us-east-1` cannot successfully claim the Africa
cluster, and a false claim is slashable.

**As built:** `crate::attestation` (on-chain rules), `node::attest` (UDP
challenge and probe), `node::anchor` (the service). Decisions beyond §4:

- Reports travel as staking calls (`Attest`), relayable by anyone; they must
  land in the epoch they describe, so every producer includes staking calls
  whatever their cluster tag.
- A cluster without anchors is unattested. An epoch where fewer than ⅔ of a
  cluster's anchors reported gives no verdict at all: a dead anchor fleet must
  never slash the validators it was meant to check.
- A validator with no endpoint, or that does not answer, fails: it cannot show
  where it is.
- Validators capped by the ASN rule sit out (not slashed); the highest-stake
  ones in each network stay. The cap only sees ASNs the anchors resolve
  (`--asn-map`); unknown networks are not capped.
- Anchors are trusted to report honestly (they carry no proofs of the
  answers).
- **Since added (protocol v3): staked anchors.** An anchor's operator bonds
  NXR for it (`nexora anchors bond`, with the anchor key's consent so no one
  can squat it), and from v3 reports count only from anchors with at least
  `anchor_min_bond` bonded. Unbonding takes the validator unbonding period
  and stays slashable throughout. What is provable on chain is
  equivocation: two different reports signed by one anchor for one epoch.
  Anyone can submit the pair (`nexora anchors report-equivocation`), and the
  anchor's whole bond, unbonding part included, is burned. The anchor is
  then retired and leaves its cluster's ⅔ quorum. A false RTT in a single
  report is still not provable (§4): that is what the bond and, later,
  governance rotation are for.
- **Since added (protocol v4): anchor governance.** Genesis fixes only the
  first anchors. Afterwards the validators add and remove them by
  stake-weighted vote, under the same supermajority that finalizes
  blocks: more than ⅔ of the eligible stake. Votes are tallied at each
  epoch boundary on the stake as it then stands, and a validator's latest
  vote counts. At most 16 proposals are open at once. A key retired for
  equivocation cannot be proposed again.

---

### P7 — Production hardening · 5 weeks

- **Replace the state root.** `WorldState::state_root()` re-hashes every account on
  every block — O(n) per block, which dies somewhere around 100k accounts. Use an
  incremental **binary sparse Merkle tree**: far simpler to implement correctly than
  a Merkle Patricia Trie and it gives the same inclusion proofs. Defer the MPT
  indefinitely; you likely never need it.
- State pruning, snapshots, and snapshot-based fast sync.
- Full RPC surface plus WebSocket subscriptions for new blocks and transactions.
- **Sentry architecture.** Validators get no public IP and peer only with sentry
  nodes. Standard practice for exactly the DDoS reason it sounds like.
- Key management: consensus key hot on the box, owner/account key cold and offline.
  Optional remote signer.
- Fuzzing on every decoder; `cargo audit` in CI.

**Exit:** fresh node syncs from snapshot in under 30 minutes; validators are
unreachable from the public internet; fuzzers run 24 hours clean.

**As built:**

- **State tree.** `crate::smt` is a compact binary SMT. A subtree holding
  one leaf is hashed as that leaf, so the root depends only on the contents.
  Nodes are shared `Arc`s copied on write: cloning a state is O(1) and an
  update rehashes one path. `WorldState::diff` visits only the paths that
  differ, and redb writes exactly that diff to its `accounts` table. Decoding
  a snapshot builds the tree in one pass (about two hashes per account).
  Debug build: 100k accounts decode and rebuild in ~4 s; 1,000 updates plus
  root plus diff take ~0.1 s (`state::tests::scale`, ignored by default).
- **Snapshots.** `BlockHeader::consensus_root` (header v3) hashes the
  validator set, the scorer (minus its local config), the beacon, the total
  burned, and the set that votes on the block. So block `h`'s header alone
  vouches for everything a node needs to continue from `h`, and the next
  block's commit verifies against the restored voters. The trust root is
  weak subjectivity: the operator supplies the hash of the snapshot block. A
  restored node stores genesis and block `h`, nothing between. Nodes keep
  their last two snapshots in memory and take a new one every
  `--snapshot-interval` committed blocks; encoding runs off the chain lock.
- **Sync at scale.** Measured by `snapshot_sync_at_scale` (`tests/node.rs`;
  sized by `NEXORA_SYNC_ACCOUNTS`, `NEXORA_SYNC_BLOCKS` and `NEXORA_SYNC_TXS`).
  It serves a real snapshot over HTTP, restores it into redb, restarts on
  it, and syncs the blocks made since. Optimized build, i5-4300U, 4 GB:

  | Accounts | Snapshot | Download + verify | Restore | Restart | Sync (blocks/s) | Joined |
  |---:|---:|---:|---:|---:|---:|---:|
  | 100k | 7.8 MB | 1.4 s | 5.2 s | 0.9 s | 16 | 68 s (1,000 blocks) |
  | 500k | 39 MB | 5.9 s | 19.8 s | 4.0 s | 18 | 43 s (300 blocks) |
  | 1M | 78 MB | 12.9 s | 38.0 s | 7.8 s | 17 | 68 s (300 blocks) |

  The table was measured with two durable commits per block, one in
  `apply_block` and one in `record_commit`. A decided block and its commit
  now land in one write (`Blockchain::apply_committed_block`, used by live
  consensus and sync alike). That took empty blocks from 36 to 62 blocks/s
  (about 28 ms to 16 ms fixed cost per block), and the 100k run from 16 to
  23 blocks/s, joining in 48 s instead of 68 s. A transfer adds about
  0.6 ms.

  Since then the state stays on disk (`crate::state::disk`). Memory
  holds only the top 16 levels of the tree, one node per bucket of
  accounts, plus the changes since the last commit. A changed bucket is
  rebuilt from disk: a handful of accounts at a million, about 1,500 at
  a hundred million. Roots and proofs match the in-memory tree exactly.
  A view taken before a commit (a snapshot being encoded) keeps reading
  its own state: each commit records what it overwrites while older
  views live. Measured on the same laptop with 1M accounts:

  | Phase | Process memory (private) |
  |---|---:|
  | building the 1M-account genesis in memory | 814 MB, then 386 MB once on disk |
  | restoring the snapshot (decoded whole) | 1.5 GB peak |
  | syncing 300 blocks, two 1M-account chains in one process | under 400 MB |
  | after sync | 216 MB |

  Before, each chain alone held about 0.5 GB of accounts. Reading
  accounts from disk costs sync some speed: 19 blocks/s instead of 23
  at 100k accounts, 12 to 16 instead of 17 at 1M. A node joins a 1M
  chain in 73 s (68 s before) and restarts in 0.5 s instead of 7.8 s.
  Stores from before keyed accounts by address; opening one moves them
  over.

  Restores and genesis then stopped building the state in memory too.
  A snapshot's accounts come in address order: `SnapshotStream` reads
  them one at a time (the block first, checked against the trusted hash
  before any account), and `Blockchain::restore_encoded` writes them to
  the store in batches of 50,000. Only a 64-byte leaf hash per account is
  kept, to check the root before the chain is initialized. A bad snapshot
  is wiped and leaves the store uninitialized. The genesis root is
  computed the same way, and bootstrap imports the genesis accounts in
  batches. With 1M accounts, in the same test process:

  | Phase | Before | Now |
  |---|---:|---:|
  | genesis, peak | 814 MB | 598 MB |
  | restore, peak (on top of the source chain and the served snapshot) | 1.5 GB | 754 MB, of which the restore adds about 145 MB |
  | download | 12.4 s (with decoding) | 5.0 s |
  | decode, verify, restore | 41.5 s | 37.0 s |
  | joined | 73 s | 60 s |

  The download is still held in memory whole (78 MB for 1M accounts).

  Then the database cache got a bound. redb's page cache (its read cache
  and write buffer together) defaulted to 1 GiB per database; stores now
  open with 64 MiB (`storage::DEFAULT_CACHE_BYTES`), set with
  `--db-cache-mb`, which on RocksDB sizes one block cache shared by every
  column family (its memtables come on top). With the fixed ~10 MB of
  world state, that bounds a node's storage memory. With 1M accounts, in
  the same test process:

  | | 1 GiB cache | 64 MiB cache |
  |---|---:|---:|
  | process peak | 753 MB | 433 MB |
  | sync | 14 blocks/s | 15 blocks/s |
  | building the 1M genesis | 37 s | 74 s |
  | restore | 41 s | 55 s |
  | joined | 68 s | 79 s |

  Sync is unchanged; bulk writes (genesis, a restore) take longer with
  less buffer, and a larger `--db-cache-mb` buys them back. At 100k
  accounts the database fits either cache and nothing changes.
- **Pruning.** There is no historical state to prune: only current accounts
  are stored. Block history is still kept in full.
- **History backfill.** A node restored from a snapshot holds genesis and
  the blocks from the snapshot on. In the background it then fetches the
  rest from a peer's RPC (`nexora_getRawBlocks`: blocks with their
  receipts, 64 at a time, newest first). This uses `--backfill-from`,
  which defaults to `--snapshot-from`. `Blockchain::backfill` takes a
  batch only if each block hashes to the parent hash of the block above
  it, so trust runs down from the trusted snapshot block. Bodies are
  checked against the transaction and evidence roots, and receipts
  against the receipts root. The batch is stored in one write, with its
  transactions indexed, so lookups and address history reach genesis.
  The receipts root does not cover a receipt's error text, so that text
  is dropped. A peer that has pruned the blocks ends the backfill with a
  warning naming the first missing height. Under `--prune-blocks` the
  node fetches only what it would keep. Tested end to end over RPC
  (`tests/node.rs`).
- **Sentries.** Relaying is opt-in (`DriverConfig::relay`). In the
  validator full mesh it would multiply every vote by the number of peers.
  Sentries forward each authentic proposal, vote, proof of lock and new
  transaction for the height in progress once. Validators' attestation port
  stays reachable by the anchors: they must measure the validator itself, not
  its sentry.
- **Fuzzing.** `nexora::fuzzing` has one entry point per external decoder:
  p2p messages, blocks (through full validation), snapshots, staking calls,
  attestation packets and RPC transactions. `fuzz/` holds the cargo-fuzz
  targets; `tests/fuzz_smoke.rs` runs seeds plus thousands of mutations on
  every build.

---

### P8 — Economics & public testnet · 6 weeks

- EIP-1559-style base fee with burn; finalize the reward split and halving schedule.
- Genesis distribution and a faucet.
- Operator documentation, one-command installer, published hardware spec.
- **Recruit external validators**, at least two per cluster, with no more than two
  per ASN. This is the step that turns a testbed into a network.
- Public block explorer.
- Incentivized testnet and bug bounty.

**Exit:** 30 days of public testnet with at least half of validators operated by
people other than you.

---

### Before mainnet

External security audit — budget **$60k–150k and 6–10 weeks**, plus remediation
time. For a chain holding real value with a novel consensus mechanism, this is not
optional. Novel consensus is precisely what auditors are most useful for and what
has no prior art to inherit safety from.

---

## 4. Region attestation

### The threat

The Africa cluster has a guaranteed 5% slot floor and, initially, the fewest
validators. That makes per-validator revenue there the highest on the network — a
direct financial incentive to claim Africa while running in Virginia.

If region claims are unverified, **PoRA degenerates into ordinary proof-of-stake
with extra steps**: every rational validator claims whichever cluster is emptiest,
all clusters converge to equal population, and the geographic property the entire
protocol exists to provide disappears. Cluster assignment is currently self-declared
(`ValidatorInfo::cluster_id`, set at construction, never checked), so this is the
live state of the design.

### The physics that makes it solvable

Light in fiber travels ≈200,000 km/s, so 1ms of round-trip time corresponds to
roughly 100km of path, and real routes run 1.5–2× the great-circle distance.

The asymmetry that matters: **you can always add delay; you can never remove it.**
A low RTT is therefore an unforgeable proof of proximity, while a high RTT proves
nothing at all.

That yields one design rule, and everything else follows from it:

> Attest a region by proving **closeness to that region's own anchors**.
> Never by proving distance from another region's.

### Mechanism

1. **Five or more anchor nodes per cluster**, in distinct facilities and distinct
   ASNs — for Africa, something like Lagos, Accra, Nairobi, Johannesburg, Cape Town.
2. Each epoch, anchors send signed nonce challenges to every validator claiming their
   region. The validator signs the nonce **with its consensus key** and returns it.
   Anchors record RTT across many samples.
3. Anchors publish signed observations on-chain:
   `(validator_id, epoch, median_rtt, sample_count)`.
4. A region claim holds only if **≥⅔ of that cluster's anchors** report a median RTT
   below the regional threshold — e.g. ≤30ms for West Africa, ≤45ms Africa-wide.
5. Failing for K consecutive epochs moves the validator out of the cluster and
   triggers slashing.

A VM in Virginia cannot pass. Virginia↔Lagos is ~8,900km great-circle; the physics
floor alone is ~89ms RTT and real routes measure 110–140ms. No amount of software
turns that into 30ms.

### The honest limitation

This proves that *a machine holding the validator's consensus key is in-region*. It
does not prove the block-production compute is there — someone could run a thin
signing relay in Lagos with the real node elsewhere.

Two things blunt that, and both should be stated in the spec rather than papered
over. The relay must hold the consensus key, so the key genuinely is in-region,
which is most of what the property was for. And a relay in Lagos costs about the
same as simply running the node in Lagos, so the attack buys almost nothing.

Do not oversell this guarantee in protocol documentation. Overstating it is how
novel consensus mechanisms lose credibility.

### Two things to add alongside it

- **ASN diversity cap.** No more than ~⅓ of a cluster's validators may share an ASN.
  Otherwise "the Africa cluster" is sixteen VMs in `af-south-1` — geographically in
  Africa, and a single point of failure and control.
- **A decentralization path for anchors.** Anchors are the trust root of the whole
  mechanism, so treat them like one: foundation-operated at first, then staked and
  slashable, then rotated by governance. *(Staked and slashable for equivocation:
  done, protocol v3. Rotation by validator vote: done, protocol v4.)*

---

## 5. Latency budget and slot time

This is the finding that should change a config value today.

Approximate real-world RTTs between candidate regions:

| Pair | RTT |
|---|---|
| Frankfurt ↔ Virginia | ~90ms |
| Frankfurt ↔ Lagos | ~95ms |
| Frankfurt ↔ Singapore | ~170ms |
| Virginia ↔ Singapore | ~230ms |
| Lagos ↔ Singapore | ~270ms |
| Cape Town ↔ Singapore | ~290ms |
| São Paulo ↔ Cape Town | ~340ms |
| São Paulo ↔ Singapore | ~350ms |

A Tendermint-style commit needs three sequential message delays — propose →
prevote → precommit. At a 300ms worst-case pair that is ~900ms of pure propagation
before any block validation, processing, or retransmission. Route consensus votes
over a gossip mesh instead of direct links and you roughly double it.

**The planned 2-second slot is not safe for a genuinely global validator set.**

- Start at **3s slots / 9s finality timeout**; tune down using P4 measurements.
- Use direct validator-to-validator links for votes (P3).
- Including São Paulo pushes the worst pair to ~350ms — budget 4s if you do.
  Capping at Lagos / Frankfurt / Singapore / Virginia keeps 3s comfortable.
- For calibration: Cosmos chains with globally distributed validator sets typically
  run 5–6 second blocks for exactly this reason. 3s is already ambitious.

---

## 6. The regional fleet

**Minimum viable:** `min_validators_per_cluster = 4` × 4 clusters = **16 validator
VMs**, plus 5 anchors × 4 regions = 20 small anchor VMs. Sentries (2 per validator)
arrive in P7.

Prefer genuine regional presence over "the nearest hyperscaler region":

| Cluster | Primary | Secondary | Note |
|---|---|---|---|
| Africa | AWS `af-south-1` (Cape Town) | Local providers in Lagos / Nairobi | `af-south-1` alone is one region and one ASN — mix in local capacity or the cluster isn't meaningfully distributed |
| Europe | AWS `eu-central-1` (Frankfurt) | Hetzner Falkenstein, OVH Gravelines | Cheapest region; good place for anchors |
| Asia | AWS `ap-southeast-1` (Singapore) | `ap-northeast-1` (Tokyo) | |
| Americas | AWS `us-east-1` (Virginia) | `sa-east-1` (São Paulo) | São Paulo adds ~100ms to the worst pair — see §5 |

**Sizing to start:** 4 vCPU / 8 GB / 200 GB NVMe per validator; 2 vCPU / 4 GB per
anchor.

**Rough monthly cost:** validators $50–90 each (`af-south-1` runs noticeably higher
than `us-east-1`), anchors $10–20 each — roughly **$1,100–1,700/month** for the full
fleet before egress. Using Hetzner or OVH for Europe and local African providers
instead of all-AWS cuts this substantially.

---

## 7. Timeline

| Phase | Scope | Duration |
|---|---|---|
| P0 | Foundations & determinism | 2 wks |
| P1 | Node runtime & storage | 3 wks |
| P2 | Consensus state machine & simulator | 5 wks |
| P3 | Networking & multi-node | 4 wks |
| P4 | First cross-region devnet | 3 wks |
| P5 | Making PoRA real | 6 wks |
| P6 | Region attestation | 4 wks |
| P7 | Production hardening | 5 wks |
| P8 | Economics & public testnet | 6 wks |
| | **Total to public testnet** | **38 wks ≈ 9 months** |
| — | External audit + remediation | +6–10 wks |

That figure assumes **one developer, full-time**. With 2–3 developers, expect 5–6
months: P2 (simulator), P4 (infrastructure), and P7 (storage) parallelize well,
while P0 and P5 are mostly serial.

Part-time, the honest estimate is 18 months or more, and the risk shifts from
technical to motivational — nine months of solo protocol work without a running
network to show is where projects die.

---

## 8. Start here, this week

P0–P2, P5 and P6 are done; the P3 core and the P4 tooling are built (see §3, Progress).
The next step is **the first cross-region run**: it needs an AWS account and
a budget, so it is an operator task rather than a coding one.

1. Follow `deploy/README.md` with **one validator per cluster** first:
   provision, generate, set up, deploy, monitor. Fix whatever the real network
   shows.
2. Scale to four per cluster (16 VMs) and start the 7-day soak.
3. From the RTT matrix and finality-lag panels, decide whether 3 s slots hold
   or can come down (§5), and re-genesis if they change.

In parallel, the code side of P3 that remains (Kademlia discovery, gossipsub
for transactions and non-validator peers, peer scoring and rate limits), and
getting real anchors (outside AWS, one facility and network per anchor) for
the devnet. P5 and P6 are in code: the cloud run should also exercise
staking (`nexora validator register|unbond|list`) and watch the
`state="jailed"` validators panel.
