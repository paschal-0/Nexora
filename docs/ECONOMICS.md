# Nexora economics

How NXR is created, spent and destroyed. The code is `src/economics.rs`
and `Blockchain::execute` in `src/chain.rs`. The parameters live in the
genesis file's `config` section and cannot change after launch without a
coordinated upgrade.

## Units

1 NXR = 10⁹ base units. Balances, stakes and RPC amounts are base units.
The CLI takes NXR (`--amount 1.5`).

## Fees: base fee and burn

Every block header carries a **base fee** per gas. Nexora's version of
EIP-1559 works like this:

- A transfer uses 21,000 gas. The **gas target** of a block is half its
  capacity: `max_txs_per_block × 21,000 / 2` (10.5 M gas with the defaults).
- After each block the base fee moves toward demand, by at most ⅛:
  `next = base × (1 + (gas_used − target) / target / 8)`. A block above
  target raises it by at least 1. A block below target lowers it, but never
  under `min_base_fee`.
- A transaction's `gas_price` is its **fee cap**. It is only included when
  `gas_price ≥ base_fee`. A block holding a transaction priced under its
  base fee is invalid. Underpriced transactions wait in the mempool until
  the fee falls. The mempool refuses anything under `min_base_fee`.
- **Mempool admission.** A transaction may be at most 63 nonces ahead of
  its sender's account nonce. Everything a sender has pending must fit its
  balance (value plus maximum fee, summed). To replace a pending
  transaction, send the same nonce with a gas price at least 10% higher.
  When the pool is full, transactions that cannot execute yet (a nonce
  missing before them) are dropped first and never push out ones that can.
  Otherwise a new transaction must pay more per gas than the cheapest
  pending one. Eviction removes a sender's last transaction, never one in
  the middle of its sequence.
- For every included transaction:
  - `gas_used × base_fee` is **burned**.
  - `gas_used × (gas_price − base_fee)` is the **tip**, paid to the block
    producer's operator.

The next block's base fee is the `base_fee` field of `nexora_head`.
`nexora_suggestFee` turns it into a price to offer: the base fee, plus one
step of headroom (⅛, the most it can rise in a block), plus a tip. The tip
is 0 unless recent blocks were busy (over the gas target). Then it is what
the cheapest transactions in those blocks paid beyond that headroom. All of
`gas_price − base_fee` goes to the producer, so the headroom is not refunded:
it is kept to one step. The CLI and the faucet use this suggestion by
default (`--gas-price 0`). `nexora_feeHistory` shows the base fee, gas used
and tips of recent blocks.

## Block rewards and halving

Each block mints `block_reward(height)`:

| Parameter | Default | Meaning |
|---|---|---|
| `block_reward` | 10 NXR | reward of the first era |
| `halving_interval_blocks` | 42,048,000 | 4 years of 3-second slots |

The reward halves after every interval: blocks 1 to 42,048,000 mint 10 NXR,
the next interval 5 NXR, and so on. The genesis block mints nothing. Total
issuance can never exceed `2 × block_reward × halving_interval_blocks`,
which is **840,960,000 NXR** with the defaults. `economics::check` refuses a
configuration where this would overflow.

The reward of each block is split:

| Share | Default | Goes to |
|---|---|---|
| `producer_reward_bps` | 70% | the producer's operator account |
| `cluster_reward_bps` | 20% | split equally among the other eligible validators of the producer's cluster |
| remainder | 10% | burned |

The cluster share pays validators for keeping their region healthy even in
slots they do not win. When a cluster has no other eligible validator, that
share is burned too, as is any rounding remainder.

Part of the producer's share depends on the commit its block carries:
`commit_inclusion_bps` (default 10% of the reward, inside the 70%) is paid
only in proportion to the stake whose precommits the block's `last_commit`
includes. The rest of that part is burned. A precommit missing from the
commit counts against its validator as downtime, so the producer decides
who is marked present. Leaving one of four equal validators out costs the
producer 2.5% of the reward, which makes using that power against a rival
cost something. Nodes keep adding precommits that arrive after the decision
until the next block is proposed, so an honest producer includes every
voter that is online. The first block carries no commit and earns the full
share.

The yearly gross issuance of the first era is 10 NXR × 10,512,000 blocks =
105.12 M NXR, of which at least 10% is burned straight away.

## Other burns

- **Slashing.** Double votes, double proposals and false activity proofs
  burn the offender's stake (see P5 in `ROADMAP.md`). A failed region claim
  burns 3% and jails the validator (P6).
- **Equivocating anchors** (protocol v3). An anchor proven to have signed
  two different reports for one epoch loses its whole bond, unbonding part
  included, and is retired.
- **Unknown producer.** Tips of a block whose producer is not in the set are
  burned rather than paid.

`nexora_head` reports `total_burned` and the next `block_reward`. The
explorer front page shows both.

## Supply at any height

```
supply(h) = genesis balances + genesis stakes
          + Σ block_reward(1..h)
          − total_burned(h)
```

At any height the supply is held as account balances, validator stakes
and anchor bonds (`nexora_staked_nxr` and `nexora_anchor_bonded_nxr` in
the metrics).

`chain::tests` checks this identity across blocks with fees, tips and
rewards.

## Genesis distribution (public testnet)

> **Proposal: the coordinator decides.** Testnet NXR has no value; these
> amounts only need to keep the network usable for its whole run.

| Allocation | Amount | Why |
|---|---|---|
| Faucet account | 50,000,000 NXR | 100 NXR per claim covers 500,000 claims |
| Each genesis validator's stake | 1,000 NXR (`MIN_STAKE`), bonded at genesis | from its gentx |
| Each genesis validator's operator | 10,000 NXR | fees and extra stake |
| Each region anchor | 1,000 NXR | fees for its epoch reports, plus its bond if `anchor_min_bond` is set |
| Coordinator reserve | 10,000,000 NXR | late validators and incentive payouts |

Build it with `nexora genesis` (see `docs/TESTNET.md`).

Mainnet distribution (team, community, treasury, vesting) is a separate
decision and out of scope for the testnet.

## Defaults at a glance

| Parameter | Default |
|---|---|
| slot | 3 s |
| `max_txs_per_block` | 1,000 |
| `min_base_fee` | 1 base unit per gas (a transfer costs at least 0.000021 NXR) |
| `block_reward` | 10 NXR |
| `halving_interval_blocks` | 42,048,000 |
| producer / cluster / burn | 70% / 20% / 10% |
| `min_validator_stake` | 1,000 NXR |
| unbonding period | 21 days (validators and anchor bonds) |
| `anchor_min_bond` | 0 (no bond required); counts from protocol v3 |
| `anchor_vote_period_ms` | 7 days (anchor proposals, protocol v4) |
