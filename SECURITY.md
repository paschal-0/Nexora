# Security policy

Nexora is pre-mainnet software. The public testnet exists partly so that
people find what is wrong with it before it holds real value. Please do.

## Reporting a vulnerability

**Do not open a public issue for a security bug.** Report it privately:

- GitHub: **Security → Report a vulnerability** on
  [paschal-0/Nexora](https://github.com/paschal-0/Nexora/security/advisories/new)
  (private advisory).
- Email: **TBD** (with a PGP key, TBD).

Include:

- the affected version or commit;
- what an attacker can do;
- steps or a proof of concept against a local `nexora testnet`;
- how you would like to be credited.

We aim to acknowledge reports within **3 business days** and to give a
first assessment within **10 business days**.

## Scope

In scope:

- Consensus safety and liveness: forks, finality violations, halts.
- State transition bugs: minting, fee or reward accounting, stake handling,
  slashing the wrong validator.
- Signature, VRF, proof-of-possession and attestation bypasses: a false
  region claim that passes, a forged anchor report.
- Snapshot or state-proof forgery that a verifying node accepts.
- Remote crashes and resource exhaustion of a node through p2p or RPC from
  an unprivileged peer.
- The faucet and explorer, where an issue affects other users (draining
  the faucet past its limits, reaching non-read RPC through the explorer).
- `deploy/install.sh` producing an insecure installation.

Out of scope:

- Attacks that need more than ⅓ of the stake, or the validator or operator
  keys.
- Denial of service by volume alone (traffic floods) without an
  amplification or a crash.
- Running the testnet outside its rules, unless an announced challenge says
  otherwise.
- Third-party dependencies, unless Nexora uses them unsafely. Report those
  upstream.
- Best-practice findings with no demonstrated impact.

Test against a local network (`nexora testnet --validators 4`) whenever
possible. Do not degrade the public testnet for other participants.

## Bug bounty

> **Amounts and payment terms are TBD and decided by the maintainers.**
> Until they are published, reports are still welcome and credited.

| Severity | Example | Reward |
|---|---|---|
| Critical | consensus safety violation, unbounded minting, key or stake theft | TBD |
| High | network halt, slashing an honest validator, a false region claim that passes | TBD |
| Medium | a single node crashed remotely, faucet limits bypassed | TBD |
| Low | minor DoS, information leaks | TBD |

Rules:

- The first reporter of an issue is rewarded.
- Keep the issue private until a fix is released, or until 90 days have
  passed, whichever comes first.
- We will not take legal action against good-faith research that follows
  this policy.

## Supported versions

Only the latest release and `main` receive fixes during the testnet.
