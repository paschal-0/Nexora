# Fuzzing

Every decoder that reads bytes from outside the node has a target here. Each
one calls an entry point in `src/fuzzing.rs`:

| target             | input                                          |
|--------------------|------------------------------------------------|
| `wire_message`     | a p2p request or response (JSON)               |
| `block`            | a block from a peer, through full validation   |
| `snapshot`         | a snapshot download, decoded and verified      |
| `staking_call`     | transaction data sent to the staking address   |
| `attest_packet`    | an attestation challenge or answer (UDP)       |
| `transaction_json` | a transaction submitted over RPC               |

`tests/fuzz_smoke.rs` runs the same entry points over seeds and a few
thousand mutations on every CI build. The open-ended runs need nightly Rust
and cargo-fuzz (Linux or macOS):

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run snapshot                          # until stopped
cargo +nightly fuzz run block -- -max_total_time=86400    # 24 hours
```

The `Fuzz` workflow (`.github/workflows/fuzz.yml`) runs every target nightly,
and on demand for longer. A GitHub job stops after 6 hours, so the 24-hour
runs the P7 exit asks for are four consecutive dispatches, or one run on a
dedicated machine with the command above. Crashes land in
`fuzz/artifacts/<target>/`; reproduce one with
`cargo +nightly fuzz run <target> fuzz/artifacts/<target>/<file>`, then add
the input as a seed to `tests/fuzz_smoke.rs` once it is fixed.
