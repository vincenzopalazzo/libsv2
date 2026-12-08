# SRI interoperability harness

`sri_peer` is a small Rust program on the Stratum V2 Reference
Implementation's crates, from
[stratum-mining/stratum](https://github.com/stratum-mining/stratum). It
plays either role against libsv2's simulators, so the handshake, the
certificates, the framing and the message encoding in libsv2 are checked
against an independent implementation, not against libsv2 itself.

    sri_peer initiator <host:port> <authority|none> [standard]
    sri_peer responder <port>
    sri_peer conformance <host:port> <authority>

The authority key is 64 hex characters or the base58check form SRI's own
roles take in their configs.

`tests/interop.sh` runs both directions against the simulators in
`tools/`:

1. SRI's initiator against `sv2_pool_sim`, on an extended and then a
   standard channel: the handshake with the certificate checked,
   SetupConnection, the channel, the job, a share mined and
   `SubmitShares.Success` for it.
2. `sv2_miner_sim` against SRI's responder, on both channel types: the
   same the other way round.
3. Each side refuses a peer whose certificate is not signed by the
   authority key it pinned.

Build it, and the tests run it with the others:

    cargo build --release --manifest-path interop/Cargo.toml
    cmake -S . -B build -DLIBSV2_SRI_PEER=$PWD/interop/target/release/sri_peer
    cmake --build build
    ctest --test-dir build

`conformance` (`src/conformance.rs`) runs, against any Stratum V2 pool
endpoint, the Mining Protocol Server scenarios catalogued by
[stratum-mining/interoperability-tests-sv2](https://github.com/stratum-mining/interoperability-tests-sv2)
that a client can check by itself, and prints PASS, FAIL or NOT EXERCISED
per scenario ID. It opens about twenty connections, watches the jobs for
12 seconds, and grinds one share per channel type for the valid-share
scenarios. It is how DATUM Gateway's Stratum V2 server is checked against
that catalogue. A pool whose difficulty floor is 1 needs 2^32 hashes per
share: the initiator searches on every core with the CPU's SHA
instructions (SHA-NI on x86-64, the SHA-2 extensions on ARMv8), and keeps
reading the pool's messages meanwhile, moving to the new job when a
`SetNewPrevHash` arrives, as a mining device must.

The SRI crates are pinned to a fixed revision in `interop/Cargo.toml`
(`d17d24b9d6bed05c5341d46cfb4d61e072a8d534`, stratum main of 2026-10-20,
which is also what the sv2-apps roles such as the Translator Proxy build
against), because their APIs change between commits, and `Cargo.lock`
pins the rest. Bump the revision and `src/main.rs` together when
refreshing against newer SRI.

By default cargo fetches the SRI crates from GitHub. To build against a
local checkout instead, write `interop/.cargo/config.toml` with a
`[patch."https://github.com/stratum-mining/stratum"]` section pointing each
crate (`noise_sv2`, `codec_sv2`, `framing_sv2`, `binary_sv2`, `mining_sv2`,
`common_messages_sv2`) at its path under `sv2/` in that checkout.
