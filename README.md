# libsv2

Stratum V2 in C: the Noise handshake with its certificates and key files,
the framing, the binary encoding and the Common and Mining protocol
messages. It is the protocol layer of the Stratum V2 server in
[DATUM Gateway](https://github.com/OCEAN-xyz/datum_gateway), and it is
written to fit on a mining device too.

It is a small library with two dependencies, libsodium and libsecp256k1,
and no allocation: the caller owns every buffer.

## What is in it

| Header | What it does |
|--------|--------------|
| `sv2_noise.h` | The Noise NX handshake (`Noise_NX_Secp256k1+EllSwift_ChaChaPoly_SHA256`), both roles, the authority certificates, and the encrypted transport. A responder holds its static key and the certificate the authority issued for it, never the authority's secret key. |
| `sv2_keyfile.h` | Key files: a static key and its certificate, issued where the authority key is kept, read by a server at start. |
| `sv2_msg_common.h`, `sv2_msg_mining.h` | The Common and Mining protocol messages, encoded and decoded, and `sv2_msg_encode_frame()` / `sv2_msg_decode_frame()` for a whole frame. |
| `sv2_frame.h`, `sv2_codec.h`, `sv2_types.h` | The frame header and the protocol's data types (`U24`, `B0_255`, `STR0_255`, `SEQ0_64K` and the others). |
| `sv2_base58.h` | Base58check, the way SRI prints keys and the Bitaxe firmware reads them. |
| `sv2_crypto.h` | SHA-256, HMAC and ChaCha20-Poly1305, on libsodium. |

A server or a client that deals in messages calls
`sv2_noise_write_message()` and `sv2_noise_read_message()`: a record goes
in, a record comes out, and the frame in between is the library's business.

## Building

It needs CMake 3.13 or newer, a C11 compiler, libsodium, and libsecp256k1
0.4 or newer built with the `ellswift`, `extrakeys` and `schnorrsig`
modules. Ubuntu 24.04 and Debian 12 ship an older libsecp256k1, so there it
has to be built from source:

    git clone --depth 1 -b v0.7.1 https://github.com/bitcoin-core/secp256k1
    cmake -S secp256k1 -B secp256k1/build -DSECP256K1_ENABLE_MODULE_ELLSWIFT=ON
    cmake --build secp256k1/build && sudo cmake --install secp256k1/build

Then:

    cmake -S . -B build
    cmake --build build
    ctest --test-dir build

`-DLIBSV2_SANITIZE=ON` builds with ASan and UBSan.
`cmake --install build` installs `libsv2.a`, the headers under
`include/libsv2` and `libsv2.pc` for pkg-config.

## Using it from CMake

Inside another project, with `add_subdirectory()` on a checkout of it:

    add_subdirectory(libsv2 EXCLUDE_FROM_ALL)
    target_link_libraries(my_target PRIVATE libsv2::sv2)

The tests, `-Werror` and the install rules are off there unless asked for.
DATUM Gateway takes it this way, at a pinned commit checked against its
hash. An installed one is found with `pkg_check_modules(LIBSV2 libsv2)`.

## Tests

`sv2_tests` covers the encoding of every message, the handshake in both
roles, the certificates and their validity window, the key files, and the
transport down to frames split across chunks, a byte stream fed one byte at
a time, tampered payloads and nonce exhaustion.

`tools/` has a pool and a mining device built on libsv2, `sv2_pool_sim`
and `sv2_miner_sim`. `tests/end_to_end.sh` runs them against each other,
and `tests/interop.sh` runs each of them against the Stratum V2 Reference
Implementation's crates, through the `sri_peer` harness in `interop/`:
both roles, both channel types, and a peer whose certificate the authority
did not sign. [interop/README.md](interop/README.md) has how to build it;
ctest runs it when CMake is given `-DLIBSV2_SRI_PEER=<path to sri_peer>`.

## License

MIT, see [LICENSE](LICENSE).

Written by [Vincenzo Palazzo](https://github.com/vincenzopalazzo) <vincenzopalazzodev@gmail.com>.
