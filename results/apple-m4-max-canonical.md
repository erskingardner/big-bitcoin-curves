# Apple M4 Max — Canonical Upstreams Snapshot (2026-12-14)

Pinned upstreams:
- `callebtc/secp384k1` @ `5ec157929d09afa74906572a656eaaa05d9553a0`
- `callebtc/libsecp512k1` @ `640118faa3d8931f16cd09d5de92882bbd5c8466`
- `rbitcoin-org/libbkcurves` @ `f32d7f9060f58e23e572ff1559c9e828f8a3c192`
- `erskingardner/bitcoin-decaf-rs` @ `a70676330fb80649299ec5ae2cfb462fe84fe881`
- `erskingardner/p521-schnorr` @ `71ab69b1448365153469bbb1790ebcfac4a953cb`

CPU: Apple M4 Max; finneycurves field backend: `solinas`; best of three medians of 31 rounds.

| curve | scheme | secret key | public key | signature | implementation |
|---|---|--:|--:|--:|---|
| secp256k1 | BIP-340 | 32 B | 32 B | 64 B | libsecp256k1 (C, `secp256k1-sys`) |
| secp256k1 (k256) | BIP-340 | 32 B | 32 B | 64 B | RustCrypto `k256` 0.14 (Rust) |
| secp384k1 (C) | BIP-340-style (SHA-384, `BIP0340-384/*` tags) | 48 B | 48 B | 96 B | `callebtc/secp384k1` (C) |
| secp384k1 (Rust) | BIP-340-style (SHA-384, `BIP0340-384/*` tags) | 48 B | 48 B | 96 B | `finneycurves` (Rust) |
| finney384 | BIP-340-style (SHA-384, `secp384k1/*` tags) | 48 B | 48 B | 96 B | `finneycurves` (Rust) |
| bk383 | bip-bk-schnorr (paired SHA-256, parity bit) | 48 B | 48 B | 96 B | `rbitcoin-org/libbkcurves` (C) |
| decaf448 | Schnorr over Decaf448 (SHAKE256) | 56 B | 56 B | 112 B | `erskingardner/bitcoin-decaf-rs` (Rust) |
| ed448 | Ed448 (RFC 8032, SHAKE256) | 57 B | 57 B | 114 B | RustCrypto `ed448-goldilocks` (Rust) |
| secp512k1 (C) | BIP-340-style (SHA-512, `BIP0340-512/*` tags) | 64 B | 64 B | 128 B | `callebtc/libsecp512k1` (C) |
| secp512k1 (Rust) | BIP-340-style (SHA-512, `BIP0340-512/*` tags) | 64 B | 64 B | 128 B | `finneycurves` (Rust) |
| finney512 | BIP-340-style (SHA-512, `secp512k1/*` tags) | 64 B | 64 B | 128 B | `finneycurves` (Rust) |
| bk511 | bip-bk-schnorr (paired SHA-256, parity bit) | 64 B | 64 B | 128 B | `rbitcoin-org/libbkcurves` (C) |
| p521-schnorr | BIP-340-style Schnorr over P-521 (SHAKE256, x-only) | 66 B | 66 B | 132 B | `erskingardner/p521-schnorr` (C) |
| p521 | ECDSA (RFC 6979 nonces, SHA-512), compressed SEC1 key | 66 B | 67 B | 132 B | RustCrypto `p521` 0.14 (Rust) |

| curve | keygen (µs) | sign (µs) | verify (µs) | sign ÷ libsecp256k1 | verify ÷ libsecp256k1 | sign ÷ k256 | verify ÷ k256 | decode public key (µs) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| secp256k1 | 8.0 | 8.6 | 16.5 | 1.00× | 1.00× | 0.34× | 0.57× | 2.45 |
| secp256k1 (k256) | 25.4 | 25.7 | 28.8 | 2.98× | 1.74× | 1.00× | 1.00× | 3.33 |
| secp384k1 (C) | 17.6 | 18.3 | 40.2 | 2.12× | 2.44× | 0.71× | 1.40× | 5.49 |
| secp384k1 (Rust) | 38.7 | 39.3 | 78.0 | 4.56× | 4.73× | 1.53× | 2.71× | 5.47 |
| finney384 | 38.8 | 39.1 | 78.1 | 4.54× | 4.74× | 1.52× | 2.72× | 5.36 |
| bk383 | 18.1 | 21.1 | 33.9 | 2.44× | 2.05× | 0.82× | 1.18× | 4.28 |
| decaf448 | 49.7 | 51.3 | 79.2 | 5.95× | 4.80× | 2.00× | 2.75× | 7.10 |
| ed448 | 265.2 | 276.7 | 715.2 | 32.08× | 43.37× | 10.76× | 24.86× | 95.69 |
| secp512k1 (C) | 31.2 | 31.9 | 72.4 | 3.70× | 4.39× | 1.24× | 2.52× | 8.08 |
| secp512k1 (Rust) | 70.8 | 69.1 | 134.1 | 8.01× | 8.13× | 2.69× | 4.66× | 10.74 |
| finney512 | 68.1 | 69.0 | 135.1 | 8.01× | 8.19× | 2.68× | 4.70× | 10.65 |
| bk511 | 34.6 | 37.9 | 57.6 | 4.39× | 3.49× | 1.47× | 2.00× | 6.99 |
| p521-schnorr | 63.4 | 66.9 | 251.2 | 7.75× | 15.24× | 2.60× | 8.73× | 6.46 |
| p521 | 247.6 | 261.5 | 270.2 | 30.32× | 16.39× | 10.17× | 9.39× | 10.05 |

| curve | single verify (µs) | batch of 4 (µs per signature) | batch of 16 (µs per signature) | batch of 64 (µs per signature) | batch of 256 (µs per signature) | batch of 256 ÷ single |
|---|--:|--:|--:|--:|--:|--:|
| secp384k1 (Rust) | 78.0 | 69.0 | 66.4 | 66.7 | 67.0 | 0.86× |
| finney384 | 78.1 | 67.9 | 66.3 | 66.9 | 67.4 | 0.86× |
| decaf448 | 79.2 | 106.1 | 70.8 | 53.0 | 44.2 | 0.56× |
| secp512k1 (Rust) | 134.1 | 119.7 | 116.6 | 117.2 | 116.2 | 0.87× |
| finney512 | 135.1 | 116.9 | 115.7 | 114.8 | 115.8 | 0.86× |
| p521-schnorr | 251.2 | 248.4 | 137.6 | 87.5 | 64.6 | 0.26× |

| field | multiply (ns) | square (ns) | multiply ÷ 384-bit |
|---|--:|--:|--:|
| secp384k1 / Finney-384 field (finneycurves) | 19.9 | 21.7 | 1.00× |
| secp512k1 / Finney-512 field (finneycurves) | 25.6 | 25.2 | 1.28× |
