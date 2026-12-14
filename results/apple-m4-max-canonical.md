# Apple M4 Max — Canonical Upstreams Snapshot (2026-12-14)

Pinned upstreams:
- `callebtc/secp384k1` @ `5ec157929d09afa74906572a656eaaa05d9553a0`
- `callebtc/libsecp512k1` @ `640118faa3d8931f16cd09d5de92882bbd5c8466`
- `rbitcoin-org/libbkcurves` @ `f32d7f9060f58e23e572ff1559c9e828f8a3c192`
- `erskingardner/bitcoin-decaf-rs` @ `a70676330fb80649299ec5ae2cfb462fe84fe881`
- `erskingardner/p521-schnorr` @ `71ab69b1448365153469bbb1790ebcfac4a953cb`
- `BlockstreamResearch/shrincs-cpp` @ `7643d9530c568f8671b21b9502e51bd9722b2e8d`

CPU: Apple M4 Max (ARM64, macOS); finneycurves field backend: `solinas`; best of three medians.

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
| p521 (ECDSA) | ECDSA (SHA-512), uncompressed SEC1 key | 66 B | 133 B | 132 B | AWS-LC `aws-lc-rs` (C + s2n-bignum asm) |
| shrincs (stateful, q=0) | SHRINCS_B32 stateful (first spend q=0, hash-based PQ) | 48 B | 32 B | 324 B | `BlockstreamResearch/shrincs-cpp` (C++) |
| shrincs (stateless) | SHRINCS_B32 stateless fallback (hash-based PQ) | 48 B | 32 B | 3680 B | `BlockstreamResearch/shrincs-cpp` (C++) |

| curve | keygen (µs) | sign (µs) | verify (µs) | sign ÷ libsecp256k1 | verify ÷ libsecp256k1 | sign ÷ k256 | verify ÷ k256 | decode public key (µs) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| secp256k1 | 7.9 | 8.6 | 16.4 | 1.00× | 1.00× | 0.34× | 0.58× | 2.33 |
| secp256k1 (k256) | 24.9 | 25.5 | 28.2 | 2.97× | 1.72× | 1.00× | 1.00× | 3.32 |
| secp384k1 (C) | 17.6 | 18.1 | 40.4 | 2.10× | 2.46× | 0.71× | 1.43× | 5.50 |
| secp384k1 (Rust) | 38.7 | 39.6 | 78.1 | 4.61× | 4.77× | 1.55× | 2.77× | 5.45 |
| finney384 | 38.8 | 39.4 | 78.2 | 4.59× | 4.78× | 1.55× | 2.77× | 5.37 |
| bk383 | 18.1 | 21.2 | 33.6 | 2.47× | 2.05× | 0.83× | 1.19× | 4.25 |
| decaf448 | 49.4 | 51.2 | 79.7 | 5.95× | 4.87× | 2.01× | 2.82× | 7.18 |
| ed448 | 269.6 | 276.6 | 709.6 | 32.17× | 43.34× | 10.85× | 25.14× | 95.49 |
| secp512k1 (C) | 31.3 | 32.0 | 72.2 | 3.72× | 4.41× | 1.26× | 2.56× | 8.05 |
| secp512k1 (Rust) | 70.8 | 69.6 | 133.8 | 8.09× | 8.17× | 2.73× | 4.74× | 10.72 |
| finney512 | 68.1 | 69.1 | 135.9 | 8.04× | 8.30× | 2.71× | 4.82× | 10.71 |
| bk511 | 34.7 | 37.7 | 57.1 | 4.38× | 3.49× | 1.48× | 2.02× | 7.00 |
| p521-schnorr | 63.9 | 66.6 | 266.4 | 7.74× | 16.27× | 2.61× | 9.44× | 6.46 |
| p521 (ECDSA) | 80.3 | 87.4 | 173.4 | 10.06× | 10.37× | 3.29× | 6.07× | 1.06 |
| shrincs (stateful, q=0) | 70859.1 | 32193.4 | 76.1 | 3744.41× | 4.65× | 1262.84× | 2.70× | 0.00 |
| shrincs (stateless) | 70773.9 | 315413.5 | 319.4 | 36685.75× | 19.51× | 12372.59× | 11.31× | 0.00 |

| curve | single verify (µs) | batch of 4 (µs per signature) | batch of 16 (µs per signature) | batch of 64 (µs per signature) | batch of 256 (µs per signature) | batch of 256 ÷ single |
|---|--:|--:|--:|--:|--:|--:|
| secp384k1 (Rust) | 78.1 | 69.9 | 66.3 | 67.0 | 66.4 | 0.85× |
| finney384 | 78.2 | 67.8 | 66.5 | 67.2 | 67.4 | 0.86× |
| decaf448 | 79.7 | 104.9 | 70.0 | 52.7 | 43.3 | 0.54× |
| secp512k1 (Rust) | 133.8 | 118.8 | 115.5 | 114.2 | 115.0 | 0.86× |
| finney512 | 135.9 | 117.2 | 116.3 | 117.5 | 114.9 | 0.85× |
| p521-schnorr | 266.4 | 248.9 | 137.2 | 87.8 | 65.0 | 0.24× |

| field | multiply (ns) | square (ns) | multiply ÷ 384-bit |
|---|--:|--:|--:|
| secp384k1 / Finney-384 field (finneycurves) | 20.0 | 21.8 | 1.00× |
| secp512k1 / Finney-512 field (finneycurves) | 25.6 | 26.4 | 1.28× |
