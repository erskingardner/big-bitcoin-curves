# Apple M4 Max — Canonical Upstreams Snapshot (2026-12-15)

Pinned upstreams:
- `callebtc/secp384k1` @ `5ec157929d09afa74906572a656eaaa05d9553a0`
- `callebtc/libsecp512k1` @ `640118faa3d8931f16cd09d5de92882bbd5c8466`
- `rbitcoin-org/libbkcurves` @ `f32d7f9060f58e23e572ff1559c9e828f8a3c192`
- `erskingardner/bitcoin-decaf-rs` @ `bbca7f9b71190482d7e9adeda416735df095fcdd`
- `erskingardner/p521-schnorr` @ `41a307767c94fb09faf165a06bd38a51c08e4ef4`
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
| p521-schnorr | BIP-340-style Schnorr over P-521 (SHA-512, x-only) | 66 B | 66 B | 132 B | `erskingardner/p521-schnorr` (C) |
| p521 (ECDSA) | ECDSA (SHA-512), uncompressed SEC1 key | 66 B | 133 B | 132 B | AWS-LC `aws-lc-rs` (C + s2n-bignum asm) |
| shrincs (stateful, q=0) | SHRINCS_B32 stateful (first spend q=0, hash-based PQ) | 48 B | 32 B | 324 B | `BlockstreamResearch/shrincs-cpp` (C++) |
| shrincs (stateless) | SHRINCS_B32 stateless fallback (hash-based PQ) | 48 B | 32 B | 3680 B | `BlockstreamResearch/shrincs-cpp` (C++) |

| curve | keygen (µs) | sign (µs) | verify (µs) | sign ÷ libsecp256k1 | verify ÷ libsecp256k1 | sign ÷ k256 | verify ÷ k256 | decode public key (µs) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| secp256k1 | 7.9 | 8.6 | 16.4 | 1.00× | 1.00× | 0.34× | 0.58× | 2.33 |
| secp256k1 (k256) | 24.8 | 25.3 | 28.2 | 2.95× | 1.72× | 1.00× | 1.00× | 3.29 |
| secp384k1 (C) | 17.2 | 17.9 | 40.0 | 2.09× | 2.44× | 0.71× | 1.42× | 5.40 |
| secp384k1 (Rust) | 38.2 | 38.9 | 77.0 | 4.53× | 4.69× | 1.54× | 2.73× | 5.40 |
| finney384 | 38.2 | 38.9 | 77.2 | 4.53× | 4.71× | 1.54× | 2.74× | 5.32 |
| bk383 | 17.9 | 20.8 | 33.2 | 2.42× | 2.02× | 0.82× | 1.18× | 4.22 |
| decaf448 | 49.0 | 50.7 | 78.2 | 5.91× | 4.76× | 2.01× | 2.78× | 7.07 |
| ed448 | 266.3 | 281.4 | 706.9 | 32.78× | 43.08× | 11.13× | 25.10× | 94.12 |
| secp512k1 (C) | 30.9 | 31.6 | 71.6 | 3.68× | 4.36× | 1.25× | 2.54× | 7.98 |
| secp512k1 (Rust) | 67.7 | 68.9 | 133.0 | 8.02× | 8.11× | 2.72× | 4.72× | 10.66 |
| finney512 | 70.6 | 68.8 | 134.8 | 8.02× | 8.22× | 2.72× | 4.79× | 10.62 |
| bk511 | 34.4 | 37.4 | 57.9 | 4.36× | 3.53× | 1.48× | 2.06× | 6.98 |
| p521-schnorr | 29.8 | 31.5 | 86.1 | 3.67× | 5.25× | 1.25× | 3.06× | 1.44 |
| p521 (ECDSA) | 78.7 | 85.4 | 169.7 | 9.95× | 10.34× | 3.38× | 6.03× | 1.04 |
| shrincs (stateful, q=0) | 70321.9 | 31912.7 | 75.3 | 3716.90× | 4.59× | 1262.08× | 2.68× | 0.00 |
| shrincs (stateless) | 70207.9 | 310010.5 | 316.9 | 36107.11× | 19.32× | 12260.22× | 11.25× | 0.00 |

| curve | single verify (µs) | batch of 4 (µs per signature) | batch of 16 (µs per signature) | batch of 64 (µs per signature) | batch of 256 (µs per signature) | batch of 256 ÷ single |
|---|--:|--:|--:|--:|--:|--:|
| secp384k1 (Rust) | 77.0 | 67.8 | 66.4 | 65.9 | 67.9 | 0.88× |
| finney384 | 77.2 | 67.9 | 65.8 | 67.5 | 65.6 | 0.85× |
| decaf448 | 78.2 | 104.1 | 69.3 | 52.0 | 43.3 | 0.55× |
| secp512k1 (Rust) | 133.0 | 117.6 | 114.1 | 113.6 | 114.3 | 0.86× |
| finney512 | 134.8 | 115.9 | 114.3 | 113.7 | 114.2 | 0.85× |
| p521-schnorr | 86.1 | 64.8 | 51.6 | 48.1 | 41.7 | 0.48× |

| field | multiply (ns) | square (ns) | multiply ÷ 384-bit |
|---|--:|--:|--:|
| secp384k1 / Finney-384 field (finneycurves) | 19.9 | 21.5 | 1.00× |
| secp512k1 / Finney-512 field (finneycurves) | 25.5 | 25.0 | 1.28× |
