CPU: Apple M4 Max; finneycurves field backend: `solinas`; best of three medians of 31 rounds.

| curve | scheme | secret key | public key | signature | implementation |
|---|---|--:|--:|--:|---|
| secp256k1 | BIP-340 | 32 B | 32 B | 64 B | libsecp256k1 (C, `secp256k1-sys` 0.14) |
| secp256k1 (k256) | BIP-340 | 32 B | 32 B | 64 B | RustCrypto k256 0.14 |
| secp384k1 | BIP-340-style (SHA-384, `BIP0340-384/*` tags) | 48 B | 48 B | 96 B | this repository (finneycurves) |
| finney384 | BIP-340-style (SHA-384, `secp384k1/*` tags) | 48 B | 48 B | 96 B | this repository (finneycurves) |
| bk383 | bip-bk-schnorr (SHA-256 `expand_message_xmd`, parity bit) | 48 B | 48 B | 96 B | this repository (finneycurves, `--features bk`) |
| decaf448 | BIP-340-style Schnorr over Decaf448 (SHAKE256 tagged hashes; `docs/DECAF448_SCHNORR.md`) | 56 B | 56 B | 112 B | this repository (`compare/src/decaf448/`) on fiat-crypto `p448_solinas_64` |
| decaf448 (goldilocks) | BIP-340-style Schnorr over Decaf448 (SHAKE256 tagged hashes; `docs/DECAF448_SCHNORR.md`) | 56 B | 56 B | 112 B | this repository's algorithms (`compare/src/decaf448/`) on RustCrypto ed448-goldilocks field and point code |
| ed448 | Ed448 (RFC 8032, SHAKE256) | 57 B | 57 B | 114 B | RustCrypto ed448-goldilocks 0.14.0-pre.15, as shipped |
| secp512k1 | BIP-340-style (SHA-512, `BIP0340-512/*` tags) | 64 B | 64 B | 128 B | this repository (finneycurves) |
| finney512 | BIP-340-style (SHA-512, `secp512k1/*` tags) | 64 B | 64 B | 128 B | this repository (finneycurves) |
| bk511 | bip-bk-schnorr (SHA-256 `expand_message_xmd`, parity bit) | 64 B | 64 B | 128 B | this repository (finneycurves, `--features bk`) |
| p521 | ECDSA (RFC 6979 nonces, SHA-512), compressed SEC1 key | 66 B | 67 B | 132 B | RustCrypto p521 0.14 |

| curve | keygen (µs) | sign (µs) | verify (µs) | sign ÷ libsecp256k1 | verify ÷ libsecp256k1 | sign ÷ k256 | verify ÷ k256 | decode public key (µs) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| secp256k1 | 8.0 | 8.7 | 16.5 | 1.00× | 1.00× | 0.34× | 0.58× | 2.34 |
| secp256k1 (k256) | 25.2 | 25.5 | 28.6 | 2.93× | 1.74× | 1.00× | 1.00× | 3.31 |
| secp384k1 | 41.1 | 41.9 | 78.3 | 4.81× | 4.76× | 1.64× | 2.74× | 5.50 |
| finney384 | 41.0 | 41.6 | 78.3 | 4.78× | 4.76× | 1.63× | 2.74× | 5.37 |
| bk383 | 40.4 | 41.6 | 74.8 | 4.77× | 4.54× | 1.63× | 2.62× | 5.39 |
| decaf448 | 41.1 | 42.9 | 100.6 | 4.92× | 6.11× | 1.68× | 3.52× | 7.46 |
| decaf448 (goldilocks) | 120.9 | 123.0 | 359.8 | 14.11× | 21.86× | 4.82× | 12.59× | 26.19 |
| ed448 | 266.5 | 287.4 | 714.0 | 32.96× | 43.37× | 11.26× | 24.98× | 95.27 |
| secp512k1 | 71.8 | 72.4 | 135.4 | 8.31× | 8.22× | 2.84× | 4.74× | 10.77 |
| finney512 | 71.8 | 72.8 | 136.8 | 8.36× | 8.31× | 2.85× | 4.78× | 10.76 |
| bk511 | 71.0 | 72.2 | 133.6 | 8.28× | 8.11× | 2.83× | 4.67× | 10.78 |
| p521 | 260.7 | 275.5 | 287.3 | 31.60× | 17.45× | 10.79× | 10.05× | 10.05 |

| curve | single verify (µs) | batch of 4 (µs per signature) | batch of 16 (µs per signature) | batch of 64 (µs per signature) | batch of 256 (µs per signature) | batch of 256 ÷ single |
|---|--:|--:|--:|--:|--:|--:|
| secp384k1 | 78.3 | 69.5 | 67.0 | 67.4 | 67.6 | 0.86× |
| finney384 | 78.3 | 68.7 | 66.8 | 67.3 | 67.4 | 0.86× |
| bk383 | 74.8 | 67.0 | 66.0 | 65.9 | 65.6 | 0.88× |
| decaf448 | 100.6 | 76.2 | 66.8 | 65.3 | 65.3 | 0.65× |
| decaf448 (goldilocks) | 359.8 | 258.2 | 215.6 | 205.8 | 204.6 | 0.57× |
| secp512k1 | 135.4 | 118.7 | 115.8 | 116.2 | 115.6 | 0.85× |
| finney512 | 136.8 | 117.0 | 115.3 | 115.1 | 116.0 | 0.85× |
| bk511 | 133.6 | 117.2 | 115.0 | 115.4 | 115.1 | 0.86× |

| field | multiply (ns) | square (ns) | multiply ÷ 384-bit |
|---|--:|--:|--:|
| secp384k1 / Finney-384 field (finneycurves) | 20.4 | 21.6 | 1.00× |
| bk383 field (finneycurves) | 19.0 | 21.2 | 0.93× |
| p448 (fiat-crypto `p448_solinas_64`, decaf448 row) | 22.3 | 16.4 | 1.10× |
| secp512k1 / Finney-512 field (finneycurves) | 25.8 | 25.3 | 1.27× |
| bk511 field (finneycurves) | 24.8 | 25.0 | 1.22× |

| decaf448 verify, table of `G` | µs |
|---|--:|
| width 5, 8 odd multiples (the `decaf448` row) | 101.4 |
| width 8, 64 odd multiples (16 KiB) | 96.3 |
