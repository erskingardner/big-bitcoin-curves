CPU: Apple M4 Max; finneycurves field backend: `bigint`; best of three medians of 31 rounds.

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
| secp256k1 | 8.0 | 8.7 | 16.6 | 1.00× | 1.00× | 0.33× | 0.58× | 2.36 |
| secp256k1 (k256) | 25.3 | 26.1 | 28.7 | 2.99× | 1.74× | 1.00× | 1.00× | 3.34 |
| secp384k1 | 91.8 | 92.2 | 194.4 | 10.58× | 11.75× | 3.53× | 6.77× | 17.83 |
| finney384 | 91.6 | 92.1 | 194.4 | 10.57× | 11.74× | 3.53× | 6.76× | 17.48 |
| bk383 | 90.8 | 91.5 | 191.0 | 10.50× | 11.54× | 3.51× | 6.65× | 17.68 |
| decaf448 | 40.7 | 42.5 | 102.6 | 4.87× | 6.20× | 1.63× | 3.57× | 7.42 |
| decaf448 (goldilocks) | 128.8 | 128.8 | 354.6 | 14.78× | 21.42× | 4.94× | 12.34× | 26.04 |
| ed448 | 266.5 | 293.1 | 709.1 | 33.64× | 42.84× | 11.24× | 24.67× | 95.57 |
| secp512k1 | 170.5 | 171.7 | 376.8 | 19.71× | 22.77× | 6.58× | 13.11× | 35.67 |
| finney512 | 170.9 | 172.1 | 381.1 | 19.75× | 23.02× | 6.60× | 13.26× | 35.82 |
| bk511 | 172.6 | 175.9 | 374.4 | 20.18× | 22.62× | 6.74× | 13.03× | 35.48 |
| p521 | 257.9 | 281.2 | 284.3 | 32.27× | 17.18× | 10.78× | 9.89× | 9.93 |

| curve | single verify (µs) | batch of 4 (µs per signature) | batch of 16 (µs per signature) | batch of 64 (µs per signature) | batch of 256 (µs per signature) | batch of 256 ÷ single |
|---|--:|--:|--:|--:|--:|--:|
| secp384k1 | 194.4 | 166.2 | 159.1 | 159.2 | 159.1 | 0.82× |
| finney384 | 194.4 | 163.4 | 159.1 | 158.4 | 158.0 | 0.81× |
| bk383 | 191.0 | 164.2 | 159.5 | 158.7 | 159.1 | 0.83× |
| decaf448 | 102.6 | 76.6 | 66.9 | 65.3 | 65.3 | 0.64× |
| decaf448 (goldilocks) | 354.6 | 256.5 | 218.4 | 208.9 | 206.4 | 0.58× |
| secp512k1 | 376.8 | 321.1 | 310.3 | 308.3 | 308.0 | 0.82× |
| finney512 | 381.1 | 315.0 | 309.4 | 307.3 | 308.9 | 0.81× |
| bk511 | 374.4 | 318.8 | 312.5 | 307.1 | 307.8 | 0.82× |

| field | multiply (ns) | square (ns) | multiply ÷ 384-bit |
|---|--:|--:|--:|
| secp384k1 / Finney-384 field (finneycurves) | 46.5 | 44.7 | 1.00× |
| bk383 field (finneycurves) | 46.0 | 44.7 | 0.99× |
| p448 (fiat-crypto `p448_solinas_64`, decaf448 row) | 22.5 | 16.5 | 0.48× |
| secp512k1 / Finney-512 field (finneycurves) | 67.0 | 67.3 | 1.44× |
| bk511 field (finneycurves) | 66.9 | 66.9 | 1.44× |

| decaf448 verify, table of `G` | µs |
|---|--:|
| width 5, 8 odd multiples (the `decaf448` row) | 97.1 |
| width 8, 64 odd multiples (16 KiB) | 92.5 |
