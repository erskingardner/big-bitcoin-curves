CPU: Apple M4 Max; finneycurves field backend: `fiat`; best of three medians of 31 rounds.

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
| secp256k1 | 8.0 | 8.6 | 16.4 | 1.00× | 1.00× | 0.34× | 0.58× | 2.34 |
| secp256k1 (k256) | 25.0 | 25.4 | 28.5 | 2.96× | 1.74× | 1.00× | 1.00× | 3.30 |
| secp384k1 | 80.8 | 81.3 | 154.4 | 9.47× | 9.42× | 3.20× | 5.42× | 15.43 |
| finney384 | 79.8 | 81.0 | 154.9 | 9.43× | 9.45× | 3.18× | 5.44× | 15.19 |
| bk383 | 81.5 | 82.2 | 152.4 | 9.58× | 9.30× | 3.23× | 5.35× | 14.94 |
| decaf448 | 40.9 | 42.7 | 95.8 | 4.97× | 5.84× | 1.68× | 3.36× | 7.43 |
| decaf448 (goldilocks) | 120.8 | 122.5 | 355.8 | 14.27× | 21.70× | 4.82× | 12.49× | 26.04 |
| ed448 | 268.0 | 278.5 | 736.8 | 32.43× | 44.93× | 10.95× | 25.86× | 96.02 |
| secp512k1 | 156.3 | 156.8 | 300.6 | 18.26× | 18.33× | 6.16× | 10.55× | 30.77 |
| finney512 | 154.9 | 156.0 | 304.6 | 18.17× | 18.58× | 6.13× | 10.69× | 30.68 |
| bk511 | 153.9 | 155.5 | 307.3 | 18.11× | 18.74× | 6.11× | 10.78× | 30.40 |
| p521 | 260.6 | 330.7 | 285.1 | 38.51× | 17.39× | 13.00× | 10.00× | 10.05 |

| curve | single verify (µs) | batch of 4 (µs per signature) | batch of 16 (µs per signature) | batch of 64 (µs per signature) | batch of 256 (µs per signature) | batch of 256 ÷ single |
|---|--:|--:|--:|--:|--:|--:|
| secp384k1 | 154.4 | 135.4 | 130.7 | 130.5 | 130.7 | 0.85× |
| finney384 | 154.9 | 134.2 | 130.1 | 130.2 | 129.5 | 0.84× |
| bk383 | 152.4 | 133.7 | 130.8 | 130.0 | 129.9 | 0.85× |
| decaf448 | 95.8 | 76.2 | 66.9 | 65.6 | 65.7 | 0.69× |
| decaf448 (goldilocks) | 355.8 | 259.9 | 217.6 | 206.5 | 204.2 | 0.57× |
| secp512k1 | 300.6 | 255.9 | 248.8 | 247.2 | 247.2 | 0.82× |
| finney512 | 304.6 | 252.5 | 251.5 | 250.9 | 249.9 | 0.82× |
| bk511 | 307.3 | 254.7 | 247.9 | 244.9 | 246.2 | 0.80× |

| field | multiply (ns) | square (ns) | multiply ÷ 384-bit |
|---|--:|--:|--:|
| secp384k1 / Finney-384 field (finneycurves) | 36.7 | 40.7 | 1.00× |
| bk383 field (finneycurves) | 36.9 | 40.1 | 1.01× |
| p448 (fiat-crypto `p448_solinas_64`, decaf448 row) | 22.5 | 16.4 | 0.61× |
| secp512k1 / Finney-512 field (finneycurves) | 53.4 | 59.7 | 1.45× |
| bk511 field (finneycurves) | 52.0 | 59.8 | 1.42× |

| decaf448 verify, table of `G` | µs |
|---|--:|
| width 5, 8 odd multiples (the `decaf448` row) | 99.6 |
| width 8, 64 odd multiples (16 KiB) | 94.3 |
