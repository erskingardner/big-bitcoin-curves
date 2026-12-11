CPU: Apple M4 Max; finneycurves field backend: `solinas`; median of 31 rounds.

| curve | scheme | secret key | public key | signature | implementation |
|---|---|--:|--:|--:|---|
| secp256k1 | BIP-340 | 32 B | 32 B | 64 B | libsecp256k1 (C, `secp256k1-sys` 0.14) |
| secp256k1 (k256) | BIP-340 | 32 B | 32 B | 64 B | RustCrypto k256 0.14 |
| secp384k1 | BIP-340-style (SHA-384, `BIP0340-384/*` tags) | 48 B | 48 B | 96 B | this repository (finneycurves) |
| finney384 | BIP-340-style (SHA-384, `secp384k1/*` tags) | 48 B | 48 B | 96 B | this repository (finneycurves) |
| bk383 | bip-bk-schnorr (SHA-256 `expand_message_xmd`, parity bit) | 48 B | 48 B | 96 B | this repository (finneycurves, `--features bk`) |
| decaf448 | BIP-340-shaped Schnorr over Decaf448 (SHAKE256; no specification) | 56 B | 56 B | 112 B | this repository (`compare/src/decaf448.rs`) on RustCrypto ed448-goldilocks field and point formulas |
| ed448 | Ed448 (RFC 8032, SHAKE256) | 57 B | 57 B | 114 B | RustCrypto ed448-goldilocks 0.14.0-pre.15, as shipped |
| secp512k1 | BIP-340-style (SHA-512, `BIP0340-512/*` tags) | 64 B | 64 B | 128 B | this repository (finneycurves) |
| finney512 | BIP-340-style (SHA-512, `secp512k1/*` tags) | 64 B | 64 B | 128 B | this repository (finneycurves) |
| bk511 | bip-bk-schnorr (SHA-256 `expand_message_xmd`, parity bit) | 64 B | 64 B | 128 B | this repository (finneycurves, `--features bk`) |
| p521 | ECDSA (RFC 6979 nonces, SHA-512), compressed SEC1 key | 66 B | 67 B | 132 B | RustCrypto p521 0.14 |

| curve | keygen (µs) | sign (µs) | verify (µs) | sign ÷ libsecp256k1 | verify ÷ libsecp256k1 | sign ÷ k256 | verify ÷ k256 |
|---|--:|--:|--:|--:|--:|--:|--:|
| secp256k1 | 7.9 | 8.6 | 16.4 | 1.00× | 1.00× | 0.34× | 0.57× |
| secp256k1 (k256) | 24.9 | 25.6 | 28.5 | 2.98× | 1.74× | 1.00× | 1.00× |
| secp384k1 | 40.8 | 41.6 | 77.9 | 4.82× | 4.76× | 1.62× | 2.73× |
| finney384 | 40.7 | 41.6 | 78.0 | 4.83× | 4.77× | 1.62× | 2.74× |
| bk383 | 40.5 | 41.4 | 74.3 | 4.81× | 4.54× | 1.62× | 2.61× |
| decaf448 | 103.3 | 105.3 | 345.0 | 12.21× | 21.08× | 4.10× | 12.11× |
| ed448 | 265.9 | 276.0 | 708.0 | 32.02× | 43.25× | 10.76× | 24.85× |
| secp512k1 | 71.5 | 72.2 | 134.5 | 8.38× | 8.21× | 2.82× | 4.72× |
| finney512 | 71.0 | 72.1 | 136.0 | 8.36× | 8.31× | 2.81× | 4.77× |
| bk511 | 70.3 | 71.5 | 132.0 | 8.30× | 8.07× | 2.79× | 4.63× |
| p521 | 258.2 | 275.4 | 284.0 | 31.96× | 17.35× | 10.74× | 9.97× |
