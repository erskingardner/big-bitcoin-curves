CPU: Apple M4 Max; finneycurves field backend: `fiat`; median of 31 rounds.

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
| secp256k1 | 7.9 | 8.6 | 16.4 | 1.00× | 1.00× | 0.34× | 0.58× |
| secp256k1 (k256) | 24.9 | 25.5 | 28.2 | 2.95× | 1.72× | 1.00× | 1.00× |
| secp384k1 | 80.0 | 80.8 | 154.4 | 9.36× | 9.41× | 3.17× | 5.47× |
| finney384 | 79.9 | 80.3 | 154.6 | 9.30× | 9.42× | 3.15× | 5.47× |
| bk383 | 80.7 | 82.9 | 152.6 | 9.61× | 9.31× | 3.25× | 5.40× |
| decaf448 | 104.0 | 106.0 | 343.2 | 12.28× | 20.93× | 4.16× | 12.15× |
| ed448 | 267.3 | 276.3 | 713.4 | 32.02× | 43.50× | 10.83× | 25.26× |
| secp512k1 | 155.2 | 156.2 | 300.3 | 18.10× | 18.31× | 6.13× | 10.63× |
| finney512 | 154.7 | 155.8 | 302.0 | 18.05× | 18.41× | 6.11× | 10.69× |
| bk511 | 153.0 | 154.4 | 294.3 | 17.89× | 17.94× | 6.05× | 10.42× |
| p521 | 278.2 | 280.4 | 283.2 | 32.49× | 17.26× | 11.00× | 10.03× |
