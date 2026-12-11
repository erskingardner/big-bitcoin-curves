CPU: Apple M4 Max; finneycurves field backend: `bigint`; median of 31 rounds.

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
| secp256k1 (k256) | 24.8 | 25.5 | 28.3 | 2.98× | 1.73× | 1.00× | 1.00× |
| secp384k1 | 90.1 | 91.0 | 191.8 | 10.63× | 11.69× | 3.57× | 6.77× |
| finney384 | 90.1 | 90.9 | 192.4 | 10.62× | 11.73× | 3.57× | 6.79× |
| bk383 | 90.3 | 91.6 | 189.9 | 10.70× | 11.58× | 3.59× | 6.71× |
| decaf448 | 103.9 | 105.9 | 343.2 | 12.38× | 20.93× | 4.16× | 12.12× |
| ed448 | 270.1 | 278.3 | 716.9 | 32.53× | 43.72× | 10.93× | 25.32× |
| secp512k1 | 171.9 | 174.0 | 381.0 | 20.33× | 23.23× | 6.83× | 13.45× |
| finney512 | 171.6 | 172.0 | 384.0 | 20.10× | 23.41× | 6.75× | 13.56× |
| bk511 | 171.7 | 173.2 | 373.3 | 20.24× | 22.76× | 6.80× | 13.18× |
| p521 | 278.4 | 280.5 | 283.7 | 32.78× | 17.30× | 11.01× | 10.02× |
