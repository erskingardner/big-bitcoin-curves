# Intel Core i9-10850K (x86_64 Linux) — Canonical Upstreams Snapshot (2026-12-14)

Pinned upstreams:
- `callebtc/secp384k1` @ `5ec157929d09afa74906572a656eaaa05d9553a0`
- `callebtc/libsecp512k1` @ `640118faa3d8931f16cd09d5de92882bbd5c8466`
- `rbitcoin-org/libbkcurves` @ `f32d7f9060f58e23e572ff1559c9e828f8a3c192`
- `erskingardner/bitcoin-decaf-rs` @ `a70676330fb80649299ec5ae2cfb462fe84fe881`
- `erskingardner/p521-schnorr` @ `71ab69b1448365153469bbb1790ebcfac4a953cb`
- `BlockstreamResearch/shrincs-cpp` @ `7643d9530c568f8671b21b9502e51bd9722b2e8d`

CPU: Intel(R) Core(TM) i9-10850K CPU @ 3.60GHz (x86_64, Debian 13 Linux, no SHA-NI); finneycurves field backend: `solinas`; best of three medians.

| curve | keygen (µs) | sign (µs) | verify (µs) | sign ÷ libsecp256k1 | verify ÷ libsecp256k1 | sign ÷ k256 | verify ÷ k256 | decode public key (µs) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| secp256k1 | 13.1 | 14.4 | 29.7 | 1.00× | 1.00× | 0.30× | 0.54× | 3.20 |
| secp256k1 (k256) | 45.5 | 48.2 | 54.9 | 3.35× | 1.85× | 1.00× | 1.00× | 4.75 |
| secp384k1 (C) | 33.6 | 34.9 | 78.2 | 2.43× | 2.63× | 0.72× | 1.42× | 8.54 |
| secp384k1 (Rust) | 67.9 | 69.6 | 115.2 | 4.84× | 3.87× | 1.44× | 2.10× | 8.15 |
| finney384 | 67.8 | 69.4 | 115.6 | 4.83× | 3.89× | 1.44× | 2.11× | 7.98 |
| bk383 | 31.8 | 37.0 | 63.5 | 2.57× | 2.13× | 0.77× | 1.16× | 7.03 |
| decaf448 | 98.7 | 102.7 | 183.0 | 7.14× | 6.16× | 2.13× | 3.34× | 14.78 |
| ed448 | 433.9 | 443.9 | 1119.0 | 30.86× | 37.63× | 9.21× | 20.39× | 136.05 |
| secp512k1 (C) | 60.4 | 61.8 | 145.4 | 4.29× | 4.89× | 1.28× | 2.65× | 15.48 |
| secp512k1 (Rust) | 129.5 | 131.6 | 223.2 | 9.15× | 7.51× | 2.73× | 4.07× | 19.44 |
| finney512 | 129.7 | 131.8 | 225.2 | 9.17× | 7.57× | 2.73× | 4.10× | 19.35 |
| bk511 | 58.8 | 64.4 | 115.2 | 4.48× | 3.87× | 1.34× | 2.10× | 13.42 |
| p521-schnorr | 125.4 | 130.6 | 510.3 | 9.08× | 17.16× | 2.71× | 9.30× | 10.71 |
| p521 | 531.0 | 556.1 | 581.0 | 38.66× | 19.54× | 11.53× | 10.59× | 20.18 |
| shrincs (stateful, q=0) | 271714.4 | 123998.7 | 291.6 | 8620.46× | 9.81× | 2571.29× | 5.31× | 0.00 |
| shrincs (stateless) | 271547.0 | 1142723.9 | 1222.8 | 79442.79× | 41.12× | 23695.99× | 22.28× | 0.00 |

| curve | single verify (µs) | batch of 4 (µs per signature) | batch of 16 (µs per signature) | batch of 64 (µs per signature) | batch of 256 (µs per signature) | batch of 256 ÷ single |
|---|--:|--:|--:|--:|--:|--:|
| secp384k1 (Rust) | 115.2 | 108.0 | 105.0 | 104.8 | 104.7 | 0.91× |
| finney384 | 115.6 | 106.4 | 104.8 | 104.5 | 104.2 | 0.90× |
| decaf448 | 183.0 | 251.7 | 165.5 | 123.1 | 101.4 | 0.55× |
| secp512k1 (Rust) | 223.2 | 205.1 | 199.9 | 198.6 | 198.3 | 0.89× |
| finney512 | 225.2 | 201.8 | 200.4 | 198.4 | 198.4 | 0.88× |
| p521-schnorr | 510.3 | 505.0 | 279.2 | 176.6 | 127.9 | 0.25× |

| field | multiply (ns) | square (ns) | multiply ÷ 384-bit |
|---|--:|--:|--:|
| secp384k1 / Finney-384 field (finneycurves) | 33.6 | 28.6 | 1.00× |
| secp512k1 / Finney-512 field (finneycurves) | 48.3 | 39.2 | 1.44× |
