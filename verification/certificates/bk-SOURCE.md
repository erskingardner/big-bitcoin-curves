# bk383 / bk511 certificates

Copied unchanged from `rbitcoin-org/bips`, path `rbtc/bk/certs/`, commit
`b07a0c4cfc06b0f4cd302ad82b995d05fb6f42a2` ("rbtc: ECPP certificates for bk383/bk511"),
renamed to this directory's `<curve>-<label>.gp` convention:

| Here | Upstream | Proves prime |
|---|---|---|
| `bk383-p.gp`, `bk511-p.gp` | `bk383_p.gp`, `bk511_p.gp` | field prime `p` |
| `bk383-n.gp`, `bk511-n.gp` | `bk383_n.gp`, `bk511_n.gp` | group order `n` |
| `bk383-m.gp`, `bk511-m.gp` | `bk383_twist_q.gp`, `bk511_twist_q.gp` | `m = (2(p + 1) - n) / 3` |
| `bk511-nm1-f37.gp`, `bk511-nm1-f82.gp` | `bk511_nm1_f37.gp`, `bk511_nm1_f82.gp` | the two large prime factors of bk511's `n - 1` (they fix its embedding degree at `n - 1`) |

All eight replay with `primecertisvalid` under PARI/GP 2.19.1.
