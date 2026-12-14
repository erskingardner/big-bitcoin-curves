//! Independent `num-bigint` reference mathematics for parameter verification
//! and differential testing.
//!
//! Intentionally uses textbook algorithms (extended Euclidean modular inverse,
//! Baillie-PSW primality test, and affine Weierstrass coordinates) so that it
//! shares no coordinate formulas, limb representation, or code paths with the
//! library crate.

use num_bigint::{BigInt, BigUint, Sign};

pub fn parse_hex(hex: &str) -> BigUint {
    let stripped = hex.strip_prefix("0x").unwrap_or(hex);
    BigUint::parse_bytes(stripped.as_bytes(), 16).expect("valid hex literal")
}

#[inline]
fn one_u() -> BigUint {
    BigUint::from(1u32)
}

#[inline]
fn one_i() -> BigInt {
    BigInt::from(1i32)
}

pub fn mod_add(a: &BigUint, b: &BigUint, m: &BigUint) -> BigUint {
    (a + b) % m
}

pub fn mod_sub(a: &BigUint, b: &BigUint, m: &BigUint) -> BigUint {
    let a_rem = a % m;
    let b_rem = b % m;
    if a_rem >= b_rem {
        a_rem - b_rem
    } else {
        m - (b_rem - a_rem)
    }
}

pub fn mod_mul(a: &BigUint, b: &BigUint, m: &BigUint) -> BigUint {
    (a * b) % m
}

pub fn mod_neg(a: &BigUint, m: &BigUint) -> BigUint {
    let rem = a % m;
    if rem == BigUint::ZERO {
        BigUint::ZERO
    } else {
        m - rem
    }
}

/// Extended Euclidean modular inverse modulo `m`. Returns `None` if `gcd(a, m) != 1`.
pub fn mod_inv(a: &BigUint, m: &BigUint) -> Option<BigUint> {
    let m_int = BigInt::from(m.clone());
    let a_rem = BigInt::from(a % m);
    if a_rem == BigInt::ZERO {
        return None;
    }
    let (mut old_r, mut r) = (m_int.clone(), a_rem);
    let (mut old_t, mut t) = (BigInt::ZERO, one_i());

    while r != BigInt::ZERO {
        let q = &old_r / &r;
        let next_r = &old_r - &q * &r;
        old_r = r;
        r = next_r;

        let next_t = &old_t - &q * &t;
        old_t = t;
        t = next_t;
    }

    if old_r != one_i() {
        return None;
    }
    let res = ((old_t % &m_int) + &m_int) % &m_int;
    res.to_biguint()
}

/// Modular square root for `p = 3 (mod 4)`: returns `y` with `y^2 = a (mod p)` if `a` is a QR.
#[allow(dead_code)]
pub fn mod_sqrt_3mod4(a: &BigUint, p: &BigUint) -> Option<BigUint> {
    assert_eq!(p % 4u32, BigUint::from(3u32), "requires p = 3 (mod 4)");
    let a_rem = a % p;
    let exp = (p + 1u32) >> 2;
    let root = a_rem.modpow(&exp, p);
    if (&root * &root) % p == a_rem {
        Some(root)
    } else {
        None
    }
}

/// Signed modular reduction of `BigInt` into `[0, n - 1]`.
pub fn mod_bigint(x: &BigInt, n: &BigUint) -> BigUint {
    let n_int = BigInt::from(n.clone());
    let rem = ((x % &n_int) + &n_int) % &n_int;
    rem.to_biguint().expect("non-negative remainder")
}

/// Divide `x` (in `[0, n - 1]` or `[0, 2n)`) by 2 modulo odd `n`.
fn half_mod_odd(x: BigUint, n: &BigUint) -> BigUint {
    let rem = x % n;
    if rem.bit(0) { (rem + n) >> 1 } else { rem >> 1 }
}

/// Jacobi symbol `(a / n)` for odd `n > 1`.
pub fn jacobi_symbol(a: &BigInt, n: &BigUint) -> i8 {
    assert!(n > &one_u() && n.bit(0), "Jacobi requires odd n > 1");
    let mut n_cur = n.clone();
    let mut a_cur = mod_bigint(a, &n_cur);
    let mut result: i8 = 1;

    while a_cur != BigUint::ZERO {
        let tz = a_cur.trailing_zeros().unwrap_or(0);
        if tz > 0 {
            a_cur >>= tz;
            if tz & 1 == 1 {
                let n_mod_8 = (&n_cur & BigUint::from(7u32))
                    .iter_u32_digits()
                    .next()
                    .unwrap_or(0);
                if n_mod_8 == 3 || n_mod_8 == 5 {
                    result = -result;
                }
            }
        }
        core::mem::swap(&mut a_cur, &mut n_cur);
        let a_mod_4 = (&a_cur & BigUint::from(3u32))
            .iter_u32_digits()
            .next()
            .unwrap_or(0);
        let n_mod_4 = (&n_cur & BigUint::from(3u32))
            .iter_u32_digits()
            .next()
            .unwrap_or(0);
        if a_mod_4 == 3 && n_mod_4 == 3 {
            result = -result;
        }
        a_cur %= &n_cur;
    }

    if n_cur == one_u() { result } else { 0 }
}

/// Strong Miller-Rabin probable-prime test for odd `n > 2` with base `a` (`1 < a < n - 1`).
pub fn is_strong_miller_rabin(n: &BigUint, a: &BigUint) -> bool {
    if n <= &BigUint::from(2u32) {
        return n == &BigUint::from(2u32);
    }
    if !n.bit(0) {
        return false;
    }
    let n_minus_1 = n - 1u32;
    let s = n_minus_1.trailing_zeros().expect("n - 1 > 0");
    let d = &n_minus_1 >> s;

    let mut x = a.modpow(&d, n);
    if x == one_u() || x == n_minus_1 {
        return true;
    }
    for _ in 1..s {
        x = (&x * &x) % n;
        if x == n_minus_1 {
            return true;
        }
        if x == one_u() {
            return false;
        }
    }
    false
}

fn is_perfect_square(n: &BigUint) -> bool {
    let root = n.sqrt();
    &root * &root == *n
}

fn gcd_uint(mut a: BigUint, mut b: BigUint) -> BigUint {
    while b != BigUint::ZERO {
        let r = a % &b;
        a = b;
        b = r;
    }
    a
}

/// Strong Lucas probable-prime test with Selfridge's parameter selection (Method A).
///
/// Reference: Baillie & Wagstaff (1980), Crandall & Pomerance Algorithm 3.6.7.
pub fn is_strong_lucas_selfridge(n: &BigUint) -> bool {
    if n <= &BigUint::from(2u32) {
        return n == &BigUint::from(2u32);
    }
    if !n.bit(0) || is_perfect_square(n) {
        return false;
    }

    // Selfridge parameter search: D = 5, -7, 9, -11, 13, -15, ...
    let mut abs_d: i64 = 5;
    let mut sign: i64 = 1;
    let d_int = loop {
        let candidate = BigInt::from(sign * abs_d);
        let g = gcd_uint(BigUint::from(abs_d as u64), n.clone());
        if g > one_u() && &g < n {
            return false;
        }
        let j = jacobi_symbol(&candidate, n);
        if j == -1 {
            break candidate;
        }
        abs_d += 2;
        sign = -sign;
    };

    // P = 1, Q = (1 - D) / 4
    let q_int: BigInt = (one_i() - &d_int) / 4i32;
    let q_abs = q_int.magnitude().clone();
    if q_abs != BigUint::ZERO {
        let g = gcd_uint(q_abs, n.clone());
        if g > one_u() && &g < n {
            return false;
        }
    }
    let d_mod = mod_bigint(&d_int, n);
    let q_mod = mod_bigint(&q_int, n);

    // Write n + 1 = d * 2^s with d odd.
    let n_plus_1 = n + 1u32;
    let s = n_plus_1.trailing_zeros().expect("n + 1 > 0");
    let d = &n_plus_1 >> s;

    // Binary Lucas chain from MSB of d down to LSB.
    // Start at index k = 1: U_1 = 1, V_1 = P = 1, Q_1 = Q mod n.
    let mut u = one_u();
    let mut v = one_u();
    let mut q_k = q_mod.clone();

    let bits = d.bits();
    for bit_idx in (0..bits - 1).rev() {
        // Doubling step: k -> 2k
        u = (&u * &v) % n;
        let two_qk = (&q_k << 1) % n;
        v = mod_sub(&((&v * &v) % n), &two_qk, n);
        q_k = (&q_k * &q_k) % n;

        if d.bit(bit_idx) {
            // Addition step: 2k -> 2k + 1 (with P = 1)
            // U_{m+1} = (V_m + U_m) / 2 mod n
            // V_{m+1} = (V_m + D * U_m) / 2 mod n
            let next_u = half_mod_odd(&v + &u, n);
            let next_v = half_mod_odd(&v + (&d_mod * &u) % n, n);
            u = next_u;
            v = next_v;
            q_k = (&q_k * &q_mod) % n;
        }
    }

    if u == BigUint::ZERO || v == BigUint::ZERO {
        return true;
    }
    for _ in 1..s {
        let two_qk = (&q_k << 1) % n;
        v = mod_sub(&((&v * &v) % n), &two_qk, n);
        if v == BigUint::ZERO {
            return true;
        }
        q_k = (&q_k * &q_k) % n;
    }
    false
}

const FIRST_25_PRIMES: [u32; 25] = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
];

/// Full probable-prime verification: small-prime trial division, Baillie-PSW
/// (strong Miller-Rabin base 2 + strong Selfridge Lucas test), plus strong
/// Miller-Rabin across the remaining 24 primes up to 97.
pub fn is_probable_prime(n: &BigUint) -> bool {
    if n < &BigUint::from(2u32) {
        return false;
    }
    for &p in &FIRST_25_PRIMES {
        let bp = BigUint::from(p);
        if n == &bp {
            return true;
        }
        if (n % &bp) == BigUint::ZERO {
            return false;
        }
    }
    for &base in &FIRST_25_PRIMES {
        if !is_strong_miller_rabin(n, &BigUint::from(base)) {
            return false;
        }
    }
    is_strong_lucas_selfridge(n)
}

/// Textbook affine point on `y^2 = x^3 + b (mod p)` (a = 0).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefPoint {
    Infinity,
    Affine { x: BigUint, y: BigUint },
}

/// Reference short-Weierstrass curve `y^2 = x^3 + b (mod p)` with `a = 0`.
#[derive(Clone, Debug)]
pub struct RefCurve {
    pub p: BigUint,
    pub b: BigUint,
}

impl RefCurve {
    pub fn new(p: BigUint, b: BigUint) -> Self {
        let b_mod = mod_bigint(&BigInt::from(b), &p);
        Self { p, b: b_mod }
    }

    pub fn new_signed_b(p: BigUint, b: i64) -> Self {
        let b_mod = mod_bigint(&BigInt::from(b), &p);
        Self { p, b: b_mod }
    }

    pub fn is_on_curve(&self, pt: &RefPoint) -> bool {
        match pt {
            RefPoint::Infinity => true,
            RefPoint::Affine { x, y } => {
                if x >= &self.p || y >= &self.p {
                    return false;
                }
                let lhs = mod_mul(y, y, &self.p);
                let x2 = mod_mul(x, x, &self.p);
                let x3 = mod_mul(&x2, x, &self.p);
                let rhs = mod_add(&x3, &self.b, &self.p);
                lhs == rhs
            }
        }
    }

    pub fn neg(&self, pt: &RefPoint) -> RefPoint {
        match pt {
            RefPoint::Infinity => RefPoint::Infinity,
            RefPoint::Affine { x, y } => RefPoint::Affine {
                x: x.clone(),
                y: mod_neg(y, &self.p),
            },
        }
    }

    pub fn double(&self, pt: &RefPoint) -> RefPoint {
        match pt {
            RefPoint::Infinity => RefPoint::Infinity,
            RefPoint::Affine { x, y } => {
                if *y == BigUint::ZERO {
                    return RefPoint::Infinity;
                }
                // lambda = (3 * x^2) / (2 * y) mod p
                let three_x2 = mod_mul(&BigUint::from(3u32), &mod_mul(x, x, &self.p), &self.p);
                let two_y = mod_add(y, y, &self.p);
                let inv_two_y = mod_inv(&two_y, &self.p).expect("2y invertible mod prime p");
                let lambda = mod_mul(&three_x2, &inv_two_y, &self.p);

                let x3 = mod_sub(
                    &mod_mul(&lambda, &lambda, &self.p),
                    &mod_add(x, x, &self.p),
                    &self.p,
                );
                let y3 = mod_sub(
                    &mod_mul(&lambda, &mod_sub(x, &x3, &self.p), &self.p),
                    y,
                    &self.p,
                );
                RefPoint::Affine { x: x3, y: y3 }
            }
        }
    }

    pub fn add(&self, p1: &RefPoint, p2: &RefPoint) -> RefPoint {
        match (p1, p2) {
            (RefPoint::Infinity, other) => other.clone(),
            (other, RefPoint::Infinity) => other.clone(),
            (RefPoint::Affine { x: x1, y: y1 }, RefPoint::Affine { x: x2, y: y2 }) => {
                if x1 == x2 {
                    if y1 == y2 {
                        return self.double(p1);
                    } else {
                        return RefPoint::Infinity;
                    }
                }
                let dy = mod_sub(y2, y1, &self.p);
                let dx = mod_sub(x2, x1, &self.p);
                let inv_dx = mod_inv(&dx, &self.p).expect("x2 - x1 invertible mod prime p");
                let lambda = mod_mul(&dy, &inv_dx, &self.p);

                let x3 = mod_sub(
                    &mod_sub(&mod_mul(&lambda, &lambda, &self.p), x1, &self.p),
                    x2,
                    &self.p,
                );
                let y3 = mod_sub(
                    &mod_mul(&lambda, &mod_sub(x1, &x3, &self.p), &self.p),
                    y1,
                    &self.p,
                );
                RefPoint::Affine { x: x3, y: y3 }
            }
        }
    }

    pub fn scalar_mul(&self, k: &BigUint, pt: &RefPoint) -> RefPoint {
        if *k == BigUint::ZERO || matches!(pt, RefPoint::Infinity) {
            return RefPoint::Infinity;
        }
        let mut acc = RefPoint::Infinity;
        let bits = k.bits();
        for i in (0..bits).rev() {
            acc = self.double(&acc);
            if k.bit(i) {
                acc = self.add(&acc, pt);
            }
        }
        acc
    }

    #[allow(dead_code)]
    pub fn scalar_mul_signed(&self, k: &BigInt, pt: &RefPoint) -> RefPoint {
        match k.sign() {
            Sign::NoSign => RefPoint::Infinity,
            Sign::Plus => self.scalar_mul(&k.magnitude().clone(), pt),
            Sign::Minus => {
                let pos = self.scalar_mul(&k.magnitude().clone(), pt);
                self.neg(&pos)
            }
        }
    }
}
