//! Special-form base-field elements for the Finney primes `p = 2^k - c`.
//!
//! This is the field representation libsecp256k1 uses for `p = 2^256 - 2^32 - 977`
//! (`field_5x52`): limbs narrower than a machine word, a multiplication that folds the high
//! half back with the small constant `c`, and cheap additions that never ripple a carry
//! through the whole number.
//!
//! | curve      | limbs | limb widths            |
//! |------------|-------|------------------------|
//! | Finney-384 | 7     | 6 x 55 bits, 1 x 54    |
//! | Finney-512 | 9     | 8 x 57 bits, 1 x 56    |
//!
//! # What is machine-generated and what is not
//!
//! Every operation on limbs is generated and formally verified by fiat-crypto
//! (`scripts/regen-fiat.sh`, `src/fiat/fp*_dettman.rs` and `src/fiat/fp*_solinas.rs`):
//!
//! - `mul`, `square`: `dettman-multiplication`, the algorithm of libsecp256k1's 5x52 field;
//! - `carry`, `add`, `sub`, `opp`, `to_bytes`, `from_bytes`: `unsaturated-solinas` over the
//!   same limb weights.
//!
//! The hand-written part is this file: it composes those functions, and it adds the zero
//! test, the canonical-encoding check, constant-time selection, fixed exponent chains for
//! inversion and square roots, and the RustCrypto trait plumbing.
//!
//! # Representation invariant
//!
//! A field element always holds limbs inside fiat-crypto's *tight* bounds: every limb is
//! `<= 2^w` for its width `w`. Values are **not** kept canonical: a tight element may
//! represent any integer below `2p`, so the same residue can have two limb patterns.
//!
//! - `add`, `sub`, `opp` need tight inputs and return *loose* limbs (up to `3 * 2^w`); the
//!   wrappers below always follow them with `carry`, which returns tight limbs.
//! - `mul`, `square` accept limbs up to about `2^(w+1)`, so tight inputs are valid. Their
//!   outputs are inside the loose bounds but not the tight ones, so they are followed by
//!   `carry` as well.
//! - `from_bytes` returns tight limbs for any byte string and `to_bytes` returns the
//!   canonical residue, so byte encodings are always unique.
//!
//! Because of that invariant the residue zero has exactly two limb patterns, all-zero limbs
//! and the limbs of `p` itself (see `is_zero`), which gives a zero test — and with one
//! subtraction an equality test — without a full canonical reduction.

/// Decode an even-length big-endian hex string into `N` little-endian bytes.
///
/// # Panics
///
/// If the string is not exactly `2 * N` hex digits. Only meant for constants, where the
/// panic is a compile error.
#[allow(clippy::panic)] // compile-time constant decoding, mirrors `primefield`'s `from_hex_vartime`
pub(crate) const fn le_bytes_from_be_hex<const N: usize>(hex: &str) -> [u8; N] {
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("invalid hex digit in field element constant"),
        }
    }

    let digits = hex.as_bytes();
    assert!(
        digits.len() == 2 * N,
        "field element hex constant has the wrong length"
    );

    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[N - 1 - i] = (nibble(digits[2 * i]) << 4) | nibble(digits[2 * i + 1]);
        i += 1;
    }
    out
}

/// Define a base-field element type over fiat-crypto's special-form limb arithmetic.
///
/// See the module documentation for the representation and its invariant.
macro_rules! solinas_field_element {
    (
        name: $fe:ident,
        params: $params:ty,
        uint: $uint:ty,
        repr: $repr:ty,
        modulus: $modulus:expr,
        limbs: $n:expr,
        byte_len: $len:expr,
        num_bits: $bits:expr,
        multiplicative_generator: $generator:expr,
        chain: $chain:ident,
        tight: $tight:ident,
        loose: $loose:ident,
        carry: $carry:ident,
        add: $add:ident,
        sub: $sub:ident,
        opp: $opp:ident,
        to_bytes: $to_bytes:ident,
        from_bytes: $from_bytes:ident,
        mul: $mul:ident,
        square: $square:ident,
        doc: $doc:expr
    ) => {
        #[doc = $doc]
        ///
        /// Stored as unsaturated limbs of the special-form prime; see `field_solinas.rs` for
        /// the representation invariant. Byte encodings are always canonical.
        #[derive(Clone, Copy)]
        pub struct $fe([u64; $n]);

        impl $fe {
            /// Zero element.
            pub const ZERO: Self = Self([0u64; $n]);

            /// Multiplicative identity.
            pub const ONE: Self = Self::from_u64(1);

            /// Limbs of the modulus `p`. Together with all-zero limbs this is the only
            /// tight limb pattern whose value is `0 mod p` (see [`Self::is_zero`]).
            const MODULUS_LIMBS: [u64; $n] = Self::from_le_bytes_reduced(
                &$crate::field_solinas::le_bytes_from_be_hex::<{ $len }>(
                    <$params as ::primefield::MontyFieldParams<{ <$uint>::LIMBS }>>::MODULUS_HEX,
                ),
            )
            .0;

            /// `(p + 1) / 4`, the square-root exponent for `p == 3 (mod 4)`.
            const SQRT_CHAIN: $crate::pow_chain::OnesTail = $crate::pow_chain::OnesTail::of(
                &($modulus)
                    .as_ref()
                    .wrapping_add(&<$uint>::ONE)
                    .shr_vartime(2),
            );

            /// `p - 2`, the Fermat inversion exponent.
            const INVERT_CHAIN: $crate::pow_chain::OnesTail = $crate::pow_chain::OnesTail::of(
                &($modulus).as_ref().wrapping_sub(&<$uint>::from_u8(2)),
            );

            /// Interpret `le` as a little-endian integer and return it modulo `p`.
            ///
            /// fiat-crypto's `from_bytes` only slices bits into limbs, so the result is tight
            /// for every input and is the input itself when the input is `< p`.
            #[inline]
            const fn from_le_bytes_reduced(le: &[u8; $len]) -> Self {
                let mut out = $tight([0u64; $n]);
                $from_bytes(&mut out, le);
                Self(out.0)
            }

            /// Decode a little-endian integer, accepting it only if it is canonical (`< p`).
            ///
            /// The input is canonical exactly when re-encoding the decoded element reproduces
            /// it, because `to_bytes` always writes the canonical residue.
            #[inline]
            fn from_le_bytes_checked(le: &[u8; $len]) -> ::subtle::CtOption<Self> {
                let fe = Self::from_le_bytes_reduced(le);
                let canonical = fe.to_le_bytes();
                let mut diff = 0u8;
                let mut i = 0;
                while i < $len {
                    diff |= canonical[i] ^ le[i];
                    i += 1;
                }
                ::subtle::CtOption::new(fe, ::subtle::ConstantTimeEq::ct_eq(&diff, &0u8))
            }

            /// Canonical little-endian encoding of the residue.
            #[inline]
            #[allow(
                clippy::wrong_self_convention,
                reason = "by-value `self` would copy a possibly secret element to an unwiped stack slot"
            )]
            const fn to_le_bytes(&self) -> [u8; $len] {
                let mut out = [0u8; $len];
                $to_bytes(&mut out, &$tight(self.0));
                out
            }

            /// Bring loose limbs back inside the tight bounds.
            #[inline]
            const fn carry(limbs: &$loose) -> Self {
                let mut out = $tight([0u64; $n]);
                $carry(&mut out, limbs);
                Self(out.0)
            }

            /// Decode a field element from its canonical big-endian byte representation.
            ///
            /// Returns `None` for values `>= p`.
            #[inline]
            pub fn from_bytes(repr: &$repr) -> ::subtle::CtOption<Self> {
                let mut le: [u8; $len] = (*repr).into();
                le.reverse();
                Self::from_le_bytes_checked(&le)
            }

            /// Decode a field element from a canonical big-endian byte slice of the exact
            /// field size.
            #[inline]
            #[must_use]
            pub fn from_slice(slice: &[u8]) -> Option<Self> {
                let repr = <$repr>::try_from(slice).ok()?;
                Self::from_bytes(&repr).into()
            }

            /// Decode a field element from big-endian hex. Intended for constants.
            ///
            /// # Panics
            ///
            /// If the string is malformed, has the wrong length, or encodes a value `>= p`.
            /// In a `const` context those are compile errors.
            #[must_use]
            pub const fn from_hex_vartime(hex: &str) -> Self {
                let le = $crate::field_solinas::le_bytes_from_be_hex::<{ $len }>(hex);
                let fe = Self::from_le_bytes_reduced(&le);
                let canonical = fe.to_le_bytes();
                let mut i = 0;
                while i < $len {
                    assert!(
                        canonical[i] == le[i],
                        "field element constant must be smaller than the modulus"
                    );
                    i += 1;
                }
                fe
            }

            /// Convert an integer into a field element, returning `None` if it is `>= p`.
            #[inline]
            #[must_use]
            pub fn from_uint(uint: &$uint) -> ::subtle::CtOption<Self> {
                let le: [u8; $len] = uint.to_le_bytes().into();
                Self::from_le_bytes_checked(&le)
            }

            /// Convert a `u64` into a field element.
            #[inline]
            #[must_use]
            pub const fn from_u64(w: u64) -> Self {
                let word = w.to_le_bytes();
                let mut le = [0u8; $len];
                let mut i = 0;
                while i < 8 {
                    le[i] = word[i];
                    i += 1;
                }
                Self::from_le_bytes_reduced(&le)
            }

            /// Reduce any big-endian unsigned integer of the field size modulo `p` in
            /// constant time (`int_from_bytes(bytes) mod p`).
            #[inline]
            #[must_use]
            pub fn reduce_bytes(bytes: &[u8; $len]) -> Self {
                let mut le = *bytes;
                le.reverse();
                Self::from_le_bytes_reduced(&le)
            }

            /// Canonical big-endian byte representation.
            #[inline]
            #[must_use]
            pub fn to_bytes(self) -> $repr {
                let mut bytes = self.to_le_bytes();
                bytes.reverse();
                bytes.into()
            }

            /// The canonical residue as an integer in `[0, p)`.
            #[inline]
            #[must_use]
            pub const fn to_canonical(self) -> $uint {
                <$uint>::from_le_slice(&self.to_le_bytes())
            }

            /// Determine if this element is odd in its canonical representation.
            #[inline]
            #[must_use]
            pub fn is_odd(&self) -> ::subtle::Choice {
                ::subtle::Choice::from(self.to_le_bytes()[0] & 1)
            }

            /// Determine if this element is even in its canonical representation.
            #[inline]
            #[must_use]
            pub fn is_even(&self) -> ::subtle::Choice {
                !self.is_odd()
            }

            /// Determine if this element is zero.
            ///
            /// A tight element has value `V < 2p`, so `V == 0 (mod p)` means `V` is `0` or
            /// `p`. Zero has only the all-zero limb pattern. `p` has only its canonical
            /// digits: a second tight pattern for the same integer needs some limb equal to
            /// `2^w` in place of a canonical digit `0` (with a carry into the next limb),
            /// and no digit of `p = 2^k - c` is zero. So comparing against those two
            /// patterns is exact, and it is constant time.
            #[inline]
            #[must_use]
            pub fn is_zero(&self) -> ::subtle::Choice {
                let mut any = 0u64;
                let mut differs_from_p = 0u64;
                let mut i = 0;
                while i < $n {
                    any |= self.0[i];
                    differs_from_p |= self.0[i] ^ Self::MODULUS_LIMBS[i];
                    i += 1;
                }
                ::subtle::ConstantTimeEq::ct_eq(&any, &0u64)
                    | ::subtle::ConstantTimeEq::ct_eq(&differs_from_p, &0u64)
            }

            /// Add elements.
            #[inline]
            #[must_use]
            pub const fn add(&self, rhs: &Self) -> Self {
                let mut out = $loose([0u64; $n]);
                $add(&mut out, &$tight(self.0), &$tight(rhs.0));
                Self::carry(&out)
            }

            /// Double element (add it to itself).
            #[inline]
            #[must_use]
            pub const fn double(&self) -> Self {
                self.add(self)
            }

            /// Subtract elements.
            #[inline]
            #[must_use]
            pub const fn sub(&self, rhs: &Self) -> Self {
                let mut out = $loose([0u64; $n]);
                $sub(&mut out, &$tight(self.0), &$tight(rhs.0));
                Self::carry(&out)
            }

            /// Negate element.
            #[inline]
            #[must_use]
            pub const fn neg(&self) -> Self {
                let mut out = $loose([0u64; $n]);
                $opp(&mut out, &$tight(self.0));
                Self::carry(&out)
            }

            /// Multiply elements.
            #[inline]
            #[must_use]
            pub const fn multiply(&self, rhs: &Self) -> Self {
                let mut out = [0u64; $n];
                $mul(&mut out, &self.0, &rhs.0);
                Self::carry(&$loose(out))
            }

            /// Compute modular square.
            #[inline]
            #[must_use]
            pub const fn square(&self) -> Self {
                let mut out = [0u64; $n];
                $square(&mut out, &self.0);
                Self::carry(&$loose(out))
            }

            /// Returns `self^(2^n) mod p`. Variable time in the public repetition count `n`.
            #[must_use]
            pub const fn sqn_vartime(&self, n: usize) -> Self {
                let mut x = *self;
                let mut i = 0;
                while i < n {
                    x = x.square();
                    i += 1;
                }
                x
            }

            /// Returns `self^exp mod p`.
            ///
            /// Variable time with respect to the exponent, which must be public.
            #[must_use]
            pub const fn pow_vartime<const RHS_LIMBS: usize>(
                &self,
                exp: &::elliptic_curve::bigint::Uint<RHS_LIMBS>,
            ) -> Self {
                let mut acc = Self::ONE;
                let mut i = exp.bit_width_vartime();
                while i > 0 {
                    i -= 1;
                    acc = acc.square();
                    if exp.bit_vartime(i) {
                        acc = acc.multiply(self);
                    }
                }
                acc
            }

            /// Field inversion `self^(p - 2)` as a `const fn`. Maps zero to zero.
            ///
            /// Constant time: a fixed chain of squarings and multiplications.
            #[must_use]
            pub const fn const_invert(&self) -> Self {
                self.pow_ones_tail(&Self::INVERT_CHAIN)
            }

            /// Compute field inversion `1 / self` in constant time (`None` for zero).
            #[must_use]
            pub fn invert(&self) -> ::subtle::CtOption<Self> {
                ::subtle::CtOption::new(self.const_invert(), !self.is_zero())
            }

            /// Compute field inversion `1 / self` in variable time (`None` for zero).
            ///
            /// **Security Warning:** variable time; only for public values.
            #[inline]
            #[must_use]
            pub fn invert_vartime(&self) -> ::subtle::CtOption<Self> {
                self.invert_vartime_fast()
            }

            /// Variable-time field inversion (`1 / self`) through `crypto-bigint`'s
            /// `safegcd` on the canonical integer.
            ///
            /// **Security Warning:** variable time; strictly for public curve coordinates.
            #[must_use]
            pub(crate) fn invert_vartime_fast(&self) -> ::subtle::CtOption<Self> {
                let monty =
                    ::primefield::MontyFieldElement::<$params, { <$uint>::LIMBS }>::from_uint_reduced(
                        &self.to_canonical(),
                    );
                monty.invert_vartime().map(|inverse| {
                    let le: [u8; $len] = inverse.to_canonical().to_le_bytes().into();
                    Self::from_le_bytes_reduced(&le)
                })
            }

            /// Compute the modular square root `self^((p + 1) / 4) mod p` in constant time,
            /// returning `None` when `self` is not a square.
            #[must_use]
            pub fn sqrt(&self) -> ::subtle::CtOption<Self> {
                let candidate = self.pow_ones_tail(&Self::SQRT_CHAIN);
                ::subtle::CtOption::new(
                    candidate,
                    ::subtle::ConstantTimeEq::ct_eq(&candidate.square(), self),
                )
            }
        }

        /// Working value of a multiplication chain: limbs inside the *input* bounds of the
        /// generated `mul` / `square`.
        ///
        /// fiat-crypto proves that the outputs of `mul` and `square` satisfy those same input
        /// bounds (and the loose bounds `carry` accepts), and tight limbs satisfy them too.
        /// A chain made only of multiplications and squarings can therefore skip the
        /// intermediate `carry` and reduce once at the end, which is what the fixed
        /// exponentiations for inversion and square roots do.
        #[derive(Clone, Copy)]
        struct $chain([u64; $n]);

        impl $chain {
            #[inline]
            const fn square(&self) -> Self {
                let mut out = [0u64; $n];
                $square(&mut out, &self.0);
                Self(out)
            }

            #[inline]
            const fn multiply(&self, rhs: &Self) -> Self {
                let mut out = [0u64; $n];
                $mul(&mut out, &self.0, &rhs.0);
                Self(out)
            }
        }

        $crate::pow_chain::impl_pow_ones_tail!($chain);

        impl $fe {
            /// Compute `self^e` for a fixed public exponent (see `crate::pow_chain`).
            #[must_use]
            pub(crate) const fn pow_ones_tail(&self, e: &$crate::pow_chain::OnesTail) -> Self {
                Self::carry(&$loose($chain(self.0).pow_ones_tail(e).0))
            }
        }

        impl ::primefield::common::Generate for $fe {
            fn try_generate_from_rng<R: ::primefield::rand_core::TryCryptoRng + ?Sized>(
                rng: &mut R,
            ) -> ::core::result::Result<Self, R::Error> {
                <Self as ::ff::Field>::try_random(rng)
            }
        }

        impl ::ff::Field for $fe {
            const ZERO: Self = Self::ZERO;
            const ONE: Self = Self::ONE;

            fn try_random<R: ::primefield::rand_core::TryRng + ?Sized>(
                rng: &mut R,
            ) -> ::core::result::Result<Self, R::Error> {
                // Rejection sampling over canonical encodings, as `primefield` does.
                let mut bytes = <$repr>::default();
                loop {
                    rng.try_fill_bytes(&mut bytes)?;
                    if let Some(fe) = Self::from_bytes(&bytes).into() {
                        return Ok(fe);
                    }
                }
            }

            fn is_zero(&self) -> ::subtle::Choice {
                Self::is_zero(self)
            }

            fn square(&self) -> Self {
                Self::square(self)
            }

            fn double(&self) -> Self {
                Self::double(self)
            }

            fn invert(&self) -> ::subtle::CtOption<Self> {
                Self::invert(self)
            }

            fn sqrt(&self) -> ::subtle::CtOption<Self> {
                Self::sqrt(self)
            }

            fn sqrt_ratio(num: &Self, div: &Self) -> (::subtle::Choice, Self) {
                ::ff::helpers::sqrt_ratio_generic(num, div)
            }
        }

        impl ::ff::PrimeField for $fe {
            type Repr = $repr;

            const MODULUS: &'static str =
                <$params as ::primefield::MontyFieldParams<{ <$uint>::LIMBS }>>::MODULUS_HEX;
            const NUM_BITS: u32 = $bits;
            const CAPACITY: u32 = $bits - 1;
            const TWO_INV: Self = Self::from_u64(2).const_invert();
            const MULTIPLICATIVE_GENERATOR: Self = Self::from_u64($generator);
            // `p == 3 (mod 4)`: `p - 1 = 2 * t` with `t` odd, so the 2-adicity is 1 and the
            // root of unity of order 2 is `-1`, which is its own inverse.
            const S: u32 = 1;
            const ROOT_OF_UNITY: Self = Self::ONE.neg();
            const ROOT_OF_UNITY_INV: Self = Self::ONE.neg();
            const DELTA: Self = Self::from_u64($generator).square();

            #[inline]
            fn from_repr(bytes: Self::Repr) -> ::subtle::CtOption<Self> {
                Self::from_bytes(&bytes)
            }

            #[inline]
            fn to_repr(&self) -> Self::Repr {
                self.to_bytes()
            }

            #[inline]
            fn is_odd(&self) -> ::subtle::Choice {
                Self::is_odd(self)
            }
        }

        impl ::primefield::FieldExt for $fe {}

        impl ::primefield::PrimeFieldExt for $fe {
            const REPR_ENDIANNESS: ::primefield::ByteOrder = ::primefield::ByteOrder::BigEndian;
        }

        ::primefield::field_op!($fe, Add, add, add);
        ::primefield::field_op!($fe, Sub, sub, sub);
        ::primefield::field_op!($fe, Mul, mul, multiply);

        impl ::core::ops::AddAssign<$fe> for $fe {
            #[inline]
            fn add_assign(&mut self, other: $fe) {
                *self = Self::add(self, &other);
            }
        }

        impl ::core::ops::AddAssign<&$fe> for $fe {
            #[inline]
            fn add_assign(&mut self, other: &$fe) {
                *self = Self::add(self, other);
            }
        }

        impl ::core::ops::SubAssign<$fe> for $fe {
            #[inline]
            fn sub_assign(&mut self, other: $fe) {
                *self = Self::sub(self, &other);
            }
        }

        impl ::core::ops::SubAssign<&$fe> for $fe {
            #[inline]
            fn sub_assign(&mut self, other: &$fe) {
                *self = Self::sub(self, other);
            }
        }

        impl ::core::ops::MulAssign<$fe> for $fe {
            #[inline]
            fn mul_assign(&mut self, other: $fe) {
                *self = Self::multiply(self, &other);
            }
        }

        impl ::core::ops::MulAssign<&$fe> for $fe {
            #[inline]
            fn mul_assign(&mut self, other: &$fe) {
                *self = Self::multiply(self, other);
            }
        }

        impl ::core::ops::Neg for $fe {
            type Output = $fe;

            #[inline]
            fn neg(self) -> $fe {
                <$fe>::neg(&self)
            }
        }

        impl ::core::ops::Neg for &$fe {
            type Output = $fe;

            #[inline]
            fn neg(self) -> $fe {
                <$fe>::neg(self)
            }
        }

        impl ::core::fmt::Debug for $fe {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                write!(f, "{}(0x", stringify!($fe))?;
                for byte in self.to_bytes() {
                    write!(f, "{byte:02X}")?;
                }
                write!(f, ")")
            }
        }

        impl Default for $fe {
            fn default() -> Self {
                Self::ZERO
            }
        }

        impl Eq for $fe {}

        impl PartialEq for $fe {
            fn eq(&self, rhs: &Self) -> bool {
                ::subtle::ConstantTimeEq::ct_eq(self, rhs).into()
            }
        }

        impl From<u32> for $fe {
            fn from(n: u32) -> $fe {
                Self::from_u64(u64::from(n))
            }
        }

        impl From<u64> for $fe {
            fn from(n: u64) -> $fe {
                Self::from_u64(n)
            }
        }

        impl From<u128> for $fe {
            fn from(n: u128) -> $fe {
                let mut le = [0u8; $len];
                le[..16].copy_from_slice(&n.to_le_bytes());
                Self::from_le_bytes_reduced(&le)
            }
        }

        impl From<$fe> for $repr {
            fn from(fe: $fe) -> Self {
                fe.to_bytes()
            }
        }

        impl From<&$fe> for $repr {
            fn from(fe: &$fe) -> Self {
                fe.to_bytes()
            }
        }

        impl From<$fe> for $uint {
            fn from(fe: $fe) -> $uint {
                fe.to_canonical()
            }
        }

        impl From<&$fe> for $uint {
            fn from(fe: &$fe) -> $uint {
                fe.to_canonical()
            }
        }

        impl TryFrom<$uint> for $fe {
            type Error = ::primefield::Error;

            fn try_from(w: $uint) -> ::primefield::Result<Self> {
                Self::try_from(&w)
            }
        }

        impl TryFrom<&$uint> for $fe {
            type Error = ::primefield::Error;

            fn try_from(w: &$uint) -> ::primefield::Result<Self> {
                Self::from_uint(w).into_option().ok_or(::primefield::Error)
            }
        }

        impl ::core::iter::Sum for $fe {
            fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
                iter.fold(Self::ZERO, |acc, x| Self::add(&acc, &x))
            }
        }

        impl<'a> ::core::iter::Sum<&'a $fe> for $fe {
            fn sum<I: Iterator<Item = &'a $fe>>(iter: I) -> Self {
                iter.fold(Self::ZERO, |acc, x| Self::add(&acc, x))
            }
        }

        impl ::core::iter::Product for $fe {
            fn product<I: Iterator<Item = Self>>(iter: I) -> Self {
                iter.fold(Self::ONE, |acc, x| Self::multiply(&acc, &x))
            }
        }

        impl<'a> ::core::iter::Product<&'a $fe> for $fe {
            fn product<I: Iterator<Item = &'a Self>>(iter: I) -> Self {
                iter.fold(Self::ONE, |acc, x| Self::multiply(&acc, x))
            }
        }

        impl ::elliptic_curve::bigint::Invert for $fe {
            type Output = ::subtle::CtOption<Self>;

            fn invert(&self) -> ::subtle::CtOption<Self> {
                Self::invert(self)
            }

            fn invert_vartime(&self) -> ::subtle::CtOption<Self> {
                Self::invert_vartime_fast(self)
            }
        }

        impl ::elliptic_curve::bigint::modular::Retrieve for $fe {
            type Output = $uint;

            fn retrieve(&self) -> $uint {
                self.to_canonical()
            }
        }

        impl ::subtle::ConditionallySelectable for $fe {
            #[inline]
            fn conditional_select(a: &Self, b: &Self, choice: ::subtle::Choice) -> Self {
                let mut out = [0u64; $n];
                let mut i = 0;
                while i < $n {
                    out[i] = <u64 as ::subtle::ConditionallySelectable>::conditional_select(
                        &a.0[i], &b.0[i], choice,
                    );
                    i += 1;
                }
                Self(out)
            }
        }

        impl ::subtle::ConstantTimeEq for $fe {
            /// Two tight elements are congruent exactly when their difference is zero.
            #[inline]
            fn ct_eq(&self, other: &Self) -> ::subtle::Choice {
                Self::sub(self, other).is_zero()
            }
        }

        impl ::zeroize::DefaultIsZeroes for $fe {}
    };
}

pub(crate) use solinas_field_element;
