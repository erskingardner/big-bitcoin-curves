//! Addition chains for fixed public exponents of the shape
//! `(2^ones - 1) * 2^tail_bits + tail`.
//!
//! Every curve prime in this crate is `p = 2^k - c` with a small `c`, so the two exponents the
//! base field needs — `(p + 1) / 4` for square roots and `p - 2` for Fermat inversion —
//! are a long run of one bits followed by a short tail. `x^(2^ones - 1)` costs
//! `ones - 1` squarings plus roughly `2 * log2(ones)` multiplications, against one
//! multiplication per set bit for plain square-and-multiply. This is the same kind of
//! chain libsecp256k1 uses for its field square root.

use elliptic_curve::bigint::Uint;

/// A public exponent `e = (2^ones - 1) * 2^tail_bits + tail`, split at the end of its
/// leading run of one bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OnesTail {
    /// Length of the leading run of one bits (always `>= 1`).
    pub(crate) ones: u32,
    /// Number of bits that follow the run (`<= 64`).
    pub(crate) tail_bits: u32,
    /// The trailing `tail_bits` bits of the exponent.
    pub(crate) tail: u64,
}

impl OnesTail {
    /// Split the non-zero public exponent `e`.
    ///
    /// Only evaluated for constants, so the assertions below are compile-time checks.
    pub(crate) const fn of<const LIMBS: usize>(e: &Uint<LIMBS>) -> Self {
        let bits = e.bit_width_vartime();
        assert!(bits > 0, "exponent must be non-zero");

        let mut ones = 0u32;
        while ones < bits && e.bit_vartime(bits - 1 - ones) {
            ones += 1;
        }

        let tail_bits = bits - ones;
        assert!(tail_bits <= 64, "exponent tail must fit into 64 bits");

        let mut tail = 0u64;
        let mut i = tail_bits;
        while i > 0 {
            i -= 1;
            tail = (tail << 1) | (e.bit_vartime(i) as u64);
        }

        Self {
            ones,
            tail_bits,
            tail,
        }
    }
}

/// Adds `pow_ones_tail` to a field element type that provides `const fn square(&self)`
/// and `const fn multiply(&self, &Self)`.
macro_rules! impl_pow_ones_tail {
    ($fe:ty) => {
        impl $fe {
            /// Compute `self^e` for the fixed public exponent
            /// `e = (2^ones - 1) * 2^tail_bits + tail`.
            ///
            /// The sequence of squarings and multiplications is determined by the public
            /// exponent alone, never by the value of `self`.
            #[must_use]
            pub(crate) const fn pow_ones_tail(&self, e: &$crate::pow_chain::OnesTail) -> Self {
                // Invariant: `r == self^(2^m - 1)`. `m` follows the bits of `e.ones` from the
                // top: doubling `m` costs `m` squarings and one multiplication, adding one to
                // `m` costs one squaring and one multiplication.
                let mut r = *self;
                let mut m = 1u32;
                let mut i = 31 - e.ones.leading_zeros();
                while i > 0 {
                    i -= 1;

                    let mut t = r;
                    let mut j = 0u32;
                    while j < m {
                        t = t.square();
                        j += 1;
                    }
                    r = t.multiply(&r);
                    m *= 2;

                    if (e.ones >> i) & 1 == 1 {
                        r = r.square().multiply(self);
                        m += 1;
                    }
                }

                // `m == e.ones`: append the tail bits by plain square-and-multiply.
                let mut i = e.tail_bits;
                while i > 0 {
                    i -= 1;
                    r = r.square();
                    if (e.tail >> i) & 1 == 1 {
                        r = r.multiply(self);
                    }
                }
                r
            }
        }
    };
}

pub(crate) use impl_pow_ones_tail;

#[cfg(test)]
mod tests {
    use super::OnesTail;
    use elliptic_curve::bigint::{U64, U384, U512};

    fn rebuild<const LIMBS: usize>(c: &OnesTail) -> elliptic_curve::bigint::Uint<LIMBS> {
        use elliptic_curve::bigint::Uint;
        let run = Uint::<LIMBS>::ONE
            .shl_vartime(c.ones)
            .wrapping_sub(&Uint::<LIMBS>::ONE);
        run.shl_vartime(c.tail_bits)
            .wrapping_add(&Uint::<LIMBS>::from_u64(c.tail))
    }

    #[test]
    fn splits_small_exponents() {
        assert_eq!(
            OnesTail::of(&U64::from_u64(1)),
            OnesTail {
                ones: 1,
                tail_bits: 0,
                tail: 0
            }
        );
        assert_eq!(
            OnesTail::of(&U64::from_u64(0b1110_0101)),
            OnesTail {
                ones: 3,
                tail_bits: 5,
                tail: 0b0_0101
            }
        );
        assert_eq!(
            OnesTail::of(&U64::from_u64(u64::MAX)),
            OnesTail {
                ones: 64,
                tail_bits: 0,
                tail: 0
            }
        );
    }

    #[test]
    fn secp_exponents_round_trip() {
        let p384 = crate::secp384k1::MODULUS;
        let sqrt384 = p384.as_ref().wrapping_add(&U384::ONE).shr_vartime(2);
        let inv384 = p384.as_ref().wrapping_sub(&U384::from_u8(2));
        let c = OnesTail::of(&sqrt384);
        assert_eq!((c.ones, c.tail_bits, c.tail), (359, 23, 0x001E_E613));
        assert_eq!(rebuild::<{ U384::LIMBS }>(&c), sqrt384);
        let c = OnesTail::of(&inv384);
        assert_eq!((c.ones, c.tail_bits, c.tail), (359, 25, 0x007B_9849));
        assert_eq!(rebuild::<{ U384::LIMBS }>(&c), inv384);

        let p512 = crate::secp512k1::MODULUS;
        let sqrt512 = p512.as_ref().wrapping_add(&U512::ONE).shr_vartime(2);
        let inv512 = p512.as_ref().wrapping_sub(&U512::from_u8(2));
        let c = OnesTail::of(&sqrt512);
        assert_eq!((c.ones, c.tail_bits, c.tail), (485, 25, 0x0047_C6F7));
        assert_eq!(rebuild::<{ U512::LIMBS }>(&c), sqrt512);
        let c = OnesTail::of(&inv512);
        assert_eq!((c.ones, c.tail_bits, c.tail), (485, 27, 0x011F_1BD9));
        assert_eq!(rebuild::<{ U512::LIMBS }>(&c), inv512);
    }

    #[cfg(feature = "finney")]
    #[test]
    fn finney_exponents_round_trip() {
        let p384 = crate::finney384::MODULUS;
        let sqrt384 = p384.as_ref().wrapping_add(&U384::ONE).shr_vartime(2);
        let inv384 = p384.as_ref().wrapping_sub(&U384::from_u8(2));
        let c = OnesTail::of(&sqrt384);
        assert_eq!((c.ones, c.tail_bits, c.tail), (356, 26, 0x00A5_41C0));
        assert_eq!(rebuild::<{ U384::LIMBS }>(&c), sqrt384);
        let c = OnesTail::of(&inv384);
        assert_eq!((c.ones, c.tail_bits, c.tail), (356, 28, 0x0295_06FD));
        assert_eq!(rebuild::<{ U384::LIMBS }>(&c), inv384);

        let p512 = crate::finney512::MODULUS;
        let sqrt512 = p512.as_ref().wrapping_add(&U512::ONE).shr_vartime(2);
        let inv512 = p512.as_ref().wrapping_sub(&U512::from_u8(2));
        let c = OnesTail::of(&sqrt512);
        assert_eq!((c.ones, c.tail_bits, c.tail), (483, 27, 0x0351_32F1));
        assert_eq!(rebuild::<{ U512::LIMBS }>(&c), sqrt512);
        let c = OnesTail::of(&inv512);
        assert_eq!((c.ones, c.tail_bits, c.tail), (483, 29, 0x0D44_CBC1));
        assert_eq!(rebuild::<{ U512::LIMBS }>(&c), inv512);
    }
}
