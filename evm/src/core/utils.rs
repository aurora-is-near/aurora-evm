use core::cmp::Ordering;
use core::ops::{Div, Rem};
use primitive_types::U256;

/// Precalculated `usize::MAX` for `U256`
#[allow(clippy::as_conversions)]
pub const USIZE_MAX: U256 = U256([usize::MAX as u64, 0, 0, 0]);
/// Precalculated `u64::MAX` for `U256`
pub const U64_MAX: U256 = U256([u64::MAX, 0, 0, 0]);
/// Precalculated `zero` value for `U256`
pub const U256_ZERO: U256 = U256::zero();
/// Precalculated `one` value for `U256`
pub const U256_ONE: U256 = U256::one();
/// Precalculated `32` value for `U256`
pub const U256_VALUE_32: U256 = U256([32, 0, 0, 0]);
/// Precalculated `256` value for `U256`
pub const U256_VALUE_256: U256 = U256([256, 0, 0, 0]);

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum Sign {
    Plus,
    Minus,
    Zero,
}

const SIGN_BIT_MASK: U256 = U256([
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x7fff_ffff_ffff_ffff,
]);

/// A signed EVM word in the range `-2^255..=2^255 - 1`.
///
/// Convert to and from a two's-complement [`U256`] with [`From`]. Only zero
/// has [`Sign::Zero`], and only the minimum value has magnitude `2^255`.
/// Division truncates toward zero; the minimum divided by -1 wraps to itself.
/// A nonzero remainder has the dividend's sign. Both operations return zero
/// for a zero divisor, as specified for `SDIV` and `SMOD`.
///
/// The fields are private so the sign cannot disagree with the magnitude:
/// ```compile_fail
/// use aurora_evm::utils::{I256, Sign};
/// use primitive_types::U256;
///
/// let invalid = I256(Sign::Zero, U256::one());
/// ```
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct I256(Sign, U256);

impl I256 {
    /// Returns the canonical sign and unsigned magnitude, not the two's-complement bits.
    #[must_use]
    pub const fn into_parts(self) -> (Sign, U256) {
        (self.0, self.1)
    }

    /// Zero value of I256.
    #[must_use]
    pub const fn zero() -> Self {
        Self(Sign::Zero, U256_ZERO)
    }

    /// Minimum value of I256.
    #[must_use]
    pub fn min_value() -> Self {
        Self(Sign::Minus, (U256::MAX & SIGN_BIT_MASK) + U256_ONE)
    }

    /// The caller has ruled out zero. `SMOD` checks the raw divisor first so it can
    /// return zero without converting either operand to `I256`.
    #[inline]
    pub(super) fn rem_nonzero(self, divisor: Self) -> Self {
        debug_assert_ne!(divisor.0, Sign::Zero);
        // The remainder is smaller than |divisor| <= 2^255, so it needs no sign mask.
        let r = self.1 % divisor.1;
        if r == U256_ZERO {
            Self::zero()
        } else {
            Self(self.0, r)
        }
    }
}

impl Ord for I256 {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.0, other.0) {
            (Sign::Zero, Sign::Zero) => Ordering::Equal,
            (Sign::Zero | Sign::Minus, Sign::Plus) | (Sign::Minus, Sign::Zero) => Ordering::Less,
            (Sign::Minus, Sign::Minus) => self.1.cmp(&other.1).reverse(),
            (Sign::Zero | Sign::Plus, Sign::Minus) | (Sign::Plus, Sign::Zero) => Ordering::Greater,
            (Sign::Plus, Sign::Plus) => self.1.cmp(&other.1),
        }
    }
}

impl PartialOrd for I256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Default for I256 {
    fn default() -> Self {
        Self::zero()
    }
}

impl From<U256> for I256 {
    fn from(val: U256) -> Self {
        if val == U256_ZERO {
            Self::zero()
        } else if val & SIGN_BIT_MASK == val {
            Self(Sign::Plus, val)
        } else {
            Self(Sign::Minus, !val + U256_ONE)
        }
    }
}

impl From<I256> for U256 {
    fn from(value: I256) -> Self {
        let sign = value.0;
        if sign == Sign::Zero {
            Self::zero()
        } else if sign == Sign::Plus {
            value.1
        } else {
            !value.1 + Self::from(1u64)
        }
    }
}

impl Div for I256 {
    type Output = Self;

    fn div(self, other: Self) -> Self {
        // Only zero has `Sign::Zero`, so the sign alone identifies a zero divisor.
        if other.0 == Sign::Zero {
            return Self::zero();
        }

        if self == Self::min_value() && other.1 == U256_ONE {
            return Self::min_value();
        }

        // The quotient reaches 2^255 only for the minimum divided by 1 or -1, handled
        // above, so it needs no sign mask.
        let d = self.1 / other.1;

        if d == U256_ZERO {
            return Self::zero();
        }

        match (self.0, other.0) {
            (Sign::Zero | Sign::Plus, Sign::Plus | Sign::Zero) | (Sign::Minus, Sign::Minus) => {
                Self(Sign::Plus, d)
            }

            (Sign::Zero | Sign::Plus, Sign::Minus) | (Sign::Minus, Sign::Zero | Sign::Plus) => {
                Self(Sign::Minus, d)
            }
        }
    }
}

impl Rem for I256 {
    type Output = Self;

    fn rem(self, other: Self) -> Self {
        if other.0 == Sign::Zero {
            Self::zero()
        } else {
            self.rem_nonzero(other)
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::utils::{I256, Sign, U256_ONE, U256_ZERO};
    use primitive_types::U256;

    #[test]
    fn signed_words_round_trip_and_compare_consistently() {
        let minimum = U256_ONE << 255;
        let cases = [
            (minimum, Sign::Minus, minimum),
            (U256::MAX, Sign::Minus, U256_ONE),
            (U256_ZERO, Sign::Zero, U256_ZERO),
            (U256_ONE, Sign::Plus, U256_ONE),
            (minimum - 1, Sign::Plus, minimum - 1),
        ];

        for (i, &(word, sign, magnitude)) in cases.iter().enumerate() {
            let value = I256::from(word);

            assert_eq!(value.into_parts(), (sign, magnitude));
            assert_eq!(U256::from(value), word);

            for (j, &(other, _, _)) in cases.iter().enumerate() {
                let other = I256::from(other);

                assert_eq!(value.cmp(&other), i.cmp(&j));
                assert_eq!(value.partial_cmp(&other), Some(i.cmp(&j)));
                assert_eq!(value == other, i == j);
            }
        }
    }

    #[test]
    fn division_and_remainder_preserve_canonical_zero_and_signed_limits() {
        let zero = I256::zero();
        let one = I256::from(U256_ONE);
        let minus_one = I256::from(U256::MAX);
        let min = I256::from(U256_ONE << 255);
        let max = I256::from((U256_ONE << 255) - 1);

        assert_eq!(I256::default(), zero);
        assert_eq!(I256::min_value(), min);
        assert_eq!(min / minus_one, min);
        assert_eq!(min / one, min);
        assert_eq!(min / min, one);
        assert_eq!(max / one, max);
        assert_eq!(max / minus_one, I256::from((U256_ONE << 255) + 1));
        assert_eq!(minus_one / max, zero);
        assert_eq!(min % max, minus_one);
        assert_eq!(max % min, max);
        assert_eq!(min % minus_one, zero);
        assert_eq!(min % min, zero);

        for value in [min, minus_one, zero, one, max] {
            assert_eq!(value / zero, zero);
            assert_eq!(value % zero, zero);
            assert_eq!(zero / value, zero);
            assert_eq!(zero % value, zero);
        }
    }

    #[test]
    fn quotients_and_remainders_of_signed_limits_stay_canonical() {
        let minimum = U256_ONE << 255;
        let words = [
            minimum,
            minimum + 1,
            U256::MAX - 1,
            U256::MAX,
            U256_ZERO,
            U256_ONE,
            U256::from(2),
            minimum - 1,
        ];

        for dividend in words.map(I256::from) {
            for divisor in words.map(I256::from) {
                // Only a canonical value survives the trip through its two's-complement word.
                for result in [dividend / divisor, dividend % divisor] {
                    assert_eq!(I256::from(U256::from(result)), result);
                }
            }
        }
    }
}
