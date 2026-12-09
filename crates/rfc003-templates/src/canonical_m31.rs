//! Canonical Mersenne31 (`P = 2^31 - 1`) newtype for RFC-003's optional STARK
//! signature-compression deserialization boundary.
//!
//! Enforces `0 <= value < P` structurally so untrusted `u32` inputs (`P`, `u32::MAX`)
//! can neither panic in debug builds nor silently corrupt field laws in `--release`
//! builds (addressing PR #46).

/// Mersenne31 prime modulus `P = 2^31 - 1 = 2_147_483_647`.
pub const P: u32 = (1u32 << 31) - 1;
pub const P_U64: u64 = P as u64;

/// Strictly canonical element of `GF(2^31 - 1)` guaranteeing `self.0 < P`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct CanonicalM31(u32);

impl CanonicalM31 {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);

    /// Strict constructor for untrusted witness deserialization: returns `None`
    /// whenever `x >= P` (zero panics in debug and release).
    #[inline]
    pub const fn from_canonical(x: u32) -> Option<Self> {
        if x < P {
            Some(Self(x))
        } else {
            None
        }
    }

    /// Total, division-free reduction of any `u32` into `[0, P - 1]`.
    /// Because `u32::MAX = 2*P + 1`, `(x & P) + (x >> 31) <= P + 1`, so one
    /// conditional subtraction yields the exact canonical residue `x % P`.
    #[inline]
    pub const fn from_u32_reduced(x: u32) -> Self {
        let s = (x & P) + (x >> 31);
        if s >= P {
            Self(s - P)
        } else {
            Self(s)
        }
    }

    /// Returns the underlying canonical `u32` in `[0, P - 1]`.
    #[inline]
    pub const fn as_u32(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn add(self, rhs: Self) -> Self {
        let s = (self.0 as u64) + (rhs.0 as u64);
        if s >= P_U64 {
            Self((s - P_U64) as u32)
        } else {
            Self(s as u32)
        }
    }

    #[inline]
    pub const fn neg(self) -> Self {
        if self.0 == 0 {
            Self::ZERO
        } else {
            Self(P - self.0)
        }
    }

    #[inline]
    pub const fn sub(self, rhs: Self) -> Self {
        if rhs.0 <= self.0 {
            Self(self.0 - rhs.0)
        } else {
            Self(((self.0 as u64) + P_U64 - (rhs.0 as u64)) as u32)
        }
    }

    #[inline]
    pub const fn mul(self, rhs: Self) -> Self {
        // Because self.0 < P and rhs.0 < P, prod <= (P - 1)^2 < 2^62.
        let prod = (self.0 as u64) * (rhs.0 as u64);
        let s1 = (prod & P_U64) + (prod >> 31);
        let s2 = (s1 & P_U64) + (s1 >> 31);
        if s2 >= P_U64 {
            Self((s2 - P_U64) as u32)
        } else {
            Self(s2 as u32)
        }
    }

    pub const fn pow(mut self, mut exp: u32) -> Self {
        let mut acc = Self::ONE;
        while exp > 0 {
            if (exp & 1) == 1 {
                acc = acc.mul(self);
            }
            self = self.mul(self);
            exp >>= 1;
        }
        acc
    }

    /// Multiplicative inverse via Fermat's Little Theorem (`None` iff `self == ZERO`).
    pub const fn inv(self) -> Option<Self> {
        if self.0 == 0 {
            None
        } else {
            Some(self.pow(P - 2))
        }
    }
}
