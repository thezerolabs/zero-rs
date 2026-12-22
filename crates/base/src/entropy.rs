//! Injectable cryptographic randomness for production and deterministic simulation.
//!
//! Production callers pass [`OsEntropy`], which draws directly from the
//! operating system via `getrandom`. Deterministic simulations pass [`SimRng`],
//! which wraps [`Rng`] so operations that consume [`Entropy`] are bit-for-bit
//! repeatable for a given seed. AWS-LC public-key operations whose underlying
//! implementations use internal RNG or hedged randomness are not reproducible
//! from [`SimRng`] and take no [`Entropy`] parameter:
//! `Es256KeyPair::{sign, sign_asn1}`, `Rs256KeyPair::{generate, generate_2048,
//! sign}`, and `MlDsa65KeyPair::sign` (see `zero-rs-wire::crypto`).

use std::fmt;
use std::sync::{Arc, Mutex};

use crate::Rng;

/// Failure to obtain random bytes from an [`Entropy`] source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntropyError {
    code: u32,
}

impl EntropyError {
    /// Creates an error carrying an implementation-defined numeric code.
    pub const fn new(code: u32) -> EntropyError {
        EntropyError { code }
    }

    /// The underlying numeric error code, or `0` when none was supplied.
    pub const fn code(self) -> u32 {
        self.code
    }
}

impl fmt::Display for EntropyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.code == 0 {
            f.write_str("entropy source failed")
        } else {
            write!(f, "entropy source failed (code {})", self.code)
        }
    }
}

impl std::error::Error for EntropyError {}

/// An injectable source of random bytes.
///
/// Implementations are `Send + Sync` so one source can be shared across worker
/// threads, listeners, and simulated hosts without relying on process-global
/// operating-system randomness inside deterministic simulations.
pub trait Entropy: Send + Sync {
    /// Fills `dest` with random bytes.
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), EntropyError>;

    /// Draws a fixed-size array of random bytes.
    fn array<const N: usize>(&self) -> Result<[u8; N], EntropyError>
    where
        Self: Sized,
    {
        let mut buf = [0u8; N];
        self.fill_bytes(&mut buf)?;
        Ok(buf)
    }

    /// Draws a random `u64`.
    fn next_u64(&self) -> Result<u64, EntropyError> {
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    /// Draws a random `u128`.
    fn next_u128(&self) -> Result<u128, EntropyError> {
        let mut buf = [0u8; 16];
        self.fill_bytes(&mut buf)?;
        Ok(u128::from_le_bytes(buf))
    }
}

impl<T: Entropy + ?Sized> Entropy for &T {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
        (**self).fill_bytes(dest)
    }
}

impl<T: Entropy + ?Sized> Entropy for Box<T> {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
        (**self).fill_bytes(dest)
    }
}

impl<T: Entropy + ?Sized> Entropy for Arc<T> {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
        (**self).fill_bytes(dest)
    }
}

/// Operating-system cryptographic randomness backed by `getrandom`.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsEntropy;

impl OsEntropy {
    /// Creates an operating-system entropy source.
    pub const fn new() -> OsEntropy {
        OsEntropy
    }
}

impl Entropy for OsEntropy {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
        getrandom::fill(dest)
            .map_err(|err| EntropyError::new(err.raw_os_error().unwrap_or(1) as u32))
    }
}

/// Seeded, deterministic entropy source for `zero-rs-sim` and tests.
///
/// **Not for production secrets.** Repeated runs with the same seed produce
/// identical byte streams on every platform.
#[derive(Debug)]
pub struct SimRng {
    seed: u64,
    inner: Mutex<Rng>,
}

impl SimRng {
    /// Creates a deterministic entropy source initialized with `seed`.
    pub fn new(seed: u64) -> SimRng {
        SimRng {
            seed,
            inner: Mutex::new(Rng::new(seed)),
        }
    }

    /// Wraps an existing seeded [`Rng`].
    pub fn from_rng(rng: Rng) -> SimRng {
        SimRng {
            seed: 0,
            inner: Mutex::new(rng),
        }
    }

    /// Returns the seed this generator was created with (`0` if constructed
    /// with [`SimRng::from_rng`]).
    pub const fn seed(&self) -> u64 {
        self.seed
    }

    /// Splits off an independent child [`SimRng`] derived deterministically
    /// from the current state.
    pub fn fork(&self) -> SimRng {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let child_seed = guard.next_u64();
        SimRng::new(child_seed)
    }
}

impl Entropy for SimRng {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.fill(dest);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sim_rng_is_bit_for_bit_deterministic() {
        let a = SimRng::new(0x5eed_cafe);
        let b = SimRng::new(0x5eed_cafe);
        let c = SimRng::new(0x5eed_caff);

        let a1 = a.array::<32>().unwrap();
        let b1 = b.array::<32>().unwrap();
        let c1 = c.array::<32>().unwrap();
        assert_eq!(a1, b1);
        assert_ne!(a1, c1);

        let af = a.fork();
        let bf = b.fork();
        assert_eq!(af.array::<64>().unwrap(), bf.array::<64>().unwrap());
        assert_eq!(a.next_u128().unwrap(), b.next_u128().unwrap());
    }

    #[test]
    fn os_entropy_fills_non_zero_bytes() {
        let os = OsEntropy::new();
        let buf = os.array::<32>().unwrap();
        assert_ne!(buf, [0u8; 32]);
    }
}
