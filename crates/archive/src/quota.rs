//! Local archive disk bound (`archive_local_max`) and health thresholds.
//!
//! All threshold comparisons use exact 128-bit integer arithmetic with no
//! floating-point rounding.

use std::fmt;

/// Percentage of `archive_local_max` at or above which health becomes
/// [`ArchiveHealth::Degraded`].
pub const DEGRADED_PERCENT: u64 = 80;

/// Percentage of `archive_local_max` at or above which health becomes
/// [`ArchiveHealth::Full`] and a primary refuses new commands with
/// `Overloaded` (cause `archive`).
pub const FULL_PERCENT: u64 = 95;

/// Health state derived from local closed-segment bytes against `archive_local_max`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArchiveHealth {
    /// Local archive usage is strictly below 80% of `archive_local_max`.
    Ok,
    /// Local archive usage is at least 80% and strictly below 95% of `archive_local_max`.
    Degraded,
    /// Local archive usage is at least 95% of `archive_local_max`.
    Full,
}

impl ArchiveHealth {
    /// Returns `true` when below the degraded threshold (`< 80%`).
    pub const fn is_ok(self) -> bool {
        matches!(self, ArchiveHealth::Ok)
    }

    /// Returns `true` when degraded (`>= 80%` and `< 95%`).
    pub const fn is_degraded(self) -> bool {
        matches!(self, ArchiveHealth::Degraded)
    }

    /// Returns `true` when at or above the full threshold (`>= 95%`).
    pub const fn is_full(self) -> bool {
        matches!(self, ArchiveHealth::Full)
    }

    /// Returns `true` when a primary should refuse new commands with
    /// `Overloaded` (cause `archive`) and placement should rank this node last
    /// for leadership.
    pub const fn blocks_primary_writes(self) -> bool {
        matches!(self, ArchiveHealth::Full)
    }
}

impl fmt::Display for ArchiveHealth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ArchiveHealth::Ok => f.write_str("ok"),
            ArchiveHealth::Degraded => f.write_str("degraded"),
            ArchiveHealth::Full => f.write_str("full"),
        }
    }
}

/// Snapshot of local closed-segment usage against the configured local cap.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ArchiveQuota {
    /// Configured `archive_local_max` bound in bytes.
    pub max_bytes: u64,
    /// Total encoded bytes of closed `.zra` segments currently held locally.
    pub local_bytes: u64,
}

impl ArchiveQuota {
    /// Creates a quota snapshot for `(local_bytes, max_bytes)`.
    pub const fn new(local_bytes: u64, max_bytes: u64) -> Self {
        ArchiveQuota {
            max_bytes,
            local_bytes,
        }
    }

    /// Evaluates [`ArchiveHealth`] for arbitrary `(local_bytes, max_bytes)`
    /// using exact `u128` arithmetic. A zero `max_bytes` fails closed as
    /// [`ArchiveHealth::Full`].
    pub const fn health_for(local_bytes: u64, max_bytes: u64) -> ArchiveHealth {
        if max_bytes == 0 {
            return ArchiveHealth::Full;
        }
        let used_scaled = (local_bytes as u128) * 100;
        let limit = max_bytes as u128;
        if used_scaled >= limit * (FULL_PERCENT as u128) {
            ArchiveHealth::Full
        } else if used_scaled >= limit * (DEGRADED_PERCENT as u128) {
            ArchiveHealth::Degraded
        } else {
            ArchiveHealth::Ok
        }
    }

    /// Returns the current health state for this quota snapshot.
    pub const fn health(self) -> ArchiveHealth {
        Self::health_for(self.local_bytes, self.max_bytes)
    }

    /// Returns the health state that would result if `extra_bytes` more were
    /// added locally (saturating at `u64::MAX`).
    pub const fn health_with_extra(self, extra_bytes: u64) -> ArchiveHealth {
        Self::health_for(self.local_bytes.saturating_add(extra_bytes), self.max_bytes)
    }

    /// Returns the remaining bytes below `max_bytes` (zero once at or over cap).
    pub const fn remaining_bytes(self) -> u64 {
        self.max_bytes.saturating_sub(self.local_bytes)
    }

    /// Returns the floor integer usage percentage (`0..`, capped at `u64::MAX`).
    /// Returns `100` when `max_bytes == 0`.
    pub const fn used_percent_floor(self) -> u64 {
        if self.max_bytes == 0 {
            return 100;
        }
        let pct = ((self.local_bytes as u128) * 100) / (self.max_bytes as u128);
        if pct > u64::MAX as u128 {
            u64::MAX
        } else {
            pct as u64
        }
    }
}
