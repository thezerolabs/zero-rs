//! What the scrub of a partition's log, or of the blob store, has done and
//! found, for other threads to read.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use zr_core::ScrubDamage;

/// What a scrub has done and found. Its thread writes it; health and the
/// partition's counters read it.
#[derive(Debug, Default)]
pub(crate) struct ScrubCounts {
    /// Passes made.
    pub(crate) passes: AtomicU64,
    /// Bytes read back and checked.
    pub(crate) bytes: AtomicU64,
    /// Damage found, each counted once.
    pub(crate) damage: AtomicU64,
    /// The latest damage found, oldest first, up to 16.
    found: Mutex<VecDeque<ScrubDamage>>,
}

impl ScrubCounts {
    /// The latest damage found, oldest first.
    pub(crate) fn recent(&self) -> Vec<ScrubDamage> {
        self.found
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .cloned()
            .collect()
    }
}
