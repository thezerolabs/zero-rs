//! Measuring the work one input causes, so that a target can hold it to a
//! bound that grows with the input (DX0853).
//!
//! Time is no measure here: the server the targets run on is shared, and a
//! slow moment would look like a slow input. What is counted instead does
//! not depend on the machine: the allocations made while an input runs,
//! and what each target counts for itself, such as the rounds a connection
//! takes to come to rest and the bytes it sends. Work that neither
//! allocates nor moves bytes, such as a scan over bytes already held, is not
//! bounded here: libFuzzer's own `-timeout` catches it only when it hangs.

use zr_base::alloc::Counting;

/// Every fuzz target allocates through this, so that the allocations an
/// input causes can be counted.
#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

/// Runs `f` and counts the allocations it makes.
pub fn counted<R>(f: impl FnOnce() -> R) -> (R, u64) {
    ALLOCATOR.start();
    let result = f();
    (result, ALLOCATOR.stop())
}

/// A limit that grows linearly with what a run was given.
#[derive(Copy, Clone, Debug)]
pub struct Linear {
    /// What any run may take, however little it was given.
    pub base: u64,
    /// What each unit given adds.
    pub per_unit: u64,
}

impl Linear {
    /// The limit for `units` given.
    pub fn at(self, units: u64) -> u64 {
        self.base
            .saturating_add(self.per_unit.saturating_mul(units))
    }

    /// Fails the run if `used` is over the limit for `units` given.
    #[track_caller]
    pub fn check(self, what: &'static str, used: u64, units: u64) {
        note(what, used, units);
        let limit = self.at(units);
        assert!(
            used <= limit,
            "{what}: {used} for {units} given, over the limit of {limit} ({} + {} each)",
            self.base,
            self.per_unit
        );
    }
}

/// Whether the targets should print what they measure: set
/// `ZR_FUZZ_STATS` to see each input's figures, to set the limits by.
pub fn stats_wanted() -> bool {
    use std::sync::OnceLock;
    static WANTED: OnceLock<bool> = OnceLock::new();
    *WANTED.get_or_init(|| std::env::var_os("ZR_FUZZ_STATS").is_some())
}

/// Notes what a run used, when [`stats_wanted`]: whenever a run uses more
/// than any before it with about as much given (the same power of two), the
/// figures are printed, so that a short run shows how the use grows.
pub fn note(what: &'static str, used: u64, units: u64) {
    use std::collections::HashMap;
    use std::sync::Mutex;
    static MOST: Mutex<Option<HashMap<(&'static str, u32), u64>>> = Mutex::new(None);
    if !stats_wanted() {
        return;
    }
    let size = units.checked_ilog2().map_or(0, |b| b + 1);
    let mut most = MOST.lock().unwrap_or_else(|e| e.into_inner());
    let seen = most
        .get_or_insert_with(HashMap::new)
        .entry((what, size))
        .or_insert(0);
    if used > *seen {
        *seen = used;
        eprintln!("zr-fuzz-stats {what}: {used} for {units} given");
    }
}
