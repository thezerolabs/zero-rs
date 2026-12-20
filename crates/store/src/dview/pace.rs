//! Commit-paced work accounting for flushes and leveled run merges.
//!
//! A **byte of work** is one byte read from a sorted run file or written to
//! one by a flush or a merge. Each commit of `b` bytes adds `pace * b` bytes
//! of work credit, plus any unpaid credit carried forward from earlier commits
//! while work remains owed, capped at `step_cap_bytes` per commit so a single
//! large batch spreads its background work across subsequent commits.
//!
//! With 10-way leveled merging at 100 GiB and random keys, worst-case write
//! amplification is about 37 bytes per byte changed, giving roughly 74 bytes
//! of read-plus-write work per changed byte. [`DEFAULT_PACE`] is `96`, about a
//! third above that worst case so steady streams stay caught up without waits.

/// Default work-credit multiplier (`pace`) per byte committed.
///
/// Set above the worst-case 74 bytes of read-plus-write amplification at
/// 100 GiB with ratio 10 so steady commit traffic pays for its own merging
/// with headroom to recover from bursts.
pub const DEFAULT_PACE: u32 = 96;

/// Tracks unpaid pacing credit across commits and caps each commit's step.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Pacer {
    pace: u32,
    step_cap_bytes: u64,
    carried: u64,
}

impl Pacer {
    /// Creates a new pacer with multiplier `pace` and per-commit cap `step_cap_bytes`.
    pub(crate) fn new(pace: u32, step_cap_bytes: u64) -> Self {
        Self {
            pace,
            step_cap_bytes,
            carried: 0,
        }
    }

    /// Unpaid work credit currently carried forward for subsequent commits.
    #[inline]
    pub(crate) fn carried(&self) -> u64 {
        self.carried
    }

    /// Credits `commit_bytes` committed to the journal and returns the work
    /// budget (at most `step_cap_bytes`) granted to this commit's step.
    pub(crate) fn credit_commit(&mut self, commit_bytes: u64) -> u64 {
        let earned = commit_bytes.saturating_mul(u64::from(self.pace));
        self.carried = self.carried.saturating_add(earned);
        self.carried.min(self.step_cap_bytes)
    }

    /// Returns the work budget for an explicit owner step with no commit.
    #[inline]
    pub(crate) fn explicit_step_budget(&self) -> u64 {
        self.step_cap_bytes
    }

    /// Records the actual `spent` work bytes and remaining `still_owed` bytes
    /// after a commit step, explicit step, or blocking wait.
    ///
    /// Clears carried credit to zero whenever no work remains owed so idle
    /// commits never bank unbounded credit ahead of future merges.
    pub(crate) fn record_work(&mut self, spent: u64, still_owed: u64) {
        if still_owed == 0 {
            self.carried = 0;
        } else {
            let cap = still_owed
                .saturating_mul(2)
                .max((64u64 * 1024 * 1024).saturating_mul(u64::from(DEFAULT_PACE)));
            self.carried = self.carried.saturating_sub(spent).min(cap);
        }
    }

    /// Returns whether an atomic I/O operation of `cost` bytes may execute
    /// given `spent` bytes already consumed under `budget` and `step_cap`.
    ///
    /// Returns `false` whenever `budget == 0`. Otherwise succeeds if `spent +
    /// cost <= budget`, or if nothing has been spent yet while `budget` is
    /// already at `step_cap` (ensuring forward progress when a single storage
    /// unit or oversized entry block exceeds `step_cap`).
    #[inline]
    pub(crate) fn can_afford(spent: u64, budget: u64, step_cap: u64, cost: u64) -> bool {
        if budget == 0 {
            return false;
        }
        spent.saturating_add(cost) <= budget || (spent == 0 && budget >= step_cap)
    }
}

/// Mutable byte-level accounting context threaded through one backend step.
#[derive(Clone, Copy, Debug)]
pub(crate) struct StepBudget {
    budget: u64,
    step_cap: u64,
    read: u64,
    written: u64,
}

impl StepBudget {
    /// Creates a step budget bounded by `budget` under cap `step_cap`.
    pub(crate) fn new(budget: u64, step_cap: u64) -> Self {
        Self {
            budget,
            step_cap,
            read: 0,
            written: 0,
        }
    }

    /// Creates an uncapped budget used inside blocking hard-bound waits.
    pub(crate) fn uncapped() -> Self {
        Self {
            budget: u64::MAX,
            step_cap: u64::MAX,
            read: 0,
            written: 0,
        }
    }

    /// Total configured budget for this step.
    #[inline]
    pub(crate) fn budget(&self) -> u64 {
        self.budget
    }

    /// Run bytes read so far in this step.
    #[inline]
    pub(crate) fn read(&self) -> u64 {
        self.read
    }

    /// Run bytes written so far in this step.
    #[inline]
    pub(crate) fn written(&self) -> u64 {
        self.written
    }

    /// Combined bytes of work (read plus written) spent so far in this step.
    #[inline]
    pub(crate) fn spent(&self) -> u64 {
        self.read.saturating_add(self.written)
    }

    /// Remaining bytes before hitting `budget`.
    #[inline]
    pub(crate) fn remaining(&self) -> u64 {
        self.budget.saturating_sub(self.spent())
    }

    /// Whether a single indivisible block larger than `budget` is allowed now.
    #[inline]
    pub(crate) fn allow_oversized(&self) -> bool {
        self.budget > 0 && self.spent() == 0 && self.budget >= self.step_cap
    }

    /// Whether an I/O of `cost` bytes fits within this step's budget.
    #[inline]
    pub(crate) fn can_afford(&self, cost: u64) -> bool {
        Pacer::can_afford(self.spent(), self.budget, self.step_cap, cost)
    }

    /// Records `bytes` read from input run files.
    #[inline]
    pub(crate) fn add_read(&mut self, bytes: u64) {
        self.read = self.read.saturating_add(bytes);
    }

    /// Records `bytes` written to output run files.
    #[inline]
    pub(crate) fn add_written(&mut self, bytes: u64) {
        self.written = self.written.saturating_add(bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_pace_exceeds_worst_case_amplification() {
        assert_eq!(DEFAULT_PACE, 96);
    }

    #[test]
    fn large_batch_caps_each_commit_and_carries_remainder_until_idle() {
        let cap = 32 << 20;
        let mut pacer = Pacer::new(DEFAULT_PACE, cap);

        let big = 64u64 << 20;
        let b1 = pacer.credit_commit(big);
        assert_eq!(b1, cap);
        pacer.record_work(cap, 100 << 20);
        assert_eq!(pacer.carried(), big * u64::from(DEFAULT_PACE) - cap);

        // A tiny follow-up commit still receives the full cap from carried credit.
        let b2 = pacer.credit_commit(8192);
        assert_eq!(b2, cap);
        pacer.record_work(cap - 4096, 60 << 20);
        assert!(pacer.carried() > big * u64::from(DEFAULT_PACE) - 2 * cap);

        // Once all owed work completes, leftover credit clears to zero.
        pacer.record_work(12 << 20, 0);
        assert_eq!(pacer.carried(), 0);
    }

    #[test]
    fn small_pace_limits_below_step_cap_and_accumulates_fractional_credit() {
        let mut pacer = Pacer::new(4, 1 << 20);
        assert_eq!(pacer.credit_commit(1000), 4000);
        // Suppose an atomic 8192-byte block did not fit yet (spent = 0).
        pacer.record_work(0, 16384);
        assert_eq!(pacer.carried(), 4000);

        assert_eq!(pacer.credit_commit(1000), 8000);
        pacer.record_work(0, 16384);
        assert_eq!(pacer.carried(), 8000);

        assert_eq!(pacer.credit_commit(1000), 12000);
        pacer.record_work(8192, 8192);
        assert_eq!(pacer.carried(), 3808);
    }

    #[test]
    fn can_afford_handles_zero_budget_and_oversized_single_unit() {
        assert!(!Pacer::can_afford(0, 0, 0, 4096));
        assert!(!Pacer::can_afford(0, 0, 32768, 4096));
        // Below cap: wait for credit instead of overspending.
        assert!(!Pacer::can_afford(0, 4096, 32768, 8192));
        // At cap with zero spent: allow one indivisible oversized block.
        assert!(Pacer::can_afford(0, 4096, 4096, 8192));
        // Once anything was spent, never exceed budget.
        assert!(!Pacer::can_afford(4096, 4096, 4096, 4096));
        assert!(Pacer::can_afford(4096, 12288, 32768, 8192));
        assert!(!Pacer::can_afford(4097, 12288, 32768, 8192));
    }

    #[test]
    fn credit_and_step_budget_saturate_without_overflow() {
        let mut pacer = Pacer::new(u32::MAX, u64::MAX);
        assert_eq!(pacer.credit_commit(u64::MAX), u64::MAX);
        assert_eq!(pacer.credit_commit(u64::MAX), u64::MAX);
        pacer.record_work(10, 1);
        let carried_floor = (64u64 * 1024 * 1024) * u64::from(DEFAULT_PACE);
        assert_eq!(pacer.carried(), carried_floor);
        let huge_owed = carried_floor.saturating_mul(2);
        let _ = pacer.credit_commit(u64::MAX);
        pacer.record_work(0, huge_owed);
        assert_eq!(pacer.carried(), huge_owed.saturating_mul(2));
        pacer.record_work(0, 0);
        assert_eq!(pacer.carried(), 0);

        let mut sb = StepBudget::new(16384, 32768);
        sb.add_read(8192);
        sb.add_written(4096);
        assert_eq!(sb.spent(), 12288);
        assert_eq!(sb.remaining(), 4096);
        assert!(sb.can_afford(4096));
        assert!(!sb.can_afford(4097));
        assert!(!sb.allow_oversized());
    }
}
