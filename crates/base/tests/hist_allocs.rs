//! Recording into [`AtomicHistogram`] performs no heap allocations.
//! Counting is scoped to the calling thread so test-harness activity on other
//! threads does not perturb the count.

use zero_rs_base::AtomicHistogram;
use zero_rs_base::alloc::Counting;

#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

#[test]
fn atomic_histogram_record_allocates_nothing() {
    let hist = AtomicHistogram::new();
    // Warm up outside the measured section.
    hist.record(0);
    hist.record(100);
    hist.record(u64::MAX);

    ALLOCATOR.start_here();
    for i in 0..100_000u64 {
        hist.record(i);
        hist.record(i.wrapping_mul(2654435761));
    }
    hist.record(0);
    hist.record(u64::MAX);
    let allocations = ALLOCATOR.stop();

    assert_eq!(
        allocations, 0,
        "expected zero allocations, got {allocations}"
    );
    assert_eq!(hist.count(), 200_005);
}
