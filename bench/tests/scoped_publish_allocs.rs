//! Verifies single-subscriber publish fan-out stays at 1.00 allocation/fact
//! and zero-subscriber publish stays at 0.00 allocations/fact (#451).

use std::time::Duration;

use zero_rs_bench::scoped::bench_publish;
use zr_base::alloc::Counting;

#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

#[test]
fn publish_allocates_zero_without_subs_and_one_per_fact_with_one_sub() {
    let report = bench_publish(Duration::from_millis(50), Some(&ALLOCATOR));
    assert_eq!(report.rows.len(), 4);
    for row in &report.rows {
        let allocs = row
            .allocs_per_fact
            .expect("allocator counter must be reported");
        if row.label.contains("0 subs") {
            assert_eq!(
                allocs, 0.0,
                "{}: expected 0.00 allocs/fact, got {allocs:.4} over {} facts",
                row.label, row.facts
            );
        } else if row.label.contains("1 sub") {
            assert!(
                (allocs - 1.0).abs() < 0.01,
                "{}: expected 1.00 allocs/fact, got {allocs:.4} over {} facts",
                row.label,
                row.facts
            );
        } else {
            panic!("unexpected bench_publish row label: {}", row.label);
        }
    }
}
