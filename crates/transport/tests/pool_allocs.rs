//! Warm pooled TCP exchanges reuse fixed-size blocks from the pool with zero
//! heap allocations, including multi-block exchanges above the unpooled keep
//! threshold.
//!
//! This binary counts allocations on the test thread through a global
//! allocator, so it holds a single test.

use zero_rs_transport::{BLOCK_SIZE, BlockPool, ByteLink, LinkLimits, TcpLink};
use zr_base::alloc::Counting;
use zr_gateway::{ConnInfo, Connection, Read, StreamId};

#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

#[test]
fn warm_pooled_exchanges_allocate_nothing() {
    let mut pool = BlockPool::with_blocks(8);
    let mut link = TcpLink::pooled(ConnInfo::memory(1), LinkLimits::default());
    let payload = vec![0x3c; 3 * BLOCK_SIZE + 512];
    let mut scratch = vec![0u8; 4 * BLOCK_SIZE];

    let mut run_exchange = |link: &mut TcpLink, pool: &mut BlockPool| {
        let fed = link.feed_pooled(&payload, 0, pool);
        assert_eq!(fed, payload.len());
        let mut read_total = 0;
        while let Ok(Read::Data(n)) = link.read_pooled(StreamId::SINGLE, &mut scratch, pool) {
            read_total += n;
        }
        assert_eq!(read_total, payload.len());
        assert_eq!(pool.in_use(), 0);

        let written = link.write_pooled(StreamId::SINGLE, &payload, pool).unwrap();
        assert_eq!(written, payload.len());
        let mut flushed = 0;
        while !link.peek_output_pooled(pool).is_empty() {
            let chunk = link.peek_output_pooled(pool).len();
            link.advance_output_pooled(chunk, pool);
            flushed += chunk;
        }
        assert_eq!(flushed, payload.len());
        assert_eq!(pool.in_use(), 0);
        while link.poll_event().is_some() {}
    };

    for _ in 0..16 {
        run_exchange(&mut link, &mut pool);
    }

    ALLOCATOR.start_here();
    for _ in 0..500 {
        run_exchange(&mut link, &mut pool);
    }
    let allocations = ALLOCATOR.stop();
    assert_eq!(
        allocations, 0,
        "warm pooled exchanges made {allocations} allocations"
    );
    assert_eq!(pool.in_use(), 0);
    assert!(pool.peak() <= 4);
}
