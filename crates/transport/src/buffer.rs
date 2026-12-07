//! A byte queue for the links' buffers.

use std::collections::VecDeque;

/// An emptied queue gives its memory back if it had grown past this.
///
/// It is small so that a link that holds nothing holds next to no memory,
/// whatever it once carried, and it is not zero so that a link whose
/// messages fit in it allocates nothing from one to the next (DX14101).
const KEEP_CAPACITY: usize = 1024;

/// A first-in, first-out queue of bytes.
///
/// The queue itself has no limit. Its owner checks the length before it adds.
///
/// Once emptied, a queue that had grown past [`KEEP_CAPACITY`] gives all of
/// its memory back at once: the whole block, which the next queue to grow
/// can take as it is, and not all but a first piece of it.
#[derive(Debug, Default)]
pub(crate) struct ByteQueue {
    bytes: VecDeque<u8>,
}

impl ByteQueue {
    /// An empty queue.
    pub(crate) fn new() -> ByteQueue {
        ByteQueue::default()
    }

    /// How many bytes are queued.
    pub(crate) fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether nothing is queued.
    pub(crate) fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Adds bytes at the back.
    pub(crate) fn push(&mut self, data: &[u8]) {
        self.bytes.extend(data);
    }

    /// Moves bytes from the front into `buf`. Returns how many.
    pub(crate) fn pop_into(&mut self, buf: &mut [u8]) -> usize {
        let n = buf.len().min(self.bytes.len());
        let (first, second) = self.bytes.as_slices();
        let a = n.min(first.len());
        buf[..a].copy_from_slice(&first[..a]);
        buf[a..n].copy_from_slice(&second[..n - a]);
        self.consume(n);
        n
    }

    /// Moves up to `max` bytes from the front to the end of `out`. Returns
    /// how many.
    pub(crate) fn pop_to_vec(&mut self, out: &mut Vec<u8>, max: usize) -> usize {
        let n = max.min(self.bytes.len());
        let (first, second) = self.bytes.as_slices();
        let a = n.min(first.len());
        out.extend_from_slice(&first[..a]);
        out.extend_from_slice(&second[..n - a]);
        self.consume(n);
        n
    }

    /// The bytes at the front that lie in one piece. Empty only if the queue
    /// is empty.
    pub(crate) fn front(&self) -> &[u8] {
        self.bytes.as_slices().0
    }

    /// The queued bytes as up to two contiguous slices (when the ring wraps).
    /// The first slice is empty only if the queue is empty.
    pub(crate) fn as_slices(&self) -> (&[u8], &[u8]) {
        self.bytes.as_slices()
    }

    /// Drops `n` bytes from the front.
    pub(crate) fn consume(&mut self, n: usize) {
        let n = n.min(self.bytes.len());
        self.bytes.drain(..n);
        if self.bytes.is_empty() && self.bytes.capacity() > KEEP_CAPACITY {
            self.bytes = VecDeque::new();
        }
    }

    /// Drops everything and gives the memory back.
    pub(crate) fn clear(&mut self) {
        self.bytes = VecDeque::new();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_base::Rng;

    #[test]
    fn bytes_come_out_in_the_order_they_went_in() {
        let mut q = ByteQueue::new();
        assert!(q.is_empty());
        assert!(q.front().is_empty());
        q.push(b"hello ");
        q.push(b"world");
        assert_eq!(q.len(), 11);
        let mut buf = [0u8; 4];
        assert_eq!(q.pop_into(&mut buf), 4);
        assert_eq!(&buf, b"hell");
        let mut out = b">".to_vec();
        assert_eq!(q.pop_to_vec(&mut out, 3), 3);
        assert_eq!(out, b">o w");
        assert_eq!(q.pop_to_vec(&mut out, 100), 4);
        assert_eq!(out, b">o world");
        assert!(q.is_empty());
        assert_eq!(q.pop_into(&mut buf), 0);
    }

    #[test]
    fn front_and_consume_walk_the_whole_queue() {
        let mut q = ByteQueue::new();
        // Force the ring to wrap so the front is not the whole content.
        q.push(&[1u8; 48]);
        q.consume(40);
        q.push(&[2u8; 40]);
        let mut seen = Vec::new();
        while !q.is_empty() {
            let front = q.front();
            assert!(!front.is_empty());
            let take = front.len().min(7);
            seen.extend_from_slice(&front[..take]);
            q.consume(take);
        }
        let mut want = vec![1u8; 8];
        want.extend_from_slice(&[2u8; 40]);
        assert_eq!(seen, want);
        q.consume(10);
        assert!(q.is_empty());
    }

    #[test]
    fn a_large_queue_gives_its_memory_back_when_emptied() {
        let mut q = ByteQueue::new();
        q.push(&vec![7u8; 4 * KEEP_CAPACITY]);
        q.consume(4 * KEEP_CAPACITY);
        assert!(q.bytes.capacity() <= KEEP_CAPACITY);
        q.push(&vec![7u8; 4 * KEEP_CAPACITY]);
        q.clear();
        assert_eq!(q.bytes.capacity(), 0);
    }

    #[test]
    fn an_emptied_queue_keeps_nothing_of_what_it_grew_to_whatever_the_size() {
        // On both sides of 64 KiB, and well under it.
        for size in [2_000, 60_000, 65_000, 65_536, 300_000] {
            let mut q = ByteQueue::new();
            q.push(&vec![7u8; size]);
            let mut out = Vec::new();
            while q.pop_to_vec(&mut out, 16 * 1024) > 0 {}
            assert_eq!(out.len(), size);
            assert_eq!(q.bytes.capacity(), 0, "after {size} bytes");

            q.push(&vec![7u8; size]);
            let mut buf = vec![0u8; 16 * 1024];
            while q.pop_into(&mut buf) > 0 {}
            assert_eq!(q.bytes.capacity(), 0, "after {size} bytes read in pieces");
        }
    }

    #[test]
    fn a_queue_that_only_carries_little_keeps_its_memory_from_one_time_to_the_next() {
        let mut q = ByteQueue::new();
        q.push(&[1u8; 300]);
        q.consume(300);
        let kept = q.bytes.capacity();
        assert!((300..=1024).contains(&kept), "{kept}");
        for _ in 0..100 {
            q.push(&[1u8; 300]);
            assert_eq!(q.bytes.capacity(), kept);
            q.consume(300);
            assert_eq!(q.bytes.capacity(), kept);
        }
    }

    #[test]
    fn random_pushes_and_pops_match_a_plain_vector() {
        let mut rng = Rng::new(0x51ab);
        let mut q = ByteQueue::new();
        let mut model: Vec<u8> = Vec::new();
        for _ in 0..2_000 {
            match rng.below(4) {
                0 | 1 => {
                    let mut chunk = vec![0u8; rng.below(300) as usize];
                    rng.fill(&mut chunk);
                    q.push(&chunk);
                    model.extend_from_slice(&chunk);
                }
                2 => {
                    let mut buf = vec![0u8; rng.below(400) as usize];
                    let n = q.pop_into(&mut buf);
                    assert_eq!(&buf[..n], &model[..n]);
                    model.drain(..n);
                }
                _ => {
                    let mut out = Vec::new();
                    let n = q.pop_to_vec(&mut out, rng.below(400) as usize);
                    assert_eq!(out, &model[..n]);
                    model.drain(..n);
                }
            }
            assert_eq!(q.len(), model.len());
        }
    }
}
