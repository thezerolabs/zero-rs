//! Drops `io_uring` multishot receive rings while peers keep sending and
//! checks that the kernel never writes into their buffer memory once it has
//! been freed.
//!
//! The kernel copies received bytes into user memory itself, so a sanitizer
//! cannot see such a write, and a guard page would only make the kernel's
//! copy fail without a trace. Instead this binary's allocator keeps the
//! buffer memory of each dropped ring out of reuse, fills it with a known
//! byte when it is freed, and the test checks the byte is still there after
//! the peers have sent more. Half of the rounds hold the ring open with a
//! second descriptor while it is dropped, as a child process between `fork`
//! and `exec` would; there a receive that outlived the drop would be served
//! on any kernel.
//!
//! This is a test binary of its own, so no other test makes rings or
//! allocates blocks of the watched size while it runs.

#![cfg(all(target_os = "linux", not(miri)))]

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeSet;
use std::fs;
use std::io::Write as _;
use std::net::{TcpListener, TcpStream};
use std::os::unix::io::FromRawFd as _;
use std::os::unix::io::{AsRawFd as _, OwnedFd, RawFd};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use zero_rs_io::uring_buf_ring::{BufRingConfig, UringRecvRing, probe_multishot_recv_support};

/// Slots in each ring's buffer group.
const SLOTS: u16 = 16;
/// Bytes in each slot. With `SLOTS`, it gives the buffer memory a size no
/// other allocation of this binary has.
const SLOT_BYTES: usize = 4000;
/// The alignment the pool asks for.
const POOL_ALIGN: usize = 64;
/// What freed buffer memory is filled with.
const POISON: u8 = 0xa5;
/// How many freed blocks the allocator can keep.
const KEPT: usize = 64;

static KEPT_AT: [AtomicUsize; KEPT] = [const { AtomicUsize::new(0) }; KEPT];
static KEPT_COUNT: AtomicUsize = AtomicUsize::new(0);

/// The system allocator, except that it never reuses the buffer memory of a
/// dropped ring: it poisons it and keeps it.
struct KeepPoolMemory;

fn watched(layout: Layout) -> bool {
    layout.size() == usize::from(SLOTS) * SLOT_BYTES && layout.align() == POOL_ALIGN
}

// SAFETY: every call is passed to `System` unchanged, except a free of a
// watched block, which is never handed back: the block stays allocated and
// is only written with `POISON` here and read by the test.
unsafe impl GlobalAlloc for KeepPoolMemory {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract is passed on unchanged.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract is passed on unchanged.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if watched(layout) {
            let slot = KEPT_COUNT.fetch_add(1, Ordering::SeqCst);
            if slot < KEPT {
                // SAFETY: `ptr` is a live block of `layout.size()` bytes that
                // its owner has just given up and that is never reused.
                unsafe { std::ptr::write_bytes(ptr, POISON, layout.size()) };
                KEPT_AT[slot].store(ptr.addr(), Ordering::SeqCst);
                return;
            }
        }
        // SAFETY: the caller's contract is passed on unchanged.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: KeepPoolMemory = KeepPoolMemory;

/// The io_uring instances this process holds, as file descriptors.
fn ring_fds() -> BTreeSet<RawFd> {
    fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let target = fs::read_link(entry.path()).ok()?;
            (target.to_str() == Some("anon_inode:[io_uring]"))
                .then(|| entry.file_name().to_str()?.parse().ok())?
        })
        .collect()
}

/// Asserts that every freed block still holds nothing but `POISON`.
fn assert_kept_blocks_untouched(round: usize) {
    let kept = KEPT_COUNT.load(Ordering::SeqCst).min(KEPT);
    let size = usize::from(SLOTS) * SLOT_BYTES;
    for (i, at) in KEPT_AT.iter().take(kept).enumerate() {
        let at = at.load(Ordering::SeqCst);
        assert_ne!(at, 0, "block {i} was counted but not recorded");
        // SAFETY: the allocator never returns a kept block to the system, so
        // `size` bytes at `at` stay allocated for the rest of the process.
        let bytes = unsafe { std::slice::from_raw_parts(at as *const u8, size) };
        if let Some(offset) = bytes.iter().position(|&b| b != POISON) {
            panic!(
                "round {round}: the kernel wrote into the freed buffer memory of a dropped \
                 ring (block {i}, offset {offset})"
            );
        }
    }
}

fn loopback_pair(listener: &TcpListener) -> (TcpStream, TcpStream) {
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    server.set_nonblocking(true).unwrap();
    (client, server)
}

#[test]
fn dropped_rings_never_take_bytes_into_freed_memory() {
    if !probe_multishot_recv_support().is_supported() {
        assert!(
            std::env::var_os("ZR_EXPECT_URING").is_none(),
            "ZR_EXPECT_URING is set, but io_uring multishot recv is unavailable"
        );
        return;
    }
    const ROUNDS: usize = 16;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    for round in 0..ROUNDS {
        let pairs: Vec<(TcpStream, TcpStream)> = (0..2).map(|_| loopback_pair(&listener)).collect();
        let before = ring_fds();
        let mut ring = UringRecvRing::new(BufRingConfig::new(3, SLOTS, SLOT_BYTES), 32)
            .expect("create UringRecvRing");
        let fresh: Vec<RawFd> = ring_fds().difference(&before).copied().collect();
        assert_eq!(fresh.len(), 1, "expected one new ring descriptor");
        for (tag, (_, server)) in pairs.iter().enumerate() {
            ring.arm_recv_multishot(server.as_raw_fd(), tag as u64)
                .expect("arm multishot recv");
        }
        // Every other round, a second descriptor keeps the ring alive past
        // the drop.
        let holder = (round % 2 == 0).then(|| {
            // SAFETY: `dup` returns a new descriptor for the ring, owned from
            // here on by the `OwnedFd`.
            unsafe {
                let fd = libc::dup(fresh[0]);
                assert!(fd >= 0, "dup: {}", std::io::Error::last_os_error());
                OwnedFd::from_raw_fd(fd)
            }
        });

        // The peers keep sending while the ring is dropped.
        let mut clients: Vec<TcpStream> =
            pairs.iter().map(|(c, _)| c.try_clone().unwrap()).collect();
        let sender = std::thread::spawn(move || {
            for frame in 0..4u8 {
                for client in &mut clients {
                    client.write_all(&[frame; 64]).unwrap();
                }
                std::thread::sleep(Duration::from_micros(200));
            }
        });
        std::thread::sleep(Duration::from_micros(300));
        drop(ring);
        for (client, _) in &pairs {
            (&*client).write_all(b"after-drop").unwrap();
        }
        sender.join().unwrap();
        std::thread::sleep(Duration::from_millis(20));
        assert_kept_blocks_untouched(round);
        drop(holder);
    }
    // Each ring was drained on the thread that armed it, so its memory was
    // freed rather than leaked.
    assert_eq!(KEPT_COUNT.load(Ordering::SeqCst), ROUNDS);
    assert_kept_blocks_untouched(ROUNDS);
}
