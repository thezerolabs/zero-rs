//! What the system does with the process's memory when asked: touches it,
//! offers it huge pages, locks it in. These ask the system for real, so they
//! run on Linux only, in a test binary of their own, and not under Miri.

#![cfg(all(target_os = "linux", not(miri)))]

use std::io;
use std::sync::{Mutex, MutexGuard, PoisonError};

use zero_rs_io::mem::{self, Region};

/// The size of a page.
fn page() -> usize {
    // SAFETY: asks for a number and touches no memory.
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize }
}

/// How many of the pages of `region` are in memory now.
fn resident(region: Region) -> usize {
    let mut pages = vec![0u8; region.len().div_ceil(page())];
    // SAFETY: `region` starts on a page and is mapped (the caller holds the
    // allocation in it), and `pages` has a byte for each of its pages.
    let result = unsafe {
        libc::mincore(
            region.start as *mut libc::c_void,
            region.len(),
            pages.as_mut_ptr(),
        )
    };
    assert_eq!(result, 0, "{}", io::Error::last_os_error());
    pages.iter().filter(|page| *page & 1 != 0).count()
}

/// The region of the process's private memory that holds `address`.
fn region_of(address: usize) -> Region {
    mem::private_regions()
        .unwrap()
        .into_iter()
        .find(|region| region.contains(address))
        .expect("the address is in the process's private writable memory")
}

/// The whole pages of a vector's buffer.
fn pages_of(buffer: &Vec<u64>) -> Region {
    let start = buffer.as_ptr() as usize;
    let end = start + buffer.capacity() * size_of::<u64>();
    Region {
        start: start.next_multiple_of(page()),
        end: end / page() * page(),
    }
}

/// Memory of a test's own, mapped for it alone: `len` bytes of private,
/// writable, anonymous memory that nothing has touched, between two pages
/// that may not be touched at all. The tests of this binary run at once in
/// one process, and the system lists writable memory next to writable
/// memory as one region: the region listed for an allocation can hold
/// another test's, which that test unmaps when it likes, and an address one
/// test gave back can be the next test's. The two pages on either side keep
/// the region listed for this memory to this memory alone, and where one
/// page of it is unmapped, nothing larger than a page can be mapped.
struct Mapping {
    /// The first address of the page before the memory.
    base: usize,
    /// The bytes of the memory.
    len: usize,
}

impl Mapping {
    /// Maps `len` bytes, a whole number of pages.
    fn new(len: usize) -> Mapping {
        assert!(len > 0 && len.is_multiple_of(page()), "{len}");
        // SAFETY: maps new memory where the system finds room, and changes
        // no memory already mapped.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len + 2 * page(),
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(base, libc::MAP_FAILED, "{}", io::Error::last_os_error());
        let mapping = Mapping {
            base: base as usize,
            len,
        };
        let memory = mapping.memory();
        // SAFETY: the pages are the mapping's own, just mapped and holding
        // nothing.
        let result = unsafe {
            libc::mprotect(
                memory.start as *mut libc::c_void,
                memory.len(),
                libc::PROT_READ | libc::PROT_WRITE,
            )
        };
        assert_eq!(result, 0, "{}", io::Error::last_os_error());
        mapping
    }

    /// The writable memory, between the two pages that may not be touched.
    fn memory(&self) -> Region {
        Region {
            start: self.base + page(),
            end: self.base + page() + self.len,
        }
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: the whole mapping is this one's own, and nothing refers to
        // its memory once it is dropped. Pages a test unmapped already are
        // passed over.
        unsafe { libc::munmap(self.base as *mut libc::c_void, self.len + 2 * page()) };
    }
}

/// Held by the test that locks all memory while it may be locked, and by a
/// test from mapping memory to counting its pages in memory: where the
/// process may lock all its memory, locking it brings in every page of the
/// process, the other tests' among them, and every page mapped while it is
/// locked.
static UNLOCKED: Mutex<()> = Mutex::new(());

/// Waits until no memory of the process is locked, and keeps it so until
/// the guard is dropped.
fn hold_unlocked() -> MutexGuard<'static, ()> {
    UNLOCKED.lock().unwrap_or_else(PoisonError::into_inner)
}

#[test]
fn a_large_allocation_is_in_the_listed_memory_and_is_touched_in_full_on_request() {
    // Large enough to be mapped on its own.
    let buffer: Vec<u64> = Vec::with_capacity(6 << 20);
    let region = region_of(buffer.as_ptr() as usize);
    let own = pages_of(&buffer);
    assert!(
        region.start <= own.start && own.end <= region.end,
        "{region:?} {own:?}"
    );
    drop(buffer);
    // What is counted and touched is memory of the test's own, as large and
    // never touched: an allocator may hand out memory it touched before,
    // and the region listed for the buffer may hold another test's memory,
    // which can be touched or unmapped meanwhile.
    let unlocked = hold_unlocked();
    let mapping = Mapping::new(48 << 20);
    let own = mapping.memory();
    let region = region_of(own.start);
    assert_eq!(region, own);
    let pages = own.len() / page();
    let before = resident(own);
    assert_eq!(before, 0, "{before} of {pages} pages in memory before");
    drop(unlocked);
    let touched = mem::populate(&[region]).unwrap();
    assert_eq!(touched, region.len());
    assert_eq!(resident(own), pages);
    // What it held is as it was: every byte is still zero.
    // SAFETY: the memory is the mapping's own, readable, and stays mapped
    // while the slice is read.
    let words = unsafe {
        std::slice::from_raw_parts(own.start as *const u64, own.len() / size_of::<u64>())
    };
    assert!(words.iter().all(|word| *word == 0));
}

#[test]
fn memory_that_is_gone_is_passed_over() {
    // A page of the test's own, listed, then unmapped. The pages on either
    // side stay mapped to the end, so no other test's memory can be where
    // it was.
    let mapping = Mapping::new(page());
    let gone = mapping.memory();
    assert_eq!(region_of(gone.start), gone);
    // SAFETY: the page is the mapping's own, and nothing refers to it.
    let result = unsafe { libc::munmap(gone.start as *mut libc::c_void, gone.len()) };
    assert_eq!(result, 0, "{}", io::Error::last_os_error());
    let touched = mem::populate(&[gone]);
    assert!(matches!(touched, Ok(0)), "{touched:?}");
    assert_eq!(mem::populate(&[]).unwrap(), 0);
}

#[test]
fn large_regions_are_offered_huge_pages_where_the_system_has_them() {
    // Memory of the test's own, so that the region listed for it is it
    // alone, which no other test can unmap or change meanwhile.
    let mapping = Mapping::new(48 << 20);
    let region = region_of(mapping.memory().start);
    assert_eq!(region, mapping.memory());
    let mode = std::fs::read_to_string("/sys/kernel/mm/transparent_hugepage/enabled")
        .ok()
        .and_then(|enabled| mem::huge_page_mode(&enabled).map(str::to_string));
    let offered = mem::offer_huge_pages(&[region]);
    match mode.as_deref() {
        None | Some("never") => {
            let error = offered.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{error}");
            println!("refused, as the host's mode {mode:?} says: {error}");
            return;
        }
        Some(_) => assert_eq!(offered.unwrap(), region.len()),
    }
    // The system marks the region for huge pages (`hg`).
    let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
    let head = format!("{:x}-{:x} ", region.start, region.end);
    let flags = smaps
        .split_once(&head)
        .and_then(|(_, rest)| rest.lines().find_map(|line| line.strip_prefix("VmFlags:")))
        .expect("the region's flags");
    assert!(flags.split_whitespace().any(|flag| flag == "hg"), "{flags}");
    // Regions smaller than a huge page are not asked for.
    let small = Region {
        start: region.start,
        end: region.start + page(),
    };
    assert_eq!(mem::offer_huge_pages(&[small]).unwrap_or(0), 0);
    drop(mapping);
}

#[test]
fn memory_is_locked_only_where_the_process_may_lock_all_of_it() {
    let limits = std::fs::read_to_string("/proc/self/limits").unwrap();
    let limit = limits
        .lines()
        .find_map(|line| line.strip_prefix("Max locked memory"))
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap()
        .to_string();
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let may = limit == "unlimited" || mem::holds_capability(&status, mem::CAP_IPC_LOCK);
    let locked = |status: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix("VmLck:"))
            .and_then(|kib| kib.split_whitespace().next()?.parse::<u64>().ok())
            .unwrap()
    };
    let _locking = hold_unlocked();
    match mem::lock_all() {
        Ok(()) => {
            assert!(may, "locked under a limit of {limit} bytes");
            let now = locked(&std::fs::read_to_string("/proc/self/status").unwrap());
            mem::unlock_all().unwrap();
            assert!(now > 0);
            println!("locked: {now} KiB");
        }
        Err(error) => {
            assert!(!may, "refused with no limit or with the right: {error}");
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            let kib = limit.parse::<u64>().unwrap() / 1024;
            let text = error.to_string();
            assert!(text.contains(&format!("{kib} KiB")), "{text}");
            assert_eq!(locked(&status), 0);
            println!("refused: {text}");
        }
    }
}
