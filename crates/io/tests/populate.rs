//! What touching memory on request does with memory that was listed as the
//! process's own and has since become memory it may not write, or is gone.
//! These ask the system for real, so they run on Linux only, in a test
//! binary of their own (so that no other test's mappings take the addresses
//! these give back), and not under Miri.

#![cfg(all(target_os = "linux", not(miri)))]

use std::io;
use std::sync::Mutex;

use zero_rs_io::mem::{self, Region};

/// Held by each test while it runs: a page one test gives back could be
/// taken by a mapping of another, the page that touching memory on request
/// maps to ask the system a question among them.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// The size of a page.
fn page() -> usize {
    // SAFETY: asks for a number and touches no memory.
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize }
}

/// The region of `pages` new pages the process may read and write, mapped
/// between two pages it may not touch, so that the system cannot join them
/// to a mapping next to them.
fn map(pages: usize) -> Region {
    let len = (pages + 2) * page();
    // SAFETY: maps new memory where the system finds room, and changes no
    // memory that is mapped already.
    let base = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(base, libc::MAP_FAILED, "{}", io::Error::last_os_error());
    let region = Region {
        start: base as usize + page(),
        end: base as usize + (pages + 1) * page(),
    };
    protect(region, libc::PROT_READ | libc::PROT_WRITE);
    region
}

/// Gives back what [`map`] mapped for `region`, the two pages around it
/// included.
fn unmap(region: Region) {
    // SAFETY: the mapping is the test's own, and nothing refers to it.
    let result = unsafe {
        libc::munmap(
            (region.start - page()) as *mut libc::c_void,
            region.len() + 2 * page(),
        )
    };
    assert_eq!(result, 0, "{}", io::Error::last_os_error());
}

/// Makes the pages of `region` memory that may be used only as `protection`
/// says.
fn protect(region: Region, protection: libc::c_int) {
    // SAFETY: the pages are the test's own, and nothing refers to them.
    let result =
        unsafe { libc::mprotect(region.start as *mut libc::c_void, region.len(), protection) };
    assert_eq!(result, 0, "{}", io::Error::last_os_error());
}

/// The region of the process's private writable memory, as it lists it,
/// that holds `address`.
fn listed(address: usize) -> Region {
    mem::private_regions()
        .unwrap()
        .into_iter()
        .find(|region| region.contains(address))
        .expect("the address is in the process's private writable memory")
}

/// Lists two pages of the test's own, makes the second memory that may be
/// used only as `protection` says, and touches the two on request: the first
/// is touched, the second passed over, and the system is never said to be
/// unable to do it.
fn the_second_of_two_pages_is_passed_over(protection: libc::c_int) {
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let both = map(2);
    assert_eq!(listed(both.start), both);
    let first = Region {
        start: both.start,
        end: both.start + page(),
    };
    let second = Region {
        start: first.end,
        end: both.end,
    };
    // As a mapping that another thread made where the page was would be.
    protect(second, protection);
    let alone = mem::populate(&[second]);
    let second_first = mem::populate(&[second, first]);
    let first_first = mem::populate(&[first, second]);
    // The region as it was listed: the system refuses it as a whole, so at
    // most its first page counts.
    let as_listed = mem::populate(&[both]);
    unmap(both);
    assert!(matches!(alone, Ok(0)), "{alone:?}");
    assert!(
        matches!(second_first, Ok(bytes) if bytes == page()),
        "{second_first:?}"
    );
    assert!(
        matches!(first_first, Ok(bytes) if bytes == page()),
        "{first_first:?}"
    );
    assert!(
        matches!(as_listed, Ok(bytes) if bytes <= page()),
        "{as_listed:?}"
    );
}

#[test]
fn populate_passes_over_memory_that_may_no_longer_be_written() {
    the_second_of_two_pages_is_passed_over(libc::PROT_NONE);
}

#[test]
fn populate_passes_over_memory_that_may_now_only_be_read() {
    the_second_of_two_pages_is_passed_over(libc::PROT_READ);
}

#[test]
fn populate_passes_over_memory_that_is_no_longer_mapped() {
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let three = map(3);
    assert_eq!(listed(three.start), three);
    let middle = Region {
        start: three.start + page(),
        end: three.start + 2 * page(),
    };
    // SAFETY: the page is the test's own, and nothing refers to it.
    let result = unsafe { libc::munmap(middle.start as *mut libc::c_void, page()) };
    assert_eq!(result, 0, "{}", io::Error::last_os_error());
    // The pages on either side stay mapped until it is touched, so only a
    // mapping of one page could take its place, and no test here makes one
    // while this one holds its turn.
    let gone = mem::populate(&[middle]);
    unmap(three);
    assert!(matches!(gone, Ok(0)), "{gone:?}");
}
