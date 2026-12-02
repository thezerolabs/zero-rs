//! What the system does with the process's memory when asked: touches it,
//! offers it huge pages, locks it in. These ask the system for real, so they
//! run on Linux only, in a test binary of their own, and not under Miri.

#![cfg(all(target_os = "linux", not(miri)))]

use std::io;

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

#[test]
fn a_large_allocation_is_in_the_listed_memory_and_is_touched_in_full_on_request() {
    // Large enough to be mapped on its own, and never written.
    let buffer: Vec<u64> = Vec::with_capacity(6 << 20);
    let region = region_of(buffer.as_ptr() as usize);
    let own = pages_of(&buffer);
    assert!(
        region.start <= own.start && own.end <= region.end,
        "{region:?} {own:?}"
    );
    let pages = own.len() / page();
    assert!(
        resident(own) < pages / 2,
        "{} of {pages} pages in memory before",
        resident(own)
    );
    let touched = mem::populate(&[region]).unwrap();
    assert_eq!(touched, region.len());
    assert_eq!(resident(own), pages);
    // What it held is as it was: the vector is still empty and usable.
    let mut buffer = buffer;
    buffer.push(7);
    assert_eq!(buffer, [7]);
}

#[test]
fn memory_that_is_gone_is_passed_over() {
    let gone = {
        let buffer: Vec<u64> = Vec::with_capacity(6 << 20);
        pages_of(&buffer)
    };
    // Likely unmapped now; if the address was taken again meanwhile, it is
    // touched, which changes nothing either.
    assert!(mem::populate(&[gone]).is_ok());
    assert_eq!(mem::populate(&[]).unwrap(), 0);
}

#[test]
fn large_regions_are_offered_huge_pages_where_the_system_has_them() {
    let buffer: Vec<u64> = Vec::with_capacity(6 << 20);
    let region = region_of(buffer.as_ptr() as usize);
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
    drop(buffer);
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
