//! The process's memory: touching it before it is needed, offering huge
//! pages for it, and locking it in.
//!
//! What is touched or offered is the process's private, writable, anonymous
//! memory, as the system lists it: the heap, every allocation large enough
//! to be mapped on its own (the queues, slabs and staging buffers among
//! them) and the threads' stacks. None of this changes what the memory
//! holds. Only Linux does any of it; elsewhere each says it cannot.

use std::fmt;
use std::io;

/// The size of a huge page on the processors Linux runs zero-rs on, and the
/// least a region must span to be offered them.
pub const HUGE_PAGE: usize = 2 << 20;

/// The number of the right to lock memory beyond the limit on locked
/// memory (`CAP_IPC_LOCK`), as [`holds_capability`] takes it.
pub const CAP_IPC_LOCK: u32 = 14;

/// A range of addresses, from `start` up to but not including `end`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Region {
    /// The first address.
    pub start: usize,
    /// The address past the last.
    pub end: usize,
}

impl Region {
    /// How many bytes the region spans.
    pub fn len(&self) -> usize {
        self.end.saturating_sub(self.start)
    }

    /// Whether the region spans nothing.
    pub fn is_empty(&self) -> bool {
        self.end <= self.start
    }

    /// Whether `address` is in the region.
    pub fn contains(&self, address: usize) -> bool {
        self.start <= address && address < self.end
    }
}

impl fmt::Debug for Region {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#x}-{:#x}", self.start, self.end)
    }
}

/// The regions of private, writable, anonymous memory that a process's
/// `maps` file (`/proc/<pid>/maps`) lists, in its order: those with no file
/// behind them, the heap and the stack. Memory shared with another process
/// or the kernel (a ring, say), memory a file is mapped into and memory the
/// process may not write are left out. A line that cannot be read is left
/// out too.
pub fn regions_in(maps: &str) -> Vec<Region> {
    let mut regions = Vec::new();
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let (Some(range), Some(perms)) = (fields.next(), fields.next()) else {
            continue;
        };
        // Offset, device and inode, then the name, if there is one.
        let inode = fields.nth(2);
        let name = fields.next().unwrap_or("");
        let anonymous = inode == Some("0")
            && (name.is_empty()
                || name == "[heap]"
                || name == "[stack]"
                || name.starts_with("[anon:"));
        if !anonymous || !perms.starts_with("rw") || perms.as_bytes().get(3) != Some(&b'p') {
            continue;
        }
        let Some((start, end)) = range.split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (
            usize::from_str_radix(start, 16),
            usize::from_str_radix(end, 16),
        ) else {
            continue;
        };
        if start < end {
            regions.push(Region { start, end });
        }
    }
    regions
}

/// What of `after` is not in `before`: the memory that came since. Both
/// are lists of regions that do not overlap one another, as [`regions_in`]
/// gives them, in any order. A region that grew (the heap, say) gives its
/// new part.
pub fn added(before: &[Region], after: &[Region]) -> Vec<Region> {
    let mut old = before.to_vec();
    old.sort();
    let mut new = Vec::new();
    for region in after {
        let mut from = region.start;
        for gone in old
            .iter()
            .filter(|gone| gone.end > region.start && gone.start < region.end)
        {
            if gone.start > from {
                new.push(Region {
                    start: from,
                    end: gone.start,
                });
            }
            from = from.max(gone.end);
        }
        if from < region.end {
            new.push(Region {
                start: from,
                end: region.end,
            });
        }
    }
    new
}

/// Whether the capabilities a thread's `status` file lists as in effect
/// (`CapEff`) hold capability number `bit`.
pub fn holds_capability(status: &str, bit: u32) -> bool {
    status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
        .is_some_and(|mask| bit < 64 && mask & (1 << bit) != 0)
}

/// The mode of transparent huge pages that the system's `enabled` file
/// (`/sys/kernel/mm/transparent_hugepage/enabled`) marks as chosen:
/// `always`, `madvise` or `never`.
pub fn huge_page_mode(enabled: &str) -> Option<&str> {
    let start = enabled.find('[')? + 1;
    let end = start + enabled[start..].find(']')?;
    Some(&enabled[start..end])
}

/// The process's private, writable, anonymous memory as it is now.
pub fn private_regions() -> io::Result<Vec<Region>> {
    os::private_regions()
}

/// Touches every page of `regions` for writing, without changing what any
/// of them holds, so that no first use of one has to wait for the system to
/// find it a page. Regions that are no longer there, or no longer memory of
/// that kind, are passed over. Returns how many bytes were touched.
///
/// A region the process may no longer write is passed over as well, and
/// counts nothing; since Linux refuses such a region with the same answer as
/// a request it does not know, the two are told apart by asking once per
/// process for a page made for the purpose, which only a system that cannot
/// touch memory on request refuses.
///
/// Fails where the system cannot do it: anywhere but Linux, and on Linux
/// before 5.14.
pub fn populate(regions: &[Region]) -> io::Result<usize> {
    os::populate(regions)
}

/// Asks the system to back the regions of `regions` that span at least a
/// huge page with huge pages, as far as it can: the pages they have yet to
/// be given, and in time (through the system's own collector) those they
/// have. Returns how many bytes it was asked for.
///
/// Fails where the system has no transparent huge pages or has them turned
/// off (`never`), and anywhere but Linux.
pub fn offer_huge_pages(regions: &[Region]) -> io::Result<usize> {
    os::offer_huge_pages(regions)
}

/// Locks every page of the process in memory, now and as it grows, so that
/// none of it is ever paged out or has to be found a page when first used.
///
/// It is done only where the process may lock as much memory as it will
/// ever have: where the limit on locked memory (`ulimit -l`) is unlimited,
/// or the process holds the right to lock beyond it (`CAP_IPC_LOCK`).
/// Under a finite limit, memory locked as it grows makes every allocation
/// past the limit fail, which ends the process; so the lock is refused,
/// and the error names the limit.
pub fn lock_all() -> io::Result<()> {
    os::lock_all()
}

/// Undoes [`lock_all`].
pub fn unlock_all() -> io::Result<()> {
    os::unlock_all()
}

#[cfg(target_os = "linux")]
mod os {
    use std::io;
    use std::sync::atomic::{AtomicU8, Ordering};

    use super::{CAP_IPC_LOCK, HUGE_PAGE, Region, holds_capability, huge_page_mode, regions_in};

    pub(super) fn private_regions() -> io::Result<Vec<Region>> {
        Ok(regions_in(&std::fs::read_to_string("/proc/self/maps")?))
    }

    /// Gives `advice` for each of `regions`. A region the system refuses is
    /// passed over where it is no longer there or no longer mapped so, and
    /// where `passed_over` says so of the refusal; an error from
    /// `passed_over` ends the call with it. Returns the bytes the advice was
    /// taken for, or the error of the first region if the system took it for
    /// none and refused the advice itself.
    fn advise(
        regions: &[Region],
        advice: libc::c_int,
        mut passed_over: impl FnMut(&io::Error) -> io::Result<bool>,
    ) -> io::Result<usize> {
        let mut done = 0;
        let mut first_error = None;
        for region in regions.iter().filter(|region| !region.is_empty()) {
            // SAFETY: neither advice given here changes what the memory
            // holds or unmaps any of it: one has the system find pages for
            // it now, the other has it back the memory with huge pages. On
            // addresses that are not mapped, or not so, the call fails and
            // touches nothing.
            let result =
                unsafe { libc::madvise(region.start as *mut libc::c_void, region.len(), advice) };
            if result == 0 {
                done += region.len();
                continue;
            }
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                // Unmapped since it was listed, or mapped otherwise, or a
                // page that could not be had: passed over.
                Some(libc::ENOMEM | libc::EFAULT | libc::EAGAIN | libc::EINTR | libc::EPERM) => {}
                _ if passed_over(&error)? => {}
                _ => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }
        match first_error {
            Some(error) if done == 0 => Err(error),
            _ => Ok(done),
        }
    }

    /// What this process knows of whether the system knows the advice to
    /// touch memory for writing: not yet asked, it does, it does not.
    static POPULATE_KNOWN: AtomicU8 = AtomicU8::new(NOT_ASKED);
    const NOT_ASKED: u8 = 0;
    const KNOWN: u8 = 1;
    const NOT_KNOWN: u8 = 2;

    /// Whether the system knows the advice to touch memory for writing
    /// (`MADV_POPULATE_WRITE`, Linux 5.14). It refuses that advice with the
    /// same answer (`EINVAL`) for a region the process may not write as for
    /// advice it does not know, so it is asked of a page made for the
    /// purpose, which the process may write: there, only advice it does not
    /// know is refused so. The answer is kept for the process; any other
    /// answer is not kept, and its error is returned. Two threads that need
    /// it first at the same moment may both ask, which costs a page each.
    fn knows_populate() -> io::Result<bool> {
        match POPULATE_KNOWN.load(Ordering::Relaxed) {
            KNOWN => return Ok(true),
            NOT_KNOWN => return Ok(false),
            _ => {}
        }
        // SAFETY: asks for a number and touches no memory.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let page = usize::try_from(page).map_err(|_| io::Error::last_os_error())?;
        // SAFETY: maps a new page where the system finds room, and changes
        // no memory that is mapped already.
        let address = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                page,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if address == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the page is this function's own and holds nothing; the
        // advice finds it a page and changes nothing it holds.
        let refused = unsafe { libc::madvise(address, page, libc::MADV_POPULATE_WRITE) } != 0;
        let refusal = refused.then(io::Error::last_os_error);
        // SAFETY: the page is this function's own, and nothing refers to it.
        if unsafe { libc::munmap(address, page) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let known = match refusal {
            None => true,
            Some(error) if error.raw_os_error() == Some(libc::EINVAL) => false,
            Some(error) => return Err(error),
        };
        POPULATE_KNOWN.store(if known { KNOWN } else { NOT_KNOWN }, Ordering::Relaxed);
        Ok(known)
    }

    pub(super) fn populate(regions: &[Region]) -> io::Result<usize> {
        advise(regions, libc::MADV_POPULATE_WRITE, |error| {
            if error.raw_os_error() != Some(libc::EINVAL) {
                return Ok(false);
            }
            // A region the process may no longer write, passed over, or
            // advice the system does not know, which it cannot do at all.
            if knows_populate()? {
                Ok(true)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "this system does not touch memory on request (Linux does from 5.14)",
                ))
            }
        })
    }

    pub(super) fn offer_huge_pages(regions: &[Region]) -> io::Result<usize> {
        let enabled = std::fs::read_to_string("/sys/kernel/mm/transparent_hugepage/enabled")
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "this system has no transparent huge pages",
                )
            })?;
        if huge_page_mode(&enabled) == Some("never") {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "transparent huge pages are turned off on this host (never)",
            ));
        }
        let large: Vec<Region> = regions
            .iter()
            .copied()
            .filter(|region| region.len() >= HUGE_PAGE)
            .collect();
        advise(&large, libc::MADV_HUGEPAGE, |_| Ok(false)).map_err(|error| {
            match error.raw_os_error() {
                Some(libc::EINVAL) => io::Error::new(
                    io::ErrorKind::Unsupported,
                    "this system does not give huge pages on request",
                ),
                _ => error,
            }
        })
    }

    pub(super) fn lock_all() -> io::Result<()> {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: the system writes the limit into `limit`, which is a
        // `rlimit` the call may write whole.
        if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let unlimited = limit.rlim_cur == libc::RLIM_INFINITY;
        let may = std::fs::read_to_string("/proc/self/status")
            .is_ok_and(|status| holds_capability(&status, CAP_IPC_LOCK));
        if !unlimited && !may {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "the limit on locked memory is {} KiB; locking all memory, now and as it \
                     grows, needs no limit (ulimit -l unlimited) or the right to lock beyond \
                     it (CAP_IPC_LOCK)",
                    limit.rlim_cur / 1024
                ),
            ));
        }
        // SAFETY: locking changes where the memory is kept, never what it
        // holds.
        if unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn unlock_all() -> io::Result<()> {
        // SAFETY: as for locking.
        if unsafe { libc::munlockall() } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
mod os {
    use std::io;

    use super::Region;

    fn cannot(what: &str) -> io::Error {
        io::Error::new(
            io::ErrorKind::Unsupported,
            format!("this system cannot {what}"),
        )
    }

    pub(super) fn private_regions() -> io::Result<Vec<Region>> {
        Err(cannot("list a process's memory"))
    }

    pub(super) fn populate(_: &[Region]) -> io::Result<usize> {
        Err(cannot("touch memory on request"))
    }

    pub(super) fn offer_huge_pages(_: &[Region]) -> io::Result<usize> {
        Err(cannot("give huge pages on request"))
    }

    pub(super) fn lock_all() -> io::Result<()> {
        Err(cannot("lock all of a process's memory"))
    }

    pub(super) fn unlock_all() -> io::Result<()> {
        Err(cannot("lock all of a process's memory"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAPS: &str = "\
55d0c0a00000-55d0c0a21000 r--p 00000000 fd:01 1234                       /usr/bin/zr
55d0c0c21000-55d0c0c23000 rw-p 00221000 fd:01 1234                       /usr/bin/zr
55d0c1e4f000-55d0c1e70000 rw-p 00000000 00:00 0                          [heap]
7f2a10000000-7f2a10021000 rw-p 00000000 00:00 0
7f2a10021000-7f2a14000000 ---p 00000000 00:00 0
7f2a18000000-7f2a18400000 rw-p 00000000 00:00 0
7f2a19000000-7f2a19010000 rw-s 00000000 00:0f 77                         anon_inode:[io_uring]
7f2a1a000000-7f2a1a001000 rw-s 00000000 00:01 9                          /dev/zero (deleted)
7f2a1b000000-7f2a1b100000 rw-p 00000000 00:00 0                          [anon:zr queue]
7ffd5a000000-7ffd5a021000 rw-p 00000000 00:00 0                          [stack]
7ffd5a1f0000-7ffd5a1f4000 r--p 00000000 00:00 0                          [vvar]
7ffd5a1f4000-7ffd5a1f6000 r-xp 00000000 00:00 0                          [vdso]
this line is not one
zz-10 rw-p 00000000 00:00 0
";

    fn region(start: usize, end: usize) -> Region {
        Region { start, end }
    }

    #[test]
    fn the_private_writable_anonymous_memory_of_a_process_is_read_from_its_maps() {
        assert_eq!(
            regions_in(MAPS),
            vec![
                region(0x55d0c1e4f000, 0x55d0c1e70000),
                region(0x7f2a10000000, 0x7f2a10021000),
                region(0x7f2a18000000, 0x7f2a18400000),
                region(0x7f2a1b000000, 0x7f2a1b100000),
                region(0x7ffd5a000000, 0x7ffd5a021000),
            ]
        );
        assert!(regions_in("").is_empty());
        let heap = region(0x55d0c1e4f000, 0x55d0c1e70000);
        assert_eq!(heap.len(), 0x21000);
        assert!(heap.contains(0x55d0c1e4f000) && !heap.contains(0x55d0c1e70000));
        assert!(region(5, 5).is_empty() && region(6, 5).is_empty());
        assert_eq!(region(6, 5).len(), 0);
        assert_eq!(format!("{heap:?}"), "0x55d0c1e4f000-0x55d0c1e70000");
    }

    #[test]
    fn what_came_since_is_the_new_regions_and_the_new_parts_of_those_that_grew() {
        let before = [region(0x1000, 0x3000), region(0x8000, 0x9000)];
        // The same, nothing new.
        assert!(added(&before, &before).is_empty());
        // A new region, one that grew at its end, one gone.
        assert_eq!(
            added(&before, &[region(0x1000, 0x5000), region(0x6000, 0x7000)]),
            vec![region(0x3000, 0x5000), region(0x6000, 0x7000)]
        );
        // One that grew at its start, and one that now spans both of the
        // old ones and what lies between them and around them.
        assert_eq!(
            added(&before, &[region(0x0800, 0x3000)]),
            vec![region(0x0800, 0x1000)]
        );
        assert_eq!(
            added(&before, &[region(0x0000, 0xa000)]),
            vec![
                region(0x0000, 0x1000),
                region(0x3000, 0x8000),
                region(0x9000, 0xa000)
            ]
        );
        // In any order.
        assert_eq!(
            added(&[before[1], before[0]], &[region(0x0000, 0xa000)]).len(),
            3
        );
        assert_eq!(added(&[], &before), before.to_vec());
    }

    #[test]
    fn the_right_to_lock_memory_is_read_from_the_capabilities_in_effect() {
        let status =
            |mask: &str| format!("Name:\tzr\nCapInh:\t0000000000000000\nCapEff:\t{mask}\n");
        assert!(!holds_capability(&status("0000000000000000"), CAP_IPC_LOCK));
        assert!(holds_capability(&status("0000000000004000"), CAP_IPC_LOCK));
        assert!(holds_capability(&status("000001ffffffffff"), CAP_IPC_LOCK));
        assert!(!holds_capability(&status("0000000000003fff"), CAP_IPC_LOCK));
        assert!(!holds_capability("CapEff:\tnot hex\n", CAP_IPC_LOCK));
        assert!(!holds_capability("", CAP_IPC_LOCK));
        assert!(!holds_capability(&status("ffffffffffffffff"), 64));
    }

    #[test]
    fn the_chosen_mode_of_huge_pages_is_the_one_in_brackets() {
        assert_eq!(huge_page_mode("always [madvise] never\n"), Some("madvise"));
        assert_eq!(huge_page_mode("[always] madvise never\n"), Some("always"));
        assert_eq!(huge_page_mode("always madvise [never]\n"), Some("never"));
        assert_eq!(huge_page_mode("always madvise never\n"), None);
        assert_eq!(huge_page_mode("[always"), None);
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn a_system_other_than_linux_says_it_cannot() {
        for error in [
            private_regions().unwrap_err(),
            populate(&[]).unwrap_err(),
            offer_huge_pages(&[]).unwrap_err(),
            lock_all().unwrap_err(),
            unlock_all().unwrap_err(),
        ] {
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            assert!(error.to_string().contains("cannot"), "{error}");
        }
    }
}
