//! Calls to the system that crates above this one need and cannot make
//! without `unsafe` code: the bytes free on a file system, socket options and
//! readiness polling, and the signals that ask the process to stop.

use std::ffi::CString;
use std::io;
use std::mem::MaybeUninit;
use std::net::TcpStream;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

/// Returns `(free_bytes, total_bytes)` on the file system that holds `path`:
/// the bytes an unprivileged caller may still write and the total capacity in
/// bytes, as reported by `statfs` / `statvfs`.
pub fn disk_space(path: &Path) -> io::Result<(u64, u64)> {
    let name = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a path with a NUL in it"))?;
    space_of(&name)
}

/// The bytes a program without privilege may still write on the file
/// system that holds `path`, as the system counts them.
pub fn free_bytes(path: &Path) -> io::Result<u64> {
    disk_space(path).map(|(free, _)| free)
}

/// Total capacity in bytes of the file system that holds `path`, as the
/// system counts it.
pub fn total_bytes(path: &Path) -> io::Result<u64> {
    disk_space(path).map(|(_, total)| total)
}

#[cfg(target_os = "macos")]
fn space_of(name: &CString) -> io::Result<(u64, u64)> {
    // `statfs` here, as `statvfs` counts blocks in 32 bits on macOS.
    let mut st = MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: `statfs` reads the NUL-terminated path in `name`, which outlives
    // the call, and writes into the valid writable `libc::statfs` pointer.
    if unsafe { libc::statfs(name.as_ptr(), st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: all-zero is a valid `statfs`, and `libc::statfs` succeeded and
    // initialized `st`.
    let st = unsafe { st.assume_init() };
    let block = u64::from(st.f_bsize);
    let free = st.f_bavail.saturating_mul(block);
    let total = st.f_blocks.saturating_mul(block);
    Ok((free, total))
}

#[cfg(not(target_os = "macos"))]
fn space_of(name: &CString) -> io::Result<(u64, u64)> {
    let mut st = MaybeUninit::<libc::statvfs>::zeroed();
    // SAFETY: `statvfs` reads the NUL-terminated path in `name`, which outlives
    // the call, and writes into the valid writable `libc::statvfs` pointer.
    if unsafe { libc::statvfs(name.as_ptr(), st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: all-zero is a valid `statvfs`, and `libc::statvfs` succeeded and
    // initialized `st`.
    let st = unsafe { st.assume_init() };
    #[allow(
        clippy::unnecessary_cast,
        reason = "the fields are of other types on other targets"
    )]
    let unit = st.f_frsize as u64;
    #[allow(
        clippy::unnecessary_cast,
        reason = "the fields are of other types on other targets"
    )]
    let free = (st.f_bavail as u64).saturating_mul(unit);
    #[allow(
        clippy::unnecessary_cast,
        reason = "the fields are of other types on other targets"
    )]
    let total = (st.f_blocks as u64).saturating_mul(unit);
    Ok((free, total))
}

/// The type of the file system that holds `path`, where it is one whose
/// locks may not keep out a process on another machine: one of a network,
/// a virtual machine's shared folder, or one in user space, which may stand
/// for either. A lock such a file system takes may be kept only by this
/// machine's kernel, or be lost and taken again by the server without a
/// word to the process that held it.
///
/// The types are a list of those to refuse, and any other is taken as
/// local, on purpose: a local file system the list does not know (ZFS,
/// bcachefs, one newer than the list) is never refused. Neither is a
/// cluster file system whose locks hold across its machines (GFS2, OCFS2,
/// GPFS).
pub(crate) fn remote_file_system(path: &Path) -> io::Result<Option<&'static str>> {
    let name = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a path with a NUL in it"))?;
    remote_of(&name)
}

#[cfg(target_os = "linux")]
fn remote_of(name: &CString) -> io::Result<Option<&'static str>> {
    let mut st = MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: `statfs` reads the name, which ends in a NUL and lives across
    // the call, and fills the struct it is given.
    if unsafe { libc::statfs(name.as_ptr(), st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: all zeros is a valid `statfs`, and the call filled it.
    let st = unsafe { st.assume_init() };
    // The type is a word of a width and sign that differ from target to
    // target; every type's number fits in 32 bits.
    let magic = i128::from(st.f_type) & 0xffff_ffff;
    Ok(u64::try_from(magic).ok().and_then(remote_by_magic))
}

#[cfg(target_os = "macos")]
fn remote_of(name: &CString) -> io::Result<Option<&'static str>> {
    let mut st = MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: `statfs` reads the name, which ends in a NUL and lives across
    // the call, and fills the struct it is given.
    if unsafe { libc::statfs(name.as_ptr(), st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: all zeros is a valid `statfs`, and the call filled it.
    let st = unsafe { st.assume_init() };
    let kind: Vec<u8> = st
        .f_fstypename
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c.to_ne_bytes()[0])
        .collect();
    Ok(std::str::from_utf8(&kind).ok().and_then(remote_by_name))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn remote_of(name: &CString) -> io::Result<Option<&'static str>> {
    // No type is known here: the folder is only looked for.
    std::fs::metadata(std::ffi::OsStr::from_bytes(name.as_bytes()))?;
    Ok(None)
}

/// The file system a Linux `statfs` type names, where its locks may not
/// keep out a process on another machine.
#[cfg(any(test, target_os = "linux"))]
fn remote_by_magic(magic: u64) -> Option<&'static str> {
    Some(match magic {
        0x6969 => "nfs",
        0x517b => "smb",
        0xff53_4d42 => "cifs",
        0xfe53_4d42 => "smb2",
        0x6573_5546 => "fuse",
        0x0102_1997 => "9p",
        0x00c3_6400 => "ceph",
        0x5346_414f | 0x6b41_4653 => "afs",
        0x7375_7245 => "coda",
        0x0bd0_0bd0 => "lustre",
        0x564c => "ncp",
        0x786f_4256 => "vboxsf",
        0x1983_0326 => "beegfs",
        _ => return None,
    })
}

/// The file system a macOS `statfs` type name names, where its locks may
/// not keep out a process on another machine.
#[cfg(any(test, target_os = "macos"))]
fn remote_by_name(name: &str) -> Option<&'static str> {
    [
        "nfs", "smbfs", "afpfs", "webdav", "cifs", "ftp", "macfuse", "osxfuse", "fusefs",
    ]
    .into_iter()
    .find(|remote| *remote == name)
}

/// The signals [`on_stop`] takes: an interrupt from the terminal, and the
/// request to end that a service manager or `kill` sends.
const SIGNALS: [libc::c_int; 2] = [libc::SIGINT, libc::SIGTERM];

/// The signals received and not yet passed on: a bit for each of
/// [`SIGNALS`], in their order. The handler does no more than set its
/// signal's bit.
static RECEIVED: AtomicU32 = AtomicU32::new(0);

/// Whether a [`Stop`] lives: there is one at a time.
static TAKEN: AtomicBool = AtomicBool::new(false);

/// How long the thread of a [`Stop`] sleeps between looks for a signal.
const LOOK: Duration = Duration::from_millis(20);

extern "C" fn received(signal: libc::c_int) {
    if let Some(at) = SIGNALS.iter().position(|s| *s == signal) {
        RECEIVED.fetch_or(1 << at, Ordering::SeqCst);
    }
}

/// The signals of [`SIGNALS`] whose bits are set in `bits`, in their order.
fn signals_in(bits: u32) -> impl Iterator<Item = libc::c_int> {
    SIGNALS
        .into_iter()
        .enumerate()
        .filter(move |(at, _)| bits & (1 << at) != 0)
        .map(|(_, signal)| signal)
}

/// SIGINT and SIGTERM taken from their actions while this lives, those that
/// were not ignored; dropping it puts back the actions there were, and
/// raises again a signal received too late for its thread, so that they see
/// it.
#[must_use = "the signals are given back when this is dropped"]
pub struct Stop {
    /// For each of [`SIGNALS`], the action it had, to be put back; none
    /// where it was ignored, and is left so.
    old: [Option<libc::sigaction>; 2],
    done: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

/// Takes SIGINT and SIGTERM, and calls `then` with the signal's number on a
/// thread of its own, within about 20 ms of one being received, so that a
/// program can remove what it would leave behind before it ends: `then`
/// would end the process as a rule. If it returns, the next signal calls it
/// again. System calls a signal interrupts are restarted.
///
/// A signal that is ignored when this is called is left ignored: a shell
/// has a command it runs in the background ignore SIGINT, and whoever
/// started the process meant it to go on.
///
/// One [`Stop`] lives at a time: while one does, another is refused.
pub fn on_stop(then: fn(i32)) -> io::Result<Stop> {
    if TAKEN.swap(true, Ordering::SeqCst) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "the stop signals are taken already",
        ));
    }
    RECEIVED.store(0, Ordering::SeqCst);
    // SAFETY: all zeros is a valid `sigaction`: the default action.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = received as extern "C" fn(libc::c_int) as libc::sighandler_t;
    action.sa_flags = libc::SA_RESTART;
    // SAFETY: `sigemptyset` fills the set it is given, which lives across
    // the call.
    unsafe { libc::sigemptyset(&mut action.sa_mask) };
    let mut old = [None, None];
    for (at, signal) in SIGNALS.iter().enumerate() {
        // SAFETY: all zeros is a valid `sigaction`, which the call fills;
        // with no new action given it changes nothing.
        let mut was: libc::sigaction = unsafe { std::mem::zeroed() };
        // SAFETY: `sigaction` is given no new action, and fills the old one,
        // which lives across the call.
        let mut ok = unsafe { libc::sigaction(*signal, std::ptr::null(), &mut was) } == 0;
        if ok && was.sa_sigaction != libc::SIG_IGN {
            // SAFETY: `sigaction` reads the action, which lives across the
            // call, and is given no old one to fill; the handler only
            // stores to an atomic, which a handler may do.
            ok = unsafe { libc::sigaction(*signal, &action, std::ptr::null_mut()) } == 0;
            if ok {
                old[at] = Some(was);
            }
        }
        if !ok {
            let e = io::Error::last_os_error();
            give_back(&old);
            TAKEN.store(false, Ordering::SeqCst);
            return Err(e);
        }
    }
    let done = Arc::new(AtomicBool::new(false));
    let watch = done.clone();
    let thread = std::thread::Builder::new()
        .name("zr-stop".to_string())
        .spawn(move || {
            loop {
                // What was received is passed on before the thread ends, so
                // that a signal received before the drop is not lost.
                let bits = RECEIVED.swap(0, Ordering::SeqCst);
                signals_in(bits).for_each(then);
                if bits == 0 {
                    if watch.load(Ordering::SeqCst) {
                        break;
                    }
                    std::thread::sleep(LOOK);
                }
            }
        });
    match thread {
        Ok(thread) => Ok(Stop {
            old,
            done,
            thread: Some(thread),
        }),
        Err(e) => {
            give_back(&old);
            TAKEN.store(false, Ordering::SeqCst);
            Err(e)
        }
    }
}

/// Puts back the actions `old` that were taken, one for each of
/// [`SIGNALS`].
fn give_back(old: &[Option<libc::sigaction>; 2]) {
    for (signal, old) in SIGNALS.iter().zip(old) {
        if let Some(old) = old {
            // SAFETY: `sigaction` reads the action, which lives across the
            // call, and is given no old one to fill.
            unsafe { libc::sigaction(*signal, old, std::ptr::null_mut()) };
        }
    }
}

/// Called by [`Stop`]'s drop once its thread has ended and before the old
/// actions are put back, for tests: a signal can be raised there.
#[cfg(test)]
static IN_DROP: std::sync::Mutex<Option<fn()>> = std::sync::Mutex::new(None);

impl Drop for Stop {
    fn drop(&mut self) {
        self.done.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        #[cfg(test)]
        {
            let hook = *IN_DROP
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(hook) = hook {
                hook();
            }
        }
        give_back(&self.old);
        // A signal received after the thread looked for the last time was
        // not passed on: it is raised again, now that the actions there were
        // are back, so that they see it.
        let left = RECEIVED.swap(0, Ordering::SeqCst);
        TAKEN.store(false, Ordering::SeqCst);
        for signal in signals_in(left) {
            // SAFETY: `raise` takes a signal's number and touches no memory.
            unsafe { libc::raise(signal) };
        }
    }
}

/// Applies `SO_BUSY_POLL` to `stream` for `micros` microseconds on Linux.
///
/// A value of `0` leaves the socket untouched and returns `Ok(false)` on all
/// platforms. On Linux, returns `Ok(true)` when the kernel applies a non-zero
/// value, and returns `Err` when `micros` exceeds `c_int::MAX` or `setsockopt`
/// fails (for example `EPERM` or `ENOPROTOOPT` without privilege or kernel
/// support). On non-Linux platforms, this is a no-op returning `Ok(false)`.
pub fn set_busy_poll(stream: &TcpStream, micros: u32) -> io::Result<bool> {
    if micros == 0 {
        return Ok(false);
    }
    set_busy_poll_os(stream, micros)
}

#[cfg(target_os = "linux")]
fn set_busy_poll_os(stream: &TcpStream, micros: u32) -> io::Result<bool> {
    let val = libc::c_int::try_from(micros).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "busy_poll_us exceeds platform socket option range",
        )
    })?;
    let len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `stream` stays alive and open across the call, `val` is a valid
    // initialized `libc::c_int` aligned for reading, and `len` is its exact
    // byte size.
    let rc = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BUSY_POLL,
            (&raw const val).cast::<libc::c_void>(),
            len,
        )
    };
    if rc == 0 {
        Ok(true)
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "linux"))]
fn set_busy_poll_os(_stream: &TcpStream, _micros: u32) -> io::Result<bool> {
    Ok(false)
}

/// Waits up to `timeout` for `stream` to become readable (`POLLIN`), returning
/// `true` when the kernel reports readiness, hangup, or error, and `false` on
/// timeout or signal interrupt.
pub fn wait_readable(stream: &TcpStream, timeout: Duration) -> bool {
    poll_fd(stream, libc::POLLIN, timeout)
}

/// Waits up to `timeout` for `stream` to become writable (`POLLOUT`), returning
/// `true` when the kernel reports readiness, hangup, or error, and `false` on
/// timeout or signal interrupt.
pub fn wait_writable(stream: &TcpStream, timeout: Duration) -> bool {
    poll_fd(stream, libc::POLLOUT, timeout)
}

fn poll_fd(stream: &TcpStream, events: libc::c_short, timeout: Duration) -> bool {
    let ms = if timeout.is_zero() {
        0
    } else {
        libc::c_int::try_from(timeout.as_millis().max(1)).unwrap_or(libc::c_int::MAX)
    };
    let mut pfd = libc::pollfd {
        fd: stream.as_raw_fd(),
        events,
        revents: 0,
    };
    // SAFETY: `pfd` is a valid, properly aligned single-element `libc::pollfd`
    // whose descriptor is borrowed from the live `TcpStream` across the call.
    let rc = unsafe { libc::poll(&raw mut pfd, 1, ms) };
    rc > 0
}

/// Waits on all descriptors in `fds` simultaneously via `poll(2)` until at
/// least one reports readability, hangup, error, or invalid descriptor, until
/// `timeout` expires (`None` waits without bound), or until interrupted by a
/// signal (`EINTR`).
///
/// Clears `ready` on entry, pushes the indices of ready descriptors in `fds`,
/// and returns how many indices were pushed. Returns `Ok(0)` immediately when
/// `fds` is empty, on timeout, or on `EINTR`.
pub fn wait_readable_fds(
    fds: &[BorrowedFd<'_>],
    timeout: Option<Duration>,
    ready: &mut Vec<usize>,
) -> io::Result<usize> {
    ready.clear();
    if fds.is_empty() {
        return Ok(0);
    }
    let ms = match timeout {
        None => -1,
        Some(d) if d.is_zero() => 0,
        Some(d) => {
            let ceil_ms = d
                .as_millis()
                .saturating_add(u128::from(d.subsec_nanos() % 1_000_000 != 0));
            libc::c_int::try_from(ceil_ms).unwrap_or(libc::c_int::MAX)
        }
    };
    let mut stack = [libc::pollfd {
        fd: -1,
        events: libc::POLLIN,
        revents: 0,
    }; 16];
    let mut heap = Vec::new();
    let pfds: &mut [libc::pollfd] = if fds.len() <= stack.len() {
        for (slot, fd) in stack[..fds.len()].iter_mut().zip(fds.iter()) {
            slot.fd = fd.as_raw_fd();
            slot.events = libc::POLLIN;
            slot.revents = 0;
        }
        &mut stack[..fds.len()]
    } else {
        heap.reserve(fds.len());
        for fd in fds {
            heap.push(libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
        &mut heap
    };
    // SAFETY: `pfds` holds `fds.len()` initialized `libc::pollfd` entries whose
    // descriptors are borrowed for at least the duration of this call.
    let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, ms) };
    if rc == 0 {
        return Ok(0);
    }
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            return Ok(0);
        }
        return Err(err);
    }
    let mask = libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL;
    for (idx, pfd) in pfds.iter().enumerate() {
        if pfd.revents & mask != 0 {
            ready.push(idx);
        }
    }
    Ok(ready.len())
}

/// Installs an irreversible thread-local Linux `seccomp-bpf` filter that kills
/// the process with `SIGSYS` on any system call other than `exit_group` or
/// `exit`.
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
#[doc(hidden)]
pub fn enter_zero_syscall_mode() -> io::Result<()> {
    #[repr(C)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }
    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    #[cfg(target_arch = "x86_64")]
    const ARCH_AND_EXIT: (u32, u32, u32) = (0xc000_003e, 60, 231);
    #[cfg(target_arch = "aarch64")]
    const ARCH_AND_EXIT: (u32, u32, u32) = (0xc000_00b7, 93, 94);
    #[cfg(target_arch = "riscv64")]
    const ARCH_AND_EXIT: (u32, u32, u32) = (0xc000_00f3, 93, 94);

    let (audit_arch, nr_exit, nr_exit_group) = ARCH_AND_EXIT;
    let filter = [
        SockFilter {
            code: 0x20,
            jt: 0,
            jf: 0,
            k: 4,
        }, // ld seccomp_data.arch
        SockFilter {
            code: 0x15,
            jt: 0,
            jf: 3,
            k: audit_arch,
        },
        SockFilter {
            code: 0x20,
            jt: 0,
            jf: 0,
            k: 0,
        }, // ld seccomp_data.nr
        SockFilter {
            code: 0x15,
            jt: 2,
            jf: 0,
            k: nr_exit_group,
        },
        SockFilter {
            code: 0x15,
            jt: 1,
            jf: 0,
            k: nr_exit,
        },
        SockFilter {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: 0x8000_0000,
        }, // SECCOMP_RET_KILL_PROCESS
        SockFilter {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: 0x7fff_0000,
        }, // SECCOMP_RET_ALLOW
    ];
    let prog = SockFprog {
        len: filter.len() as u16,
        filter: filter.as_ptr(),
    };
    // SAFETY: `PR_SET_NO_NEW_PRIVS` takes scalar arguments only.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `prog` and `filter` live on the stack for the duration of `prctl`.
    if unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER as libc::c_ulong,
            (&raw const prog) as libc::c_ulong,
            0,
            0,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Terminates the process immediately via `_exit` (`SYS_exit_group`) without
/// flushing stdio buffers or running `atexit` handlers (safe inside
/// `enter_zero_syscall_mode`).
#[cfg(unix)]
#[doc(hidden)]
pub fn exit_group_now(code: i32) -> ! {
    // SAFETY: `_exit` terminates the process immediately via exit_group.
    unsafe { libc::_exit(code) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;
    use std::sync::atomic::AtomicI32;
    use std::sync::{Mutex, MutexGuard, PoisonError};
    use std::time::Instant;

    #[test]
    fn a_folder_has_free_bytes_and_a_missing_one_an_error() {
        let free = free_bytes(&std::env::temp_dir()).expect("the free bytes");
        assert!(free > 0);
        let missing = free_bytes(Path::new("/no/such/folder/for/zero-rs"));
        assert_eq!(missing.expect_err("no folder").kind(), ErrorKind::NotFound);
    }

    /// A file system whose locks may not keep out a process on another
    /// machine is told by its type, as `statfs` gives it on Linux and on
    /// macOS: one of a network, or one in user space, which may be one. A
    /// local file system is not one of them, and the folder the tests write
    /// in is on a local one.
    #[test]
    fn a_file_system_of_a_network_is_told_by_its_type() {
        let remote = [
            (0x6969, "nfs"),
            (0x517b, "smb"),
            (0xff53_4d42, "cifs"),
            (0xfe53_4d42, "smb2"),
            (0x6573_5546, "fuse"),
            (0x0102_1997, "9p"),
            (0x00c3_6400, "ceph"),
            (0x5346_414f, "afs"),
            (0x7375_7245, "coda"),
            (0x0bd0_0bd0, "lustre"),
            (0x786f_4256, "vboxsf"),
            (0x1983_0326, "beegfs"),
        ];
        for (magic, name) in remote {
            assert_eq!(remote_by_magic(magic), Some(name), "{magic:#x}");
        }
        // ext4, XFS, Btrfs, tmpfs, overlayfs, ZFS and F2FS.
        let local = [
            0xef53,
            0x5846_5342,
            0x9123_683e,
            0x0102_1994,
            0x794c_7630,
            0x2fc1_2fc1,
            0xf2f5_2010,
        ];
        for magic in local {
            assert_eq!(remote_by_magic(magic), None, "{magic:#x}");
        }
        for name in [
            "nfs", "smbfs", "afpfs", "webdav", "cifs", "macfuse", "osxfuse",
        ] {
            assert_eq!(remote_by_name(name), Some(name));
        }
        for name in ["apfs", "hfs", "msdos", "exfat", "devfs", "tmpfs", ""] {
            assert_eq!(remote_by_name(name), None, "{name}");
        }
        assert_eq!(remote_file_system(&std::env::temp_dir()).unwrap(), None);
        let missing = remote_file_system(Path::new("/no/such/folder/for/zero-rs"));
        assert_eq!(missing.expect_err("no folder").kind(), ErrorKind::NotFound);
    }

    /// The signal [`note`] was last called with, or 0.
    static GOT: AtomicI32 = AtomicI32::new(0);

    fn note(signal: i32) {
        GOT.store(signal, Ordering::SeqCst);
    }

    /// The signal [`own`] last received, or 0.
    static OWN: AtomicI32 = AtomicI32::new(0);

    /// A handler of the test's own, as a program may have installed before
    /// it takes the stop signals.
    extern "C" fn own(signal: libc::c_int) {
        OWN.store(signal, Ordering::SeqCst);
    }

    fn own_handler() -> libc::sighandler_t {
        own as extern "C" fn(libc::c_int) as libc::sighandler_t
    }

    /// The actions of signals are the process's, and the tests run on
    /// threads of one process: those that change them run one at a time.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

    /// The actions of SIGINT and SIGTERM as a test found them, put back when
    /// it ends, however it ends; and the test's turn, held as long.
    struct Actions {
        found: [libc::sigaction; 2],
        _turn: MutexGuard<'static, ()>,
    }

    impl Actions {
        fn take_turn() -> Actions {
            let turn = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
            GOT.store(0, Ordering::SeqCst);
            OWN.store(0, Ordering::SeqCst);
            Actions {
                found: [action_of(libc::SIGINT), action_of(libc::SIGTERM)],
                _turn: turn,
            }
        }
    }

    impl Drop for Actions {
        fn drop(&mut self) {
            *IN_DROP.lock().unwrap_or_else(PoisonError::into_inner) = None;
            for (signal, found) in SIGNALS.iter().zip(&self.found) {
                // SAFETY: `sigaction` reads the action, which lives across
                // the call, and is given no old one to fill.
                unsafe { libc::sigaction(*signal, found, std::ptr::null_mut()) };
            }
        }
    }

    /// The action of `signal` now.
    fn action_of(signal: libc::c_int) -> libc::sigaction {
        // SAFETY: all zeros is a valid `sigaction`, which the call fills;
        // with no new action given it changes nothing.
        unsafe {
            let mut now: libc::sigaction = std::mem::zeroed();
            assert_eq!(libc::sigaction(signal, std::ptr::null(), &mut now), 0);
            now
        }
    }

    /// Sets the action of `signal` to `handler`, which may be `SIG_DFL` or
    /// `SIG_IGN`.
    fn set_action(signal: libc::c_int, handler: libc::sighandler_t) {
        // SAFETY: as in `on_stop`: all zeros is a valid `sigaction`, the set
        // is filled by `sigemptyset`, and the action lives across the call;
        // the handler of the test's own only stores to an atomic.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = handler;
            libc::sigemptyset(&mut action.sa_mask);
            assert_eq!(libc::sigaction(signal, &action, std::ptr::null_mut()), 0);
        }
    }

    fn raise(signal: libc::c_int) {
        // SAFETY: `raise` takes a signal's number and touches no memory. The
        // tests raise a signal only while its action is a handler or to
        // ignore it, never the default, which would end them all.
        assert_eq!(unsafe { libc::raise(signal) }, 0);
    }

    fn raise_sigterm() {
        raise(libc::SIGTERM);
    }

    /// Waits up to `secs` for `seen` to hold a signal, and returns it.
    fn wait_for(seen: &AtomicI32, secs: u64) -> i32 {
        let start = Instant::now();
        while seen.load(Ordering::SeqCst) == 0 && start.elapsed() < Duration::from_secs(secs) {
            std::thread::sleep(Duration::from_millis(5));
        }
        seen.load(Ordering::SeqCst)
    }

    #[test]
    fn a_stop_signal_reaches_the_thread_and_the_actions_there_were_are_back_after() {
        let _actions = Actions::take_turn();
        // The default for SIGINT, and a handler of the program's own for
        // SIGTERM.
        set_action(libc::SIGINT, libc::SIG_DFL);
        set_action(libc::SIGTERM, own_handler());
        let stop = on_stop(note).expect("the signals taken");
        assert!(on_stop(note).is_err(), "one at a time");
        raise(libc::SIGTERM);
        assert_eq!(wait_for(&GOT, 10), libc::SIGTERM);
        assert_eq!(OWN.load(Ordering::SeqCst), 0, "taken from the handler");
        drop(stop);
        assert_eq!(action_of(libc::SIGINT).sa_sigaction, libc::SIG_DFL);
        assert_eq!(action_of(libc::SIGTERM).sa_sigaction, own_handler());
        // The same handler, and it works.
        raise(libc::SIGTERM);
        assert_eq!(wait_for(&OWN, 10), libc::SIGTERM);
        let again = on_stop(note).expect("taken again once given back");
        drop(again);
    }

    #[test]
    fn a_signal_ignored_when_the_signals_are_taken_stays_ignored() {
        let _actions = Actions::take_turn();
        // As a shell has a command it runs in the background ignore SIGINT.
        set_action(libc::SIGINT, libc::SIG_IGN);
        set_action(libc::SIGTERM, libc::SIG_DFL);
        let stop = on_stop(note).expect("the signals taken");
        assert_eq!(action_of(libc::SIGINT).sa_sigaction, libc::SIG_IGN);
        raise(libc::SIGINT);
        // Ten looks of the thread, and the run is not stopped.
        std::thread::sleep(LOOK * 10);
        assert_eq!(GOT.load(Ordering::SeqCst), 0, "SIGINT stopped the run");
        // SIGTERM is taken still.
        raise(libc::SIGTERM);
        assert_eq!(wait_for(&GOT, 10), libc::SIGTERM);
        drop(stop);
        assert_eq!(action_of(libc::SIGINT).sa_sigaction, libc::SIG_IGN);
        assert_eq!(action_of(libc::SIGTERM).sa_sigaction, libc::SIG_DFL);
    }

    #[test]
    fn a_signal_received_as_the_signals_are_given_back_reaches_the_action_put_back() {
        let _actions = Actions::take_turn();
        set_action(libc::SIGINT, libc::SIG_DFL);
        set_action(libc::SIGTERM, own_handler());
        let stop = on_stop(note).expect("the signals taken");
        // SIGTERM comes once the thread has ended, before the actions are
        // put back: too late for the thread, and so for the action put back.
        *IN_DROP.lock().unwrap_or_else(PoisonError::into_inner) = Some(raise_sigterm);
        drop(stop);
        assert_eq!(GOT.load(Ordering::SeqCst), 0, "the thread had ended");
        assert_eq!(
            OWN.load(Ordering::SeqCst),
            libc::SIGTERM,
            "the signal was lost"
        );
    }

    #[cfg(target_os = "linux")]
    fn get_busy_poll(stream: &TcpStream) -> io::Result<libc::c_int> {
        let mut val: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `stream` is live across the call, `val` is a valid writable
        // `libc::c_int`, and `len` is initialized to its byte size.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BUSY_POLL,
                (&raw mut val).cast::<libc::c_void>(),
                &raw mut len,
            )
        };
        if rc == 0 {
            Ok(val)
        } else {
            Err(io::Error::last_os_error())
        }
    }

    #[test]
    fn busy_poll_zero_makes_no_change_and_nonzero_handles_privilege_or_support() {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let client = TcpStream::connect(addr).expect("connect loopback");
        let (_server, _) = listener.accept().expect("accept loopback");

        #[cfg(target_os = "linux")]
        let before = get_busy_poll(&client);

        assert!(!set_busy_poll(&client, 0).expect("zero is a no-op"));

        #[cfg(target_os = "linux")]
        {
            if let Ok(initial) = before {
                assert_eq!(get_busy_poll(&client).expect("read back"), initial);
            }
            let overflow = set_busy_poll(&client, u32::MAX).expect_err("u32::MAX overflows c_int");
            assert_eq!(overflow.kind(), ErrorKind::InvalidInput);
            match set_busy_poll(&client, 50) {
                Ok(applied) => {
                    assert!(applied);
                    assert_eq!(get_busy_poll(&client).expect("read applied"), 50);
                }
                Err(err) => {
                    assert!(
                        matches!(
                            err.kind(),
                            ErrorKind::PermissionDenied | ErrorKind::Unsupported
                        ) || matches!(
                            err.raw_os_error(),
                            Some(libc::EPERM | libc::ENOPROTOOPT | libc::EOPNOTSUPP)
                        ),
                        "unexpected error setting SO_BUSY_POLL: {err:?}"
                    );
                }
            }
        }

        #[cfg(not(target_os = "linux"))]
        {
            assert!(!set_busy_poll(&client, 50).expect("non-linux is a no-op"));
            assert!(!set_busy_poll(&client, u32::MAX).expect("non-linux is a no-op"));
        }
    }

    #[test]
    fn wait_readable_and_writable_track_socket_readiness() {
        use std::io::Write;
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let mut client = TcpStream::connect(addr).expect("connect loopback");
        let (server, _) = listener.accept().expect("accept loopback");
        client.set_nonblocking(true).expect("nonblocking client");
        server.set_nonblocking(true).expect("nonblocking server");

        assert!(!wait_readable(&server, Duration::from_millis(5)));
        assert!(wait_writable(&client, Duration::from_millis(50)));
        client.write_all(b"p").expect("write byte");
        assert!(wait_readable(&server, Duration::from_millis(200)));
    }

    #[test]
    fn wait_readable_fds_handles_timeout_single_ready_and_hangup() {
        let mut p1 = [0 as libc::c_int; 2];
        let mut p2 = [0 as libc::c_int; 2];
        // SAFETY: `p1` and `p2` are valid writable 2-int arrays for `pipe(2)`.
        assert_eq!(unsafe { libc::pipe(p1.as_mut_ptr()) }, 0);
        // SAFETY: as above.
        assert_eq!(unsafe { libc::pipe(p2.as_mut_ptr()) }, 0);
        struct CloseOnDrop(libc::c_int);
        impl Drop for CloseOnDrop {
            fn drop(&mut self) {
                if self.0 >= 0 {
                    // SAFETY: closes the owned pipe descriptor once.
                    unsafe { libc::close(self.0) };
                }
            }
        }
        let r1 = CloseOnDrop(p1[0]);
        let w1 = CloseOnDrop(p1[1]);
        let r2 = CloseOnDrop(p2[0]);
        let mut w2 = CloseOnDrop(p2[1]);

        // SAFETY: descriptors remain open for the duration of these borrows.
        let fds = unsafe { [BorrowedFd::borrow_raw(r1.0), BorrowedFd::borrow_raw(r2.0)] };
        let mut ready = vec![99];

        assert_eq!(
            wait_readable_fds(&[], Some(Duration::from_millis(10)), &mut ready).unwrap(),
            0
        );
        assert!(ready.is_empty());

        assert_eq!(
            wait_readable_fds(&fds, Some(Duration::from_millis(10)), &mut ready).unwrap(),
            0
        );
        assert!(ready.is_empty());

        let byte = 0x5au8;
        // SAFETY: `w1.0` is an open pipe write end and `byte` is 1 live byte.
        assert_eq!(unsafe { libc::write(w1.0, (&raw const byte).cast(), 1) }, 1);
        assert_eq!(
            wait_readable_fds(&fds, Some(Duration::from_millis(200)), &mut ready).unwrap(),
            1
        );
        assert_eq!(ready, vec![0]);

        let mut sink = 0u8;
        // SAFETY: `r1.0` has 1 readable byte and `sink` is 1 writable byte.
        assert_eq!(unsafe { libc::read(r1.0, (&raw mut sink).cast(), 1) }, 1);

        // SAFETY: closing `w2` triggers `POLLHUP` on `r2`.
        unsafe { libc::close(w2.0) };
        w2.0 = -1;
        assert_eq!(
            wait_readable_fds(&fds, Some(Duration::from_millis(200)), &mut ready).unwrap(),
            1
        );
        assert_eq!(ready, vec![1]);
    }
}
