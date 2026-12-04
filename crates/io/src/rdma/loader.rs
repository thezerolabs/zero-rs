//! Loading the verbs library at run time, and the first calls into it.
//!
//! `libibverbs.so.1` is opened with `dlopen` the first time RDMA is asked for
//! and is never closed, so that no pointer into it, and no thread inside it,
//! can outlive it. Each symbol is resolved with `dlvsym` at the version its
//! line of `layout/calls.txt` names, so that a later version of a symbol,
//! with another type, is never picked up by accident.
//!
//! Straight after the symbols resolve, and before any other call, fork
//! support is asked for unless the library says the kernel does not need it:
//! some providers mark their own queues `MADV_DONTFORK` when they make them,
//! and fork support asked for after that is refused.
//!
//! What fails here fails for the life of the process: a library that could
//! not be loaded is not looked for again.

use core::ffi::{CStr, c_int, c_void};
use core::fmt;
use core::ptr::{self, NonNull};
use std::sync::OnceLock;

use super::sys::{IBV_FORK_UNNEEDED, IBV_TRANSPORT_IWARP, IbvContext, IbvDevice, Symbols};

/// The file the library is loaded from: its name since its first release.
const LIBRARY: &CStr = c"libibverbs.so.1";

/// Why RDMA cannot be used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unavailable {
    /// The verbs library could not be loaded; what `dlerror` said.
    NoLibrary(String),
    /// The library has no symbol of this name at this version.
    MissingSymbol {
        /// The symbol's name.
        name: &'static str,
        /// The version it was looked for at.
        version: &'static str,
    },
    /// `ibv_fork_init` refused, with the number it returned.
    ForkSupportRefused(i32),
    /// The library could not list its devices; the system's error number.
    NoDeviceList(i32),
    /// A structure the library returned did not say what the layouts kept
    /// by hand expect, so no call through it is safe; which check failed.
    LayoutCheck(&'static str),
}

impl fmt::Display for Unavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoLibrary(why) => write!(f, "the verbs library could not be loaded: {why}"),
            Self::MissingSymbol { name, version } => {
                write!(f, "the verbs library has no {name} at version {version}")
            }
            Self::ForkSupportRefused(code) => {
                write!(f, "fork support refused: ibv_fork_init returned {code}")
            }
            Self::NoDeviceList(errno) => {
                write!(
                    f,
                    "the verbs library could not list its devices: error {errno}"
                )
            }
            Self::LayoutCheck(which) => write!(f, "layout check failed: {which}"),
        }
    }
}

impl std::error::Error for Unavailable {}

/// Finds a function of the verbs library by name and version.
///
/// # Safety
///
/// For a name and version of a line of `layout/calls.txt`, `resolve` returns
/// either `None` or the address of a function whose C type is the one that
/// line gives, which stays valid for the rest of the process. The table of
/// symbols turns each address into a pointer of that line's Rust type, which
/// `signatures_match_the_call_list` checks is the C type's translation.
pub(crate) unsafe trait Resolve {
    /// The address of `name` at `version`, if the library has it.
    fn resolve(&self, name: &CStr, version: &CStr) -> Option<NonNull<c_void>>;
}

/// The library as `dlopen` opened it.
///
/// It has no `Drop`: the handle is never given to `dlclose`.
struct Opened {
    handle: NonNull<c_void>,
}

impl Opened {
    /// Opens the library, resolving all its symbols now (`RTLD_NOW`) and
    /// keeping them out of the process's global namespace (`RTLD_LOCAL`).
    fn open(file: &CStr) -> Result<Self, Unavailable> {
        // SAFETY: `file` ends with a NUL. Loading runs the library's own
        // initialisers, which is what any program linked against it does.
        let handle = unsafe { libc::dlopen(file.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        match NonNull::new(handle) {
            Some(handle) => Ok(Self { handle }),
            None => Err(Unavailable::NoLibrary(last_dl_error())),
        }
    }
}

// SAFETY: `dlvsym` returns the library's own definition of a symbol at a
// version, and the handle is never closed, so the address stays valid for the
// rest of the process. A symbol's type is fixed for its version: the library's
// map of versions (libibverbs.map.in) is how rdma-core keeps old programs
// working, and a call whose type changed gets a new version. The C types of
// calls.txt are those of v50's headers (gen.sh compiles each against them), for
// versions 1.0 to 1.13, which every release since keeps.
unsafe impl Resolve for Opened {
    fn resolve(&self, name: &CStr, version: &CStr) -> Option<NonNull<c_void>> {
        // SAFETY: the handle came from `dlopen` and is never closed; both
        // strings end with a NUL.
        let address =
            unsafe { libc::dlvsym(self.handle.as_ptr(), name.as_ptr(), version.as_ptr()) };
        NonNull::new(address)
    }
}

/// What `dlerror` says about the last failure of this thread's `dl` calls.
fn last_dl_error() -> String {
    // SAFETY: `dlerror` takes nothing, and returns null or a string that
    // stays valid until this thread's next `dl` call.
    let text = unsafe { libc::dlerror() };
    if text.is_null() {
        return String::from("no reason given");
    }
    // SAFETY: not null, so a string ending with a NUL, valid until this
    // thread's next `dl` call; it is copied before any.
    unsafe { CStr::from_ptr(text) }
        .to_string_lossy()
        .into_owned()
}

/// Whether the library is guarding registered memory across `fork`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fork {
    /// The kernel copies pinned pages for a child, so no guard is needed.
    NotNeeded,
    /// `ibv_fork_init` succeeded: the library marks every registered range
    /// `MADV_DONTFORK` itself, page by page.
    Guarded,
}

/// The loaded library: every symbol resolved, and fork support settled.
pub(crate) struct Library {
    symbols: Symbols,
    fork: Fork,
    /// The first check at run time that failed, after which nothing more is
    /// called through the library.
    refused: OnceLock<&'static str>,
}

impl Library {
    /// Resolves every symbol through `resolver`, then settles fork support
    /// before any other call into the library.
    pub(crate) fn load(resolver: &dyn Resolve) -> Result<Self, Unavailable> {
        let symbols = Symbols::resolve(resolver)
            .map_err(|(name, version)| Unavailable::MissingSymbol { name, version })?;
        let fork = settle_fork(&symbols)?;
        Ok(Self {
            symbols,
            fork,
            refused: OnceLock::new(),
        })
    }

    /// `Ok` until a check at run time has failed; then, for the rest of the
    /// process, the reason of the first that did.
    pub(crate) fn usable(&self) -> Result<(), Unavailable> {
        match self.refused.get() {
            Some(which) => Err(Unavailable::LayoutCheck(which)),
            None => Ok(()),
        }
    }

    /// Makes the library unusable for the rest of the process because the
    /// check `which` failed, and returns the reason kept: the first one given.
    pub(crate) fn refuse(&self, which: &'static str) -> Unavailable {
        Unavailable::LayoutCheck(self.refused.get_or_init(|| which))
    }

    /// Opens the device named `name`, found in a fresh list of devices.
    pub(crate) fn open_device(&self, name: &str) -> Result<OpenedDevice, OpenError> {
        let list = DeviceList::get(&self.symbols).map_err(OpenError::Unavailable)?;
        let device = list
            .iter()
            .find(|device| device.name() == name)
            .ok_or(OpenError::NoSuchDevice)?;
        device.open().map_err(OpenError::Failed)
    }

    /// The symbols, each a function of its line's type.
    pub(crate) fn symbols(&self) -> &Symbols {
        &self.symbols
    }

    /// Whether the library guards registered memory across `fork`.
    pub(crate) fn fork(&self) -> Fork {
        self.fork
    }

    /// The names of the devices the library sees, in its order, without
    /// opening any of them.
    pub(crate) fn device_names(&self) -> Result<Vec<String>, Unavailable> {
        let list = DeviceList::get(&self.symbols)?;
        Ok(list.iter().map(|device| device.name()).collect())
    }
}

/// A device opened from the library's list, its context not yet checked.
pub(crate) struct OpenedDevice {
    /// What `ibv_open_device` returned.
    pub(crate) context: NonNull<IbvContext>,
    /// The device it was opened on: compared with the context's, never read.
    pub(crate) device: *mut IbvDevice,
    /// Whether the device's transport is iWARP.
    pub(crate) iwarp: bool,
}

/// Why a device could not be opened.
#[derive(Debug)]
pub(crate) enum OpenError {
    /// The library could not list its devices.
    Unavailable(Unavailable),
    /// No device of the list has the name.
    NoSuchDevice,
    /// `ibv_open_device` failed, with the system's error number.
    Failed(i32),
}

/// The library's list of devices, freed when dropped.
pub(crate) struct DeviceList<'a> {
    symbols: &'a Symbols,
    devices: NonNull<*mut IbvDevice>,
    count: usize,
}

impl<'a> DeviceList<'a> {
    /// Asks the library for its list of devices.
    pub(crate) fn get(symbols: &'a Symbols) -> Result<Self, Unavailable> {
        let mut count: c_int = 0;
        // SAFETY: `count` is a place for the library to write the number of
        // devices; it reads nothing else of ours.
        let devices = unsafe { (symbols.get_device_list)(&mut count) };
        match NonNull::new(devices) {
            Some(devices) => Ok(Self {
                symbols,
                devices,
                count: usize::try_from(count).unwrap_or(0),
            }),
            None => Err(Unavailable::NoDeviceList(
                std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
            )),
        }
    }

    /// Each device of the list, in its order. A device borrows the list, so
    /// it cannot be used once the list is freed.
    pub(crate) fn iter(&self) -> impl Iterator<Item = Listed<'_>> + '_ {
        (0..self.count).map_while(|index| {
            // SAFETY: the list holds `count` devices and then a null
            // (ibv_get_device_list(3)), so `index` < `count` is in it; it
            // stays valid until `drop`, which this borrow of the list outlasts.
            let device = NonNull::new(unsafe { *self.devices.as_ptr().add(index) })?;
            Some(Listed {
                device,
                symbols: self.symbols,
            })
        })
    }
}

/// A device of a live [`DeviceList`]. Only `DeviceList::iter` makes one, and
/// its lifetime is that borrow of the list.
#[derive(Clone, Copy)]
pub(crate) struct Listed<'list> {
    device: NonNull<IbvDevice>,
    symbols: &'list Symbols,
}

impl Listed<'_> {
    /// The device's name, as the library gives it.
    pub(crate) fn name(&self) -> String {
        // SAFETY: `device` is an entry of a list this value borrows, so the
        // list has not been freed. The library returns a pointer into the
        // device's own `name`, a string that ends with a NUL within its 64
        // bytes.
        let name = unsafe { (self.symbols.get_device_name)(self.device.as_ptr()) };
        if name.is_null() {
            return String::new();
        }
        // SAFETY: not null, so the device's name as above, valid while the
        // list is; it is copied here.
        unsafe { CStr::from_ptr(name) }
            .to_string_lossy()
            .into_owned()
    }

    /// Opens the device. Its context stays valid after the list is freed
    /// (ibv_free_device_list(3)); its device is only compared after that.
    pub(crate) fn open(&self) -> Result<OpenedDevice, i32> {
        // SAFETY: `device` is an entry of a list this value borrows, so the
        // list has not been freed; the device's fields up to its name were
        // set when the list was made, and this one is copied out.
        let transport = unsafe { ptr::read(&raw const (*self.device.as_ptr()).transport_type) };
        // SAFETY: as above, the device is an entry of a live list.
        let context = unsafe { (self.symbols.open_device)(self.device.as_ptr()) };
        match NonNull::new(context) {
            Some(context) => Ok(OpenedDevice {
                context,
                device: self.device.as_ptr(),
                iwarp: transport == IBV_TRANSPORT_IWARP,
            }),
            None => Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0)),
        }
    }
}

impl Drop for DeviceList<'_> {
    fn drop(&mut self) {
        // SAFETY: the list came from `ibv_get_device_list` and is freed once,
        // here. The borrows of `iter` and `name` have ended; a device opened
        // from it stays valid after (ibv_free_device_list(3)).
        unsafe { (self.symbols.free_device_list)(self.devices.as_ptr()) };
    }
}

/// Asks for fork support unless the library says the kernel needs none.
fn settle_fork(symbols: &Symbols) -> Result<Fork, Unavailable> {
    if let Some(is_fork_initialized) = symbols.is_fork_initialized {
        // SAFETY: takes nothing, and only reads the library's own state and
        // the kernel's answer to whether it copies pinned pages at fork.
        if unsafe { is_fork_initialized() } == IBV_FORK_UNNEEDED {
            return Ok(Fork::NotNeeded);
        }
    }
    // SAFETY: takes nothing. It is the first call into the library other than
    // `ibv_is_fork_initialized`, as ibv_fork_init(3) asks.
    match unsafe { (symbols.fork_init)() } {
        0 => Ok(Fork::Guarded),
        code => Err(Unavailable::ForkSupportRefused(code)),
    }
}

/// The library, loaded once for the process on first use, or why it could
/// not be.
pub(crate) fn library() -> Result<&'static Library, Unavailable> {
    static LOADED: OnceLock<Result<Library, Unavailable>> = OnceLock::new();
    LOADED
        .get_or_init(|| Library::load(&Opened::open(LIBRARY)?))
        .as_ref()
        .map_err(Clone::clone)
}

#[cfg(test)]
pub(crate) mod tests {
    use core::cell::RefCell;
    use core::ffi::{CStr, c_int, c_uint, c_void};
    use core::ptr::{self, NonNull};

    use super::super::sys::{
        self, ForkInit, FreeDeviceList, GetDeviceList, GetDeviceName, IBV_FORK_DISABLED,
        IBV_FORK_UNNEEDED, IbvDevice, IsForkInitialized,
    };
    use super::{Fork, Library, Resolve, Unavailable, library};

    /// A resolver the test controls: every symbol is a trap of its type that
    /// stops the process if called, unless the test names a function of its
    /// own for it, or names it missing.
    pub(crate) struct Fake {
        pub(crate) missing: Vec<&'static str>,
        pub(crate) given: Vec<(&'static str, NonNull<c_void>)>,
    }

    impl Fake {
        pub(crate) fn new() -> Self {
            Self {
                missing: Vec::new(),
                given: Vec::new(),
            }
        }
    }

    // SAFETY: every address is either a trap from `sys::traps`, declared with
    // the type alias of its own line, or one of the functions this module
    // gives, each coerced to its line's type alias where it is given
    // (`give!`), and all are functions of this program.
    unsafe impl Resolve for Fake {
        fn resolve(&self, name: &CStr, _version: &CStr) -> Option<NonNull<c_void>> {
            let name = name.to_str().ok()?;
            if self.missing.contains(&name) {
                return None;
            }
            match self.given.iter().find(|(given, _)| *given == name) {
                Some((_, address)) => Some(*address),
                None => sys::traps::address(name),
            }
        }
    }

    /// Gives `$function`, coerced to the type alias `$alias`, as `$name`.
    macro_rules! give {
        ($fake:expr, $name:literal, $alias:ty, $function:expr) => {{
            let function: $alias = $function;
            $fake.given.push((
                $name,
                core::ptr::NonNull::new(function as *mut core::ffi::c_void).unwrap(),
            ));
        }};
    }
    pub(crate) use give;

    thread_local! {
        static CALLS: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
        static FORK_STATUS: RefCell<c_uint> = const { RefCell::new(0) };
        static FORK_RESULT: RefCell<c_int> = const { RefCell::new(0) };
    }

    fn record(call: &'static str) {
        CALLS.with(|calls| calls.borrow_mut().push(call));
    }

    fn calls() -> Vec<&'static str> {
        CALLS.with(|calls| calls.borrow_mut().split_off(0))
    }

    unsafe extern "C" fn is_fork_initialized() -> c_uint {
        record("ibv_is_fork_initialized");
        FORK_STATUS.with(|status| *status.borrow())
    }

    unsafe extern "C" fn fork_init() -> c_int {
        record("ibv_fork_init");
        FORK_RESULT.with(|result| *result.borrow())
    }

    /// An empty list: just the null that ends it.
    unsafe extern "C" fn get_device_list(count: *mut c_int) -> *mut *mut IbvDevice {
        record("ibv_get_device_list");
        // SAFETY: the binding passes a place for the count.
        unsafe { count.write(0) };
        Box::into_raw(Box::new(ptr::null_mut::<IbvDevice>()))
    }

    unsafe extern "C" fn free_device_list(list: *mut *mut IbvDevice) {
        record("ibv_free_device_list");
        // SAFETY: made by `get_device_list` above with `Box::into_raw`.
        drop(unsafe { Box::from_raw(list) });
    }

    unsafe extern "C" fn get_device_name(_device: *mut IbvDevice) -> *const core::ffi::c_char {
        record("ibv_get_device_name");
        c"none".as_ptr()
    }

    fn fake_library(fork_status: c_uint, fork_result: c_int) -> Fake {
        FORK_STATUS.with(|status| *status.borrow_mut() = fork_status);
        FORK_RESULT.with(|result| *result.borrow_mut() = fork_result);
        let mut fake = Fake::new();
        give!(
            fake,
            "ibv_is_fork_initialized",
            IsForkInitialized,
            is_fork_initialized
        );
        give!(fake, "ibv_fork_init", ForkInit, fork_init);
        give!(fake, "ibv_get_device_list", GetDeviceList, get_device_list);
        give!(
            fake,
            "ibv_free_device_list",
            FreeDeviceList,
            free_device_list
        );
        give!(fake, "ibv_get_device_name", GetDeviceName, get_device_name);
        fake
    }

    #[test]
    fn a_missing_symbol_makes_rdma_unavailable() {
        let mut fake = fake_library(IBV_FORK_UNNEEDED, 0);
        fake.missing.push("ibv_query_gid");
        let refused = Library::load(&fake).err();
        assert_eq!(
            refused,
            Some(Unavailable::MissingSymbol {
                name: "ibv_query_gid",
                version: "IBVERBS_1.1",
            })
        );
        assert_eq!(
            refused.map(|why| why.to_string()).as_deref(),
            Some("the verbs library has no ibv_query_gid at version IBVERBS_1.1")
        );
        assert_eq!(
            calls(),
            Vec::<&str>::new(),
            "nothing is called once a symbol is missing"
        );

        for line in sys::DECLARED.iter().filter(|line| line.required) {
            let mut fake = fake_library(IBV_FORK_UNNEEDED, 0);
            fake.missing.push(line.name);
            match Library::load(&fake) {
                Err(Unavailable::MissingSymbol { name, version }) => {
                    assert_eq!((name, version), (line.name, line.version));
                }
                _ => panic!("{} missing was not refused", line.name),
            }
            assert_eq!(calls(), Vec::<&str>::new());
        }
    }

    #[test]
    fn an_optional_symbol_may_be_missing() {
        let mut fake = fake_library(IBV_FORK_DISABLED, 0);
        fake.missing
            .extend(["_ibv_query_gid_table", "ibv_is_fork_initialized"]);
        let loaded = Library::load(&fake).expect("loads without its optional symbols");
        assert!(loaded.symbols().query_gid_table.is_none());
        assert!(loaded.symbols().is_fork_initialized.is_none());
        assert_eq!(
            loaded.fork(),
            Fork::Guarded,
            "without the question, fork support is asked for"
        );
        assert_eq!(calls(), ["ibv_fork_init"]);
    }

    #[test]
    fn fork_init_comes_before_the_device_list() {
        let fake = fake_library(IBV_FORK_DISABLED, 0);
        let loaded = Library::load(&fake).expect("loads");
        assert_eq!(loaded.fork(), Fork::Guarded);
        assert_eq!(loaded.device_names(), Ok(Vec::new()));
        assert_eq!(
            calls(),
            [
                "ibv_is_fork_initialized",
                "ibv_fork_init",
                "ibv_get_device_list",
                "ibv_free_device_list",
            ]
        );

        let fake = fake_library(IBV_FORK_UNNEEDED, 0);
        let loaded = Library::load(&fake).expect("loads");
        assert_eq!(loaded.fork(), Fork::NotNeeded);
        assert_eq!(
            calls(),
            ["ibv_is_fork_initialized"],
            "not asked for when not needed"
        );

        let fake = fake_library(IBV_FORK_DISABLED, 22);
        let refused = Library::load(&fake).err();
        assert_eq!(refused, Some(Unavailable::ForkSupportRefused(22)));
        assert!(refused.is_some_and(|why| why.to_string().starts_with("fork support refused")));
        assert_eq!(calls(), ["ibv_is_fork_initialized", "ibv_fork_init"]);
    }

    #[test]
    fn a_failed_check_makes_the_library_unusable_for_good() {
        let fake = fake_library(IBV_FORK_UNNEEDED, 0);
        let loaded = Library::load(&fake).expect("loads");
        assert_eq!(loaded.usable(), Ok(()));
        let first = "the context's poll_cq is null";
        assert_eq!(loaded.refuse(first), Unavailable::LayoutCheck(first));
        assert_eq!(loaded.usable(), Err(Unavailable::LayoutCheck(first)));
        assert_eq!(
            loaded.refuse("another"),
            Unavailable::LayoutCheck(first),
            "the first reason is kept"
        );
        assert_eq!(
            Unavailable::LayoutCheck(first).to_string(),
            "layout check failed: the context's poll_cq is null"
        );
        let _ = calls();
    }

    /// The one test that loads the real library. It passes whatever it finds,
    /// and prints what that is.
    #[test]
    fn the_library_loads_and_lists_devices_without_using_any() {
        match library() {
            Err(why) => println!("no RDMA library: {why}"),
            Ok(loaded) => {
                println!(
                    "the verbs library loaded; fork support: {:?}",
                    loaded.fork()
                );
                println!(
                    "optional symbols: _ibv_query_gid_table {}, ibv_is_fork_initialized {}",
                    loaded.symbols().query_gid_table.is_some(),
                    loaded.symbols().is_fork_initialized.is_some(),
                );
                match loaded.device_names() {
                    Ok(names) => println!("devices: {names:?}"),
                    Err(why) => println!("no device list: {why}"),
                }
                assert_eq!(
                    library().map(|again| ptr::eq(again, loaded)),
                    Ok(true),
                    "loaded once for the process"
                );
            }
        }
    }
}
