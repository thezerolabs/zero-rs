//! RDMA: the binding to the verbs library, loaded at run time.
//!
//! Compiled only on Linux with glibc: the library is found with `dlvsym`,
//! which musl does not have. Nothing is linked at build time and no header is
//! needed; a machine without the library runs as before, and says why
//! ([`Unavailable`]).
//!
//! # The rule for `unsafe`
//!
//! All `unsafe` code of RDMA is in this module: `loader.rs` and `sys.rs`.
//! Every block carries a `SAFETY:` comment naming what it relies on, and every
//! block is listed here, so that a reviewer can check the count.
//!
//! `sys.rs`:
//! 1. `Symbols::resolve`, a required symbol: the address `Resolve` gave, as a
//!    pointer to a function of its line's type (one block, expanded for each
//!    of the 25 required symbols).
//! 2. The same for an optional symbol (one block, expanded twice).
//!
//! `loader.rs`:
//! 3. `Opened::open`: `dlopen`.
//! 4. `Opened::resolve`: `dlvsym`.
//! 5. `last_dl_error`: `dlerror`.
//! 6. `last_dl_error`: the string `dlerror` returned.
//! 7. `DeviceList::get`: `ibv_get_device_list`.
//! 8. `DeviceList::iter`: an entry of the list.
//! 9. `Listed::name`: `ibv_get_device_name`.
//! 10. `Listed::name`: the string it returned.
//! 11. `DeviceList::drop`: `ibv_free_device_list`.
//! 12. `settle_fork`: `ibv_is_fork_initialized`.
//! 13. `settle_fork`: `ibv_fork_init`.
//!
//! The `unsafe` trait `Resolve` has one implementation outside tests,
//! `Opened`, whose `SAFETY:` comment says why its addresses have the types of
//! `layout/calls.txt`.
//!
//! # What is kept by hand, and how it is checked
//!
//! `sys.rs` keeps the library's structures and constants by hand. The test
//! `layouts_match_the_v50_header` compares each size, offset and constant with
//! `layout/v50.txt`, which `layout/gen.sh` made by compiling `layout/gen.c`
//! against the headers of rdma-core v50.0; `signatures_match_the_call_list`
//! compares the type of every call with `layout/calls.txt`, whose C side
//! `gen.sh` compiled with `-Werror` against the same headers.
// The calls declared in sys.rs are made from verbs.rs, which comes with the
// checks that guard them.
#![expect(
    dead_code,
    reason = "the calls are made from verbs.rs, which comes next"
)]

mod loader;
mod sys;

pub use loader::Unavailable;
