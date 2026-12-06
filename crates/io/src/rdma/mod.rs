//! RDMA: the binding to the verbs library, loaded at run time.
//!
//! Compiled only on Linux with glibc: the library is found with `dlvsym`,
//! which musl does not have. Nothing is linked at build time and no header is
//! needed; a machine without the library runs as before, and says why
//! ([`Unavailable`]).
//!
//! - [`verbs`]: the seam of the verbs ([`verbs::Verbs`]) and the binding
//!   behind it ([`verbs::LibVerbs`]), with the checks of what the library
//!   returns.
//! - [`buffers`]: registered buffers and their postings, the one value that
//!   owns every verbs object of the node ([`buffers::Owner`]), the drain of a
//!   pair before its destroy, and the loopback self-test
//!   ([`buffers::self_test`]).
//! - [`net`]: what is read of the system around a device: whether it is a
//!   software device, and the GID of a network interface's address.
//!
//! # The rule for `unsafe`
//!
//! All `unsafe` code of RDMA is in this module. Every block carries a
//! `SAFETY:` comment naming what it relies on, and every block outside the
//! tests is listed here, so that a reviewer can check the count.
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
//! 11. `Listed::open`: the device's transport.
//! 12. `Listed::open`: `ibv_open_device`.
//! 13. `DeviceList::drop`: `ibv_free_device_list`.
//! 14. `settle_fork`: `ibv_is_fork_initialized`.
//! 15. `settle_fork`: `ibv_fork_init`.
//!
//! `verbs.rs`, memory:
//! 16. `Memory::map`: `mmap`.
//! 17. `Memory::map`: `madvise(MADV_DONTFORK)`.
//! 18. `Memory::heap`: `alloc_zeroed`.
//! 19. `Memory::drop`: `munmap`.
//! 20. `Memory::drop`: `dealloc`.
//!
//! `verbs.rs`, descriptors:
//! 21. `fd_is_open`: `fcntl(F_GETFD)`.
//! 22. `set_nonblocking`: `fcntl(F_GETFL)`.
//! 23. `set_nonblocking`: `fcntl(F_SETFL)`.
//!
//! `verbs.rs`, objects made and destroyed:
//! 24. `close_device`: `ibv_close_device`.
//! 25. `PdInner::release`: `ibv_dealloc_pd`.
//! 26. `Region::release`: `ibv_dereg_mr`.
//! 27. `ChannelInner::release`: `ibv_destroy_comp_channel`.
//! 28. `CqInner::acknowledge`: `ibv_ack_cq_events`.
//! 29. `CqInner::release`: `ibv_destroy_cq`.
//! 30. `Qp::release`: `ibv_destroy_qp`.
//! 31. `LibVerbs::open`: the copy of the context for `check_context`.
//! 32. `LibVerbs::alloc_pd`: `ibv_alloc_pd`.
//! 33. `LibVerbs::register`: `ibv_reg_mr`.
//! 34. `LibVerbs::register`: the region's key.
//! 35. `LibVerbs::create_channel`: `ibv_create_comp_channel`.
//! 36. `LibVerbs::create_channel`: the channel's descriptor.
//! 37. `LibVerbs::create_cq`: `ibv_create_cq`.
//! 38. `LibVerbs::create_cq`: the copy of the queue for `check_cq`.
//! 39. `LibVerbs::create_qp`: `ibv_create_qp`.
//! 40. `LibVerbs::create_qp`: the copy of the pair for `check_qp`.
//!
//! `verbs.rs`, queries and changes:
//! 41. `LibVerbs::query_device`: `ibv_query_device`.
//! 42. `LibVerbs::query_port`: `ibv_query_port`.
//! 43. `LibVerbs::gids`: `_ibv_query_gid_table`.
//! 44. `LibVerbs::gids`: `ibv_query_gid`.
//! 45. `LibVerbs::modify`: `ibv_modify_qp`.
//! 46. `LibVerbs::query_qp`: `ibv_query_qp`.
//!
//! `verbs.rs`, events:
//! 47. `LibVerbs::take_async_event`: `ibv_get_async_event`.
//! 48. `LibVerbs::take_async_event`: the pair's number of a pair's event.
//! 49. `LibVerbs::take_async_event`: the port's number of a port's event.
//! 50. `LibVerbs::take_async_event`: `ibv_ack_async_event`.
//! 51. `LibVerbs::take_cq_event`: `ibv_get_cq_event`.
//!
//! `verbs.rs`, the data path, through the context's table. A post writes
//! each request and scatter entry it uses once, through the pointer it then
//! gives the provider, and names their arrays no more, so that nothing ends
//! those pointers' use before the provider reads through them:
//! 52. `LibVerbs::post_recv`: a scatter entry, written.
//! 53. `LibVerbs::post_recv`: a request, written.
//! 54. `LibVerbs::post_recv`: `post_recv`.
//! 55. `LibVerbs::post_send`: a scatter entry, written.
//! 56. `LibVerbs::post_send`: a request, written.
//! 57. `LibVerbs::post_send`: `post_send`.
//! 58. `LibVerbs::poll`: `poll_cq`.
//! 59. `LibVerbs::arm`: `req_notify_cq`.
//!
//! `net.rs`:
//! 60. `Addresses::get`: `getifaddrs`.
//! 61. `Addresses::find`: an entry of the list.
//! 62. `Addresses::find`: the interface's name.
//! 63. `Addresses::find`: `if_nametoindex`.
//! 64. `Addresses::drop`: `freeifaddrs`.
//! 65. `socket_address`: the address's family.
//! 66. `socket_address`: an IPv4 address.
//! 67. `socket_address`: an IPv6 address.
//!
//! `buffers.rs`, the only slices of registered memory:
//! 68. `Filled::bytes`: the bytes of a receive buffer, lent on its
//!     completion.
//! 69. `Writing::bytes_mut`: the bytes of a free send buffer, to write.
//! 70. `Owner::free_receive`: the bytes of a free receive buffer, to read.
//!
//! `unsafe` implementations:
//! - the trait `Resolve` has one implementation outside tests, `Opened`,
//!   whose `SAFETY:` comment says why its addresses have the types of
//!   `layout/calls.txt`;
//! - `Send` and `Sync` for `Memory`, and, through one macro with one
//!   `SAFETY:` comment, for the six handles of `LibVerbs` (`ContextInner`,
//!   `PdInner`, `Region`, `ChannelInner`, `CqInner`, `Qp`).
//!
//! # What is kept by hand, and how it is checked
//!
//! `sys.rs` keeps the library's structures and constants by hand. The test
//! `layouts_match_the_v50_header` compares each size, offset and constant with
//! `layout/v50.txt`, which `layout/gen.sh` made by compiling `layout/gen.c`
//! against the headers of rdma-core v50.0; `signatures_match_the_call_list`
//! compares the type of every call with `layout/calls.txt`, whose C side
//! `gen.sh` compiled with `-Werror` against the same headers. What the library
//! returns is checked again at run time (`verbs.rs`).

pub mod buffers;
pub mod frame;
mod loader;
pub mod net;
#[cfg(feature = "rdma-stand-in")]
pub mod stand_in;
mod sys;
pub mod verbs;

pub use loader::Unavailable;

/// Counts units of work of the data path: a request or scatter entry
/// written for a post, or a look at or a take from a slot's list of free
/// send buffers. The tests read the count to show that a post's work does
/// not grow with what it does not use; outside the tests it is nothing.
#[inline]
pub(crate) fn step(count: usize) {
    #[cfg(test)]
    STEPS.with(|steps| steps.set(steps.get() + count));
    #[cfg(not(test))]
    let _ = count;
}

#[cfg(test)]
std::thread_local! {
    static STEPS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// The steps this thread counted since the last call.
#[cfg(test)]
pub(crate) fn steps() -> usize {
    STEPS.replace(0)
}
