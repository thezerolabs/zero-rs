#!/bin/sh
# Runs the tests of the code that uses `unsafe` under Miri (D484, D412), in five passes:
#   1. the whole of zero-rs-base;
#   2. the CRC-32C tests through the SSE4.2 path;
#   3. the same tests through the AArch64 path;
#   4. the tests of zero-rs-io that Miri can run: the aligned buffer, the bell up to the
#      point where it would poll, the system's page size, the heap-backed shm ring tests, and,
#      on Linux, a set of processors
#      turned into the system's and back, and the RDMA binding's tests that call no foreign
#      function: its buffers and drain over a fake device, the loading of a fake library, the
#      layouts, the posts through a fake provider that reads each request through the pointers
#      it is given, and the choice of a GID. Miri cannot call io_uring, statx, ppoll, dlopen,
#      getifaddrs or the calls that pin a thread, so the rest of the crate's `unsafe` is checked
#      by its native tests on Linux;
#   5. the RDMA tests of pass 4 again under Tree Borrows, the other model of what a pointer
#      may still be used for.
# Miri takes a hardware path only when the build enables its feature, so passes 2 and 3 enable it.
#
# Needs the pinned nightly with Miri, and the two targets for passes 2 and 3:
#   rustup toolchain install nightly-2026-11-29 --component miri,rust-src
#   rustup target add --toolchain nightly-2026-11-29 x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu
set -eu
nightly="${MIRI_TOOLCHAIN:-nightly-2026-11-29}"
export MIRIFLAGS="${MIRIFLAGS:--Zmiri-strict-provenance -Zmiri-preemption-rate=0.01}"

cargo "+$nightly" miri test -p zero-rs-base
RUSTFLAGS="-C target-feature=+sse4.2" \
  cargo "+$nightly" miri test -p zero-rs-base --target x86_64-unknown-linux-gnu crc
RUSTFLAGS="-C target-feature=+crc" \
  cargo "+$nightly" miri test -p zero-rs-base --target aarch64-unknown-linux-gnu crc
rdma="rdma::buffers::tests:: \
  rdma::sys::tests:: \
  rdma::loader::tests::a_failed_check_makes_the_library_unusable_for_good \
  rdma::loader::tests::a_missing_symbol_makes_rdma_unavailable \
  rdma::loader::tests::an_optional_symbol_may_be_missing \
  rdma::loader::tests::fork_init_comes_before_the_device_list \
  rdma::verbs::tests::a_failed_post_counts_the_requests_before_bad_wr \
  rdma::verbs::tests::a_pair_granted_less_than_asked_is_not_used \
  rdma::verbs::tests::a_post_reaches_the_provider_through_pointers_it_may_read \
  rdma::verbs::tests::a_failed_post_counts_the_requests_the_provider_took \
  rdma::verbs::tests::a_post_writes_only_the_requests_and_scatter_entries_it_uses \
  rdma::net::tests::the_gid_is_the_one_of_the_connections_interface_and_address"
# $rdma is a list of test names, split into words on purpose.
cargo "+$nightly" miri test -p zero-rs-io --lib -- \
  aligned::tests:: \
  bell::tests::a_thread_has_one_bell_and_another_thread_has_its_own \
  bell::tests::a_bell_rung_before_the_wait_ends_it_at_once \
  unit::tests::the_page_size_is_a_power_of_two_of_at_least_4_kib_on_this_machine \
  thread::tests::a_set_of_processors_goes_to_the_system_and_back_unchanged \
  shm::miri_tests:: \
  $rdma
MIRIFLAGS="$MIRIFLAGS -Zmiri-tree-borrows" cargo "+$nightly" miri test -p zero-rs-io --lib -- $rdma
