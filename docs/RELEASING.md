# Releasing

What must hold before a release is tagged, beyond a green build and test
run on every platform the release names.

## The versions of the peer protocol

The peer protocol, the messages replicas send each other, is versioned on
its own (WIRE.md, section 11). Before a release is tagged:

1. `Versions::RELEASED` in `crates/cluster/src/message.rs` names the
   versions the release speaks unless told otherwise. Before 0.3.0 is
   tagged it is versions 2 to 2: version 2 is the first that changes a
   message, and a node of 0.3.0 speaks it alone, since no node before it
   says a hello (WIRE.md, section 11.4, rule 7). A later release that adds
   a version keeps the one before it in `RELEASED` (rule 3).
2. Every version in `Versions::KNOWN` has a test in `message.rs` that
   writes out the bytes of every message at that version, as version 1
   has, and no release changes those bytes (rule 1). A message that needs
   other bytes comes as a new version.
3. The version made up for tests, `Versions::rehearse`, is one past the
   newest, and no release speaks it.

## RDMA by default

RDMA peer links are off unless the operator opts in (D591). A release that
makes `RdmaMode::Auto` the default again must name a recorded run of
`crates/io/tests/rdma_device.rs` with `ZR_RDMA_DEVICE=required` on an
InfiniBand or RoCE card, as well as on SoftRoCE (issue #160). Until such a
run exists, the default stays `RdmaMode::Off`.
