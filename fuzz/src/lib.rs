//! The fuzz targets of zero-rs, and what they share (D459).
//!
//! Each target is a module of [`targets`] with two functions: `run`, which
//! takes one input, and `seeds`, which gives the inputs its corpus starts
//! from, built from the inputs of the crates' own tests. The binaries in
//! `fuzz_targets/` hand libFuzzer's inputs to [`Target::fuzz`], which runs
//! them under the target's time limit, and `examples/seeds.rs` writes the
//! seeds out. `scripts/fuzz.sh` builds and runs them.
//!
//! A target fails an input by panicking. Besides the panics of the code
//! under test, the targets check what the code promises and they can see:
//! that what is decoded encodes back to the same thing, that bytes a
//! connection holds for its client go back to the server's budget once the
//! connection is closed, that the subscriptions the native carrier, the
//! gateway and the backend count for a connection agree, that the server
//! reads HTTP/1.1 requests and HPACK and QPACK field sections as second
//! readers written from the RFCs read them ([`reference`]), and that the
//! work an input causes, and the time it takes, stay within bounds that
//! grow with the input ([`work`]).

#![forbid(unsafe_code)]

pub mod edge;
pub mod input;
pub mod reference;
pub mod targets;
pub mod values;
pub mod web;
pub mod work;

use work::Linear;

/// A fuzz target: its binary's name, its two functions and its time limit.
#[derive(Copy, Clone, Debug)]
pub struct Target {
    /// The name of the binary, and of the directories of its corpus.
    pub name: &'static str,
    /// Runs one input.
    pub run: fn(&[u8]),
    /// The inputs its corpus starts from.
    pub seeds: fn() -> Vec<Vec<u8>>,
    /// The nanoseconds one input may take, for each byte of its length,
    /// in the build `scripts/fuzz.sh` makes ([`work::timed`]).
    pub time: Linear,
}

impl Target {
    /// Runs one input from libFuzzer, under the target's time limit.
    pub fn fuzz(&self, data: &[u8]) {
        work::timed(self.name, self.time, data, self.run);
    }
}

/// A time limit of `base` milliseconds and `per_kib` milliseconds for each
/// KiB of input.
///
/// Each target's limit comes from what `scripts/fuzz.sh stats` measured over
/// its corpus, grown with `-len_control=0` so that it holds long inputs, and,
/// for a target whose corpus holds none because length adds no coverage,
/// over its largest inputs repeated to its longest length. The margin is
/// ten times on each part: the base is ten times the most an input of up to
/// 1 KiB took, and at least 100 ms; the part for each KiB is ten times the
/// most time for each byte that a longer input took, and at least 10 ms.
/// The work an input causes does not follow its length closely, since a
/// few bytes can ask for a flood of requests or a long filler line, so the
/// base is large enough for the shortest inputs that do the most.
const fn millis(base: u64, per_kib: u64) -> Linear {
    Linear {
        base: base * 1_000_000,
        per_unit: per_kib * 1_000_000 / 1024,
    }
}

/// The codec of the gateway's messages.
pub const GATEWAY_CODEC: Target = Target {
    name: "fuzz_gateway_codec",
    run: targets::gateway_codec::run,
    seeds: targets::gateway_codec::seeds,
    time: millis(100, 190),
};

/// HPACK, QPACK and their Huffman code.
pub const HCODEC: Target = Target {
    name: "fuzz_hcodec",
    run: targets::hcodec::run,
    seeds: targets::hcodec::seeds,
    time: millis(100, 20),
};

/// The native protocol's frames and carrier.
pub const WIRE_FRAME: Target = Target {
    name: "fuzz_wire_frame",
    run: targets::wire::run,
    seeds: targets::wire::seeds,
    time: millis(250, 340),
};

/// HTTP/1.1 connections.
pub const H1: Target = Target {
    name: "fuzz_h1",
    run: targets::h1::run,
    seeds: targets::h1::seeds,
    time: millis(150, 140),
};

/// WebSocket frames and connections.
pub const WS: Target = Target {
    name: "fuzz_ws",
    run: targets::ws::run,
    seeds: targets::ws::seeds,
    time: millis(100, 60),
};

/// HTTP/2 connections. A run also allows itself time for each drive of the
/// carrier, since through a window of one byte every byte read or written
/// takes one; the limit for the length is set from the time left once the
/// drives are counted at what they were measured to take.
pub const H2: Target = Target {
    name: "fuzz_h2",
    run: targets::h2::run,
    seeds: targets::h2::seeds,
    time: millis(700, 1_600),
};

/// HTTP/3 connections.
pub const H3: Target = Target {
    name: "fuzz_h3",
    run: targets::h3::run,
    seeds: targets::h3::seeds,
    time: millis(200, 400),
};

/// MQTT packets and connections.
pub const MQTT: Target = Target {
    name: "fuzz_mqtt",
    run: targets::mqtt::run,
    seeds: targets::mqtt::seeds,
    time: millis(100, 70),
};

/// SMTP connections.
pub const SMTP: Target = Target {
    name: "fuzz_smtp",
    run: targets::smtp::run,
    seeds: targets::smtp::seeds,
    time: millis(1_100, 80),
};

/// The JMAP binding.
pub const JMAP: Target = Target {
    name: "fuzz_jmap",
    run: targets::jmap::run,
    seeds: targets::jmap::seeds,
    time: millis(500, 240),
};

/// The record log's files.
pub const RECORD_WAL: Target = Target {
    name: "fuzz_record_wal",
    run: targets::record_wal::run,
    seeds: targets::record_wal::seeds,
    time: millis(100, 20),
};

/// Snapshots, blobs and stores.
pub const SNAPSHOT_BLOB: Target = Target {
    name: "fuzz_snapshot_blob",
    run: targets::snapshot_blob::run,
    seeds: targets::snapshot_blob::seeds,
    time: millis(550, 220),
};

/// The segments of a replica's log.
pub const REPLICA_SEGMENT: Target = Target {
    name: "fuzz_replica_segment",
    run: targets::replica_segment::run,
    seeds: targets::replica_segment::seeds,
    time: millis(100, 60),
};

/// HTTP/1.1 requests, read by the server and by a second reader.
pub const H1_DIFF: Target = Target {
    name: "fuzz_h1_diff",
    run: targets::h1_diff::run,
    seeds: targets::h1_diff::seeds,
    time: millis(150, 150),
};

/// HPACK and QPACK field sections, read by the server and by a second
/// reader.
pub const HCODEC_DIFF: Target = Target {
    name: "fuzz_hcodec_diff",
    run: targets::hcodec_diff::run,
    seeds: targets::hcodec_diff::seeds,
    time: millis(100, 30),
};

/// The messages replicas send each other.
pub const CLUSTER_MESSAGE: Target = Target {
    name: "fuzz_cluster_message",
    run: targets::cluster_message::run,
    seeds: targets::cluster_message::seeds,
    time: millis(100, 10),
};

/// Which endpoint of a group sharing a UDP port a QUIC datagram is for.
pub const QUIC_GROUP: Target = Target {
    name: "fuzz_quic_group",
    run: targets::quic_group::run,
    seeds: targets::quic_group::seeds,
    time: millis(100, 10),
};

/// Signed bearer tokens.
pub const AUTH_TOKEN: Target = Target {
    name: "fuzz_auth_token",
    run: targets::auth_token::run,
    seeds: targets::auth_token::seeds,
    time: millis(100, 10),
};

/// Sealed items, encrypted at rest.
pub const SEAL_ENVELOPE: Target = Target {
    name: "fuzz_seal_envelope",
    run: targets::seal_envelope::run,
    seeds: targets::seal_envelope::seeds,
    time: millis(100, 10),
};

/// RDMA fragments and receive-buffer postings across three traffic lanes.
pub const RDMA_RING: Target = Target {
    name: "fuzz_rdma_ring",
    run: targets::rdma_ring::run,
    seeds: targets::rdma_ring::seeds,
    time: millis(200, 60),
};

/// Sorted run files and block decoders of the disk-backed view store.
pub const VIEW_RUN: Target = Target {
    name: "fuzz_view_run",
    run: targets::view_run::run,
    seeds: targets::view_run::seeds,
    time: millis(300, 120),
};

/// Manifest files of the disk-backed view store.
pub const VIEW_MANIFEST: Target = Target {
    name: "fuzz_view_manifest",
    run: targets::view_manifest::run,
    seeds: targets::view_manifest::seeds,
    time: millis(300, 120),
};

/// Data blocks and large entries of a state run file.
pub const STATE_BLOCK: Target = Target {
    name: "fuzz_state_block",
    run: targets::state_block::run,
    seeds: targets::state_block::seeds,
    time: millis(100, 20),
};

/// Range-deletion blocks of a state run file.
pub const STATE_RANGES: Target = Target {
    name: "fuzz_state_ranges",
    run: targets::state_ranges::run,
    seeds: targets::state_ranges::seeds,
    time: millis(100, 10),
};

/// Filter parts of a state run file.
pub const STATE_FILTER: Target = Target {
    name: "fuzz_state_filter",
    run: targets::state_filter::run,
    seeds: targets::state_filter::seeds,
    time: millis(100, 10),
};

/// Index blocks of a state run file.
pub const STATE_INDEX: Target = Target {
    name: "fuzz_state_index",
    run: targets::state_index::run,
    seeds: targets::state_index::seeds,
    time: millis(100, 10),
};

/// Footers of a state run file.
pub const STATE_FOOTER: Target = Target {
    name: "fuzz_state_footer",
    run: targets::state_footer::run,
    seeds: targets::state_footer::seeds,
    time: millis(100, 20),
};

/// Run file ids, names, and format settings of the state store.
pub const STATE_ID: Target = Target {
    name: "fuzz_state_id",
    run: targets::state_id::run,
    seeds: targets::state_id::seeds,
    time: millis(100, 10),
};

/// Checkpoint intents of the state store.
pub const STATE_INTENT: Target = Target {
    name: "fuzz_state_intent",
    run: targets::state_intent::run,
    seeds: targets::state_intent::seeds,
    time: millis(100, 20),
};

/// Checkpoint seals of the state store.
pub const STATE_SEAL: Target = Target {
    name: "fuzz_state_seal",
    run: targets::state_seal::run,
    seeds: targets::state_seal::seeds,
    time: millis(100, 20),
};

/// Device rate records of the state store.
pub const STATE_DEVICE: Target = Target {
    name: "fuzz_state_device",
    run: targets::state_device::run,
    seeds: targets::state_device::seeds,
    time: millis(100, 10),
};

/// Damage marks of the state store.
pub const STATE_DAMAGE: Target = Target {
    name: "fuzz_state_damage",
    run: targets::state_damage::run,
    seeds: targets::state_damage::seeds,
    time: millis(100, 10),
};

/// Parity and footer trailers of a state run file.
pub const STATE_TRAILER: Target = Target {
    name: "fuzz_state_trailer",
    run: targets::state_trailer::run,
    seeds: targets::state_trailer::seeds,
    time: millis(100, 30),
};

/// Resumable checkpoint transfer progress notes and store position reports.
pub const STATE_PROGRESS: Target = Target {
    name: "fuzz_state_progress",
    run: targets::state_progress::run,
    seeds: targets::state_progress::seeds,
    time: millis(100, 10),
};

/// Peer blob-replication wire messages.
pub const BLOB_MESSAGE: Target = Target {
    name: "fuzz_blob_message",
    run: targets::blob_message::run,
    seeds: targets::blob_message::seeds,
    time: millis(100, 10),
};

/// Static HPACK and QPACK Huffman nibble decoder against the bit-by-bit oracle.
pub const HCODEC_HUFFMAN: Target = Target {
    name: "fuzz_hcodec_huffman",
    run: targets::hcodec_huffman::run,
    seeds: targets::hcodec_huffman::seeds,
    time: millis(100, 20),
};

/// Shared-memory SPSC ring header and untrusted frame reader.
pub const SHM_RING: Target = Target {
    name: "fuzz_shm_ring",
    run: targets::shm_ring::run,
    seeds: targets::shm_ring::seeds,
    time: millis(100, 20),
};

/// Immutable partition archive segment decoder and streaming verifier.
pub const ARCHIVE_SEGMENT: Target = Target {
    name: "fuzz_archive_segment",
    run: targets::archive_segment::run,
    seeds: targets::archive_segment::seeds,
    time: millis(200, 40),
};

/// Immutable partition archive manifest decoder and chain validator.
pub const ARCHIVE_MANIFEST: Target = Target {
    name: "fuzz_archive_manifest",
    run: targets::archive_manifest::run,
    seeds: targets::archive_manifest::seeds,
    time: millis(100, 20),
};

/// RDMA kind-5 node-level control frames and connection-binding probe payloads.
pub const CONTROL_FRAME: Target = Target {
    name: "fuzz_control_frame",
    run: targets::control_frame::run,
    seeds: targets::control_frame::seeds,
    time: millis(100, 10),
};

/// Every target.
pub const TARGETS: &[Target] = &[
    GATEWAY_CODEC,
    HCODEC,
    WIRE_FRAME,
    H1,
    WS,
    H2,
    H3,
    MQTT,
    SMTP,
    JMAP,
    RECORD_WAL,
    SNAPSHOT_BLOB,
    REPLICA_SEGMENT,
    H1_DIFF,
    HCODEC_DIFF,
    CLUSTER_MESSAGE,
    QUIC_GROUP,
    AUTH_TOKEN,
    SEAL_ENVELOPE,
    RDMA_RING,
    VIEW_RUN,
    VIEW_MANIFEST,
    STATE_BLOCK,
    STATE_RANGES,
    STATE_FILTER,
    STATE_INDEX,
    STATE_FOOTER,
    STATE_ID,
    STATE_INTENT,
    STATE_SEAL,
    STATE_DEVICE,
    STATE_DAMAGE,
    STATE_TRAILER,
    STATE_PROGRESS,
    BLOB_MESSAGE,
    HCODEC_HUFFMAN,
    SHM_RING,
    ARCHIVE_SEGMENT,
    ARCHIVE_MANIFEST,
    CONTROL_FRAME,
];
