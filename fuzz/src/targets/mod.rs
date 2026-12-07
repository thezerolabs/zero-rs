//! One module for each fuzz target.

pub mod auth_token;
pub mod cluster_message;
pub mod gateway_codec;
pub mod h1;
pub mod h1_diff;
pub mod h2;
pub mod h3;
pub mod hcodec;
pub mod hcodec_diff;
pub mod jmap;
pub mod mqtt;
pub mod quic_group;
pub mod rdma_ring;
pub mod record_wal;
pub mod replica_segment;
pub mod seal_envelope;
pub mod smtp;
pub mod snapshot_blob;
pub mod view_manifest;
pub mod view_run;
pub mod wire;
pub mod ws;
