//! Limits and settings of the MQTT carrier.

use zr_core::Nanos;

const SECOND: Nanos = 1_000_000_000;

/// Limits and settings for one MQTT connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MqttConfig {
    /// The largest packet accepted from the client, in bytes, counting its
    /// fixed header. A larger one closes the connection.
    pub max_packet: usize,
    /// How long the client has to send a complete CONNECT, counted from the
    /// first call to `drive`. The connection is closed if it has not.
    pub connect_timeout: Nanos,
    /// The most QoS 1 publishes that may be waiting for their replies. When
    /// that many are, the connection is not read until one completes. Zero
    /// is taken as one.
    pub max_inflight: usize,
    /// The most subscriptions a connection may hold. A request beyond that
    /// gets the failure return code. A subscription the client has ended
    /// counts until the gateway confirms its end. One SUBSCRIBE packet
    /// cannot ask for more than this either: its requests beyond this many
    /// fail without being looked at.
    pub max_subscriptions: usize,
    /// The most SUBSCRIBE packets that may be waiting for their SUBACK. When
    /// that many are, the connection is not read until one is answered. Zero
    /// is taken as one.
    pub max_pending_subscribes: usize,
    /// The most output, in bytes, that may wait for the client to read it.
    /// A client so slow that more would have to wait is disconnected.
    pub max_pending_output: usize,
    /// How long output may wait without the connection taking any of it
    /// before the connection is closed.
    pub write_timeout: Nanos,
}

impl Default for MqttConfig {
    /// Packets of up to 1 MiB, 10 seconds to connect, 64 publishes in
    /// flight, 256 subscriptions, 16 unanswered SUBSCRIBE packets, 1 MiB of
    /// pending output and 30 seconds for stalled output.
    fn default() -> MqttConfig {
        MqttConfig {
            max_packet: 1024 * 1024,
            connect_timeout: 10 * SECOND,
            max_inflight: 64,
            max_subscriptions: 256,
            max_pending_subscribes: 16,
            max_pending_output: 1024 * 1024,
            write_timeout: 30 * SECOND,
        }
    }
}
