//! Limits and settings of the MQTT carrier.

use zr_core::Nanos;

use crate::session::Sessions;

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
    /// counts until the gateway confirms its end. One SUBSCRIBE or
    /// UNSUBSCRIBE packet cannot name more topic filters than this either:
    /// one that does closes the connection, and is not parsed past the
    /// first filter too many (DX11609).
    pub max_subscriptions: usize,
    /// The most SUBSCRIBE packets that may be waiting for their SUBACK. When
    /// that many are, the connection is not read until one is answered. Zero
    /// is taken as one.
    pub max_pending_subscribes: usize,
    /// The most output, in bytes, that may wait for the client to read it.
    /// A client so slow that more would have to wait is disconnected.
    pub max_pending_output: usize,
    /// How long bytes the client owes may stand still before the connection
    /// is closed: output waiting for the client to take it, and a packet
    /// that has begun to arrive and has not ended. Bytes that move buy time
    /// only at [`MqttConfig::min_rate`], and never more than this much
    /// (DX11600).
    pub write_timeout: Nanos,
    /// The fewest bytes a second a client may move while it owes bytes:
    /// while output waits for it, and while a packet of its own is still
    /// arriving. A client that keeps to it is never closed for being slow.
    /// One below it is closed after about
    /// `write_timeout / (1 - rate / min_rate)`, and one that moves a byte
    /// now and then after about `write_timeout`. Zero asks for no rate: any
    /// byte then starts `write_timeout` again (DX11601). For output the
    /// rate is raised for a connection that holds more than it drains
    /// within [`drain_time`](MqttConfig::drain_time).
    pub min_rate: u32,
    /// The time in which what the connection holds for its client must be
    /// able to drain at the client's pace, in nanoseconds. Output waits only
    /// for a client that takes it at least at the rate that would drain all
    /// the connection holds in this time, counted as its share of the
    /// server's budget counts it, or at [`min_rate`](MqttConfig::min_rate) where
    /// that is more ([`Pace::rate_to_drain`](zr_gateway::Pace::rate_to_drain)).
    /// So a client that holds a large backlog at the minimum rate is given
    /// up after about [`write_timeout`](MqttConfig::write_timeout), not after the
    /// backlog's length at that rate. At the default, a connection that
    /// holds less than 600 KiB asks only the minimum rate. Zero asks for
    /// nothing beyond the minimum rate.
    pub drain_time: Nanos,
    /// How long a client that asked for no keep-alive may say nothing
    /// between packets before the connection is closed. A client that asked
    /// for a keep-alive is held to one and a half times that (capped at
    /// [`MqttConfig::max_keep_alive`] when non-zero) instead. Zero sets no
    /// bound (DX11603).
    pub idle_timeout: Nanos,
    /// The longest keep-alive interval honored from a client's CONNECT, in
    /// nanoseconds. When non-zero, a client-requested `keep_alive` exceeding
    /// `max_keep_alive` is capped at `max_keep_alive` (giving at most
    /// `1.5 * max_keep_alive` = `450 s` silence at the default `300 s`). Zero
    /// sets no cap, allowing up to `65,535 s` (`u16::MAX` seconds).
    pub max_keep_alive: Nanos,
    /// Whether a client must connect with a password the gateway's checks
    /// accept. When set, a CONNECT with no password is answered with
    /// CONNACK return code 4, and one with a password is judged by the
    /// gateway under the name [`CONNECT_NAME`](crate::CONNECT_NAME) before
    /// it is answered: a refusal becomes a refusing CONNACK and the
    /// connection ends. When not set, as by default on a standalone carrier,
    /// any CONNECT is accepted and its password is judged with each message,
    /// which is right for a server whose checks let some messages pass with
    /// no credential. `Server` enables this automatically when its check
    /// lineup requires a credential unless overridden with
    /// `ServerBuilder::mqtt_require_credential`. Set it directly where every
    /// client must sign in; it means something only if a check that judges
    /// credentials is installed (DX11606).
    pub require_credential: bool,
    /// The most QoS 1 pushes that may wait for the client's PUBACK. A push
    /// waits until it and every push sent before it for the same
    /// subscription have theirs. A client that lets more wait is
    /// disconnected; one whose session is kept resumes where it got to. At
    /// most 65,535, the packet identifiers there are;
    /// zero is taken as one.
    pub max_unacknowledged: usize,
    /// The sessions kept for clients that connect with the clean-session
    /// flag off, shared by every connection whose settings are a clone of
    /// these. A session is the client's subscriptions, each with the
    /// position its pushes resume after.
    pub sessions: Sessions,
}

impl Default for MqttConfig {
    /// Packets of up to 1 MiB, 10 seconds to connect, 64 publishes in
    /// flight, 256 subscriptions, 16 unanswered SUBSCRIBE packets, 1 MiB of
    /// pending output, 30 seconds for owed bytes that stand still, 1 KiB a
    /// second as the minimum rate, ten minutes for what the connection holds
    /// to drain, 60 seconds for a client with no keep-alive, and a
    /// keep-alive cap of 300 seconds (at most 450 seconds of silence). No
    /// credential is required to connect on a standalone carrier (`Server`
    /// turns it on automatically when its checks require a credential).
    /// 4,096 pushes may wait for their PUBACK, and a new table has the bounds
    /// [`SessionLimits::default`](crate::SessionLimits) gives.
    fn default() -> MqttConfig {
        MqttConfig {
            max_packet: 1024 * 1024,
            connect_timeout: 10 * SECOND,
            max_inflight: 64,
            max_subscriptions: 256,
            max_pending_subscribes: 16,
            max_pending_output: 1024 * 1024,
            write_timeout: 30 * SECOND,
            min_rate: 1024,
            drain_time: 600 * SECOND,
            idle_timeout: 60 * SECOND,
            max_keep_alive: 300 * SECOND,
            require_credential: false,
            max_unacknowledged: 4096,
            sessions: Sessions::default(),
        }
    }
}
