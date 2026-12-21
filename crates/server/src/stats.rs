//! What each edge thread counts, published for `/metrics` and
//! [`Server::edge_stats`](crate::Server::edge_stats) (D452).
//!
//! An edge counts in plain integers as it works. At the end of each turn of
//! its loop it publishes what has changed into a block of atomics of its
//! own, which readers load without asking the edge anything.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use zr_base::{AtomicHistogram, Histogram, Latency};
use zr_gateway::GatewayStats;

/// How many protocols an edge counts.
pub(crate) const LABELS: usize = 8;

/// What a connection, and what the gateway routes for it, is counted
/// under.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Label {
    H1,
    H2,
    H3,
    /// WebSockets, whichever HTTP version carries them.
    Ws,
    /// The native protocol, over plain TCP or over TLS.
    Zr1,
    Mqtt,
    /// SMTP on a plain listener, STARTTLS or not.
    Smtp,
    /// SMTP on a listener that speaks TLS from the first byte.
    Smtps,
}

impl Label {
    /// Every label, in the order they are reported.
    pub(crate) const ALL: [Label; LABELS] = [
        Label::H1,
        Label::H2,
        Label::H3,
        Label::Ws,
        Label::Zr1,
        Label::Mqtt,
        Label::Smtp,
        Label::Smtps,
    ];

    /// The name `/metrics` gives it.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Label::H1 => "h1",
            Label::H2 => "h2",
            Label::H3 => "h3",
            Label::Ws => "ws",
            Label::Zr1 => "zr1",
            Label::Mqtt => "mqtt",
            Label::Smtp => "smtp",
            Label::Smtps => "smtps",
        }
    }

    /// Its place in the counts.
    pub(crate) fn at(self) -> usize {
        self as usize
    }
}

/// How much the gateway had routed before a call into a carrier: in all,
/// and for WebSockets. Compared with the same after the call, it tells what
/// the call routed and for whom.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Mark {
    pub(crate) routed: u64,
    pub(crate) ws: u64,
}

/// What an edge counts as it works.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct EdgeCounts {
    /// Its gateway's counters.
    pub(crate) gateway: GatewayStats,
    /// The connections it holds, those still in their handshake included.
    pub(crate) connections: u64,
    /// Connections open, by label. For `ws`, the WebSockets open.
    pub(crate) open: [u64; LABELS],
    /// What the gateway routed, by label.
    pub(crate) requests: [u64; LABELS],
    /// Connections closed as soon as they were taken in because their
    /// address already held as many as it may.
    pub(crate) address_refused: u64,
    /// Reads of its UDP sockets that failed.
    pub(crate) udp_read_errors: u64,
    /// Connections closed as soon as they were taken in because the edge
    /// held as many as it may.
    pub(crate) closed_at_limit: u64,
    /// Accepts of its listeners that failed for want of something, such as
    /// file descriptors or memory.
    pub(crate) accept_errors: u64,
    /// Datagrams of another edge's HTTP/3 connections it dropped instead of
    /// passing them on.
    pub(crate) steering_dropped: u64,
    /// Connections it closed because a reload brought client roots or
    /// lists that no longer pass their client's certificate.
    pub(crate) closed_untrusted: u64,
    /// Fixed-size buffer pool blocks currently borrowed on this edge.
    pub(crate) pool_blocks_in_use: u64,
    /// Peak buffer pool blocks borrowed simultaneously on this edge.
    pub(crate) pool_blocks_peak: u64,
    /// Times this edge deferred reading a readable TCP socket because its
    /// buffer pool had no free block.
    pub(crate) pool_read_pauses: u64,
    /// Connections dropped because serving, delivering, or encoding for them
    /// panicked.
    pub(crate) connection_panics: u64,
    /// Bytes currently held in TCP transport links on this edge.
    pub(crate) link_bytes: u64,
    /// Whether its thread has died. An edge at work never sets it: its
    /// thread does, with [`EdgeBlock::died`], once the edge is over.
    pub(crate) dead: bool,
    /// Summary of request latencies recorded by the edge, populated on read.
    pub(crate) latency: Latency,
}

impl EdgeCounts {
    /// A connection now has a carrier that speaks `label`.
    pub(crate) fn opened(&mut self, label: Label) {
        self.open[label.at()] += 1;
    }

    /// A connection that had a carrier has gone.
    pub(crate) fn closed(&mut self, label: Label) {
        self.open[label.at()] = self.open[label.at()].saturating_sub(1);
    }

    /// Counts what the gateway routed between `before` and `after`, both
    /// taken around one call into the carrier of a connection labelled
    /// `label` (D453). What a WebSocket sent counts for `ws`, the rest for
    /// the connection's own protocol, so the counts of every label add up
    /// to the gateway's `routed`.
    ///
    /// A connection is labelled when its carrier is made, and nothing but a
    /// carrier routes anything, so `label` is `None` only when nothing was
    /// routed.
    pub(crate) fn routed(&mut self, label: Option<Label>, before: Mark, after: Mark) {
        let routed = after.routed.wrapping_sub(before.routed);
        if routed == 0 {
            return;
        }
        // Only an HTTP carrier has WebSockets, and each message a WebSocket
        // counts was one the gateway routed.
        let ws = after.ws.wrapping_sub(before.ws).min(routed);
        self.requests[Label::Ws.at()] += ws;
        debug_assert!(label.is_some(), "a connection with no carrier routed");
        if let Some(label) = label {
            self.requests[label.at()] += routed - ws;
        }
    }

    /// The figures for the public, by protocol.
    pub(crate) fn stats(&self) -> EdgeStats {
        EdgeStats {
            gateway: self.gateway.clone(),
            connections: self.connections,
            address_refused: self.address_refused,
            udp_read_errors: self.udp_read_errors,
            dead: self.dead,
            protocols: Label::ALL
                .iter()
                .map(|label| ProtocolStats {
                    name: label.name(),
                    open: self.open[label.at()],
                    requests: self.requests[label.at()],
                })
                .collect(),
            closed_at_limit: self.closed_at_limit,
            accept_errors: self.accept_errors,
            steering_dropped: self.steering_dropped,
            closed_untrusted: self.closed_untrusted,
            pool_blocks_in_use: self.pool_blocks_in_use,
            pool_blocks_peak: self.pool_blocks_peak,
            pool_read_pauses: self.pool_read_pauses,
            connection_panics: self.connection_panics,
            link_bytes: self.link_bytes,
            latency: self.latency,
        }
    }
}

/// An edge's counts as it last published them, for other threads to read.
/// Only the edge's own thread stores into it.
#[derive(Debug, Default)]
pub(crate) struct EdgeBlock {
    routed: AtomicU64,
    too_large: AtomicU64,
    too_early: AtomicU64,
    bookkeeping: AtomicU64,
    checks: AtomicU64,
    backend: AtomicU64,
    dropped: AtomicU64,
    connections: AtomicU64,
    open: [AtomicU64; LABELS],
    requests: [AtomicU64; LABELS],
    address_refused: AtomicU64,
    udp_read_errors: AtomicU64,
    closed_at_limit: AtomicU64,
    accept_errors: AtomicU64,
    steering_dropped: AtomicU64,
    closed_untrusted: AtomicU64,
    pool_blocks_in_use: AtomicU64,
    pool_blocks_peak: AtomicU64,
    pool_read_pauses: AtomicU64,
    connection_panics: AtomicU64,
    link_bytes: AtomicU64,
    dead: AtomicBool,
    latency: AtomicHistogram,
}

impl EdgeBlock {
    /// Records one request's latency in nanoseconds on the edge thread.
    pub(crate) fn record_latency(&self, nanos: u64) {
        self.latency.record(nanos);
    }

    /// Snapshots this edge's request latency histogram.
    pub(crate) fn latency_snapshot(&self) -> Histogram {
        self.latency.snapshot()
    }

    /// Merges this edge's request latency histogram into `dst`.
    pub(crate) fn merge_latency(&self, dst: &mut Histogram) {
        self.latency.merge_into(dst);
    }

    /// Reads the last-published TCP link buffer bytes held by this edge.
    pub(crate) fn link_bytes(&self) -> u64 {
        self.link_bytes.load(Ordering::Relaxed)
    }

    /// Publishes `counts`, one field at a time.
    pub(crate) fn store(&self, counts: &EdgeCounts) {
        // Every field is named, so that one added to `GatewayStats` cannot
        // be left out here unseen.
        let EdgeCounts {
            gateway:
                GatewayStats {
                    routed,
                    too_large,
                    too_early,
                    bookkeeping,
                    checks,
                    backend,
                    dropped,
                },
            connections,
            open,
            requests,
            address_refused,
            udp_read_errors,
            closed_at_limit,
            accept_errors,
            steering_dropped,
            closed_untrusted,
            pool_blocks_in_use,
            pool_blocks_peak,
            pool_read_pauses,
            connection_panics,
            link_bytes,
            dead,
            latency: _,
        } = counts;
        let relaxed = Ordering::Relaxed;
        self.routed.store(*routed, relaxed);
        self.too_large.store(*too_large, relaxed);
        self.too_early.store(*too_early, relaxed);
        self.bookkeeping.store(*bookkeeping, relaxed);
        self.checks.store(*checks, relaxed);
        self.backend.store(*backend, relaxed);
        self.dropped.store(*dropped, relaxed);
        self.connections.store(*connections, relaxed);
        for (to, from) in self.open.iter().zip(open) {
            to.store(*from, relaxed);
        }
        for (to, from) in self.requests.iter().zip(requests) {
            to.store(*from, relaxed);
        }
        self.address_refused.store(*address_refused, relaxed);
        self.udp_read_errors.store(*udp_read_errors, relaxed);
        self.closed_at_limit.store(*closed_at_limit, relaxed);
        self.accept_errors.store(*accept_errors, relaxed);
        self.steering_dropped.store(*steering_dropped, relaxed);
        self.closed_untrusted.store(*closed_untrusted, relaxed);
        self.pool_blocks_in_use.store(*pool_blocks_in_use, relaxed);
        self.pool_blocks_peak.store(*pool_blocks_peak, relaxed);
        self.pool_read_pauses.store(*pool_read_pauses, relaxed);
        self.connection_panics.store(*connection_panics, relaxed);
        self.link_bytes.store(*link_bytes, relaxed);
        self.dead.store(*dead, relaxed);
    }

    /// Marks the edge dead, once its thread has nothing more to publish.
    /// The connections it counted as held and open are closed, so those
    /// figures go to zero. What it counted since the server started stays.
    pub(crate) fn died(&self) {
        let relaxed = Ordering::Relaxed;
        self.connections.store(0, relaxed);
        for open in &self.open {
            open.store(0, relaxed);
        }
        self.pool_blocks_in_use.store(0, relaxed);
        self.link_bytes.store(0, relaxed);
        self.dead.store(true, relaxed);
    }

    /// Reads what was last published, one field at a time.
    pub(crate) fn load(&self) -> EdgeCounts {
        self.load_with(self.latency.summary())
    }

    /// Reads what was last published while merging a single snapshot of this
    /// edge's latency histogram into `merged`.
    pub(crate) fn load_into(&self, merged: &mut Histogram) -> EdgeCounts {
        let hist = self.latency.snapshot();
        let latency = hist.summary();
        merged.merge(&hist);
        self.load_with(latency)
    }

    fn load_with(&self, latency: Latency) -> EdgeCounts {
        let relaxed = Ordering::Relaxed;
        EdgeCounts {
            gateway: GatewayStats {
                routed: self.routed.load(relaxed),
                too_large: self.too_large.load(relaxed),
                too_early: self.too_early.load(relaxed),
                bookkeeping: self.bookkeeping.load(relaxed),
                checks: self.checks.load(relaxed),
                backend: self.backend.load(relaxed),
                dropped: self.dropped.load(relaxed),
            },
            connections: self.connections.load(relaxed),
            open: std::array::from_fn(|i| self.open[i].load(relaxed)),
            requests: std::array::from_fn(|i| self.requests[i].load(relaxed)),
            address_refused: self.address_refused.load(relaxed),
            udp_read_errors: self.udp_read_errors.load(relaxed),
            closed_at_limit: self.closed_at_limit.load(relaxed),
            accept_errors: self.accept_errors.load(relaxed),
            steering_dropped: self.steering_dropped.load(relaxed),
            closed_untrusted: self.closed_untrusted.load(relaxed),
            pool_blocks_in_use: self.pool_blocks_in_use.load(relaxed),
            pool_blocks_peak: self.pool_blocks_peak.load(relaxed),
            pool_read_pauses: self.pool_read_pauses.load(relaxed),
            connection_panics: self.connection_panics.load(relaxed),
            link_bytes: self.link_bytes.load(relaxed),
            dead: self.dead.load(relaxed),
            latency,
        }
    }
}

/// What one edge thread has counted, as it last published it.
///
/// An edge publishes at the end of each turn of its loop, so what it is
/// doing in the turn under way is not here yet. Each figure is exact as of
/// some turn, but the figures are not read together atomically.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EdgeStats {
    /// The counters of the edge's gateway.
    pub gateway: GatewayStats,
    /// The connections the edge holds, TCP and HTTP/3, those still in their
    /// handshake included: what [`ServerConfig::max_connections`] bounds.
    ///
    /// [`ServerConfig::max_connections`]: crate::ServerConfig::max_connections
    pub connections: u64,
    /// Connections the edge closed as soon as it had taken them in, because
    /// their address already held as many as
    /// [`ServerConfig::max_connections_per_address`] allows, since the
    /// server started.
    ///
    /// [`ServerConfig::max_connections_per_address`]: crate::ServerConfig::max_connections_per_address
    pub address_refused: u64,
    /// Reads of the edge's UDP sockets that failed, since the server
    /// started. One now and then is the network reporting on a datagram
    /// sent earlier. A socket whose reads keep failing is in
    /// [`Server::health`](crate::Server::health) as well.
    pub udp_read_errors: u64,
    /// Whether the edge's thread has died, by a panic or because its poll
    /// failed. A dead edge is not started again. `connections` and every
    /// protocol's `open` are then zero, since what it held is closed, and
    /// the other figures stay as it last published them.
    /// [`Server::health`](crate::Server::health) says why it died.
    pub dead: bool,
    /// By protocol: `h1`, `h2`, `h3`, `ws`, `zr1`, `mqtt`, `smtp` and
    /// `smtps`, in that order.
    pub protocols: Vec<ProtocolStats>,
    /// TCP connections the edge closed as soon as it had taken them in,
    /// with nothing sent, because it held as many connections as
    /// [`ServerConfig::max_connections`] allows each edge or its table had
    /// no free slot, since the server started. HTTP/3 connections refused
    /// at the limit are not counted here: the edge's QUIC endpoint refuses
    /// them itself.
    ///
    /// [`ServerConfig::max_connections`]: crate::ServerConfig::max_connections
    pub closed_at_limit: u64,
    /// Tries to accept on the edge's listeners that failed, and sockets the
    /// edge accepted and then closed with nothing sent because it could not
    /// open them, register them with its poll or put them in its table,
    /// since the server started.
    ///
    /// It counts tries, not connections. A try fails for want of something,
    /// such as file descriptors or memory, or because the system hands back
    /// a network error left pending on a connection (Linux does so, as
    /// `EPROTO` among others). After one the edge tries its listeners again
    /// 10 ms later, and the connection waits in the system's queue
    /// meanwhile; while the want lasts, each retry that fails is counted
    /// again, and so is each try for a connection that arrives meanwhile. A
    /// failed accept that the system retries by itself, or one whose client
    /// had already left, is not counted.
    pub accept_errors: u64,
    /// Datagrams the edge read for an HTTP/3 connection that another edge
    /// holds, and dropped instead of passing them on, since the server
    /// started: too many waited for that edge, the edge had stopped, or the
    /// datagram was longer than any endpoint lets its peers send. QUIC sends
    /// what was in them again, as for datagrams the network lost.
    pub steering_dropped: u64,
    /// Connections the edge closed because a reload of the server's TLS
    /// settings brought client roots or revocation lists that refuse the
    /// certificate their client gave, since the server started. The
    /// connection is closed as the handshake would now refuse it: a reload
    /// that revokes a certificate ends what it already let in.
    pub closed_untrusted: u64,
    /// Fixed-size blocks currently borrowed from this edge's
    /// [`ServerConfig::buffer_pool`], or `0` when all connections are idle or
    /// pooling is disabled. Reset to `0` if the edge dies.
    ///
    /// [`ServerConfig::buffer_pool`]: crate::ServerConfig::buffer_pool
    pub pool_blocks_in_use: u64,
    /// Peak number of blocks borrowed simultaneously from this edge's
    /// [`ServerConfig::buffer_pool`] since the server started.
    ///
    /// [`ServerConfig::buffer_pool`]: crate::ServerConfig::buffer_pool
    pub pool_blocks_peak: u64,
    /// Times this edge deferred reading a readable TCP socket because its
    /// [`ServerConfig::buffer_pool`] had no free block, since the server
    /// started.
    ///
    /// [`ServerConfig::buffer_pool`]: crate::ServerConfig::buffer_pool
    pub pool_read_pauses: u64,
    /// Connections dropped by this edge because serving, delivering, closing,
    /// or encoding outcomes for them panicked, since the server started.
    /// Preserved if the edge later dies.
    pub connection_panics: u64,
    /// Bytes currently held in TCP transport links on this edge (both pooled
    /// and unpooled). Reset to `0` if the edge dies.
    pub link_bytes: u64,
    /// Summary of request latencies in nanoseconds on this edge, from each
    /// request's first byte read to its answer's last byte written.
    pub latency: Latency,
}

impl EdgeStats {
    /// The figures of the protocol called `name`.
    pub fn protocol(&self, name: &str) -> Option<&ProtocolStats> {
        self.protocols.iter().find(|p| p.name == name)
    }
}

/// One protocol's figures on one edge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolStats {
    /// Its name, as `/metrics` labels it: `h1`, `h2`, `h3`, `ws`, `zr1`,
    /// `mqtt`, `smtp` or `smtps`. `zr1` is the native protocol, whether
    /// over plain TCP or over TLS. `smtps` is SMTP on an SMTPS listener;
    /// SMTP that turned into TLS with STARTTLS stays `smtp`.
    pub name: &'static str,
    /// Connections that speak it, open now. A TCP connection is counted
    /// once it has chosen its protocol, so one still in its TLS handshake is
    /// not; an HTTP/3 connection, whose protocol is known from its first
    /// packet, is counted from then. For `ws`, the WebSockets open now: the
    /// HTTP connections that carry them are counted under their own versions
    /// as well.
    pub open: u64,
    /// Messages and blob requests the gateway routed to the partitions for
    /// connections that speak it, since the server started. What a
    /// WebSocket sent counts for `ws`, not for the connection that carries
    /// it. Over every protocol they add up to the gateway's `routed`.
    pub requests: u64,
}

/// Per-edge Linux `kTLS` offload, `io_uring` provided-buffer multishot receive,
/// and `TlsBufferSlab` fallback counters published at the end of each turn.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct EdgeIoOffloadStats {
    /// Cumulative TLS 1.3 connections upgraded from user-space `rustls` to
    /// kernel `kTLS` (`SOL_TLS` `TLS_TX` + `TLS_RX`) on this edge.
    pub ktls_offloaded: u64,
    /// Open connections currently running over kernel `kTLS` on this edge.
    pub ktls_active: u64,
    /// Open connections currently armed with `io_uring` multishot receive
    /// (`IORING_RECV_MULTISHOT` + `IOSQE_BUFFER_SELECT`) on this edge.
    pub uring_armed: u64,
    /// Cumulative `ProvidedBufPool` buffer leases delivered by `io_uring`
    /// multishot receive completions on this edge.
    pub uring_leases_total: u64,
    /// Cumulative buffer slots replenished back to the kernel via
    /// `IORING_OP_PROVIDE_BUFFERS` on this edge.
    pub uring_replenishes_total: u64,
    /// Cumulative `TlsBufferSlab` buffer checkouts satisfied by reusing a
    /// pooled record buffer on this edge thread.
    pub tls_slab_reuses: u64,
    /// Idle record buffers currently retained in this edge thread's
    /// `TlsBufferSlab` (`0` once drained before idle sleep).
    pub tls_slab_pooled: u64,
}

/// Atomic publication block for one edge thread's [`EdgeIoOffloadStats`].
#[derive(Default)]
pub(crate) struct EdgeIoOffloadBlock {
    ktls_offloaded: AtomicU64,
    ktls_active: AtomicU64,
    uring_armed: AtomicU64,
    uring_leases_total: AtomicU64,
    uring_replenishes_total: AtomicU64,
    tls_slab_reuses: AtomicU64,
    tls_slab_pooled: AtomicU64,
}

impl EdgeIoOffloadBlock {
    pub(crate) fn store(&self, stats: &EdgeIoOffloadStats) {
        let r = Ordering::Relaxed;
        self.ktls_offloaded.store(stats.ktls_offloaded, r);
        self.ktls_active.store(stats.ktls_active, r);
        self.uring_armed.store(stats.uring_armed, r);
        self.uring_leases_total.store(stats.uring_leases_total, r);
        self.uring_replenishes_total
            .store(stats.uring_replenishes_total, r);
        self.tls_slab_reuses.store(stats.tls_slab_reuses, r);
        self.tls_slab_pooled.store(stats.tls_slab_pooled, r);
    }

    pub(crate) fn load(&self) -> EdgeIoOffloadStats {
        let r = Ordering::Relaxed;
        EdgeIoOffloadStats {
            ktls_offloaded: self.ktls_offloaded.load(r),
            ktls_active: self.ktls_active.load(r),
            uring_armed: self.uring_armed.load(r),
            uring_leases_total: self.uring_leases_total.load(r),
            uring_replenishes_total: self.uring_replenishes_total.load(r),
            tls_slab_reuses: self.tls_slab_reuses.load(r),
            tls_slab_pooled: self.tls_slab_pooled.load(r),
        }
    }

    pub(crate) fn died(&self) {
        let r = Ordering::Relaxed;
        self.ktls_active.store(0, r);
        self.uring_armed.store(0, r);
        self.tls_slab_pooled.store(0, r);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_field_comes_back_as_it_was_published() {
        let counts = EdgeCounts {
            gateway: GatewayStats {
                routed: 1,
                too_large: 2,
                too_early: 3,
                bookkeeping: 4,
                checks: 5,
                backend: 6,
                dropped: 7,
            },
            connections: 8,
            open: std::array::from_fn(|i| 10 + i as u64),
            requests: std::array::from_fn(|i| 20 + i as u64),
            address_refused: 30,
            udp_read_errors: 31,
            closed_at_limit: 32,
            accept_errors: 33,
            steering_dropped: 34,
            closed_untrusted: 35,
            pool_blocks_in_use: 36,
            pool_blocks_peak: 37,
            pool_read_pauses: 38,
            connection_panics: 39,
            link_bytes: 40,
            dead: false,
            latency: Latency::default(),
        };
        let block = EdgeBlock::default();
        assert_eq!(block.load(), EdgeCounts::default());
        block.store(&counts);
        assert_eq!(block.load(), counts);
        block.record_latency(1_500);
        block.record_latency(4_500);
        let mut merged = Histogram::new();
        let with_latency = block.load_into(&mut merged);
        assert_eq!(with_latency.latency.count, 2);
        assert_eq!(with_latency.latency.max, 4_500);
        assert_eq!(merged.summary(), with_latency.latency);
        // `store` does not overwrite the edge's latency histogram.
        let dead = EdgeCounts {
            dead: true,
            latency: with_latency.latency,
            ..counts.clone()
        };
        block.store(&EdgeCounts {
            dead: true,
            ..counts.clone()
        });
        assert_eq!(block.load(), dead);
        assert!(block.load().stats().dead);
        block.store(&counts);
        let stats = counts.stats();
        let names: Vec<_> = stats.protocols.iter().map(|p| p.name).collect();
        assert_eq!(
            names,
            ["h1", "h2", "h3", "ws", "zr1", "mqtt", "smtp", "smtps"]
        );
        assert_eq!(
            stats.protocol("ws"),
            Some(&ProtocolStats {
                name: "ws",
                open: 13,
                requests: 23
            })
        );
        assert_eq!(stats.protocol("h4"), None);
        assert_eq!((stats.address_refused, stats.udp_read_errors), (30, 31));
        assert_eq!(
            (
                stats.closed_at_limit,
                stats.accept_errors,
                stats.steering_dropped,
                stats.closed_untrusted,
                stats.pool_blocks_in_use,
                stats.pool_blocks_peak,
                stats.pool_read_pauses,
                stats.connection_panics,
                stats.link_bytes,
            ),
            (32, 33, 34, 35, 36, 37, 38, 39, 40)
        );
    }

    #[test]
    fn what_was_routed_is_split_between_websockets_and_their_carrier() {
        let mut counts = EdgeCounts::default();
        let at = |routed, ws| Mark { routed, ws };
        counts.routed(Some(Label::H2), at(10, 4), at(15, 6));
        counts.routed(Some(Label::Zr1), at(15, 6), at(18, 6));
        counts.routed(None, at(18, 6), at(18, 6));
        assert_eq!(counts.requests[Label::H2.at()], 3);
        assert_eq!(counts.requests[Label::Ws.at()], 2);
        assert_eq!(counts.requests[Label::Zr1.at()], 3);
        assert_eq!(counts.requests.iter().sum::<u64>(), 18 - 10);

        counts.opened(Label::Mqtt);
        counts.opened(Label::Mqtt);
        counts.closed(Label::Mqtt);
        assert_eq!(counts.open[Label::Mqtt.at()], 1);
    }

    #[test]
    fn a_dead_edge_holds_nothing_and_keeps_what_it_counted() {
        let counts = EdgeCounts {
            gateway: GatewayStats {
                routed: 9,
                ..GatewayStats::default()
            },
            connections: 8,
            open: std::array::from_fn(|i| 10 + i as u64),
            requests: std::array::from_fn(|i| 20 + i as u64),
            address_refused: 30,
            udp_read_errors: 31,
            closed_at_limit: 32,
            accept_errors: 33,
            steering_dropped: 34,
            closed_untrusted: 35,
            pool_blocks_in_use: 36,
            pool_blocks_peak: 37,
            pool_read_pauses: 38,
            connection_panics: 39,
            link_bytes: 40,
            dead: false,
            latency: Latency::default(),
        };
        let block = EdgeBlock::default();
        block.store(&counts);
        block.record_latency(2_000);
        let recorded = block.latency_snapshot().summary();
        assert!(!block.load().stats().dead);
        block.died();
        let after = block.load();
        assert_eq!(
            after,
            EdgeCounts {
                connections: 0,
                open: [0; LABELS],
                pool_blocks_in_use: 0,
                link_bytes: 0,
                dead: true,
                latency: recorded,
                ..counts
            }
        );
        let stats = after.stats();
        assert!(stats.dead);
        assert_eq!(stats.connections, 0);
        assert!(stats.protocols.iter().all(|p| p.open == 0));
        assert_eq!(stats.protocol("ws").unwrap().requests, 23);
        assert_eq!(stats.gateway.routed, 9);
        assert_eq!(
            (
                stats.closed_at_limit,
                stats.accept_errors,
                stats.steering_dropped,
                stats.closed_untrusted,
                stats.pool_blocks_in_use,
                stats.pool_blocks_peak,
                stats.pool_read_pauses,
                stats.connection_panics,
                stats.link_bytes,
            ),
            (32, 33, 34, 35, 0, 37, 38, 39, 0)
        );
    }
}
