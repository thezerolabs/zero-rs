//! The round trip of the smallest message over a link between two
//! replicas, with no runtime behind the link: what the network and the
//! links themselves take of a command's latency.
//!
//! Each end is a process that holds the links of one node, plain or over
//! TLS, as [`node`](crate::node) makes them. An end sends back every
//! message it is asked to. The end that measures sends one message at a
//! time to another, and times it from just before it hands the message to
//! its link to just after the echo is handed back to it: both on its own
//! clock, so the clocks of two machines are never compared.
//!
//! A link carries no message of no bytes, and over TLS it carries only a
//! message that names the replica its connection proved, where the
//! messages of the cluster name their sender. So the message that goes
//! round is the header of a message of the cluster and nothing after it:
//! fifteen bytes (DX24011).

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zr_base::Histogram;
use zr_runtime::{Inbound, LinkStats, PeerLinks};

use crate::node::{NodeLinks, NodeOptions};

/// The options of `zr-bench link`.
pub const LINK_OPTIONS: &[&str] = &[
    "id",
    "peers",
    "to",
    "seconds",
    "stop-after",
    "tls-names",
    "tls-ca",
    "tls-cert",
    "tls-key",
    "rdma",
    "rdma-software",
    "rdma-trusted-fabric",
    "rdma-poll",
];

/// How many bytes the message that goes round has: one that says what it
/// is, eight for its number, four that are zero, and two for the replica
/// that sent it, which stand where a message of the cluster names its
/// sender.
pub const MESSAGE: usize = 15;

/// Where the message names its sender.
const SENDER_AT: usize = 13;

/// The first byte of a message that asks to be sent back.
const ASK: u8 = 0xEA;

/// The first byte of a message that was sent back.
const ECHO: u8 = 0xEB;

/// How long the measuring end waits for each of its first messages, which
/// are dropped until its link to the other end is made.
const FIRST_WAIT: Duration = Duration::from_millis(100);

/// How long the round trips go on before they are measured.
const WARM_UP: Duration = Duration::from_millis(300);

/// How long a message may take to come back before it counts as lost.
const LOST_AFTER: Duration = Duration::from_secs(1);

/// The message with `number` from replica `from`.
fn message(what: u8, number: u64, from: u16) -> Bytes {
    let mut bytes = [0u8; MESSAGE];
    bytes[0] = what;
    bytes[1..9].copy_from_slice(&number.to_le_bytes());
    bytes[SENDER_AT..].copy_from_slice(&from.to_le_bytes());
    Bytes::copy_from_slice(&bytes)
}

/// What a message is, its number and its sender, if it is one of these.
fn read(message: &[u8]) -> Option<(u8, u64, u16)> {
    if message.len() != MESSAGE {
        return None;
    }
    let number = u64::from_le_bytes(message[1..9].try_into().ok()?);
    let from = u16::from_le_bytes([message[SENDER_AT], message[SENDER_AT + 1]]);
    Some((message[0], number, from))
}

/// What the links of an end hand their messages to: a message that asks
/// for it is sent back to its sender, under this end's own number, and the
/// number of a message that came back is handed to the end.
struct Echo {
    me: u16,
    links: OnceLock<Arc<dyn PeerLinks>>,
    echoes: Sender<u64>,
}

impl Inbound for Echo {
    fn deliver(&self, version: u16, message: Bytes) {
        match read(&message) {
            Some((ASK, number, from)) => {
                if let Some(links) = self.links.get() {
                    // The link back is another connection, with a hello
                    // of its own; it speaks the version the message came
                    // at while neither end's range changes, as here, since
                    // both connections agree it from the same two ranges.
                    links.send(from, version, self::message(ECHO, number, self.me));
                }
            }
            Some((ECHO, number, _)) => {
                let _ = self.echoes.send(number);
            }
            _ => {}
        }
    }
}

/// One end of the links of a group, with no runtime behind it.
pub struct LinkEnd {
    me: u16,
    links: NodeLinks,
    shared: Arc<dyn PeerLinks>,
    echoes: Receiver<u64>,
}

impl LinkEnd {
    /// Makes the links of the node that `options` describe, plain or over
    /// TLS, and starts them: from now on this end sends back what it is
    /// asked to.
    pub fn start(options: &NodeOptions) -> io::Result<LinkEnd> {
        let links = NodeLinks::bind(options)?;
        let shared = links.shared();
        let (tx, echoes) = channel();
        let echo = Arc::new(Echo {
            me: options.id,
            links: OnceLock::new(),
            echoes: tx,
        });
        let _ = echo.links.set(shared.clone());
        shared.start(echo)?;
        Ok(LinkEnd {
            me: options.id,
            links,
            shared,
            echoes,
        })
    }

    /// The address this end listens at for the others.
    pub fn at(&self) -> SocketAddr {
        self.links.at()
    }

    /// What the links of this end did.
    pub fn stats(&self) -> LinkStats {
        self.links.stats()
    }

    /// Sends messages to node `to` for `duration`, one at a time, each
    /// when the one before it has come back, and times each round trip.
    ///
    /// The link to `to` is made by the first message, and what is sent
    /// before it stands is dropped: so messages are sent until one comes
    /// back, for at most `patience`, and then for a moment more, before
    /// any is measured.
    pub fn round_trips(
        &self,
        to: u16,
        duration: Duration,
        patience: Duration,
    ) -> io::Result<RoundTrips> {
        let mut number = 0u64;
        let give_up = Instant::now() + patience;
        loop {
            number += 1;
            if self
                .round_trip(to, self.version(to), number, FIRST_WAIT)
                .is_some()
            {
                break;
            }
            if Instant::now() >= give_up {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "node {}: node {to} sent nothing back in {patience:?}",
                        self.me
                    ),
                ));
            }
        }
        // The link is made now, and speaks the version its hellos agreed.
        let version = self.version(to);
        let warm = Instant::now() + WARM_UP;
        while Instant::now() < warm {
            number += 1;
            let _ = self.round_trip(to, version, number, LOST_AFTER);
        }
        let mut trips = RoundTrips {
            from: self.me,
            to,
            done: 0,
            lost: 0,
            elapsed: Duration::ZERO,
            latency: Histogram::new(),
        };
        let started = Instant::now();
        let deadline = started + duration;
        while Instant::now() < deadline {
            number += 1;
            match self.round_trip(to, version, number, LOST_AFTER) {
                Some(took) => {
                    trips.latency.record(took.as_nanos() as u64);
                    trips.done += 1;
                }
                None => trips.lost += 1,
            }
        }
        trips.elapsed = started.elapsed();
        Ok(trips)
    }

    /// The version of the peer protocol the link to node `to` speaks, which
    /// a message to it is sent at.
    fn version(&self, to: u16) -> u16 {
        let mut versions = vec![0; usize::from(to) + 1];
        self.shared.versions(&mut versions);
        versions[usize::from(to)]
    }

    /// Sends message `number` to node `to`, over a link that speaks
    /// `version`, and waits for it to come back, for at most `wait`.
    /// Returns how long it took, or `None` if it was dropped or did not
    /// come back in time.
    fn round_trip(&self, to: u16, version: u16, number: u64, wait: Duration) -> Option<Duration> {
        // The clock starts before the message is handed to the link.
        let sent = Instant::now();
        if !self.shared.send(to, version, message(ASK, number, self.me)) {
            // The link is full or there is no such node: not at once again.
            std::thread::sleep(Duration::from_millis(1));
            return None;
        }
        let give_up = sent + wait;
        loop {
            let left = give_up.saturating_duration_since(Instant::now());
            match self.echoes.recv_timeout(left) {
                Ok(back) if back == number => return Some(sent.elapsed()),
                // A message that was given up came back late.
                Ok(_) => {}
                Err(_) => return None,
            }
        }
    }

    /// Stops the links of this end.
    pub fn stop(self) {}
}

impl Drop for LinkEnd {
    fn drop(&mut self) {
        // The links and what they hand their messages to hold each other,
        // until the threads of the links have ended.
        self.shared.stop();
    }
}

/// What the round trips of one run took.
pub struct RoundTrips {
    /// The node that sent the messages, and measured.
    pub from: u16,
    /// The node that sent them back.
    pub to: u16,
    /// Messages that came back.
    pub done: u64,
    /// Messages that were dropped, or did not come back in a second.
    pub lost: u64,
    /// How long the run took.
    pub elapsed: Duration,
    /// How long each round trip took, in nanoseconds.
    pub latency: Histogram,
}

impl fmt::Display for RoundTrips {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let h = &self.latency;
        let micros = |nanos: u64| nanos as f64 / 1000.0;
        writeln!(
            f,
            "link: a message of {MESSAGE} bytes from node {} to node {} and back, one at a time",
            self.from, self.to
        )?;
        writeln!(
            f,
            "  {} round trips in {:.2} s: {:.0}/s, {} lost",
            self.done,
            self.elapsed.as_secs_f64(),
            self.done as f64 / self.elapsed.as_secs_f64().max(1e-9),
            self.lost
        )?;
        write!(
            f,
            "  round trip µs: min {:.1}  p50 {:.1}  p90 {:.1}  p99 {:.1}  p99.9 {:.1}  p99.99 {:.1}  \
             max {:.1}  mean {:.1}  samples {}",
            micros(h.min()),
            micros(h.quantile(0.5)),
            micros(h.quantile(0.9)),
            micros(h.quantile(0.99)),
            micros(h.quantile(0.999)),
            micros(h.quantile(0.9999)),
            micros(h.max()),
            h.mean() / 1000.0,
            h.count(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Args;
    use std::net::TcpListener;

    /// The two ends of a link on the loopback interface.
    fn ends() -> (LinkEnd, LinkEnd) {
        // Another process may take a port between the moment it is found
        // free and the moment an end listens at it: then both are made
        // again, at other ports.
        for _ in 0..5 {
            let free: Vec<String> = (0..2)
                .map(|_| {
                    TcpListener::bind("127.0.0.1:0")
                        .and_then(|listener| listener.local_addr())
                        .expect("a free port")
                        .to_string()
                })
                .collect();
            let end = |id: &str| {
                let words = ["link", "--id", id, "--peers", &free.join(",")];
                let args = Args::from_words(words.iter().map(|word| word.to_string()));
                LinkEnd::start(&NodeOptions::from_args(&args))
            };
            if let (Ok(first), Ok(second)) = (end("0"), end("1")) {
                return (first, second);
            }
        }
        panic!("no two free ports in five tries");
    }

    #[test]
    fn the_message_names_its_sender_where_a_message_of_the_cluster_does() {
        let asked = message(ASK, 7, 0x0201);
        assert_eq!(asked.len(), 15);
        assert_eq!(asked[13..], [0x01, 0x02]);
        assert_eq!(read(&asked), Some((ASK, 7, 0x0201)));
        assert_eq!(read(&asked[..14]), None);
        assert_eq!(read(&message(ECHO, u64::MAX, 2)), Some((ECHO, u64::MAX, 2)));
    }

    #[test]
    fn a_message_goes_to_the_other_end_and_back_and_is_timed_where_it_was_sent() {
        let (first, second) = ends();
        let patience = Duration::from_secs(30);
        let trips = first
            .round_trips(1, Duration::from_millis(100), patience)
            .expect("the other end sends back");
        assert!(trips.done > 0);
        assert_eq!(trips.latency.count(), trips.done);
        assert_eq!((trips.from, trips.to), (0, 1));
        let said = trips.to_string();
        assert!(
            said.starts_with(
                "link: a message of 15 bytes from node 0 to node 1 and back, one at a time\n"
            ),
            "{said}"
        );
        assert!(said.contains(" round trips in "), "{said}");
        assert!(said.contains("  round trip µs: min "), "{said}");

        // Each end sends back what the other asks, and what came back is
        // counted by the links of both.
        let back = second
            .round_trips(0, Duration::from_millis(50), patience)
            .expect("the first end sends back");
        assert!(back.done > 0);
        assert!(first.stats().received >= trips.done + back.done);
        assert!(second.stats().sent >= trips.done + back.done);
        first.stop();
        second.stop();
    }

    #[test]
    fn an_end_that_nothing_answers_gives_up_after_its_patience() {
        let free: Vec<String> = (0..2)
            .map(|_| {
                TcpListener::bind("127.0.0.1:0")
                    .and_then(|listener| listener.local_addr())
                    .expect("a free port")
                    .to_string()
            })
            .collect();
        let words = ["link", "--id", "0", "--peers", &free.join(",")];
        let args = Args::from_words(words.iter().map(|word| word.to_string()));
        let Ok(alone) = LinkEnd::start(&NodeOptions::from_args(&args)) else {
            // Its port was taken since it was found free: nothing to show.
            return;
        };
        let Err(error) =
            alone.round_trips(1, Duration::from_millis(50), Duration::from_millis(300))
        else {
            panic!("something came back");
        };
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(
            error.to_string().contains("node 1 sent nothing back"),
            "{error}"
        );
    }
}
