//! Reading a UDP socket whose reads may fail.
//!
//! A read of a UDP socket can fail for a datagram sent earlier, which costs
//! nothing: the next read works. A socket whose every read fails is another
//! matter: it never runs dry. An edge that read it for a whole burst of
//! datagrams in every turn, and went round again at once because the socket
//! might hold more, would make a thousand failed reads a turn and never
//! sleep. So an edge reads a socket through [`Reads::turn`], which leaves
//! the socket for the turn after [`ERROR_BURST`] failed reads. If no read of
//! the turn worked, the socket is left alone for [`PAUSE`] as well. A socket
//! whose failing has lasted is named in the edge's health (DX11107).

use std::io;

use zr_core::Nanos;

/// How many reads of one UDP socket may fail in one turn of the loop before
/// the socket is left for the turn.
pub(crate) const ERROR_BURST: usize = 8;

/// How long a socket that was left for failing is left alone.
pub(crate) const PAUSE: Nanos = 10_000_000;

/// How long the reads of a socket fail, with none that works between,
/// before the edge's health says so.
pub(crate) const LASTING: Nanos = 1_000_000_000;

/// How reading a socket for one turn ended.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Turn {
    /// The socket has nothing more.
    Dry,
    /// The burst was taken and the socket may hold more: read it again in
    /// the next turn.
    More,
    /// [`ERROR_BURST`] reads failed and none worked: the socket is left
    /// until [`Reads::again`].
    Left,
}

/// How the reads of one UDP socket have gone.
#[derive(Debug, Default)]
pub(crate) struct Reads {
    /// When the socket may be read again, after it was left.
    again: Option<Nanos>,
    /// Since when its reads have failed with none that worked between, and
    /// the last error.
    failing: Option<(Nanos, String)>,
    /// How many of its reads have failed since the server started.
    failed: u64,
}

impl Reads {
    /// Whether the socket may be read at `now`: it was not left for
    /// failing, or the pause is over.
    pub(crate) fn due(&self, now: Nanos) -> bool {
        self.again.is_none_or(|at| at <= now)
    }

    /// When a socket that was left may be read again.
    pub(crate) fn again(&self) -> Option<Nanos> {
        self.again
    }

    /// How many reads have failed since the server started.
    pub(crate) fn failed(&self) -> u64 {
        self.failed
    }

    /// The error of the socket's reads, once they have failed for
    /// [`LASTING`] with none that worked between.
    pub(crate) fn lasting(&self, now: Nanos) -> Option<&str> {
        match &self.failing {
            Some((since, error)) if now.saturating_sub(*since) >= LASTING => Some(error),
            _ => None,
        }
    }

    /// Reads the socket for one turn of the loop.
    ///
    /// `read` reads once and deals with what it read: it returns how many
    /// datagrams it took, [`io::ErrorKind::WouldBlock`] when the socket has
    /// nothing, and any other error for a read that failed. It is called
    /// until the socket is dry, until `burst` datagrams have been taken, a
    /// read that failed or took none counting as one, or until
    /// [`ERROR_BURST`] reads have failed. A socket that gave nothing but
    /// errors is then left alone for [`PAUSE`]; one that gave datagrams too
    /// is read again in the next turn.
    pub(crate) fn turn(
        &mut self,
        now: Nanos,
        burst: usize,
        mut read: impl FnMut() -> io::Result<usize>,
    ) -> Turn {
        self.again = None;
        let mut taken = 0usize;
        let mut failed = 0;
        let mut worked = false;
        while taken < burst {
            match read() {
                Ok(n) => {
                    self.failing = None;
                    worked = true;
                    // A read counts as one even if it took nothing, such
                    // as a datagram with nothing in it, so the turn ends.
                    taken = taken.saturating_add(n.max(1));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    // A socket with nothing to read is not failing.
                    self.failing = None;
                    return Turn::Dry;
                }
                // An error the network reported for an earlier datagram, an
                // interruption, or a socket that is no good any more. QUIC
                // finds out about losses itself.
                Err(e) => {
                    taken += 1;
                    failed += 1;
                    self.failed += 1;
                    let since = self.failing.take().map_or(now, |(since, _)| since);
                    self.failing = Some((since, e.to_string()));
                    if failed >= ERROR_BURST {
                        if worked {
                            return Turn::More;
                        }
                        self.again = Some(now.saturating_add(PAUSE));
                        return Turn::Left;
                    }
                }
            }
        }
        Turn::More
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BURST: usize = 1024;

    fn broken() -> io::Error {
        io::Error::other("the socket is no good")
    }

    #[test]
    fn a_socket_whose_every_read_fails_costs_a_few_reads_a_turn_and_is_then_left_alone() {
        let mut reads = Reads::default();
        let mut calls = 0;
        let mut now = 0;
        // Ten seconds of a loop that goes round every millisecond.
        for _ in 0..10_000 {
            if reads.due(now) {
                let before = calls;
                let turn = reads.turn(now, BURST, || {
                    calls += 1;
                    Err(broken())
                });
                assert_eq!(turn, Turn::Left);
                assert_eq!(calls - before, ERROR_BURST, "reads in one turn");
                assert_eq!(reads.again(), Some(now + PAUSE));
            }
            now += 1_000_000;
        }
        // One burst of failed reads for each pause, not one for each turn.
        let visits = 10_000_000_000 / PAUSE as usize;
        assert_eq!(calls, visits * ERROR_BURST);
        assert_eq!(reads.failed(), calls as u64);
    }

    #[test]
    fn failing_that_lasts_is_told_with_its_error_and_a_read_that_works_ends_it() {
        let mut reads = Reads::default();
        assert_eq!(reads.lasting(0), None);
        let start = 5_000_000_000;
        let mut now = start;
        while now < start + LASTING {
            assert_eq!(reads.lasting(now), None, "at {now}");
            assert_eq!(reads.turn(now, BURST, || Err(broken())), Turn::Left);
            now += PAUSE;
        }
        let said = reads.lasting(now).expect("a second of failed reads");
        assert!(said.contains("the socket is no good"), "{said}");
        // A read that takes a datagram ends it, and so does a socket that
        // has nothing.
        assert_eq!(reads.turn(now, 1, || Ok(1)), Turn::More);
        assert_eq!(reads.lasting(now + LASTING), None);
        assert_eq!(reads.turn(now, BURST, || Err(broken())), Turn::Left);
        let dry = || -> io::Result<usize> { Err(io::ErrorKind::WouldBlock.into()) };
        assert_eq!(reads.turn(now + PAUSE, BURST, dry), Turn::Dry);
        assert_eq!(reads.lasting(now + 10 * LASTING), None);
        assert_eq!(reads.again(), None);
    }

    #[test]
    fn one_failed_read_among_good_ones_changes_nothing() {
        let mut reads = Reads::default();
        let mut script = vec![
            Ok(3),
            Err(broken()),
            Ok(2),
            Err(io::ErrorKind::Interrupted.into()),
            Ok(1),
            Err(io::ErrorKind::WouldBlock.into()),
        ]
        .into_iter();
        let turn = reads.turn(0, BURST, || script.next().unwrap());
        assert_eq!(turn, Turn::Dry);
        assert!(script.next().is_none(), "every read was made");
        assert_eq!(reads.failed(), 2);
        assert!(reads.due(0));
        assert_eq!(reads.lasting(u64::MAX), None);
    }

    #[test]
    fn a_socket_with_more_than_a_burst_is_left_marked_for_the_next_turn() {
        let mut reads = Reads::default();
        let mut calls = 0;
        let turn = reads.turn(0, 20, || {
            calls += 1;
            Ok(8)
        });
        // 8, 16, 24: the third read went past the burst, and no fourth was
        // made.
        assert_eq!((turn, calls), (Turn::More, 3));
        // A failed read counts as a datagram, so errors spread among good
        // reads end the turn at the burst too.
        let mut calls = 0;
        let turn = reads.turn(0, 5, || {
            calls += 1;
            if calls % 2 == 0 { Err(broken()) } else { Ok(1) }
        });
        assert_eq!((turn, calls), (Turn::More, 5));
        assert!(reads.due(0));
        // So does a socket whose reads take nothing, such as one that is
        // sent datagrams with nothing in them.
        let mut calls = 0;
        let turn = reads.turn(0, 7, || {
            calls += 1;
            Ok(0)
        });
        assert_eq!((turn, calls), (Turn::More, 7));
    }

    #[test]
    fn a_socket_that_gives_datagrams_between_its_errors_is_not_left_alone() {
        let mut reads = Reads::default();
        let mut calls = 0;
        let turn = reads.turn(0, BURST, || {
            calls += 1;
            if calls == 1 { Ok(1) } else { Err(broken()) }
        });
        // The turn ends at the same number of failed reads, but the socket
        // is read again in the next turn.
        assert_eq!((turn, calls), (Turn::More, 1 + ERROR_BURST));
        assert!(reads.due(0));
        assert_eq!(reads.again(), None);
    }
}
