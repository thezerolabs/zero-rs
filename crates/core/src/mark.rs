//! Where a published item sits in its record, the mark a subscriber resumes
//! after, the run token that identifies a history, and the rule for folding
//! replies into a mark.

use crate::error::CodecError;
use crate::ids::{Lsn, PartitionId, Position};
use crate::record::{get_var, put_var};

/// Longest encoded mark tail: a 5-byte `fact + 1` varint, 1-byte run kind,
/// 10-byte floor varint, 8-byte id and 8-byte hash.
pub const MAX_MARK_TAIL_LEN: usize = 5 + 1 + 10 + 8 + 8;

/// Which fact of a record a push came from, or what a mark stands for.
///
/// Stored as a plain `u32` with no niche so every struct holding it has the
/// same layout everywhere:
///
/// * `0` is [`Fact::UNTOLD`]: a push whose index the connection did not carry.
/// * `u32::MAX` is [`Fact::WHOLE`]: on a push, a signal; in a mark, the whole
///   record.
/// * `1..=u32::MAX - 1` is `f + 1` for the 0-based fact index `f` in the
///   record (up to [`Fact::MAX_INDEX`]).
///
/// The numeric order matches mark order within one record:
/// `UNTOLD < index(0) < index(1) < ... < WHOLE`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fact(u32);

impl Fact {
    /// A push whose index the connection did not carry (for example a tag-7
    /// push on a connection that does not negotiate marks).
    pub const UNTOLD: Fact = Fact(0);

    /// On a push, a signal; in a mark, the whole record.
    pub const WHOLE: Fact = Fact(u32::MAX);

    /// Largest representable 0-based fact index in a record.
    pub const MAX_INDEX: u32 = u32::MAX - 2;

    /// The `Fact` for 0-based fact index `f`.
    ///
    /// Panics if `f > Fact::MAX_INDEX`.
    #[inline]
    pub const fn index(f: u32) -> Fact {
        assert!(f <= Fact::MAX_INDEX, "fact index out of range");
        Fact(f + 1)
    }

    /// The `Fact` for 0-based fact index `f`, or `None` if `f > Fact::MAX_INDEX`.
    #[inline]
    pub const fn try_index(f: u32) -> Option<Fact> {
        if f <= Fact::MAX_INDEX {
            Some(Fact(f + 1))
        } else {
            None
        }
    }

    /// The 0-based fact index, or `None` for [`Fact::WHOLE`] and [`Fact::UNTOLD`].
    #[inline]
    pub const fn as_index(self) -> Option<u32> {
        if self.0 >= 1 && self.0 < u32::MAX {
            Some(self.0 - 1)
        } else {
            None
        }
    }

    /// Whether this names the whole record (or a signal push).
    #[inline]
    pub const fn is_whole(self) -> bool {
        self.0 == u32::MAX
    }

    /// Whether the connection did not carry an index for this push.
    #[inline]
    pub const fn is_untold(self) -> bool {
        self.0 == 0
    }
}

impl Default for Fact {
    #[inline]
    fn default() -> Fact {
        Fact::WHOLE
    }
}

/// A push's place in the log: its record's position and its [`Fact`].
///
/// Uses the four bytes [`Position`] already pads to stay 16 bytes.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Place {
    lsn: Lsn,
    partition: PartitionId,
    fact: Fact,
}

const _: () = assert!(std::mem::size_of::<Place>() == 16);

impl Place {
    /// A place at `position` with `fact`.
    #[inline]
    pub const fn new(position: Position, fact: Fact) -> Place {
        Place {
            lsn: position.lsn,
            partition: position.partition,
            fact,
        }
    }

    /// The whole record at `position` (or a signal pushed when `position` was
    /// current).
    #[inline]
    pub const fn whole(position: Position) -> Place {
        Place::new(position, Fact::WHOLE)
    }

    /// A push at `position` whose fact index the connection did not tell.
    #[inline]
    pub const fn untold(position: Position) -> Place {
        Place::new(position, Fact::UNTOLD)
    }

    /// Fact `fact` of the record at `position`.
    ///
    /// Panics if `fact > Fact::MAX_INDEX`.
    #[inline]
    pub const fn index(position: Position, fact: u32) -> Place {
        Place::new(position, Fact::index(fact))
    }

    /// The record's position.
    #[inline]
    pub const fn position(self) -> Position {
        Position {
            partition: self.partition,
            lsn: self.lsn,
        }
    }

    /// The partition.
    #[inline]
    pub const fn partition(self) -> PartitionId {
        self.partition
    }

    /// The record's LSN.
    #[inline]
    pub const fn lsn(self) -> Lsn {
        self.lsn
    }

    /// The fact within the record.
    #[inline]
    pub const fn fact(self) -> Fact {
        self.fact
    }

    /// Position to resume after on a peer that reads whole records only:
    /// `position` for [`Fact::WHOLE`], and the previous record (`lsn - 1`,
    /// saturating at 0) for an indexed or untold push so that the record comes
    /// again from its start instead of losing the rest of it.
    #[inline]
    pub const fn compatible_position(self) -> Position {
        if self.fact.is_whole() {
            self.position()
        } else {
            Position {
                partition: self.partition,
                lsn: Lsn(self.lsn.0.saturating_sub(1)),
            }
        }
    }

    /// The mark place a received push advances to before taking the maximum
    /// with the current mark: itself for an index or [`Fact::WHOLE`], and the
    /// whole record before it for [`Fact::UNTOLD`].
    #[inline]
    pub const fn push_candidate(self) -> Place {
        if self.fact.is_untold() {
            Place::whole(Position {
                partition: self.partition,
                lsn: Lsn(self.lsn.0.saturating_sub(1)),
            })
        } else {
            self
        }
    }
}

impl Ord for Place {
    #[inline]
    fn cmp(&self, other: &Place) -> std::cmp::Ordering {
        (self.partition, self.lsn, self.fact).cmp(&(other.partition, other.lsn, other.fact))
    }
}

impl PartialOrd for Place {
    #[inline]
    fn partial_cmp(&self, other: &Place) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl From<Position> for Place {
    #[inline]
    fn from(position: Position) -> Place {
        Place::whole(position)
    }
}

/// Which kind of engine produced a [`Run`] token.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum RunKind {
    /// A single node running under strict durability.
    Strict = 1,
    /// A single node running under relaxed durability.
    Relaxed = 2,
    /// A replication group primary running under strict durability.
    ViewStrict = 3,
    /// A replication group primary running under relaxed durability.
    ViewRelaxed = 4,
}

impl RunKind {
    /// The run kind for wire byte `b`, or `None` if `b` is not 1 to 4.
    #[inline]
    pub const fn from_u8(b: u8) -> Option<RunKind> {
        match b {
            1 => Some(RunKind::Strict),
            2 => Some(RunKind::Relaxed),
            3 => Some(RunKind::ViewStrict),
            4 => Some(RunKind::ViewRelaxed),
            _ => None,
        }
    }

    /// Whether this kind belongs to a replication group primary.
    #[inline]
    pub const fn is_group(self) -> bool {
        matches!(self, RunKind::ViewStrict | RunKind::ViewRelaxed)
    }

    /// Whether this kind ran under strict durability.
    #[inline]
    pub const fn is_strict(self) -> bool {
        matches!(self, RunKind::Strict | RunKind::ViewStrict)
    }
}

/// The token naming one run of an engine and the log state where it began.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Run {
    /// Single-node or group, strict or relaxed.
    pub kind: RunKind,
    /// The run's nonce on a single node, or the primary's view in a group.
    pub id: u64,
    /// The durable (or committed) position where the run began.
    pub floor: Lsn,
    /// The chain hash of the batch ending at `floor`, or 0 when the log was
    /// empty or carried no chain there.
    pub hash: u64,
}

const _: () = assert!(std::mem::size_of::<Run>() == 32);
const _: () = assert!(std::mem::size_of::<Option<Run>>() == 32);

/// Where a subscription stands: a record and fact, and optionally the [`Run`]
/// that vouched for it.
///
/// The place's fact is a 0-based index or [`Fact::WHOLE`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Mark {
    /// The record and fact to resume after.
    pub place: Place,
    /// The run that answered the subscription, if known.
    pub run: Option<Run>,
}

const _: () = assert!(std::mem::size_of::<Mark>() == 48);

impl Mark {
    /// A mark at `place` with optional `run`.
    #[inline]
    pub const fn new(place: Place, run: Option<Run>) -> Mark {
        Mark { place, run }
    }

    /// A whole-record mark at `position` with no run.
    #[inline]
    pub const fn whole(position: Position) -> Mark {
        Mark {
            place: Place::whole(position),
            run: None,
        }
    }

    /// A mark at 0-based fact `fact` of `position` with no run.
    ///
    /// Panics if `fact > Fact::MAX_INDEX`.
    #[inline]
    pub const fn index(position: Position, fact: u32) -> Mark {
        Mark {
            place: Place::index(position, fact),
            run: None,
        }
    }

    /// The record's position.
    #[inline]
    pub const fn position(self) -> Position {
        self.place.position()
    }

    /// The partition.
    #[inline]
    pub const fn partition(self) -> PartitionId {
        self.place.partition()
    }

    /// The record's LSN.
    #[inline]
    pub const fn lsn(self) -> Lsn {
        self.place.lsn()
    }

    /// The fact within the record.
    #[inline]
    pub const fn fact(self) -> Fact {
        self.place.fact()
    }

    /// Returns this mark carrying `run`.
    #[inline]
    pub const fn with_run(mut self, run: Run) -> Mark {
        self.run = Some(run);
        self
    }

    /// Position to send to a peer that reads whole records only.
    #[inline]
    pub const fn compatible_position(self) -> Position {
        self.place.compatible_position()
    }
}

impl From<Position> for Mark {
    #[inline]
    fn from(position: Position) -> Mark {
        Mark::whole(position)
    }
}

impl From<Place> for Mark {
    #[inline]
    fn from(place: Place) -> Mark {
        Mark { place, run: None }
    }
}

/// Encodes `run` (`u8 kind, var floor, u64 id LE, u64 hash LE`).
pub fn encode_run(run: Run, out: &mut Vec<u8>) {
    out.push(run.kind as u8);
    put_var(out, run.floor.0);
    out.extend_from_slice(&run.id.to_le_bytes());
    out.extend_from_slice(&run.hash.to_le_bytes());
}

/// Decodes a non-zero run from `src`, returning the run and bytes consumed.
pub fn decode_run(src: &[u8]) -> Result<(Run, usize), CodecError> {
    let &kind_byte = src
        .first()
        .ok_or_else(|| CodecError::new("truncated run kind"))?;
    let kind = RunKind::from_u8(kind_byte)
        .ok_or_else(|| CodecError::new(format!("unknown run kind {kind_byte}")))?;
    let (floor, used) =
        get_var(&src[1..]).ok_or_else(|| CodecError::new("bad run floor varint"))?;
    let at = 1 + used;
    if src.len() < at + 16 {
        return Err(CodecError::new("truncated run token"));
    }
    let id = u64::from_le_bytes(src[at..at + 8].try_into().expect("8 bytes"));
    let hash = u64::from_le_bytes(src[at + 8..at + 16].try_into().expect("8 bytes"));
    Ok((
        Run {
            kind,
            id,
            floor: Lsn(floor),
            hash,
        },
        at + 16,
    ))
}

/// Encodes the mark tail (`var fact + 1` where 0 is whole, then `u8` run kind
/// and, when non-zero, `var floor, u64 id LE, u64 hash LE`).
pub fn encode_mark_tail(fact: Fact, run: Option<Run>, out: &mut Vec<u8>) {
    let wire_fact = match fact.as_index() {
        Some(f) => u64::from(f) + 1,
        None => 0,
    };
    put_var(out, wire_fact);
    match run {
        None => out.push(0),
        Some(run) => encode_run(run, out),
    }
}

/// Decodes the mark tail from `src`, returning `(fact, run, bytes_consumed)`.
pub fn decode_mark_tail(src: &[u8]) -> Result<(Fact, Option<Run>, usize), CodecError> {
    let (wire_fact, used) = get_var(src).ok_or_else(|| CodecError::new("bad mark fact varint"))?;
    let fact = if wire_fact == 0 {
        Fact::WHOLE
    } else if wire_fact < u64::from(u32::MAX) {
        Fact::index((wire_fact - 1) as u32)
    } else {
        return Err(CodecError::new("mark fact index out of range"));
    };
    let rest = &src[used..];
    let &kind_byte = rest
        .first()
        .ok_or_else(|| CodecError::new("truncated mark run kind"))?;
    if kind_byte == 0 {
        Ok((fact, None, used + 1))
    } else {
        let (run, run_used) = decode_run(rest)?;
        Ok((fact, Some(run), used + run_used))
    }
}

/// What a subscriber should do after a `Lagged` notice.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Next {
    /// At least one push arrived since the last `Subscribed`: the subscriber
    /// fell behind and may resume after this mark, or read the state.
    ResumeAfter(Mark),
    /// No push arrived since the last `Subscribed`: read the state at or after
    /// this position and subscribe again from there.
    ReadState(Position),
}

/// Tracks a subscription's [`Mark`] and applies the `Lagged` rule.
///
/// Feed every `Subscribed`, `Push` and `Lagged` for one subscription in order
/// (or use `Outcome::follow` / `Reply::follow`). The mark never moves back,
/// and a loss leaves it unchanged.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Follow {
    mark: Option<Mark>,
    run: Option<Run>,
    pushed: bool,
}

impl Follow {
    /// A fresh tracker with no mark yet.
    #[inline]
    pub const fn new() -> Follow {
        Follow {
            mark: None,
            run: None,
            pushed: false,
        }
    }

    /// A tracker seeded with the mark a resumed subscription asked for, before
    /// its first `Subscribed` comes back.
    #[inline]
    pub const fn from_mark(mark: Mark) -> Follow {
        Follow {
            mark: Some(mark),
            run: mark.run,
            pushed: false,
        }
    }

    /// The current mark to resume after, if one has been seen.
    #[inline]
    pub const fn mark(&self) -> Option<Mark> {
        self.mark
    }

    /// Whether at least one push arrived since the last `Subscribed`.
    #[inline]
    pub const fn pushed(&self) -> bool {
        self.pushed
    }

    /// Notes a `Subscribed` carrying `mark`.
    ///
    /// Sets the run of the current connection's subscription and resets the
    /// push-since-subscribed flag. The first `Subscribed` sets the mark; a
    /// later one at the same place refreshes the mark's run; one below the
    /// mark (such as a whole-record `P - 1` reply from a peer without marks)
    /// leaves the mark and its run unchanged.
    #[inline]
    pub fn subscribed(&mut self, mark: Mark) {
        self.run = mark.run;
        self.pushed = false;
        match &mut self.mark {
            None => self.mark = Some(mark),
            Some(cur) => {
                let ord =
                    (mark.place.lsn(), mark.place.fact()).cmp(&(cur.place.lsn(), cur.place.fact()));
                match ord {
                    std::cmp::Ordering::Greater => *cur = mark,
                    std::cmp::Ordering::Equal => cur.run = mark.run,
                    std::cmp::Ordering::Less => {}
                }
            }
        }
    }

    /// Notes a `Push` at `place`.
    ///
    /// Moves the mark to the larger of the current mark and the push's
    /// candidate (`(P, f)` for an index, `(P, WHOLE)` for a signal, and
    /// `(P - 1, WHOLE)` for [`Fact::UNTOLD`]), attaching the run of the last
    /// `Subscribed` whenever the mark advances.
    #[inline]
    pub fn push(&mut self, place: Place) {
        self.pushed = true;
        let candidate = place.push_candidate();
        match &mut self.mark {
            Some(cur)
                if (candidate.lsn(), candidate.fact()) <= (cur.place.lsn(), cur.place.fact()) => {}
            slot => {
                *slot = Some(Mark {
                    place: candidate,
                    run: self.run,
                });
            }
        }
    }

    /// Decides what a `Lagged` at `position` means for this subscription.
    #[inline]
    pub const fn lagged(&self, position: Position) -> Next {
        match self.mark {
            Some(mark) if self.pushed => Next::ResumeAfter(mark),
            _ => Next::ReadState(position),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pos(lsn: u64) -> Position {
        Position {
            partition: 2,
            lsn: Lsn(lsn),
        }
    }

    fn run(kind: RunKind, id: u64, floor: u64, hash: u64) -> Run {
        Run {
            kind,
            id,
            floor: Lsn(floor),
            hash,
        }
    }

    #[test]
    fn fact_and_place_order_and_sizes() {
        assert_eq!(std::mem::size_of::<Fact>(), 4);
        assert_eq!(std::mem::size_of::<Place>(), 16);
        assert_eq!(std::mem::size_of::<Run>(), 32);
        assert_eq!(std::mem::size_of::<Option<Run>>(), 32);
        assert_eq!(std::mem::size_of::<Mark>(), 48);

        assert!(Fact::UNTOLD < Fact::index(0));
        assert!(Fact::index(0) < Fact::index(1));
        assert!(Fact::index(Fact::MAX_INDEX) < Fact::WHOLE);
        assert_eq!(Fact::try_index(u32::MAX), None);
        assert_eq!(Fact::try_index(u32::MAX - 1), None);
        assert_eq!(
            Fact::try_index(Fact::MAX_INDEX).and_then(Fact::as_index),
            Some(Fact::MAX_INDEX)
        );
        assert_eq!(Fact::WHOLE.as_index(), None);
        assert_eq!(Fact::UNTOLD.as_index(), None);

        assert!(Place::index(pos(5), 0) < Place::index(pos(5), 1));
        assert!(Place::index(pos(5), 1) < Place::whole(pos(5)));
        assert!(Place::whole(pos(5)) < Place::index(pos(6), 0));
    }

    #[test]
    fn mark_tail_round_trips_and_rejects_invalid() {
        let cases = [
            (Fact::WHOLE, None),
            (Fact::index(0), None),
            (Fact::index(127), Some(run(RunKind::Strict, 1, 0, 0))),
            (
                Fact::index(Fact::MAX_INDEX),
                Some(run(RunKind::ViewRelaxed, u64::MAX, u64::MAX, 0xdead_beef)),
            ),
            (
                Fact::WHOLE,
                Some(run(RunKind::Relaxed, 42, 999, 0x1234_5678_9abc_def0)),
            ),
            (Fact::index(3), Some(run(RunKind::ViewStrict, 7, 12, 34))),
        ];
        let mut buf = Vec::new();
        for (fact, r) in cases {
            buf.clear();
            encode_mark_tail(fact, r, &mut buf);
            assert!(buf.len() <= MAX_MARK_TAIL_LEN);
            let (df, dr, used) = decode_mark_tail(&buf).unwrap();
            assert_eq!((df, dr, used), (fact, r, buf.len()));
        }
        // Invalid run kind 5.
        assert!(decode_mark_tail(&[0, 5]).is_err());
        // Out-of-range wire_fact (u32::MAX).
        buf.clear();
        put_var(&mut buf, u64::from(u32::MAX));
        buf.push(0);
        assert!(decode_mark_tail(&buf).is_err());
    }

    #[test]
    fn follow_folds_indexed_signals_untold_and_lagged() {
        let r1 = run(RunKind::Strict, 1, 0, 10);
        let r2 = run(RunKind::Strict, 2, 5, 20);
        let mut f = Follow::new();
        assert_eq!(f.lagged(pos(0)), Next::ReadState(pos(0)));

        f.subscribed(Mark::whole(pos(0)).with_run(r1));
        assert_eq!(f.lagged(pos(1)), Next::ReadState(pos(1)));

        f.push(Place::index(pos(5), 1));
        assert_eq!(f.mark(), Some(Mark::new(Place::index(pos(5), 1), Some(r1))));
        assert_eq!(
            f.lagged(pos(6)),
            Next::ResumeAfter(Mark::new(Place::index(pos(5), 1), Some(r1)))
        );

        // Older peer replies with (4, whole) and no run: mark keeps (5, 1) and r1.
        f.subscribed(Mark::whole(pos(4)));
        assert_eq!(f.mark(), Some(Mark::new(Place::index(pos(5), 1), Some(r1))));
        assert_eq!(f.lagged(pos(5)), Next::ReadState(pos(5)));

        // Untold push at 5 yields candidate (4, whole) < (5, 1), mark does not go back.
        f.push(Place::untold(pos(5)));
        assert_eq!(f.mark(), Some(Mark::new(Place::index(pos(5), 1), Some(r1))));

        // Untold push at 6 yields candidate (5, whole) > (5, 1), updates run to None.
        f.push(Place::untold(pos(6)));
        assert_eq!(f.mark(), Some(Mark::whole(pos(5))));

        // Exact resume at (5, whole) refreshes run to r2.
        f.subscribed(Mark::whole(pos(5)).with_run(r2));
        assert_eq!(f.mark(), Some(Mark::whole(pos(5)).with_run(r2)));
        assert_eq!(f.lagged(pos(5)), Next::ReadState(pos(5)));

        // Untold push at LSN 0 saturates at 0.
        let mut f0 = Follow::new();
        f0.subscribed(Mark::whole(pos(0)));
        f0.push(Place::untold(pos(0)));
        assert_eq!(f0.mark(), Some(Mark::whole(pos(0))));
    }
}
