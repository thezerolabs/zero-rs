//! Errors shared across layers.

use std::fmt;

/// Why a message was refused before it took effect.
///
/// A refusal is different from a rejection. A rejection is the application
/// saying no to a command. A refusal comes from the gateway or the engine and
/// means the application never saw the message.
///
/// Later releases may add variants, so matches outside this crate require a
/// wildcard arm:
///
/// ```
/// use zero_rs_core::RefusalCode;
///
/// let retryable = matches!(RefusalCode::Overloaded, RefusalCode::Overloaded);
/// assert!(retryable);
/// ```
///
/// ```compile_fail,E0004
/// use zero_rs_core::RefusalCode;
///
/// fn code_byte(code: RefusalCode) -> u8 {
///     match code {
///         RefusalCode::Overloaded => 1,
///         RefusalCode::Stopped => 2,
///         RefusalCode::Unauthorized => 3,
///         RefusalCode::Forbidden => 4,
///         RefusalCode::TooLarge => 5,
///         RefusalCode::BadMessage => 6,
///         RefusalCode::TooEarly => 7,
///         RefusalCode::RateLimited => 8,
///         RefusalCode::NotFound => 9,
///         RefusalCode::Unsupported => 10,
///         RefusalCode::ShuttingDown => 11,
///         RefusalCode::Internal => 12,
///         RefusalCode::NotLeader => 13,
///         RefusalCode::PositionLost => 14,
///         RefusalCode::NotCaughtUp => 15,
///         RefusalCode::Damaged => 16,
///         RefusalCode::Unavailable => 17,
///         RefusalCode::Unknown => 255,
///     }
/// }
/// ```
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[repr(u8)]
pub enum RefusalCode {
    /// A queue was full. Retry after the given delay.
    Overloaded = 1,
    /// The partition has stopped after a storage error.
    Stopped = 2,
    /// No valid credential was presented.
    Unauthorized = 3,
    /// The caller may not do this.
    Forbidden = 4,
    /// The message is larger than a configured limit.
    TooLarge = 5,
    /// The message could not be decoded.
    BadMessage = 6,
    /// The message arrived as TLS early data and is not safe to repeat.
    TooEarly = 7,
    /// The caller is over its rate limit.
    RateLimited = 8,
    /// The thing named does not exist.
    NotFound = 9,
    /// The operation is not supported here.
    Unsupported = 10,
    /// The server is shutting down.
    ShuttingDown = 11,
    /// A bug or an unexpected condition inside the server.
    Internal = 12,
    /// The replica that got the message is not the primary of its
    /// partition's replication group. [`Refusal::leader`] names the replica
    /// that is, when it is known. As with `Stopped`, a command that was
    /// waiting may or may not take effect; sending it again to the primary
    /// with the same idempotency key says which.
    NotLeader = 13,
    /// A position of an earlier incarnation of the partition's log, above
    /// that incarnation's boundary, names no record any more: what was there
    /// was lost when the next incarnation began. [`Refusal::incarnation`] and
    /// [`Refusal::boundary`] name the position's incarnation and the last
    /// position it kept. Never the answer to a command, so nothing was
    /// carried out. Sent only to a client that reads promises.
    PositionLost = 14,
    /// A position of an incarnation of the partition's log that the server
    /// has not reached yet. [`Refusal::incarnation`] names the server's.
    /// Nothing was carried out; it may pass after the retry hint. Sent only
    /// to a client that reads promises.
    NotCaughtUp = 15,
    /// The log is damaged where a subscription that resumed from a position
    /// was to be caught up from: a record it needed cannot be read back, or
    /// was read back whole and cannot be decoded. [`Refusal::boundary`]
    /// names the position where the damage was met.
    /// It ends the subscription, after every item read before the damage;
    /// it is never the answer to a command. Unlike `Lagged`, it does not
    /// say that the history was released: subscribing again after a
    /// position before the damage meets the same damage, and the health of
    /// the partition names it.
    Damaged = 16,
    /// This node cannot serve the request now. Nothing was carried out;
    /// another node, or a retry after the hint, may serve it. Today its one
    /// cause is a token check on a node that has not heard recently enough
    /// from the primary of partition 0, which holds the revoked tokens.
    Unavailable = 17,
    /// A code this version does not know, as a decoder sees one from a newer
    /// peer: decoders take any code they do not know as this one rather than
    /// fail (D303). Nothing in this version refuses with it. Treat it as a
    /// refusal that may pass later.
    Unknown = 255,
}

impl RefusalCode {
    /// The registry of refusal codes: every byte from 1 to 255, in order, as
    /// the code it is or as bytes that are not a code, each with its name and
    /// the version of zero-rs that brought it.
    ///
    /// A code is given here and nowhere else, in the order the changes that
    /// need codes are merged: a design says what it needs, and takes its byte
    /// from this table when it is built. A new code takes the first byte of
    /// the row of free bytes below 255, and that row then starts one byte
    /// higher.
    ///
    /// A retired code keeps its row, with `code` set to `None` and `retired`
    /// naming the version that stopped sending it. Its byte is never given
    /// again: a peer that still knows the old code would read the new one as
    /// the old.
    ///
    /// The rows cover each byte from 1 to 255 once, so the codes are
    /// contiguous: bytes left out on purpose are a row of their own, never a
    /// hole between two rows. 0 is never a code (D303). `Unknown` is 255, at
    /// the top of the byte, so that new codes never reach it.
    /// [`RefusalCode::from_u8`] reads exactly the codes of this table.
    pub const REGISTRY: &'static [RefusalRow] = &[
        RefusalRow::code(1, RefusalCode::Overloaded, "Overloaded", "0.2.0"),
        RefusalRow::code(2, RefusalCode::Stopped, "Stopped", "0.2.0"),
        RefusalRow::code(3, RefusalCode::Unauthorized, "Unauthorized", "0.2.0"),
        RefusalRow::code(4, RefusalCode::Forbidden, "Forbidden", "0.2.0"),
        RefusalRow::code(5, RefusalCode::TooLarge, "TooLarge", "0.2.0"),
        RefusalRow::code(6, RefusalCode::BadMessage, "BadMessage", "0.2.0"),
        RefusalRow::code(7, RefusalCode::TooEarly, "TooEarly", "0.2.0"),
        RefusalRow::code(8, RefusalCode::RateLimited, "RateLimited", "0.2.0"),
        RefusalRow::code(9, RefusalCode::NotFound, "NotFound", "0.2.0"),
        RefusalRow::code(10, RefusalCode::Unsupported, "Unsupported", "0.2.0"),
        RefusalRow::code(11, RefusalCode::ShuttingDown, "ShuttingDown", "0.2.0"),
        RefusalRow::code(12, RefusalCode::Internal, "Internal", "0.2.0"),
        RefusalRow::code(13, RefusalCode::NotLeader, "NotLeader", "0.3.0"),
        RefusalRow::code(14, RefusalCode::PositionLost, "PositionLost", "0.3.0"),
        RefusalRow::code(15, RefusalCode::NotCaughtUp, "NotCaughtUp", "0.3.0"),
        RefusalRow::code(16, RefusalCode::Damaged, "Damaged", "0.3.0"),
        RefusalRow::code(17, RefusalCode::Unavailable, "Unavailable", "0.3.0"),
        RefusalRow::free(18, 254, "free: the next codes, lowest first", "0.3.0"),
        RefusalRow::code(255, RefusalCode::Unknown, "Unknown", "0.3.0"),
    ];

    /// The code for a wire byte, if it is one.
    pub fn from_u8(b: u8) -> Option<RefusalCode> {
        use RefusalCode::*;
        Some(match b {
            1 => Overloaded,
            2 => Stopped,
            3 => Unauthorized,
            4 => Forbidden,
            5 => TooLarge,
            6 => BadMessage,
            7 => TooEarly,
            8 => RateLimited,
            9 => NotFound,
            10 => Unsupported,
            11 => ShuttingDown,
            12 => Internal,
            13 => NotLeader,
            14 => PositionLost,
            15 => NotCaughtUp,
            16 => Damaged,
            17 => Unavailable,
            255 => Unknown,
            _ => return None,
        })
    }

    /// The code for a byte read from the wire: the code itself if this
    /// version knows it, [`RefusalCode::Unknown`] if not, and `None` for 0,
    /// which is never a code (D303).
    pub fn from_wire(b: u8) -> Option<RefusalCode> {
        match b {
            0 => None,
            b => Some(RefusalCode::from_u8(b).unwrap_or(RefusalCode::Unknown)),
        }
    }
}

/// One row of [`RefusalCode::REGISTRY`]: one code, or a run of bytes that
/// are not a code of this version.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RefusalRow {
    /// The row's first byte.
    pub byte: u8,
    /// The row's last byte: `byte` itself but for a run of free bytes.
    pub last: u8,
    /// The code, or `None` for bytes that are not a code of this version:
    /// free ones, or a retired code.
    pub code: Option<RefusalCode>,
    /// The code's name, as [`RefusalCode`] names it, or what the bytes are.
    pub name: &'static str,
    /// The version of zero-rs that brought the code, or set the bytes aside.
    pub since: &'static str,
    /// For a retired code, the version that stopped sending it.
    pub retired: Option<&'static str>,
}

impl RefusalRow {
    const fn code(byte: u8, code: RefusalCode, name: &'static str, since: &'static str) -> Self {
        RefusalRow {
            byte,
            last: byte,
            code: Some(code),
            name,
            since,
            retired: None,
        }
    }

    const fn free(byte: u8, last: u8, name: &'static str, since: &'static str) -> Self {
        RefusalRow {
            byte,
            last,
            code: None,
            name,
            since,
            retired: None,
        }
    }
}

/// A refusal with its details.
///
/// Built outside this crate with [`Refusal::new`] and the specialized
/// constructors below, so that a field added later is not a breaking change.
///
/// ```
/// use zero_rs_core::{Refusal, RefusalCode};
///
/// let refusal = Refusal::new(RefusalCode::BadMessage, "invalid");
/// assert_eq!(refusal.code, RefusalCode::BadMessage);
/// ```
///
/// ```compile_fail,E0639
/// use zero_rs_core::{Refusal, RefusalCode};
///
/// let _ = Refusal {
///     code: RefusalCode::BadMessage,
///     retry_after_ms: 0,
///     detail: String::new(),
///     leader: None,
///     incarnation: None,
///     boundary: None,
/// };
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Refusal {
    /// What kind of refusal.
    pub code: RefusalCode,
    /// How long the caller should wait before a retry, in milliseconds. Zero
    /// means no hint.
    pub retry_after_ms: u32,
    /// Text for a person. Never parsed.
    pub detail: String,
    /// For [`RefusalCode::NotLeader`], the replica number of the primary,
    /// when it is known. `None` for every other code.
    pub leader: Option<u16>,
    /// For [`RefusalCode::PositionLost`], the incarnation of the position
    /// refused; for [`RefusalCode::NotCaughtUp`], the server's. `None` for
    /// every other code.
    pub incarnation: Option<u32>,
    /// For [`RefusalCode::PositionLost`], the last position the incarnation
    /// of the position refused kept; for [`RefusalCode::Damaged`], the
    /// position where the damage was met. `None` for every other code.
    pub boundary: Option<Lsn>,
}

impl Refusal {
    /// A refusal with no retry hint.
    pub fn new(code: RefusalCode, detail: impl Into<String>) -> Refusal {
        Refusal {
            code,
            retry_after_ms: 0,
            detail: detail.into(),
            leader: None,
            incarnation: None,
            boundary: None,
        }
    }

    /// A refusal for a full queue, with a retry hint.
    pub fn overloaded(retry_after_ms: u32) -> Refusal {
        Refusal {
            code: RefusalCode::Overloaded,
            retry_after_ms,
            detail: String::new(),
            leader: None,
            incarnation: None,
            boundary: None,
        }
    }

    /// A refusal from a node that cannot serve the request now, with a
    /// retry hint ([`RefusalCode::Unavailable`]).
    pub fn unavailable(retry_after_ms: u32, detail: impl Into<String>) -> Refusal {
        Refusal {
            retry_after_ms,
            ..Refusal::new(RefusalCode::Unavailable, detail)
        }
    }

    /// A refusal from a replica that is not the primary, naming the replica
    /// that is, if it is known.
    pub fn not_leader(leader: Option<u16>, detail: impl Into<String>) -> Refusal {
        Refusal {
            code: RefusalCode::NotLeader,
            retry_after_ms: 0,
            detail: detail.into(),
            leader,
            incarnation: None,
            boundary: None,
        }
    }

    /// The refusal of a position of incarnation `incarnation`, above
    /// `boundary`, the last position that incarnation kept.
    pub fn position_lost(incarnation: u32, boundary: Lsn) -> Refusal {
        Refusal {
            incarnation: Some(incarnation),
            boundary: Some(boundary),
            ..Refusal::new(
                RefusalCode::PositionLost,
                "the position is above the last its incarnation kept",
            )
        }
    }

    /// The refusal of a position of an incarnation the server has not
    /// reached, from a server in incarnation `incarnation`, with a retry
    /// hint.
    pub fn not_caught_up(incarnation: u32, retry_after_ms: u32) -> Refusal {
        Refusal {
            retry_after_ms,
            incarnation: Some(incarnation),
            ..Refusal::new(
                RefusalCode::NotCaughtUp,
                "the position is of an incarnation this server has not reached",
            )
        }
    }

    /// The end of a subscription whose history the log could not read back,
    /// or decode, at `at`, with `detail` saying what was wrong there.
    pub fn damaged(at: Lsn, detail: impl Into<String>) -> Refusal {
        Refusal {
            boundary: Some(at),
            ..Refusal::new(RefusalCode::Damaged, detail)
        }
    }

    /// The refusal of a read after a position the key has not got: one of
    /// another partition than the key's, or one the key's partition has not
    /// reached. Both are refused alike, `BadMessage` with the same text, so
    /// that the refusal names no partition and no position: a client of one
    /// tenant learns nothing from it of where another tenant's keys are
    /// kept or how far a partition it shares with them has gone.
    pub fn no_such_position() -> Refusal {
        Refusal::new(RefusalCode::BadMessage, "the key has no such position")
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.code)?;
        if let Some(leader) = self.leader {
            write!(f, " (the primary is replica {leader})")?;
        }
        match (self.incarnation, self.boundary) {
            (Some(incarnation), Some(boundary)) => {
                write!(f, " (incarnation {incarnation}, which kept to {boundary})")?
            }
            (Some(incarnation), None) => write!(f, " (incarnation {incarnation})")?,
            (None, Some(at)) if self.code == RefusalCode::Damaged => write!(f, " (at {at})")?,
            (None, _) => {}
        }
        if !self.detail.is_empty() {
            write!(f, ": {}", self.detail)?;
        }
        Ok(())
    }
}

impl std::error::Error for Refusal {}

/// A value could not be encoded or decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodecError(pub String);

impl CodecError {
    /// An error with a message.
    pub fn new(msg: impl Into<String>) -> CodecError {
        CodecError(msg.into())
    }

    /// The error for an operation the application did not implement.
    pub fn unsupported() -> CodecError {
        CodecError("not supported by this application".into())
    }
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CodecError {}

/// An error from a log backend.
#[derive(Debug)]
pub enum LogError {
    /// The operating system reported an error. After a failed write or sync
    /// the log refuses all further appends.
    Io(std::io::Error),
    /// A record failed its checksum or framing somewhere other than the tail.
    Corrupt {
        /// The position of the damaged record, as far as it is known.
        lsn: Lsn,
        /// What was wrong.
        detail: String,
    },
    /// An earlier write or sync failed. The log takes no more appends.
    Stopped,
    /// An append is already in flight.
    Busy,
    /// The requested position has been released or was never written.
    OutOfRange(Lsn),
    /// The log's replica stopped being the primary of its replication group
    /// in `view`. Appends not yet committed have an unknown outcome, as
    /// after `Stopped`: the next primary may or may not keep them.
    SteppedDown {
        /// The view the replica learned of, in which it is not the primary.
        view: u64,
        /// The replica number of the primary of that view, if it is known.
        leader: Option<u16>,
    },
}

use crate::ids::Lsn;

impl fmt::Display for LogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LogError::Io(e) => write!(f, "log I/O error: {e}"),
            LogError::Corrupt { lsn, detail } => write!(f, "log corrupt at {lsn}: {detail}"),
            LogError::Stopped => f.write_str("log stopped after an earlier error"),
            LogError::Busy => f.write_str("an append is already in flight"),
            LogError::OutOfRange(lsn) => write!(f, "position {lsn} is not in the log"),
            LogError::SteppedDown { view, leader } => {
                write!(f, "no longer the primary, in view {view}")?;
                match leader {
                    Some(leader) => write!(f, ", whose primary is replica {leader}"),
                    None => Ok(()),
                }
            }
        }
    }
}

impl std::error::Error for LogError {}

impl From<std::io::Error> for LogError {
    fn from(e: std::io::Error) -> LogError {
        LogError::Io(e)
    }
}

/// An error from a snapshot, view or blob store.
#[derive(Debug)]
pub enum StoreError {
    /// The operating system reported an error.
    Io(std::io::Error),
    /// Stored data failed a checksum or could not be parsed.
    Corrupt(String),
    /// The thing asked for is not in the store.
    NotFound,
    /// The call was not valid in the store's current state.
    Invalid(String),
    /// The store has no room for this now, by a limit it was given. Trying
    /// again later may succeed.
    Full(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Io(e) => write!(f, "store I/O error: {e}"),
            StoreError::Corrupt(d) => write!(f, "store corrupt: {d}"),
            StoreError::NotFound => f.write_str("not found"),
            StoreError::Invalid(d) => write!(f, "invalid store call: {d}"),
            StoreError::Full(d) => write!(f, "store full: {d}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> StoreError {
        StoreError::Io(e)
    }
}

/// An error from a sink. The outbox retries the same batch later.
#[derive(Debug)]
pub struct SinkError(pub String);

impl fmt::Display for SinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SinkError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_code_is_read_back_from_its_own_byte() {
        for b in 0..=u8::MAX {
            if let Some(code) = RefusalCode::from_u8(b) {
                assert_eq!(code as u8, b);
                assert_eq!(RefusalCode::from_wire(b), Some(code));
            }
        }
        assert_eq!(RefusalCode::from_u8(13), Some(RefusalCode::NotLeader));
        assert_eq!(RefusalCode::from_u8(255), Some(RefusalCode::Unknown));
        assert_eq!(RefusalCode::from_u8(14), Some(RefusalCode::PositionLost));
        assert_eq!(RefusalCode::from_u8(15), Some(RefusalCode::NotCaughtUp));
        assert_eq!(RefusalCode::from_u8(16), Some(RefusalCode::Damaged));
        assert_eq!(RefusalCode::from_u8(17), Some(RefusalCode::Unavailable));
        assert_eq!(RefusalCode::from_u8(18), None);
        assert_eq!(RefusalCode::from_u8(0), None);
    }

    #[test]
    fn no_two_rows_of_the_refusal_code_registry_share_a_byte_or_a_name() {
        let mut owner: [Option<&str>; 256] = [None; 256];
        for row in RefusalCode::REGISTRY {
            for b in row.byte..=row.last {
                if let Some(other) = owner[b as usize] {
                    panic!("byte {b} is in two rows: {other} and {}", row.name);
                }
                owner[b as usize] = Some(row.name);
            }
        }
        for (i, row) in RefusalCode::REGISTRY.iter().enumerate() {
            for other in &RefusalCode::REGISTRY[..i] {
                assert_ne!(row.name, other.name, "two rows have the same name");
            }
        }
    }

    #[test]
    fn the_refusal_code_registry_covers_each_byte_from_1_to_255_once_in_order() {
        let rows = RefusalCode::REGISTRY;
        assert_eq!(rows[0].byte, 1, "0 is never a code");
        for pair in rows.windows(2) {
            assert_eq!(
                u16::from(pair[1].byte),
                u16::from(pair[0].last) + 1,
                "a hole or an overlap between {} and {}: bytes left out are a row of their own",
                pair[0].name,
                pair[1].name
            );
        }
        assert_eq!(rows[rows.len() - 1].last, 255);
        for row in rows {
            assert!(row.byte <= row.last, "{}", row.name);
            assert!(!row.name.is_empty() && !row.since.is_empty());
            let free = row.code.is_none() && row.retired.is_none();
            // Only a run of free bytes spans more than one byte.
            assert!(free || row.byte == row.last, "{}", row.name);
            // A code in use is not retired.
            assert!(row.code.is_none() || row.retired.is_none(), "{}", row.name);
        }
        let unknown = rows[rows.len() - 1];
        assert_eq!(
            (unknown.byte, unknown.code),
            (255, Some(RefusalCode::Unknown))
        );
    }

    #[test]
    fn the_refusal_code_registry_and_the_codes_read_from_the_wire_agree() {
        let mut row_of: [Option<RefusalRow>; 256] = [None; 256];
        for row in RefusalCode::REGISTRY {
            for b in row.byte..=row.last {
                row_of[b as usize] = Some(*row);
            }
        }
        for b in 0..=u8::MAX {
            let row = row_of[b as usize];
            match RefusalCode::from_u8(b) {
                Some(code) => {
                    let row = row.unwrap_or_else(|| panic!("code {code:?} has no row"));
                    assert_eq!(row.code, Some(code));
                    assert_eq!(code as u8, b);
                    assert_eq!(row.name, format!("{code:?}"));
                }
                // A byte that is no code is free or retired, never a code in
                // the table.
                None => assert_eq!(row.and_then(|row| row.code), None, "byte {b}"),
            }
        }
    }

    #[test]
    fn a_code_this_version_does_not_know_is_read_from_the_wire_as_unknown() {
        for b in 18..255 {
            assert_eq!(RefusalCode::from_wire(b), Some(RefusalCode::Unknown));
        }
        assert_eq!(RefusalCode::from_wire(0), None);
    }

    #[test]
    fn only_a_not_leader_refusal_names_a_leader() {
        let r = Refusal::not_leader(Some(2), "in a view change");
        assert_eq!(r.code, RefusalCode::NotLeader);
        assert_eq!(r.leader, Some(2));
        assert_eq!(
            r.to_string(),
            "NotLeader (the primary is replica 2): in a view change"
        );
        assert_eq!(Refusal::not_leader(None, "").to_string(), "NotLeader");
        assert_eq!(Refusal::new(RefusalCode::Stopped, "x").leader, None);
        assert_eq!(Refusal::overloaded(5).leader, None);
    }

    #[test]
    fn a_damaged_refusal_names_where_the_damage_was_met() {
        let r = Refusal::damaged(
            Lsn(17),
            "log corrupt at 17: batch header fails its checksum",
        );
        assert_eq!(r.code, RefusalCode::Damaged);
        assert_eq!(r.boundary, Some(Lsn(17)));
        assert_eq!((r.leader, r.incarnation, r.retry_after_ms), (None, None, 0));
        assert_eq!(
            r.to_string(),
            "Damaged (at 17): log corrupt at 17: batch header fails its checksum"
        );
    }

    #[test]
    fn only_the_two_refusals_of_a_position_name_an_incarnation() {
        let r = Refusal::position_lost(3, Lsn(41));
        assert_eq!(r.code, RefusalCode::PositionLost);
        assert_eq!((r.incarnation, r.boundary), (Some(3), Some(Lsn(41))));
        assert_eq!((r.leader, r.retry_after_ms), (None, 0));
        assert_eq!(
            r.to_string(),
            "PositionLost (incarnation 3, which kept to 41): the position is above the last its \
             incarnation kept"
        );
        let r = Refusal::not_caught_up(4, 20);
        assert_eq!(r.code, RefusalCode::NotCaughtUp);
        assert_eq!((r.incarnation, r.boundary), (Some(4), None));
        assert_eq!(r.retry_after_ms, 20);
        assert!(r.to_string().starts_with("NotCaughtUp (incarnation 4): "));
        for r in [
            Refusal::new(RefusalCode::Stopped, "x"),
            Refusal::overloaded(5),
            Refusal::not_leader(Some(1), ""),
        ] {
            assert_eq!((r.incarnation, r.boundary), (None, None), "{r}");
        }
    }

    #[test]
    fn a_stepped_down_log_says_which_view_and_primary() {
        let e = LogError::SteppedDown {
            view: 7,
            leader: Some(1),
        };
        assert_eq!(
            e.to_string(),
            "no longer the primary, in view 7, whose primary is replica 1"
        );
        let e = LogError::SteppedDown {
            view: 8,
            leader: None,
        };
        assert_eq!(e.to_string(), "no longer the primary, in view 8");
    }
}
