//! Errors shared across layers.

use std::fmt;

/// Why a message was refused before it took effect.
///
/// A refusal is different from a rejection. A rejection is the application
/// saying no to a command. A refusal comes from the gateway or the engine and
/// means the application never saw the message.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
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
}

impl RefusalCode {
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
            _ => return None,
        })
    }
}

/// A refusal with its details.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// What kind of refusal.
    pub code: RefusalCode,
    /// How long the caller should wait before a retry, in milliseconds. Zero
    /// means no hint.
    pub retry_after_ms: u32,
    /// Text for a person. Never parsed.
    pub detail: String,
}

impl Refusal {
    /// A refusal with no retry hint.
    pub fn new(code: RefusalCode, detail: impl Into<String>) -> Refusal {
        Refusal {
            code,
            retry_after_ms: 0,
            detail: detail.into(),
        }
    }

    /// A refusal for a full queue, with a retry hint.
    pub fn overloaded(retry_after_ms: u32) -> Refusal {
        Refusal {
            code: RefusalCode::Overloaded,
            retry_after_ms,
            detail: String::new(),
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.code)?;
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
