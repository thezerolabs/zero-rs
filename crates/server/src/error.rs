//! What can go wrong when a server starts.

use std::fmt;
use std::io;

use zr_runtime::RuntimeError;

/// Why a server could not start.
#[derive(Debug)]
pub enum ServerError {
    /// The configuration cannot work.
    Config(String),
    /// A socket or a thread could not be set up.
    Io {
        /// What was being done.
        what: String,
        /// The error.
        error: io::Error,
    },
    /// The certificate or the key could not be used.
    Tls(String),
    /// The runtime would not give out an edge port.
    Runtime(RuntimeError),
}

impl ServerError {
    pub(crate) fn io(what: impl Into<String>, error: io::Error) -> ServerError {
        ServerError::Io {
            what: what.into(),
            error,
        }
    }
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServerError::Config(why) => write!(f, "the server configuration cannot work: {why}"),
            ServerError::Io { what, error } => write!(f, "{what}: {error}"),
            ServerError::Tls(why) => write!(f, "TLS: {why}"),
            ServerError::Runtime(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for ServerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ServerError::Io { error, .. } => Some(error),
            ServerError::Runtime(error) => Some(error),
            _ => None,
        }
    }
}

impl From<RuntimeError> for ServerError {
    fn from(error: RuntimeError) -> ServerError {
        ServerError::Runtime(error)
    }
}
