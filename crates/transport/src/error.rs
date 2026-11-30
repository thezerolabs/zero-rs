//! The error type of the crate.

use std::fmt;

/// Why a transport object could not be built, or a connection not started.
///
/// Failures of a running connection are not reported here. They arrive as a
/// [`ConnEvent::Closed`](zr_gateway::ConnEvent::Closed) event on the
/// connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportError {
    /// A TLS or QUIC configuration cannot be used. The text says why.
    Config(String),
    /// The server name is not a DNS name or an IP address.
    ServerName(String),
    /// The connection table is full.
    Limit,
    /// A connection could not be started. The text says why.
    Connect(String),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::Config(why) => write!(f, "unusable configuration: {why}"),
            TransportError::ServerName(name) => write!(f, "invalid server name: {name:?}"),
            TransportError::Limit => f.write_str("connection table is full"),
            TransportError::Connect(why) => write!(f, "cannot start the connection: {why}"),
        }
    }
}

impl std::error::Error for TransportError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_error_has_a_message() {
        let all = [
            TransportError::Config("no certificate".into()),
            TransportError::ServerName("a b".into()),
            TransportError::Limit,
            TransportError::Connect("endpoint stopping".into()),
        ];
        for err in all {
            let text = err.to_string();
            assert!(!text.is_empty());
            let boxed: Box<dyn std::error::Error> = Box::new(err);
            assert_eq!(boxed.to_string(), text);
        }
    }
}
