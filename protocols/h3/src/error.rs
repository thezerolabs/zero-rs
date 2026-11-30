//! Error codes of HTTP/3 (RFC 9114, section 8.1) and QPACK (RFC 9204,
//! section 6).
//!
//! The same number space is used to close a connection, to reset the sending
//! side of a stream and to stop the receiving side of one.

/// Nothing went wrong: a connection or stream is being closed without error.
pub const H3_NO_ERROR: u64 = 0x0100;
/// The peer broke the protocol in a way no more specific code describes.
pub const H3_GENERAL_PROTOCOL_ERROR: u64 = 0x0101;
/// Something failed inside this endpoint.
pub const H3_INTERNAL_ERROR: u64 = 0x0102;
/// The peer opened a stream it may not open.
pub const H3_STREAM_CREATION_ERROR: u64 = 0x0103;
/// A stream the connection cannot live without was closed or reset.
pub const H3_CLOSED_CRITICAL_STREAM: u64 = 0x0104;
/// A frame arrived where it is not allowed.
pub const H3_FRAME_UNEXPECTED: u64 = 0x0105;
/// A frame is laid out wrongly or has the wrong size.
pub const H3_FRAME_ERROR: u64 = 0x0106;
/// The peer is behaving in a way that could generate excessive load.
pub const H3_EXCESSIVE_LOAD: u64 = 0x0107;
/// A stream id or push id was used wrongly.
pub const H3_ID_ERROR: u64 = 0x0108;
/// A SETTINGS frame carries something it must not.
pub const H3_SETTINGS_ERROR: u64 = 0x0109;
/// The control stream did not begin with a SETTINGS frame.
pub const H3_MISSING_SETTINGS: u64 = 0x010a;
/// The server turned a request down before doing anything with it. The
/// client may send it again.
pub const H3_REQUEST_REJECTED: u64 = 0x010b;
/// A request or its response was cancelled.
pub const H3_REQUEST_CANCELLED: u64 = 0x010c;
/// The client's stream ended before it held a whole request.
pub const H3_REQUEST_INCOMPLETE: u64 = 0x010d;
/// A request or response is malformed.
pub const H3_MESSAGE_ERROR: u64 = 0x010e;
/// A connection made for a CONNECT request was reset or closed abnormally.
pub const H3_CONNECT_ERROR: u64 = 0x010f;
/// The request cannot be served over HTTP/3 and should be tried over
/// HTTP/1.1.
pub const H3_VERSION_FALLBACK: u64 = 0x0110;
/// A field section could not be decoded.
pub const QPACK_DECOMPRESSION_FAILED: u64 = 0x0200;
/// An instruction on the QPACK encoder stream could not be accepted.
pub const QPACK_ENCODER_STREAM_ERROR: u64 = 0x0201;
/// An instruction on the QPACK decoder stream could not be accepted.
pub const QPACK_DECODER_STREAM_ERROR: u64 = 0x0202;

/// The name the RFCs give an error code, or an empty string for a code they
/// do not define.
pub fn name(code: u64) -> &'static str {
    match code {
        H3_NO_ERROR => "H3_NO_ERROR",
        H3_GENERAL_PROTOCOL_ERROR => "H3_GENERAL_PROTOCOL_ERROR",
        H3_INTERNAL_ERROR => "H3_INTERNAL_ERROR",
        H3_STREAM_CREATION_ERROR => "H3_STREAM_CREATION_ERROR",
        H3_CLOSED_CRITICAL_STREAM => "H3_CLOSED_CRITICAL_STREAM",
        H3_FRAME_UNEXPECTED => "H3_FRAME_UNEXPECTED",
        H3_FRAME_ERROR => "H3_FRAME_ERROR",
        H3_EXCESSIVE_LOAD => "H3_EXCESSIVE_LOAD",
        H3_ID_ERROR => "H3_ID_ERROR",
        H3_SETTINGS_ERROR => "H3_SETTINGS_ERROR",
        H3_MISSING_SETTINGS => "H3_MISSING_SETTINGS",
        H3_REQUEST_REJECTED => "H3_REQUEST_REJECTED",
        H3_REQUEST_CANCELLED => "H3_REQUEST_CANCELLED",
        H3_REQUEST_INCOMPLETE => "H3_REQUEST_INCOMPLETE",
        H3_MESSAGE_ERROR => "H3_MESSAGE_ERROR",
        H3_CONNECT_ERROR => "H3_CONNECT_ERROR",
        H3_VERSION_FALLBACK => "H3_VERSION_FALLBACK",
        QPACK_DECOMPRESSION_FAILED => "QPACK_DECOMPRESSION_FAILED",
        QPACK_ENCODER_STREAM_ERROR => "QPACK_ENCODER_STREAM_ERROR",
        QPACK_DECODER_STREAM_ERROR => "QPACK_DECODER_STREAM_ERROR",
        _ => "",
    }
}

/// A violation of the protocol that ends the whole connection: the code to
/// close it with and a short reason for the peer's logs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ConnectionError {
    /// The error code.
    pub code: u64,
    /// What went wrong, in a few words.
    pub reason: &'static str,
}

impl ConnectionError {
    /// A connection error with the given code and reason.
    pub const fn new(code: u64, reason: &'static str) -> ConnectionError {
        ConnectionError { code, reason }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_have_the_values_of_the_rfcs() {
        assert_eq!(H3_NO_ERROR, 0x100);
        assert_eq!(H3_VERSION_FALLBACK, 0x110);
        assert_eq!(QPACK_DECODER_STREAM_ERROR, 0x202);
        for code in 0x100..=0x110 {
            assert!(name(code).starts_with("H3_"), "{code:#x}");
        }
        for code in 0x200..=0x202 {
            assert!(name(code).starts_with("QPACK_"), "{code:#x}");
        }
        assert_eq!(name(0), "");
        assert_eq!(name(0x111), "");
    }
}
