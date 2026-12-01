//! MQTT 3.1.1 control packets: encoding, and decoding a byte stream a piece
//! at a time.
//!
//! Both directions are here, so the same code serves the carrier, its tests
//! and a client. [`encode`] turns a [`Packet`] into bytes. A [`Decoder`]
//! turns bytes into packets, however the stream happens to be cut up.
//!
//! The decoder is strict: it refuses whatever the standard does not clearly
//! allow. The first byte of a packet is checked as soon as it arrives, and
//! the remaining length as soon as it is complete, so a packet that cannot
//! be valid is refused before its body is waited for. QoS 2 is not
//! supported: a QoS 2 PUBLISH and the packets of the QoS 2 exchange (PUBREC,
//! PUBREL, PUBCOMP) are errors.
//!
//! Whatever [`encode`] accepts, a decoder with a large enough limit gives
//! back unchanged.

use std::fmt;

use bytes::{Buf, Bytes};

/// The largest value the remaining-length field of a packet can hold.
pub const MAX_REMAINING_LENGTH: usize = 268_435_455;

/// The protocol level that means MQTT 3.1.1.
pub const PROTOCOL_LEVEL: u8 = 4;

/// The SUBACK return code for a subscription that was not made.
pub const SUBACK_FAILURE: u8 = 0x80;

/// The protocol name of MQTT 3.1.1.
const PROTOCOL_NAME: &[u8] = b"MQTT";

/// The protocol name of MQTT 3.1, the version before.
const OLD_PROTOCOL_NAME: &[u8] = b"MQIsdp";

/// The longest string or binary field: its length is sent in two bytes.
const MAX_FIELD: usize = 65_535;

/// A body buffer starts no larger than this and grows as its bytes arrive,
/// so a header that promises a large packet costs nothing until the bytes
/// are really sent.
const INITIAL_BODY: usize = 1024;

pub(crate) const CONNECT: u8 = 1;
const CONNACK: u8 = 2;
const PUBLISH: u8 = 3;
const PUBACK: u8 = 4;
const PUBREC: u8 = 5;
const PUBCOMP: u8 = 7;
const SUBSCRIBE: u8 = 8;
const SUBACK: u8 = 9;
const UNSUBSCRIBE: u8 = 10;
const UNSUBACK: u8 = 11;
const PINGREQ: u8 = 12;
const PINGRESP: u8 = 13;
const DISCONNECT: u8 = 14;

/// One MQTT 3.1.1 control packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Packet {
    /// CONNECT: the first packet a client sends.
    Connect(Connect),
    /// CONNACK: the server's answer to CONNECT.
    Connack(Connack),
    /// PUBLISH: an application message, in either direction.
    Publish(Publish),
    /// PUBACK: a QoS 1 PUBLISH was received.
    Puback {
        /// The packet identifier of the PUBLISH. Never zero.
        packet_id: u16,
    },
    /// SUBSCRIBE: the client asks for subscriptions.
    Subscribe(Subscribe),
    /// SUBACK: the server's answer to SUBSCRIBE.
    Suback(Suback),
    /// UNSUBSCRIBE: the client ends subscriptions.
    Unsubscribe(Unsubscribe),
    /// UNSUBACK: the server's answer to UNSUBSCRIBE.
    Unsuback {
        /// The packet identifier of the UNSUBSCRIBE. Never zero.
        packet_id: u16,
    },
    /// PINGREQ: the client shows it is alive.
    Pingreq,
    /// PINGRESP: the server's answer to PINGREQ.
    Pingresp,
    /// DISCONNECT: the client is leaving cleanly.
    Disconnect,
}

/// The content of a CONNECT packet. The protocol name and level are not
/// here: they are always `MQTT` and 4, and anything else is a decoding
/// error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Connect {
    /// Whether the client asks the server to start without stored session
    /// state.
    pub clean_session: bool,
    /// The longest time, in seconds, the client will stay silent. Zero turns
    /// the keep-alive off.
    pub keep_alive: u16,
    /// The client identifier. UTF-8. May be empty.
    pub client_id: Bytes,
    /// The message the server is asked to publish if the client vanishes.
    pub will: Option<Will>,
    /// The user name. UTF-8.
    pub username: Option<Bytes>,
    /// The password: any bytes. Only allowed together with a user name.
    pub password: Option<Bytes>,
}

/// The will of a CONNECT packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Will {
    /// The topic to publish to. UTF-8, not empty, no wildcards.
    pub topic: Bytes,
    /// The message to publish.
    pub message: Bytes,
    /// The QoS to publish with: 0, 1 or 2.
    pub qos: u8,
    /// Whether the message is to be retained.
    pub retain: bool,
}

/// The content of a CONNACK packet.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Connack {
    /// Whether the server has stored session state for the client. Only
    /// allowed when the connection is accepted.
    pub session_present: bool,
    /// Whether the connection is accepted, and if not, why.
    pub code: ReturnCode,
}

/// The return code of a CONNACK packet.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ReturnCode {
    /// 0: the connection is accepted.
    Accepted = 0,
    /// 1: the server does not speak the protocol level the client asked for.
    UnacceptableProtocolVersion = 1,
    /// 2: the client identifier is not allowed.
    IdentifierRejected = 2,
    /// 3: the service is unavailable.
    ServerUnavailable = 3,
    /// 4: the user name or password is malformed.
    BadUserNameOrPassword = 4,
    /// 5: the client is not authorized to connect.
    NotAuthorized = 5,
}

impl ReturnCode {
    /// The return code for a wire byte, if it is one.
    pub fn from_u8(b: u8) -> Option<ReturnCode> {
        Some(match b {
            0 => ReturnCode::Accepted,
            1 => ReturnCode::UnacceptableProtocolVersion,
            2 => ReturnCode::IdentifierRejected,
            3 => ReturnCode::ServerUnavailable,
            4 => ReturnCode::BadUserNameOrPassword,
            5 => ReturnCode::NotAuthorized,
            _ => return None,
        })
    }
}

/// The content of a PUBLISH packet, at QoS 0 or QoS 1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Publish {
    /// The topic name. UTF-8, not empty, no wildcards.
    pub topic: Bytes,
    /// The packet identifier, which makes this a QoS 1 PUBLISH. `None` is
    /// QoS 0. Never zero.
    pub packet_id: Option<u16>,
    /// Whether the sender marks this as a repeat of an earlier PUBLISH. Only
    /// allowed at QoS 1.
    pub dup: bool,
    /// The retain flag.
    pub retain: bool,
    /// The application message.
    pub payload: Bytes,
}

/// The content of a SUBSCRIBE packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subscribe {
    /// The packet identifier. Never zero.
    pub packet_id: u16,
    /// What is asked for. Never empty.
    pub requests: Vec<SubscribeRequest>,
}

/// One subscription asked for by a SUBSCRIBE packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubscribeRequest {
    /// The topic filter. UTF-8, not empty.
    pub filter: Bytes,
    /// The highest QoS the client wants messages delivered with: 0, 1 or 2.
    pub qos: u8,
}

/// The content of a SUBACK packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Suback {
    /// The packet identifier of the SUBSCRIBE. Never zero.
    pub packet_id: u16,
    /// One return code for each request of the SUBSCRIBE, in order: the QoS
    /// granted (0, 1 or 2) or [`SUBACK_FAILURE`]. Never empty.
    pub codes: Vec<u8>,
}

/// The content of an UNSUBSCRIBE packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unsubscribe {
    /// The packet identifier. Never zero.
    pub packet_id: u16,
    /// The topic filters to stop receiving. Each is UTF-8 and not empty.
    /// Never empty.
    pub filters: Vec<Bytes>,
}

/// Why bytes could not be decoded. Each of these ends the connection.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum DecodeError {
    /// The packet type is 0 or 15, which are reserved.
    UnknownType,
    /// The flags in the first byte are not the ones the packet type
    /// requires.
    BadFlags,
    /// The remaining length takes more than four bytes, or more bytes than
    /// its value needs.
    BadLength,
    /// The packet is longer than the decoder accepts.
    TooLarge,
    /// The body does not fit its packet type: a field runs past the end,
    /// bytes are left over, a reserved bit is set, a packet identifier is
    /// zero, or a required part is missing.
    Malformed,
    /// A string is not UTF-8, or holds the character U+0000.
    BadString,
    /// A topic name is empty or holds a wildcard, or a topic filter is
    /// empty.
    BadTopic,
    /// A CONNECT names a protocol that is not MQTT.
    BadProtocolName,
    /// A CONNECT asks for a protocol version other than 3.1.1. A server
    /// answers it with CONNACK return code 1.
    UnsupportedLevel,
    /// A QoS 2 PUBLISH, or a PUBREC, PUBREL or PUBCOMP. QoS 2 is not
    /// supported.
    QosTwo,
    /// A SUBSCRIBE or an UNSUBSCRIBE names more topic filters than the
    /// decoder was told to accept in one packet
    /// ([`Decoder::with_max_filters`]). The packet was not parsed past the
    /// first filter too many.
    TooManyFilters,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            DecodeError::UnknownType => "reserved packet type",
            DecodeError::BadFlags => "wrong flags for the packet type",
            DecodeError::BadLength => "malformed remaining length",
            DecodeError::TooLarge => "packet too large",
            DecodeError::Malformed => "malformed packet",
            DecodeError::BadString => "string is not valid UTF-8 or holds U+0000",
            DecodeError::BadTopic => "invalid topic name or topic filter",
            DecodeError::BadProtocolName => "protocol name is not MQTT",
            DecodeError::UnsupportedLevel => "unsupported protocol level",
            DecodeError::QosTwo => "QoS 2 is not supported",
            DecodeError::TooManyFilters => "too many topic filters in one packet",
        })
    }
}

impl std::error::Error for DecodeError {}

/// Why a packet could not be encoded.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum EncodeError {
    /// A string or binary field is longer than 65,535 bytes.
    FieldTooLong,
    /// The packet would be longer than [`MAX_REMAINING_LENGTH`] allows.
    PacketTooLarge,
    /// The packet holds something no MQTT 3.1.1 packet may carry. The text
    /// says what.
    Invalid(&'static str),
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EncodeError::FieldTooLong => f.write_str("field longer than 65,535 bytes"),
            EncodeError::PacketTooLarge => f.write_str("packet too large"),
            EncodeError::Invalid(what) => write!(f, "invalid packet: {what}"),
        }
    }
}

impl std::error::Error for EncodeError {}

/// Where a decoder is within a packet.
enum State {
    /// Waiting for the first byte of a packet.
    Start,
    /// Reading the remaining length.
    Length {
        first: u8,
        /// The value so far.
        value: usize,
        /// How many length bytes have been read.
        count: u8,
    },
    /// Reading the body.
    Body {
        first: u8,
        /// The length of the whole body.
        need: usize,
        body: Vec<u8>,
    },
    /// A packet could not be decoded. Nothing more will be.
    Failed(DecodeError),
}

/// Turns a stream of bytes into packets.
///
/// Feed it the bytes in whatever pieces they arrive. It holds at most one
/// unfinished packet, which is never longer than the limit it was built
/// with. After an error it stays failed: every later call returns the same
/// error.
pub struct Decoder {
    max_packet: usize,
    max_filters: usize,
    state: State,
}

impl Decoder {
    /// A decoder that accepts packets of up to `max_packet` bytes, counting
    /// the fixed header, with as many topic filters as fit in one.
    pub fn new(max_packet: usize) -> Decoder {
        Decoder {
            max_packet,
            max_filters: usize::MAX,
            state: State::Start,
        }
    }

    /// The same decoder, accepting no more than `max_filters` topic filters
    /// in one SUBSCRIBE or UNSUBSCRIBE.
    ///
    /// A packet that names more fails with
    /// [`DecodeError::TooManyFilters`] where the first filter too many
    /// begins: that filter and what follows it are not parsed, and nothing
    /// is built for them. A packet's filters are built as a list, so
    /// without this a packet of the largest size makes a list of as many
    /// entries as fit in it, whatever is done with them afterwards.
    pub fn with_max_filters(mut self, max_filters: usize) -> Decoder {
        self.max_filters = max_filters;
        self
    }

    /// Whether the decoder is between packets: it holds no part of one.
    pub fn is_idle(&self) -> bool {
        matches!(self.state, State::Start)
    }

    /// The bytes of the body of a packet that has not all arrived.
    pub fn held(&self) -> usize {
        match &self.state {
            State::Body { body, .. } => body.len(),
            _ => 0,
        }
    }

    /// Takes bytes from the front of `input` until they complete a packet or
    /// run out.
    ///
    /// Returns how many bytes were used and the packet they completed, if
    /// any. When a packet is returned, the rest of `input` has not been
    /// looked at: call again with it. When no packet is returned, all of
    /// `input` was used.
    pub fn decode(&mut self, input: &[u8]) -> Result<(usize, Option<Packet>), DecodeError> {
        let mut used = 0;
        loop {
            match std::mem::replace(&mut self.state, State::Start) {
                State::Failed(e) => return self.fail(e),
                State::Start => {
                    let Some(&first) = input.get(used) else {
                        return Ok((used, None));
                    };
                    used += 1;
                    if let Err(e) = check_first(first) {
                        return self.fail(e);
                    }
                    self.state = State::Length {
                        first,
                        value: 0,
                        count: 0,
                    };
                }
                State::Length {
                    first,
                    mut value,
                    mut count,
                } => {
                    let Some(&b) = input.get(used) else {
                        self.state = State::Length {
                            first,
                            value,
                            count,
                        };
                        return Ok((used, None));
                    };
                    used += 1;
                    value |= usize::from(b & 0x7f) << (7 * u32::from(count));
                    count += 1;
                    if b & 0x80 != 0 {
                        if count == 4 {
                            return self.fail(DecodeError::BadLength);
                        }
                        self.state = State::Length {
                            first,
                            value,
                            count,
                        };
                        continue;
                    }
                    // A last byte of zero after others encodes a value that
                    // fewer bytes would have held.
                    if count > 1 && b == 0 {
                        return self.fail(DecodeError::BadLength);
                    }
                    let header = 1 + usize::from(count);
                    if header + value > self.max_packet {
                        return self.fail(DecodeError::TooLarge);
                    }
                    if let Err(e) = check_length(first, value) {
                        return self.fail(e);
                    }
                    if value == 0 {
                        return self.finish(first, Bytes::new(), used);
                    }
                    let body = Vec::with_capacity(value.min(INITIAL_BODY));
                    self.state = State::Body {
                        first,
                        need: value,
                        body,
                    };
                }
                State::Body {
                    first,
                    need,
                    mut body,
                } => {
                    let take = (need - body.len()).min(input.len() - used);
                    if body.capacity() - body.len() < take {
                        // Double, but never past the packet's own length.
                        let target = (body.capacity() * 2).min(need).max(body.len() + take);
                        body.reserve_exact(target - body.len());
                    }
                    body.extend_from_slice(&input[used..used + take]);
                    used += take;
                    if body.len() < need {
                        self.state = State::Body { first, need, body };
                        return Ok((used, None));
                    }
                    return self.finish(first, Bytes::from(body), used);
                }
            }
        }
    }

    /// Parses a complete body and reports the packet.
    fn finish(
        &mut self,
        first: u8,
        body: Bytes,
        used: usize,
    ) -> Result<(usize, Option<Packet>), DecodeError> {
        match parse(first, body, self.max_filters) {
            Ok(packet) => Ok((used, Some(packet))),
            Err(e) => self.fail(e),
        }
    }

    /// Enters the failed state.
    fn fail(&mut self, e: DecodeError) -> Result<(usize, Option<Packet>), DecodeError> {
        self.state = State::Failed(e);
        Err(e)
    }
}

/// Checks the type and flags of a packet's first byte.
fn check_first(first: u8) -> Result<(), DecodeError> {
    let flags = first & 0x0f;
    match first >> 4 {
        PUBLISH => match (flags >> 1) & 3 {
            // The duplicate flag means nothing without a packet identifier.
            0 if flags & 0x08 != 0 => Err(DecodeError::BadFlags),
            0 | 1 => Ok(()),
            2 => Err(DecodeError::QosTwo),
            _ => Err(DecodeError::BadFlags),
        },
        SUBSCRIBE | UNSUBSCRIBE if flags == 0x02 => Ok(()),
        CONNECT | CONNACK | PUBACK | SUBACK | UNSUBACK | PINGREQ | PINGRESP | DISCONNECT
            if flags == 0 =>
        {
            Ok(())
        }
        PUBREC..=PUBCOMP => Err(DecodeError::QosTwo),
        0 | 15 => Err(DecodeError::UnknownType),
        _ => Err(DecodeError::BadFlags),
    }
}

/// Checks a remaining length against what the packet type can have.
fn check_length(first: u8, length: usize) -> Result<(), DecodeError> {
    let fits = match first >> 4 {
        // Protocol name, level, flags, keep-alive and an empty identifier.
        CONNECT => length >= 12,
        CONNACK | PUBACK | UNSUBACK => length == 2,
        // A topic of one character, and a packet identifier at QoS 1.
        PUBLISH => length >= if first & 0x06 == 0 { 3 } else { 5 },
        // A packet identifier and one filter of one character, with its QoS.
        SUBSCRIBE => length >= 6,
        SUBACK => length >= 3,
        UNSUBSCRIBE => length >= 5,
        _ => length == 0,
    };
    if fits {
        Ok(())
    } else {
        Err(DecodeError::Malformed)
    }
}

/// Reads the fields of a packet body.
struct Reader {
    buf: Bytes,
}

impl Reader {
    fn u8(&mut self) -> Result<u8, DecodeError> {
        if self.buf.is_empty() {
            return Err(DecodeError::Malformed);
        }
        Ok(self.buf.get_u8())
    }

    fn u16(&mut self) -> Result<u16, DecodeError> {
        if self.buf.len() < 2 {
            return Err(DecodeError::Malformed);
        }
        Ok(self.buf.get_u16())
    }

    /// A packet identifier, which is never zero.
    fn packet_id(&mut self) -> Result<u16, DecodeError> {
        match self.u16()? {
            0 => Err(DecodeError::Malformed),
            id => Ok(id),
        }
    }

    /// A field with a two-byte length before it.
    fn binary(&mut self) -> Result<Bytes, DecodeError> {
        let len = usize::from(self.u16()?);
        if self.buf.len() < len {
            return Err(DecodeError::Malformed);
        }
        Ok(self.buf.split_to(len))
    }

    /// A UTF-8 string.
    fn string(&mut self) -> Result<Bytes, DecodeError> {
        let s = self.binary()?;
        if is_string(&s) {
            Ok(s)
        } else {
            Err(DecodeError::BadString)
        }
    }

    /// A topic name: a string that is not empty and has no wildcards.
    fn topic_name(&mut self) -> Result<Bytes, DecodeError> {
        let s = self.string()?;
        if is_topic_name(&s) {
            Ok(s)
        } else {
            Err(DecodeError::BadTopic)
        }
    }

    /// A topic filter: a string that is not empty.
    fn topic_filter(&mut self) -> Result<Bytes, DecodeError> {
        let s = self.string()?;
        if s.is_empty() {
            Err(DecodeError::BadTopic)
        } else {
            Ok(s)
        }
    }
}

/// Whether `s` may be sent as an MQTT string: UTF-8 without U+0000.
fn is_string(s: &[u8]) -> bool {
    !s.contains(&0) && std::str::from_utf8(s).is_ok()
}

/// Whether a string may be used as a topic name.
fn is_topic_name(s: &[u8]) -> bool {
    !s.is_empty() && !s.iter().any(|&b| b == b'+' || b == b'#')
}

/// Parses the body of the packet whose first byte is `first`. A SUBSCRIBE
/// or an UNSUBSCRIBE is parsed up to `max_filters` topic filters and no
/// further.
fn parse(first: u8, body: Bytes, max_filters: usize) -> Result<Packet, DecodeError> {
    let mut r = Reader { buf: body };
    let packet = match first >> 4 {
        CONNECT => Packet::Connect(parse_connect(&mut r)?),
        CONNACK => {
            let flags = r.u8()?;
            let code = ReturnCode::from_u8(r.u8()?).ok_or(DecodeError::Malformed)?;
            let session_present = flags == 1;
            if flags > 1 || (session_present && code != ReturnCode::Accepted) {
                return Err(DecodeError::Malformed);
            }
            Packet::Connack(Connack {
                session_present,
                code,
            })
        }
        PUBLISH => {
            let topic = r.topic_name()?;
            let packet_id = if first & 0x06 == 0 {
                None
            } else {
                Some(r.packet_id()?)
            };
            let payload = std::mem::take(&mut r.buf);
            Packet::Publish(Publish {
                topic,
                packet_id,
                dup: first & 0x08 != 0,
                retain: first & 0x01 != 0,
                payload,
            })
        }
        PUBACK => Packet::Puback {
            packet_id: r.packet_id()?,
        },
        SUBSCRIBE => {
            let packet_id = r.packet_id()?;
            let mut requests = Vec::new();
            while !r.buf.is_empty() {
                // Looked at before the filter is: one too many is not
                // parsed, and nothing more is built (DX11609).
                if requests.len() >= max_filters {
                    return Err(DecodeError::TooManyFilters);
                }
                let filter = r.topic_filter()?;
                let qos = r.u8()?;
                if qos > 2 {
                    return Err(DecodeError::Malformed);
                }
                requests.push(SubscribeRequest { filter, qos });
            }
            Packet::Subscribe(Subscribe {
                packet_id,
                requests,
            })
        }
        SUBACK => {
            let packet_id = r.packet_id()?;
            let codes = std::mem::take(&mut r.buf).to_vec();
            if !codes.iter().all(|&c| is_suback_code(c)) {
                return Err(DecodeError::Malformed);
            }
            Packet::Suback(Suback { packet_id, codes })
        }
        UNSUBSCRIBE => {
            let packet_id = r.packet_id()?;
            let mut filters = Vec::new();
            while !r.buf.is_empty() {
                if filters.len() >= max_filters {
                    return Err(DecodeError::TooManyFilters);
                }
                filters.push(r.topic_filter()?);
            }
            Packet::Unsubscribe(Unsubscribe { packet_id, filters })
        }
        UNSUBACK => Packet::Unsuback {
            packet_id: r.packet_id()?,
        },
        PINGREQ => Packet::Pingreq,
        PINGRESP => Packet::Pingresp,
        DISCONNECT => Packet::Disconnect,
        _ => return Err(DecodeError::UnknownType),
    };
    if r.buf.is_empty() {
        Ok(packet)
    } else {
        Err(DecodeError::Malformed)
    }
}

/// Whether `code` is a SUBACK return code.
fn is_suback_code(code: u8) -> bool {
    code <= 2 || code == SUBACK_FAILURE
}

/// Parses the body of a CONNECT packet.
fn parse_connect(r: &mut Reader) -> Result<Connect, DecodeError> {
    let name = r.binary()?;
    if &name[..] == OLD_PROTOCOL_NAME {
        return Err(DecodeError::UnsupportedLevel);
    }
    if &name[..] != PROTOCOL_NAME {
        return Err(DecodeError::BadProtocolName);
    }
    if r.u8()? != PROTOCOL_LEVEL {
        return Err(DecodeError::UnsupportedLevel);
    }
    let flags = r.u8()?;
    let has_will = flags & 0x04 != 0;
    let will_qos = (flags >> 3) & 3;
    let will_retain = flags & 0x20 != 0;
    let has_password = flags & 0x40 != 0;
    let has_username = flags & 0x80 != 0;
    let reserved = flags & 0x01 != 0;
    let will_without_flag = !has_will && (will_qos != 0 || will_retain);
    if reserved || will_without_flag || will_qos == 3 || (has_password && !has_username) {
        return Err(DecodeError::Malformed);
    }
    let keep_alive = r.u16()?;
    let client_id = r.string()?;
    let will = if has_will {
        let topic = r.topic_name()?;
        let message = r.binary()?;
        Some(Will {
            topic,
            message,
            qos: will_qos,
            retain: will_retain,
        })
    } else {
        None
    };
    let username = if has_username {
        Some(r.string()?)
    } else {
        None
    };
    let password = if has_password {
        Some(r.binary()?)
    } else {
        None
    };
    Ok(Connect {
        clean_session: flags & 0x02 != 0,
        keep_alive,
        client_id,
        will,
        username,
        password,
    })
}

/// Appends the bytes of `packet` to `out`.
///
/// A packet the decoder would refuse is not encoded. On an error `out` is
/// left as it was.
pub fn encode(packet: &Packet, out: &mut Vec<u8>) -> Result<(), EncodeError> {
    match packet {
        Packet::Connect(connect) => encode_connect(connect, out),
        Packet::Connack(connack) => {
            if connack.session_present && connack.code != ReturnCode::Accepted {
                return Err(EncodeError::Invalid("session present with a refusal"));
            }
            let flags = u8::from(connack.session_present);
            out.extend_from_slice(&[CONNACK << 4, 2, flags, connack.code as u8]);
            Ok(())
        }
        Packet::Publish(publish) => {
            encode_publish_head(
                &publish.topic,
                publish.packet_id,
                publish.dup,
                publish.retain,
                publish.payload.len(),
                out,
            )?;
            out.extend_from_slice(&publish.payload);
            Ok(())
        }
        Packet::Puback { packet_id } => encode_ack(PUBACK, *packet_id, out),
        Packet::Subscribe(subscribe) => {
            check_packet_id(subscribe.packet_id)?;
            if subscribe.requests.is_empty() {
                return Err(EncodeError::Invalid("no topic filters"));
            }
            let mut length = 2;
            for request in &subscribe.requests {
                check_topic_filter(&request.filter)?;
                if request.qos > 2 {
                    return Err(EncodeError::Invalid("QoS above 2"));
                }
                length += 3 + request.filter.len();
            }
            put_head((SUBSCRIBE << 4) | 0x02, length, out)?;
            out.extend_from_slice(&subscribe.packet_id.to_be_bytes());
            for request in &subscribe.requests {
                put_field(&request.filter, out);
                out.push(request.qos);
            }
            Ok(())
        }
        Packet::Suback(suback) => {
            check_packet_id(suback.packet_id)?;
            if suback.codes.is_empty() {
                return Err(EncodeError::Invalid("no return codes"));
            }
            if !suback.codes.iter().all(|&c| is_suback_code(c)) {
                return Err(EncodeError::Invalid("unknown SUBACK return code"));
            }
            put_head(SUBACK << 4, 2 + suback.codes.len(), out)?;
            out.extend_from_slice(&suback.packet_id.to_be_bytes());
            out.extend_from_slice(&suback.codes);
            Ok(())
        }
        Packet::Unsubscribe(unsubscribe) => {
            check_packet_id(unsubscribe.packet_id)?;
            if unsubscribe.filters.is_empty() {
                return Err(EncodeError::Invalid("no topic filters"));
            }
            let mut length = 2;
            for filter in &unsubscribe.filters {
                check_topic_filter(filter)?;
                length += 2 + filter.len();
            }
            put_head((UNSUBSCRIBE << 4) | 0x02, length, out)?;
            out.extend_from_slice(&unsubscribe.packet_id.to_be_bytes());
            for filter in &unsubscribe.filters {
                put_field(filter, out);
            }
            Ok(())
        }
        Packet::Unsuback { packet_id } => encode_ack(UNSUBACK, *packet_id, out),
        Packet::Pingreq => {
            out.extend_from_slice(&[PINGREQ << 4, 0]);
            Ok(())
        }
        Packet::Pingresp => {
            out.extend_from_slice(&[PINGRESP << 4, 0]);
            Ok(())
        }
        Packet::Disconnect => {
            out.extend_from_slice(&[DISCONNECT << 4, 0]);
            Ok(())
        }
    }
}

/// Appends everything of a PUBLISH packet except its payload, for a payload
/// of `payload_len` bytes that the caller sends straight after.
///
/// This is how a large message is sent without first copying it behind its
/// header. A packet identifier makes the PUBLISH QoS 1; `None` is QoS 0.
pub fn encode_publish_head(
    topic: &[u8],
    packet_id: Option<u16>,
    dup: bool,
    retain: bool,
    payload_len: usize,
    out: &mut Vec<u8>,
) -> Result<(), EncodeError> {
    check_string(topic)?;
    if !is_topic_name(topic) {
        return Err(EncodeError::Invalid(
            "topic name is empty or holds a wildcard",
        ));
    }
    if let Some(id) = packet_id {
        check_packet_id(id)?;
    } else if dup {
        return Err(EncodeError::Invalid("duplicate flag at QoS 0"));
    }
    let head = 2 + topic.len() + if packet_id.is_some() { 2 } else { 0 };
    let length = head
        .checked_add(payload_len)
        .ok_or(EncodeError::PacketTooLarge)?;
    let mut first = (PUBLISH << 4) | u8::from(retain);
    if packet_id.is_some() {
        first |= 0x02;
    }
    if dup {
        first |= 0x08;
    }
    put_head(first, length, out)?;
    put_field(topic, out);
    if let Some(id) = packet_id {
        out.extend_from_slice(&id.to_be_bytes());
    }
    Ok(())
}

/// Appends a remaining length to `out`, in as few bytes as it needs.
pub fn put_remaining_length(length: usize, out: &mut Vec<u8>) -> Result<(), EncodeError> {
    if length > MAX_REMAINING_LENGTH {
        return Err(EncodeError::PacketTooLarge);
    }
    let mut rest = length;
    loop {
        let low = (rest & 0x7f) as u8;
        rest >>= 7;
        if rest == 0 {
            out.push(low);
            return Ok(());
        }
        out.push(low | 0x80);
    }
}

/// Appends a fixed header.
fn put_head(first: u8, length: usize, out: &mut Vec<u8>) -> Result<(), EncodeError> {
    if length > MAX_REMAINING_LENGTH {
        return Err(EncodeError::PacketTooLarge);
    }
    out.push(first);
    put_remaining_length(length, out)
}

/// Appends a field with its two-byte length. The caller has checked that
/// the length fits.
fn put_field(field: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&(field.len() as u16).to_be_bytes());
    out.extend_from_slice(field);
}

/// Appends a packet that is only a packet identifier.
fn encode_ack(kind: u8, packet_id: u16, out: &mut Vec<u8>) -> Result<(), EncodeError> {
    check_packet_id(packet_id)?;
    let id = packet_id.to_be_bytes();
    out.extend_from_slice(&[kind << 4, 2, id[0], id[1]]);
    Ok(())
}

/// Appends a CONNECT packet.
fn encode_connect(connect: &Connect, out: &mut Vec<u8>) -> Result<(), EncodeError> {
    check_string(&connect.client_id)?;
    let mut flags = 0u8;
    let mut length = 2 + PROTOCOL_NAME.len() + 4 + 2 + connect.client_id.len();
    if connect.clean_session {
        flags |= 0x02;
    }
    if let Some(will) = &connect.will {
        check_string(&will.topic)?;
        check_binary(&will.message)?;
        if !is_topic_name(&will.topic) {
            return Err(EncodeError::Invalid(
                "will topic is empty or holds a wildcard",
            ));
        }
        if will.qos > 2 {
            return Err(EncodeError::Invalid("QoS above 2"));
        }
        flags |= 0x04 | (will.qos << 3) | (u8::from(will.retain) << 5);
        length += 4 + will.topic.len() + will.message.len();
    }
    if let Some(username) = &connect.username {
        check_string(username)?;
        flags |= 0x80;
        length += 2 + username.len();
    }
    if let Some(password) = &connect.password {
        check_binary(password)?;
        if connect.username.is_none() {
            return Err(EncodeError::Invalid("password without a user name"));
        }
        flags |= 0x40;
        length += 2 + password.len();
    }
    put_head(CONNECT << 4, length, out)?;
    put_field(PROTOCOL_NAME, out);
    out.extend_from_slice(&[PROTOCOL_LEVEL, flags]);
    out.extend_from_slice(&connect.keep_alive.to_be_bytes());
    put_field(&connect.client_id, out);
    if let Some(will) = &connect.will {
        put_field(&will.topic, out);
        put_field(&will.message, out);
    }
    if let Some(username) = &connect.username {
        put_field(username, out);
    }
    if let Some(password) = &connect.password {
        put_field(password, out);
    }
    Ok(())
}

fn check_packet_id(packet_id: u16) -> Result<(), EncodeError> {
    if packet_id == 0 {
        return Err(EncodeError::Invalid("packet identifier is zero"));
    }
    Ok(())
}

fn check_binary(field: &[u8]) -> Result<(), EncodeError> {
    if field.len() > MAX_FIELD {
        return Err(EncodeError::FieldTooLong);
    }
    Ok(())
}

fn check_string(s: &[u8]) -> Result<(), EncodeError> {
    check_binary(s)?;
    if !is_string(s) {
        return Err(EncodeError::Invalid("string is not UTF-8 or holds U+0000"));
    }
    Ok(())
}

fn check_topic_filter(filter: &[u8]) -> Result<(), EncodeError> {
    check_string(filter)?;
    if filter.is_empty() {
        return Err(EncodeError::Invalid("topic filter is empty"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(s: &str) -> Bytes {
        Bytes::copy_from_slice(s.as_bytes())
    }

    fn encoded(packet: &Packet) -> Vec<u8> {
        let mut out = Vec::new();
        encode(packet, &mut out).expect("valid packet");
        out
    }

    /// Decodes everything in `input` with a decoder that takes `max` bytes
    /// per packet.
    fn decode_all(input: &[u8], max: usize) -> Result<Vec<Packet>, DecodeError> {
        let mut decoder = Decoder::new(max);
        let mut packets = Vec::new();
        let mut used = 0;
        while used < input.len() {
            let (n, packet) = decoder.decode(&input[used..])?;
            used += n;
            packets.extend(packet);
        }
        assert!(decoder.is_idle(), "input ends inside a packet");
        Ok(packets)
    }

    /// The error a decoder reports for `input`, which must not hold a
    /// complete valid packet.
    fn error_of(input: &[u8]) -> DecodeError {
        let mut decoder = Decoder::new(1 << 20);
        match decoder.decode(input) {
            Err(e) => e,
            other => panic!("no error for {input:02x?}: {other:?}"),
        }
    }

    /// A packet with the given first byte and body, built by hand.
    fn raw(first: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![first];
        put_remaining_length(body.len(), &mut out).unwrap();
        out.extend_from_slice(body);
        out
    }

    fn connect() -> Connect {
        Connect {
            clean_session: true,
            keep_alive: 30,
            client_id: bytes("client-1"),
            will: None,
            username: None,
            password: None,
        }
    }

    /// At least one packet of every type, and every optional part.
    fn samples() -> Vec<Packet> {
        vec![
            Packet::Connect(connect()),
            Packet::Connect(Connect {
                clean_session: false,
                keep_alive: 0,
                client_id: Bytes::new(),
                will: Some(Will {
                    topic: bytes("last/words"),
                    message: Bytes::from_static(b"\x00\xffgone"),
                    qos: 2,
                    retain: true,
                }),
                username: Some(bytes("us\u{e9}r")),
                password: Some(Bytes::from_static(b"\x00secret\xff")),
            }),
            Packet::Connect(Connect {
                username: Some(Bytes::new()),
                ..connect()
            }),
            Packet::Connack(Connack {
                session_present: false,
                code: ReturnCode::Accepted,
            }),
            Packet::Connack(Connack {
                session_present: true,
                code: ReturnCode::Accepted,
            }),
            Packet::Connack(Connack {
                session_present: false,
                code: ReturnCode::NotAuthorized,
            }),
            Packet::Publish(Publish {
                topic: bytes("c/transfer/acct-1"),
                packet_id: None,
                dup: false,
                retain: false,
                payload: bytes("{\"amount\":5}"),
            }),
            Packet::Publish(Publish {
                topic: bytes("s/typing/room"),
                packet_id: Some(0xfffe),
                dup: true,
                retain: true,
                payload: Bytes::new(),
            }),
            Packet::Publish(Publish {
                topic: bytes("t"),
                packet_id: Some(1),
                dup: false,
                retain: false,
                payload: Bytes::from(vec![0xa5; 300]),
            }),
            Packet::Puback { packet_id: 7 },
            Packet::Subscribe(Subscribe {
                packet_id: 9,
                requests: vec![
                    SubscribeRequest {
                        filter: bytes("t/room"),
                        qos: 0,
                    },
                    SubscribeRequest {
                        filter: bytes("sport/+/score/#"),
                        qos: 1,
                    },
                    SubscribeRequest {
                        filter: bytes("#"),
                        qos: 2,
                    },
                ],
            }),
            Packet::Suback(Suback {
                packet_id: 9,
                codes: vec![0, 1, 2, SUBACK_FAILURE],
            }),
            Packet::Unsubscribe(Unsubscribe {
                packet_id: 10,
                filters: vec![bytes("t/room"), bytes("a/+")],
            }),
            Packet::Unsuback { packet_id: 10 },
            Packet::Pingreq,
            Packet::Pingresp,
            Packet::Disconnect,
        ]
    }

    /// A small deterministic generator.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    #[test]
    fn every_packet_type_round_trips() {
        for packet in samples() {
            let wire = encoded(&packet);
            assert_eq!(decode_all(&wire, 1 << 20).unwrap(), vec![packet.clone()]);
            // A decoder that takes exactly this size takes it too.
            assert_eq!(decode_all(&wire, wire.len()).unwrap(), vec![packet]);
        }
    }

    #[test]
    fn known_encodings() {
        assert_eq!(encoded(&Packet::Pingreq), [0xc0, 0x00]);
        assert_eq!(encoded(&Packet::Pingresp), [0xd0, 0x00]);
        assert_eq!(encoded(&Packet::Disconnect), [0xe0, 0x00]);
        assert_eq!(
            encoded(&Packet::Puback { packet_id: 0x1234 }),
            [0x40, 0x02, 0x12, 0x34]
        );
        assert_eq!(
            encoded(&Packet::Unsuback { packet_id: 2 }),
            [0xb0, 0x02, 0x00, 0x02]
        );
        let refused = Connack {
            session_present: false,
            code: ReturnCode::NotAuthorized,
        };
        assert_eq!(encoded(&Packet::Connack(refused)), [0x20, 0x02, 0x00, 0x05]);
        let connect = Packet::Connect(Connect {
            client_id: bytes("a"),
            keep_alive: 60,
            ..connect()
        });
        assert_eq!(
            encoded(&connect),
            [
                0x10, 0x0d, 0x00, 0x04, b'M', b'Q', b'T', b'T', 0x04, 0x02, 0x00, 0x3c, 0x00, 0x01,
                b'a'
            ]
        );
        let publish = Packet::Publish(Publish {
            topic: bytes("a/b"),
            packet_id: Some(10),
            dup: true,
            retain: true,
            payload: bytes("hi"),
        });
        assert_eq!(
            encoded(&publish),
            [
                0x3b, 0x09, 0x00, 0x03, b'a', b'/', b'b', 0x00, 0x0a, b'h', b'i'
            ]
        );
        let subscribe = Packet::Subscribe(Subscribe {
            packet_id: 1,
            requests: vec![SubscribeRequest {
                filter: bytes("t/k"),
                qos: 1,
            }],
        });
        assert_eq!(
            encoded(&subscribe),
            [0x82, 0x08, 0x00, 0x01, 0x00, 0x03, b't', b'/', b'k', 0x01]
        );
        let suback = Packet::Suback(Suback {
            packet_id: 1,
            codes: vec![1, 0x80],
        });
        assert_eq!(encoded(&suback), [0x90, 0x04, 0x00, 0x01, 0x01, 0x80]);
        let unsubscribe = Packet::Unsubscribe(Unsubscribe {
            packet_id: 3,
            filters: vec![bytes("t/k")],
        });
        assert_eq!(
            encoded(&unsubscribe),
            [0xa2, 0x07, 0x00, 0x03, 0x00, 0x03, b't', b'/', b'k']
        );
    }

    #[test]
    fn packets_decode_however_the_stream_is_cut() {
        let packets = samples();
        let mut wire = Vec::new();
        for packet in &packets {
            encode(packet, &mut wire).unwrap();
        }
        // One byte at a time.
        let mut decoder = Decoder::new(1 << 20);
        let mut seen = Vec::new();
        for byte in &wire {
            let (used, packet) = decoder.decode(std::slice::from_ref(byte)).unwrap();
            assert_eq!(used, 1);
            seen.extend(packet);
        }
        assert_eq!(seen, packets);
        assert!(decoder.is_idle());
        // Cut in two at every place.
        for cut in 0..=wire.len() {
            let mut decoder = Decoder::new(1 << 20);
            let mut seen = Vec::new();
            for piece in [&wire[..cut], &wire[cut..]] {
                let mut used = 0;
                while used < piece.len() {
                    let (n, packet) = decoder.decode(&piece[used..]).unwrap();
                    used += n;
                    seen.extend(packet);
                }
            }
            assert_eq!(seen, packets, "cut at {cut}");
        }
    }

    #[test]
    fn every_truncation_asks_for_more() {
        for packet in samples() {
            let wire = encoded(&packet);
            for len in 0..wire.len() {
                let mut decoder = Decoder::new(1 << 20);
                assert_eq!(
                    decoder.decode(&wire[..len]),
                    Ok((len, None)),
                    "{packet:?} cut to {len}"
                );
                assert_eq!(decoder.is_idle(), len == 0);
            }
        }
    }

    #[test]
    fn remaining_length_encodings() {
        let cases: [(usize, &[u8]); 9] = [
            (0, &[0x00]),
            (127, &[0x7f]),
            (128, &[0x80, 0x01]),
            (16_383, &[0xff, 0x7f]),
            (16_384, &[0x80, 0x80, 0x01]),
            (2_097_151, &[0xff, 0xff, 0x7f]),
            (2_097_152, &[0x80, 0x80, 0x80, 0x01]),
            (268_435_455, &[0xff, 0xff, 0xff, 0x7f]),
            (321, &[0xc1, 0x02]),
        ];
        for (length, expected) in cases {
            let mut out = Vec::new();
            put_remaining_length(length, &mut out).unwrap();
            assert_eq!(out, expected, "{length}");
        }
        let mut out = vec![1, 2, 3];
        assert_eq!(
            put_remaining_length(MAX_REMAINING_LENGTH + 1, &mut out),
            Err(EncodeError::PacketTooLarge)
        );
        assert_eq!(out, [1, 2, 3]);
    }

    #[test]
    fn remaining_length_boundaries_round_trip() {
        for length in [127usize, 128, 16_383, 16_384, 2_097_151, 2_097_152] {
            // A topic of one character takes three bytes; the payload is the
            // rest.
            let payload = Bytes::from(vec![0x5a; length - 3]);
            let packet = Packet::Publish(Publish {
                topic: bytes("a"),
                packet_id: None,
                dup: false,
                retain: false,
                payload,
            });
            let wire = encoded(&packet);
            let mut header = vec![0x30];
            put_remaining_length(length, &mut header).unwrap();
            assert!(wire.starts_with(&header), "{length}");
            assert_eq!(wire.len(), header.len() + length);
            assert_eq!(decode_all(&wire, wire.len()).unwrap(), vec![packet.clone()]);
            assert_eq!(
                Decoder::new(wire.len() - 1).decode(&wire),
                Err(DecodeError::TooLarge),
                "{length}"
            );
            // In uneven pieces.
            let mut decoder = Decoder::new(4 << 20);
            let mut seen = Vec::new();
            for piece in wire.chunks(4099) {
                let (used, packet) = decoder.decode(piece).unwrap();
                assert_eq!(used, piece.len());
                seen.extend(packet);
            }
            assert_eq!(seen, vec![packet]);
        }
    }

    #[test]
    fn the_longest_length_is_read_without_room_being_made_for_it() {
        let mut decoder = Decoder::new(usize::MAX);
        assert_eq!(
            decoder.decode(&[0x30, 0xff, 0xff, 0xff, 0x7f]),
            Ok((5, None))
        );
        assert!(!decoder.is_idle());
        match &decoder.state {
            State::Body { need, body, .. } => {
                assert_eq!(*need, MAX_REMAINING_LENGTH);
                assert!(body.capacity() <= INITIAL_BODY);
            }
            _ => panic!("not reading a body"),
        }
    }

    #[test]
    fn malformed_remaining_lengths() {
        // A fifth length byte.
        assert_eq!(
            error_of(&[0x30, 0x80, 0x80, 0x80, 0x80, 0x01]),
            DecodeError::BadLength
        );
        assert_eq!(
            error_of(&[0x30, 0xff, 0xff, 0xff, 0xff]),
            DecodeError::BadLength
        );
        // More bytes than the value needs.
        assert_eq!(error_of(&[0xc0, 0x80, 0x00]), DecodeError::BadLength);
        assert_eq!(error_of(&[0x30, 0xff, 0x00]), DecodeError::BadLength);
        assert_eq!(error_of(&[0x30, 0x85, 0x80, 0x00]), DecodeError::BadLength);
        assert_eq!(
            error_of(&[0x30, 0x85, 0x80, 0x80, 0x00]),
            DecodeError::BadLength
        );
    }

    #[test]
    fn the_size_limit_counts_the_whole_packet() {
        let packet = Packet::Publish(Publish {
            topic: bytes("a"),
            packet_id: None,
            dup: false,
            retain: false,
            payload: Bytes::from(vec![0; 200]),
        });
        let wire = encoded(&packet);
        assert_eq!(wire.len(), 2 + 3 + 200 + 1);
        assert!(Decoder::new(wire.len()).decode(&wire).is_ok());
        // Refused as soon as the length is known, before the body.
        let mut small = Decoder::new(wire.len() - 1);
        assert_eq!(small.decode(&wire[..3]), Err(DecodeError::TooLarge));
        assert_eq!(
            Decoder::new(0).decode(&[0xc0, 0x00]),
            Err(DecodeError::TooLarge)
        );
        assert_eq!(
            Decoder::new(2).decode(&[0xc0, 0x00]),
            Ok((2, Some(Packet::Pingreq)))
        );
    }

    #[test]
    fn the_first_byte_is_checked_at_once() {
        for first in 0..=255u8 {
            let (kind, flags) = (first >> 4, first & 0x0f);
            let expected = match kind {
                0 | 15 => Err(DecodeError::UnknownType),
                5..=7 => Err(DecodeError::QosTwo),
                3 => match (flags >> 1) & 3 {
                    0 if flags & 8 != 0 => Err(DecodeError::BadFlags),
                    0 | 1 => Ok(()),
                    2 => Err(DecodeError::QosTwo),
                    _ => Err(DecodeError::BadFlags),
                },
                8 | 10 if flags == 2 => Ok(()),
                1 | 2 | 4 | 9 | 11 | 12 | 13 | 14 if flags == 0 => Ok(()),
                _ => Err(DecodeError::BadFlags),
            };
            let mut decoder = Decoder::new(1 << 20);
            let got = decoder.decode(&[first]).map(|_| ());
            assert_eq!(got, expected, "first byte {first:#04x}");
        }
    }

    #[test]
    fn lengths_a_packet_type_cannot_have_are_refused_before_the_body() {
        let cases: [&[u8]; 14] = [
            &[0xc0, 0x01],
            &[0xd0, 0x02],
            &[0xe0, 0x7f],
            &[0x40, 0x01],
            &[0x40, 0x03],
            &[0xb0, 0x00],
            &[0x20, 0x03],
            &[0x10, 0x0b],
            &[0x30, 0x02],
            &[0x32, 0x04],
            &[0x82, 0x05],
            &[0x90, 0x02],
            &[0xa2, 0x04],
            &[0x20, 0x00],
        ];
        for header in cases {
            assert_eq!(error_of(header), DecodeError::Malformed, "{header:02x?}");
        }
    }

    #[test]
    fn connect_is_checked() {
        let good = encoded(&Packet::Connect(connect()));
        assert!(decode_all(&good, 1 << 20).is_ok());

        // The protocol name.
        let mut wrong_name = good.clone();
        wrong_name[4..8].copy_from_slice(b"MQTX");
        assert_eq!(error_of(&wrong_name), DecodeError::BadProtocolName);
        let mut lower = good.clone();
        lower[4..8].copy_from_slice(b"mqtt");
        assert_eq!(error_of(&lower), DecodeError::BadProtocolName);

        // The protocol level.
        for level in [0u8, 3, 5, 0x84, 255] {
            let mut wrong_level = good.clone();
            wrong_level[8] = level;
            assert_eq!(
                error_of(&wrong_level),
                DecodeError::UnsupportedLevel,
                "{level}"
            );
        }
        let old = raw(0x10, b"\x00\x06MQIsdp\x03\x02\x00\x3c\x00\x08client-1");
        assert_eq!(error_of(&old), DecodeError::UnsupportedLevel);

        // The flags.
        let with_flags = |flags: u8, rest: &[u8]| {
            let mut body = b"\x00\x04MQTT\x04".to_vec();
            body.push(flags);
            body.extend_from_slice(b"\x00\x1e\x00\x02id");
            body.extend_from_slice(rest);
            raw(0x10, &body)
        };
        assert!(decode_all(&with_flags(0x02, b""), 1 << 20).is_ok());
        // The reserved bit.
        assert_eq!(error_of(&with_flags(0x03, b"")), DecodeError::Malformed);
        // Will QoS and will retain without a will.
        assert_eq!(error_of(&with_flags(0x0a, b"")), DecodeError::Malformed);
        assert_eq!(error_of(&with_flags(0x22, b"")), DecodeError::Malformed);
        // Will QoS 3.
        assert_eq!(
            error_of(&with_flags(0x1e, b"\x00\x01w\x00\x00")),
            DecodeError::Malformed
        );
        // A password without a user name.
        assert_eq!(
            error_of(&with_flags(0x42, b"\x00\x01p")),
            DecodeError::Malformed
        );
        // A flag that promises a field that is not there.
        assert_eq!(error_of(&with_flags(0x82, b"")), DecodeError::Malformed);
        assert_eq!(
            error_of(&with_flags(0xc2, b"\x00\x01u")),
            DecodeError::Malformed
        );
        assert_eq!(
            error_of(&with_flags(0x06, b"\x00\x01w")),
            DecodeError::Malformed
        );
        // A field without its flag is left over.
        assert_eq!(
            error_of(&with_flags(0x02, b"\x00\x01u")),
            DecodeError::Malformed
        );
        // A field that runs past the end.
        assert_eq!(
            error_of(&with_flags(0x82, b"\x00\x09u")),
            DecodeError::Malformed
        );
        // A will topic with a wildcard, and an empty one.
        assert_eq!(
            error_of(&with_flags(0x06, b"\x00\x01#\x00\x00")),
            DecodeError::BadTopic
        );
        assert_eq!(
            error_of(&with_flags(0x06, b"\x00\x00\x00\x00")),
            DecodeError::BadTopic
        );
        // Strings.
        assert_eq!(
            error_of(&with_flags(0x82, b"\x00\x02\xc3\x28")),
            DecodeError::BadString
        );
        assert_eq!(
            error_of(&with_flags(0x82, b"\x00\x03a\x00b")),
            DecodeError::BadString
        );
        let bad_id = raw(0x10, b"\x00\x04MQTT\x04\x02\x00\x1e\x00\x02\xff\xfe");
        assert_eq!(error_of(&bad_id), DecodeError::BadString);
        // A surrogate, encoded as if it were a character.
        let surrogate = raw(0x10, b"\x00\x04MQTT\x04\x02\x00\x1e\x00\x03\xed\xa0\x80");
        assert_eq!(error_of(&surrogate), DecodeError::BadString);
        // A password is any bytes.
        let binary = with_flags(0xc2, b"\x00\x01u\x00\x03\x00\xff\xfe");
        assert!(decode_all(&binary, 1 << 20).is_ok());
    }

    #[test]
    fn connack_is_checked() {
        assert_eq!(error_of(&[0x20, 0x02, 0x02, 0x00]), DecodeError::Malformed);
        assert_eq!(error_of(&[0x20, 0x02, 0x80, 0x00]), DecodeError::Malformed);
        assert_eq!(error_of(&[0x20, 0x02, 0x00, 0x06]), DecodeError::Malformed);
        assert_eq!(error_of(&[0x20, 0x02, 0x01, 0x05]), DecodeError::Malformed);
        for code in 0..=5u8 {
            let packets = decode_all(&[0x20, 0x02, 0x00, code], 16).unwrap();
            let Packet::Connack(connack) = &packets[0] else {
                panic!("not a CONNACK");
            };
            assert_eq!(connack.code as u8, code);
            assert_eq!(ReturnCode::from_u8(code), Some(connack.code));
        }
        assert_eq!(ReturnCode::from_u8(6), None);
    }

    #[test]
    fn publish_is_checked() {
        // An empty topic, and topics with wildcards.
        assert_eq!(error_of(&raw(0x30, b"\x00\x00x")), DecodeError::BadTopic);
        assert_eq!(error_of(&raw(0x30, b"\x00\x03a/#")), DecodeError::BadTopic);
        assert_eq!(error_of(&raw(0x30, b"\x00\x03a/+")), DecodeError::BadTopic);
        // A topic that is not UTF-8, and one with U+0000.
        assert_eq!(
            error_of(&raw(0x30, b"\x00\x02\xff\xff")),
            DecodeError::BadString
        );
        assert_eq!(
            error_of(&raw(0x30, b"\x00\x02a\x00")),
            DecodeError::BadString
        );
        // A topic that runs past the end.
        assert_eq!(error_of(&raw(0x30, b"\x00\x09abc")), DecodeError::Malformed);
        // A zero packet identifier, and a missing one.
        assert_eq!(
            error_of(&raw(0x32, b"\x00\x01a\x00\x00")),
            DecodeError::Malformed
        );
        assert_eq!(error_of(&raw(0x32, b"\x00\x03abc")), DecodeError::Malformed);
        // QoS 2 and the QoS that does not exist.
        assert_eq!(error_of(&[0x34]), DecodeError::QosTwo);
        assert_eq!(error_of(&[0x36]), DecodeError::BadFlags);
        // QoS 2 handshake packets.
        for first in [0x50, 0x62, 0x70] {
            assert_eq!(error_of(&[first, 0x02, 0x00, 0x01]), DecodeError::QosTwo);
        }
        // At QoS 0 nothing follows the topic but the payload.
        let packets = decode_all(&raw(0x31, b"\x00\x01a\x00\x00"), 64).unwrap();
        assert_eq!(
            packets,
            vec![Packet::Publish(Publish {
                topic: bytes("a"),
                packet_id: None,
                dup: false,
                retain: true,
                payload: Bytes::from_static(b"\x00\x00"),
            })]
        );
    }

    #[test]
    fn subscribe_suback_and_unsubscribe_are_checked() {
        // SUBSCRIBE: a QoS that does not exist, reserved bits, an empty
        // filter, a missing QoS, a zero packet identifier.
        assert_eq!(
            error_of(&raw(0x82, b"\x00\x01\x00\x01a\x03")),
            DecodeError::Malformed
        );
        assert_eq!(
            error_of(&raw(0x82, b"\x00\x01\x00\x01a\x81")),
            DecodeError::Malformed
        );
        assert_eq!(
            error_of(&raw(0x82, b"\x00\x01\x00\x00\x00\x00")),
            DecodeError::BadTopic
        );
        assert_eq!(
            error_of(&raw(0x82, b"\x00\x01\x00\x02ab")),
            DecodeError::Malformed
        );
        assert_eq!(
            error_of(&raw(0x82, b"\x00\x00\x00\x01a\x00")),
            DecodeError::Malformed
        );
        assert_eq!(
            error_of(&raw(0x82, b"\x00\x01\x00\x02\xc0\x80\x00")),
            DecodeError::BadString
        );
        // SUBACK: a return code that does not exist, a zero identifier.
        assert_eq!(
            error_of(&raw(0x90, b"\x00\x01\x03")),
            DecodeError::Malformed
        );
        assert_eq!(
            error_of(&raw(0x90, b"\x00\x01\x00\x81")),
            DecodeError::Malformed
        );
        assert_eq!(
            error_of(&raw(0x90, b"\x00\x00\x00")),
            DecodeError::Malformed
        );
        // UNSUBSCRIBE: an empty filter, a filter cut short, a zero
        // identifier.
        assert_eq!(
            error_of(&raw(0xa2, b"\x00\x01\x00\x00\x00")),
            DecodeError::BadTopic
        );
        assert_eq!(
            error_of(&raw(0xa2, b"\x00\x01\x00\x05ab")),
            DecodeError::Malformed
        );
        assert_eq!(
            error_of(&raw(0xa2, b"\x00\x00\x00\x01a")),
            DecodeError::Malformed
        );
        // PUBACK and UNSUBACK: a zero identifier.
        assert_eq!(error_of(&[0x40, 0x02, 0x00, 0x00]), DecodeError::Malformed);
        assert_eq!(error_of(&[0xb0, 0x02, 0x00, 0x00]), DecodeError::Malformed);
    }

    #[test]
    fn a_failed_decoder_stays_failed() {
        let mut decoder = Decoder::new(1 << 20);
        assert_eq!(decoder.decode(&[0x00]), Err(DecodeError::UnknownType));
        assert_eq!(decoder.decode(&[0xc0, 0x00]), Err(DecodeError::UnknownType));
        assert_eq!(decoder.decode(&[]), Err(DecodeError::UnknownType));
        assert!(!decoder.is_idle());
    }

    #[test]
    fn what_a_decoder_would_refuse_is_not_encoded() {
        let long = Bytes::from(vec![b'a'; 65_536]);
        let publish = |topic: Bytes, packet_id: Option<u16>, dup: bool| {
            Packet::Publish(Publish {
                topic,
                packet_id,
                dup,
                retain: false,
                payload: Bytes::new(),
            })
        };
        let subscribe = |packet_id: u16, requests: Vec<(&str, u8)>| {
            let requests = requests
                .into_iter()
                .map(|(filter, qos)| SubscribeRequest {
                    filter: bytes(filter),
                    qos,
                })
                .collect();
            Packet::Subscribe(Subscribe {
                packet_id,
                requests,
            })
        };
        let will = |topic: &str, qos: u8| {
            Some(Will {
                topic: bytes(topic),
                message: Bytes::new(),
                qos,
                retain: false,
            })
        };
        let invalid = [
            Packet::Puback { packet_id: 0 },
            Packet::Unsuback { packet_id: 0 },
            publish(Bytes::new(), None, false),
            publish(bytes("a/#"), None, false),
            publish(bytes("+"), None, false),
            publish(bytes("a"), Some(0), false),
            publish(bytes("a"), None, true),
            publish(Bytes::from_static(b"\xff"), None, false),
            publish(Bytes::from_static(b"a\x00"), None, false),
            publish(long.clone(), None, false),
            subscribe(0, vec![("a", 0)]),
            subscribe(1, vec![]),
            subscribe(1, vec![("", 0)]),
            subscribe(1, vec![("a", 3)]),
            Packet::Suback(Suback {
                packet_id: 0,
                codes: vec![0],
            }),
            Packet::Suback(Suback {
                packet_id: 1,
                codes: vec![],
            }),
            Packet::Suback(Suback {
                packet_id: 1,
                codes: vec![3],
            }),
            Packet::Unsubscribe(Unsubscribe {
                packet_id: 0,
                filters: vec![bytes("a")],
            }),
            Packet::Unsubscribe(Unsubscribe {
                packet_id: 1,
                filters: vec![],
            }),
            Packet::Unsubscribe(Unsubscribe {
                packet_id: 1,
                filters: vec![Bytes::new()],
            }),
            Packet::Connack(Connack {
                session_present: true,
                code: ReturnCode::ServerUnavailable,
            }),
            Packet::Connect(Connect {
                client_id: long.clone(),
                ..connect()
            }),
            Packet::Connect(Connect {
                client_id: Bytes::from_static(b"\xc3"),
                ..connect()
            }),
            Packet::Connect(Connect {
                password: Some(bytes("p")),
                ..connect()
            }),
            Packet::Connect(Connect {
                username: Some(bytes("u")),
                password: Some(long.clone()),
                ..connect()
            }),
            Packet::Connect(Connect {
                username: Some(Bytes::from_static(b"\x00")),
                ..connect()
            }),
            Packet::Connect(Connect {
                will: will("", 0),
                ..connect()
            }),
            Packet::Connect(Connect {
                will: will("a/+", 0),
                ..connect()
            }),
            Packet::Connect(Connect {
                will: will("a", 3),
                ..connect()
            }),
        ];
        for packet in invalid {
            let mut out = vec![0xee];
            assert!(encode(&packet, &mut out).is_err(), "{packet:?}");
            assert_eq!(out, [0xee], "{packet:?}");
        }
        let mut out = Vec::new();
        assert_eq!(
            encode_publish_head(b"a", None, false, false, MAX_REMAINING_LENGTH, &mut out),
            Err(EncodeError::PacketTooLarge)
        );
        assert_eq!(
            encode_publish_head(b"a", None, false, false, usize::MAX, &mut out),
            Err(EncodeError::PacketTooLarge)
        );
        assert!(out.is_empty());
        assert_eq!(
            encode(&publish(long, None, false), &mut out),
            Err(EncodeError::FieldTooLong)
        );
    }

    #[test]
    fn a_publish_head_is_the_packet_without_its_payload() {
        let packet = Packet::Publish(Publish {
            topic: bytes("t/room"),
            packet_id: Some(77),
            dup: true,
            retain: false,
            payload: bytes("payload"),
        });
        let mut head = Vec::new();
        encode_publish_head(b"t/room", Some(77), true, false, 7, &mut head).unwrap();
        head.extend_from_slice(b"payload");
        assert_eq!(head, encoded(&packet));
    }

    #[test]
    fn errors_have_text() {
        assert_eq!(DecodeError::QosTwo.to_string(), "QoS 2 is not supported");
        assert_eq!(DecodeError::TooLarge.to_string(), "packet too large");
        assert_eq!(
            EncodeError::Invalid("no topic filters").to_string(),
            "invalid packet: no topic filters"
        );
        assert_eq!(
            EncodeError::FieldTooLong.to_string(),
            "field longer than 65,535 bytes"
        );
    }

    #[test]
    fn garbage_never_panics() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for _ in 0..20_000 {
            let len = rng.below(96);
            let input: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            let mut decoder = Decoder::new(256);
            let mut used = 0;
            let mut failed = None;
            while used < input.len() {
                let end = (used + 1 + rng.below(16)).min(input.len());
                match decoder.decode(&input[used..end]) {
                    Ok((n, _)) => {
                        assert!(n > 0 && n <= end - used);
                        used += n;
                    }
                    Err(e) => {
                        failed = Some(e);
                        break;
                    }
                }
            }
            if let Some(e) = failed {
                assert_eq!(decoder.decode(&input), Err(e));
            }
        }
    }

    #[test]
    fn damaged_packets_never_panic() {
        let mut rng = Rng(0x1234_5678_9abc_def1);
        let samples = samples();
        for round in 0..20_000 {
            let mut wire = encoded(&samples[round % samples.len()]);
            for _ in 0..1 + rng.below(3) {
                let at = rng.below(wire.len());
                match rng.below(3) {
                    0 => wire[at] = rng.next() as u8,
                    1 => wire.truncate(at),
                    _ => wire.insert(at, rng.next() as u8),
                }
                if wire.is_empty() {
                    break;
                }
            }
            let mut decoder = Decoder::new(1024);
            let mut used = 0;
            while used < wire.len() {
                match decoder.decode(&wire[used..]) {
                    Ok((n, packet)) => {
                        used += n;
                        // Whatever is accepted can be sent again unchanged.
                        if let Some(packet) = packet {
                            let again = encoded(&packet);
                            assert_eq!(decode_all(&again, 1 << 20).unwrap(), vec![packet]);
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }
}
