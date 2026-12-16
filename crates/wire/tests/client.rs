//! The client side of the protocol, fed what a server sends.

use bytes::Bytes;
use zero_rs_wire::frame::{
    self, ClientFrame, ClientHello, Direction, FrameDecoder, FrameError, FrameLimits, HEADER_LEN,
    ServerHello,
};
use zero_rs_wire::{ClientCodec, ClientConfig, ClientError, ClientEvent, PREFACE, VERSION};
use zr_core::{PartitionRule, RefusalCode, RoutingHash};
use zr_gateway::{Message, Outbound, Reply};

/// A frame of type `kind` with `body`, written by hand.
fn raw_frame(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut bytes = (body.len() as u32 + 1).to_le_bytes().to_vec();
    bytes.push(kind);
    bytes.extend_from_slice(body);
    bytes
}

fn pong_frame(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    frame::put_pong(&mut out, body).unwrap();
    out
}

/// Everything `codec` makes of `bytes`, which must all be taken.
fn events(codec: &mut ClientCodec, bytes: &[u8]) -> Vec<ClientEvent> {
    let mut input = bytes;
    let mut events = Vec::new();
    while let Some(event) = codec.receive(&mut input).expect("no error") {
        events.push(event);
    }
    assert!(input.is_empty());
    events
}

#[test]
fn a_frame_the_client_may_skip_is_skipped() {
    let mut codec = ClientCodec::new(ClientConfig::default());
    let mut bytes = raw_frame(0x90, b"what a later version says");
    bytes.extend_from_slice(&raw_frame(0xff, b""));
    bytes.extend_from_slice(&pong_frame(b"p"));
    assert_eq!(
        events(&mut codec, &bytes),
        vec![ClientEvent::Pong(Bytes::from_static(b"p"))]
    );
    assert!(codec.error().is_none());
}

#[test]
fn a_reply_of_a_kind_the_client_does_not_know_is_a_refusal_for_its_request() {
    let mut codec = ClientCodec::new(ClientConfig::default());
    // Tag 99, request 5, then what that tag would carry.
    let mut bytes = raw_frame(frame::OUTBOUND, &[99, 5, 1, 2, 3]);
    bytes.extend_from_slice(&pong_frame(b"p"));
    let got = events(&mut codec, &bytes);
    assert_eq!(got.len(), 2, "{got:?}");
    let ClientEvent::Outbound(Outbound {
        request: 5,
        reply: Reply::Refused(refusal),
        ..
    }) = &got[0]
    else {
        panic!("{got:?}");
    };
    assert_eq!(refusal.code, RefusalCode::Unknown);
    assert!(refusal.detail.contains("outcome"), "{}", refusal.detail);
    assert_eq!(got[1], ClientEvent::Pong(Bytes::from_static(b"p")));
}

/// Takes what `codec` has queued and returns the frames in it, after the
/// preface.
fn sent(codec: &mut ClientCodec) -> Vec<ClientFrame> {
    let out = codec.output().to_vec();
    codec.advance(out.len());
    let mut input = out.strip_prefix(&PREFACE[..]).unwrap_or(&out[..]);
    let mut decoder = FrameDecoder::new(Direction::ToServer, FrameLimits::default());
    let mut frames = Vec::new();
    while let Some(frame) = decoder.decode(&mut input).unwrap() {
        frames.push(ClientFrame::parse(frame).unwrap());
    }
    assert!(input.is_empty());
    frames
}

fn hello_frame(hello: &ServerHello) -> Vec<u8> {
    let mut out = Vec::new();
    frame::put_server_hello(&mut out, hello).unwrap();
    out
}

/// A codec that has sent its hello, and the body of the ping it went in.
fn greeting(config: ClientConfig) -> (ClientCodec, Bytes) {
    let mut codec = ClientCodec::new(config);
    codec.hello().unwrap();
    let frames = sent(&mut codec);
    let [ClientFrame::Ping(body)] = &frames[..] else {
        panic!("{frames:?}");
    };
    (codec, body.clone())
}

fn two_queries() -> [Message; 2] {
    [
        Message::query(0, "get", "a", ""),
        Message::query(0, "get", "b", ""),
    ]
}

/// How many messages went in `frames`, and in how many batches.
fn messages_and_batches(frames: &[ClientFrame]) -> (usize, usize) {
    frames
        .iter()
        .fold((0, 0), |(messages, batches), frame| match frame {
            ClientFrame::Message(_) => (messages + 1, batches),
            ClientFrame::MessageBatch { messages: m, .. } => (messages + m.len(), batches + 1),
            other => panic!("{other:?}"),
        })
}

#[test]
fn the_hello_says_the_version_the_capabilities_and_the_largest_frame_taken() {
    let config = ClientConfig::default();
    let (codec, body) = greeting(config.clone());
    let hello = ClientHello::parse(&body).expect("a hello");
    assert_eq!(hello.version, VERSION);
    assert_eq!(
        hello.capabilities,
        frame::CAP_BATCHES
            | frame::CAP_NOT_LEADER
            | frame::CAP_MARKS
            | frame::CAP_WITHHELD
            | frame::CAP_MOVED
            | frame::CAP_REPLY_ERASED
    );
    assert_eq!(hello.max_frame as usize, config.limits.max_outbound());
    assert!(codec.awaiting_hello());
    assert_eq!(codec.version(), 1);

    // A client whose limits do not take the batches a server gathers does
    // not name them.
    let small = ClientConfig {
        limits: FrameLimits {
            max_batch_frame: 1024,
            ..FrameLimits::default()
        },
        ..ClientConfig::default()
    };
    let (_, body) = greeting(small);
    let hello = ClientHello::parse(&body).unwrap();
    assert_eq!(
        hello.capabilities,
        frame::CAP_NOT_LEADER
            | frame::CAP_MARKS
            | frame::CAP_WITHHELD
            | frame::CAP_MOVED
            | frame::CAP_REPLY_ERASED
    );

    // The hello goes first or not at all.
    let mut codec = ClientCodec::new(ClientConfig::default());
    codec.ping(b"").unwrap();
    assert!(matches!(codec.hello(), Err(ClientError::Request(_))));
}

#[test]
fn a_batch_goes_whole_only_to_a_server_that_said_it_takes_batches() {
    // No answer yet: the messages go one frame each.
    let (mut codec, body) = greeting(ClientConfig::default());
    codec.request_batch(&mut two_queries()).unwrap();
    assert_eq!(messages_and_batches(&sent(&mut codec)), (2, 0));

    // A server of version 1 echoes the hello.
    assert!(events(&mut codec, &pong_frame(&body)).is_empty());
    assert!(!codec.awaiting_hello());
    assert_eq!((codec.version(), codec.capabilities()), (1, 0));
    assert_eq!(codec.server_hello(), None);
    codec.request_batch(&mut two_queries()).unwrap();
    assert_eq!(messages_and_batches(&sent(&mut codec)), (2, 0));
    // Any other pong is an event as it was.
    assert_eq!(
        events(&mut codec, &pong_frame(&body)),
        vec![ClientEvent::Pong(body.clone())]
    );

    // A server of this version that names batches is sent one.
    let (mut codec, _) = greeting(ClientConfig::default());
    assert!(events(&mut codec, &hello_frame(&ServerHello::new())).is_empty());
    assert_eq!(codec.version(), VERSION);
    assert_eq!(
        codec.capabilities(),
        frame::CAP_BATCHES
            | frame::CAP_NOT_LEADER
            | frame::CAP_MARKS
            | frame::CAP_WITHHELD
            | frame::CAP_MOVED
            | frame::CAP_REPLY_ERASED
    );
    assert!(codec.reads_moved());
    assert!(codec.reads_reply_erased());
    codec.request_batch(&mut two_queries()).unwrap();
    assert_eq!(messages_and_batches(&sent(&mut codec)), (2, 1));

    // One that does not name them is not.
    let (mut codec, _) = greeting(ClientConfig::default());
    let hello = ServerHello {
        capabilities: frame::CAP_NOT_LEADER,
        ..ServerHello::new()
    };
    assert!(events(&mut codec, &hello_frame(&hello)).is_empty());
    assert_eq!(codec.capabilities(), frame::CAP_NOT_LEADER);
    assert!(!codec.reads_moved());
    assert!(!codec.reads_reply_erased());
    codec.request_batch(&mut two_queries()).unwrap();
    assert_eq!(messages_and_batches(&sent(&mut codec)), (2, 0));

    // And a codec that never said hello sends batches as it always did.
    let mut codec = ClientCodec::new(ClientConfig::default());
    codec.request_batch(&mut two_queries()).unwrap();
    assert_eq!(messages_and_batches(&sent(&mut codec)), (2, 1));
}

#[test]
fn both_sides_speak_the_lower_of_their_two_versions() {
    for (server, spoken) in [(2, 2), (3, VERSION), (200, VERSION)] {
        let (mut codec, _) = greeting(ClientConfig::default());
        let hello = ServerHello {
            version: server,
            capabilities: u32::MAX,
            ..ServerHello::new()
        };
        assert!(events(&mut codec, &hello_frame(&hello)).is_empty());
        assert_eq!(codec.version(), spoken, "a server of version {server}");
        // Capabilities this side does not have are not in use.
        assert_eq!(
            codec.capabilities(),
            frame::CAP_BATCHES
                | frame::CAP_NOT_LEADER
                | frame::CAP_MARKS
                | frame::CAP_WITHHELD
                | frame::CAP_MOVED
                | frame::CAP_REPLY_ERASED
        );
        assert_eq!(codec.server_hello(), Some(&hello));
    }
}

#[test]
fn the_limits_a_server_announces_hold_what_the_client_sends() {
    let (mut codec, _) = greeting(ClientConfig::default());
    let hello = ServerHello {
        max_frame: Some(1000),
        max_blob_frame: Some(2000),
        max_batch: Some(3),
        // Above the client's own: its own stays.
        max_batch_frame: Some(u64::MAX),
        ..ServerHello::new()
    };
    assert!(events(&mut codec, &hello_frame(&hello)).is_empty());
    let own = FrameLimits::default();
    assert_eq!(
        *codec.limits(),
        FrameLimits {
            max_frame: 1000,
            max_blob_frame: 2000,
            max_batch_frame: own.max_batch_frame,
            max_batch: 3,
        }
    );
    let large = Message::command(0, "set", "k", vec![0u8; 1000]);
    assert!(matches!(codec.request(large), Err(ClientError::Request(_))));
    assert!(matches!(
        codec.store_blob(&[0u8; 2000]),
        Err(ClientError::Request(_))
    ));
    let mut four = [
        Message::query(0, "get", "a", ""),
        Message::query(0, "get", "b", ""),
        Message::query(0, "get", "c", ""),
        Message::query(0, "get", "d", ""),
    ];
    assert!(matches!(
        codec.request_batch(&mut four),
        Err(ClientError::Request(_))
    ));
    assert!(sent(&mut codec).is_empty());
    codec
        .request(Message::command(0, "set", "k", vec![0u8; 100]))
        .unwrap();
    assert_eq!(sent(&mut codec).len(), 1);
}

#[test]
fn a_server_of_version_1_is_sent_nothing_longer_than_its_defaults_took() {
    let (mut codec, body) = greeting(ClientConfig::default());
    assert!(events(&mut codec, &pong_frame(&body)).is_empty());
    assert_eq!(codec.version(), 1);

    // A MESSAGE frame of zero-rs 0.2 is at most 1 MiB and 64 bytes long.
    let longest = (1 << 20) + 64;
    let command = |len: usize| Message::command(1, "set", "k", vec![0u8; len]);
    let mut probe = Vec::new();
    zr_gateway::codec::encode_message(&command(1 << 20), &mut probe);
    // The type byte and the message around its payload.
    let overhead = 1 + probe.len() - (1 << 20);
    let fits = longest - overhead;
    assert!(matches!(
        codec.request(command(fits + 1)),
        Err(ClientError::Request(FrameError::TooLarge { .. }))
    ));
    assert!(sent(&mut codec).is_empty());
    codec.request(command(fits)).unwrap();
    assert_eq!(sent(&mut codec).len(), 1);

    // A STORE_BLOB is at most what an OUTBOUND of zero-rs 0.2 was: its type
    // byte, a request id, the length of its credential and the blob.
    let blob = frame::LEGACY_MAX_OUTBOUND - 1 - 8 - 2;
    assert!(matches!(
        codec.store_blob(&vec![0u8; blob + 1]),
        Err(ClientError::Request(FrameError::TooLarge { .. }))
    ));
    codec.store_blob(&vec![0u8; blob]).unwrap();
    assert_eq!(sent(&mut codec).len(), 1);
    assert!(codec.error().is_none());
}

#[test]
fn until_the_hello_is_answered_requests_are_held_to_the_limits_of_version_1() {
    let (mut codec, _) = greeting(ClientConfig::default());
    assert!(codec.awaiting_hello());

    // A MESSAGE frame of version 1 is at most 1 MiB and 64 bytes long, less
    // than this version's default.
    let longest = (1 << 20) + 64;
    assert!(ClientConfig::default().limits.max_frame > longest);
    let command = |len: usize| Message::command(1, "set", "k", vec![0u8; len]);
    let mut probe = Vec::new();
    zr_gateway::codec::encode_message(&command(1 << 20), &mut probe);
    let overhead = 1 + probe.len() - (1 << 20);
    let fits = longest - overhead;
    assert!(matches!(
        codec.request(command(fits + 1)),
        Err(ClientError::Request(FrameError::TooLarge { .. }))
    ));
    assert!(sent(&mut codec).is_empty());
    codec.request(command(fits)).unwrap();
    assert_eq!(sent(&mut codec).len(), 1);
    let blob = frame::LEGACY_MAX_OUTBOUND - 1 - 8 - 2;
    assert!(matches!(
        codec.store_blob(&vec![0u8; blob + 1]),
        Err(ClientError::Request(FrameError::TooLarge { .. }))
    ));

    // A server of this version that announces no limits of its own is sent
    // what the configuration allows once it has answered.
    assert!(events(&mut codec, &hello_frame(&ServerHello::new())).is_empty());
    assert!(!codec.awaiting_hello());
    codec.request(command(fits + 1)).unwrap();
    // The output holds more than a MiB now, and takes nothing more until it
    // has been sent.
    assert_eq!(sent(&mut codec).len(), 1);
    codec.store_blob(&vec![0u8; blob + 1]).unwrap();
    assert_eq!(sent(&mut codec).len(), 1);
    assert!(codec.error().is_none());
}

#[test]
fn a_hello_that_answers_none_ends_the_connection() {
    let mut codec = ClientCodec::new(ClientConfig::default());
    let mut input = &hello_frame(&ServerHello::new())[..];
    assert!(matches!(
        codec.receive(&mut input),
        Err(ClientError::Protocol(FrameError::BadBody {
            frame: "HELLO",
            ..
        }))
    ));

    // Nor does a second hello answer anything.
    let (mut codec, _) = greeting(ClientConfig::default());
    assert!(events(&mut codec, &hello_frame(&ServerHello::new())).is_empty());
    let mut input = &hello_frame(&ServerHello::new())[..];
    assert!(matches!(
        codec.receive(&mut input),
        Err(ClientError::Protocol(_))
    ));

    // A hello of version 1, which has none, is not one either.
    let (mut codec, _) = greeting(ClientConfig::default());
    let mut input = &raw_frame(frame::HELLO, &[1, 0, 0, 0, 0])[..];
    assert!(matches!(
        codec.receive(&mut input),
        Err(ClientError::Protocol(_))
    ));
}

#[test]
fn a_servers_hello_tells_the_partitions_how_keys_are_placed_and_the_idle_timeout() {
    let key = *b"a routing key 16";
    let hello = ServerHello {
        partitions: Some(16),
        routing: Some(RoutingHash::SipHash13(key)),
        idle_timeout_ms: Some(60_000),
        ..ServerHello::new()
    };
    // After the version and the capabilities, fields 9, 10 and 11 in
    // turn, each its id and its length first: 16 partitions; the scheme 1
    // and its key, the one field that is not one integer; and 60,000
    // milliseconds.
    let mut body = vec![VERSION];
    body.extend_from_slice(&hello.capabilities.to_le_bytes());
    body.extend_from_slice(&[9, 1, 16, 10, 17, 1]);
    body.extend_from_slice(&key);
    body.extend_from_slice(&[11, 3, 0xe0, 0xd4, 0x03]);
    let out = hello_frame(&hello);
    assert_eq!(out[HEADER_LEN - 1], frame::HELLO);
    assert_eq!(&out[HEADER_LEN..], &body[..]);
    assert_eq!(ServerHello::parse(&body).unwrap(), hello);
    // Keys placed without a seed: scheme 0, which has no key.
    let unseeded = ServerHello {
        routing: Some(RoutingHash::Hash64),
        ..ServerHello::new()
    };
    let out = hello_frame(&unseeded);
    assert_eq!(&out[HEADER_LEN + 5..], &[10, 1, 0]);
    assert_eq!(ServerHello::parse(&out[HEADER_LEN..]).unwrap(), unseeded);
    // A count or an idle timeout that is not one integer is an error, as
    // any known field's is.
    assert!(ServerHello::parse(&[2, 3, 0, 0, 0, 9, 2, 5, 5]).is_err());
    assert!(ServerHello::parse(&[2, 3, 0, 0, 0, 11, 1, 0x80]).is_err());

    // Omitting field 12 defaults effective_partition_rule() to WholeKey.
    assert_eq!(hello.partition_rule, None);
    assert_eq!(hello.effective_partition_rule(), PartitionRule::WholeKey);

    // Field 12 round-trips WholeKey ([0]) and Prefix ([1, separator, fields]).
    let whole = ServerHello {
        partition_rule: Some(PartitionRule::WholeKey),
        ..ServerHello::new()
    };
    let out = hello_frame(&whole);
    assert_eq!(&out[HEADER_LEN + 5..], &[12, 1, 0]);
    assert_eq!(ServerHello::parse(&out[HEADER_LEN..]).unwrap(), whole);

    let prefix_rule = PartitionRule::prefix(0x1F, 2).unwrap();
    let prefixed = ServerHello {
        partitions: Some(8),
        routing: Some(RoutingHash::SipHash13(key)),
        idle_timeout_ms: Some(60_000),
        partition_rule: Some(prefix_rule),
        ..ServerHello::new()
    };
    let out = hello_frame(&prefixed);
    assert_eq!(
        &out[out.len() - 5..],
        &[12, 3, 1, 0x1F, 2],
        "field 12 follows field 11"
    );
    let parsed = ServerHello::parse(&out[HEADER_LEN..]).unwrap();
    assert_eq!(parsed, prefixed);
    assert_eq!(parsed.effective_partition_rule(), prefix_rule);

    // Field 13 round-trips non-zero cluster_id and rejects zero.
    let clustered = ServerHello {
        partitions: Some(8),
        idle_timeout_ms: Some(60_000),
        partition_rule: Some(prefix_rule),
        cluster_id: Some(0x1234_5678_9abc_def0),
        ..ServerHello::new()
    };
    let out = hello_frame(&clustered);
    assert_eq!(ServerHello::parse(&out[HEADER_LEN..]).unwrap(), clustered);
    let mut zero_cid_out = vec![0xAA];
    assert!(
        frame::put_server_hello(
            &mut zero_cid_out,
            &ServerHello {
                cluster_id: Some(0),
                ..ServerHello::new()
            }
        )
        .is_err()
    );
    assert_eq!(zero_cid_out, vec![0xAA]);
    assert!(ServerHello::parse(&[2, 3, 0, 0, 0, 13, 1, 0]).is_err());

    // Invalid prefix field counts (0, 5, 255), wrong lengths, empty, and unknown tags are rejected.
    for bad in [
        &[2, 3, 0, 0, 0, 12, 0][..],
        &[2, 3, 0, 0, 0, 12, 2, 0, 0],
        &[2, 3, 0, 0, 0, 12, 1, 1],
        &[2, 3, 0, 0, 0, 12, 2, 1, 0x1F],
        &[2, 3, 0, 0, 0, 12, 3, 1, 0x1F, 0],
        &[2, 3, 0, 0, 0, 12, 3, 1, 0x1F, 5],
        &[2, 3, 0, 0, 0, 12, 3, 1, 0x1F, 255],
        &[2, 3, 0, 0, 0, 12, 4, 1, 0x1F, 2, 0],
        &[2, 3, 0, 0, 0, 12, 1, 2],
    ] {
        assert!(ServerHello::parse(bad).is_err(), "{bad:02x?}");
    }

    // Encoding an invalid Prefix rule fails before emitting a frame, leaving `out` untouched.
    let mut bad_out = Vec::new();
    let invalid = ServerHello {
        partition_rule: Some(PartitionRule::Prefix {
            separator: 0x1F,
            fields: 0,
        }),
        ..ServerHello::new()
    };
    assert!(frame::put_server_hello(&mut bad_out, &invalid).is_err());
    assert!(bad_out.is_empty());
    let mut kept = b"keep".to_vec();
    assert!(frame::put_server_hello(&mut kept, &invalid).is_err());
    assert_eq!(kept, b"keep");
}

#[test]
fn a_placement_of_a_scheme_this_version_does_not_know_is_not_told() {
    // Field 10 with scheme 7 and three bytes of its own, then field 9.
    let hello = ServerHello::parse(&[2, 3, 0, 0, 0, 10, 4, 7, 1, 2, 3, 9, 1, 4]).unwrap();
    assert_eq!(
        hello,
        ServerHello {
            version: 2,
            capabilities: 3,
            partitions: Some(4),
            ..ServerHello::new()
        }
    );
    // Nor is one whose key is not as long as its scheme's, nor one with no
    // scheme at all.
    let mut short = vec![2, 3, 0, 0, 0, 10, 16, 1];
    short.extend_from_slice(&[0x5a; 15]);
    assert_eq!(ServerHello::parse(&short).unwrap().routing, None);
    let keyed = [2, 3, 0, 0, 0, 10, 2, 0, 0];
    assert_eq!(ServerHello::parse(&keyed).unwrap().routing, None);
    let bare = [2, 3, 0, 0, 0, 10, 0];
    assert_eq!(ServerHello::parse(&bare).unwrap().routing, None);
    // Scheme 0 alone is told.
    assert_eq!(
        ServerHello::parse(&[2, 3, 0, 0, 0, 10, 1, 0])
            .unwrap()
            .routing,
        Some(RoutingHash::Hash64)
    );
}

#[test]
fn a_field_of_a_servers_hello_this_version_does_not_know_is_skipped() {
    // Version 2, both capabilities, a field of id 99 with three bytes, and
    // the largest frame as 1000.
    let mut body = vec![2, 3, 0, 0, 0, 99, 3, 7, 7, 7, 1, 2];
    zr_core::record::put_var(&mut body, 1000);
    body[11] = (body.len() - 12) as u8;
    let hello = ServerHello::parse(&body).unwrap();
    assert_eq!(
        hello,
        ServerHello {
            version: 2,
            capabilities: 3,
            max_frame: Some(1000),
            ..ServerHello::new()
        }
    );
    // A field cut short, or a known one that is not one integer, is an
    // error.
    assert!(ServerHello::parse(&body[..body.len() - 1]).is_err());
    assert!(ServerHello::parse(&[2, 3, 0, 0, 0, 1, 1, 0x80]).is_err());
    assert!(ServerHello::parse(&[2, 3, 0, 0, 0, 1, 2, 5, 5]).is_err());
    assert!(ServerHello::parse(&[2, 3, 0, 0]).is_err());

    // A client's hello: what comes after it is left for a later version,
    // and a body that is not one is an ordinary ping.
    let ours = ClientHello {
        version: 2,
        capabilities: 1,
        max_frame: 4096,
    };
    let mut longer = ours.encode().to_vec();
    longer.extend_from_slice(b"more");
    assert_eq!(ClientHello::parse(&longer), Some(ours));
    assert_eq!(ClientHello::parse(&longer[..12]), None);
    assert_eq!(ClientHello::parse(b"zr1 reads 13"), None);
    let mut zero = ours.encode();
    zero[4] = 0;
    assert_eq!(ClientHello::parse(&zero), None);
}

#[test]
fn a_servers_hello_says_whether_a_fields_id_or_length_is_cut_overlong_or_past_64_bits() {
    let why = |body: &[u8]| match ServerHello::parse(body) {
        Err(FrameError::BadBody { detail, .. }) => detail,
        other => panic!("expected a bad body, got {other:?}"),
    };
    let head = [2, 3, 0, 0, 0];
    let with = |field: &[u8]| [&head[..], field].concat();
    let mut past = vec![0xff; 9];
    past.extend_from_slice(&[0x02, 0]);
    for (field, want) in [
        // An id, then a length, that ends with the body.
        (&[0x81][..], "a field is cut short"),
        (&[1, 0x81][..], "a field is cut short"),
        // An id, then a length, in a longer form than its shortest.
        (
            &[0x81, 0x00, 1, 7][..],
            "a field's id or length is not in its shortest form",
        ),
        (
            &[1, 0x81, 0x00, 7][..],
            "a field's id or length is not in its shortest form",
        ),
        // An id past 64 bits.
        (&past[..], "a field's id or length is past 64 bits"),
    ] {
        assert_eq!(why(&with(field)), want, "{field:02x?}");
    }
}
