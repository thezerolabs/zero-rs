//! A command carried out whose reply does not fit a frame the client takes,
//! end to end over a real socket: a client that reads the reply `Withheld`
//! is told where the command is in the log and how long its reply is, and
//! the same again when it sends the command again with its key, which is
//! not carried out again; a client that does not read it is refused as
//! `Internal`, whose outcome is not known.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use zero_rs_server::{Protocol, Server};
use zr_client::{Client, ClientConfig, FrameLimits, IdemKey, Message, RefusalCode, Reply};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, PartitionId, QueryCtx,
};
use zr_runtime::Runtime;
use zr_wire::ClientEvent;
use zr_wire::frame::{self, ClientHello, Direction, FrameDecoder};

/// Replies to each command with as many bytes as it asks for, and counts
/// the commands it has carried out on each key.
struct Filler;

impl App for Filler {
    type Command = u32;
    type Query = ();
    type Fact = u8;
    type Reply = u32;
    type Answer = u64;
    type Rejection = ();
    type State = HashMap<Vec<u8>, u64>;

    fn init(&self, _partition: PartitionId) -> Self::State {
        HashMap::new()
    }

    fn decide(
        &self,
        _state: &Self::State,
        command: &u32,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<u8>,
    ) -> Result<u32, ()> {
        facts.push(1);
        Ok(*command)
    }

    fn apply(&self, state: &mut Self::State, _fact: &u8, ctx: &mut ApplyCtx<'_>) {
        *state.entry(ctx.key.to_vec()).or_default() += 1;
    }

    fn query(&self, state: &Self::State, _query: &(), ctx: &QueryCtx<'_>) -> u64 {
        state.get(ctx.key).copied().unwrap_or(0)
    }

    fn encode_fact(&self, fact: &u8, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.push(*fact);
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u8>, CodecError> {
        match bytes {
            [fact] => Ok(DecodeOutcome::Value(*fact)),
            _ => Err(CodecError::new("a fact is one byte")),
        }
    }

    fn encode_reply(&self, reply: &u32, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.resize(out.len() + *reply as usize, b'r');
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u32>, CodecError> {
        u32::try_from(bytes.len())
            .map(DecodeOutcome::Value)
            .map_err(|_| CodecError::new("a reply past 32 bits"))
    }

    fn decode_command(&self, name: &str, payload: &[u8]) -> Result<u32, CodecError> {
        match name {
            "fill" => payload
                .try_into()
                .map(u32::from_le_bytes)
                .map_err(|_| CodecError::new("a length is four bytes")),
            _ => Err(CodecError::unsupported()),
        }
    }

    fn decode_query(&self, name: &str, _payload: &[u8]) -> Result<(), CodecError> {
        match name {
            "count" => Ok(()),
            _ => Err(CodecError::unsupported()),
        }
    }

    fn encode_answer(&self, answer: &u64, out: &mut Vec<u8>) {
        out.extend_from_slice(&answer.to_le_bytes());
    }
}

fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

/// The frame limits of a client that takes frames of up to 4096 bytes.
fn small() -> FrameLimits {
    FrameLimits {
        max_frame: 4096,
        max_blob_frame: 4096,
        ..FrameLimits::default()
    }
}

/// How many commands the server has carried out on `key`.
fn count(client: &mut Client, key: &str) -> u64 {
    match client.query("count", key.to_string(), Vec::new()).unwrap() {
        Reply::Answer { body, .. } => u64::from_le_bytes(body[..].try_into().unwrap()),
        other => panic!("expected an answer, got {other:?}"),
    }
}

/// Sends the command `fill` of `len` bytes on `key` with `idem` from a
/// client whose hello names `capabilities` alone and says it takes frames
/// of up to 4096 bytes, and returns the server's reply.
fn raw_fill(addr: SocketAddr, capabilities: u32, key: &str, len: u32, idem: IdemKey) -> Reply {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let hello = ClientHello {
        version: zr_wire::VERSION,
        capabilities,
        max_frame: 4096,
    };
    let mut out = zr_wire::PREFACE.to_vec();
    frame::put_ping(&mut out, &hello.encode()).unwrap();
    let command =
        Message::command(1, "fill", key.to_string(), len.to_le_bytes().to_vec()).with_idem(idem);
    frame::put_message(&mut out, &command, usize::MAX).unwrap();
    stream.write_all(&out).unwrap();
    let mut decoder = FrameDecoder::new(Direction::ToClient, small());
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).unwrap();
        assert!(n > 0, "the server closed the connection");
        let mut input = &chunk[..n];
        while let Some(got) = decoder.decode(&mut input).unwrap() {
            if got.kind == frame::HELLO {
                continue;
            }
            match ClientEvent::parse(got).unwrap() {
                ClientEvent::Outbound(outbound) if outbound.request == 1 => return outbound.reply,
                other => panic!("expected the reply, got {other:?}"),
            }
        }
    }
}

#[test]
fn a_reply_that_does_not_fit_is_withheld_with_its_position_and_length_and_the_same_again() {
    let runtime = Runtime::builder(Filler).memory().start().unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Native).unwrap();
    let config = ClientConfig {
        limits: small(),
        ..ClientConfig::default()
    };
    let mut client = Client::from_stream(TcpStream::connect(addr).unwrap(), config).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut fill = |len: u32, idem: u128| {
        client
            .command_idem("fill", "k", len.to_le_bytes().to_vec(), IdemKey(idem))
            .unwrap()
    };

    // A reply that fits comes as it is.
    match fill(100, 1) {
        Reply::Accepted { body, .. } => assert_eq!(body.len(), 100),
        other => panic!("expected the reply, got {other:?}"),
    }
    // One that does not is withheld, with where the command is in the log
    // and how long the reply is.
    let first = fill(10_000, 2);
    let Reply::Withheld { position, len } = first else {
        panic!("expected the reply to be withheld, got {first:?}");
    };
    assert_eq!(len, 10_000);
    // Sent again with its key: the same answer, and it is not carried out
    // again.
    assert_eq!(fill(10_000, 2), Reply::Withheld { position, len });
    assert_eq!(count(&mut client, "k"), 2);

    // A client that does not read it is refused as `Internal`: the command
    // was carried out, and that client cannot be told so.
    match raw_fill(addr, frame::CAP_NOT_LEADER, "j", 10_000, IdemKey(3)) {
        Reply::Refused(refusal) => assert_eq!(refusal.code, RefusalCode::Internal, "{refusal}"),
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_eq!(count(&mut client, "j"), 1);
    // And one that does, on a connection of its own, is told it was
    // withheld.
    match raw_fill(addr, frame::CAP_WITHHELD, "j", 10_000, IdemKey(3)) {
        Reply::Withheld { len, .. } => assert_eq!(len, 10_000),
        other => panic!("expected the reply to be withheld, got {other:?}"),
    }
    assert_eq!(count(&mut client, "j"), 1);
    server.shutdown();
    runtime.shutdown();
}
