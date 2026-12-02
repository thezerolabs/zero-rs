//! The client side of the protocol, fed what a server sends.

use bytes::Bytes;
use zero_rs_wire::frame;
use zero_rs_wire::{ClientCodec, ClientConfig, ClientEvent};
use zr_core::RefusalCode;
use zr_gateway::{Outbound, Reply};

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
    }) = &got[0]
    else {
        panic!("{got:?}");
    };
    assert_eq!(refusal.code, RefusalCode::Unknown);
    assert!(refusal.detail.contains("outcome"), "{}", refusal.detail);
    assert_eq!(got[1], ClientEvent::Pong(Bytes::from_static(b"p")));
}
