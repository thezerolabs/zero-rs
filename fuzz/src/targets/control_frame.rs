//! `fuzz_control_frame`: RDMA node-level control frames (kind 5) and
//! connection-binding probe payloads (`zr_runtime::rdma::control`).
//!
//! Properties checked on every input (Linux/glibc where `zr_runtime::rdma` is
//! built):
//! 1. No panic on any byte sequence for `ControlFrame::decode_wire`,
//!    `ControlFrame::decode_frame`, or `ProbePayload::decode`.
//! 2. Stream decoding steps strictly forward by `consumed`, agrees with
//!    `ControlFrame::decode_frame` on `&rest[4..consumed]`, rejects
//!    `consumed - 1` as `Truncated`, and rejects `max_message = consumed - 5`
//!    as `TooLarge`.
//! 3. Every decoded `Decoded::Frame(frame)` re-encodes via
//!    `frame.encode_wire(&mut out)` to the exact bytes `&rest[..consumed]` at
//!    kind version 1, and round-trips semantically for newer kind versions
//!    that may carry trailing extension bytes.
//! 4. Every decoded `ProbePayload` re-encodes to the exact input bytes.
//!
//! Seed bytes are hand-encoded cross-platform with `zr_base::crc32c` so
//! `scripts/fuzz.sh seeds` emits identical corpus files on macOS and Linux.

#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod imp {
    use zr_runtime::rdma::control::{
        ControlError, ControlFrame, Decoded, KIND_RDMA, KIND_VERSION, NODE_HEAD, ProbePayload,
    };

    /// Matches `scripts/fuzz.sh`'s `max_len` for `fuzz_control_frame`.
    const MAX_WIRE_FRAME: usize = 65_536;

    pub fn run(data: &[u8]) {
        // Walk a stream of back-to-back kind-5 wire frames.
        let mut rest = data;
        while !rest.is_empty() {
            let Ok((decoded, consumed)) = ControlFrame::decode_wire(rest, MAX_WIRE_FRAME) else {
                break;
            };
            assert!(
                consumed >= 4 + NODE_HEAD && consumed <= rest.len(),
                "consumed {consumed} out of bounds for slice length {}",
                rest.len()
            );
            let frame_slice = &rest[4..consumed];
            assert_eq!(
                ControlFrame::decode_frame(frame_slice),
                Ok(decoded.clone()),
                "decode_frame disagrees with decode_wire"
            );
            assert_eq!(
                ControlFrame::decode_wire(&rest[..consumed - 1], MAX_WIRE_FRAME),
                Err(ControlError::Truncated),
                "frame decodes one byte short"
            );
            let frame_len = consumed - 4;
            if frame_len > 0 {
                assert!(
                    matches!(
                        ControlFrame::decode_wire(rest, frame_len - 1),
                        Err(ControlError::TooLarge { .. })
                    ),
                    "decode_wire accepted frame above max_message"
                );
            }
            let version = frame_slice[1];
            match decoded {
                Decoded::Frame(frame) => {
                    let mut out = Vec::with_capacity(consumed);
                    frame.encode_wire(&mut out);
                    let mut checked = Vec::with_capacity(consumed);
                    frame
                        .try_encode_wire(&mut checked)
                        .expect("decoded frame passes try_encode_wire");
                    assert_eq!(checked, out, "try_encode_wire diverges from encode_wire");
                    if version == KIND_VERSION {
                        assert_eq!(
                            out,
                            &rest[..consumed],
                            "kind-5 v1 frame {frame:?} does not re-encode identically"
                        );
                    } else {
                        assert_eq!(
                            ControlFrame::decode_wire(&out, MAX_WIRE_FRAME),
                            Ok((Decoded::Frame(frame), out.len())),
                            "newer-version frame does not round-trip semantically"
                        );
                    }
                }
                Decoded::UnknownSubKind(_) => {
                    assert_eq!(frame_slice[0], KIND_RDMA);
                    assert_ne!(version, 0);
                }
            }
            rest = &rest[consumed..];
        }

        // Direct frame-body decode (without the 4-byte length prefix).
        if let Ok(Decoded::Frame(frame)) = ControlFrame::decode_frame(data)
            && data.len() >= 2
        {
            let mut out = Vec::with_capacity(4 + data.len());
            frame.encode_wire(&mut out);
            if data[1] == KIND_VERSION {
                assert_eq!(
                    &out[4..],
                    data,
                    "direct decode_frame v1 does not re-encode identically"
                );
            } else {
                assert_eq!(
                    ControlFrame::decode_frame(&out[4..]),
                    Ok(Decoded::Frame(frame)),
                    "direct decode_frame newer version does not round-trip"
                );
            }
        }

        // Direct probe-payload decode.
        if let Some(probe) = ProbePayload::decode(data) {
            assert_eq!(probe.encode().as_slice(), data);
        }
    }
}

/// Bit 31 of a TCP wire frame length word, marking a node-level frame.
const NODE_FRAME: u32 = 1 << 31;
/// Node-level frame kind reserved for RDMA control frames.
const KIND_RDMA: u8 = 5;
/// Current kind-5 version byte.
const KIND_VERSION: u8 = 1;
/// Fixed node header size before the body: kind (1), version (1), CRC-32C (4).
const NODE_HEAD: usize = 6;

const SUB_OFFER: u8 = 1;
const SUB_ACCEPT: u8 = 2;
const SUB_NO: u8 = 3;
const SUB_SWITCH: u8 = 4;
const SUB_DOWN: u8 = 5;
const SUB_PING: u8 = 6;
const SUB_PONG: u8 = 7;

fn wrap_wire(kind: u8, version: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + NODE_HEAD + body.len());
    let word = ((NODE_HEAD + body.len()) as u32) | NODE_FRAME;
    out.extend_from_slice(&word.to_le_bytes());
    out.push(kind);
    out.push(version);
    out.extend_from_slice(&zr_base::crc32c(body).to_le_bytes());
    out.extend_from_slice(body);
    out
}

fn push_lanes(out: &mut Vec<u8>, lanes: [(u32, u32); 3]) {
    for (qp, psn) in lanes {
        out.extend_from_slice(&qp.to_le_bytes());
        out.extend_from_slice(&psn.to_le_bytes());
    }
}

fn offer_body(
    session_id: u64,
    link_layer: u8,
    active_mtu: u8,
    lanes: [(u32, u32); 3],
    sealing: u8,
    software: u8,
) -> Vec<u8> {
    let mut b = Vec::with_capacity(71);
    b.push(SUB_OFFER);
    b.extend_from_slice(&session_id.to_le_bytes());
    b.push(link_layer);
    b.extend_from_slice(&[0xab; 16]);
    b.extend_from_slice(&7u16.to_le_bytes());
    b.push(active_mtu);
    push_lanes(&mut b, lanes);
    b.push(sealing);
    b.push(software);
    b.extend_from_slice(&[0x11; 16]);
    b
}

fn accept_body(
    session_id: u64,
    link_layer: u8,
    active_mtu: u8,
    lanes: [(u32, u32); 3],
    sealed: u8,
) -> Vec<u8> {
    let mut b = Vec::with_capacity(70);
    b.push(SUB_ACCEPT);
    b.extend_from_slice(&session_id.to_le_bytes());
    b.push(link_layer);
    b.extend_from_slice(&[0xcd; 16]);
    b.extend_from_slice(&9u16.to_le_bytes());
    b.push(active_mtu);
    push_lanes(&mut b, lanes);
    b.push(sealed);
    b.extend_from_slice(&[0x22; 16]);
    b
}

fn no_body(session_id: u64, reason: u8) -> Vec<u8> {
    let mut b = Vec::with_capacity(10);
    b.push(SUB_NO);
    b.extend_from_slice(&session_id.to_le_bytes());
    b.push(reason);
    b
}

fn switch_body(session_id: u64, lane: u8) -> Vec<u8> {
    let mut b = Vec::with_capacity(10);
    b.push(SUB_SWITCH);
    b.extend_from_slice(&session_id.to_le_bytes());
    b.push(lane);
    b
}

fn down_body(session_id: u64, flags: u8, delivered: [u64; 3]) -> Vec<u8> {
    let mut b = Vec::with_capacity(34);
    b.push(SUB_DOWN);
    b.extend_from_slice(&session_id.to_le_bytes());
    b.push(flags);
    for count in delivered {
        b.extend_from_slice(&count.to_le_bytes());
    }
    b
}

fn ping_body(session_id: u64, seq: u32, go: u8, payload: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(14 + payload.len());
    b.push(SUB_PING);
    b.extend_from_slice(&session_id.to_le_bytes());
    b.extend_from_slice(&seq.to_le_bytes());
    b.push(go);
    b.extend_from_slice(payload);
    b
}

fn pong_body(session_id: u64, seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(13 + payload.len());
    b.push(SUB_PONG);
    b.extend_from_slice(&session_id.to_le_bytes());
    b.extend_from_slice(&seq.to_le_bytes());
    b.extend_from_slice(payload);
    b
}

/// Runs one fuzz input against the kind-5 control-frame and probe decoders.
pub fn run(data: &[u8]) {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    imp::run(data);
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    let _ = data;
}

/// Cross-platform seed corpus hand-encoded in kind-5 wire format covering all
/// seven sub-kinds, unknown sub-kinds, a newer kind version, multi-frame
/// streams, a probe payload, and malformed neighbors.
pub fn seeds() -> Vec<Vec<u8>> {
    let lanes = [(11, 0x0012_3456), (12, 0x0065_4321), (13, 0x00ff_ffff)];
    let offer = wrap_wire(
        KIND_RDMA,
        KIND_VERSION,
        &offer_body(0x0102_0304_0506_0708, 1, 3, lanes, 0, 1),
    );
    let accept = wrap_wire(
        KIND_RDMA,
        KIND_VERSION,
        &accept_body(0x0102_0304_0506_0708, 0, 5, lanes, 1),
    );
    let no = wrap_wire(KIND_RDMA, KIND_VERSION, &no_body(42, 6));
    let switch = wrap_wire(KIND_RDMA, KIND_VERSION, &switch_body(42, 2));
    let down = wrap_wire(KIND_RDMA, KIND_VERSION, &down_body(42, 0, [100, 200, 300]));
    let down_unknown = wrap_wire(KIND_RDMA, KIND_VERSION, &down_body(99, 1, [0, 0, 0]));
    let ping = wrap_wire(KIND_RDMA, KIND_VERSION, &ping_body(77, 127, 1, &[0x5a; 32]));
    let pong = wrap_wire(KIND_RDMA, KIND_VERSION, &pong_body(77, 127, &[0x5a; 32]));
    let unknown_sub = wrap_wire(KIND_RDMA, KIND_VERSION, &[99, 1, 2, 3, 4]);

    let mut ext_switch = switch_body(42, 1);
    ext_switch.extend_from_slice(&[0xee, 0xff]);
    let newer_ver = wrap_wire(KIND_RDMA, 2, &ext_switch);

    let mut stream = Vec::new();
    for frame in [&offer, &accept, &switch, &ping, &pong, &down] {
        stream.extend_from_slice(frame);
    }

    // Valid 44-byte ProbePayload (nonce_a, nonce_b, cluster_id, sender, receiver).
    let mut probe = Vec::with_capacity(44);
    probe.extend_from_slice(&[0x12; 16]);
    probe.extend_from_slice(&[0x34; 16]);
    probe.extend_from_slice(&99u64.to_le_bytes());
    probe.extend_from_slice(&0u16.to_le_bytes());
    probe.extend_from_slice(&1u16.to_le_bytes());

    // Malformed neighbors.
    let truncated_offer = offer[..offer.len() - 1].to_vec();
    let mut not_node_frame = switch.clone();
    not_node_frame[3] &= 0x7f;
    let wrong_kind = wrap_wire(4, KIND_VERSION, &switch_body(42, 2));
    let zero_version = wrap_wire(KIND_RDMA, 0, &switch_body(42, 2));
    let mut bad_crc = switch.clone();
    *bad_crc.last_mut().expect("non-empty frame") ^= 1;
    let bad_psn = wrap_wire(
        KIND_RDMA,
        KIND_VERSION,
        &offer_body(1, 1, 3, [(1, 0x0100_0000), (2, 0), (3, 0)], 0, 0),
    );
    let bad_mtu = wrap_wire(KIND_RDMA, KIND_VERSION, &offer_body(1, 1, 0, lanes, 0, 0));
    let bad_link_layer = wrap_wire(KIND_RDMA, KIND_VERSION, &offer_body(1, 3, 3, lanes, 0, 0));
    let bad_sealing = wrap_wire(KIND_RDMA, KIND_VERSION, &offer_body(1, 1, 3, lanes, 3, 0));
    let bad_lane = wrap_wire(KIND_RDMA, KIND_VERSION, &switch_body(1, 3));
    let bad_down_flags = wrap_wire(KIND_RDMA, KIND_VERSION, &down_body(1, 0x02, [0, 0, 0]));
    let bad_ping_len = wrap_wire(KIND_RDMA, KIND_VERSION, &ping_body(1, 1, 0, &[0u8; 257]));
    let bad_ping_bool = wrap_wire(KIND_RDMA, KIND_VERSION, &ping_body(1, 1, 2, &[]));
    let empty_body = wrap_wire(KIND_RDMA, KIND_VERSION, &[]);

    vec![
        offer,
        accept,
        no,
        switch,
        down,
        down_unknown,
        ping,
        pong,
        unknown_sub,
        newer_ver,
        stream,
        probe,
        truncated_offer,
        not_node_frame,
        wrong_kind,
        zero_version,
        bad_crc,
        bad_psn,
        bad_mtu,
        bad_link_layer,
        bad_sealing,
        bad_lane,
        bad_down_flags,
        bad_ping_len,
        bad_ping_bool,
        empty_body,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_control_frame_seed_runs_and_uses_valid_framing() {
        let corpus = seeds();
        assert_eq!(corpus.len(), 26);
        for seed in &corpus {
            run(seed);
        }
        // Check hand-encoded valid seeds 0..=9 carry kind-5 header + valid CRC.
        for seed in &corpus[..10] {
            let word = u32::from_le_bytes([seed[0], seed[1], seed[2], seed[3]]);
            assert_ne!(word & NODE_FRAME, 0);
            assert_eq!((word & !NODE_FRAME) as usize, seed.len() - 4);
            assert_eq!(seed[4], KIND_RDMA);
            assert!(seed[5] >= 1);
            let crc = u32::from_le_bytes([seed[6], seed[7], seed[8], seed[9]]);
            assert_eq!(crc, zr_base::crc32c(&seed[10..]));
        }
    }

    #[test]
    fn empty_and_truncated_inputs_do_not_panic() {
        run(&[]);
        run(&[0]);
        run(&[0x80]);
        run(&[0xff; 64]);
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[test]
    fn hand_encoded_seeds_match_control_frame_errors_and_round_trips() {
        use zr_runtime::rdma::control::{ControlError, ControlFrame, Decoded};

        let corpus = seeds();
        for seed in &corpus[..8] {
            let (decoded, consumed) = ControlFrame::decode_wire(seed, 65_536).expect("valid seed");
            assert_eq!(consumed, seed.len());
            let Decoded::Frame(frame) = decoded else {
                panic!("expected known control frame");
            };
            assert_eq!(frame.to_wire(), *seed);
        }
        assert_eq!(
            ControlFrame::decode_wire(&corpus[8], 65_536),
            Ok((Decoded::UnknownSubKind(99), corpus[8].len()))
        );
        assert!(matches!(
            ControlFrame::decode_wire(&corpus[9], 65_536),
            Ok((Decoded::Frame(ControlFrame::Switch { .. }), _))
        ));
        assert_eq!(
            ControlFrame::decode_wire(&corpus[12], 65_536),
            Err(ControlError::Truncated)
        );
        assert_eq!(
            ControlFrame::decode_wire(&corpus[13], 65_536),
            Err(ControlError::NotNodeFrame)
        );
        assert_eq!(
            ControlFrame::decode_wire(&corpus[14], 65_536),
            Err(ControlError::WrongKind(4))
        );
        assert_eq!(
            ControlFrame::decode_wire(&corpus[15], 65_536),
            Err(ControlError::ZeroVersion)
        );
        assert!(matches!(
            ControlFrame::decode_wire(&corpus[16], 65_536),
            Err(ControlError::BadCrc { .. })
        ));
        assert_eq!(
            ControlFrame::decode_wire(&corpus[17], 65_536),
            Err(ControlError::BadPsn(0x0100_0000))
        );
        assert_eq!(
            ControlFrame::decode_wire(&corpus[18], 65_536),
            Err(ControlError::BadMtu(0))
        );
        assert_eq!(
            ControlFrame::decode_wire(&corpus[19], 65_536),
            Err(ControlError::BadLinkLayer(3))
        );
        assert_eq!(
            ControlFrame::decode_wire(&corpus[20], 65_536),
            Err(ControlError::BadSealing(3))
        );
        assert_eq!(
            ControlFrame::decode_wire(&corpus[21], 65_536),
            Err(ControlError::BadLane(3))
        );
        assert_eq!(
            ControlFrame::decode_wire(&corpus[22], 65_536),
            Err(ControlError::BadDownFlags(0x02))
        );
        assert_eq!(
            ControlFrame::decode_wire(&corpus[23], 65_536),
            Err(ControlError::PingPayloadTooLong(257))
        );
        assert_eq!(
            ControlFrame::decode_wire(&corpus[24], 65_536),
            Err(ControlError::BadBool(2))
        );
        assert_eq!(
            ControlFrame::decode_wire(&corpus[25], 65_536),
            Err(ControlError::EmptyBody)
        );
    }
}
