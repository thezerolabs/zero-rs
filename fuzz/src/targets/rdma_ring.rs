//! `fuzz_rdma_ring`: RDMA fragment reader and receive-buffer postings across
//! three traffic lanes, sealed with a fixed test key or unsealed, driven
//! through the in-process fault-injecting verbs stand-in.
//!
//! Properties checked on every completion:
//! 1. No panic on any input or completion sequence.
//! 2. No loan outside a posted-and-completed buffer of the slot's current pair
//!    (checked against generation, queue pair number, buffer index, and length).
//! 3. Every message delivered was framed whole, within `max_message`, named the
//!    expected peer at bytes 13..15, and belonged to a fragment that passed an
//!    independent integrity and header check.
//! 4. After any failed check on any lane, nothing more of that session is
//!    delivered and no further credits are accepted.
//! 5. Reported credits never exceed the receive buffers posted.

#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod imp {
    use std::collections::BTreeSet;
    use std::time::Instant;

    use zr_io::rdma::buffers::{BOUND, FRAGMENT, Outcome, Owner, Posting, Shape, State, WorkId};
    use zr_io::rdma::frame::{
        CREDIT_MASK, Cursor, FLAG_SEALED, FrameError, HEADER_LEN, Header, Immediate, Kind, Lane,
        MIN_MESSAGE_LEN, Parsed, Reader, RecordingSeal, SENDER_AT, Seal, TAG_LEN, VERSION, Writer,
        associated_data, fragment_crc, min_fragment_len, sender_of,
    };
    use zr_io::rdma::stand_in::{CompletionSpec, Fabric, ReceiveSpec};

    use crate::input::{Input, Script};

    const SESSION_LOW: u32 = 0x4242_1337;
    const PEER: u16 = 7;
    const TEST_KEY: u64 = 0x0123_4567_89ab_cdef;
    const EPOCH_LEN: u64 = 8;
    const MAX_STEPS: usize = 48;
    const MAX_MSG_CAP: usize = 65_536;

    const FUZZ_SHAPE: Shape = Shape {
        recv: 4,
        send: 2,
        inline: 64,
    };

    const OP_INJECT_RECEIVE: u8 = 0;
    const OP_INJECT_COMPLETION: u8 = 1;
    const OP_REOPEN_PAIR: u8 = 2;
    const OP_RELEASE_STALE: u8 = 3;
    const OP_WRITER_FRAGMENT: u8 = 4;

    struct Harness {
        sealed: bool,
        session_low: u32,
        peer: u16,
        max_message: usize,
        session_ended: bool,
        fabric: Fabric,
        owner: Owner<zr_io::rdma::stand_in::StandIn>,
        slots: [u16; 3],
        open_posting: [Option<Posting>; 3],
        posted: [BTreeSet<(u32, u32, u16)>; 3],
        buffers_posted: [u64; 3],
        buffers_completed: [u64; 3],
        credits_reported: [u64; 3],
        reads_seen: u64,
        readers: [Reader; 3],
        open_seals: [RecordingSeal; 3],
        shadow_seals: [RecordingSeal; 3],
        shadow_send: [Option<u64>; 3],
        shadow_stream: [Vec<u8>; 3],
        shadow_delivered: [Vec<u8>; 3],
        writers: [Writer; 3],
        send_seals: [RecordingSeal; 3],
    }

    impl Harness {
        fn new(
            sealed: bool,
            session_low: u32,
            peer: u16,
            max_message: usize,
            seed: u64,
            interleave: bool,
        ) -> Self {
            let fabric = Fabric::new(seed);
            fabric.with_faults(|f| {
                f.interleave_pairs = interleave;
                f.keep_destroyed_completions = true;
            });
            let mut owner = Owner::open(fabric.stand_in(), "sim0", 1).expect("open stand-in");
            let mut slots = [0u16; 3];
            let mut open_posting = [None; 3];
            let mut posted = [const { BTreeSet::new() }; 3];
            let mut buffers_posted = [0u64; 3];

            for lane in Lane::ALL {
                let idx = lane.index();
                let slot = owner.add_slot(FUZZ_SHAPE).expect("add fuzz slot");
                slots[idx] = slot;
                let posting = owner.create_pair(slot).expect("create initial pair");
                open_posting[idx] = Some(posting);
                let count = owner.post_receives(slot).expect("post initial receives");
                buffers_posted[idx] += count as u64;
                for buf in 0..FUZZ_SHAPE.recv {
                    if owner.state(slot, buf) == State::Posted(posting) {
                        posted[idx].insert((posting.generation, posting.qp_num, buf));
                    }
                }
            }

            let readers =
                Lane::ALL.map(|lane| Reader::new(session_low, lane, sealed, peer, max_message));
            let open_seals = Lane::ALL
                .map(|lane| RecordingSeal::unrecorded(TEST_KEY ^ lane.as_u8() as u64, EPOCH_LEN));
            let shadow_seals = Lane::ALL
                .map(|lane| RecordingSeal::unrecorded(TEST_KEY ^ lane.as_u8() as u64, EPOCH_LEN));
            let writers = Lane::ALL.map(|lane| Writer::new(session_low, lane, sealed));
            let send_seals = Lane::ALL
                .map(|lane| RecordingSeal::unrecorded(TEST_KEY ^ lane.as_u8() as u64, EPOCH_LEN));

            Self {
                sealed,
                session_low,
                peer,
                max_message,
                session_ended: false,
                fabric,
                owner,
                slots,
                open_posting,
                posted,
                buffers_posted,
                buffers_completed: [0; 3],
                credits_reported: [0; 3],
                reads_seen: 0,
                readers,
                open_seals,
                shadow_seals,
                shadow_send: [Some(0); 3],
                shadow_stream: [const { Vec::new() }; 3],
                shadow_delivered: [const { Vec::new() }; 3],
                writers,
                send_seals,
            }
        }

        fn end_session(&mut self) {
            self.session_ended = true;
            for reader in &mut self.readers {
                reader.end();
            }
        }

        fn is_live_posted(&self, slot: u16, generation: u32, qp_num: u32, buffer: u16) -> bool {
            let idx = usize::from(slot);
            idx < 3 && self.posted[idx].contains(&(generation, qp_num, buffer))
        }

        fn sync_posted(&mut self, idx: usize) {
            let slot = self.slots[idx];
            self.posted[idx].clear();
            for buf in 0..FUZZ_SHAPE.recv {
                if let State::Posted(p) = self.owner.state(slot, buf) {
                    self.posted[idx].insert((p.generation, p.qp_num, buf));
                }
            }
        }

        fn poll_all(&mut self, repost_after_read: bool) {
            loop {
                let mut sync_idx = None;
                let mut should_end = false;
                {
                    let Some((comp, outcome)) =
                        self.owner.poll().expect("stand-in poll never fails")
                    else {
                        break;
                    };
                    match outcome {
                        Outcome::Filled(filled) => {
                            let id = WorkId::unpack(comp.wr_id());
                            let idx = usize::from(id.slot);
                            assert!(idx < 3, "loaned slot {idx} out of range");
                            assert!(comp.is_success(), "non-success completion was lent");
                            assert!(
                                comp.byte_len() <= FRAGMENT,
                                "completion byte_len {} exceeded FRAGMENT",
                                comp.byte_len()
                            );
                            let posting = filled.posting();
                            assert_eq!(
                                self.open_posting[idx],
                                Some(posting),
                                "loaned buffer did not belong to the slot's current open posting"
                            );
                            assert_eq!(comp.qp_num(), posting.qp_num);
                            assert_eq!(id.generation, posting.generation);
                            assert!(id.buffer < FUZZ_SHAPE.recv);
                            assert!(
                                self.posted[idx].remove(&(
                                    posting.generation,
                                    posting.qp_num,
                                    id.buffer
                                )),
                                "buffer ({}, {}, {}) lent without being posted",
                                posting.generation,
                                posting.qp_num,
                                id.buffer
                            );

                            let bytes = filled.bytes();
                            assert_eq!(bytes.len(), comp.byte_len() as usize);
                            self.buffers_completed[idx] += 1;
                            assert!(
                                self.buffers_completed[idx] <= self.buffers_posted[idx],
                                "completed receives exceeded buffers posted"
                            );
                            let immediate = filled.immediate();
                            let was_ended = self.session_ended;
                            let prev_credits = self.readers[idx].credits();

                            let use_in_place = self.reads_seen & 1 == 1;
                            self.reads_seen += 1;
                            let seal_arg = self
                                .sealed
                                .then_some(&mut self.open_seals[idx] as &mut dyn Seal);
                            let result = if use_in_place {
                                let mut copy = bytes.to_vec();
                                self.readers[idx].read_in_place(&mut copy, immediate, seal_arg)
                            } else {
                                self.readers[idx].read(bytes, immediate, seal_arg)
                            };

                            let mut failed = false;
                            match result {
                                Ok(parsed) => {
                                    assert!(
                                        !was_ended,
                                        "fragment accepted after session had already ended"
                                    );
                                    verify_accepted(
                                        self.sealed,
                                        self.session_low,
                                        Lane::ALL[idx],
                                        self.peer,
                                        self.max_message,
                                        bytes,
                                        immediate,
                                        &parsed,
                                        &self.readers[idx],
                                        &mut self.shadow_seals[idx],
                                        &mut self.shadow_send[idx],
                                        &mut self.shadow_stream[idx],
                                        &mut self.shadow_delivered[idx],
                                    );
                                }
                                Err(err) => {
                                    assert_eq!(
                                        self.readers[idx].credits(),
                                        prev_credits,
                                        "credits updated despite rejected fragment ({err})"
                                    );
                                    assert!(self.readers[idx].is_ended());
                                    if was_ended {
                                        assert_eq!(err, FrameError::SessionEnded);
                                    }
                                    failed = true;
                                }
                            }

                            if repost_after_read {
                                if filled.repost().unwrap_or(false) {
                                    self.buffers_posted[idx] += 1;
                                    self.credits_reported[idx] += 1;
                                    assert!(
                                        self.credits_reported[idx] <= self.buffers_completed[idx],
                                        "credits reported exceeded completed receives"
                                    );
                                    assert!(
                                        self.credits_reported[idx] <= self.buffers_posted[idx],
                                        "credits reported exceeded buffers posted"
                                    );
                                    self.posted[idx].insert((
                                        posting.generation,
                                        posting.qp_num,
                                        id.buffer,
                                    ));
                                }
                            } else {
                                drop(filled);
                            }

                            if failed {
                                should_end = true;
                            }
                        }
                        Outcome::Freed(_) => {
                            let id = WorkId::unpack(comp.wr_id());
                            let idx = usize::from(id.slot);
                            if idx < 3 {
                                sync_idx = Some(idx);
                            }
                        }
                        Outcome::Marker | Outcome::Stale => {
                            let id = WorkId::unpack(comp.wr_id());
                            let idx = usize::from(id.slot);
                            if idx < 3
                                && comp.is_success()
                                && comp.byte_len() > FRAGMENT
                                && self.open_posting[idx].is_some_and(|p| {
                                    p.generation == id.generation && p.qp_num == comp.qp_num()
                                })
                            {
                                sync_idx = Some(idx);
                                should_end = true;
                            }
                        }
                    }
                }
                if let Some(idx) = sync_idx {
                    self.sync_posted(idx);
                }
                if should_end {
                    self.end_session();
                }
            }
            for idx in 0..3 {
                assert!(self.credits_reported[idx] <= self.buffers_completed[idx]);
                assert!(self.buffers_completed[idx] <= self.buffers_posted[idx]);
                assert!(self.credits_reported[idx] <= self.buffers_posted[idx]);
                assert!(self.readers[idx].credits() <= CREDIT_MASK);
            }
        }

        fn reopen_pair(&mut self, idx: usize, past_bound: bool) {
            let slot = self.slots[idx];
            let Some(old) = self.open_posting[idx].take() else {
                return;
            };
            let now = Instant::now();
            if past_bound {
                self.fabric.with_faults(|f| f.lose_flushes = true);
                self.owner.close(slot);
                let _ = self.owner.hand_over(slot, old.generation, now);
                let _ = self.owner.drain(now + BOUND);
                self.fabric.with_faults(|f| f.lose_flushes = false);
                self.poll_all(false);
            } else {
                self.owner.close(slot);
                let _ = self.owner.hand_over(slot, old.generation, now);
                self.poll_all(false);
                let _ = self.owner.drain(now);
            }
            self.sync_posted(idx);
            if let Ok(new_posting) = self.owner.create_pair(slot) {
                self.open_posting[idx] = Some(new_posting);
                if let Ok(count) = self.owner.post_receives(slot) {
                    self.buffers_posted[idx] += count as u64;
                }
                self.sync_posted(idx);
            }
        }

        fn finish(self) {
            // Ensure no fault delays teardown beyond flushes.
            self.fabric.with_faults(|f| {
                f.lose_flushes = false;
                f.hold_flushes = false;
                f.stall_all = false;
                f.destroy_fails = false;
                f.dereg_fails = false;
            });
            let _ = self.owner.stop();
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "independent shadow verifier keeping every checked invariant explicit"
    )]
    fn verify_accepted(
        sealed: bool,
        session_low: u32,
        lane: Lane,
        peer: u16,
        max_message: usize,
        bytes: &[u8],
        immediate: Option<u32>,
        parsed: &Parsed,
        reader: &Reader,
        shadow_seal: &mut RecordingSeal,
        shadow_send: &mut Option<u64>,
        shadow_stream: &mut Vec<u8>,
        shadow_delivered: &mut Vec<u8>,
    ) {
        let min = min_fragment_len(sealed);
        assert!(bytes.len() >= min && bytes.len() <= FRAGMENT as usize);
        let raw_hdr: &[u8; HEADER_LEN] = bytes[..HEADER_LEN].try_into().expect("header checked");
        let hdr = Header::decode(raw_hdr);
        assert_eq!(hdr.version, VERSION);
        assert_eq!(hdr.flags, if sealed { FLAG_SEALED } else { 0 });
        assert_eq!(hdr.lane, lane.as_u8());
        assert_eq!(hdr.session_low, session_low);
        assert_eq!(Some(hdr.send_number), *shadow_send);
        assert_eq!(parsed.send_number(), hdr.send_number);
        *shadow_send = hdr.send_number.checked_add(1);

        let raw_imm = immediate.expect("accepted fragment carried immediate");
        let imm = Immediate::unpack(raw_imm);
        let kind = Kind::from_u8(hdr.kind).expect("accepted fragment has valid kind");
        assert_eq!(imm.kind, kind);
        assert_eq!(parsed.credits(), imm.credits);
        assert_eq!(reader.credits(), imm.credits);

        let payload_len = hdr.payload_len as usize;
        assert!(payload_len <= bytes.len() - min);
        let payload_end = HEADER_LEN + payload_len;

        let plain = if sealed {
            assert_eq!(hdr.crc, 0);
            let aad = associated_data(raw_hdr, raw_imm);
            let tag: &[u8; TAG_LEN] = bytes[payload_end..payload_end + TAG_LEN]
                .try_into()
                .expect("tag checked");
            let mut copy = bytes[HEADER_LEN..payload_end].to_vec();
            shadow_seal
                .open(hdr.send_number, &aad, &mut copy, tag)
                .expect("shadow seal agrees with reader");
            copy
        } else {
            let computed = fragment_crc(raw_hdr, raw_imm, &bytes[HEADER_LEN..payload_end]);
            assert_eq!(computed, hdr.crc);
            bytes[HEADER_LEN..payload_end].to_vec()
        };

        match parsed {
            Parsed::CreditOnly { .. } => {
                assert_eq!(kind, Kind::CreditOnly);
                assert_eq!(payload_len, 0);
            }
            Parsed::Probe { payload, .. } => {
                assert_eq!(kind, Kind::Probe);
                assert_eq!(payload, &plain);
            }
            Parsed::ProbeAnswer { payload, .. } => {
                assert_eq!(kind, Kind::ProbeAnswer);
                assert_eq!(payload, &plain);
            }
            Parsed::Data { messages, .. } => {
                assert_eq!(kind, Kind::Data);
                shadow_stream.extend_from_slice(&plain);
                for msg in messages {
                    assert!(!msg.is_empty());
                    assert!(msg.len() <= max_message);
                    assert!(msg.len() >= MIN_MESSAGE_LEN);
                    assert_eq!(sender_of(msg), Some(peer));
                    shadow_delivered.extend_from_slice(&(msg.len() as u32).to_le_bytes());
                    shadow_delivered.extend_from_slice(msg);
                }
                assert!(
                    shadow_stream.starts_with(shadow_delivered),
                    "delivered messages diverge from authenticated fragment stream"
                );
                let matched = shadow_delivered.len();
                shadow_stream.drain(..matched);
                shadow_delivered.clear();
            }
        }
    }

    pub fn run(data: &[u8]) {
        let mut input = Input::new(data);
        let flags = input.byte();
        let sealed = (flags & 1) != 0;
        let interleave = (flags & 2) != 0;
        let custom_session = (flags & 4) != 0;
        let session_low = if custom_session {
            input.u32()
        } else {
            SESSION_LOW
        };
        let raw_max = usize::from(input.u16());
        let max_message = raw_max.clamp(MIN_MESSAGE_LEN, MAX_MSG_CAP);
        let seed = u64::from(input.u32());

        let mut h = Harness::new(sealed, session_low, PEER, max_message, seed, interleave);
        let mut buf = [0u8; 2048];

        for _ in 0..MAX_STEPS {
            if input.is_empty() {
                break;
            }
            let op = input.byte() % 5;
            let idx = input.below(3);
            let repost = input.bool();
            match op {
                OP_INJECT_RECEIVE => {
                    let ctrl = input.byte();
                    let has_imm = (ctrl & 1) != 0;
                    let custom_len = (ctrl & 2) != 0;
                    let custom_status = (ctrl & 4) != 0;
                    let wrong_qp = (ctrl & 8) != 0;
                    let wrong_gen = (ctrl & 16) != 0;

                    let immediate = has_imm.then(|| input.u32());
                    let byte_len = custom_len.then(|| input.u32());
                    let status = if custom_status {
                        u32::from(input.byte())
                    } else {
                        0
                    };
                    let override_qp_num = wrong_qp.then(|| input.u32());
                    let override_wr_id = wrong_gen.then(|| input.u64());
                    let payload = input.piece();

                    if let Some(posting) = h.open_posting[idx]
                        && let Some(front_wr_id) = h.fabric.front_recv_wr_id(posting.qp_num)
                    {
                        let eff_wr_id = override_wr_id.unwrap_or(front_wr_id);
                        let eff_qp = override_qp_num.unwrap_or(posting.qp_num);
                        let eff_id = WorkId::unpack(eff_wr_id);
                        // Do not forge a completion aliasing a different live posted
                        // receive buffer that the stand-in has not dequeued.
                        let aliases_other_live = (eff_wr_id != front_wr_id
                            || eff_qp != posting.qp_num)
                            && h.is_live_posted(
                                eff_id.slot,
                                eff_id.generation,
                                eff_qp,
                                eff_id.buffer,
                            );
                        if !aliases_other_live {
                            let _ = h.fabric.inject_receive(
                                posting.qp_num,
                                payload,
                                ReceiveSpec {
                                    byte_len,
                                    immediate,
                                    status,
                                    override_wr_id,
                                    override_qp_num,
                                },
                            );
                        }
                    }
                    h.poll_all(repost);
                }
                OP_INJECT_COMPLETION => {
                    let generation = input.u32();
                    let slot = input.u16();
                    let buffer = input.u16();
                    let qp_num = input.u32();
                    let status = u32::from(input.byte());
                    let receive = input.bool();
                    let byte_len = input.u32();
                    let immediate = input.bool().then(|| input.u32());
                    // Only inject synthetic completions that do not falsely complete a
                    // receive buffer still held posted inside the stand-in.
                    if !h.is_live_posted(slot, generation, qp_num, buffer) {
                        h.fabric.inject_completion(
                            h.owner.cq(),
                            CompletionSpec {
                                wr_id: WorkId {
                                    generation,
                                    slot,
                                    buffer,
                                }
                                .pack(),
                                status,
                                qp_num,
                                receive,
                                byte_len,
                                immediate,
                            },
                        );
                    }
                    h.poll_all(repost);
                }
                OP_REOPEN_PAIR => {
                    let past_bound = input.bool();
                    h.reopen_pair(idx, past_bound);
                }
                OP_RELEASE_STALE => {
                    let _ = h.fabric.release_stale_completions();
                    h.poll_all(repost);
                }
                OP_WRITER_FRAGMENT => {
                    let kind = Kind::ALL[input.below(4)];
                    let mutation = input.byte() % 8;
                    let credits = input.u32() & CREDIT_MASK;
                    let body = input.piece();

                    if h.writers[idx].is_closed() {
                        continue;
                    }
                    let seal_arg = h.sealed.then_some(&mut h.send_seals[idx] as &mut dyn Seal);

                    let written = match kind {
                        Kind::CreditOnly => {
                            h.writers[idx].write_credit_only(&mut buf, credits, seal_arg)
                        }
                        Kind::Probe => {
                            let take = body.len().min(1024);
                            h.writers[idx].write_probe(&body[..take], credits, &mut buf, seal_arg)
                        }
                        Kind::ProbeAnswer => {
                            let take = body.len().min(1024);
                            h.writers[idx].write_probe_answer(
                                &body[..take],
                                credits,
                                &mut buf,
                                seal_arg,
                            )
                        }
                        Kind::Data => {
                            let msg_len = body.len().clamp(MIN_MESSAGE_LEN, 1024);
                            let mut msg = vec![0x41u8; msg_len];
                            let copy = body.len().min(msg_len);
                            msg[..copy].copy_from_slice(&body[..copy]);
                            msg[SENDER_AT..MIN_MESSAGE_LEN].copy_from_slice(&h.peer.to_le_bytes());
                            let cap_extra = usize::from(input.byte()).max(1);
                            let limit = (min_fragment_len(h.sealed) + cap_extra).min(buf.len());
                            let mut cursor = Cursor::default();
                            let w = h.writers[idx].write_data(
                                core::slice::from_ref(&msg),
                                &mut cursor,
                                &mut buf[..limit],
                                credits,
                                seal_arg,
                            );
                            if let Ok(first) = w
                                && let Some(posting) = h.open_posting[idx]
                            {
                                let (mut wire, mut imm, mut blen) = (
                                    buf[..first.len as usize].to_vec(),
                                    Some(first.immediate),
                                    None,
                                );
                                mutate_wire(mutation, &mut input, &mut wire, &mut imm, &mut blen);
                                let _ = h.fabric.inject_receive(
                                    posting.qp_num,
                                    &wire,
                                    ReceiveSpec {
                                        byte_len: blen,
                                        immediate: imm,
                                        ..ReceiveSpec::default()
                                    },
                                );
                                h.poll_all(repost);
                                // Emit remaining split pieces when unmutated (bounded for speed).
                                for _ in 0..32 {
                                    if mutation != 0
                                        || cursor.is_done(1)
                                        || h.writers[idx].is_closed()
                                    {
                                        break;
                                    }
                                    let next_seal =
                                        h.sealed.then_some(&mut h.send_seals[idx] as &mut dyn Seal);
                                    let Ok(cont) = h.writers[idx].write_data(
                                        core::slice::from_ref(&msg),
                                        &mut cursor,
                                        &mut buf[..limit],
                                        credits,
                                        next_seal,
                                    ) else {
                                        break;
                                    };
                                    if !h.fabric.inject_receive(
                                        posting.qp_num,
                                        &buf[..cont.len as usize],
                                        ReceiveSpec {
                                            immediate: Some(cont.immediate),
                                            ..ReceiveSpec::default()
                                        },
                                    ) {
                                        break;
                                    }
                                    h.poll_all(true);
                                }
                            }
                            continue;
                        }
                    };

                    if let Ok(w) = written
                        && let Some(posting) = h.open_posting[idx]
                    {
                        let mut wire = buf[..w.len as usize].to_vec();
                        let mut imm = Some(w.immediate);
                        let mut blen = None;
                        mutate_wire(mutation, &mut input, &mut wire, &mut imm, &mut blen);
                        let _ = h.fabric.inject_receive(
                            posting.qp_num,
                            &wire,
                            ReceiveSpec {
                                byte_len: blen,
                                immediate: imm,
                                ..ReceiveSpec::default()
                            },
                        );
                    }
                    h.poll_all(repost);
                }
                _ => unreachable!(),
            }
        }

        h.finish();
    }

    fn mutate_wire(
        mutation: u8,
        input: &mut Input<'_>,
        wire: &mut Vec<u8>,
        imm: &mut Option<u32>,
        blen: &mut Option<u32>,
    ) {
        match mutation {
            0 => {}
            1 => {
                if !wire.is_empty() {
                    let at = input.below(wire.len());
                    wire[at] ^= input.byte().max(1);
                }
            }
            2 => {
                if let Some(raw) = *imm {
                    let kind_bits = raw & !CREDIT_MASK;
                    let delta = u32::from(input.byte().max(1));
                    *imm = Some(kind_bits | (raw.wrapping_add(delta) & CREDIT_MASK));
                }
            }
            3 => {
                if wire.len() >= HEADER_LEN {
                    wire[3] ^= FLAG_SEALED;
                    if (wire[3] & FLAG_SEALED) == 0 {
                        let hdr: [u8; HEADER_LEN] =
                            wire[..HEADER_LEN].try_into().expect("header checked");
                        let plen =
                            u32::from_le_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]) as usize;
                        let end = HEADER_LEN.saturating_add(plen).min(wire.len());
                        let crc = fragment_crc(&hdr, imm.unwrap_or(0), &wire[HEADER_LEN..end]);
                        wire[28..32].copy_from_slice(&crc.to_le_bytes());
                    }
                }
            }
            4 => {
                let short = input.below(48);
                wire.truncate(short);
            }
            5 => {
                *blen = Some(FRAGMENT + 1 + u32::from(input.byte()));
            }
            6 => {
                *imm = None;
            }
            _ => {
                if let Some(raw) = *imm {
                    let next_kind = ((raw >> 30) + 1) & 3;
                    *imm = Some((next_kind << 30) | (raw & CREDIT_MASK));
                }
            }
        }
    }

    fn seed_header(script: &mut Script, sealed: bool, interleave: bool, max_msg: u16, seed: u32) {
        let flags = u8::from(sealed) | (u8::from(interleave) << 1);
        script.byte(flags).u16(max_msg).u32(seed);
    }

    fn push_inject_receive(
        script: &mut Script,
        lane: Lane,
        repost: bool,
        imm: Option<u32>,
        byte_len: Option<u32>,
        payload: &[u8],
    ) {
        let ctrl = u8::from(imm.is_some()) | (u8::from(byte_len.is_some()) << 1);
        script
            .byte(OP_INJECT_RECEIVE)
            .byte(lane.as_u8())
            .byte(u8::from(repost))
            .byte(ctrl);
        if let Some(v) = imm {
            script.u32(v);
        }
        if let Some(v) = byte_len {
            script.u32(v);
        }
        script.piece(payload);
    }

    fn make_peer_message(sender: u16, len: usize, fill: u8) -> Vec<u8> {
        let mut msg = vec![fill; len];
        msg[SENDER_AT..MIN_MESSAGE_LEN].copy_from_slice(&sender.to_le_bytes());
        msg
    }

    pub fn seeds() -> Vec<Vec<u8>> {
        let mut out = Vec::new();

        // 1. Valid multi-lane streams (packed + split + control fragments), unsealed and sealed.
        for sealed in [false, true] {
            let mut s = Script::new();
            seed_header(&mut s, sealed, true, 4096, 1 + u32::from(sealed));
            for lane in Lane::ALL {
                let mut w = Writer::new(SESSION_LOW, lane, sealed);
                let mut seal = RecordingSeal::unrecorded(TEST_KEY ^ lane.as_u8() as u64, EPOCH_LEN);
                let mut buf = [0u8; 128];

                let wp = w
                    .write_probe(
                        b"probe-proof",
                        1,
                        &mut buf,
                        sealed.then_some(&mut seal as &mut dyn Seal),
                    )
                    .expect("probe");
                push_inject_receive(
                    &mut s,
                    lane,
                    true,
                    Some(wp.immediate),
                    None,
                    &buf[..wp.len as usize],
                );

                let wa = w
                    .write_probe_answer(
                        b"answer-proof",
                        2,
                        &mut buf,
                        sealed.then_some(&mut seal as &mut dyn Seal),
                    )
                    .expect("probe answer");
                push_inject_receive(
                    &mut s,
                    lane,
                    true,
                    Some(wa.immediate),
                    None,
                    &buf[..wa.len as usize],
                );

                let wc = w
                    .write_credit_only(&mut buf, 3, sealed.then_some(&mut seal as &mut dyn Seal))
                    .expect("credit only");
                push_inject_receive(
                    &mut s,
                    lane,
                    true,
                    Some(wc.immediate),
                    None,
                    &buf[..wc.len as usize],
                );

                let msgs = [
                    make_peer_message(PEER, 18, 0x11),
                    make_peer_message(PEER, 22, 0x22),
                    make_peer_message(PEER, 90, 0x33),
                ];
                let mut cursor = Cursor::default();
                let mut small_buf = vec![0u8; min_fragment_len(sealed) + 29];
                let mut c = 4u32;
                while !cursor.is_done(msgs.len()) {
                    let wd = w
                        .write_data(
                            &msgs,
                            &mut cursor,
                            &mut small_buf,
                            c,
                            sealed.then_some(&mut seal as &mut dyn Seal),
                        )
                        .expect("data");
                    push_inject_receive(
                        &mut s,
                        lane,
                        true,
                        Some(wd.immediate),
                        None,
                        &small_buf[..wd.len as usize],
                    );
                    c += 1;
                }
            }
            out.push(s.build());
        }

        // 2. Empty (0 B) and short (1..=47 B) SENDs under every kind of immediate value.
        let short_fill = [0x55u8; 47];
        for sealed in [false, true] {
            for kind in Kind::ALL {
                for len in [0usize, 1, 15, 31, 32, 33, 47] {
                    let mut s = Script::new();
                    seed_header(&mut s, sealed, false, 1024, len as u32);
                    let imm = Immediate::new(kind, 1).pack();
                    push_inject_receive(
                        &mut s,
                        Lane::Protocol,
                        true,
                        Some(imm),
                        None,
                        &short_fill[..len],
                    );
                    out.push(s.build());
                }
            }
        }

        // 3. Mismatched sealed flag (both ways: unsealed with valid CRC in sealed session, and reverse).
        for session_sealed in [true, false] {
            let mut s = Script::new();
            seed_header(&mut s, session_sealed, false, 1024, 9);
            let mut w = Writer::new(SESSION_LOW, Lane::Protocol, !session_sealed);
            let mut seal = RecordingSeal::unrecorded(TEST_KEY, EPOCH_LEN);
            let msg = make_peer_message(PEER, 32, 0x77);
            let mut cursor = Cursor::default();
            let mut buf = [0u8; 128];
            let wr = w
                .write_data(
                    core::slice::from_ref(&msg),
                    &mut cursor,
                    &mut buf,
                    5,
                    (!session_sealed).then_some(&mut seal as &mut dyn Seal),
                )
                .expect("write mismatched");
            push_inject_receive(
                &mut s,
                Lane::Protocol,
                true,
                Some(wr.immediate),
                None,
                &buf[..wr.len as usize],
            );
            out.push(s.build());
        }

        // 4. Tampered credits in immediate value (sealed and unsealed).
        for sealed in [false, true] {
            let mut s = Script::new();
            seed_header(&mut s, sealed, false, 1024, 15);
            let mut w = Writer::new(SESSION_LOW, Lane::Control, sealed);
            let mut seal = RecordingSeal::unrecorded(TEST_KEY ^ 1, EPOCH_LEN);
            let mut buf = [0u8; 64];
            let wr = w
                .write_credit_only(&mut buf, 4, sealed.then_some(&mut seal as &mut dyn Seal))
                .expect("credit only");
            let forged = Immediate::new(Kind::CreditOnly, 5).pack();
            push_inject_receive(
                &mut s,
                Lane::Control,
                true,
                Some(forged),
                None,
                &buf[..wr.len as usize],
            );
            out.push(s.build());
        }

        // 5. Lying byte_len > FRAGMENT, zero message length, and oversized message length.
        {
            let mut s = Script::new();
            seed_header(&mut s, false, false, 64, 21);
            let imm = Immediate::new(Kind::CreditOnly, 1).pack();
            push_inject_receive(
                &mut s,
                Lane::Bulk,
                true,
                Some(imm),
                Some(FRAGMENT + 1),
                &[0u8; 32],
            );
            out.push(s.build());
        }
        for bad_len in [0u32, 65, u32::MAX] {
            let mut s = Script::new();
            seed_header(&mut s, false, false, 64, 22);
            let mut w = Writer::new(SESSION_LOW, Lane::Protocol, false);
            let mut buf = [0u8; 64];
            let wr = w
                .write_fragment(Kind::Data, 0, &bad_len.to_le_bytes(), 2, &mut buf, None)
                .expect("bad msg len");
            push_inject_receive(
                &mut s,
                Lane::Protocol,
                true,
                Some(wr.immediate),
                None,
                &buf[..wr.len as usize],
            );
            out.push(s.build());
        }

        // 6. Wrong sender at bytes 13..15.
        {
            let mut s = Script::new();
            seed_header(&mut s, false, false, 256, 30);
            let mut w = Writer::new(SESSION_LOW, Lane::Protocol, false);
            let bad_msg = make_peer_message(PEER + 1, 24, 0xee);
            let mut cursor = Cursor::default();
            let mut buf = [0u8; 128];
            let wr = w
                .write_data(&[bad_msg], &mut cursor, &mut buf, 3, None)
                .expect("bad sender");
            push_inject_receive(
                &mut s,
                Lane::Protocol,
                true,
                Some(wr.immediate),
                None,
                &buf[..wr.len as usize],
            );
            out.push(s.build());
        }

        // 7. Reopen pair past bound + release stale completions + synthetic cross-QP completion.
        {
            let mut s = Script::new();
            seed_header(&mut s, true, true, 1024, 40);
            s.byte(OP_REOPEN_PAIR).byte(0).byte(1).byte(1);
            s.byte(OP_RELEASE_STALE).byte(0).byte(1);
            s.byte(OP_INJECT_COMPLETION)
                .byte(0)
                .byte(1)
                .u32(1)
                .u16(0)
                .u16(0)
                .u32(99)
                .byte(0)
                .byte(1)
                .u32(48)
                .byte(1)
                .u32(Immediate::new(Kind::CreditOnly, 9).pack());
            // Follow with writer-generated split data fragment.
            s.byte(OP_WRITER_FRAGMENT)
                .byte(1)
                .byte(1)
                .byte(0)
                .byte(0)
                .u32(7)
                .piece(&[0x33u8; 64])
                .byte(19);
            out.push(s.build());
        }

        out
    }
}

/// Runs one fuzz input against the RDMA stand-in buffers and fragment readers.
pub fn run(data: &[u8]) {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    imp::run(data);
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    let _ = data;
}

/// Seed corpus constructed with the RDMA fragment writer, including empty and
/// short SENDs under every immediate kind.
pub fn seeds() -> Vec<Vec<u8>> {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        imp::seeds()
    }
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    {
        vec![Vec::new()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_rdma_ring_seed_passes_cleanly() {
        let corpus = seeds();
        assert!(!corpus.is_empty());
        for seed in &corpus {
            run(seed);
        }
    }

    #[test]
    fn empty_and_truncated_inputs_do_not_panic() {
        run(&[]);
        run(&[0]);
        run(&[1]);
        run(&[0xff; 64]);
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[test]
    fn forged_completion_matching_live_posted_buffer_does_not_panic() {
        use crate::input::Script;
        use zr_io::rdma::buffers::WorkId;

        // Mutate the last seed's injected qp_num from 99 to live pair numbers (1 and 4).
        let mut last = seeds().pop().expect("seed corpus non-empty");
        let needle = 99u32.to_le_bytes();
        let pos = last
            .windows(4)
            .position(|w| w == needle)
            .expect("seed contains qp_num 99");
        for live_qp in [1u32, 4] {
            last[pos..pos + 4].copy_from_slice(&live_qp.to_le_bytes());
            run(&last);
        }

        // Direct OP_INJECT_COMPLETION matching live posted (gen=1, slot=0, buf=0, qp=1) with repost.
        let mut s = Script::new();
        s.byte(0).u16(1024).u32(1);
        s.byte(1) // OP_INJECT_COMPLETION
            .byte(0)
            .byte(1) // repost = true
            .u32(1) // generation 1
            .u16(0) // slot 0
            .u16(0) // buffer 0
            .u32(1) // qp_num 1
            .byte(0) // status = success
            .byte(1) // receive = true
            .u32(32)
            .byte(0);
        // OP_INJECT_RECEIVE overriding wr_id to live buffer 1 while buffer 0 is at the front.
        let buf1 = WorkId {
            generation: 1,
            slot: 0,
            buffer: 1,
        }
        .pack();
        s.byte(0) // OP_INJECT_RECEIVE
            .byte(0)
            .byte(1) // repost = true
            .byte(16) // wrong_gen = true
            .u64(buf1)
            .piece(&[0u8; 32]);
        run(&s.build());
    }
}
