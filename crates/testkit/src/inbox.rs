//! A small application whose facts name blobs, for tests of blob staging
//! and pinning: mailboxes that take messages stored as blobs.
//!
//! The routing key is the mailbox. A message is delivered by naming the
//! blob that holds it. A mailbox whose name starts with `nobody` is closed
//! and turns every message away. The application says which blobs its facts
//! name ([`App::TRACKS_BLOBS`]), so a runtime whose blob store stages keeps
//! an uploaded message only if it is delivered.
//!
//! Over a gateway the commands are `deliver`, whose body is the blob's name
//! as `<64 hex digits>-<length>`; `smtp.message`, the command the SMTP
//! binding sends, whose body is JSON with the blob's name in `blob` and its
//! length in `len`; and `touch`, which names no blob. The query `count`
//! answers how many messages the mailbox holds. Replies and answers are a
//! number in text.

use std::collections::BTreeMap;

use zr_core::{
    App, ApplyCtx, BlobRef, CodecCtx, CodecError, DecideCtx, DecodeOutcome, PartitionId, QueryCtx,
    SnapshotCtx,
};

/// The sample application.
#[derive(Clone, Copy, Debug, Default)]
pub struct Inbox;

/// What a caller may ask an [`Inbox`] to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Delivers the message the blob holds to the mailbox. Rejected if the
    /// mailbox is closed.
    Deliver(BlobRef),
    /// Replies with the number of messages and causes no facts.
    Touch,
}

/// What happened in an [`Inbox`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fact {
    /// A message was delivered. The blob holds it.
    Delivered(BlobRef),
}

/// The reply to every command: how many messages the mailbox holds
/// afterwards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Count(pub u64);

/// Why a message was turned away: the mailbox is closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Closed;

/// What a caller may ask an [`Inbox`] about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Query {
    /// How many messages the mailbox the query is keyed by holds.
    Count,
}

/// One partition of an [`Inbox`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// The blobs delivered to each mailbox, in order. Ordered by mailbox,
    /// so that a snapshot of the same state is always the same bytes.
    pub mailboxes: BTreeMap<Vec<u8>, Vec<BlobRef>>,
}

impl State {
    /// The number of messages in `mailbox`.
    pub fn count(&self, mailbox: &[u8]) -> u64 {
        self.mailboxes
            .get(mailbox)
            .map_or(0, |blobs| blobs.len() as u64)
    }
}

/// Whether a mailbox turns every message away.
pub fn is_closed(mailbox: &[u8]) -> bool {
    mailbox.starts_with(b"nobody")
}

fn number(text: &[u8]) -> Result<u64, CodecError> {
    std::str::from_utf8(text)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .ok_or_else(|| CodecError::new("expected a number"))
}

/// `len` bytes from `at`, or an error if they are not all there. The sum of
/// the two may pass what a `usize` holds: that is damage, not a panic.
fn bytes_at(bytes: &[u8], at: usize, len: usize) -> Result<&[u8], CodecError> {
    at.checked_add(len)
        .and_then(|end| bytes.get(at..end))
        .ok_or_else(|| CodecError::new("ends early"))
}

fn u64_at(bytes: &[u8], at: usize) -> Result<u64, CodecError> {
    bytes_at(bytes, at, 8)?
        .try_into()
        .map(u64::from_le_bytes)
        .map_err(|_| CodecError::new("ends early"))
}

fn put_blob(blob: &BlobRef, out: &mut Vec<u8>) {
    out.extend_from_slice(&blob.hash);
    out.extend_from_slice(&blob.len.to_le_bytes());
}

fn blob_at(bytes: &[u8], at: usize) -> Result<BlobRef, CodecError> {
    let hash = bytes_at(bytes, at, 32)?
        .try_into()
        .map_err(|_| CodecError::new("ends early"))?;
    Ok(BlobRef {
        hash,
        len: u64_at(bytes, at.saturating_add(32))?,
    })
}

/// A blob's name written as `<64 hex digits>-<length>`.
fn blob_text(text: &[u8]) -> Result<BlobRef, CodecError> {
    let bad = || CodecError::new("expected <64 hex digits>-<length>");
    let text = std::str::from_utf8(text).map_err(|_| bad())?.trim();
    let (hex, len) = text.split_once('-').ok_or_else(bad)?;
    BlobRef::from_hex(hex, number(len.as_bytes())?).ok_or_else(bad)
}

/// The blob named by the JSON the SMTP binding writes: the string after
/// the last `"blob":` and the number after the last `"len":`. The two come
/// last, after every field a client chose.
fn smtp_blob(json: &[u8]) -> Result<BlobRef, CodecError> {
    let bad = || CodecError::new("expected the blob and its length");
    let text = std::str::from_utf8(json).map_err(|_| bad())?;
    let hex_at = text.rfind(",\"blob\":\"").ok_or_else(bad)? + 9;
    let hex = text.get(hex_at..hex_at + 64).ok_or_else(bad)?;
    let len_at = text.rfind(",\"len\":").ok_or_else(bad)? + 7;
    let digits: String = text[len_at..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    BlobRef::from_hex(hex, number(digits.as_bytes())?).ok_or_else(bad)
}

impl App for Inbox {
    type Command = Command;
    type Query = Query;
    type Fact = Fact;
    type Reply = Count;
    type Answer = Count;
    type Rejection = Closed;
    type State = State;

    fn init(&self, _partition: PartitionId) -> State {
        State::default()
    }

    fn decide(
        &self,
        state: &State,
        command: &Command,
        ctx: &DecideCtx<'_>,
        facts: &mut Vec<Fact>,
    ) -> Result<Count, Closed> {
        match command {
            Command::Deliver(_) if is_closed(ctx.key) => Err(Closed),
            Command::Deliver(blob) => {
                facts.push(Fact::Delivered(*blob));
                Ok(Count(state.count(ctx.key) + 1))
            }
            Command::Touch => Ok(Count(state.count(ctx.key))),
        }
    }

    fn apply(&self, state: &mut State, fact: &Fact, ctx: &mut ApplyCtx<'_>) {
        match fact {
            Fact::Delivered(blob) => state
                .mailboxes
                .entry(ctx.key.to_vec())
                .or_default()
                .push(*blob),
        }
    }

    fn query(&self, state: &State, query: &Query, ctx: &QueryCtx<'_>) -> Count {
        match query {
            Query::Count => Count(state.count(ctx.key)),
        }
    }

    const TRACKS_BLOBS: bool = true;

    fn blob_refs(&self, fact: &Fact, out: &mut Vec<BlobRef>) {
        match fact {
            Fact::Delivered(blob) => out.push(*blob),
        }
    }

    fn encode_fact(&self, fact: &Fact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        match fact {
            Fact::Delivered(blob) => {
                out.push(1);
                put_blob(blob, out);
            }
        }
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Fact>, CodecError> {
        match bytes {
            [1, rest @ ..] if rest.len() == 40 => {
                Ok(DecodeOutcome::Value(Fact::Delivered(blob_at(rest, 0)?)))
            }
            _ => Err(CodecError::new("not a fact of the inbox")),
        }
    }

    fn encode_reply(&self, reply: &Count, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(reply.0.to_string().as_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Count>, CodecError> {
        number(bytes).map(Count).map(DecodeOutcome::Value)
    }

    fn snapshot(&self, state: &State, _ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        out.extend_from_slice(&(state.mailboxes.len() as u64).to_le_bytes());
        for (mailbox, blobs) in &state.mailboxes {
            out.extend_from_slice(&(mailbox.len() as u64).to_le_bytes());
            out.extend_from_slice(mailbox);
            out.extend_from_slice(&(blobs.len() as u64).to_le_bytes());
            for blob in blobs {
                put_blob(blob, out);
            }
        }
        true
    }

    fn restore(&self, bytes: &[u8], _ctx: SnapshotCtx) -> Result<State, CodecError> {
        let mut state = State::default();
        let mut at = 8;
        for _ in 0..u64_at(bytes, 0)? {
            // A length past the end, however large, is damage.
            let len = usize::try_from(u64_at(bytes, at)?).unwrap_or(usize::MAX);
            at += 8;
            let mailbox = bytes_at(bytes, at, len)?.to_vec();
            at += len;
            let count = u64_at(bytes, at)?;
            at += 8;
            let mut blobs = Vec::new();
            for _ in 0..count {
                blobs.push(blob_at(bytes, at)?);
                at += 40;
            }
            state.mailboxes.insert(mailbox, blobs);
        }
        if at != bytes.len() {
            return Err(CodecError::new("bytes left over"));
        }
        Ok(state)
    }

    fn decode_command(&self, name: &str, payload: &[u8]) -> Result<Command, CodecError> {
        Ok(match name {
            "deliver" => Command::Deliver(blob_text(payload)?),
            "smtp.message" => Command::Deliver(smtp_blob(payload)?),
            "touch" => Command::Touch,
            other => return Err(CodecError::new(format!("no command named {other}"))),
        })
    }

    fn decode_query(&self, name: &str, _payload: &[u8]) -> Result<Query, CodecError> {
        match name {
            "count" => Ok(Query::Count),
            // A protocol may ask for a query the application does not have,
            // such as the JMAP Session for a caller: it is told so.
            _ => Err(CodecError::unsupported()),
        }
    }

    fn encode_answer(&self, answer: &Count, out: &mut Vec<u8>) {
        out.extend_from_slice(answer.0.to_string().as_bytes());
    }

    fn encode_rejection(&self, _rejection: &Closed, out: &mut Vec<u8>) {
        out.extend_from_slice(b"the mailbox is closed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_core::{Lsn, Position, Timer, TimerOps, Timestamp};

    fn codec_ctx() -> CodecCtx<'static> {
        CodecCtx::new(
            0,
            b"ann",
            Position {
                partition: 0,
                lsn: Lsn(1),
            },
        )
    }

    fn snap_ctx() -> SnapshotCtx {
        SnapshotCtx::new(
            0,
            Position {
                partition: 0,
                lsn: Lsn(1),
            },
        )
    }

    struct NoTimers;

    impl TimerOps for NoTimers {
        fn set(&mut self, _timer: Timer) {}
        fn cancel(&mut self, _id: u64) -> bool {
            false
        }
    }

    fn ctx(key: &[u8]) -> DecideCtx<'_> {
        DecideCtx::new(Timestamp(1), 0, Lsn(1), key, b"", b"")
    }

    fn blob(byte: u8, len: u64) -> BlobRef {
        BlobRef {
            hash: [byte; 32],
            len,
        }
    }

    #[test]
    fn a_query_it_does_not_know_is_answered_as_unsupported() {
        // So that a protocol that asks for something the application may
        // not have, such as the JMAP Session for a caller, can tell.
        for name in ["jmap.session", "nope", ""] {
            assert_eq!(
                Inbox.decode_query(name, b"{}").err(),
                Some(CodecError::unsupported()),
                "{name}"
            );
        }
        assert!(Inbox.decode_query("count", b"").is_ok());
    }

    #[test]
    fn a_delivery_names_its_blob_and_a_closed_mailbox_turns_it_away() {
        let app = Inbox;
        let mut state = app.init(0);
        let mut facts = Vec::new();
        let message = blob(7, 1234);
        let reply = app.decide(&state, &Command::Deliver(message), &ctx(b"ann"), &mut facts);
        assert_eq!(reply, Ok(Count(1)));
        assert_eq!(facts, vec![Fact::Delivered(message)]);
        let mut named = Vec::new();
        app.blob_refs(&facts[0], &mut named);
        assert_eq!(named, vec![message]);
        let mut timers = NoTimers;
        let mut apply = ApplyCtx::new(Lsn(1), Timestamp(1), b"ann", false, &mut timers);
        app.apply(&mut state, &facts[0], &mut apply);
        assert_eq!(state.count(b"ann"), 1);

        facts.clear();
        let closed = app.decide(
            &state,
            &Command::Deliver(message),
            &ctx(b"nobody@example.com"),
            &mut facts,
        );
        assert_eq!(closed, Err(Closed));
        assert!(facts.is_empty());
        assert_eq!(
            app.decide(&state, &Command::Touch, &ctx(b"ann"), &mut facts),
            Ok(Count(1))
        );
        assert!(facts.is_empty());
    }

    #[test]
    fn facts_and_snapshots_round_trip() {
        let app = Inbox;
        let cctx = codec_ctx();
        let sctx = snap_ctx();
        let fact = Fact::Delivered(blob(3, u64::MAX));
        let mut bytes = Vec::new();
        app.encode_fact(&fact, &cctx, &mut bytes);
        assert_eq!(
            app.decode_fact(&bytes, &cctx),
            Ok(DecodeOutcome::Value(fact))
        );
        assert!(app.decode_fact(&bytes[..40], &cctx).is_err());

        let mut state = State::default();
        state
            .mailboxes
            .insert(b"ann".to_vec(), vec![blob(1, 10), blob(2, 20)]);
        state.mailboxes.insert(b"bob".to_vec(), vec![blob(3, 30)]);
        let mut bytes = Vec::new();
        assert!(app.snapshot(&state, sctx, &mut bytes));
        assert_eq!(app.restore(&bytes, sctx), Ok(state));
        bytes.push(0);
        assert!(app.restore(&bytes, sctx).is_err());
    }

    #[test]
    fn text_forms_for_a_gateway() {
        let app = Inbox;
        let message = blob(0xab, 42);
        let named = format!("{}-42", message.hex());
        assert_eq!(
            app.decode_command("deliver", named.as_bytes()),
            Ok(Command::Deliver(message))
        );
        // What the SMTP binding sends, with a sender that tries to look
        // like the fields that follow it.
        let json = format!(
            "{{\"from\":\"\\\",\\\"blob\\\":\\\"x\\\"@y.example\",\"to\":[\"ann@example.com\"],\
             \"helo\":\"h\",\"blob\":\"{}\",\"len\":42}}",
            message.hex()
        );
        assert_eq!(
            app.decode_command("smtp.message", json.as_bytes()),
            Ok(Command::Deliver(message))
        );
        assert!(app.decode_command("deliver", b"abc-1").is_err());
        assert!(app.decode_command("smtp.message", b"{}").is_err());
        assert_eq!(app.decode_command("touch", b""), Ok(Command::Touch));
        assert!(app.decode_command("other", b"").is_err());
        assert_eq!(app.decode_query("count", b""), Ok(Query::Count));
        let cctx = codec_ctx();
        let mut out = Vec::new();
        app.encode_reply(&Count(3), &cctx, &mut out);
        assert_eq!(out, b"3");
        assert_eq!(
            app.decode_reply(b"3", &cctx),
            Ok(DecodeOutcome::Value(Count(3)))
        );
        out.clear();
        app.encode_rejection(&Closed, &mut out);
        assert_eq!(out, b"the mailbox is closed");
    }
}
