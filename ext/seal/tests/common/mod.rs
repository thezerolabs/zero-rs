//! Applications for the tests to wrap: a small ledger that uses every part
//! of the `App` trait, and a bare one that implements only what it must.

// Each test file uses its own part of this module.
#![allow(dead_code)]

use zr_core::{
    App, ApplyCtx, BlobRef, CodecCtx, CodecError, DecideCtx, DecodeOutcome, PartitionId, QueryCtx,
    SnapshotCtx, Timer, TimerOps,
};

/// A request to the ledger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Deposit { amount: u64, note: Vec<u8> },
    Mark(u8),
}

/// A question to the ledger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Query {
    Balance,
    Position,
}

/// Something the ledger recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fact {
    Deposited { amount: u64, note: Vec<u8> },
    Marked(u8),
}

/// What a depositor is told.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub balance: u64,
}

/// One partition of the ledger.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub partition: PartitionId,
    pub balance: u64,
    pub facts: u64,
    pub last_note: Vec<u8>,
}

/// A ledger of deposits. `snapshots` says whether it supports snapshots.
#[derive(Clone, Debug)]
pub struct Ledger {
    pub snapshots: bool,
}

impl Ledger {
    pub fn new() -> Ledger {
        Ledger { snapshots: true }
    }
}

fn bad(what: &str) -> CodecError {
    CodecError::new(format!("bad {what}"))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    let slice = bytes.get(at..at + 8)?;
    Some(u64::from_be_bytes(slice.try_into().ok()?))
}

impl App for Ledger {
    type Command = Command;
    type Query = Query;
    type Fact = Fact;
    type Reply = Reply;
    type Answer = u64;
    type Rejection = String;
    type State = State;

    fn init(&self, partition: PartitionId) -> State {
        State {
            partition,
            ..State::default()
        }
    }

    fn decide(
        &self,
        state: &State,
        command: &Command,
        ctx: &DecideCtx<'_>,
        facts: &mut Vec<Fact>,
    ) -> Result<Reply, String> {
        if ctx.tenant == b"blocked" {
            return Err(format!(
                "{} is blocked",
                String::from_utf8_lossy(ctx.principal)
            ));
        }
        match command {
            Command::Deposit { amount: 0, .. } => Err("nothing to deposit".to_string()),
            Command::Deposit { amount, note } => {
                facts.push(Fact::Deposited {
                    amount: *amount,
                    note: note.clone(),
                });
                Ok(Reply {
                    balance: state.balance + amount,
                })
            }
            Command::Mark(mark) => {
                facts.push(Fact::Marked(*mark));
                Ok(Reply {
                    balance: state.balance,
                })
            }
        }
    }

    fn apply(&self, state: &mut State, fact: &Fact, ctx: &mut ApplyCtx<'_>) {
        state.facts += 1;
        match fact {
            Fact::Deposited { amount, note } => {
                state.balance += amount;
                state.last_note = note.clone();
                ctx.timers.set(Timer::new(
                    ctx.lsn.0,
                    ctx.at,
                    ctx.key.to_vec(),
                    note.clone(),
                ));
            }
            Fact::Marked(mark) => {
                ctx.timers.cancel(*mark as u64);
            }
        }
    }

    fn query(&self, state: &State, query: &Query, ctx: &QueryCtx<'_>) -> u64 {
        match query {
            Query::Balance => state.balance,
            Query::Position => ctx.lsn.0,
        }
    }

    fn publish(&self, key: &[u8], fact: &Fact, out: &mut zr_core::Publish<'_>) {
        match fact {
            Fact::Deposited { amount, .. } => {
                out.push(key, format!("deposit {amount}").as_bytes());
            }
            Fact::Marked(_) => {}
        }
    }

    fn on_timer(&self, state: &State, timer: &Timer) -> Option<Command> {
        if state.balance == 0 {
            return None;
        }
        Some(Command::Mark(timer.id as u8))
    }

    const TRACKS_BLOBS: bool = true;

    /// A mark names a blob made of the mark: every byte of its name is the
    /// mark, and so is its length.
    fn blob_refs(&self, fact: &Fact, out: &mut Vec<BlobRef>) {
        if let Fact::Marked(mark) = fact {
            out.push(BlobRef {
                hash: [*mark; 32],
                len: u64::from(*mark),
            });
        }
    }

    fn encode_fact(&self, fact: &Fact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        match fact {
            Fact::Deposited { amount, note } => {
                out.push(1);
                out.extend_from_slice(&amount.to_be_bytes());
                out.extend_from_slice(note);
            }
            Fact::Marked(mark) => out.extend_from_slice(&[2, *mark]),
        }
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Fact>, CodecError> {
        match bytes {
            [1, rest @ ..] => {
                let amount = u64_at(rest, 0).ok_or_else(|| bad("deposit"))?;
                Ok(DecodeOutcome::Value(Fact::Deposited {
                    amount,
                    note: rest[8..].to_vec(),
                }))
            }
            [2, mark] => Ok(DecodeOutcome::Value(Fact::Marked(*mark))),
            _ => Err(bad("fact")),
        }
    }

    fn encode_reply(&self, reply: &Reply, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&reply.balance.to_be_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Reply>, CodecError> {
        match (u64_at(bytes, 0), bytes.len()) {
            (Some(balance), 8) => Ok(DecodeOutcome::Value(Reply { balance })),
            _ => Err(bad("reply")),
        }
    }

    fn snapshot(&self, state: &State, _ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        if !self.snapshots {
            return false;
        }
        out.extend_from_slice(&state.partition.to_be_bytes());
        out.extend_from_slice(&state.balance.to_be_bytes());
        out.extend_from_slice(&state.facts.to_be_bytes());
        out.extend_from_slice(&state.last_note);
        true
    }

    fn restore(&self, bytes: &[u8], ctx: SnapshotCtx) -> Result<State, CodecError> {
        if !self.snapshots {
            return Err(CodecError::unsupported());
        }
        let stored = bytes
            .get(..4)
            .and_then(|slice| <[u8; 4]>::try_from(slice).ok())
            .map(u32::from_be_bytes)
            .ok_or_else(|| bad("snapshot"))?;
        if stored != ctx.partition {
            return Err(bad("snapshot partition"));
        }
        Ok(State {
            partition: ctx.partition,
            balance: u64_at(bytes, 4).ok_or_else(|| bad("snapshot"))?,
            facts: u64_at(bytes, 12).ok_or_else(|| bad("snapshot"))?,
            last_note: bytes[20..].to_vec(),
        })
    }

    fn decode_command(&self, name: &str, payload: &[u8]) -> Result<Command, CodecError> {
        match (name, payload) {
            ("deposit", _) => Ok(Command::Deposit {
                amount: u64_at(payload, 0).ok_or_else(|| bad("deposit command"))?,
                note: payload[8..].to_vec(),
            }),
            ("mark", [mark]) => Ok(Command::Mark(*mark)),
            _ => Err(bad("command")),
        }
    }

    fn decode_query(&self, name: &str, payload: &[u8]) -> Result<Query, CodecError> {
        match (name, payload) {
            ("balance", []) => Ok(Query::Balance),
            ("position", []) => Ok(Query::Position),
            _ => Err(bad("query")),
        }
    }

    fn encode_client_reply(&self, reply: &Reply, out: &mut Vec<u8>) {
        out.extend_from_slice(format!("balance {}", reply.balance).as_bytes());
    }

    fn encode_answer(&self, answer: &u64, out: &mut Vec<u8>) {
        out.extend_from_slice(&answer.to_be_bytes());
    }

    fn encode_rejection(&self, rejection: &String, out: &mut Vec<u8>) {
        out.extend_from_slice(rejection.as_bytes());
    }
}

/// An application that implements only what the trait requires and leaves
/// every method with a default body alone. A fact is one byte, and a reply
/// is nothing at all.
#[derive(Clone, Debug)]
pub struct Bare;

impl App for Bare {
    type Command = u8;
    type Query = ();
    type Fact = u8;
    type Reply = ();
    type Answer = u64;
    type Rejection = ();
    type State = u64;

    fn init(&self, _partition: PartitionId) -> u64 {
        0
    }

    fn decide(
        &self,
        _state: &u64,
        command: &u8,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<u8>,
    ) -> Result<(), ()> {
        facts.push(*command);
        Ok(())
    }

    fn apply(&self, state: &mut u64, fact: &u8, _ctx: &mut ApplyCtx<'_>) {
        *state += *fact as u64;
    }

    fn query(&self, state: &u64, _query: &(), _ctx: &QueryCtx<'_>) -> u64 {
        *state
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
            _ => Err(bad("fact")),
        }
    }

    fn encode_reply(&self, _reply: &(), _ctx: &CodecCtx<'_>, _out: &mut Vec<u8>) {}

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<()>, CodecError> {
        if bytes.is_empty() {
            Ok(DecodeOutcome::Value(()))
        } else {
            Err(bad("reply"))
        }
    }
}

/// Timer operations that remember what was asked of them.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Timers {
    pub set: Vec<Timer>,
    pub cancelled: Vec<u64>,
}

impl TimerOps for Timers {
    fn set(&mut self, timer: Timer) {
        self.set.push(timer);
    }

    fn cancel(&mut self, id: u64) -> bool {
        self.cancelled.push(id);
        true
    }
}
