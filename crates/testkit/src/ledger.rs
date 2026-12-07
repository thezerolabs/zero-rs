//! A small application for tests, examples and benchmarks: accounts with
//! balances, and reminders.
//!
//! The routing key is the account. It is deliberately plain, but it uses
//! every part of the contract: facts, rejections, queries, timers, publishing
//! to subscribers, snapshots, and the text encodings a gateway needs.
//!
//! Over a gateway the commands are `deposit`, `withdraw`, `touch`, `remind`,
//! `forget`, `pad` and `memo`, and the queries are `balance`, `total` and
//! `reminded`. Bodies are plain text: an amount for `deposit` and
//! `withdraw`, `<id> <milliseconds> <note>` for `remind`, an id for
//! `forget`, a size for `pad`. The body of `memo` is the bytes it carries,
//! whatever they are. Replies and answers are a number in text.

use std::collections::BTreeMap;

use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, PartitionId, Publish, QueryCtx,
    SnapshotCtx, Timer,
};

/// The sample application.
#[derive(Clone, Copy, Debug, Default)]
pub struct Ledger;

/// What a caller may ask a [`Ledger`] to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Adds to the account.
    Deposit(u64),
    /// Takes from the account. Rejected if the balance is too low.
    Withdraw(u64),
    /// Replies with the balance and causes no facts.
    Touch,
    /// Sets a reminder for the account, due `after` nanoseconds from now.
    /// Setting an id again replaces the reminder.
    ///
    /// What happens when it is due depends on the note: `drop` is dropped
    /// without a command, `reject` becomes a command that is rejected,
    /// `again` reminds and sets itself once more, and anything else reminds.
    Remind {
        /// The reminder's id, which is the timer's id.
        id: u64,
        /// How long from now, in nanoseconds.
        after: u64,
        /// What to be reminded of.
        note: Vec<u8>,
    },
    /// Cancels a reminder.
    Forget {
        /// The reminder's id.
        id: u64,
    },
    /// What a reminder becomes when it is due. The application issues this
    /// itself.
    Fire {
        /// The reminder's id.
        id: u64,
        /// Its note.
        note: Vec<u8>,
    },
    /// Records one fact of this many bytes. For testing size limits.
    Pad(usize),
    /// Adds 1 to the account and records the bytes it carries beside the
    /// deposit, as padding. For loads whose commands carry a payload from
    /// the caller to the log.
    Memo(Vec<u8>),
}

/// What happened in a [`Ledger`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fact {
    /// An amount was added to the account.
    Deposited(u64),
    /// An amount was taken from the account.
    Withdrawn(u64),
    /// A reminder was set.
    ReminderSet {
        /// The reminder's id.
        id: u64,
        /// When it is due, in nanoseconds since the epoch.
        due: u64,
        /// What to be reminded of.
        note: Vec<u8>,
    },
    /// A reminder was cancelled.
    ReminderForgotten {
        /// The reminder's id.
        id: u64,
    },
    /// A reminder came due.
    Reminded {
        /// The reminder's id.
        id: u64,
        /// Its note.
        note: Vec<u8>,
    },
    /// Bytes of no meaning.
    Padded(Vec<u8>),
}

/// The reply to every command: the account's balance afterwards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Balance(pub u64);

/// Why a command was turned down.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rejection {
    /// The account holds less than was asked for.
    Insufficient {
        /// What the account holds.
        balance: u64,
        /// What was asked for.
        wanted: u64,
    },
    /// The command was turned down for the reason given.
    Refused(String),
}

/// What a caller may ask a [`Ledger`] about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Query {
    /// The balance of the account the query is keyed by.
    Balance,
    /// The sum of every account in the partition.
    Total,
    /// How many reminders have come due in the partition.
    Reminded,
}

/// The answer to every query: a number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer(pub u64);

/// One partition of a [`Ledger`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// Balances by account. Ordered, so that a snapshot of the same state is
    /// always the same bytes.
    pub accounts: BTreeMap<Vec<u8>, u64>,
    /// How many reminders have come due.
    pub reminded: u64,
    /// The note of the last reminder that came due.
    pub last_note: Vec<u8>,
    /// How many bytes of padding have been recorded.
    pub padded: u64,
}

impl State {
    /// The balance of `account`, which is zero if it has never been used.
    pub fn balance(&self, account: &[u8]) -> u64 {
        self.accounts.get(account).copied().unwrap_or(0)
    }

    /// The sum of every account. A sum that passes `u64::MAX` is `u64::MAX`:
    /// it does not wrap, and it does not panic.
    pub fn total(&self) -> u64 {
        self.accounts
            .values()
            .fold(0, |sum, balance| sum.saturating_add(*balance))
    }
}

/// Changes the balance of `account`, which starts at zero. The key is looked
/// up before it is copied, so a change to an account already known
/// allocates nothing (D249).
fn change(accounts: &mut BTreeMap<Vec<u8>, u64>, account: &[u8], f: impl FnOnce(&mut u64)) {
    match accounts.get_mut(account) {
        Some(balance) => f(balance),
        None => f(accounts.entry(account.to_vec()).or_insert(0)),
    }
}

fn number(text: &[u8]) -> Result<u64, CodecError> {
    std::str::from_utf8(text)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .ok_or_else(|| CodecError::new("expected a number"))
}

fn u64_at(bytes: &[u8], at: usize) -> Result<u64, CodecError> {
    bytes
        .get(at..at + 8)
        .and_then(|b| b.try_into().ok())
        .map(u64::from_le_bytes)
        .ok_or_else(|| CodecError::new("ends early"))
}

impl App for Ledger {
    type Command = Command;
    type Query = Query;
    type Fact = Fact;
    type Reply = Balance;
    type Answer = Answer;
    type Rejection = Rejection;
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
    ) -> Result<Balance, Rejection> {
        let balance = state.balance(ctx.key);
        match command {
            Command::Deposit(amount) => {
                let Some(after) = balance.checked_add(*amount) else {
                    return Err(Rejection::Refused("the balance would overflow".into()));
                };
                facts.push(Fact::Deposited(*amount));
                Ok(Balance(after))
            }
            Command::Withdraw(amount) => {
                if *amount > balance {
                    return Err(Rejection::Insufficient {
                        balance,
                        wanted: *amount,
                    });
                }
                facts.push(Fact::Withdrawn(*amount));
                Ok(Balance(balance - amount))
            }
            Command::Touch => Ok(Balance(balance)),
            Command::Remind { id, after, note } => {
                facts.push(Fact::ReminderSet {
                    id: *id,
                    due: ctx.now.0.saturating_add(*after),
                    note: note.clone(),
                });
                Ok(Balance(balance))
            }
            Command::Forget { id } => {
                facts.push(Fact::ReminderForgotten { id: *id });
                Ok(Balance(balance))
            }
            Command::Fire { id, note } => {
                if note == b"reject" {
                    return Err(Rejection::Refused(
                        "this reminder is always rejected".into(),
                    ));
                }
                facts.push(Fact::Reminded {
                    id: *id,
                    note: note.clone(),
                });
                if note == b"again" {
                    facts.push(Fact::ReminderSet {
                        id: *id,
                        due: ctx.now.0.saturating_add(1_000_000),
                        note: b"once more".to_vec(),
                    });
                }
                Ok(Balance(balance))
            }
            Command::Pad(len) => {
                facts.push(Fact::Padded(vec![0xAB; *len]));
                Ok(Balance(balance))
            }
            Command::Memo(bytes) => {
                let Some(after) = balance.checked_add(1) else {
                    return Err(Rejection::Refused("the balance would overflow".into()));
                };
                facts.push(Fact::Deposited(1));
                facts.push(Fact::Padded(bytes.clone()));
                Ok(Balance(after))
            }
        }
    }

    fn apply(&self, state: &mut State, fact: &Fact, ctx: &mut ApplyCtx<'_>) {
        match fact {
            Fact::Deposited(amount) => change(&mut state.accounts, ctx.key, |b| *b += amount),
            Fact::Withdrawn(amount) => change(&mut state.accounts, ctx.key, |b| *b -= amount),
            Fact::ReminderSet { id, due, note } => ctx.timers.set(Timer::new(
                *id,
                zr_core::Timestamp(*due),
                ctx.key.to_vec(),
                note.clone(),
            )),
            Fact::ReminderForgotten { id } => {
                ctx.timers.cancel(*id);
            }
            Fact::Reminded { note, .. } => {
                state.reminded += 1;
                state.last_note = note.clone();
            }
            Fact::Padded(bytes) => state.padded += bytes.len() as u64,
        }
    }

    fn apply_timers(&self, fact: &Fact, key: &[u8], timers: &mut zr_core::TimerPlan) {
        match fact {
            Fact::ReminderSet { id, note, .. } => timers.set(*id, key.len(), note.len()),
            Fact::ReminderForgotten { id } => timers.cancel(*id),
            _ => {}
        }
    }

    fn query(&self, state: &State, query: &Query, ctx: &QueryCtx<'_>) -> Answer {
        Answer(match query {
            Query::Balance => state.balance(ctx.key),
            Query::Total => state.total(),
            Query::Reminded => state.reminded,
        })
    }

    fn publish(&self, key: &[u8], fact: &Fact, out: &mut Publish<'_>) {
        use std::fmt::Write as _;
        match fact {
            Fact::Deposited(amount) => {
                out.write(key, |w| {
                    let _ = write!(w, "deposited {amount}");
                });
            }
            Fact::Withdrawn(amount) => {
                out.write(key, |w| {
                    let _ = write!(w, "withdrew {amount}");
                });
            }
            Fact::Reminded { note, .. } => {
                out.write(key, |w| {
                    w.extend_from_slice(b"reminded ");
                    w.extend_from_slice(note);
                });
            }
            _ => {}
        }
    }

    fn on_timer(&self, _state: &State, timer: &Timer) -> Option<Command> {
        if timer.payload == b"drop" {
            return None;
        }
        Some(Command::Fire {
            id: timer.id,
            note: timer.payload.clone(),
        })
    }

    fn encode_fact(&self, fact: &Fact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        match fact {
            Fact::Deposited(amount) => {
                out.push(1);
                out.extend_from_slice(&amount.to_le_bytes());
            }
            Fact::Withdrawn(amount) => {
                out.push(2);
                out.extend_from_slice(&amount.to_le_bytes());
            }
            Fact::ReminderSet { id, due, note } => {
                out.push(3);
                out.extend_from_slice(&id.to_le_bytes());
                out.extend_from_slice(&due.to_le_bytes());
                out.extend_from_slice(note);
            }
            Fact::ReminderForgotten { id } => {
                out.push(4);
                out.extend_from_slice(&id.to_le_bytes());
            }
            Fact::Reminded { id, note } => {
                out.push(5);
                out.extend_from_slice(&id.to_le_bytes());
                out.extend_from_slice(note);
            }
            Fact::Padded(bytes) => {
                out.push(6);
                out.extend_from_slice(bytes);
            }
        }
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Fact>, CodecError> {
        let (&tag, rest) = bytes
            .split_first()
            .ok_or_else(|| CodecError::new("empty fact"))?;
        let fact = match tag {
            1 if rest.len() == 8 => Fact::Deposited(u64_at(rest, 0)?),
            2 if rest.len() == 8 => Fact::Withdrawn(u64_at(rest, 0)?),
            3 if rest.len() >= 16 => Fact::ReminderSet {
                id: u64_at(rest, 0)?,
                due: u64_at(rest, 8)?,
                note: rest[16..].to_vec(),
            },
            4 if rest.len() == 8 => Fact::ReminderForgotten {
                id: u64_at(rest, 0)?,
            },
            5 if rest.len() >= 8 => Fact::Reminded {
                id: u64_at(rest, 0)?,
                note: rest[8..].to_vec(),
            },
            6 => Fact::Padded(rest.to_vec()),
            _ => {
                return Err(CodecError::new(format!(
                    "fact of kind {tag} cannot be read"
                )));
            }
        };
        Ok(DecodeOutcome::Value(fact))
    }

    fn encode_reply(&self, reply: &Balance, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(reply.0.to_string().as_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Balance>, CodecError> {
        number(bytes).map(Balance).map(DecodeOutcome::Value)
    }

    fn snapshot(&self, state: &State, _ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        out.extend_from_slice(&(state.accounts.len() as u64).to_le_bytes());
        for (account, balance) in &state.accounts {
            out.extend_from_slice(&(account.len() as u64).to_le_bytes());
            out.extend_from_slice(account);
            out.extend_from_slice(&balance.to_le_bytes());
        }
        out.extend_from_slice(&state.reminded.to_le_bytes());
        out.extend_from_slice(&state.padded.to_le_bytes());
        out.extend_from_slice(&state.last_note);
        true
    }

    fn restore(&self, bytes: &[u8], _ctx: SnapshotCtx) -> Result<State, CodecError> {
        let mut state = State::default();
        let mut at = 8;
        for _ in 0..u64_at(bytes, 0)? {
            // A length past the end, however large, is damage (D476).
            let len = usize::try_from(u64_at(bytes, at)?).unwrap_or(usize::MAX);
            at += 8;
            let account = at
                .checked_add(len)
                .and_then(|end| bytes.get(at..end))
                .ok_or_else(|| CodecError::new("ends early"))?
                .to_vec();
            at += len;
            state.accounts.insert(account, u64_at(bytes, at)?);
            at += 8;
        }
        state.reminded = u64_at(bytes, at)?;
        state.padded = u64_at(bytes, at + 8)?;
        state.last_note = bytes[at + 16..].to_vec();
        Ok(state)
    }

    fn decode_command(&self, name: &str, payload: &[u8]) -> Result<Command, CodecError> {
        Ok(match name {
            "deposit" => Command::Deposit(number(payload)?),
            "withdraw" => Command::Withdraw(number(payload)?),
            "touch" => Command::Touch,
            "forget" => Command::Forget {
                id: number(payload)?,
            },
            "pad" => Command::Pad(number(payload)? as usize),
            "memo" => Command::Memo(payload.to_vec()),
            "remind" => {
                let mut parts = payload.splitn(3, |b| *b == b' ');
                let id = number(parts.next().unwrap_or_default())?;
                let millis = number(parts.next().unwrap_or_default())?;
                let note = parts.next().unwrap_or_default().to_vec();
                Command::Remind {
                    id,
                    after: millis.saturating_mul(1_000_000),
                    note,
                }
            }
            other => return Err(CodecError::new(format!("no command named {other}"))),
        })
    }

    fn decode_query(&self, name: &str, _payload: &[u8]) -> Result<Query, CodecError> {
        Ok(match name {
            "balance" => Query::Balance,
            "total" => Query::Total,
            "reminded" => Query::Reminded,
            // A protocol may ask for a query the application does not have,
            // such as the JMAP Session for a caller: it is told so.
            _ => return Err(CodecError::unsupported()),
        })
    }

    fn encode_answer(&self, answer: &Answer, out: &mut Vec<u8>) {
        out.extend_from_slice(answer.0.to_string().as_bytes());
    }

    fn encode_rejection(&self, rejection: &Rejection, out: &mut Vec<u8>) {
        match rejection {
            Rejection::Insufficient { balance, wanted } => out.extend_from_slice(
                format!("insufficient funds: the balance is {balance} and {wanted} was asked for")
                    .as_bytes(),
            ),
            Rejection::Refused(why) => out.extend_from_slice(why.as_bytes()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_core::{Lsn, Position, TimerOps, Timestamp};

    fn codec_ctx() -> CodecCtx<'static> {
        CodecCtx::new(
            0,
            b"a",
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
        DecideCtx::new(Timestamp(1000), 0, Lsn(1), key, b"", b"")
    }

    #[test]
    fn a_query_it_does_not_know_is_answered_as_unsupported() {
        // So that a protocol that asks for something the application may
        // not have, such as the JMAP Session for a caller, can tell.
        for name in ["jmap.session", "nope", ""] {
            assert_eq!(
                Ledger.decode_query(name, b"{}").err(),
                Some(CodecError::unsupported()),
                "{name}"
            );
        }
        for name in ["balance", "total", "reminded"] {
            assert!(Ledger.decode_query(name, b"").is_ok(), "{name}");
        }
    }

    #[test]
    fn facts_round_trip() {
        let facts = [
            Fact::Deposited(5),
            Fact::Withdrawn(u64::MAX),
            Fact::ReminderSet {
                id: 9,
                due: 77,
                note: b"tea".to_vec(),
            },
            Fact::ReminderSet {
                id: 9,
                due: 77,
                note: vec![],
            },
            Fact::ReminderForgotten { id: 3 },
            Fact::Reminded {
                id: 4,
                note: b"x".to_vec(),
            },
            Fact::Padded(vec![1, 2, 3]),
            Fact::Padded(vec![]),
        ];
        let cctx = codec_ctx();
        for fact in &facts {
            let mut bytes = Vec::new();
            Ledger.encode_fact(fact, &cctx, &mut bytes);
            assert_eq!(
                Ledger.decode_fact(&bytes, &cctx).unwrap(),
                DecodeOutcome::Value(fact.clone())
            );
        }
        assert!(Ledger.decode_fact(&[], &cctx).is_err());
        assert!(Ledger.decode_fact(&[1, 2, 3], &cctx).is_err());
        assert!(Ledger.decode_fact(&[99], &cctx).is_err());
    }

    #[test]
    fn decide_apply_and_snapshot() {
        let mut state = Ledger.init(0);
        let mut facts = Vec::new();
        assert_eq!(
            Ledger.decide(&state, &Command::Deposit(10), &ctx(b"a"), &mut facts),
            Ok(Balance(10))
        );
        let mut timers = NoTimers;
        for fact in facts.drain(..) {
            let mut actx = ApplyCtx::new(Lsn(1), Timestamp(1000), b"a", false, &mut timers);
            Ledger.apply(&mut state, &fact, &mut actx);
        }
        assert_eq!(state.balance(b"a"), 10);
        assert_eq!(
            Ledger.decide(&state, &Command::Withdraw(11), &ctx(b"a"), &mut facts),
            Err(Rejection::Insufficient {
                balance: 10,
                wanted: 11
            })
        );
        assert!(facts.is_empty());
        assert_eq!(
            Ledger.decide(&state, &Command::Touch, &ctx(b"a"), &mut facts),
            Ok(Balance(10))
        );
        assert!(facts.is_empty());

        state.last_note = b"note".to_vec();
        state.reminded = 3;
        state.accounts.insert(b"b".to_vec(), 4);
        let mut bytes = Vec::new();
        assert!(Ledger.snapshot(&state, snap_ctx(), &mut bytes));
        assert_eq!(Ledger.restore(&bytes, snap_ctx()).unwrap(), state);
        assert!(
            Ledger
                .restore(&bytes[..bytes.len() / 2], snap_ctx())
                .is_err()
        );
    }

    #[test]
    fn a_snapshot_with_an_account_longer_than_it_is_refused() {
        // From a damaged snapshot found by fuzzing: an account whose length
        // is 2^64 - 1, which ran the reader's position past the end of the
        // address space.
        let mut bytes = vec![4, 0, 0, 0, 0, 0, 0, 0xff];
        bytes.extend_from_slice(&u64::MAX.to_le_bytes());
        bytes.extend_from_slice(&[0xff; 99]);
        assert!(Ledger.restore(&bytes, snap_ctx()).is_err());
        let mut bytes = 1u64.to_le_bytes().to_vec();
        bytes.extend_from_slice(&(u64::MAX - 7).to_le_bytes());
        assert!(Ledger.restore(&bytes, snap_ctx()).is_err());
    }

    #[test]
    fn a_known_account_is_changed_where_it_is() {
        let mut state = Ledger.init(0);
        let mut timers = NoTimers;
        let facts = [
            (&b"a"[..], Fact::Deposited(10)),
            (b"a", Fact::Deposited(5)),
            (b"b", Fact::Deposited(1)),
            (b"a", Fact::Withdrawn(3)),
            (b"c", Fact::Withdrawn(0)),
        ];
        for (key, fact) in &facts {
            let mut actx = ApplyCtx::new(Lsn(1), Timestamp(1000), key, false, &mut timers);
            Ledger.apply(&mut state, fact, &mut actx);
        }
        assert_eq!(state.balance(b"a"), 12);
        assert_eq!(state.balance(b"b"), 1);
        assert_eq!(
            state.accounts.len(),
            3,
            "an account is opened by its first fact, even a withdrawal of nothing"
        );
    }

    #[test]
    fn a_memo_is_a_deposit_of_one_that_records_the_bytes_it_carries() {
        let mut state = Ledger.init(0);
        let mut facts = Vec::new();
        let memo = Ledger.decode_command("memo", &[7, 0, 0xAB]).unwrap();
        assert_eq!(memo, Command::Memo(vec![7, 0, 0xAB]));
        assert_eq!(
            Ledger.decide(&state, &memo, &ctx(b"a"), &mut facts),
            Ok(Balance(1))
        );
        assert_eq!(facts, [Fact::Deposited(1), Fact::Padded(vec![7, 0, 0xAB])]);
        // A subscriber to the account is told of the deposit alone.
        let mut buf = zr_core::PublishBuf::new();
        for fact in &facts {
            let mut out = Publish::new(&mut buf);
            Ledger.publish(b"a", fact, &mut out);
        }
        let published: Vec<(&[u8], &[u8])> = buf.iter().collect();
        assert_eq!(published, [(b"a".as_slice(), b"deposited 1".as_slice())]);
        let mut timers = NoTimers;
        for fact in facts.drain(..) {
            let mut actx = ApplyCtx::new(Lsn(1), Timestamp(1000), b"a", false, &mut timers);
            Ledger.apply(&mut state, &fact, &mut actx);
        }
        assert_eq!((state.balance(b"a"), state.padded), (1, 3));
        // A memo of nothing is still a deposit, and one that would overflow
        // the balance is rejected as a deposit is.
        assert_eq!(
            Ledger.decode_command("memo", b"").unwrap(),
            Command::Memo(vec![])
        );
        state.accounts.insert(b"full".to_vec(), u64::MAX);
        assert!(
            Ledger
                .decide(&state, &memo, &ctx(b"full"), &mut facts)
                .is_err()
        );
        assert!(facts.is_empty());
    }

    #[test]
    fn text_forms_for_a_gateway() {
        assert_eq!(
            Ledger.decode_command("deposit", b"12").unwrap(),
            Command::Deposit(12)
        );
        assert_eq!(
            Ledger.decode_command("remind", b"7 250 buy milk").unwrap(),
            Command::Remind {
                id: 7,
                after: 250_000_000,
                note: b"buy milk".to_vec()
            }
        );
        assert!(Ledger.decode_command("deposit", b"twelve").is_err());
        assert!(Ledger.decode_command("nothing", b"").is_err());
        assert_eq!(Ledger.decode_query("total", b"").unwrap(), Query::Total);
        let cctx = codec_ctx();
        let mut out = Vec::new();
        Ledger.encode_reply(&Balance(42), &cctx, &mut out);
        assert_eq!(out, b"42");
        assert_eq!(
            Ledger.decode_reply(&out, &cctx).unwrap(),
            DecodeOutcome::Value(Balance(42))
        );
    }
}
