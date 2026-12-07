//! Everything `Sealed` hands straight to the application it wraps.

mod common;

use common::{Bare, Command, Fact, Ledger, Query, Reply, State, Timers};
use zero_rs_seal::{Algorithm, KeyRing, Kind, NONCE_LEN, Sealed};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, Lsn, Position, Publish,
    PublishBuf, QueryCtx, SnapshotCtx, Timer, Timestamp,
};

/// The source of the `App` trait, when this crate is built in its workspace.
const APP_SOURCE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates/core/src/app.rs");

/// The source of the wrapper.
const SEALED_SOURCE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src/sealed.rs");

fn keys() -> KeyRing {
    KeyRing::new(1, Algorithm::Aes256Gcm, &[7; 32]).unwrap()
}

fn app() -> Sealed<Ledger> {
    Sealed::new(Ledger::new(), keys(), [3; NONCE_LEN])
}

fn bare() -> Sealed<Bare> {
    Sealed::new(Bare, keys(), [3; NONCE_LEN])
}

fn deposit(amount: u64, note: &[u8]) -> Fact {
    Fact::Deposited {
        amount,
        note: note.to_vec(),
    }
}

fn decide_ctx<'a>(principal: &'a [u8], tenant: &'a [u8]) -> DecideCtx<'a> {
    DecideCtx::new(Timestamp(5), 2, Lsn(9), b"account-1", principal, tenant)
}

fn query_ctx(lsn: u64) -> QueryCtx<'static> {
    QueryCtx::new(2, Lsn(lsn), b"account-1", b"alice", b"acme")
}

#[test]
fn the_types_are_the_wrapped_applications_own() {
    /// Accepts only an application with exactly the ledger's types.
    fn ledger_typed<A>(_: &A)
    where
        A: App<
                Command = Command,
                Query = Query,
                Fact = Fact,
                Reply = Reply,
                Answer = u64,
                Rejection = String,
                State = State,
            >,
    {
    }
    ledger_typed(&Ledger::new());
    ledger_typed(&app());
}

#[test]
fn init_is_forwarded() {
    let app = app();
    assert_eq!(app.init(7), app.inner().init(7));
    assert_eq!(app.init(7).partition, 7);
    assert_eq!(bare().init(7), 0);
}

#[test]
fn decide_is_forwarded() {
    let app = app();
    let state = State {
        balance: 10,
        ..app.init(2)
    };

    let mut facts = Vec::new();
    let command = Command::Deposit {
        amount: 5,
        note: b"note".to_vec(),
    };
    let reply = app.decide(&state, &command, &decide_ctx(b"alice", b"acme"), &mut facts);
    assert_eq!(reply, Ok(Reply { balance: 15 }));
    assert_eq!(facts, vec![deposit(5, b"note")]);

    // A rejection comes back as the application gave it.
    let mut facts = Vec::new();
    let nothing = Command::Deposit {
        amount: 0,
        note: Vec::new(),
    };
    assert_eq!(
        app.decide(&state, &nothing, &decide_ctx(b"alice", b"acme"), &mut facts),
        Err("nothing to deposit".to_string())
    );
    assert!(facts.is_empty());

    // The context reaches the application.
    assert_eq!(
        app.decide(
            &state,
            &Command::Mark(1),
            &decide_ctx(b"mallory", b"blocked"),
            &mut facts
        ),
        Err("mallory is blocked".to_string())
    );
}

#[test]
fn apply_is_forwarded_with_its_timers() {
    let app = app();
    let mut state = app.init(2);
    let mut timers = Timers::default();

    let mut ctx = ApplyCtx::new(Lsn(4), Timestamp(77), b"account-1", false, &mut timers);
    app.apply(&mut state, &deposit(5, b"note"), &mut ctx);
    assert_eq!(
        state,
        State {
            partition: 2,
            balance: 5,
            facts: 1,
            last_note: b"note".to_vec(),
        }
    );
    assert_eq!(
        timers.set,
        vec![Timer::new(
            4,
            Timestamp(77),
            b"account-1".to_vec(),
            b"note".to_vec(),
        )]
    );

    let mut ctx = ApplyCtx::new(Lsn(5), Timestamp(78), b"account-1", true, &mut timers);
    app.apply(&mut state, &Fact::Marked(4), &mut ctx);
    assert_eq!(state.facts, 2);
    assert_eq!(timers.cancelled, vec![4]);
}

#[test]
fn query_is_forwarded() {
    let app = app();
    let state = State {
        balance: 41,
        ..app.init(2)
    };
    assert_eq!(app.query(&state, &Query::Balance, &query_ctx(8)), 41);
    assert_eq!(app.query(&state, &Query::Position, &query_ctx(8)), 8);
    assert_eq!(bare().query(&6, &(), &query_ctx(1)), 6);
}

#[test]
fn publish_comes_through_unchanged_and_unsealed() {
    let app = app();
    let fact = deposit(5, b"a private note");

    let mut expected = PublishBuf::new();
    app.inner()
        .publish(b"acct/1", &fact, &mut Publish::new(&mut expected));
    assert_eq!(
        expected.iter().collect::<Vec<_>>(),
        vec![(b"acct/1".as_slice(), b"deposit 5".as_slice())]
    );

    // Exactly what the wrapped application wrote: subscribers are sent it
    // as it is.
    let mut out = PublishBuf::new();
    app.publish(b"acct/1", &fact, &mut Publish::new(&mut out));
    assert_eq!(
        out.iter().collect::<Vec<_>>(),
        expected.iter().collect::<Vec<_>>()
    );

    // It is appended to what the buffer already held.
    let mut out = PublishBuf::new();
    assert!(Publish::new(&mut out).push(b"acct/0", b"header"));
    app.publish(b"acct/1", &fact, &mut Publish::new(&mut out));
    assert_eq!(
        out.iter().collect::<Vec<_>>(),
        vec![
            (b"acct/0".as_slice(), b"header".as_slice()),
            (b"acct/1".as_slice(), b"deposit 5".as_slice()),
        ]
    );

    // A fact the application publishes nothing for leaves existing items alone.
    let mut out = PublishBuf::new();
    assert!(Publish::new(&mut out).push(b"acct/1", b"kept"));
    app.publish(b"acct/1", &Fact::Marked(1), &mut Publish::new(&mut out));
    assert_eq!(
        out.iter().collect::<Vec<_>>(),
        vec![(b"acct/1".as_slice(), b"kept".as_slice())]
    );

    // Multi-topic publication is forwarded verbatim with routing key intact.
    struct MultiTopic;
    impl App for MultiTopic {
        type Command = ();
        type Query = ();
        type Fact = u8;
        type Reply = ();
        type Answer = ();
        type Rejection = ();
        type State = ();
        fn init(&self, _: zr_core::PartitionId) {}
        fn decide(&self, _: &(), _: &(), _: &DecideCtx<'_>, _: &mut Vec<u8>) -> Result<(), ()> {
            Ok(())
        }
        fn apply(&self, _: &mut (), _: &u8, _: &mut ApplyCtx<'_>) {}
        fn query(&self, _: &(), _: &(), _: &QueryCtx<'_>) {}
        fn publish(&self, key: &[u8], fact: &u8, out: &mut Publish<'_>) {
            let mut t1 = key.to_vec();
            t1.extend_from_slice(b"/a");
            let mut t2 = key.to_vec();
            t2.extend_from_slice(b"/b");
            out.push(&t1, &[*fact]);
            out.push(&t2, &[*fact + 1]);
        }
        fn encode_fact(&self, f: &u8, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
            out.push(*f);
        }
        fn decode_fact(
            &self,
            b: &[u8],
            _ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<u8>, CodecError> {
            b.first()
                .copied()
                .map(DecodeOutcome::Value)
                .ok_or_else(|| CodecError::new("empty"))
        }
        fn encode_reply(&self, _: &(), _ctx: &CodecCtx<'_>, _: &mut Vec<u8>) {}
        fn decode_reply(
            &self,
            _: &[u8],
            _ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<()>, CodecError> {
            Ok(DecodeOutcome::Value(()))
        }
    }
    let sealed_multi = Sealed::new(MultiTopic, keys(), [3; NONCE_LEN]);
    let mut multi_buf = PublishBuf::new();
    sealed_multi.publish(b"scope", &7, &mut Publish::new(&mut multi_buf));
    assert_eq!(
        multi_buf.iter().collect::<Vec<_>>(),
        vec![
            (b"scope/a".as_slice(), [7u8].as_slice()),
            (b"scope/b".as_slice(), [8u8].as_slice()),
        ]
    );
    assert_eq!(sealed_multi.nonces().issued(), 0);

    // Nothing was sealed along the way.
    assert_eq!(app.nonces().issued(), 0);
}

#[test]
fn on_timer_is_forwarded() {
    let app = app();
    let timer = Timer::new(6, Timestamp(1), b"account-1".to_vec(), Vec::new());
    let funded = State {
        balance: 1,
        ..app.init(2)
    };
    assert_eq!(app.on_timer(&funded, &timer), Some(Command::Mark(6)));
    assert_eq!(app.on_timer(&app.init(2), &timer), None);
}

#[test]
fn what_crosses_the_network_is_forwarded_as_it_is() {
    let app = app();

    let mut payload = 5u64.to_be_bytes().to_vec();
    payload.extend_from_slice(b"note");
    assert_eq!(
        app.decode_command("deposit", &payload),
        Ok(Command::Deposit {
            amount: 5,
            note: b"note".to_vec(),
        })
    );
    assert_eq!(app.decode_command("mark", &[3]), Ok(Command::Mark(3)));
    assert_eq!(
        app.decode_command("unheard of", &[]),
        Err(CodecError::new("bad command"))
    );

    assert_eq!(app.decode_query("balance", &[]), Ok(Query::Balance));
    assert_eq!(app.decode_query("position", &[]), Ok(Query::Position));
    assert_eq!(
        app.decode_query("balance", &[1]),
        Err(CodecError::new("bad query"))
    );

    let mut out = b"header ".to_vec();
    app.encode_client_reply(&Reply { balance: 12 }, &mut out);
    assert_eq!(out, b"header balance 12");

    let mut out = b"header ".to_vec();
    app.encode_answer(&0x0102_0304_0506_0708, &mut out);
    assert_eq!(out, b"header \x01\x02\x03\x04\x05\x06\x07\x08");

    let mut out = b"header ".to_vec();
    app.encode_rejection(&"nothing to deposit".to_string(), &mut out);
    assert_eq!(out, b"header nothing to deposit");

    assert_eq!(app.nonces().issued(), 0);
}

#[test]
fn a_reply_is_stored_sealed_and_sent_in_the_clear() {
    let app = app();
    let reply = Reply { balance: 12 };
    let ctx = CodecCtx::new(
        2,
        b"account-1",
        Position {
            partition: 2,
            lsn: Lsn(9),
        },
    );

    let mut stored = Vec::new();
    app.encode_reply(&reply, &ctx, &mut stored);
    assert_ne!(stored, 12u64.to_be_bytes());
    assert_eq!(
        app.open_reply_with_context(ctx, &stored).unwrap(),
        DecodeOutcome::Value(12u64.to_be_bytes().to_vec())
    );
    assert_eq!(
        app.decode_reply(&stored, &ctx),
        Ok(DecodeOutcome::Value(reply.clone()))
    );

    // What a client is sent is the wrapped application's own form, and it
    // draws no nonce.
    let issued = app.nonces().issued();
    let mut sent = Vec::new();
    app.encode_client_reply(&reply, &mut sent);
    assert_eq!(sent, b"balance 12");
    assert_eq!(app.nonces().issued(), issued);
}

#[test]
fn the_blobs_a_fact_names_are_the_wrapped_applications_own() {
    const { assert!(<Sealed<Ledger> as App>::TRACKS_BLOBS) };
    const { assert!(!<Sealed<Bare> as App>::TRACKS_BLOBS) };
    let app = app();
    let mut out = Vec::new();
    app.blob_refs(&Fact::Marked(7), &mut out);
    app.blob_refs(&deposit(5, b"note"), &mut out);
    app.blob_refs(&Fact::Marked(9), &mut out);
    let named: Vec<([u8; 32], u64)> = out.iter().map(|blob| (blob.hash, blob.len)).collect();
    assert_eq!(named, vec![([7; 32], 7), ([9; 32], 9)]);
    let mut none = Vec::new();
    bare().blob_refs(&5, &mut none);
    assert!(none.is_empty());
}

#[test]
fn defaults_of_the_wrapped_application_stay_defaults() {
    let app = bare();
    let timer = Timer::new(1, Timestamp(1), Vec::new(), Vec::new());

    let mut pub_buf = PublishBuf::new();
    assert!(Publish::new(&mut pub_buf).push(b"k", b"kept"));
    app.publish(b"k", &5, &mut Publish::new(&mut pub_buf));
    assert_eq!(
        pub_buf.iter().collect::<Vec<_>>(),
        vec![(b"k".as_slice(), b"kept".as_slice())]
    );
    let mut out = b"kept".to_vec();
    assert_eq!(app.on_timer(&9, &timer), None);
    assert_eq!(
        app.decode_command("any", b"thing"),
        Err(CodecError::unsupported())
    );
    assert_eq!(
        app.decode_query("any", b"thing"),
        Err(CodecError::unsupported())
    );
    app.encode_client_reply(&(), &mut out);
    app.encode_answer(&7, &mut out);
    app.encode_rejection(&(), &mut out);
    let sctx = SnapshotCtx::new(
        0,
        Position {
            partition: 0,
            lsn: Lsn(1),
        },
    );
    assert!(!app.snapshot(&9, sctx, &mut out));
    assert_eq!(out, b"kept");
    assert_eq!(app.erases(&5), None);

    // A snapshot that opens is handed to the application, which has no
    // snapshots and says so.
    let mut stored = Vec::new();
    app.seal(Kind::Snapshot, b"some state", &mut stored)
        .unwrap();
    assert_eq!(app.restore(&stored, sctx), Err(CodecError::unsupported()));
}

/// The names of the methods written between the line that starts with
/// `opening` and the next line that is a closing brace alone.
fn methods(source: &str, opening: &str) -> Vec<String> {
    let mut names: Vec<String> = source
        .lines()
        .skip_while(|line| !line.starts_with(opening))
        .skip(1)
        .take_while(|line| *line != "}")
        .filter_map(|line| line.strip_prefix("    fn "))
        .filter_map(|rest| rest.split(['(', '<']).next())
        .map(str::to_string)
        .collect();
    names.sort();
    names
}

#[test]
fn every_method_of_the_trait_is_forwarded() {
    // `Sealed` must hand on every method of `App`, including those with a
    // default body: one it left out would quietly replace the wrapped
    // application's own version with the default. The compiler cannot see
    // that, so this compares the trait's source with the wrapper's. Outside
    // the workspace the trait's source is not beside this crate, and there
    // is nothing to compare.
    let Ok(app_source) = std::fs::read_to_string(APP_SOURCE) else {
        return;
    };
    let sealed_source = std::fs::read_to_string(SEALED_SOURCE).unwrap();

    let declared = methods(&app_source, "pub trait App");
    let forwarded = methods(
        &sealed_source,
        "impl<A: App, N: NonceSource> App for Sealed<A, N>",
    );
    for name in ["init", "decide", "apply", "query", "encode_fact", "restore"] {
        assert!(
            declared.iter().any(|have| have == name),
            "the trait's methods were not found: {declared:?}"
        );
    }
    assert_eq!(
        forwarded, declared,
        "the wrapper must forward exactly the methods the trait declares"
    );
}

#[test]
fn the_method_list_reader_reads_what_it_should() {
    let source = "\
pub trait Other {
    fn not_this(&self);
}

pub trait App: Send {
    type Fact;

    /// Documented.
    fn first(&self) -> u8;
    fn second<T>(&self, value: T) {
        fn_like(value);
    }
    fn third(
        &self,
    );
}

fn outside() {}
";
    assert_eq!(
        methods(source, "pub trait App"),
        vec!["first", "second", "third"]
    );
    assert!(methods(source, "pub trait Missing").is_empty());
}

#[test]
fn erases_is_forwarded_without_drawing_a_nonce() {
    #[derive(Clone, Debug)]
    enum ScopeFact {
        Write(Vec<u8>),
        Erase(Vec<u8>),
    }

    struct ErasingApp;

    impl App for ErasingApp {
        type Command = ();
        type Query = ();
        type Fact = ScopeFact;
        type Reply = ();
        type Answer = ();
        type Rejection = ();
        type State = ();

        fn init(&self, _: zr_core::PartitionId) {}
        fn decide(
            &self,
            _: &(),
            _: &(),
            _: &DecideCtx<'_>,
            _: &mut Vec<ScopeFact>,
        ) -> Result<(), ()> {
            Ok(())
        }
        fn apply(&self, _: &mut (), _: &ScopeFact, _: &mut ApplyCtx<'_>) {}
        fn query(&self, _: &(), _: &(), _: &QueryCtx<'_>) {}
        fn encode_fact(&self, fact: &ScopeFact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
            match fact {
                ScopeFact::Write(v) => {
                    out.push(1);
                    out.extend_from_slice(v);
                }
                ScopeFact::Erase(scope) => {
                    out.push(2);
                    out.extend_from_slice(scope);
                }
            }
        }
        fn decode_fact(
            &self,
            bytes: &[u8],
            _ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<ScopeFact>, CodecError> {
            match bytes {
                [1, rest @ ..] => Ok(DecodeOutcome::Value(ScopeFact::Write(rest.to_vec()))),
                [2, rest @ ..] => Ok(DecodeOutcome::Value(ScopeFact::Erase(rest.to_vec()))),
                _ => Err(CodecError::new("bad scope fact")),
            }
        }
        fn encode_reply(&self, _: &(), _ctx: &CodecCtx<'_>, _: &mut Vec<u8>) {}
        fn decode_reply(
            &self,
            _: &[u8],
            _ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<()>, CodecError> {
            Ok(DecodeOutcome::Value(()))
        }
        fn erases<'a>(&self, fact: &'a ScopeFact) -> Option<&'a [u8]> {
            match fact {
                ScopeFact::Write(_) => None,
                ScopeFact::Erase(scope) => Some(scope.as_slice()),
            }
        }
    }

    let wrapped = Sealed::new(ErasingApp, keys(), [3; NONCE_LEN]);
    let write = ScopeFact::Write(b"hello".to_vec());
    let erase = ScopeFact::Erase(b"acme/user-7".to_vec());
    assert_eq!(wrapped.erases(&write), None);
    assert_eq!(wrapped.erases(&erase), Some(b"acme/user-7".as_slice()));
    assert_eq!(wrapped.nonces().issued(), 0);
}
