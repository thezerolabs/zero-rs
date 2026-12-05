//! The two checks as the gateway runs them.

use zero_rs_auth::{Acl, Claims, Keys, Kinds, Names, TokenAuth, TokenId, Who, issue};
use zr_base::Rng;
use zr_core::{Refusal, RefusalCode, Timestamp};
use zr_gateway::{Check, CheckCtx, Checks, ConnInfo, Kind, Message, Slot, Verdict};

const SECRET_A: [u8; 32] = [0x11; 32];
const SECRET_B: [u8; 32] = [0x22; 32];
const NOW: Timestamp = Timestamp(1_000_000);
const LATER: Timestamp = Timestamp(2_000_000);

fn keys() -> Keys {
    Keys::new(1, &SECRET_A).unwrap()
}

fn token(claims: &Claims) -> String {
    issue(&keys(), claims)
}

/// Claims for "alice", with the id and the issue time the token check
/// requires by default.
fn alice() -> Claims {
    claimed(Claims::new("alice", LATER).unwrap())
}

/// `claims` with an id and an issue time.
fn claimed(claims: Claims) -> Claims {
    let id = claims.principal().len() as u8;
    claims
        .with_id(TokenId::new([id; 16]))
        .with_issued_at(Timestamp(0))
}

/// Runs `check` on `message` at wall-clock time `wall`.
fn run_at(check: &mut dyn Check, message: &mut Message, wall: Timestamp) -> Verdict {
    let conn = ConnInfo::memory(1);
    let ctx = CheckCtx {
        conn: &conn,
        now: 0,
        wall,
    };
    check.check(message, &ctx)
}

fn run(check: &mut dyn Check, message: &mut Message) -> Verdict {
    run_at(check, message, NOW)
}

fn refusal(verdict: Verdict) -> Refusal {
    match verdict {
        Verdict::Refuse(refusal) => refusal,
        Verdict::Pass => panic!("the message passed"),
    }
}

fn query(credential: impl AsRef<[u8]>) -> Message {
    Message::query(1, "q", "key", "").with_credential(credential.as_ref().to_vec())
}

#[test]
fn a_valid_token_sets_the_principal() {
    let mut auth = TokenAuth::new(keys());
    let mut message = query(token(&alice()));
    assert_eq!(run(&mut auth, &mut message), Verdict::Pass);
    assert_eq!(&message.principal[..], b"alice");
    assert!(message.tenant.is_empty());
}

#[test]
fn a_token_that_names_a_tenant_sets_the_tenant() {
    let mut auth = TokenAuth::new(keys());
    let mut message = query(token(&alice().with_tenant("acme").unwrap()));
    assert_eq!(run(&mut auth, &mut message), Verdict::Pass);
    assert_eq!(&message.principal[..], b"alice");
    assert_eq!(&message.tenant[..], b"acme");
}

#[test]
fn a_token_without_a_tenant_leaves_the_tenant_alone() {
    let mut auth = TokenAuth::new(keys());
    let mut message = query(token(&alice()));
    message.tenant = "from-elsewhere".into();
    message.principal = "someone-else".into();
    assert_eq!(run(&mut auth, &mut message), Verdict::Pass);
    assert_eq!(&message.principal[..], b"alice");
    assert_eq!(&message.tenant[..], b"from-elsewhere");
}

#[test]
fn a_token_with_a_tenant_replaces_an_earlier_tenant() {
    let mut auth = TokenAuth::new(keys());
    let mut message = query(token(&alice().with_tenant("acme").unwrap()));
    message.tenant = "from-elsewhere".into();
    assert_eq!(run(&mut auth, &mut message), Verdict::Pass);
    assert_eq!(&message.tenant[..], b"acme");
}

#[test]
fn a_missing_credential_is_unauthorized() {
    let mut auth = TokenAuth::new(keys());
    let mut message = query("");
    let refused = refusal(run(&mut auth, &mut message));
    assert_eq!(refused.code, RefusalCode::Unauthorized);
    assert_eq!(refused.detail, "credential required");
    assert_eq!(refused.retry_after_ms, 0);
    assert!(message.principal.is_empty());
}

#[test]
fn anonymous_messages_pass_with_an_empty_principal_when_allowed() {
    let mut auth = TokenAuth::new(keys()).allow_anonymous(true);
    let mut message = query("");
    assert_eq!(run(&mut auth, &mut message), Verdict::Pass);
    assert!(message.principal.is_empty());
    assert!(message.tenant.is_empty());

    // Whatever was in the principal before, an anonymous message leaves
    // with none.
    let mut message = query("");
    message.principal = "claimed".into();
    assert_eq!(run(&mut auth, &mut message), Verdict::Pass);
    assert!(message.principal.is_empty());
}

#[test]
fn allowing_anonymous_can_be_switched_back_off() {
    let mut auth = TokenAuth::new(keys())
        .allow_anonymous(true)
        .allow_anonymous(false);
    let refused = refusal(run(&mut auth, &mut query("")));
    assert_eq!(refused.code, RefusalCode::Unauthorized);
}

#[test]
fn a_bad_credential_is_refused_even_when_anonymous_is_allowed() {
    let mut auth = TokenAuth::new(keys()).allow_anonymous(true);
    let mut message = query("not-a-token");
    let refused = refusal(run(&mut auth, &mut message));
    assert_eq!(refused.code, RefusalCode::Unauthorized);
    assert_eq!(refused.detail, "invalid credential");
    assert!(message.principal.is_empty());

    // A valid token still authenticates.
    let mut message = query(token(&alice()));
    assert_eq!(run(&mut auth, &mut message), Verdict::Pass);
    assert_eq!(&message.principal[..], b"alice");
}

#[test]
fn every_kind_of_invalid_token_gets_the_same_refusal() {
    let good = token(&alice());
    let mut tampered = good.clone().into_bytes();
    tampered[30] = if tampered[30] == b'A' { b'B' } else { b'A' };
    let wrong_secret = issue(&Keys::new(1, &SECRET_B).unwrap(), &alice());
    let unknown_key = issue(&Keys::new(9, &SECRET_A).unwrap(), &alice());
    let not_yet = token(&alice().with_not_before(Timestamp(NOW.0 + 1)));
    let truncated = &good[..good.len() - 1];
    let padded = format!("{good}=");

    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("garbage", b"garbage".to_vec()),
        ("tampered", tampered),
        ("wrong secret", wrong_secret.into_bytes()),
        ("unknown key", unknown_key.into_bytes()),
        ("not valid yet", not_yet.into_bytes()),
        ("truncated", truncated.as_bytes().to_vec()),
        ("padded", padded.into_bytes()),
        ("too long", vec![b'A'; 100_000]),
        ("binary", vec![0xFF, 0x00, 0x80]),
        ("wrong scheme", format!("Basic {good}").into_bytes()),
    ];
    let want = Refusal::new(RefusalCode::Unauthorized, "invalid credential");
    let mut auth = TokenAuth::new(keys());
    for (what, credential) in cases {
        let mut message = query(credential);
        assert_eq!(refusal(run(&mut auth, &mut message)), want, "{what}");
        assert!(message.principal.is_empty(), "{what} set a principal");
        assert!(message.tenant.is_empty(), "{what} set a tenant");
    }
}

#[test]
fn an_expired_token_is_told_it_expired() {
    let mut auth = TokenAuth::new(keys());
    let credential = token(&alice().with_tenant("acme").unwrap());
    let mut message = query(&credential);
    let refused = refusal(run_at(&mut auth, &mut message, LATER));
    assert_eq!(
        refused,
        Refusal::new(RefusalCode::Unauthorized, "expired credential")
    );
    assert!(message.principal.is_empty());
    assert!(message.tenant.is_empty());

    // One nanosecond earlier it is still good.
    let mut message = query(&credential);
    assert_eq!(
        run_at(&mut auth, &mut message, Timestamp(LATER.0 - 1)),
        Verdict::Pass
    );
}

#[test]
fn a_forged_token_with_an_old_expiry_is_invalid_not_expired() {
    let forged = issue(
        &Keys::new(1, &SECRET_B).unwrap(),
        &Claims::new("alice", Timestamp(1)).unwrap(),
    );
    let mut auth = TokenAuth::new(keys());
    let refused = refusal(run(&mut auth, &mut query(forged)));
    assert_eq!(refused.detail, "invalid credential");
}

#[test]
fn the_time_comes_from_the_context() {
    let mut auth = TokenAuth::new(keys());
    let credential = token(&alice().with_not_before(Timestamp(500)));
    for (wall, passes) in [
        (Timestamp(0), false),
        (Timestamp(499), false),
        (Timestamp(500), true),
        (Timestamp(LATER.0 - 1), true),
        (LATER, false),
        (Timestamp(u64::MAX), false),
    ] {
        let verdict = run_at(&mut auth, &mut query(&credential), wall);
        assert_eq!(verdict == Verdict::Pass, passes, "at {wall:?}");
    }
}

#[test]
fn the_bearer_scheme_may_precede_the_token() {
    let mut auth = TokenAuth::new(keys());
    let good = token(&alice());
    for credential in [
        format!("Bearer {good}"),
        format!("bearer {good}"),
        format!("BEARER {good}"),
    ] {
        let mut message = query(credential);
        assert_eq!(run(&mut auth, &mut message), Verdict::Pass);
        assert_eq!(&message.principal[..], b"alice");
    }
    for credential in [
        format!("Bearer  {good}"),
        format!("Bearer{good}"),
        format!("Bearer {good} "),
        format!(" Bearer {good}"),
        "Bearer ".to_string(),
        "Bearer".to_string(),
    ] {
        let refused = refusal(run(&mut auth, &mut query(&credential)));
        assert_eq!(refused.detail, "invalid credential", "{credential:?}");
    }
}

#[test]
fn rotation_through_the_check() {
    let mut auth = TokenAuth::new(keys());
    let old = token(&alice());
    auth.keys_mut().rotate(2, &SECRET_B).unwrap();
    assert_eq!(auth.keys().current(), 2);
    let new = issue(auth.keys(), &alice());
    assert_eq!(run(&mut auth, &mut query(&old)), Verdict::Pass);
    assert_eq!(run(&mut auth, &mut query(&new)), Verdict::Pass);
    auth.keys_mut().remove(1).unwrap();
    assert_eq!(
        refusal(run(&mut auth, &mut query(&old))).detail,
        "invalid credential"
    );
    assert_eq!(run(&mut auth, &mut query(&new)), Verdict::Pass);
}

#[test]
fn every_truncation_of_a_credential_is_refused() {
    // All of these come from one address, so failed credentials are not
    // counted here: every one of them is to be read.
    let mut auth = TokenAuth::new(keys()).failure_limit(None);
    let good = format!("Bearer {}", token(&alice().with_tenant("acme").unwrap()));
    for cut in 1..good.len() {
        let mut message = query(&good[..cut]);
        let refused = refusal(run(&mut auth, &mut message));
        assert_eq!(refused.code, RefusalCode::Unauthorized, "cut at {cut}");
        assert_eq!(refused.detail, "invalid credential", "cut at {cut}");
        assert!(message.principal.is_empty());
    }
}

#[test]
fn garbage_credentials_never_pass() {
    // All of these come from one address, so failed credentials are not
    // counted here: every one of them is to be read.
    let mut auth = TokenAuth::new(keys())
        .allow_anonymous(true)
        .failure_limit(None);
    let mut rng = Rng::new(0xC0FF_EE01);
    for _ in 0..10_000 {
        let len = rng.range(1, 900) as usize;
        let mut credential = vec![0u8; len];
        rng.fill(&mut credential);
        if rng.chance(1, 4) {
            credential.splice(0..0, b"Bearer ".iter().copied());
        }
        let mut message = query(credential);
        let refused = refusal(run(&mut auth, &mut message));
        assert_eq!(refused.code, RefusalCode::Unauthorized);
        assert_eq!(refused.detail, "invalid credential");
        assert!(message.principal.is_empty());
    }
}

#[test]
fn the_token_check_says_whether_it_lets_anonymous_messages_in() {
    assert!(!TokenAuth::new(keys()).allows_anonymous());
    assert!(
        TokenAuth::new(keys())
            .allow_anonymous(true)
            .allows_anonymous()
    );
    assert!(!Acl::new().allows_anonymous());
}

#[test]
fn the_checks_have_names() {
    assert_eq!(TokenAuth::new(keys()).name(), "token-auth");
    assert_eq!(Acl::new().name(), "acl");
}

#[test]
fn a_token_is_judged_by_the_credential_and_the_time_alone() {
    // So the gateway may check a credential that a batch shares once, and
    // must run the access list for each message.
    let mut auth = TokenAuth::new(keys());
    assert!(auth.credential_only());
    assert!(!acl().credential_only());
    let with_tenant = token(&alice().with_tenant("acme").unwrap());
    let expired = token(&Claims::new("alice", Timestamp(10)).unwrap());
    let messages = [
        Message::query(1, "q", "key", ""),
        Message::command(2, "orders.create", "other", "payload"),
        Message::subscribe(3, "topic"),
    ];
    for message in messages {
        let mut good = message.clone().with_credential(with_tenant.clone());
        assert_eq!(run(&mut auth, &mut good), Verdict::Pass);
        assert_eq!(
            (&good.principal[..], &good.tenant[..]),
            (&b"alice"[..], &b"acme"[..])
        );
        let mut old = message.with_credential(expired.clone());
        assert_eq!(
            refusal(run(&mut auth, &mut old)).detail,
            "expired credential"
        );
    }
}

fn acl() -> Acl {
    Acl::new()
        .allow(Who::Anyone, Kinds::QUERY, Names::prefix("public."))
        .unwrap()
        .allow(
            Who::Authenticated,
            Kinds::QUERY | Kinds::SUBSCRIBE | Kinds::UNSUBSCRIBE,
            Names::Any,
        )
        .unwrap()
        .allow(Who::Authenticated, Kinds::COMMAND, Names::prefix("orders."))
        .unwrap()
        .allow(
            Who::principal("admin"),
            Kinds::COMMAND,
            Names::exact("shutdown"),
        )
        .unwrap()
}

fn message(kind: Kind, name: &str, principal: &str) -> Message {
    let mut message = Message::new(kind, 1);
    message.name = name.to_string().into();
    message.principal = principal.to_string().into();
    message
}

#[test]
fn the_acl_allows_only_what_a_rule_covers() {
    let mut acl = acl();
    let cases = [
        // Anyone may query public names.
        (Kind::Query, "public.status", "", true),
        (Kind::Query, "public.status", "alice", true),
        (Kind::Query, "public", "", false),
        (Kind::Query, "private.status", "", false),
        (Kind::Command, "public.status", "", false),
        // Authenticated principals may query and subscribe to anything.
        (Kind::Query, "private.status", "alice", true),
        (Kind::Subscribe, "", "alice", true),
        (Kind::Unsubscribe, "", "alice", true),
        (Kind::Subscribe, "", "", false),
        (Kind::Signal, "typing", "alice", false),
        // Authenticated principals may send order commands.
        (Kind::Command, "orders.create", "alice", true),
        (Kind::Command, "orders.", "alice", true),
        (Kind::Command, "orders", "alice", false),
        (Kind::Command, "payments.create", "alice", false),
        (Kind::Command, "orders.create", "", false),
        // Only admin may shut down.
        (Kind::Command, "shutdown", "admin", true),
        (Kind::Command, "shutdown", "alice", false),
        (Kind::Command, "shutdown", "administrator", false),
        (Kind::Command, "shutdown", "", false),
        (Kind::Command, "shutdown.now", "admin", false),
    ];
    for (kind, name, principal, allowed) in cases {
        let mut m = message(kind, name, principal);
        let before = m.clone();
        let verdict = run(&mut acl, &mut m);
        assert_eq!(
            verdict == Verdict::Pass,
            allowed,
            "{kind:?} {name:?} from {principal:?}"
        );
        if !allowed {
            assert_eq!(
                refusal(verdict),
                Refusal::new(RefusalCode::Forbidden, "not allowed")
            );
        }
        assert_eq!(m, before, "the acl must not change the message");
    }
}

/// Runs `check` on `message` as if it came in on a connection to the local
/// port `port`.
fn run_on(check: &mut dyn Check, message: &mut Message, port: u16) -> Verdict {
    let mut conn = ConnInfo::memory(1);
    conn.local.set_port(port);
    let ctx = CheckCtx {
        conn: &conn,
        now: 0,
        wall: NOW,
    };
    check.check(message, &ctx)
}

#[test]
fn a_rule_for_one_port_holds_only_on_that_port() {
    // Mail comes in on port 25 with no credential. It may store its blob and
    // send its command there, and nowhere else.
    let mut acl = Acl::new()
        .allow_on(
            25,
            Who::Anyone,
            Kinds::COMMAND,
            Names::exact("zr.blob.store"),
        )
        .unwrap()
        .allow_on(
            25,
            Who::Anyone,
            Kinds::COMMAND,
            Names::exact("smtp.message"),
        )
        .unwrap()
        .allow_on(
            8443,
            Who::principal("admin"),
            Kinds::COMMAND,
            Names::exact("shutdown"),
        )
        .unwrap()
        .allow(Who::Authenticated, Kinds::COMMAND, Names::prefix("orders."))
        .unwrap();
    let cases = [
        (25, Kind::Command, "zr.blob.store", "", true),
        (25, Kind::Command, "smtp.message", "", true),
        (25, Kind::Command, "zr.blob.store", "alice", true),
        (443, Kind::Command, "zr.blob.store", "", false),
        (443, Kind::Command, "smtp.message", "", false),
        (0, Kind::Command, "zr.blob.store", "", false),
        (25, Kind::Query, "zr.blob.load", "", false),
        (8443, Kind::Command, "shutdown", "admin", true),
        (443, Kind::Command, "shutdown", "admin", false),
        (8443, Kind::Command, "shutdown", "alice", false),
        // A rule with no port holds on every port.
        (25, Kind::Command, "orders.create", "alice", true),
        (443, Kind::Command, "orders.create", "alice", true),
        (0, Kind::Command, "orders.create", "alice", true),
        (443, Kind::Command, "orders.create", "", false),
    ];
    for (port, kind, name, principal, allowed) in cases {
        let mut m = message(kind, name, principal);
        let verdict = run_on(&mut acl, &mut m, port);
        assert_eq!(
            verdict == Verdict::Pass,
            allowed,
            "{kind:?} {name:?} from {principal:?} on port {port}"
        );
    }
}

#[test]
fn an_empty_acl_refuses_everything() {
    let mut acl = Acl::new();
    for kind in [
        Kind::Command,
        Kind::Query,
        Kind::Signal,
        Kind::Subscribe,
        Kind::Unsubscribe,
    ] {
        let refused = refusal(run(&mut acl, &mut message(kind, "", "admin")));
        assert_eq!(refused.code, RefusalCode::Forbidden);
    }
}

#[test]
fn names_that_are_not_text_are_compared_as_bytes() {
    let mut acl = Acl::new()
        .allow(Who::Anyone, Kinds::ALL, Names::prefix(vec![0xFF, 0x00]))
        .unwrap();
    let mut m = Message::new(Kind::Command, 1);
    m.name = vec![0xFF, 0x00, 0x7F].into();
    assert_eq!(run(&mut acl, &mut m), Verdict::Pass);
    m.name = vec![0xFF].into();
    assert_eq!(refusal(run(&mut acl, &mut m)).code, RefusalCode::Forbidden);
}

#[test]
fn both_checks_in_their_slots() {
    let conn = ConnInfo::memory(7);
    let ctx = CheckCtx {
        conn: &conn,
        now: 0,
        wall: NOW,
    };
    // Added out of order on purpose: slots decide the order.
    let mut checks = Checks::new().with(Slot::Authorize, Box::new(acl())).with(
        Slot::Authenticate,
        Box::new(TokenAuth::new(keys()).allow_anonymous(true)),
    );

    // Anonymous: public queries only.
    let mut m = Message::query(1, "public.status", "k", "");
    assert_eq!(checks.run(&mut m, &ctx), Verdict::Pass);
    let mut m = Message::command(2, "orders.create", "k", "");
    assert_eq!(
        refusal(checks.run(&mut m, &ctx)).code,
        RefusalCode::Forbidden
    );

    // Authenticated: order commands, but not shutdown.
    let alice = token(&alice());
    let mut m = Message::command(3, "orders.create", "k", "").with_credential(alice.clone());
    assert_eq!(checks.run(&mut m, &ctx), Verdict::Pass);
    assert_eq!(&m.principal[..], b"alice");
    let mut m = Message::command(4, "shutdown", "k", "").with_credential(alice);
    assert_eq!(
        refusal(checks.run(&mut m, &ctx)).code,
        RefusalCode::Forbidden
    );

    // The named principal: shutdown.
    let admin = token(&claimed(Claims::new("admin", LATER).unwrap()));
    let mut m = Message::command(5, "shutdown", "k", "").with_credential(admin);
    assert_eq!(checks.run(&mut m, &ctx), Verdict::Pass);

    // A bad token never reaches the access list.
    let mut m = Message::query(6, "public.status", "k", "").with_credential("bogus");
    assert_eq!(
        refusal(checks.run(&mut m, &ctx)).code,
        RefusalCode::Unauthorized
    );
}

#[test]
fn clones_are_independent_checks() {
    let mut first = TokenAuth::new(keys());
    let mut second = first.clone();
    second.keys_mut().rotate(2, &SECRET_B).unwrap();
    let new = issue(second.keys(), &alice());
    assert_eq!(run(&mut second, &mut query(&new)), Verdict::Pass);
    assert_eq!(
        refusal(run(&mut first, &mut query(&new))).detail,
        "invalid credential"
    );
}
