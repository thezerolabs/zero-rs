//! Rules that name a tenant and a key prefix, and a rule that could never
//! hold.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use zero_rs_auth::acl::MAX_PATTERN_LEN;
use zero_rs_auth::{Acl, AclError, Kinds, Names, Rule, Who};
use zr_core::{Refusal, RefusalCode, Timestamp};
use zr_gateway::{Check, CheckCtx, ConnInfo, Kind, Message, Verdict};

/// Runs `acl` on a message of `kind` named `name` from `principal`, with
/// `tenant` and `key` as the tenant check left them, on a connection to the
/// local port `port`.
fn admits(acl: &mut Acl, port: u16, (principal, tenant, kind, name, key): Case<'_>) -> bool {
    let mut conn = ConnInfo::memory(1);
    conn.local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let ctx = CheckCtx {
        conn: &conn,
        now: 0,
        wall: Timestamp(0),
    };
    let mut message = Message::new(kind, 1);
    message.principal = principal.to_vec().into();
    message.tenant = tenant.to_vec().into();
    message.name = name.to_vec().into();
    message.key = key.to_vec().into();
    let before = message.clone();
    let verdict = acl.check(&mut message, &ctx);
    assert_eq!(message, before, "the check changes nothing on the message");
    match verdict {
        Verdict::Pass => true,
        Verdict::Refuse(refusal) => {
            assert_eq!(refusal, Refusal::new(RefusalCode::Forbidden, "not allowed"));
            false
        }
    }
}

/// A principal, a tenant, a kind, a name and a key.
type Case<'a> = (&'a [u8], &'a [u8], Kind, &'a [u8], &'a [u8]);

fn acl() -> Acl {
    Acl::new()
        // Acme's people may send order commands and queries on acme's order
        // keys.
        .allow_rule(
            Rule::new(
                Who::Authenticated,
                Kinds::COMMAND | Kinds::QUERY,
                Names::prefix("orders."),
            )
            .tenant("acme")
            .key_prefix("orders/"),
        )
        .unwrap()
        // Acme's auditor may query any key of acme.
        .allow_rule(Rule::new(Who::principal("auditor"), Kinds::QUERY, Names::Any).tenant("acme"))
        .unwrap()
        // Anyone authenticated may follow the news of its own tenant.
        .allow_rule(Rule::new(Who::Authenticated, Kinds::SUBSCRIBE, Names::Any).key_prefix("news/"))
        .unwrap()
        // Anyone may store a blob for acme, on port 25 only.
        .allow_rule(
            Rule::new(Who::Anyone, Kinds::COMMAND, Names::exact("zr.blob.store"))
                .tenant("acme")
                .key_prefix("")
                .on_port(25),
        )
        .unwrap()
}

#[test]
fn a_rule_with_a_tenant_and_a_key_prefix_admits_and_refuses_as_listed() {
    let mut acl = acl();
    let cmd = Kind::Command;
    let query = Kind::Query;
    let sub = Kind::Subscribe;
    let cases: [(Case<'_>, bool); 31] = [
        // The tenant and the key prefix both hold.
        (
            (
                b"alice",
                b"acme",
                cmd,
                b"orders.create",
                b"acme\x1Forders/17",
            ),
            true,
        ),
        (
            (b"alice", b"acme", query, b"orders.get", b"acme\x1Forders/"),
            true,
        ),
        // A key outside the prefix, or short of it.
        (
            (
                b"alice",
                b"acme",
                cmd,
                b"orders.create",
                b"acme\x1Finvoices/17",
            ),
            false,
        ),
        (
            (b"alice", b"acme", cmd, b"orders.create", b"acme\x1Forders"),
            false,
        ),
        (
            (b"alice", b"acme", cmd, b"orders.create", b"acme\x1F"),
            false,
        ),
        // Another tenant, with its own key or with one that looks like
        // acme's.
        (
            (
                b"alice",
                b"globex",
                cmd,
                b"orders.create",
                b"globex\x1Forders/17",
            ),
            false,
        ),
        (
            (
                b"alice",
                b"globex",
                cmd,
                b"orders.create",
                b"acme\x1Forders/17",
            ),
            false,
        ),
        (
            (b"alice", b"acm", cmd, b"orders.create", b"acm\x1Forders/17"),
            false,
        ),
        (
            (
                b"alice",
                b"acmex",
                cmd,
                b"orders.create",
                b"acmex\x1Forders/17",
            ),
            false,
        ),
        // No tenant: the rule names one, so it does not hold.
        (
            (b"alice", b"", cmd, b"orders.create", b"acme\x1Forders/17"),
            false,
        ),
        // Acme's tenant on a key that was not isolated: keys are compared
        // under the tenant, so it does not hold.
        (
            (b"alice", b"acme", cmd, b"orders.create", b"orders/17"),
            false,
        ),
        (
            (b"alice", b"acme", cmd, b"orders.create", b"acmeorders/17"),
            false,
        ),
        // The key under the tenant must start with the prefix itself.
        (
            (
                b"alice",
                b"acme",
                cmd,
                b"orders.create",
                b"acme\x1F\x1Forders/17",
            ),
            false,
        ),
        (
            (
                b"alice",
                b"acme",
                cmd,
                b"orders.create",
                b"acme\x1Fx/orders/17",
            ),
            false,
        ),
        // The other parts of the rule still count.
        (
            (
                b"alice",
                b"acme",
                Kind::Signal,
                b"orders.create",
                b"acme\x1Forders/17",
            ),
            false,
        ),
        (
            (b"", b"acme", cmd, b"orders.create", b"acme\x1Forders/17"),
            false,
        ),
        (
            (
                b"alice",
                b"acme",
                cmd,
                b"billing.create",
                b"acme\x1Forders/17",
            ),
            false,
        ),
        // A tenant without a key prefix: every key of that tenant.
        (
            (b"auditor", b"acme", query, b"x", b"acme\x1Finvoices/1"),
            true,
        ),
        ((b"auditor", b"acme", query, b"x", b"acme\x1F"), true),
        (
            (b"auditor", b"globex", query, b"x", b"globex\x1Finvoices/1"),
            false,
        ),
        (
            (b"auditor", b"acme", cmd, b"x", b"acme\x1Finvoices/1"),
            false,
        ),
        // A key prefix without a tenant: under whatever tenant the message
        // has.
        (
            (b"bob", b"globex", sub, b"", b"globex\x1Fnews/sports"),
            true,
        ),
        ((b"bob", b"acme", sub, b"", b"acme\x1Fnews/"), true),
        ((b"bob", b"globex", sub, b"", b"globex\x1Fsports"), false),
        ((b"bob", b"globex", sub, b"", b"news/sports"), false),
        // With no tenant check at all, the key as the client sent it.
        ((b"bob", b"", sub, b"", b"news/sports"), true),
        ((b"bob", b"", sub, b"", b"globex\x1Fnews/sports"), false),
        // Under a rule for one port only.
        ((b"", b"acme", cmd, b"zr.blob.store", b"acme\x1F"), false),
        (
            (b"", b"globex", cmd, b"zr.blob.store", b"globex\x1F"),
            false,
        ),
        ((b"", b"acme", cmd, b"zr.blob.store", b""), false),
        ((b"", b"acme", cmd, b"zr.blob.dropped", b"acme\x1F"), false),
    ];
    for (case, want) in cases {
        let (principal, tenant, kind, name, key) = case;
        assert_eq!(
            admits(&mut acl, 443, case),
            want,
            "{:?} of {:?}: {kind:?} {:?} on {:?}",
            String::from_utf8_lossy(principal),
            String::from_utf8_lossy(tenant),
            String::from_utf8_lossy(name),
            String::from_utf8_lossy(key),
        );
    }

    // On port 25 the blob rule holds, for acme's isolated empty key only:
    // a blob request comes with an empty key.
    let blob: [(Case<'_>, bool); 4] = [
        ((b"", b"acme", cmd, b"zr.blob.store", b"acme\x1F"), true),
        (
            (b"", b"globex", cmd, b"zr.blob.store", b"globex\x1F"),
            false,
        ),
        ((b"", b"acme", cmd, b"zr.blob.store", b""), false),
        ((b"", b"acme", query, b"zr.blob.store", b"acme\x1F"), false),
    ];
    for (case, want) in blob {
        assert_eq!(admits(&mut acl, 25, case), want, "{case:?} on port 25");
    }
}

#[test]
fn rules_that_name_a_tenant_or_a_key_do_not_count_without_one() {
    let acl = Acl::new()
        .allow_rule(Rule::new(Who::Authenticated, Kinds::QUERY, Names::Any).tenant("acme"))
        .unwrap()
        .allow_rule(Rule::new(Who::Authenticated, Kinds::COMMAND, Names::Any).key_prefix(""))
        .unwrap();
    assert_eq!(acl.len(), 2);
    // `permits` and `permits_on` are given neither, so only the rules that
    // name neither count there.
    assert!(!acl.permits(b"alice", Kind::Query, b"q"));
    assert!(!acl.permits_on(0, b"alice", Kind::Query, b"q"));
    assert!(!acl.permits(b"alice", Kind::Command, b"c"));
    assert!(!acl.permits_on(0, b"alice", Kind::Command, b"c"));
}

#[test]
fn a_rule_names_a_tenant_and_a_key_prefix_within_limits() {
    let rule = || Rule::new(Who::Anyone, Kinds::QUERY, Names::Any);
    for tenant in [&b""[..], b"ac\x1Fme", b"\x1F", b"acme\x1F"] {
        assert_eq!(
            Acl::new().allow_rule(rule().tenant(tenant)).err(),
            Some(AclError::Tenant),
            "{tenant:?}"
        );
    }
    let long = vec![b'x'; MAX_PATTERN_LEN + 1];
    let fits = vec![b'x'; MAX_PATTERN_LEN];
    assert_eq!(
        Acl::new().allow_rule(rule().tenant(long.clone())).err(),
        Some(AclError::TooLong)
    );
    assert_eq!(
        Acl::new().allow_rule(rule().key_prefix(long)).err(),
        Some(AclError::TooLong)
    );
    let acl = Acl::new()
        .allow_rule(rule().tenant(fits.clone()).key_prefix(fits))
        .unwrap();
    assert_eq!(acl.len(), 1);
    // The rest of a rule has the limits it always had.
    assert_eq!(
        Acl::new()
            .allow_rule(Rule::new(Who::principal(""), Kinds::QUERY, Names::Any).tenant("acme"))
            .err(),
        Some(AclError::EmptyPrincipal)
    );
}

#[test]
fn a_rule_on_unsubscribe_alone_is_refused_with_its_own_error() {
    let rule = || Rule::new(Who::Anyone, Kinds::UNSUBSCRIBE, Names::Any);
    assert_eq!(
        Acl::new()
            .allow(Who::Anyone, Kinds::UNSUBSCRIBE, Names::Any)
            .err(),
        Some(AclError::Unsubscribe)
    );
    assert_eq!(
        Acl::new()
            .allow_on(25, Who::Authenticated, Kinds::UNSUBSCRIBE, Names::Any)
            .err(),
        Some(AclError::Unsubscribe)
    );
    assert_eq!(
        Acl::new().allow_rule(rule().tenant("acme")).err(),
        Some(AclError::Unsubscribe)
    );
    assert_eq!(
        Acl::new()
            .allow(
                Who::Anyone,
                Kinds::UNSUBSCRIBE | Kinds::UNSUBSCRIBE,
                Names::Any
            )
            .err(),
        Some(AclError::Unsubscribe)
    );
    assert!(AclError::Unsubscribe.to_string().contains("UNSUBSCRIBE"));
    // A rule on other kinds as well holds for those, and every kind is
    // every kind, however it is written.
    for kinds in [
        Kinds::QUERY | Kinds::UNSUBSCRIBE,
        Kinds::ALL,
        Kinds::COMMAND | Kinds::QUERY | Kinds::SIGNAL | Kinds::SUBSCRIBE | Kinds::UNSUBSCRIBE,
    ] {
        let acl = Acl::new()
            .allow(Who::Anyone, kinds, Names::Any)
            .unwrap_or_else(|e| panic!("{kinds:?}: {e}"));
        assert!(acl.permits(b"", Kind::Query, b"q"));
    }
}
