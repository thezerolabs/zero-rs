//! The tenant check as the gateway runs it.

use zero_rs_tenancy::{
    MAX_TENANT_LEN, SEPARATOR, ServerNameRule, TenantCheck, join_key, split_key, valid_tenant,
};
use zr_base::Rng;
use zr_core::{Refusal, RefusalCode, Timestamp};
use zr_gateway::{Check, CheckCtx, Checks, ConnInfo, Kind, Message, Slot, Verdict};

const KINDS: [Kind; 5] = [
    Kind::Command,
    Kind::Query,
    Kind::Signal,
    Kind::Subscribe,
    Kind::Unsubscribe,
];

fn conn(server_name: &str) -> ConnInfo {
    let mut conn = ConnInfo::memory(1);
    conn.server_name = server_name.to_string();
    conn
}

/// Runs `check` on `message` over a connection that asked for `server_name`.
fn run(check: &mut dyn Check, message: &mut Message, server_name: &str) -> Verdict {
    let conn = conn(server_name);
    let ctx = CheckCtx {
        conn: &conn,
        now: 0,
        wall: Timestamp(0),
    };
    check.check(message, &ctx)
}

fn refusal(verdict: Verdict) -> Refusal {
    match verdict {
        Verdict::Refuse(refusal) => refusal,
        Verdict::Pass => panic!("the message passed"),
    }
}

/// A command with key `order-17` from `principal`, with `tenant` already on
/// it as an authentication check would leave it.
fn message(principal: &str, tenant: &str) -> Message {
    let mut message = Message::command(1, "orders.create", "order-17", "payload");
    message.principal = principal.to_string().into();
    message.tenant = tenant.to_string().into();
    message
}

/// A check with every source filled in, each naming a different tenant,
/// under the rule that lets any principal take the server name's tenant.
fn every_source() -> TenantCheck {
    TenantCheck::new()
        .principal("alice", "from-principal")
        .unwrap()
        .server_name("acme.example.com", "from-server-name")
        .unwrap()
        .default_tenant("from-default")
        .unwrap()
        .server_names(ServerNameRule::Anyone)
}

#[test]
fn the_tenant_set_by_authentication_comes_first() {
    let mut check = every_source();
    let mut m = message("alice", "from-token");
    assert_eq!(run(&mut check, &mut m, "acme.example.com"), Verdict::Pass);
    assert_eq!(&m.tenant[..], b"from-token");
    assert_eq!(&m.key[..], b"from-token\x1Forder-17");
}

#[test]
fn the_principal_table_comes_second() {
    let mut check = every_source();
    let mut m = message("alice", "");
    assert_eq!(run(&mut check, &mut m, "acme.example.com"), Verdict::Pass);
    assert_eq!(&m.tenant[..], b"from-principal");
    assert_eq!(&m.key[..], b"from-principal\x1Forder-17");
}

#[test]
fn the_server_name_comes_third() {
    let mut check = every_source();
    // A principal the table does not know.
    let mut m = message("bob", "");
    assert_eq!(run(&mut check, &mut m, "acme.example.com"), Verdict::Pass);
    assert_eq!(&m.tenant[..], b"from-server-name");
    assert_eq!(&m.key[..], b"from-server-name\x1Forder-17");

    // No principal at all.
    let mut m = message("", "");
    assert_eq!(run(&mut check, &mut m, "acme.example.com"), Verdict::Pass);
    assert_eq!(&m.tenant[..], b"from-server-name");
}

#[test]
fn the_default_comes_last() {
    let mut check = every_source();
    let mut m = message("bob", "");
    assert_eq!(run(&mut check, &mut m, "other.example.com"), Verdict::Pass);
    assert_eq!(&m.tenant[..], b"from-default");
    assert_eq!(&m.key[..], b"from-default\x1Forder-17");

    let mut m = message("", "");
    assert_eq!(run(&mut check, &mut m, ""), Verdict::Pass);
    assert_eq!(&m.tenant[..], b"from-default");
}

#[test]
fn each_source_works_on_its_own() {
    let mut by_principal = TenantCheck::new().principal("alice", "acme").unwrap();
    let mut m = message("alice", "");
    assert_eq!(run(&mut by_principal, &mut m, ""), Verdict::Pass);
    assert_eq!(&m.tenant[..], b"acme");

    let mut by_name = TenantCheck::new()
        .server_name("acme.example.com", "acme")
        .unwrap()
        .allow_anonymous(true);
    let mut m = message("", "");
    assert_eq!(run(&mut by_name, &mut m, "acme.example.com"), Verdict::Pass);
    assert_eq!(&m.tenant[..], b"acme");

    let mut by_default = TenantCheck::new().default_tenant("acme").unwrap();
    let mut m = message("", "");
    assert_eq!(run(&mut by_default, &mut m, ""), Verdict::Pass);
    assert_eq!(&m.tenant[..], b"acme");

    let mut by_token = TenantCheck::new();
    let mut m = message("", "acme");
    assert_eq!(run(&mut by_token, &mut m, ""), Verdict::Pass);
    assert_eq!(&m.tenant[..], b"acme");
}

#[test]
fn a_message_no_source_gives_a_tenant_is_forbidden() {
    let mut check = TenantCheck::new()
        .principal("alice", "acme")
        .unwrap()
        .server_name("acme.example.com", "acme")
        .unwrap();
    for (principal, server_name) in [
        ("", ""),
        ("bob", ""),
        ("bob", "other.example.com"),
        ("", "other.example.com"),
        ("alic", "acme.example.co"),
    ] {
        let mut m = message(principal, "");
        let before = m.clone();
        let refused = refusal(run(&mut check, &mut m, server_name));
        assert_eq!(
            refused,
            Refusal::new(RefusalCode::Forbidden, "tenant required")
        );
        assert_eq!(m, before, "a refused message must not be changed");
    }

    // With nothing configured, only authentication can give a tenant.
    let mut bare = TenantCheck::default();
    let refused = refusal(run(&mut bare, &mut message("alice", ""), "x.example.com"));
    assert_eq!(refused.code, RefusalCode::Forbidden);
}

#[test]
fn a_principal_is_refused_the_tenant_of_another_tenants_server_name_by_default() {
    let mut check = TenantCheck::new()
        .principal("alice", "acme")
        .unwrap()
        .server_name("acme.example.com", "acme")
        .unwrap()
        .server_name("globex.example.com", "globex")
        .unwrap()
        .allow_anonymous(true);
    // A principal of acme, and one the table does not know, that connect
    // with globex's server name.
    for principal in ["alice", "mallory"] {
        let mut m = message(principal, "");
        let before = m.clone();
        let verdict = run(&mut check, &mut m, "globex.example.com");
        assert_eq!(
            verdict,
            Verdict::Refuse(Refusal::new(RefusalCode::Forbidden, "tenant required")),
            "{principal} was given tenant {:?}",
            String::from_utf8_lossy(&m.tenant)
        );
        assert_eq!(m, before, "a refused message must not be changed");
    }
    // A principal of acme with acme's server name, and a client with no
    // principal, are given the tenant of the name.
    let mut m = message("alice", "");
    assert_eq!(run(&mut check, &mut m, "acme.example.com"), Verdict::Pass);
    assert_eq!(&m.tenant[..], b"acme");
    let mut m = message("", "");
    assert_eq!(run(&mut check, &mut m, "globex.example.com"), Verdict::Pass);
    assert_eq!(&m.tenant[..], b"globex");
}

#[test]
fn a_credential_let_through_without_a_principal_is_not_given_the_tenant_of_a_server_name() {
    let mut check = TenantCheck::new()
        .server_name("globex.example.com", "globex")
        .unwrap()
        .default_tenant("public")
        .unwrap()
        .allow_anonymous(true);
    // An authenticator that passes a credential without naming who sent
    // it: nothing says the sender is anonymous.
    let mut m = message("", "");
    m.credential = "a token".into();
    let before = m.clone();
    assert_eq!(
        run(&mut check, &mut m, "globex.example.com"),
        Verdict::Refuse(Refusal::new(RefusalCode::Forbidden, "tenant required"))
    );
    assert_eq!(m, before, "a refused message must not be changed");
    // A server name not in the table gives nothing, so it is as before.
    let mut m = message("", "");
    m.credential = "a token".into();
    assert_eq!(run(&mut check, &mut m, "other.example.com"), Verdict::Pass);
    assert_eq!(&m.tenant[..], b"public");
    // Without a credential the message is anonymous, and takes the name's
    // tenant.
    let mut m = message("", "");
    assert_eq!(run(&mut check, &mut m, "globex.example.com"), Verdict::Pass);
    assert_eq!(&m.tenant[..], b"globex");
    // Under the rule of earlier versions, the server name gives it anyway.
    let mut anyone = check.server_names(ServerNameRule::Anyone);
    let mut m = message("", "");
    m.credential = "a token".into();
    assert_eq!(
        run(&mut anyone, &mut m, "globex.example.com"),
        Verdict::Pass
    );
    assert_eq!(&m.tenant[..], b"globex");
}

/// A check that verifies the sender from the connection's client certificate
/// without setting `principal`, and says so when `declared` is true.
struct CertWithoutPrincipal {
    declared: bool,
}

impl Check for CertWithoutPrincipal {
    fn name(&self) -> &'static str {
        "cert-without-principal"
    }

    fn check(&mut self, _: &mut Message, ctx: &CheckCtx<'_>) -> Verdict {
        if ctx.conn.client_certificate {
            Verdict::Pass
        } else {
            Verdict::Refuse(Refusal::new(
                RefusalCode::Unauthorized,
                "certificate required",
            ))
        }
    }

    fn authenticates_without_principal(&self) -> bool {
        self.declared
    }
}

#[test]
fn a_check_that_authenticates_without_a_principal_may_take_a_server_names_tenant() {
    let mut verified = conn("globex.example.com");
    verified.client_certificate = true;
    let verified_ctx = CheckCtx {
        conn: &verified,
        now: 0,
        wall: Timestamp(0),
    };
    let unverified = conn("globex.example.com");
    let unverified_ctx = CheckCtx {
        conn: &unverified,
        now: 0,
        wall: Timestamp(0),
    };
    let tenant = |explicit_no_anon| {
        let check = TenantCheck::new()
            .principal("alice", "acme")
            .unwrap()
            .server_name("globex.example.com", "globex")
            .unwrap()
            .default_tenant("public")
            .unwrap();
        if explicit_no_anon {
            check.allow_anonymous(false)
        } else {
            check
        }
    };

    // A check that does not declare it stays refused: Forbidden with a
    // credential, Unauthorized without one.
    let mut undeclared = Checks::new()
        .with(
            Slot::Authenticate,
            Box::new(CertWithoutPrincipal { declared: false }),
        )
        .with(Slot::Tenant, Box::new(tenant(false)));
    let mut with_cred = Message::query(1, "q", "k", "").with_credential("opaque");
    let before = with_cred.clone();
    assert_eq!(
        undeclared.run(&mut with_cred, &verified_ctx),
        Verdict::Refuse(Refusal::new(RefusalCode::Forbidden, "tenant required"))
    );
    assert_eq!(with_cred, before);
    let mut no_cred = Message::query(2, "q", "k", "");
    assert_eq!(
        undeclared.run(&mut no_cred, &verified_ctx),
        Verdict::Refuse(Refusal::new(
            RefusalCode::Unauthorized,
            "credential required"
        ))
    );

    // One that says so is taken, with or without a credential, and even
    // when anonymous use is explicitly refused.
    for explicit_no_anon in [false, true] {
        let mut declared = Checks::new()
            .with(
                Slot::Authenticate,
                Box::new(CertWithoutPrincipal { declared: true }),
            )
            .with(Slot::Tenant, Box::new(tenant(explicit_no_anon)));
        for (id, cred) in [(3, ""), (4, "opaque")] {
            let mut m = Message::query(id, "q", "k", "");
            if !cred.is_empty() {
                m = m.with_credential(cred);
            }
            assert_eq!(
                declared.run(&mut m, &verified_ctx),
                Verdict::Pass,
                "explicit_no_anon={explicit_no_anon}, cred={cred:?}"
            );
            assert_eq!(&m.tenant[..], b"globex");
            assert_eq!(&m.key[..], b"globex\x1Fk");
        }
        // A connection without a certificate is still stopped by the check.
        let mut unauth = Message::query(5, "q", "k", "");
        assert_eq!(
            declared.run(&mut unauth, &unverified_ctx),
            Verdict::Refuse(Refusal::new(
                RefusalCode::Unauthorized,
                "certificate required"
            ))
        );
        // A principal or tenant set to another tenant is still refused.
        let mut wrong_principal = message("alice", "");
        assert_eq!(
            declared.run(&mut wrong_principal, &verified_ctx),
            Verdict::Refuse(Refusal::new(RefusalCode::Forbidden, "tenant required"))
        );
        let mut wrong_tenant = message("", "acme");
        assert_eq!(
            declared.run(&mut wrong_tenant, &verified_ctx),
            Verdict::Refuse(Refusal::new(RefusalCode::Forbidden, "tenant required"))
        );
    }

    // Even in Slot::Tenant ahead of the tenant check, declaring it counts
    // as authenticating so the lineup is not reported as misconfigured; an
    // undeclared check in Slot::Tenant is still reported.
    let in_tenant_declared = Checks::new()
        .with(
            Slot::Tenant,
            Box::new(CertWithoutPrincipal { declared: true }),
        )
        .with(Slot::Tenant, Box::new(tenant(true)));
    assert_eq!(in_tenant_declared.misconfigured(), None);
    let in_tenant_undeclared = Checks::new()
        .with(
            Slot::Tenant,
            Box::new(CertWithoutPrincipal { declared: false }),
        )
        .with(Slot::Tenant, Box::new(tenant(true)));
    assert!(in_tenant_undeclared.misconfigured().is_some());
}

/// An authentication check that lets every message through and names
/// nobody, and says, as `allows`, whether it means to let anonymous
/// messages in.
struct PassAll {
    allows: bool,
}

impl Check for PassAll {
    fn name(&self) -> &'static str {
        "pass-all"
    }

    fn check(&mut self, _: &mut Message, _: &CheckCtx<'_>) -> Verdict {
        Verdict::Pass
    }

    fn allows_anonymous(&self) -> bool {
        self.allows
    }
}

fn named_globex() -> TenantCheck {
    TenantCheck::new()
        .server_name("globex.example.com", "globex")
        .unwrap()
        .default_tenant("public")
        .unwrap()
}

#[test]
fn an_anonymous_message_takes_the_tenant_of_its_server_name_only_where_anonymous_use_is_meant() {
    let no_credential = Refusal::new(RefusalCode::Unauthorized, "credential required");
    // On its own, with nothing said about anonymous use, the check refuses
    // it as a missing credential is refused, and changes nothing.
    let mut alone = named_globex();
    let mut m = message("", "");
    let before = m.clone();
    assert_eq!(
        run(&mut alone, &mut m, "globex.example.com"),
        Verdict::Refuse(no_credential.clone())
    );
    assert_eq!(m, before, "a refused message must not be changed");
    // A server name that is not in the table gives nothing, so the default
    // is taken as before.
    let mut m = message("", "");
    assert_eq!(run(&mut alone, &mut m, "other.example.com"), Verdict::Pass);
    assert_eq!(&m.tenant[..], b"public");

    let conn = conn("globex.example.com");
    let ctx = CheckCtx {
        conn: &conn,
        now: 0,
        wall: Timestamp(0),
    };
    // Behind an authentication check that lets it through without saying
    // that anonymous use is meant, it is refused all the same.
    let mut checks = Checks::new()
        .with(Slot::Tenant, Box::new(named_globex()))
        .with(Slot::Authenticate, Box::new(PassAll { allows: false }));
    let mut m = Message::query(1, "q", "k", "");
    assert_eq!(checks.run(&mut m, &ctx), Verdict::Refuse(no_credential));
    // Behind one that says so, or with the setting on the tenant check, it
    // takes the name's tenant.
    let mut checks = Checks::new()
        .with(Slot::Tenant, Box::new(named_globex()))
        .with(Slot::Authenticate, Box::new(PassAll { allows: true }));
    let mut m = Message::query(2, "q", "k", "");
    assert_eq!(checks.run(&mut m, &ctx), Verdict::Pass);
    assert_eq!(&m.tenant[..], b"globex");
    let mut checks = Checks::new()
        .with(Slot::Authenticate, Box::new(PassAll { allows: false }))
        .with(Slot::Tenant, Box::new(named_globex().allow_anonymous(true)));
    let mut m = Message::query(3, "q", "k", "");
    assert_eq!(checks.run(&mut m, &ctx), Verdict::Pass);
    assert_eq!(&m.tenant[..], b"globex");
    // The rule of earlier versions gives it the name's tenant anyway.
    let mut anyone = named_globex().server_names(ServerNameRule::Anyone);
    let mut m = message("", "");
    assert_eq!(
        run(&mut anyone, &mut m, "globex.example.com"),
        Verdict::Pass
    );
    assert_eq!(&m.tenant[..], b"globex");
}

#[test]
fn a_tenant_check_that_would_refuse_every_message_of_its_server_names_says_why() {
    let alone = Checks::new().with(Slot::Tenant, Box::new(named_globex()));
    let why = alone
        .misconfigured()
        .expect("no check lets the names' messages in");
    assert!(why.contains("Slot::Authenticate"), "{why}");
    assert!(why.contains("allow_anonymous(true)"), "{why}");
    // An authentication check, one that lets anonymous messages in, the
    // setting, the rule of earlier versions, or no server names at all,
    // and some message can take a name's tenant.
    let fine = [
        Checks::new()
            .with(Slot::Tenant, Box::new(named_globex()))
            .with(Slot::Authenticate, Box::new(PassAll { allows: false })),
        Checks::new()
            .with(Slot::Custom, Box::new(PassAll { allows: true }))
            .with(Slot::Tenant, Box::new(named_globex())),
        Checks::new().with(Slot::Tenant, Box::new(named_globex().allow_anonymous(true))),
        Checks::new().with(
            Slot::Tenant,
            Box::new(named_globex().server_names(ServerNameRule::Anyone)),
        ),
        Checks::new().with(Slot::Tenant, Box::new(TenantCheck::new())),
    ];
    for (n, checks) in fine.iter().enumerate() {
        assert_eq!(checks.misconfigured(), None, "{n}");
    }
}

#[test]
fn a_message_without_a_principal_never_matches_the_principal_table() {
    let mut check = TenantCheck::new().principal("alice", "acme").unwrap();
    let refused = refusal(run(&mut check, &mut message("", ""), ""));
    assert_eq!(refused.code, RefusalCode::Forbidden);
}

#[test]
fn a_tenant_containing_the_separator_is_refused() {
    for isolate in [true, false] {
        let mut check = every_source().isolate_keys(isolate);
        for tenant in ["ac\x1Fme", "\x1Facme", "acme\x1F", "\x1F"] {
            let mut m = message("alice", tenant);
            let before = m.clone();
            let refused = refusal(run(&mut check, &mut m, "acme.example.com"));
            assert_eq!(
                refused,
                Refusal::new(RefusalCode::Forbidden, "invalid tenant"),
                "{tenant:?}, isolation {isolate}"
            );
            assert_eq!(m, before);
        }
    }
}

#[test]
fn a_tenant_that_is_too_long_is_refused() {
    let mut check = every_source();
    let mut m = message("alice", &"t".repeat(MAX_TENANT_LEN + 1));
    let refused = refusal(run(&mut check, &mut m, ""));
    assert_eq!(
        refused,
        Refusal::new(RefusalCode::Forbidden, "invalid tenant")
    );

    let mut m = message("alice", &"t".repeat(MAX_TENANT_LEN));
    assert_eq!(run(&mut check, &mut m, ""), Verdict::Pass);
    assert_eq!(m.key.len(), MAX_TENANT_LEN + 1 + "order-17".len());
}

#[test]
fn keys_are_isolated_for_every_kind_of_message() {
    let mut check = TenantCheck::new().default_tenant("acme").unwrap();
    for kind in KINDS {
        let mut m = Message::new(kind, 9);
        m.key = "topic/7".into();
        assert_eq!(run(&mut check, &mut m, ""), Verdict::Pass, "{kind:?}");
        assert_eq!(&m.key[..], b"acme\x1Ftopic/7", "{kind:?}");
        assert_eq!(
            split_key(&m.key),
            Some((&b"acme"[..], &b"topic/7"[..])),
            "{kind:?}"
        );
    }
}

#[test]
fn an_empty_key_is_isolated_too() {
    let mut check = TenantCheck::new().default_tenant("acme").unwrap();
    let mut m = Message::new(Kind::Query, 1);
    assert_eq!(run(&mut check, &mut m, ""), Verdict::Pass);
    assert_eq!(&m.key[..], b"acme\x1F");
    assert_eq!(split_key(&m.key), Some((&b"acme"[..], &b""[..])));
}

#[test]
fn isolation_can_be_turned_off() {
    let mut check = every_source().isolate_keys(false);
    let mut m = message("alice", "");
    assert_eq!(run(&mut check, &mut m, ""), Verdict::Pass);
    assert_eq!(&m.tenant[..], b"from-principal");
    assert_eq!(&m.key[..], b"order-17");

    // And back on.
    let mut check = check.isolate_keys(true);
    let mut m = message("alice", "");
    assert_eq!(run(&mut check, &mut m, ""), Verdict::Pass);
    assert_eq!(&m.key[..], b"from-principal\x1Forder-17");
}

#[test]
fn two_tenants_never_end_up_with_the_same_key() {
    let mut check = TenantCheck::new()
        .principal("alice", "acme")
        .unwrap()
        .principal("bob", "globex")
        .unwrap();
    let mut a = message("alice", "");
    let mut b = message("bob", "");
    assert_eq!(run(&mut check, &mut a, ""), Verdict::Pass);
    assert_eq!(run(&mut check, &mut b, ""), Verdict::Pass);
    assert_ne!(a.key, b.key);

    // A client cannot reach into another tenant by putting that tenant and
    // a separator in its own key.
    let mut forged = message("alice", "");
    forged.key = "globex\x1Forder-17".into();
    assert_eq!(run(&mut check, &mut forged, ""), Verdict::Pass);
    assert_eq!(&forged.key[..], b"acme\x1Fglobex\x1Forder-17");
    assert_ne!(forged.key, b.key);
    assert_eq!(
        split_key(&forged.key),
        Some((&b"acme"[..], &b"globex\x1Forder-17"[..]))
    );
}

#[test]
fn server_names_are_matched_without_regard_to_case() {
    let mut check = TenantCheck::new()
        .server_name("Acme.Example.com", "acme")
        .unwrap()
        .allow_anonymous(true);
    for name in ["acme.example.com", "ACME.EXAMPLE.COM", "Acme.example.Com"] {
        let mut m = message("", "");
        assert_eq!(run(&mut check, &mut m, name), Verdict::Pass, "{name}");
        assert_eq!(&m.tenant[..], b"acme");
    }
    for name in ["acme.example.com.", "www.acme.example.com", "example.com"] {
        let refused = refusal(run(&mut check, &mut message("", ""), name));
        assert_eq!(refused.code, RefusalCode::Forbidden, "{name}");
    }
    // A hostile server name of any size is handled.
    let huge = "a".repeat(1 << 20);
    let refused = refusal(run(&mut check, &mut message("", ""), &huge));
    assert_eq!(refused.code, RefusalCode::Forbidden);
}

#[test]
fn a_later_mapping_replaces_an_earlier_one() {
    let mut check = TenantCheck::new()
        .principal("alice", "first")
        .unwrap()
        .principal("alice", "second")
        .unwrap()
        .default_tenant("one")
        .unwrap()
        .default_tenant("two")
        .unwrap();
    let mut m = message("alice", "");
    assert_eq!(run(&mut check, &mut m, ""), Verdict::Pass);
    assert_eq!(&m.tenant[..], b"second");
    let mut m = message("bob", "");
    assert_eq!(run(&mut check, &mut m, ""), Verdict::Pass);
    assert_eq!(&m.tenant[..], b"two");
}

#[test]
fn nothing_but_the_tenant_and_the_key_is_changed() {
    let mut check = every_source();
    let mut m = message("alice", "").with_credential("a credential");
    let before = m.clone();
    assert_eq!(run(&mut check, &mut m, ""), Verdict::Pass);
    let mut expected = before;
    expected.tenant = "from-principal".into();
    expected.key = "from-principal\x1Forder-17".into();
    assert_eq!(m, expected);
}

#[test]
fn tenant_names_that_are_not_text_work() {
    let tenant = vec![0x00, 0xFF, 0x80, 0x1E];
    let mut check = TenantCheck::new()
        .principal(vec![0xFE, 0x00], tenant.clone())
        .unwrap();
    let mut m = Message::command(1, "n", vec![0x1F, 0x00], "");
    m.principal = vec![0xFE, 0x00].into();
    assert_eq!(run(&mut check, &mut m, ""), Verdict::Pass);
    assert_eq!(&m.tenant[..], &tenant[..]);
    assert_eq!(split_key(&m.key), Some((&tenant[..], &[0x1F, 0x00][..])));
}

/// Stands in for an authentication check: the credential is
/// `principal` or `principal@tenant`.
struct StandInAuth;

impl Check for StandInAuth {
    fn name(&self) -> &'static str {
        "stand-in-auth"
    }

    fn check(&mut self, message: &mut Message, _ctx: &CheckCtx<'_>) -> Verdict {
        let credential = message.credential.to_vec();
        let mut parts = credential.splitn(2, |byte| *byte == b'@');
        message.principal = parts.next().unwrap_or_default().to_vec().into();
        if let Some(tenant) = parts.next() {
            message.tenant = tenant.to_vec().into();
        }
        Verdict::Pass
    }
}

#[test]
fn in_its_slot_after_authentication() {
    let conn = conn("globex.example.com");
    let ctx = CheckCtx {
        conn: &conn,
        now: 0,
        wall: Timestamp(0),
    };
    let mut checks = Checks::new()
        .with(
            Slot::Tenant,
            Box::new(
                TenantCheck::new()
                    .principal("alice", "acme")
                    .unwrap()
                    .server_name("globex.example.com", "globex")
                    .unwrap()
                    .server_names(ServerNameRule::Anyone),
            ),
        )
        .with(Slot::Authenticate, Box::new(StandInAuth));

    // The credential names the tenant.
    let mut m = Message::query(1, "q", "k", "").with_credential("carol@initech");
    assert_eq!(checks.run(&mut m, &ctx), Verdict::Pass);
    assert_eq!(&m.tenant[..], b"initech");
    assert_eq!(&m.key[..], b"initech\x1Fk");

    // The credential names only a principal the table knows.
    let mut m = Message::query(2, "q", "k", "").with_credential("alice");
    assert_eq!(checks.run(&mut m, &ctx), Verdict::Pass);
    assert_eq!(&m.tenant[..], b"acme");

    // An unknown principal falls back to the connection's server name.
    let mut m = Message::query(3, "q", "k", "").with_credential("dave");
    assert_eq!(checks.run(&mut m, &ctx), Verdict::Pass);
    assert_eq!(&m.tenant[..], b"globex");

    // A credential that names a tenant with the separator is stopped.
    let mut m = Message::query(4, "q", "k", "").with_credential("eve@acme\x1Fx");
    assert_eq!(
        refusal(checks.run(&mut m, &ctx)).code,
        RefusalCode::Forbidden
    );

    // By default the server name gives its tenant to no principal but one
    // of that tenant, and a credential that names another tenant is
    // refused too.
    let mut checks = Checks::new()
        .with(
            Slot::Tenant,
            Box::new(
                TenantCheck::new()
                    .principal("alice", "acme")
                    .unwrap()
                    .server_name("globex.example.com", "globex")
                    .unwrap(),
            ),
        )
        .with(Slot::Authenticate, Box::new(StandInAuth));
    for credential in ["dave", "alice", "carol@initech"] {
        let mut m = Message::query(5, "q", "k", "").with_credential(credential);
        assert_eq!(
            refusal(checks.run(&mut m, &ctx)),
            Refusal::new(RefusalCode::Forbidden, "tenant required"),
            "{credential}"
        );
    }
    let mut m = Message::query(6, "q", "k", "").with_credential("carol@globex");
    assert_eq!(checks.run(&mut m, &ctx), Verdict::Pass);
    assert_eq!(&m.tenant[..], b"globex");
    assert_eq!(&m.key[..], b"globex\x1Fk");

    // A server name that is not in the table leaves the credential's
    // tenant as it is.
    let mut other = ConnInfo::memory(1);
    other.server_name = "other.example.com".to_string();
    let ctx = CheckCtx {
        conn: &other,
        now: 0,
        wall: Timestamp(0),
    };
    let mut m = Message::query(7, "q", "k", "").with_credential("carol@initech");
    assert_eq!(checks.run(&mut m, &ctx), Verdict::Pass);
    assert_eq!(&m.tenant[..], b"initech");
}

#[test]
fn the_check_has_a_name() {
    assert_eq!(TenantCheck::new().name(), "tenant");
}

#[test]
fn random_tenants_and_keys_join_and_split() {
    let mut rng = Rng::new(0x7E4A_0001);
    for _ in 0..20_000 {
        let mut tenant = vec![0u8; rng.range(1, MAX_TENANT_LEN as u64) as usize];
        rng.fill(&mut tenant);
        for byte in &mut tenant {
            if *byte == SEPARATOR {
                *byte = b'_';
            }
        }
        let mut key = vec![0u8; rng.below(64) as usize];
        rng.fill(&mut key);
        if rng.chance(1, 4) && !key.is_empty() {
            let at = rng.below(key.len() as u64) as usize;
            key[at] = SEPARATOR;
        }
        let joined = join_key(&tenant, &key).unwrap();
        assert_eq!(split_key(&joined), Some((&tenant[..], &key[..])));
    }
}

#[test]
fn random_bytes_split_only_into_what_joins_back() {
    let mut rng = Rng::new(0x7E4A_0002);
    for _ in 0..50_000 {
        let mut bytes = vec![0u8; rng.below(600) as usize];
        rng.fill(&mut bytes);
        // Random bytes rarely hold a separator; plant some.
        for _ in 0..rng.below(3) {
            if !bytes.is_empty() {
                let at = rng.below(bytes.len() as u64) as usize;
                bytes[at] = SEPARATOR;
            }
        }
        match split_key(&bytes) {
            Some((tenant, key)) => {
                assert!(valid_tenant(tenant));
                assert_eq!(join_key(tenant, key), Some(bytes.clone()));
            }
            None => {
                let first = bytes.iter().position(|byte| *byte == SEPARATOR);
                assert!(first.is_none_or(|at| at == 0 || at > MAX_TENANT_LEN));
            }
        }
    }
}

#[test]
fn random_messages_pass_only_with_a_valid_tenant_and_an_isolated_key() {
    let mut rng = Rng::new(0x7E4A_0003);
    let mut check = TenantCheck::new()
        .principal("alice", "acme")
        .unwrap()
        .server_name("globex.example.com", "globex")
        .unwrap();
    for _ in 0..20_000 {
        let mut tenant = vec![0u8; rng.below(300) as usize];
        rng.fill(&mut tenant);
        if rng.chance(1, 3) {
            tenant.clear();
        }
        let mut key = vec![0u8; rng.below(40) as usize];
        rng.fill(&mut key);
        let principal: &[u8] = if rng.chance(1, 2) { b"alice" } else { b"zed" };
        let server_name = if rng.chance(1, 2) {
            "GLOBEX.example.com"
        } else {
            "nowhere.example.com"
        };

        let mut m = Message::new(KINDS[rng.below(5) as usize], 1);
        m.key = key.clone().into();
        m.tenant = tenant.clone().into();
        m.principal = principal.to_vec().into();
        let before = m.clone();
        match run(&mut check, &mut m, server_name) {
            Verdict::Pass => {
                assert!(valid_tenant(&m.tenant));
                if !tenant.is_empty() {
                    assert_eq!(&m.tenant[..], &tenant[..]);
                }
                assert_eq!(split_key(&m.key), Some((&m.tenant[..], &key[..])));
            }
            Verdict::Refuse(refused) => {
                assert_eq!(refused.code, RefusalCode::Forbidden);
                assert_eq!(m, before);
            }
        }
    }
}
