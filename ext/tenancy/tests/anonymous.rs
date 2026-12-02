//! The tenant check's own word on anonymous use, beside another check of
//! the edge core that lets anonymous messages in.

use zero_rs_tenancy::TenantCheck;
use zr_core::{Refusal, RefusalCode, Timestamp};
use zr_gateway::{Check, CheckCtx, Checks, ConnInfo, Message, Slot, Verdict};

/// A check that lets every message through, names nobody, and says that it
/// means to let anonymous messages in.
struct LetsAnonymousIn;

impl Check for LetsAnonymousIn {
    fn name(&self) -> &'static str {
        "lets-anonymous-in"
    }

    fn check(&mut self, _: &mut Message, _: &CheckCtx<'_>) -> Verdict {
        Verdict::Pass
    }

    fn allows_anonymous(&self) -> bool {
        true
    }
}

fn named_globex() -> TenantCheck {
    TenantCheck::new()
        .server_name("globex.example.com", "globex")
        .unwrap()
        .default_tenant("public")
        .unwrap()
}

/// Runs `checks` on `message` over a connection that asked for the server
/// name of the tenant `globex`.
fn run(checks: &mut Checks, message: &mut Message) -> Verdict {
    let mut conn = ConnInfo::memory(1);
    conn.server_name = "globex.example.com".to_string();
    let ctx = CheckCtx {
        conn: &conn,
        now: 0,
        wall: Timestamp(0),
    };
    checks.run(message, &ctx)
}

#[test]
fn a_tenant_check_told_no_anonymous_use_refuses_it_whatever_another_check_allows() {
    let no_credential = Refusal::new(RefusalCode::Unauthorized, "credential required");
    // Told no, the tenant check refuses an anonymous message the name's
    // tenant, though another check lets anonymous messages in, in whichever
    // order the two were added.
    let lineups = [
        Checks::new()
            .with(Slot::Authenticate, Box::new(LetsAnonymousIn))
            .with(
                Slot::Tenant,
                Box::new(named_globex().allow_anonymous(false)),
            ),
        Checks::new()
            .with(
                Slot::Tenant,
                Box::new(named_globex().allow_anonymous(false)),
            )
            .with(Slot::Authenticate, Box::new(LetsAnonymousIn)),
    ];
    for (n, mut checks) in lineups.into_iter().enumerate() {
        let mut m = Message::query(n as u64, "q", "k", "");
        let before = m.clone();
        assert_eq!(
            run(&mut checks, &mut m),
            Verdict::Refuse(no_credential.clone()),
            "line-up {n}"
        );
        assert_eq!(m, before, "a refused message must not be changed");
    }

    // Not told, it leaves the word to the other check, and the message
    // takes the name's tenant.
    let mut checks = Checks::new()
        .with(Slot::Authenticate, Box::new(LetsAnonymousIn))
        .with(Slot::Tenant, Box::new(named_globex()));
    let mut m = Message::query(3, "q", "k", "");
    assert_eq!(run(&mut checks, &mut m), Verdict::Pass);
    assert_eq!(&m.tenant[..], b"globex");

    // Told no beside a check that lets anonymous messages in without
    // authenticating any, it would refuse every message of its names, and
    // says so.
    let alone = Checks::new()
        .with(Slot::Custom, Box::new(LetsAnonymousIn))
        .with(
            Slot::Tenant,
            Box::new(named_globex().allow_anonymous(false)),
        );
    assert!(alone.misconfigured().is_some());
    let not_told = Checks::new()
        .with(Slot::Custom, Box::new(LetsAnonymousIn))
        .with(Slot::Tenant, Box::new(named_globex()));
    assert_eq!(not_told.misconfigured(), None);
}
