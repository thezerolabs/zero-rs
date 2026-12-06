//! Verified client certificate names accepted as credentials by `TokenAuth`.

use std::sync::Arc;

use zr_core::{RefusalCode, Timestamp};
use zr_gateway::{Check, CheckCtx, Checks, ConnInfo, Message, Slot, Verdict, VerifiedName};

use zero_rs_auth::{Acl, Claims, Keys, Kinds, Names, TokenAuth, TokenId, Who, issue};

const SECRET: [u8; 32] = [0x42; 32];
const WALL: Timestamp = Timestamp(1_000_000);
const LATER: Timestamp = Timestamp(2_000_000);

fn keys() -> Keys {
    Keys::new(1, &SECRET).unwrap()
}

fn conn_with(name: Option<VerifiedName>) -> ConnInfo {
    let mut conn = ConnInfo::memory(1);
    conn.client_certificate = name.is_some();
    conn.verified_name = name.map(Arc::new);
    conn
}

fn token_for(principal: &str, id: u8, expires: Timestamp) -> String {
    let claims = Claims::new(principal, expires)
        .unwrap()
        .with_id(TokenId::new([id; 16]))
        .with_issued_at(Timestamp(900_000));
    issue(&keys(), &claims)
}

#[test]
fn client_cert_is_refused_by_default_when_no_token_is_given() {
    let mut auth = TokenAuth::new(keys());
    let conn = conn_with(Some(VerifiedName::Dns("alice.clients.test".into())));
    let ctx = CheckCtx {
        conn: &conn,
        now: 0,
        wall: WALL,
    };
    let mut msg = Message::query(1, "balance", "alice", "");
    match auth.check(&mut msg, &ctx) {
        Verdict::Refuse(refusal) => {
            assert_eq!(refusal.code, RefusalCode::Unauthorized);
            assert_eq!(refusal.detail, "credential required");
        }
        Verdict::Pass => panic!("client certificate passed while trust_client_certs was off"),
    }
    assert!(msg.principal.is_empty());
}

#[test]
fn client_cert_with_setting_on_authenticates_with_typed_principal() {
    let mut auth = TokenAuth::new(keys()).trust_client_certs(true);
    let cases = [
        (
            VerifiedName::Dns("alice.clients.test".into()),
            &b"dns:alice.clients.test"[..],
        ),
        (
            VerifiedName::Email("alice@clients.test".into()),
            &b"email:alice@clients.test"[..],
        ),
        (
            VerifiedName::Uri("spiffe://clients.test/alice".into()),
            &b"uri:spiffe://clients.test/alice"[..],
        ),
        (
            VerifiedName::CommonName("alice@clients.test".into()),
            &b"cn:alice@clients.test"[..],
        ),
    ];
    for (name, expected) in cases {
        let conn = conn_with(Some(name.clone()));
        let ctx = CheckCtx {
            conn: &conn,
            now: 0,
            wall: WALL,
        };
        let mut msg = Message::query(1, "balance", "alice", "");
        assert_eq!(auth.check(&mut msg, &ctx), Verdict::Pass, "{name:?}");
        assert_eq!(&msg.principal[..], expected, "{name:?}");
        assert!(auth.grant().is_none(), "client cert sets no token grant");
    }
}

#[test]
fn different_verified_name_kinds_cannot_spoof_each_other_in_acl() {
    let mut checks = Checks::new()
        .with(
            Slot::Authenticate,
            Box::new(TokenAuth::new(keys()).trust_client_certs(true)),
        )
        .with(
            Slot::Authorize,
            Box::new(
                Acl::new()
                    .allow(
                        Who::Principal("email:alice@example.com".into()),
                        Kinds::ALL,
                        Names::Any,
                    )
                    .unwrap(),
            ),
        );
    let email_conn = conn_with(Some(VerifiedName::Email("alice@example.com".into())));
    let cn_conn = conn_with(Some(VerifiedName::CommonName("alice@example.com".into())));
    let mut email_msg = Message::query(1, "balance", "alice", "");
    assert_eq!(
        checks.run(
            &mut email_msg,
            &CheckCtx {
                conn: &email_conn,
                now: 0,
                wall: WALL,
            }
        ),
        Verdict::Pass
    );
    let mut cn_msg = Message::query(2, "balance", "alice", "");
    assert!(matches!(
        checks.run(
            &mut cn_msg,
            &CheckCtx {
                conn: &cn_conn,
                now: 0,
                wall: WALL,
            }
        ),
        Verdict::Refuse(refusal) if refusal.code == RefusalCode::Forbidden
    ));
}

#[test]
fn client_without_certificate_is_unaffected_and_anonymous_still_works() {
    let mut strict = TokenAuth::new(keys()).trust_client_certs(true);
    let conn = conn_with(None);
    let ctx = CheckCtx {
        conn: &conn,
        now: 0,
        wall: WALL,
    };
    let mut msg = Message::query(1, "balance", "alice", "");
    assert!(matches!(
        strict.check(&mut msg, &ctx),
        Verdict::Refuse(refusal) if refusal.code == RefusalCode::Unauthorized
    ));

    // A certificate without a verified name (for example a filtered common name)
    // is also not accepted as a credential.
    let mut unnamed = ConnInfo::memory(2);
    unnamed.client_certificate = true;
    unnamed.verified_name = None;
    let mut msg = Message::query(2, "balance", "alice", "");
    assert!(matches!(
        strict.check(
            &mut msg,
            &CheckCtx {
                conn: &unnamed,
                now: 0,
                wall: WALL,
            }
        ),
        Verdict::Refuse(refusal) if refusal.code == RefusalCode::Unauthorized
    ));

    // Empty or control-character names are rejected even if constructed directly.
    for bad in [
        VerifiedName::Dns(String::new()),
        VerifiedName::Dns("bad\nname".into()),
        VerifiedName::Email("a\0b".into()),
    ] {
        let bad_conn = conn_with(Some(bad.clone()));
        let mut msg = Message::query(3, "balance", "alice", "");
        assert!(
            matches!(
                strict.check(
                    &mut msg,
                    &CheckCtx {
                        conn: &bad_conn,
                        now: 0,
                        wall: WALL,
                    }
                ),
                Verdict::Refuse(refusal) if refusal.code == RefusalCode::Unauthorized
            ),
            "{bad:?}"
        );
    }

    // With allow_anonymous(true), missing cert passes anonymously while verified cert sets principal.
    let mut open = TokenAuth::new(keys())
        .trust_client_certs(true)
        .allow_anonymous(true);
    let mut anon = Message::query(4, "balance", "alice", "");
    assert_eq!(open.check(&mut anon, &ctx), Verdict::Pass);
    assert!(anon.principal.is_empty());

    let cert_conn = conn_with(Some(VerifiedName::Dns("bob.clients.test".into())));
    let mut cert_msg = Message::query(5, "balance", "bob", "");
    assert_eq!(
        open.check(
            &mut cert_msg,
            &CheckCtx {
                conn: &cert_conn,
                now: 0,
                wall: WALL,
            }
        ),
        Verdict::Pass
    );
    assert_eq!(&cert_msg.principal[..], b"dns:bob.clients.test");
}

#[test]
fn bearer_token_takes_precedence_and_invalid_token_does_not_fall_back_to_cert() {
    let mut auth = TokenAuth::new(keys())
        .trust_client_certs(true)
        .failure_limit(None);
    let conn = conn_with(Some(VerifiedName::Dns("cert-user.clients.test".into())));
    let ctx = CheckCtx {
        conn: &conn,
        now: 0,
        wall: WALL,
    };

    // Valid token sets the token's principal and records its grant.
    let good = token_for("token-user", 1, LATER);
    let mut msg = Message::query(1, "balance", "a", "").with_credential(good);
    assert_eq!(auth.check(&mut msg, &ctx), Verdict::Pass);
    assert_eq!(&msg.principal[..], b"token-user");
    assert_eq!(auth.grant().and_then(|g| g.id), Some([1; 16]));

    // Invalid token is refused instead of silently falling back to the cert.
    let mut bad_msg = Message::query(2, "balance", "a", "").with_credential("garbage");
    assert!(matches!(
        auth.check(&mut bad_msg, &ctx),
        Verdict::Refuse(refusal) if refusal.code == RefusalCode::Unauthorized
    ));

    // Expired token is refused instead of falling back to the cert.
    let expired = token_for("token-user", 2, Timestamp(950_000));
    let mut exp_msg = Message::query(3, "balance", "a", "").with_credential(expired);
    assert!(matches!(
        auth.check(&mut exp_msg, &ctx),
        Verdict::Refuse(refusal) if refusal.detail == "expired credential"
    ));

    // Revoked token is refused instead of falling back to the cert.
    auth.revoke(TokenId::new([3; 16]), LATER, WALL).unwrap();
    let revoked = token_for("token-user", 3, LATER);
    let mut rev_msg = Message::query(4, "balance", "a", "").with_credential(revoked);
    assert!(matches!(
        auth.check(&mut rev_msg, &ctx),
        Verdict::Refuse(refusal) if refusal.detail == "revoked credential"
    ));
}
