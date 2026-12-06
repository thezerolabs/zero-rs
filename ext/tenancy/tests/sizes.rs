//! What the gateway hands its backend once the tenant check and the
//! application's checks have rewritten a key.

use bytes::Bytes;
use zero_rs_tenancy::{MAX_TENANT_LEN, SEPARATOR, TenantCheck};
use zr_base::Rng;
use zr_core::{BlobRef, PartitionId, Refusal, RefusalCode};
use zr_gateway::{
    Backend, Check, CheckCtx, Checks, ConnInfo, ConnState, Dispatch, Gateway, Kind, Limits,
    MAX_KEY_PREFIX, Message, RequestId, Slot, Verdict,
};

// The room the gateway leaves for a tenant is the room a tenant needs.
const _: () = assert!(MAX_KEY_PREFIX == MAX_TENANT_LEN + 1);

/// A backend that keeps the length of every key it is given.
#[derive(Default)]
struct Lengths(Vec<usize>);

impl Backend for Lengths {
    fn partition_of(&self, _: &[u8]) -> PartitionId {
        0
    }

    fn derive_idem(&self, domain: zr_core::IdemDomain, input: &[u8]) -> zr_core::IdemKey {
        zr_core::IdemDeriver::NONE.derive(domain, input)
    }

    fn route(&mut self, _: u64, message: Message) -> Result<(), Refusal> {
        self.0.push(message.key.len());
        Ok(())
    }

    fn drop_subscription(&mut self, _: u64, _: RequestId, _: Bytes) {}

    fn store_blob(&mut self, _: u64, _: RequestId, _: Bytes, _: Bytes) -> Result<(), Refusal> {
        Ok(())
    }

    fn load_blob(&mut self, _: u64, _: RequestId, _: Bytes, _: BlobRef) -> Result<(), Refusal> {
        Ok(())
    }
}

/// Puts as many bytes in front of every key as the message's payload is
/// long: a check of the application's that lengthens keys by any amount.
struct Lengthen;

impl Check for Lengthen {
    fn name(&self) -> &'static str {
        "lengthen"
    }

    fn check(&mut self, message: &mut Message, _: &CheckCtx<'_>) -> Verdict {
        let mut key = vec![b'x'; message.payload.len()];
        key.extend_from_slice(&message.key);
        message.key = key.into();
        Verdict::Pass
    }
}

/// A tenant name of 1 to `MAX_TENANT_LEN` bytes, any of them but the
/// separator.
fn tenant(rng: &mut Rng) -> Vec<u8> {
    let mut tenant = vec![0u8; rng.range(1, MAX_TENANT_LEN as u64) as usize];
    rng.fill(&mut tenant);
    for byte in &mut tenant {
        if *byte == SEPARATOR {
            *byte = b't';
        }
    }
    tenant
}

#[test]
fn no_key_longer_than_the_limit_and_the_room_for_a_tenant_reaches_the_backend() {
    let mut rng = Rng::new(0x5123_0001);
    let (mut sent, mut past_max_key, mut refused) = (0, 0, 0);
    let mut too_long = Vec::new();
    for round in 0..400 {
        let max_key = rng.below(2_048) as usize;
        let limits = Limits {
            max_key,
            ..Limits::default()
        };
        // Half the rounds have only the tenant check, half the tenant check
        // and a check of the application's after it.
        let mut checks = Checks::new().with(
            Slot::Tenant,
            Box::new(TenantCheck::new().default_tenant(tenant(&mut rng)).unwrap()),
        );
        let lengthens = round % 2 == 1;
        if lengthens {
            checks = checks.with(Slot::Custom, Box::new(Lengthen));
        }
        let mut gateway = Gateway::new(Lengths::default(), checks, limits);
        let mut conn = ConnState::new(ConnInfo::memory(1));
        for request in 1..=25 {
            let mut key = vec![0u8; rng.below(max_key as u64 + 64) as usize];
            rng.fill(&mut key);
            let kind =
                [Kind::Command, Kind::Query, Kind::Signal, Kind::Subscribe][rng.below(4) as usize];
            let mut message = Message::new(kind, request);
            message.name = Bytes::from_static(b"n");
            message.key = key.clone().into();
            if lengthens {
                message.payload = vec![0u8; rng.below(600) as usize].into();
            }
            let outcome = gateway.conn(&mut conn).submit(message);
            sent += 1;
            match outcome {
                Ok(()) => {
                    let len = *gateway.backend().0.last().unwrap();
                    if len > max_key {
                        past_max_key += 1;
                    }
                    if len > max_key + MAX_KEY_PREFIX {
                        too_long.push((max_key, len));
                    }
                }
                Err(refusal) => {
                    assert_eq!(refusal.code, RefusalCode::TooLarge, "{}", refusal.detail);
                    // Only a key past the limit, or one a check of the
                    // application's lengthened, is refused.
                    assert!(key.len() > max_key || lengthens, "{}", refusal.detail);
                    refused += 1;
                }
            }
        }
    }
    assert!(
        too_long.is_empty(),
        "{} of {sent} keys reached the backend longer than the limit and the room for a tenant, \
         the first (limit, length) {:?}",
        too_long.len(),
        too_long.first()
    );
    // The rewrites took keys past the limit, and some were refused.
    assert!(past_max_key > 1_000, "{past_max_key}");
    assert!(refused > 0);
}
