//! Choosing a server's certificate for a handshake takes one read of its
//! table and allocates nothing, whether the name is in the table or not.
//!
//! The allocator counts this test's own thread alone: the test harness's
//! thread may allocate while the test runs, once it has started it. The
//! counter is still one for the whole process, so this file holds this one
//! test only.

use zero_rs_transport::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use zero_rs_transport::{CertTable, ServerCerts};
use zr_base::alloc::Counting;

#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

#[test]
fn choosing_a_certificate_reads_the_table_once_and_allocates_nothing() {
    const CHOICES: u64 = 30_000;
    let issue = |name: &str| {
        let cert = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
        (vec![cert.cert.der().clone()], key)
    };
    let (chain, key) = issue("localhost");
    let mut table = CertTable::new(chain, key).unwrap();
    for name in ["a.test", "b.test", "c.test"] {
        let (chain, key) = issue(name);
        table.name(name, chain, key).unwrap();
    }
    let certs = ServerCerts::new(table);
    let names = [Some("a.test"), Some("b.test"), Some("unknown.test"), None];
    // Warm: the first read of a lock may set it up.
    for name in names {
        certs.choose(name);
    }
    let before = certs.lookups();
    ALLOCATOR.start_here();
    let mut chosen = 0usize;
    for i in 0..CHOICES {
        let cert = certs.choose(names[i as usize % names.len()]);
        chosen += cert.cert.len();
    }
    let allocations = ALLOCATOR.stop();
    assert_eq!(chosen, CHOICES as usize);
    assert_eq!(certs.lookups() - before, CHOICES);
    assert_eq!(
        allocations, 0,
        "{allocations} allocations in {CHOICES} choices"
    );
    // The names are told apart: what the counting saw was a real lookup.
    let a = certs.choose(Some("a.test"));
    let other = certs.choose(Some("unknown.test"));
    assert_ne!(a.cert[0], other.cert[0]);
}
