//! Limits for each tenant of a store that keeps tenants apart, on both
//! blob stores of this crate.

use zero_rs_blob::{BlobConfig, BlobScope, BlobSecret, FileBlobStore, MemBlobStore, TenantUse};
use zr_core::{BlobPin, BlobRef, BlobStore, StoreError, Timestamp};
use zr_io::{SimClock, SimDisk};

/// A blob store that tells what it counts for a tenant.
trait Counted: BlobStore {
    fn usage(&self, tenant: &[u8]) -> TenantUse;
}

impl Counted for FileBlobStore {
    fn usage(&self, tenant: &[u8]) -> TenantUse {
        self.tenant_use(tenant)
    }
}

impl Counted for MemBlobStore {
    fn usage(&self, tenant: &[u8]) -> TenantUse {
        self.tenant_use(tenant)
    }
}

fn keyed(tune: impl FnOnce(&mut BlobConfig)) -> BlobConfig {
    let mut config = BlobConfig {
        scope: BlobScope::TenantKeyed {
            secret: BlobSecret::new([3u8; 32]),
        },
        ..BlobConfig::default()
    };
    tune(&mut config);
    config
}

/// A file-backed store on a simulated disk, and one in memory, both with
/// `config`.
fn stores(seed: u64, config: &BlobConfig) -> Vec<(&'static str, Box<dyn Counted>)> {
    let disk = SimDisk::new(seed, SimClock::new(0));
    vec![
        (
            "file",
            Box::new(FileBlobStore::open(disk.dir("blobs"), config.clone()).expect("open")),
        ),
        (
            "memory",
            Box::new(MemBlobStore::with_config(config.clone()).expect("limits")),
        ),
    ]
}

fn stage(store: &mut dyn BlobStore, tenant: &[u8], content: &[u8]) -> Result<BlobRef, StoreError> {
    stage_until(store, tenant, content, 1_000)
}

fn stage_until(
    store: &mut dyn BlobStore,
    tenant: &[u8],
    content: &[u8],
    expires: u64,
) -> Result<BlobRef, StoreError> {
    let id = store.begin_for(tenant)?;
    store.write(id, content)?;
    store.finish_staged(id, Timestamp(expires))
}

fn keep(store: &mut dyn BlobStore, tenant: &[u8], content: &[u8]) -> Result<BlobRef, StoreError> {
    let id = store.begin_for(tenant)?;
    store.write(id, content)?;
    store.finish(id)
}

fn usage(staged: usize, staged_bytes: u64, added_bytes: u64) -> TenantUse {
    let mut used = TenantUse::default();
    used.staged = staged;
    used.staged_bytes = staged_bytes;
    used.added_bytes = added_bytes;
    used
}

#[test]
fn one_tenant_at_its_staging_limit_does_not_keep_another_tenant_out() {
    let config = keyed(|config| {
        config.max_staged = 4;
        config.max_staged_per_tenant = Some(2);
    });
    for (kind, mut store) in stores(1, &config) {
        let store = &mut *store;
        // Tenant a stages until it is turned away.
        let mut staged = Vec::new();
        let refused = loop {
            let content = format!("upload {} of a", staged.len());
            match stage(store, b"a", content.as_bytes()) {
                Ok(blob) => staged.push(blob),
                Err(error) => break error,
            }
            assert!(staged.len() <= 4, "{kind}: a staged past every limit");
        };
        assert!(
            matches!(refused, StoreError::Full(_)),
            "{kind}: {refused:?}"
        );
        let b = stage(store, b"b", b"upload of b");
        assert!(
            b.is_ok(),
            "{kind}: b's upload is refused while a is at its limit: {b:?}"
        );
        assert_eq!(staged.len(), 2, "{kind}: a staged up to its own limit");
    }
}

#[test]
fn a_tenants_staged_bytes_are_bounded_and_come_back_when_its_blobs_are_pinned_or_swept() {
    let config = keyed(|config| {
        config.max_staged_bytes = 1_000;
        config.max_staged_bytes_per_tenant = Some(100);
        // So that the bytes a tenant adds are counted too.
        config.max_added_bytes_per_tenant = Some(1_000);
    });
    let sixty = [6u8; 60];
    let fifty = [5u8; 50];
    for (kind, mut store) in stores(2, &config) {
        let store = &mut *store;
        let first = stage_until(store, b"a", &sixty, 100).expect("staged");
        assert_eq!(store.usage(b"a"), usage(1, 60, 0), "{kind}");
        let refused = stage(store, b"a", &fifty);
        assert!(
            matches!(&refused, Err(StoreError::Full(why)) if why.contains("for the tenant")),
            "{kind}: {refused:?}"
        );
        // The same content again is the same blob: it takes no more room.
        assert_eq!(stage(store, b"a", &sixty).expect("staged again"), first);
        assert_eq!(store.usage(b"a"), usage(1, 60, 0), "{kind}");
        // Another tenant has room of its own.
        stage(store, b"b", &sixty).expect("b stages");
        stage(store, b"b", &[7u8; 40]).expect("b stages up to its limit");
        assert_eq!(store.usage(b"b"), usage(2, 100, 0), "{kind}");
        // A blob kept for good already needs no room.
        keep(store, b"a", &fifty).expect("kept");
        stage(store, b"a", &fifty).expect("a blob kept for good is not refused");
        assert_eq!(store.usage(b"a"), usage(1, 60, 50), "{kind}");
        // Pinned, the blob leaves the tenant's staged blobs.
        let mut pins = Vec::new();
        store.pin(&[first], &mut pins).expect("pin");
        assert_eq!(pins, [BlobPin::Pinned], "{kind}");
        assert_eq!(store.usage(b"a"), usage(0, 0, 50), "{kind}");
        let second = stage_until(store, b"a", &[8u8; 100], 100).expect("room again");
        assert_eq!(store.usage(b"a"), usage(1, 100, 50), "{kind}");
        // Swept, it leaves them too.
        assert_eq!(store.sweep(Timestamp(500), 10).expect("sweep"), 1, "{kind}");
        assert!(
            !store.contains_for(b"a", &second).expect("contains"),
            "{kind}"
        );
        assert_eq!(store.usage(b"a"), usage(0, 0, 50), "{kind}");
        assert_eq!(store.usage(b"b"), usage(2, 100, 0), "{kind}");
        // Kept for good all at once, nothing is staged for anyone.
        store.keep_staged().expect("keep staged");
        assert_eq!(store.usage(b"b"), usage(0, 0, 0), "{kind}");
    }
}

#[test]
fn a_tenant_past_the_bytes_it_may_add_is_refused_as_invalid_and_another_tenant_is_not() {
    let config = keyed(|config| config.max_added_bytes_per_tenant = Some(100));
    let sixty = [6u8; 60];
    for (kind, mut store) in stores(3, &config) {
        let store = &mut *store;
        let first = keep(store, b"a", &sixty).expect("kept");
        // Not `Full`, which says that trying again later may succeed: the
        // count starts again only when the store is opened again.
        let refused = keep(store, b"a", &[7u8; 60]);
        assert!(
            matches!(&refused, Err(StoreError::Invalid(why)) if why.contains("may add 100")),
            "{kind}: {refused:?}"
        );
        // The same content again adds nothing, so it is not refused.
        assert_eq!(keep(store, b"a", &sixty).expect("kept again"), first);
        keep(store, b"a", &[8u8; 40]).expect("up to the limit");
        assert_eq!(store.usage(b"a"), usage(0, 0, 100), "{kind}");
        // Another tenant's bytes are its own.
        keep(store, b"b", &sixty).expect("b keeps");
        assert_eq!(store.usage(b"b"), usage(0, 0, 60), "{kind}");
    }
}

#[test]
fn with_no_limit_on_the_bytes_a_tenant_adds_they_are_not_counted() {
    let config = keyed(|_| {});
    for (kind, mut store) in stores(7, &config) {
        let store = &mut *store;
        for tenant in [b"a", b"b", b"c"] {
            keep(store, tenant, &[tenant[0]; 60]).expect("kept");
            assert_eq!(store.usage(tenant), TenantUse::default(), "{kind}");
        }
    }
}

#[test]
fn under_shared_naming_no_tenant_is_counted_or_held_to_a_tenant_limit() {
    let config = BlobConfig {
        max_staged_per_tenant: Some(1),
        max_staged_bytes_per_tenant: Some(10),
        max_added_bytes_per_tenant: Some(10),
        ..BlobConfig::default()
    };
    for (kind, mut store) in stores(4, &config) {
        let store = &mut *store;
        for n in 0..3u8 {
            stage(store, b"a", &[n; 20]).expect("staged");
            keep(store, b"a", &[n + 10; 20]).expect("kept");
        }
        assert_eq!(store.usage(b"a"), TenantUse::default(), "{kind}");
    }
}

#[test]
fn a_limit_of_no_staged_blobs_for_a_tenant_is_refused() {
    let config = keyed(|config| config.max_staged_per_tenant = Some(0));
    let disk = SimDisk::new(5, SimClock::new(0));
    assert!(matches!(
        FileBlobStore::open(disk.dir("blobs"), config.clone()),
        Err(StoreError::Invalid(_))
    ));
    assert!(matches!(
        MemBlobStore::with_config(config),
        Err(StoreError::Invalid(_))
    ));
}

#[test]
fn what_a_file_store_counts_for_a_tenant_starts_again_when_it_is_opened() {
    let config = keyed(|config| {
        config.max_staged_per_tenant = Some(1);
        config.max_added_bytes_per_tenant = Some(100);
    });
    let disk = SimDisk::new(6, SimClock::new(0));
    let mut store = FileBlobStore::open(disk.dir("blobs"), config.clone()).expect("open");
    let staged = stage(&mut store, b"a", b"staged before").expect("staged");
    keep(&mut store, b"a", &[1u8; 100]).expect("kept");
    assert_eq!(store.tenant_use(b"a"), usage(1, 13, 100));
    drop(store);
    let mut store = FileBlobStore::open(disk.dir("blobs"), config).expect("open again");
    // The staged blob is still there and counts for every tenant together,
    // but its name does not say whose it is.
    assert_eq!(store.staged(), (1, 13));
    assert_eq!(store.tenant_use(b"a"), TenantUse::default());
    assert!(store.contains_for(b"a", &staged).expect("contains"));
    stage(&mut store, b"a", b"staged after").expect("staged");
    keep(&mut store, b"a", &[2u8; 100]).expect("kept");
    assert_eq!(store.tenant_use(b"a"), usage(1, 12, 100));
}
