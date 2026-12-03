//! What a blob store counts for a tenant, read by code that holds the store
//! as a `dyn BlobStore`, as the runtime and a server hold it.

use zero_rs_blob::{BlobConfig, BlobScope, BlobSecret, FileBlobStore, MemBlobStore, TenantUse};
use zr_core::{BlobRef, BlobStore, BlobWriteId, StoreError, Timestamp};
use zr_io::{SimClock, SimDisk};

/// Tenants kept apart, with the bytes each adds counted.
fn keyed() -> BlobConfig {
    BlobConfig {
        scope: BlobScope::TenantKeyed {
            secret: BlobSecret::new([5u8; 32]),
        },
        max_added_bytes_per_tenant: Some(1_000),
        ..BlobConfig::default()
    }
}

#[test]
fn a_tenants_use_of_a_blob_store_is_read_through_the_trait_after_one_staged_upload() {
    let disk = SimDisk::new(1, SimClock::new(0));
    let stores: Vec<(&str, Box<dyn BlobStore>)> = vec![
        (
            "file",
            Box::new(FileBlobStore::open(disk.dir("blobs"), keyed()).expect("open")),
        ),
        (
            "memory",
            Box::new(MemBlobStore::with_config(keyed()).expect("limits")),
        ),
    ];
    for (kind, mut store) in stores {
        assert_eq!(
            store.tenant_use(b"a"),
            Some(TenantUse::default()),
            "{kind}: nothing staged yet"
        );
        let id = store.begin_for(b"a").expect("begin");
        store.write(id, b"one upload").expect("write");
        store.finish_staged(id, Timestamp(1_000)).expect("staged");
        assert_eq!(
            store.tenant_use(b"a"),
            Some({
                let mut used = TenantUse::default();
                used.staged = 1;
                used.staged_bytes = 10;
                used
            }),
            "{kind}"
        );
        assert_eq!(
            store.tenant_use(b"b"),
            Some(TenantUse::default()),
            "{kind}: another tenant has none of it"
        );
    }
}

/// A store that keeps no counts for its tenants.
struct Plain;

impl BlobStore for Plain {
    fn begin(&mut self) -> Result<BlobWriteId, StoreError> {
        Err(StoreError::Invalid("plain".into()))
    }

    fn write(&mut self, _: BlobWriteId, _: &[u8]) -> Result<(), StoreError> {
        Ok(())
    }

    fn finish(&mut self, _: BlobWriteId) -> Result<BlobRef, StoreError> {
        Err(StoreError::Invalid("plain".into()))
    }

    fn abort(&mut self, _: BlobWriteId) {}

    fn contains(&self, _: &BlobRef) -> Result<bool, StoreError> {
        Ok(false)
    }

    fn read(&self, _: &BlobRef, _: u64, _: &mut [u8]) -> Result<usize, StoreError> {
        Ok(0)
    }
}

#[test]
fn a_blob_store_that_keeps_no_counts_says_nothing_of_a_tenants_use() {
    let store: Box<dyn BlobStore> = Box::new(Plain);
    assert_eq!(store.tenant_use(b"a"), None);
}
