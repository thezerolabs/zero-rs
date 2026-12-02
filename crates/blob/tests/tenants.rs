//! Limits for each tenant of a store that keeps tenants apart, on both
//! blob stores of this crate.

use zero_rs_blob::{BlobConfig, BlobScope, BlobSecret, FileBlobStore, MemBlobStore};
use zr_core::{BlobRef, BlobStore, StoreError, Timestamp};
use zr_io::{SimClock, SimDisk};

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
fn stores(seed: u64, config: &BlobConfig) -> Vec<(&'static str, Box<dyn BlobStore>)> {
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
    let id = store.begin_for(tenant)?;
    store.write(id, content)?;
    store.finish_staged(id, Timestamp(1_000))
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
