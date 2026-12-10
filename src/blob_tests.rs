use super::*;
use crate::blind::tests::{approve_fixture, encrypted_fixture};

fn fixture(max_scope_bytes: u64) -> (PathBuf, BlindStore) {
    let path = std::env::temp_dir().join(format!("rusty-chunks-test-{}", rand::random::<u64>()));
    let mut store = BlindStore::open(path.clone()).unwrap();
    approve_fixture(&store);
    store.max_scope_bytes = max_scope_bytes;
    (path, store)
}

#[test]
fn chunk_and_snapshot_writes_share_quota_without_charging_exact_retries() {
    let bytes = [12; 128];
    let id = digest(b"chunk-name");
    let (path, store) = fixture((bytes.len() + 1024) as u64);
    let save = |id: &str, data: &[u8]| {
        store.save_blob_chunk(
            "opaque-scope",
            &"w".repeat(43),
            id,
            data,
            "test-chunk-request-id",
        )
    };
    save(&id, &bytes).unwrap();
    assert_eq!(
        store
            .save(
                "opaque-scope",
                &"w".repeat(43),
                encrypted_fixture(),
                "snapshot"
            )
            .unwrap_err(),
        "Storage capacity exceeded"
    );
    assert_eq!(
        save(&digest(b"another-name"), &[4; 2048]).unwrap_err().0,
        StatusCode::INSUFFICIENT_STORAGE
    );
    save(&id, &bytes).unwrap();
    assert_eq!(
        store.scope_storage_bytes("opaque-scope").unwrap(),
        bytes.len() as u64
    );
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn chunk_retry_waits_for_durability_and_refuses_substitution() {
    let (path, store) = fixture(MAX_SCOPE_BYTES);
    let id = digest(b"retry-chunk");
    let bytes = [32; 128];
    let directory = path.join("scopes/opaque-scope/blob-chunks");
    let save = |bytes: &[u8]| {
        store.save_blob_chunk(
            "opaque-scope",
            &"w".repeat(43),
            &id,
            bytes,
            "durability-retry-test",
        )
    };
    FAILED_DIRECTORY_SYNC.with(|failure| *failure.borrow_mut() = Some(directory.clone()));
    let failed = save(&bytes);
    FAILED_DIRECTORY_SYNC.with(|failure| *failure.borrow_mut() = None);
    assert_eq!(failed.unwrap_err().0, StatusCode::SERVICE_UNAVAILABLE);
    let receipt = save(&bytes).unwrap();
    assert_eq!(receipt.payload["objectId"], id);
    assert_eq!(receipt.payload["ciphertextDigest"], digest(&bytes));
    assert_eq!(save(&[33; 128]).unwrap_err().0, StatusCode::CONFLICT);
    assert_eq!(directory_usage(&directory).unwrap().1, 1);
    assert_eq!(read_chunk(&directory.join(id)).unwrap(), bytes);
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn chunk_writes_enforce_scope_revocation_and_bounds() {
    let (path, store) = fixture(MAX_SCOPE_BYTES);
    let id = digest(b"protected-chunk");
    let save = |scope: &str, data: &[u8]| {
        store.save_blob_chunk(scope, &"w".repeat(43), &id, data, "test-scoped-chunk-id")
    };
    assert_eq!(
        save("other-scope", &[4; 17]).unwrap_err().0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        save("opaque-scope", &vec![0; MAX_CIPHERTEXT_BYTES + 1])
            .unwrap_err()
            .0,
        StatusCode::BAD_REQUEST
    );
    store
        .approve(
            "opaque-scope",
            ScopeApproval {
                expected_revision: 1,
                read_token: "r".repeat(43),
                write_token: "w".repeat(43),
                revoked: true,
            },
        )
        .unwrap();
    assert_eq!(
        save("opaque-scope", &[4; 17]).unwrap_err().0,
        StatusCode::FORBIDDEN
    );
    fs::remove_dir_all(path).unwrap();
}
