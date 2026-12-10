//! Scope-bound immutable objects whose names are derived by the client.
use super::*;
use axum::body::Bytes;
use axum::extract::RawQuery;

pub(super) const MAX_CIPHERTEXT_BYTES: usize = 262_144 + 16;

const MAX_BLOB_CHUNKS: usize = 16_384;

pub(super) fn directory_usage(directory: &Path) -> Result<(u64, usize), String> {
    let mut entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(_) => return Err("Attachment storage unavailable".into()),
    };
    entries.try_fold((0u64, 0usize), |(bytes, count), entry| {
        let entry = entry.map_err(|_| "Attachment storage unavailable")?;
        let metadata = entry
            .metadata()
            .map_err(|_| "Attachment storage unavailable")?;
        if !metadata.is_file() {
            return Err("Invalid attachment storage entry".into());
        }
        Ok((bytes.saturating_add(metadata.len()), count + 1))
    })
}

impl BlindStore {
    pub(super) fn blob_storage_bytes(&self, scope: &str) -> Result<u64, String> {
        let directory = self.scope_dir(scope)?;
        let chunks = directory_usage(&directory.join("blob-chunks"))?.0;
        // Retired files still occupy disk until an operator removes them.
        Ok(chunks.saturating_add(directory_usage(&directory.join("blobs"))?.0))
    }

    pub(super) fn scope_storage_bytes(&self, scope: &str) -> Result<u64, String> {
        let objects = directory_usage(&self.scope_dir(scope)?.join("objects"))?.0;
        Ok(objects
            .saturating_add(self.blob_storage_bytes(scope)?)
            .saturating_add(self.archive_storage_usage(scope)?.0))
    }

    pub(super) fn save_blob_chunk<'a>(
        &self,
        scope: &str,
        auth: impl Into<StorageAuthorization<'a>>,
        id: &str,
        ciphertext: &[u8],
        request_id: &str,
    ) -> Result<SignedEnvelope<Value>, ApiError> {
        validate_id(id)?;
        if !(17..=MAX_CIPHERTEXT_BYTES).contains(&ciphertext.len()) {
            return Err(failure(StatusCode::BAD_REQUEST, "Invalid blob chunk size"));
        }
        if !(20..=64).contains(&request_id.len()) || !valid_id(request_id) {
            return Err(failure(
                StatusCode::BAD_REQUEST,
                "Receipt challenge required",
            ));
        }
        let _guard = self.lock.lock().map_err(|_| unavailable())?;
        let policy = self.authorize(scope, auth, true).map_err(storage_failure)?;
        let path = chunk_path(self, scope, id).map_err(|_| unavailable())?;
        let directory = path.parent().expect("chunk path includes its directory");
        match read_chunk(&path) {
            Ok(existing) if existing == ciphertext => (),
            Ok(_) => {
                return Err(failure(
                    StatusCode::CONFLICT,
                    "Immutable blob chunk mismatch",
                ));
            }
            Err((StatusCode::NOT_FOUND, _)) => {
                let used = self.scope_storage_bytes(scope).map_err(|_| unavailable())?;
                if used.saturating_add(ciphertext.len() as u64) > self.max_scope_bytes
                    || directory_usage(directory).map_err(|_| unavailable())?.1 >= MAX_BLOB_CHUNKS
                {
                    return Err(failure(
                        StatusCode::INSUFFICIENT_STORAGE,
                        "Storage capacity exceeded",
                    ));
                }
                fs::create_dir_all(directory).map_err(|_| unavailable())?;
                atomic_write(&path, ciphertext).map_err(|_| unavailable())?;
            }
            Err(error) => return Err(error),
        }
        // A retry can see a rename left by a failed directory sync.
        sync_directory(directory).map_err(|_| unavailable())?;
        sync_directory(directory.parent().expect("scope directory")).map_err(|_| unavailable())?;
        let service_id = public_key_id(&self.public_key().map_err(|_| unavailable())?)
            .map_err(|_| unavailable())?;
        sign_json_envelope(
            &self.seed,
            json!({
                "kind": "blind-blob-chunk-storage-receipt", "version": 1, "serviceId": service_id,
                "scopeId": scope, "objectId": id, "ciphertextDigest": digest(ciphertext),
                "policyRevision": policy.revision, "requestId": request_id
            }),
            service_id,
            DOMAIN,
        )
        .map_err(|_| unavailable())
    }
}

fn storage_failure(message: String) -> ApiError {
    if message.contains("access") || message == "Scope unavailable" {
        failure(StatusCode::FORBIDDEN, &message)
    } else {
        unavailable()
    }
}

fn chunk_path(store: &BlindStore, scope: &str, id: &str) -> Result<PathBuf, String> {
    Ok(store.scope_dir(scope)?.join("blob-chunks").join(id))
}

fn read_chunk(path: &Path) -> Result<Vec<u8>, ApiError> {
    use std::io::Read;
    let file = File::open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            failure(StatusCode::NOT_FOUND, "Blob chunk unavailable")
        } else {
            unavailable()
        }
    })?;
    let mut bytes = Vec::new();
    file.take((MAX_CIPHERTEXT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| unavailable())?;
    if !(17..=MAX_CIPHERTEXT_BYTES).contains(&bytes.len()) {
        return Err(unavailable());
    }
    Ok(bytes)
}

fn unavailable() -> ApiError {
    failure(
        StatusCode::SERVICE_UNAVAILABLE,
        "Blob chunk storage unavailable",
    )
}

fn validate_id(id: &str) -> Result<(), ApiError> {
    if id.len() != 43
        || !URL_SAFE_NO_PAD
            .decode(id)
            .is_ok_and(|bytes| bytes.len() == 32)
    {
        return Err(failure(StatusCode::BAD_REQUEST, "Invalid blob chunk ID"));
    }
    Ok(())
}

pub(super) async fn upload(
    State(state): State<HttpState>,
    RoutePath((scope, id)): RoutePath<(String, String)>,
    headers: HeaderMap,
    auth: StorageAuthorization<'static>,
    RawQuery(query): RawQuery,
    ciphertext: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    if query.is_some_and(|query| !query.is_empty()) {
        return Err(failure(
            StatusCode::BAD_REQUEST,
            "Unexpected blob chunk query",
        ));
    }
    let request_id = headers
        .get("x-rusty-request-id")
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| failure(StatusCode::BAD_REQUEST, "Receipt challenge required"))?
        .to_owned();
    let receipt = tokio::task::spawn_blocking(move || {
        state
            .store
            .save_blob_chunk(&scope, auth, &id, &ciphertext, &request_id)
    })
    .await
    .map_err(|_| unavailable())??;
    Ok((
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(receipt),
    ))
}

pub(super) async fn download(
    State(state): State<HttpState>,
    RoutePath((scope, id)): RoutePath<(String, String)>,
    auth: StorageAuthorization<'static>,
) -> Result<impl IntoResponse, ApiError> {
    validate_id(&id)?;
    let bytes = tokio::task::spawn_blocking(move || {
        let store = state.store;
        let _guard = store.lock.lock().map_err(|_| unavailable())?;
        store
            .authorize(&scope, auth, false)
            .map_err(storage_failure)?;
        read_chunk(&chunk_path(&store, &scope, &id).map_err(|_| unavailable())?)
    })
    .await
    .map_err(|_| unavailable())??;
    Ok((
        [
            (
                axum::http::header::CACHE_CONTROL,
                "private, no-store, immutable",
            ),
            (axum::http::header::CONTENT_TYPE, "application/octet-stream"),
        ],
        bytes,
    ))
}

#[cfg(test)]
#[path = "blob_tests.rs"]
mod tests;
