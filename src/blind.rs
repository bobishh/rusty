//! Durable opaque object replication. This module never loads application documents.
use crate::identity_authority::{
    AUTHORITY_REQUEST_TTL_MS, AuthorityReceiptPayload, AuthorityStatusPayload,
    AuthorityUpdateRequest, EnforcementMarkerPayload, EnforcementState, IdentityRequestProof,
    IdentityRootSuccessionReceiptPayload, IdentityRootSuccessionRequest,
    IdentityRootSuccessionStatusPayload, IdentityRootSuccessionTargetReceipt,
    RecentAuthorityUpdate, RecentScopeAuthorityUpdate, ResourcePrincipalGrantRequest,
    ResourcePrincipalRevocationReceiptPayload, ResourcePrincipalRevocationRequest,
    SIGNATURE_DOMAIN, ScopeAuthorityReceiptPayload, ScopeAuthorityStatusPayload,
    ScopeAuthorityUpdateAuthorization, ScopeAuthorityUpdateRequest, ScopePurposeReceiptPayload,
    ScopePurposeUpdateAuthorization, ScopePurposeUpdateRequest, StoredIdentityAuthority,
    StoredIdentityRootSuccession, StoredResourcePrincipalGrant, StoredResourcePrincipalRevocation,
    StoredScopeAuthority, authority_view_hash, canonical_hash, certificate_chain,
    scope_authority_snapshot_hash, scope_authority_status_request_hash, status_request_hash,
    valid_nonce,
};
use crate::telemetry::{Level, Telemetry};
use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::FromRequestParts,
    extract::{DefaultBodyLimit, Path as RoutePath, Query, State},
    http::{HeaderMap, Request, StatusCode},
    middleware::{Next, from_fn_with_state},
    response::{IntoResponse, Response},
    routing::{get, put},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use meta_mesh_core::{
    AUTOMATION_SERVICE_CREDENTIAL_DOMAIN, AutomationCredentialBinding, AutomationOperationBinding,
    AutomationServiceCredential, AutomationServiceCredentialPayload, DeviceCertificate,
    PublicIdentity, SignedEnvelope, WorkspaceGrant, canonicalize_json, public_key_from_seed,
    public_key_id, sign_json_envelope, verify_automation_service_credential,
    verify_device_certificate_chain, verify_signed_envelope,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};
use tower_http::cors::CorsLayer;
#[cfg(test)]
#[path = "archive_tests.rs"]
mod archive_tests;
#[path = "archives.rs"]
mod archives;
#[path = "blobs.rs"]
mod blobs;
#[path = "checkpoint.rs"]
mod checkpoint;
#[path = "identity_catalog_access.rs"]
mod identity_catalog_access;
#[path = "management.rs"]
mod management;
#[cfg(feature = "tincanban-publication")]
#[path = "publication.rs"]
mod publication;
#[cfg(feature = "tincanban-publication")]
use publication::{
    PublicChallengeRequest, authorize_public_delivery_writer, validate_source_heads,
};

pub const DOMAIN: &str = "RUSTY/2";
const SERVICE_CREDENTIAL_PREFIX: &str = "ac1.";
const PRINCIPAL_REVOKED: &str = "Storage principal grant has been revoked";
const INVALID_AUTOMATION_OPERATION: &str = "Invalid automation operation attestation";
const SERVICE_CREDENTIAL_LIFETIME_MS: u64 = 5 * 60 * 1000;
const MAX_SERVICE_CREDENTIAL_BYTES: usize = 4096;
const MAX_OBJECT_BYTES: usize = 16 * 1024 * 1024;
const MAX_SCOPE_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_SCOPE_OBJECTS: usize = 10_000;
const ENROLLMENT_CHALLENGE_TTL_MS: u64 = 120_000;
const MAX_PENDING_CHALLENGES: usize = 128;
const MAX_PENDING_CHALLENGES_PER_SCOPE: usize = 8;
const MAX_SAFE_JS_INTEGER: u64 = 9_007_199_254_740_991;
const CHECKPOINT_GENERATION_REQUIRED: &str =
    "checkpoint generation required; refresh storage inventory before uploading new objects";

type ApiError = (StatusCode, Json<Value>);
fn failure(status: StatusCode, message: &str) -> ApiError {
    (status, Json(json!({"message": message})))
}
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
fn valid_scope_purpose(value: &str) -> bool {
    matches!(value, "workspace" | "person-identity")
}
fn scope_snapshot_contains(
    candidate: &meta_mesh_core::ScopeAuthoritySnapshot,
    accepted: &meta_mesh_core::ScopeAuthoritySnapshot,
) -> bool {
    candidate.genesis == accepted.genesis
        && accepted
            .grants
            .iter()
            .all(|record| candidate.grants.contains(record))
        && accepted
            .grant_issuers
            .iter()
            .all(|record| candidate.grant_issuers.contains(record))
        && accepted
            .revocations
            .iter()
            .all(|record| candidate.revocations.contains(record))
        && accepted
            .control_transfers
            .iter()
            .all(|record| candidate.control_transfers.contains(record))
        && accepted.succession_transfers.iter().all(|record| {
            candidate
                .succession_transfers
                .iter()
                .find(|current| {
                    current.from_control_epoch == record.from_control_epoch
                        && current.claim == record.claim
                })
                .is_some_and(|current| {
                    record
                        .revocations
                        .iter()
                        .all(|revocation| current.revocations.contains(revocation))
                })
        })
}
fn validate_writer_version(version: u8) -> Result<(), String> {
    if matches!(version, 1 | 2) {
        Ok(())
    } else {
        Err("Unsupported writer version".into())
    }
}
fn require_writer_version(policy: &ScopePolicy, writer_version: u8) -> Result<(), String> {
    validate_writer_version(writer_version)?;
    if writer_version < policy.minimum_writer_version {
        return Err("Writer upgrade required".into());
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WriterQuery {
    #[serde(default = "legacy_writer_version")]
    writer_version: u8,
    #[serde(default)]
    observed_sequence: u64,
}
fn digest(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(bytes))
}
fn now_ms() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().try_into().unwrap_or(u64::MAX))
        .map_err(|_| "System clock is before Unix epoch".into())
}
fn trusted_identity_matches(identity: &PublicIdentity, trusted: &PublicIdentity) -> bool {
    identity.person_id == trusted.person_id && identity.public_key == trusted.public_key
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BlindObject {
    version: u8,
    scope_id: String,
    key_epoch: u64,
    nonce: String,
    ciphertext: String,
}
impl BlindObject {
    fn validate(&self, scope: &str) -> Result<(), String> {
        if self.version != 1
            || self.scope_id != scope
            || !valid_id(scope)
            || self.key_epoch == 0
            || self.key_epoch > 9_007_199_254_740_991
        {
            return Err("Invalid object scope or epoch".into());
        }
        let nonce = URL_SAFE_NO_PAD
            .decode(&self.nonce)
            .map_err(|_| "Invalid nonce")?;
        let ciphertext = URL_SAFE_NO_PAD
            .decode(&self.ciphertext)
            .map_err(|_| "Invalid ciphertext")?;
        if nonce.len() != 12 || ciphertext.len() < 16 || ciphertext.len() > MAX_OBJECT_BYTES {
            return Err("Invalid encrypted object size".into());
        }
        Ok(())
    }
    pub fn id(&self) -> Result<String, String> {
        let value = serde_json::to_value(self).map_err(|e| e.to_string())?;
        Ok(digest(
            meta_mesh_core::canonicalize_json(&value)?.as_bytes(),
        ))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ScopePolicy {
    revision: u64,
    #[serde(default = "legacy_writer_version")]
    minimum_writer_version: u8,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    requires_identity_proof: bool,
    read_mac: String,
    write_mac: String,
    revoked: bool,
    #[serde(default)]
    owner_person_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scope_purpose: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    completed_scope_purpose_update: Option<CompletedScopePurposeUpdate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    completed_enrollment: Option<CompletedScopeEnrollment>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CompletedScopeEnrollment {
    request_hash: String,
    receipt: SignedEnvelope<Value>,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CompletedScopePurposeUpdate {
    request_id: String,
    request_hash: String,
    receipt: SignedEnvelope<Value>,
}
fn legacy_writer_version() -> u8 {
    1
}
// Owner proof for one resource, derived from the request or stored policy.
#[derive(Clone)]
struct ResourceOwner {
    identity: PublicIdentity,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EnrollmentChallengeRequest {
    version: u8,
    scope_id: String,
    identity: PublicIdentity,
    device_id: String,
    #[serde(default)]
    scope_purpose: Option<String>,
    certificates: Vec<DeviceCertificate>,
    management_capability: Option<SignedEnvelope<Value>>,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ScopeEnrollmentRequest {
    challenge: SignedEnvelope<Value>,
    identity: PublicIdentity,
    device_id: String,
    certificates: Vec<DeviceCertificate>,
    management_capability: Option<SignedEnvelope<Value>>,
    read_token: String,
    write_token: String,
    revoked: bool,
    authorization: SignedEnvelope<ScopeEnrollmentAuthorization>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ScopeEnrollmentAuthorization {
    kind: String,
    version: u8,
    challenge_id: String,
    nonce: String,
    service_id: String,
    public_origin: String,
    scope_id: String,
    person_id: String,
    device_id: String,
    device_key_id: String,
    expected_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    management_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    minimum_writer_version: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scope_purpose: Option<String>,
    read_token_hash: String,
    write_token_hash: String,
    revoked: bool,
    expires_at: u64,
}
#[cfg(test)]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ScopeApproval {
    expected_revision: u64,
    read_token: String,
    write_token: String,
    revoked: bool,
}
#[cfg(test)]
fn set_scope_writer_floor_for_test(store: &BlindStore, scope: &str, minimum_writer_version: u8) {
    let mut policy = store.policy(scope).unwrap();
    policy.minimum_writer_version = minimum_writer_version;
    atomic_write(
        &store.scope_dir(scope).unwrap().join("policy.json"),
        &serde_json::to_vec(&policy).unwrap(),
    )
    .unwrap();
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PendingChallenge {
    scope_id: String,
    person_id: String,
    device_id: String,
    #[serde(default)]
    scope_purpose: Option<String>,
    expires_at: u64,
    envelope: SignedEnvelope<Value>,
}

fn scope_enrollment_receipt_payload(
    scope: &str,
    request: &ScopeEnrollmentRequest,
    policy: &ScopePolicy,
    service_id: &str,
) -> Result<Value, String> {
    let authorization = serde_json::to_value(&request.authorization)
        .map_err(|_| "Controller authorization invalid")?;
    let authorization_hash = digest(canonicalize_json(&authorization)?.as_bytes());
    let mut receipt = json!({
        "kind": "rusty-scope-policy-receipt", "version": 1,
        "serviceId": service_id, "scopeId": scope,
        "personId": request.identity.person_id, "revision": policy.revision,
        "revoked": request.revoked,
        "challengeId": request.authorization.payload.challenge_id,
        "authorizationHash": authorization_hash
    });
    if request
        .authorization
        .payload
        .minimum_writer_version
        .is_some()
        || policy.minimum_writer_version > 1
    {
        receipt["minimumWriterVersion"] = json!(policy.minimum_writer_version);
    }
    if let Some(scope_purpose) = request.authorization.payload.scope_purpose.as_deref() {
        receipt["scopePurpose"] = json!(scope_purpose);
    }
    Ok(receipt)
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StoredObject {
    sequence: u64,
    object_id: String,
    object: BlindObject,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    checkpoint: Option<checkpoint::CheckpointMarker>,
}
#[derive(Clone)]
struct ObjectMetadata {
    sequence: u64,
    object_id: String,
}

#[derive(Clone)]
pub struct BlindStore {
    telemetry: Telemetry,
    max_scope_bytes: u64,
    directory: Arc<PathBuf>,
    seed: [u8; 32],
    lock: Arc<Mutex<()>>,
    identity_authority_locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::RwLock<()>>>>>,
    resource_scope_locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::RwLock<()>>>>>,
    identity_authority_enforced: Arc<AtomicBool>,
    _process_lock: Arc<File>,
    inventories: Arc<Mutex<HashMap<String, Vec<ObjectMetadata>>>>,
    archive_usage: Arc<Mutex<HashMap<String, (u64, usize)>>>,
    #[cfg(test)]
    management_commit_failure: Arc<std::sync::atomic::AtomicBool>,
}
impl BlindStore {
    pub fn open(directory: PathBuf) -> Result<Self, String> {
        Self::open_with_scope_limit(directory, MAX_SCOPE_BYTES)
    }
    pub fn open_with_scope_limit(directory: PathBuf, max_scope_bytes: u64) -> Result<Self, String> {
        if max_scope_bytes == 0 {
            return Err("Storage scope byte limit must be positive".into());
        }
        if directory.exists() {
            for entry in fs::read_dir(&directory).map_err(|_| "Storage directory unavailable")? {
                let name = entry
                    .map_err(|_| "Storage directory unavailable")?
                    .file_name();
                let name = name.to_str().ok_or("Unknown file in storage directory")?;
                if ![
                    "service-key",
                    "scopes",
                    "storage.lock",
                    "enrollment",
                    "publications",
                    "management",
                    "identity-authorities",
                    "identity-successions",
                    "identity-catalog-access",
                    "identity-authority-enforcement.json",
                ]
                .contains(&name)
                    && !name.starts_with(".pending-")
                {
                    return Err("Legacy or unknown state requires client re-encryption into a fresh directory".into());
                }
            }
            if (directory.join("scopes").exists()
                || directory.join("publications").exists()
                || directory.join("management").exists()
                || directory.join("identity-authorities").exists()
                || directory
                    .join("identity-authority-enforcement.json")
                    .exists()
                || directory.join("identity-successions").exists()
                || directory.join("identity-catalog-access").exists())
                && !directory.join("service-key").exists()
            {
                return Err(
                    "Existing blind storage lost its service key; restore the key before startup"
                        .into(),
                );
            }
        }
        #[cfg(not(feature = "tincanban-publication"))]
        if directory.join("publications").exists()
            || directory.join("management/publication-owners").exists()
        {
            return Err("Existing publications require the tincanban-publication build".into());
        }
        #[cfg(feature = "tincanban-publication")]
        publication::validate_publication_namespace(&directory)?;
        fs::create_dir_all(&directory).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
                .map_err(|e| e.to_string())?;
        }
        let process_lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(directory.join("storage.lock"))
            .map_err(|_| "Storage lock unavailable")?;
        process_lock
            .try_lock()
            .map_err(|_| "Another Rusty process owns this storage directory")?;
        #[cfg(feature = "tincanban-publication")]
        publication::recover_publication_temps(&directory)?;
        let seed_path = directory.join("service-key");
        let seed = if seed_path.exists() {
            fs::read(&seed_path)
                .map_err(|e| e.to_string())?
                .try_into()
                .map_err(|_| "Invalid service identity key")?
        } else {
            let seed: [u8; 32] = rand::random();
            atomic_write(&seed_path, &seed)?;
            seed
        };
        let service_public_key = public_key_from_seed(&seed)?;
        let service_id = public_key_id(&service_public_key)?;
        let enforcement_path = directory.join("identity-authority-enforcement.json");
        let identity_authority_enforced = if enforcement_path.exists() {
            let marker: SignedEnvelope<Value> = serde_json::from_slice(
                &fs::read(&enforcement_path)
                    .map_err(|_| "Identity enforcement state unavailable")?,
            )
            .map_err(|_| "Invalid Identity enforcement state")?;
            let payload: EnforcementMarkerPayload = serde_json::from_value(marker.payload.clone())
                .map_err(|_| "Invalid Identity enforcement state")?;
            if marker.signer_key_id != service_id
                || !verify_signed_envelope(&marker, &service_public_key, DOMAIN)?
                || payload.kind != "rusty-identity-authority-enforcement"
                || payload.version != 1
                || payload.service_id != service_id
                || payload.mode != "strict"
                || payload.epoch != 1
                || payload.enabled_at == 0
            {
                return Err("Identity enforcement state integrity failure".into());
            }
            true
        } else {
            false
        };
        let store = Self {
            telemetry: Telemetry::disabled(),
            directory: Arc::new(directory),
            seed,
            lock: Arc::new(Mutex::new(())),
            identity_authority_locks: Arc::new(Mutex::new(HashMap::new())),
            resource_scope_locks: Arc::new(Mutex::new(HashMap::new())),
            identity_authority_enforced: Arc::new(AtomicBool::new(identity_authority_enforced)),
            _process_lock: Arc::new(process_lock),
            inventories: Arc::new(Mutex::new(HashMap::new())),
            archive_usage: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(test)]
            management_commit_failure: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            max_scope_bytes,
        };
        store.recover_checkpoint_scopes()?;
        store.recover_management()?;
        Ok(store)
    }
    pub fn public_key(&self) -> Result<String, String> {
        public_key_from_seed(&self.seed)
    }
    fn enforcement_state(&self) -> EnforcementState {
        if self.identity_authority_enforced.load(Ordering::SeqCst) {
            EnforcementState {
                mode: "strict".into(),
                epoch: 1,
            }
        } else {
            EnforcementState {
                mode: "additive".into(),
                epoch: 0,
            }
        }
    }
    pub fn identity_authority_enforcement(&self) -> Value {
        serde_json::to_value(self.enforcement_state()).expect("serializable enforcement state")
    }
    pub fn enable_identity_authority_enforcement(&self) -> Result<(), String> {
        if self.identity_authority_enforced.load(Ordering::SeqCst) {
            return Ok(());
        }
        let _guard = self.lock.lock().map_err(|_| "Storage lock unavailable")?;
        if self.identity_authority_enforced.load(Ordering::SeqCst) {
            return Ok(());
        }
        let service_id = public_key_id(&self.public_key()?)?;
        let marker = sign_json_envelope(
            &self.seed,
            serde_json::to_value(EnforcementMarkerPayload {
                kind: "rusty-identity-authority-enforcement".into(),
                version: 1,
                service_id,
                mode: "strict".into(),
                epoch: 1,
                enabled_at: now_ms()?,
            })
            .map_err(|_| "Identity enforcement state invalid")?,
            public_key_id(&self.public_key()?)?,
            DOMAIN,
        )?;
        atomic_write(
            &self.directory.join("identity-authority-enforcement.json"),
            &serde_json::to_vec(&marker).map_err(|_| "Identity enforcement state invalid")?,
        )?;
        self.identity_authority_enforced
            .store(true, Ordering::SeqCst);
        Ok(())
    }
    fn identity_authority_path(&self, person_id: &str) -> Result<PathBuf, String> {
        if !valid_id(person_id) {
            return Err("Invalid Identity person ID".into());
        }
        Ok(self
            .directory
            .join("identity-authorities")
            .join(format!("{person_id}.json")))
    }
    fn identity_succession_path(&self, previous_person_id: &str) -> Result<PathBuf, String> {
        if !valid_id(previous_person_id) {
            return Err("Invalid Identity person ID".into());
        }
        Ok(self
            .directory
            .join("identity-successions")
            .join(format!("{previous_person_id}.json")))
    }
    fn read_identity_succession(
        &self,
        previous_person_id: &str,
    ) -> Result<Option<StoredIdentityRootSuccession>, String> {
        let path = self.identity_succession_path(previous_person_id)?;
        if !path.exists() {
            return Ok(None);
        }
        if fs::metadata(&path)
            .map_err(|_| "Identity succession unavailable")?
            .len()
            > 4 * 1024 * 1024
        {
            return Err("Invalid Identity succession size".into());
        }
        let stored: StoredIdentityRootSuccession =
            serde_json::from_slice(&fs::read(path).map_err(|_| "Identity succession unavailable")?)
                .map_err(|_| "Invalid Identity succession")?;
        let service_key = self.public_key()?;
        let service_id = public_key_id(&service_key)?;
        let transition_hash =
            crate::identity_authority::canonical_hash(&stored.request.succession)?;
        if stored.version != 1
            || stored
                .request
                .succession
                .authorization
                .payload
                .previous_person_id
                != previous_person_id
            || stored.transition_hash != transition_hash
            || !matches!(stored.state.as_str(), "pending" | "ready")
            || stored.retired != (stored.state == "ready")
        {
            return Err("Identity succession integrity failure".into());
        }
        if let Some(receipt) = &stored.receipt {
            let payload: crate::identity_authority::IdentityRootSuccessionReceiptPayload =
                serde_json::from_value(receipt.payload.clone())
                    .map_err(|_| "Invalid Identity succession receipt")?;
            if receipt.signer_key_id != service_id
                || !verify_signed_envelope(receipt, &service_key, DOMAIN)?
                || payload.kind != "rusty-identity-root-succession-receipt"
                || payload.version != 1
                || payload.service_id != service_id
                || payload.origin != stored.request.actor_authorization.payload.origin
                || payload.previous_person_id != previous_person_id
                || payload.successor_person_id
                    != stored
                        .request
                        .succession
                        .authorization
                        .payload
                        .successor_person_id
                || payload.transition_hash != stored.transition_hash
                || payload.actor_device_id != stored.request.actor_device_id
                || payload.request_id != stored.request.actor_authorization.payload.request_id
                || payload.request_hash != stored.request.actor_authorization.payload.request_hash
                || Some(payload.committed_at) != stored.committed_at
                || payload.retired != stored.retired
                || payload.transferred != stored.targets
            {
                return Err("Identity succession receipt integrity failure".into());
            }
        } else if stored.state == "ready" || stored.retired || stored.committed_at.is_some() {
            return Err("Identity succession receipt is missing".into());
        }
        Ok(Some(stored))
    }
    fn identity_is_retired(&self, person_id: &str) -> Result<bool, String> {
        Ok(self
            .read_identity_succession(person_id)?
            .is_some_and(|stored| stored.retired))
    }
    fn scope_authority_path(&self, scope: &str) -> Result<PathBuf, String> {
        if !valid_id(scope) {
            return Err("Invalid opaque scope ID".into());
        }
        Ok(self.scope_dir(scope)?.join("authority.json"))
    }
    fn read_scope_authority(&self, scope: &str) -> Result<Option<StoredScopeAuthority>, String> {
        let path = self.scope_authority_path(scope)?;
        if !path.exists() {
            return Ok(None);
        }
        let stored: StoredScopeAuthority =
            serde_json::from_slice(&fs::read(path).map_err(|_| "Scope authority unavailable")?)
                .map_err(|_| "Invalid stored scope authority")?;
        let validated =
            meta_mesh_core::validate_scope_authority_at(&stored.snapshot, now_ms()? as i128)?;
        if stored.recent_updates.len() > 256 {
            return Err("Stored scope authority binding invalid".into());
        }
        // `scope` names this storage directory. The signed ledger's scope ID
        // names the workspace, and those identifiers are intentionally distinct.
        // Bind their durable association through the latest service-signed receipt.
        if let Some(update) = stored.recent_updates.last() {
            let receipt: ScopeAuthorityReceiptPayload =
                serde_json::from_value(update.receipt.payload.clone())
                    .map_err(|_| "Stored scope authority binding invalid")?;
            let service_key = self.public_key()?;
            let service_id = public_key_id(&service_key)?;
            if update.receipt.signer_key_id != service_id
                || !verify_signed_envelope(&update.receipt, &service_key, DOMAIN)?
                || receipt.kind != "rusty-scope-authority-receipt"
                || receipt.version != 1
                || receipt.service_id != service_id
                || receipt.scope_id != scope
                || receipt.workspace_id != validated.scope_id
                || receipt.controller_person_id != validated.controller.person_id
                || receipt.control_epoch != validated.control_epoch
                || receipt.request_id != update.request_id
                || receipt.request_hash != update.request_hash
                || receipt.merged_snapshot_hash != scope_authority_snapshot_hash(&stored.snapshot)?
            {
                return Err("Stored scope authority binding invalid".into());
            }
        }
        Ok(Some(stored))
    }
    fn signed_scope_authority_status(
        &self,
        scope: &str,
        origin: &str,
        request_id: &str,
        request_hash: &str,
    ) -> Result<SignedEnvelope<Value>, String> {
        if !valid_id(scope) || !valid_nonce(request_id) || request_hash.len() != 43 {
            return Err("Invalid scope authority status request".into());
        }
        let policy = self.policy(scope)?;
        if policy.scope_purpose.as_deref() == Some("person-identity") {
            return Err("Person Identity scopes do not have workspace authority".into());
        }
        let stored = self.read_scope_authority(scope)?;
        let validated = stored
            .as_ref()
            .map(|authority| {
                meta_mesh_core::validate_scope_authority_at(&authority.snapshot, now_ms()? as i128)
                    .map_err(|_| "Stored scope authority is invalid".to_string())
            })
            .transpose()?;
        let payload = ScopeAuthorityStatusPayload {
            kind: "rusty-scope-authority-status".into(),
            version: 1,
            service_id: public_key_id(&self.public_key()?)?,
            origin: origin.to_owned(),
            scope_id: scope.to_owned(),
            workspace_id: validated.as_ref().map(|value| value.scope_id.clone()),
            state: if stored.is_some() { "ready" } else { "missing" }.into(),
            controller_person_id: validated
                .as_ref()
                .map(|value| value.controller.person_id.clone()),
            control_epoch: validated.as_ref().map(|value| value.control_epoch),
            request_id: request_id.to_owned(),
            request_hash: request_hash.to_owned(),
            issued_at: now_ms()?,
            enforcement: self.enforcement_state(),
            scope_authority: stored.map(|value| value.snapshot),
        };
        sign_json_envelope(
            &self.seed,
            serde_json::to_value(payload).map_err(|_| "Invalid scope authority status")?,
            public_key_id(&self.public_key()?)?,
            DOMAIN,
        )
    }
    fn update_scope_authority(
        &self,
        scope: &str,
        request: ScopeAuthorityUpdateRequest,
        origin: &str,
    ) -> Result<SignedEnvelope<Value>, (String, Option<SignedEnvelope<Value>>)> {
        if !valid_id(scope) || request.version != 1 {
            return Err(("Invalid scope authority update".into(), None));
        }
        let scope_gate = self
            .resource_scope_gate(scope)
            .map_err(|message| (message, None))?;
        let _scope_guard = scope_gate
            .try_write()
            .map_err(|_| ("Resource scope lock unavailable".to_string(), None))?;
        let _guard = self
            .lock
            .lock()
            .map_err(|_| ("Storage lock unavailable".to_string(), None))?;
        let policy = self.policy(scope).map_err(|message| (message, None))?;
        if policy.scope_purpose.as_deref() == Some("person-identity") {
            return Err((
                "Person Identity scopes do not have workspace authority".into(),
                None,
            ));
        }
        let now = now_ms().map_err(|message| (message, None))?;
        let validated_candidate =
            meta_mesh_core::validate_scope_authority_at(&request.scope_authority, now as i128)
                .map_err(|message| (message, None))?;
        let mut existing = self
            .read_scope_authority(scope)
            .map_err(|message| (message, None))?;
        if let Some(stored) = &mut existing {
            stored
                .recent_updates
                .retain(|update| now.saturating_sub(update.issued_at) <= AUTHORITY_REQUEST_TTL_MS);
        }
        let authorization: ScopeAuthorityUpdateAuthorization =
            serde_json::from_value(request.authorization.payload.clone())
                .map_err(|_| ("Invalid scope authority authorization".into(), None))?;
        let request_id = authorization.request_id.clone();
        let request_hash = request.request_hash().map_err(|message| (message, None))?;
        if let Some(stored) = &existing {
            if let Some(prior) = stored
                .recent_updates
                .iter()
                .find(|update| update.request_id == request_id)
            {
                if prior.request_hash == request_hash {
                    return Ok(prior.receipt.clone());
                }
                return Err(("Scope authority request ID was already used".into(), None));
            }
        }

        if let Some(stored) = &existing {
            let current =
                meta_mesh_core::validate_scope_authority_at(&stored.snapshot, now as i128)
                    .map_err(|message| (message, None))?;
            if request.scope_authority.genesis != stored.snapshot.genesis
                || !scope_snapshot_contains(&request.scope_authority, &stored.snapshot)
                || validated_candidate.control_epoch < current.control_epoch
                || (validated_candidate.control_epoch == current.control_epoch
                    && validated_candidate.controller.person_id != current.controller.person_id)
            {
                let status = self
                    .signed_scope_authority_status(scope, origin, &request_id, &request_hash)
                    .map_err(|message| (message, None))?;
                return Err((
                    "Scope authority snapshot is stale or omits accepted history".into(),
                    Some(status),
                ));
            }
        }

        let owner_person_id = policy
            .owner_person_id
            .as_deref()
            .ok_or_else(|| ("Storage resource owner is unavailable".into(), None))?;
        if existing.is_none() && validated_candidate.controller.person_id != owner_person_id {
            return Err((
                "Initial workspace authority controller does not match the enrolled owner".into(),
                None,
            ));
        }
        let expected_genesis = if let Some(stored) = &existing {
            Some(stored.snapshot.genesis.payload.creator.person_id.as_str())
        } else if policy.scope_purpose.as_deref() == Some("workspace") {
            None
        } else {
            Some(owner_person_id)
        };
        let person_id = validated_candidate.controller.person_id.clone();
        if self
            .identity_is_retired(&person_id)
            .map_err(|message| (message, None))?
        {
            return Err((
                "Scope controller Identity root has been retired".into(),
                None,
            ));
        }
        let identity = self
            .read_identity_authority(&person_id)
            .map_err(|message| (message, None))?
            .ok_or_else(|| {
                (
                    "Workspace controller Identity authority is not registered".into(),
                    None,
                )
            })?;
        let service_id = public_key_id(&self.public_key().map_err(|message| (message, None))?)
            .map_err(|message| (message, None))?;
        request
            .verify(
                scope,
                expected_genesis,
                &service_id,
                origin,
                &identity.view,
                now,
            )
            .map_err(|message| (message, None))?;

        let accepted = existing.as_ref().map(|stored| &stored.snapshot);
        let merged = match request.verify_new_controller_signers(
            accepted,
            |signer_person_id| {
                Ok(self
                    .read_identity_authority(signer_person_id)?
                    .map(|stored| stored.view))
            },
            now,
        ) {
            Ok(merged) => merged,
            Err(message) => return Err((message, None)),
        };
        if existing
            .as_ref()
            .is_some_and(|stored| stored.recent_updates.len() >= 256)
        {
            return Err(("Scope authority update rate limit reached".into(), None));
        }
        let validated = meta_mesh_core::validate_scope_authority_at(&merged, now as i128)
            .map_err(|message| (message, None))?;
        if validated.controller.person_id != authorization.person_id
            || validated.control_epoch != authorization.control_epoch
        {
            return Err((
                "Scope authority update signer is not the current controller".into(),
                None,
            ));
        }
        let receipt_payload = ScopeAuthorityReceiptPayload {
            kind: "rusty-scope-authority-receipt".into(),
            version: 1,
            service_id: service_id.clone(),
            origin: origin.to_owned(),
            scope_id: scope.to_owned(),
            workspace_id: validated.scope_id.clone(),
            controller_person_id: validated.controller.person_id.clone(),
            control_epoch: validated.control_epoch,
            request_id: request_id.clone(),
            request_hash: request_hash.clone(),
            merged_snapshot_hash: scope_authority_snapshot_hash(&merged)
                .map_err(|message| (message, None))?,
            committed_at: now,
            enforcement: self.enforcement_state(),
        };
        let receipt = sign_json_envelope(
            &self.seed,
            serde_json::to_value(receipt_payload)
                .map_err(|_| ("Invalid scope authority receipt".into(), None))?,
            service_id,
            DOMAIN,
        )
        .map_err(|message| (message, None))?;
        let mut recent_updates = existing.map_or_else(Vec::new, |stored| stored.recent_updates);
        recent_updates.push(RecentScopeAuthorityUpdate {
            request_id,
            request_hash,
            issued_at: now,
            receipt: receipt.clone(),
        });
        if recent_updates.len() > 256 {
            recent_updates.drain(..recent_updates.len() - 256);
        }
        let stored = StoredScopeAuthority {
            snapshot: merged,
            recent_updates,
        };
        atomic_write(
            &self
                .scope_authority_path(scope)
                .map_err(|message| (message, None))?,
            &serde_json::to_vec(&stored)
                .map_err(|_| ("Scope authority state is invalid".into(), None))?,
        )
        .map_err(|message| (message, None))?;
        Ok(receipt)
    }
    fn identity_authority_gate(
        &self,
        person_id: &str,
    ) -> Result<Arc<tokio::sync::RwLock<()>>, String> {
        if !valid_id(person_id) {
            return Err("Invalid Identity person ID".into());
        }
        let mut gates = self
            .identity_authority_locks
            .lock()
            .map_err(|_| "Identity authority lock unavailable")?;
        Ok(gates
            .entry(person_id.to_owned())
            .or_insert_with(|| Arc::new(tokio::sync::RwLock::new(())))
            .clone())
    }
    fn resource_scope_gate(&self, scope_id: &str) -> Result<Arc<tokio::sync::RwLock<()>>, String> {
        if !valid_id(scope_id) {
            return Err("Invalid opaque scope ID".into());
        }
        let mut gates = self
            .resource_scope_locks
            .lock()
            .map_err(|_| "Resource scope lock unavailable")?;
        Ok(gates
            .entry(scope_id.to_owned())
            .or_insert_with(|| Arc::new(tokio::sync::RwLock::new(())))
            .clone())
    }
    fn read_identity_authority(
        &self,
        person_id: &str,
    ) -> Result<Option<StoredIdentityAuthority>, String> {
        let path = self.identity_authority_path(person_id)?;
        if !path.exists() {
            return Ok(None);
        }
        let stored: StoredIdentityAuthority =
            serde_json::from_slice(&fs::read(path).map_err(|_| "Identity authority unavailable")?)
                .map_err(|_| "Invalid stored Identity authority")?;
        if stored.view.person_id != person_id {
            return Err("Stored Identity authority person mismatch".into());
        }
        stored.view.verify()?;
        Ok(Some(stored))
    }
    fn identity_device_active(
        &self,
        identity: &PublicIdentity,
        device_id: &str,
    ) -> Result<bool, String> {
        if self.identity_is_retired(&identity.person_id)? {
            return Ok(false);
        }
        let Some(authority) = self.read_identity_authority(&identity.person_id)? else {
            return Ok(!self.identity_authority_enforced.load(Ordering::SeqCst));
        };
        if authority.view.identity_public_key != identity.public_key {
            return Ok(false);
        }
        authority.view.verify()?.is_active_device(device_id)
    }
    fn identity_device_certificate_matches(
        &self,
        identity: &PublicIdentity,
        device_id: &str,
        certificates: &[DeviceCertificate],
    ) -> Result<bool, String> {
        if self.identity_is_retired(&identity.person_id)? {
            return Ok(false);
        }
        let Some(authority) = self.read_identity_authority(&identity.person_id)? else {
            return Ok(!self.identity_authority_enforced.load(Ordering::SeqCst));
        };
        if authority.view.identity_public_key != identity.public_key {
            return Ok(false);
        }
        let verified = authority.view.verify()?;
        Ok(verified.is_active_device(device_id)?
            && verified.has_exact_certificate_chain(device_id, certificates)?)
    }
    fn signed_identity_authority_status(
        &self,
        person_id: &str,
        origin: &str,
        request_nonce: &str,
        request_hash: &str,
    ) -> Result<SignedEnvelope<Value>, String> {
        if !valid_nonce(request_nonce) || request_hash.len() != 43 {
            return Err("Invalid Identity authority status request".into());
        }
        let retired = self.identity_is_retired(person_id)?;
        let current = self.read_identity_authority(person_id)?;
        let payload = AuthorityStatusPayload {
            kind: "rusty-identity-authority-status".into(),
            version: 1,
            service_id: public_key_id(&self.public_key()?)?,
            origin: origin.to_owned(),
            person_id: person_id.to_owned(),
            state: if retired {
                "retired"
            } else if current.is_some() {
                "ready"
            } else {
                "missing"
            }
            .into(),
            request_nonce: request_nonce.to_owned(),
            request_hash: request_hash.to_owned(),
            issued_at: now_ms()?,
            enforcement: self.enforcement_state(),
            view: if retired {
                None
            } else {
                current.map(|stored| stored.view)
            },
        };
        sign_json_envelope(
            &self.seed,
            serde_json::to_value(payload).map_err(|_| "Invalid Identity authority status")?,
            public_key_id(&self.public_key()?)?,
            DOMAIN,
        )
    }
    fn signed_identity_succession_status(
        &self,
        previous_person_id: &str,
        transition_hash: &str,
        request_id: &str,
        request_hash: &str,
        origin: &str,
    ) -> Result<SignedEnvelope<Value>, String> {
        let expected_hash = crate::identity_authority::identity_succession_status_request_hash(
            previous_person_id,
            transition_hash,
            request_id,
        )?;
        if expected_hash != request_hash {
            return Err("Invalid Identity succession status request hash".into());
        }
        let stored = self.read_identity_succession(previous_person_id)?;
        let matching = stored.filter(|value| value.transition_hash == transition_hash);
        let (state, successor_person_id, actor_device_id, retired, transferred, receipt) =
            match matching {
                Some(value) => (
                    value.state,
                    Some(
                        value
                            .request
                            .succession
                            .authorization
                            .payload
                            .successor_person_id,
                    ),
                    Some(value.request.actor_device_id),
                    value.retired,
                    value.targets,
                    value.receipt,
                ),
                None => ("missing".into(), None, None, false, Vec::new(), None),
            };
        let service_id = public_key_id(&self.public_key()?)?;
        let payload = IdentityRootSuccessionStatusPayload {
            kind: "rusty-identity-root-succession-status".into(),
            version: 1,
            service_id: service_id.clone(),
            origin: origin.to_owned(),
            previous_person_id: previous_person_id.to_owned(),
            transition_hash: transition_hash.to_owned(),
            state,
            request_id: request_id.to_owned(),
            request_hash: request_hash.to_owned(),
            issued_at: now_ms()?,
            successor_person_id,
            actor_device_id,
            retired,
            enforcement: self.enforcement_state(),
            transferred,
            receipt,
        };
        sign_json_envelope(
            &self.seed,
            serde_json::to_value(payload).map_err(|_| "Invalid Identity succession status")?,
            service_id,
            DOMAIN,
        )
    }
    fn root_succession_targets(
        &self,
        previous_person_id: &str,
        successor_person_id: &str,
        now: u64,
    ) -> Result<Vec<IdentityRootSuccessionTargetReceipt>, String> {
        let scopes_dir = self.directory.join("scopes");
        let mut had_identity_scope = false;
        let mut has_successor_identity_scope = false;
        let mut targets = Vec::new();
        if scopes_dir.exists() {
            for entry in fs::read_dir(&scopes_dir).map_err(|_| "Storage scopes unavailable")? {
                let entry = entry.map_err(|_| "Storage scopes unavailable")?;
                let scope = entry
                    .file_name()
                    .into_string()
                    .map_err(|_| "Invalid storage scope name")?;
                if !valid_id(&scope) || !entry.path().is_dir() {
                    continue;
                }
                let policy = self.policy(&scope)?;
                let Some(owner) = policy.owner_person_id.as_deref() else {
                    continue;
                };
                if policy.scope_purpose.as_deref() == Some("person-identity") {
                    if owner == previous_person_id {
                        had_identity_scope = true;
                    }
                    if owner == successor_person_id
                        && !policy.revoked
                        && policy.scope_purpose.as_deref() == Some("person-identity")
                    {
                        has_successor_identity_scope = true;
                    }
                    continue;
                }
                if owner != previous_person_id {
                    continue;
                }
                if policy.scope_purpose.as_deref() != Some("workspace") {
                    return Err(
                        "Classify each previous-root-owned scope before retiring its Identity root"
                            .into(),
                    );
                }
                let Some(stored) = self.read_scope_authority(&scope)? else {
                    return Err("Owned workspace scope has no accepted controller history".into());
                };
                let validated =
                    meta_mesh_core::validate_scope_authority_at(&stored.snapshot, now as i128)
                        .map_err(|_| "Owned workspace scope authority is invalid")?;
                if validated.controller.person_id == previous_person_id {
                    return Err("Transfer each currently controlled workspace before retiring its Identity root".into());
                }
                if validated.controller.person_id == successor_person_id {
                    targets.push(IdentityRootSuccessionTargetReceipt {
                        kind: "scope-authority".into(),
                        resource_id: scope,
                        evidence_hash: crate::identity_authority::scope_authority_snapshot_hash(
                            &stored.snapshot,
                        )?,
                        epoch: Some(validated.control_epoch),
                    });
                }
            }
        }
        if had_identity_scope && !has_successor_identity_scope {
            return Err("Register and verify the successor Identity scope before retiring the previous root".into());
        }
        Ok(targets)
    }
    fn update_identity_root_succession(
        &self,
        request: IdentityRootSuccessionRequest,
        origin: &str,
    ) -> Result<SignedEnvelope<Value>, (String, Option<SignedEnvelope<Value>>)> {
        let previous_person_id = request
            .succession
            .authorization
            .payload
            .previous_person_id
            .clone();
        let successor_person_id = request
            .succession
            .authorization
            .payload
            .successor_person_id
            .clone();
        if !valid_id(&previous_person_id)
            || !valid_id(&successor_person_id)
            || previous_person_id == successor_person_id
        {
            return Err(("Invalid Identity root succession principals".into(), None));
        }
        let mut people = [previous_person_id.as_str(), successor_person_id.as_str()];
        people.sort_unstable();
        let first_gate = self
            .identity_authority_gate(people[0])
            .map_err(|e| (e, None))?;
        let second_gate = self
            .identity_authority_gate(people[1])
            .map_err(|e| (e, None))?;
        let _first_guard = first_gate
            .try_write()
            .map_err(|_| ("Identity authority lock unavailable".to_string(), None))?;
        let _second_guard = second_gate
            .try_write()
            .map_err(|_| ("Identity authority lock unavailable".to_string(), None))?;
        // Identity gates precede the shared storage lock everywhere. Holding both
        // gates through durable retirement prevents an old-device request from
        // committing after this response.
        let _guard = self
            .lock
            .lock()
            .map_err(|_| ("Storage lock unavailable".into(), None))?;
        let now = now_ms().map_err(|e| (e, None))?;
        let service_id =
            public_key_id(&self.public_key().map_err(|e| (e, None))?).map_err(|e| (e, None))?;
        let previous = self
            .read_identity_authority(&previous_person_id)
            .map_err(|e| (e, None))?
            .ok_or_else(|| ("Previous Identity authority is not registered".into(), None))?;
        let successor = self
            .read_identity_authority(&successor_person_id)
            .map_err(|e| (e, None))?
            .ok_or_else(|| {
                (
                    "Successor Identity authority is not registered".into(),
                    None,
                )
            })?;
        if self
            .identity_is_retired(&successor_person_id)
            .map_err(|e| (e, None))?
        {
            return Err(("Successor Identity root is already retired".into(), None));
        }
        let verified = request
            .verify(&previous.view, &successor.view, &service_id, origin, now)
            .map_err(|e| (e, None))?;
        if previous.view.revocation_head != verified.authority_head
            || previous.view.view_digest != verified.authority_view_digest
            || previous.view.identity_public_key != verified.previous_identity_public_key
            || successor.view.identity_public_key != verified.successor_identity_public_key
        {
            return Err((
                "Identity root succession does not match committed authority views".into(),
                None,
            ));
        }
        let path = self
            .identity_succession_path(&previous_person_id)
            .map_err(|e| (e, None))?;
        if let Some(existing) = self
            .read_identity_succession(&previous_person_id)
            .map_err(|e| (e, None))?
        {
            if existing.transition_hash != verified.transition_hash {
                return Err((
                    "Previous Identity root already has a different successor".into(),
                    None,
                ));
            }
            if existing.retired {
                return existing
                    .receipt
                    .ok_or_else(|| ("Completed root succession receipt is missing".into(), None));
            }
        }
        let scope_targets = self
            .root_succession_targets(&previous_person_id, &successor_person_id, now)
            .map_err(|e| (e, None))?;
        if self.enforcement_state().mode != "strict" || self.enforcement_state().epoch != 1 {
            return Err((
                "Identity root succession requires strict authority enforcement".into(),
                None,
            ));
        }
        let pending = StoredIdentityRootSuccession {
            version: 1,
            request: request.clone(),
            transition_hash: verified.transition_hash.clone(),
            state: "pending".into(),
            targets: scope_targets.clone(),
            retired: false,
            committed_at: None,
            receipt: None,
        };
        atomic_write(
            &path,
            &serde_json::to_vec(&pending)
                .map_err(|_| ("Invalid Identity succession state".into(), None))?,
        )
        .map_err(|e| (e, None))?;
        let mut targets = scope_targets;
        targets.extend(
            self.prepare_root_succession_management_transfers(
                &previous_person_id,
                &successor.view.identity(),
                &verified.transition_hash,
                origin,
            )
            .map_err(|e| (e, None))?,
        );
        targets.sort_by(|left, right| {
            left.kind
                .cmp(&right.kind)
                .then(left.resource_id.cmp(&right.resource_id))
        });
        let request_id = request.actor_authorization.payload.request_id.clone();
        let request_hash = request.actor_authorization.payload.request_hash.clone();
        let committed_at = now;
        let receipt_payload = IdentityRootSuccessionReceiptPayload {
            kind: "rusty-identity-root-succession-receipt".into(),
            version: 1,
            service_id: service_id.clone(),
            origin: origin.to_owned(),
            previous_person_id: previous_person_id.clone(),
            successor_person_id: successor_person_id.clone(),
            transition_hash: verified.transition_hash.clone(),
            actor_device_id: request.actor_device_id.clone(),
            request_id,
            request_hash,
            committed_at,
            retired: true,
            transferred: targets.clone(),
            enforcement: self.enforcement_state(),
        };
        let receipt = sign_json_envelope(
            &self.seed,
            serde_json::to_value(receipt_payload)
                .map_err(|_| ("Invalid Identity succession receipt".into(), None))?,
            service_id,
            DOMAIN,
        )
        .map_err(|e| (e, None))?;
        let stored = StoredIdentityRootSuccession {
            version: 1,
            request,
            transition_hash: verified.transition_hash,
            state: "ready".into(),
            targets,
            retired: true,
            committed_at: Some(committed_at),
            receipt: Some(receipt.clone()),
        };
        atomic_write(
            &path,
            &serde_json::to_vec(&stored)
                .map_err(|_| ("Invalid Identity succession state".into(), None))?,
        )
        .map_err(|e| (e, None))?;
        Ok(receipt)
    }
    fn update_identity_authority(
        &self,
        request: AuthorityUpdateRequest,
        origin: &str,
    ) -> Result<SignedEnvelope<Value>, (String, Option<SignedEnvelope<Value>>)> {
        let person_id = request.view.person_id.clone();
        let authority_gate = self
            .identity_authority_gate(&person_id)
            .map_err(|message| (message, None))?;
        let _authority_guard = authority_gate
            .try_write()
            .map_err(|_| ("Identity authority lock unavailable".to_string(), None))?;
        let _guard = self
            .lock
            .lock()
            .map_err(|_| ("Storage lock unavailable".to_string(), None))?;
        if self
            .identity_is_retired(&person_id)
            .map_err(|message| (message, None))?
        {
            return Err(("Identity root has been retired".into(), None));
        }
        let nonce = request.authorization.payload.nonce.clone();
        let request_hash = authority_view_hash(&request.view).map_err(|message| (message, None))?;
        let service_public_key = self.public_key().map_err(|message| (message, None))?;
        let service_id = public_key_id(&service_public_key).map_err(|message| (message, None))?;
        let now = now_ms().map_err(|message| (message, None))?;
        request
            .verify(&service_id, origin, now)
            .map_err(|message| (message, None))?;

        let mut existing = self
            .read_identity_authority(&person_id)
            .map_err(|message| (message, None))?;
        if let Some(stored) = &mut existing {
            stored
                .recent_updates
                .retain(|update| now.saturating_sub(update.issued_at) <= AUTHORITY_REQUEST_TTL_MS);
        }
        if let Some(stored) = &existing {
            if let Some(prior) = stored
                .recent_updates
                .iter()
                .find(|update| update.nonce == nonce)
            {
                if prior.request_hash == request_hash {
                    return Ok(prior.receipt.clone());
                }
                return Err(("Identity authority nonce was already used".into(), None));
            }
            let current = &stored.view;
            let incoming = &request.view;
            let stale = incoming.revocation_head.revision < current.revocation_head.revision
                || (incoming.revocation_head.revision == current.revocation_head.revision
                    && incoming.revocation_head.record_hash != current.revocation_head.record_hash)
                || current.revocations.len() > incoming.revocations.len()
                || !current
                    .revocations
                    .iter()
                    .zip(incoming.revocations.iter())
                    .all(|(old, new)| old == new)
                || current.certificates.iter().any(|old| {
                    !incoming
                        .certificates
                        .iter()
                        .any(|new| new.payload.device_id == old.payload.device_id && new == old)
                });
            if stale {
                let status = self
                    .signed_identity_authority_status(&person_id, origin, &nonce, &request_hash)
                    .map_err(|message| (message, None))?;
                return Err((
                    "Identity authority is stale or forks the committed head".into(),
                    Some(status),
                ));
            }
        }

        if existing
            .as_ref()
            .is_some_and(|stored| stored.recent_updates.len() >= 256)
        {
            return Err(("Identity authority update rate limit reached".into(), None));
        }
        let committed_at = now;
        let receipt_payload = AuthorityReceiptPayload {
            kind: "rusty-identity-authority-receipt".into(),
            version: 1,
            service_id: service_id.clone(),
            origin: origin.to_owned(),
            person_id: person_id.clone(),
            authority_head: request.view.revocation_head.clone(),
            view_digest: request.view.view_digest.clone(),
            request_hash: request_hash.clone(),
            committed_at,
            enforcement: self.enforcement_state(),
        };
        let receipt = sign_json_envelope(
            &self.seed,
            serde_json::to_value(receipt_payload)
                .map_err(|_| ("Invalid Identity authority receipt".into(), None))?,
            service_id,
            DOMAIN,
        )
        .map_err(|message| (message, None))?;
        let mut recent_updates = existing.map_or_else(Vec::new, |stored| stored.recent_updates);
        recent_updates.push(RecentAuthorityUpdate {
            nonce,
            request_hash,
            issued_at: request.authorization.payload.issued_at,
            receipt: receipt.clone(),
        });
        if recent_updates.len() > crate::identity_authority::MAX_RECENT_AUTHORITY_UPDATES {
            recent_updates.drain(
                ..recent_updates.len() - crate::identity_authority::MAX_RECENT_AUTHORITY_UPDATES,
            );
        }
        let stored = StoredIdentityAuthority {
            view: request.view,
            recent_updates,
        };
        let bytes = serde_json::to_vec(&stored)
            .map_err(|_| ("Invalid Identity authority state".into(), None))?;
        let path = self
            .identity_authority_path(&person_id)
            .map_err(|message| (message, None))?;
        atomic_write(&path, &bytes).map_err(|message| (message, None))?;
        Ok(receipt)
    }
    fn update_scope_purpose_with_guard(
        &self,
        scope: &str,
        request: ScopePurposeUpdateRequest,
        origin: &str,
        _scope_guard: tokio::sync::OwnedRwLockWriteGuard<()>,
    ) -> Result<SignedEnvelope<Value>, String> {
        if request.version != 1 || !valid_id(scope) || request.scope_purpose != "person-identity" {
            return Err("Invalid one-time Identity scope classification".into());
        }
        let authorization: ScopePurposeUpdateAuthorization =
            serde_json::from_value(request.authorization.payload.clone())
                .map_err(|_| "Invalid scope purpose authorization")?;
        let request_hash = digest(
            canonicalize_json(&json!({
                "version": 1,
                "scopePurpose": request.scope_purpose,
            }))?
            .as_bytes(),
        );
        let now = now_ms()?;
        let service_id = public_key_id(&self.public_key()?)?;
        if authorization.kind != "rusty-scope-purpose-update"
            || authorization.version != 1
            || authorization.service_id != service_id
            || authorization.origin != origin
            || authorization.scope_id != scope
            || authorization.scope_purpose != request.scope_purpose
            || authorization.request_hash != request_hash
            || !valid_nonce(&authorization.request_id)
            || authorization.issued_at.abs_diff(now) > AUTHORITY_REQUEST_TTL_MS
            || authorization.expires_at <= now
            || authorization.expires_at <= authorization.issued_at
            || authorization
                .expires_at
                .saturating_sub(authorization.issued_at)
                > AUTHORITY_REQUEST_TTL_MS
            || request.authorization.signer_key_id != authorization.device_id
        {
            return Err("Scope purpose authorization binding or expiry is invalid".into());
        }
        let _guard = self.lock.lock().map_err(|_| "Storage lock unavailable")?;
        let mut policy = self.policy(scope)?;
        if let Some(completed) = &policy.completed_scope_purpose_update {
            if completed.request_id == authorization.request_id
                && completed.request_hash == request_hash
                && policy.scope_purpose.as_deref() == Some("person-identity")
            {
                return Ok(completed.receipt.clone());
            }
            if policy.scope_purpose.as_deref() != Some("person-identity") {
                return Err("Scope purpose is immutable".into());
            }
        }
        if policy
            .scope_purpose
            .as_deref()
            .is_some_and(|purpose| purpose != "person-identity")
            || policy.owner_person_id.as_deref() != Some(authorization.person_id.as_str())
            || policy.revision != authorization.policy_revision
            || self.scope_authority_path(scope)?.exists()
            || self.scope_has_principal_grants(scope)?
        {
            return Err("Scope is not eligible for one-time Identity classification".into());
        }
        let identity = self
            .read_identity_authority(&authorization.person_id)?
            .ok_or("Scope owner Identity authority is not registered")?;
        if self.identity_is_retired(&authorization.person_id)? {
            return Err("Scope owner Identity root has been retired".into());
        }
        let verified = identity.view.verify()?;
        if !verified.is_active_device(&authorization.device_id)? {
            return Err("Scope purpose signer is not an active Identity device".into());
        }
        let device_key = verify_device_certificate_chain(
            &identity.view.identity(),
            &authorization.device_id,
            &certificate_chain(
                &identity.view.identity(),
                &authorization.device_id,
                &verified.certificates_by_device,
            )?,
            SIGNATURE_DOMAIN,
        )?;
        if !verify_signed_envelope(&request.authorization, &device_key, SIGNATURE_DOMAIN)? {
            return Err("Invalid scope purpose owner signature".into());
        }
        let receipt = sign_json_envelope(
            &self.seed,
            serde_json::to_value(ScopePurposeReceiptPayload {
                kind: "rusty-scope-purpose-receipt".into(),
                version: 1,
                service_id,
                origin: origin.to_owned(),
                scope_id: scope.to_owned(),
                scope_purpose: "person-identity".into(),
                person_id: authorization.person_id,
                policy_revision: policy.revision,
                request_id: authorization.request_id.clone(),
                request_hash: request_hash.clone(),
                committed_at: now,
                enforcement: self.enforcement_state(),
            })
            .map_err(|_| "Invalid scope purpose receipt")?,
            public_key_id(&self.public_key()?)?,
            DOMAIN,
        )?;
        policy.scope_purpose = Some("person-identity".into());
        policy.completed_scope_purpose_update = Some(CompletedScopePurposeUpdate {
            request_id: authorization.request_id,
            request_hash,
            receipt: receipt.clone(),
        });
        atomic_write(
            &self.scope_dir(scope)?.join("policy.json"),
            &serde_json::to_vec(&policy).map_err(|_| "Scope purpose state invalid")?,
        )?;
        Ok(receipt)
    }
    fn verify_identity_request_proof(
        &self,
        envelope: &SignedEnvelope<Value>,
        scope: &str,
        action: &str,
        token: &str,
        method: &str,
        path: &str,
        body: &[u8],
        origin: &str,
    ) -> Result<ScopeIdentityAuthorization, String> {
        let proof: IdentityRequestProof = serde_json::from_value(envelope.payload.clone())
            .map_err(|_| "Invalid Identity request proof")?;
        let service_id = public_key_id(&self.public_key()?)?;
        let stored = self
            .read_identity_authority(&proof.person_id)?
            .ok_or("Identity authority is not registered")?;
        if self.identity_is_retired(&proof.person_id)? {
            return Err("Identity root has been retired".into());
        }
        proof.verify(
            envelope,
            &stored.view,
            &service_id,
            origin,
            scope,
            action,
            token,
            method,
            path,
            body,
            now_ms()?,
        )?;
        let policy = self.policy(scope)?;
        if policy.revoked {
            return Err("Storage access revoked".into());
        }
        let service_request = action == "issue" || token.starts_with(SERVICE_CREDENTIAL_PREFIX);
        if service_request && policy.scope_purpose.as_deref() == Some("person-identity") {
            return Err("Service credentials require a workspace scope".into());
        }
        let fixed_owner_person_id = policy
            .owner_person_id
            .as_deref()
            .ok_or("Storage resource owner is unavailable")?;
        let current_scope_authority =
            if service_request || policy.scope_purpose.as_deref() == Some("workspace") {
                Some(
                    self.read_scope_authority(scope)?
                        .ok_or("Workspace scope authority is unavailable")?,
                )
            } else {
                None
            };
        let effective_owner_person_id = if let Some(stored) = &current_scope_authority {
            meta_mesh_core::validate_scope_authority_at(&stored.snapshot, now_ms()? as i128)
                .map_err(|_| "Workspace scope authority is invalid")?
                .controller
                .person_id
        } else {
            fixed_owner_person_id.to_owned()
        };
        if effective_owner_person_id == proof.person_id {
            if service_request || proof.grant_id.is_some() || proof.policy_epoch != policy.revision
            {
                return Err("Invalid owner storage request epoch".into());
            }
            return Ok(ScopeIdentityAuthorization::Legacy);
        }
        let grant_id = proof
            .grant_id
            .as_deref()
            .ok_or("Storage principal grant is unavailable")?;
        if self
            .read_resource_principal_revocation(scope, grant_id, origin)?
            .is_some()
        {
            return Err(PRINCIPAL_REVOKED.into());
        }
        let stored_grant = self.read_resource_principal_grant(scope, &proof.person_id, origin)?;
        let grant = &stored_grant.grant;
        if let Some(current) = &current_scope_authority
            && !scope_snapshot_contains(&current.snapshot, &grant.payload.scope_authority)
        {
            return Err("Storage principal grant is outside accepted scope history".into());
        }
        let principal = &grant.payload;
        if principal.grant_id != grant_id
            || principal.subject_person_id != proof.person_id
            || principal.policy_epoch != proof.policy_epoch
            || principal.subject_public_key != stored.view.identity_public_key
        {
            return Err("Storage principal grant does not authorize request".into());
        }
        let service = principal
            .workspace_grant
            .payload
            .automation
            .as_ref()
            .and_then(|scope| scope.service.as_ref());
        if principal.uses_scoped_credentials() {
            if !service_request
                || principal.owner_person_id != effective_owner_person_id
                || service.is_some_and(|binding| binding.issuer_key_id != service_id)
            {
                return Err("Service principal requires current issuer credentials".into());
            }
            if self.identity_is_retired(&principal.owner_person_id)? {
                return Err("Storage owner Identity root has been retired".into());
            }
            if action == "issue" {
                let operation = if body.is_empty() {
                    None
                } else {
                    if service.is_none() {
                        return Err(INVALID_AUTOMATION_OPERATION.into());
                    }
                    let issue: AutomationCredentialIssue =
                        serde_json::from_slice(body).map_err(|_| INVALID_AUTOMATION_OPERATION)?;
                    if !issue.operation.is_valid() {
                        return Err(INVALID_AUTOMATION_OPERATION.into());
                    }
                    Some(issue.operation)
                };
                let issued_at = proof.issued_at.min(now_ms()?);
                return Ok(ScopeIdentityAuthorization::Issue(
                    AutomationServiceCredentialPayload {
                        kind: "automation-service-credential".into(),
                        version: 1,
                        grant_id: principal.grant_id.clone(),
                        approval_signature: principal.workspace_grant.signature.clone(),
                        device_id: proof.device_id,
                        scope_id: scope.into(),
                        authority_revision: policy.revision,
                        issued_at,
                        expires_at: issued_at.saturating_add(SERVICE_CREDENTIAL_LIFETIME_MS),
                        operation,
                    },
                ));
            }
            if !principal
                .actions
                .iter()
                .any(|candidate| candidate == action)
            {
                return Err("Service principal does not allow action".into());
            }
            let credential = parse_service_credential(token)?;
            let owner = self
                .read_identity_authority(&principal.owner_person_id)?
                .ok_or("Storage owner Identity authority is unavailable")?;
            verify_automation_service_credential(
                &principal.workspace_grant,
                &credential,
                &self.public_key()?,
                &AutomationCredentialBinding {
                    workspace_id: &principal.workspace_id,
                    person_id: &proof.person_id,
                    device_id: &proof.device_id,
                    scope_id: scope,
                    access_epoch: principal.policy_epoch,
                    authority_revision: policy.revision,
                },
                &owner.view.identity(),
                &owner.view.certificates,
                now_ms()?,
            )?;
            return Ok(ScopeIdentityAuthorization::Automation(
                VerifiedAutomationStorageAccess {
                    scope_id: credential.payload.scope_id,
                    policy_revision: credential.payload.authority_revision,
                    expires_at: credential.payload.expires_at,
                    write: action == "write",
                },
            ));
        }
        if service_request
            || !principal
                .actions
                .iter()
                .any(|candidate| candidate == action)
            || (action == "read" && principal.read_token_hash != proof.token_hash)
            || (action == "write"
                && principal.write_token_hash.as_deref() != Some(proof.token_hash.as_str()))
        {
            return Err("Storage principal grant does not authorize request".into());
        }
        Ok(ScopeIdentityAuthorization::Legacy)
    }

    fn issue_automation_credential(
        &self,
        scope: &str,
        path: &str,
        proof: &SignedEnvelope<Value>,
        origin: &str,
        body: &[u8],
    ) -> Result<String, String> {
        let ScopeIdentityAuthorization::Issue(payload) = self
            .verify_identity_request_proof(proof, scope, "issue", "", "POST", path, body, origin)?
        else {
            return Err("Service principal grant is unavailable".into());
        };
        let signed = sign_json_envelope(
            &self.seed,
            serde_json::to_value(payload).map_err(|_| "Invalid automation credential")?,
            public_key_id(&self.public_key()?)?,
            AUTOMATION_SERVICE_CREDENTIAL_DOMAIN,
        )?;
        let encoded = URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&signed).map_err(|_| "Invalid automation credential")?);
        Ok(format!("{SERVICE_CREDENTIAL_PREFIX}{encoded}"))
    }
    fn resource_principal_path(&self, scope: &str, person_id: &str) -> Result<PathBuf, String> {
        if !valid_id(scope) || !valid_id(person_id) {
            return Err("Invalid storage principal".into());
        }
        Ok(self
            .scope_dir(scope)?
            .join("principals")
            .join(format!("{person_id}.json")))
    }
    fn resource_principal_revocation_path(
        &self,
        scope: &str,
        grant_id: &str,
    ) -> Result<PathBuf, String> {
        if !valid_id(scope) || !valid_id(grant_id) {
            return Err("Invalid storage principal revocation".into());
        }
        Ok(self
            .scope_dir(scope)?
            .join("principal-revocations")
            .join(format!("{grant_id}.json")))
    }
    fn scope_has_principal_grants(&self, scope: &str) -> Result<bool, String> {
        let path = self.scope_dir(scope)?.join("principals");
        if !path.exists() {
            return Ok(false);
        }
        let mut entries =
            fs::read_dir(path).map_err(|_| "Storage principal directory unavailable")?;
        Ok(entries
            .next()
            .transpose()
            .map_err(|_| "Storage principal directory unavailable")?
            .is_some())
    }
    fn read_resource_principal_grant(
        &self,
        scope: &str,
        subject_person_id: &str,
        origin: &str,
    ) -> Result<StoredResourcePrincipalGrant, String> {
        let path = self.resource_principal_path(scope, subject_person_id)?;
        let stored: StoredResourcePrincipalGrant = serde_json::from_slice(
            &fs::read(path).map_err(|_| "Storage principal grant is unavailable")?,
        )
        .map_err(|_| "Invalid stored storage principal grant")?;
        let grant = &stored.grant;
        let payload = &grant.payload;
        let accepted_scope_authority = self
            .read_scope_authority(scope)?
            .ok_or("Storage scope authority is not registered")?;
        let workspace_id = meta_mesh_core::validate_scope_authority_at(
            &accepted_scope_authority.snapshot,
            now_ms()? as i128,
        )
        .map_err(|_| "Workspace scope authority is invalid")?
        .scope_id;
        let owner = self
            .read_identity_authority(&payload.owner_person_id)?
            .ok_or("Storage owner Identity authority is unavailable")?
            .view
            .verify()?;
        payload.verify(
            grant,
            &owner,
            &public_key_id(&self.public_key()?)?,
            origin,
            scope,
            &workspace_id,
            false,
            now_ms()?,
        )?;
        if payload.subject_person_id != subject_person_id {
            return Err("Storage principal grant subject mismatch".into());
        }
        Ok(stored)
    }
    fn read_resource_principal_revocation(
        &self,
        scope: &str,
        grant_id: &str,
        origin: &str,
    ) -> Result<Option<StoredResourcePrincipalRevocation>, String> {
        let path = self.resource_principal_revocation_path(scope, grant_id)?;
        if !path.exists() {
            return Ok(None);
        }
        let stored: StoredResourcePrincipalRevocation = serde_json::from_slice(
            &fs::read(path).map_err(|_| "Storage principal revocation unavailable")?,
        )
        .map_err(|_| "Invalid stored storage principal revocation")?;
        let receipt = &stored.receipt;
        let payload: ResourcePrincipalRevocationReceiptPayload =
            serde_json::from_value(receipt.payload.clone())
                .map_err(|_| "Invalid stored storage principal revocation")?;
        let service_key = self.public_key()?;
        let service_id = public_key_id(&service_key)?;
        if receipt.signer_key_id != service_id
            || !verify_signed_envelope(receipt, &service_key, DOMAIN)?
            || payload.kind != "rusty-resource-principal-revocation-receipt"
            || payload.version != 1
            || payload.service_id != service_id
            || payload.origin != origin
            || payload.storage_scope_id != scope
            || payload.grant_id != grant_id
            || payload.workspace_id.is_empty()
            || payload.subject_person_id.is_empty()
            || payload.policy_epoch == 0
            || payload.request_hash.len() != 43
        {
            return Err("Stored storage principal revocation integrity failure".into());
        }
        Ok(Some(stored))
    }
    #[cfg(test)]
    fn register_resource_principal_grant(
        &self,
        scope: &str,
        grant_id: &str,
        request: ResourcePrincipalGrantRequest,
        origin: &str,
    ) -> Result<(), String> {
        self.register_resource_principal_grant_with_status(scope, grant_id, request, origin, None)?;
        Ok(())
    }
    // HTTP callers hold the owner and scope write gates through this commit.
    fn register_resource_principal_grant_with_status(
        &self,
        scope: &str,
        grant_id: &str,
        request: ResourcePrincipalGrantRequest,
        origin: &str,
        request_id: Option<&str>,
    ) -> Result<Option<SignedEnvelope<Value>>, String> {
        if request.version != 1
            || !valid_id(scope)
            || !valid_id(grant_id)
            || request_id.is_some_and(|value| !valid_nonce(value))
        {
            return Err("Invalid storage principal grant request".into());
        }
        let payload = &request.grant.payload;
        let _guard = self.lock.lock().map_err(|_| "Storage lock unavailable")?;
        if self
            .read_resource_principal_revocation(scope, grant_id, origin)?
            .is_some()
        {
            return Err("Storage principal grant ID has been revoked".into());
        }
        if self.identity_is_retired(&payload.owner_person_id)? {
            return Err("Storage owner Identity root has been retired".into());
        }
        let mut policy = self.policy(scope)?;
        if policy.owner_person_id.is_none() {
            return Err("Storage resource owner is unavailable".into());
        }
        let accepted_scope_authority = self
            .read_scope_authority(scope)?
            .ok_or("Storage scope authority is not registered")?;
        if payload.scope_authority != accepted_scope_authority.snapshot {
            return Err("Storage principal grant does not use the accepted scope authority".into());
        }
        let validated_scope_authority = meta_mesh_core::validate_scope_authority_at(
            &accepted_scope_authority.snapshot,
            now_ms()? as i128,
        )
        .map_err(|_| "Workspace scope authority is invalid")?;
        if payload.workspace_id != validated_scope_authority.scope_id {
            return Err("Storage principal grant workspace mismatch".into());
        }
        let owner = self
            .read_identity_authority(&payload.owner_person_id)?
            .ok_or("Storage owner Identity authority is not registered")?
            .view
            .verify()?;
        payload.verify(
            &request.grant,
            &owner,
            &public_key_id(&self.public_key()?)?,
            origin,
            scope,
            &validated_scope_authority.scope_id,
            true,
            now_ms()?,
        )?;
        if payload.grant_id != grant_id {
            return Err("Storage principal grant ID mismatch".into());
        }
        let path = self.resource_principal_path(scope, &payload.subject_person_id)?;
        let mut superseded_grant_ids = Vec::new();
        if path.exists() {
            let previous: StoredResourcePrincipalGrant = serde_json::from_slice(
                &fs::read(&path).map_err(|_| "Storage principal grant unavailable")?,
            )
            .map_err(|_| "Invalid stored storage principal grant")?;
            let previous_payload = &previous.grant.payload;
            superseded_grant_ids = previous.superseded_grant_ids;
            if superseded_grant_ids.iter().any(|id| id == grant_id) {
                return Err("Storage principal grant ID has been superseded".into());
            }
            if previous_payload.workspace_id != payload.workspace_id
                || previous_payload.subject_person_id != payload.subject_person_id
                || previous_payload.subject_public_key != payload.subject_public_key
            {
                return Err("Storage principal grant binding changed".into());
            }
            if previous_payload.grant_id == payload.grant_id {
                if previous_payload.owner_person_id != payload.owner_person_id {
                    return Err("Storage principal grant binding changed".into());
                }
                if previous_payload.policy_epoch > payload.policy_epoch {
                    return Err("Storage principal grant epoch is stale".into());
                }
                if previous_payload.policy_epoch == payload.policy_epoch {
                    if previous_payload != payload {
                        return Err("Storage principal grant epoch conflicts".into());
                    }
                    if previous.grant == request.grant {
                        self.enforce_service_scope_identity(
                            scope,
                            &mut policy,
                            &payload.workspace_grant,
                        )?;
                        return Ok(None);
                    }
                }
            } else if payload.migrates_standing_automation(previous_payload)
                && scope_snapshot_contains(
                    &payload.scope_authority,
                    &previous_payload.scope_authority,
                )
            {
                superseded_grant_ids.push(previous_payload.grant_id.clone());
            } else if self
                .read_resource_principal_revocation(scope, &previous_payload.grant_id, origin)?
                .is_none()
            {
                self.telemetry.emit(Level::Warn, "storage.principal.replacement.pending", "register", "pending", scope, 0.0,
                    json!({ "previousPolicyEpoch": previous_payload.policy_epoch, "requestedPolicyEpoch": payload.policy_epoch }));
                if let Some(request_id) = request_id {
                    if payload.policy_epoch <= previous_payload.policy_epoch {
                        return Err("Storage principal replacement epoch must advance".into());
                    }
                    let service_id = public_key_id(&self.public_key()?)?;
                    return sign_json_envelope(&self.seed, json!({
                        "kind": "rusty-resource-principal-replacement-required", "version": 1,
                        "serviceId": service_id, "origin": origin, "storageScopeId": scope,
                        "workspaceId": payload.workspace_id, "ownerPersonId": payload.owner_person_id,
                        "subjectPersonId": payload.subject_person_id, "grantId": payload.grant_id,
                        "policyEpoch": payload.policy_epoch, "previousGrantId": previous_payload.grant_id,
                        "previousPolicyEpoch": previous_payload.policy_epoch, "requestId": request_id,
                        "requestHash": canonical_hash(&request)?, "issuedAt": now_ms()?,
                    }), service_id, DOMAIN).map(Some);
                }
                return Err("Storage principal grant replacement requires prior revocation".into());
            }
        }
        self.enforce_service_scope_identity(scope, &mut policy, &payload.workspace_grant)?;
        let stored = StoredResourcePrincipalGrant {
            grant: request.grant,
            superseded_grant_ids,
        };
        atomic_write(
            &path,
            &serde_json::to_vec(&stored).map_err(|_| "Invalid storage principal grant")?,
        )?;
        Ok(None)
    }
    fn enforce_service_scope_identity(
        &self,
        scope: &str,
        policy: &mut ScopePolicy,
        grant: &WorkspaceGrant,
    ) -> Result<(), String> {
        if policy.requires_identity_proof
            || grant
                .payload
                .automation
                .as_ref()
                .is_none_or(|scope| scope.service.is_none() && scope.membership.is_none())
        {
            return Ok(());
        }
        // Persist before the first standing grant becomes effective. A lost registration
        // reply cannot restore bearer-only access, and retrying can confirm the same grant.
        policy.requires_identity_proof = true;
        atomic_write(
            &self.scope_dir(scope)?.join("policy.json"),
            &serde_json::to_vec(policy).map_err(|_| "Invalid storage policy")?,
        )
    }

    fn revoke_resource_principal(
        &self,
        scope: &str,
        grant_id: &str,
        request: ResourcePrincipalRevocationRequest,
        origin: &str,
    ) -> Result<SignedEnvelope<Value>, String> {
        if request.version != 1 || !valid_id(scope) || !valid_id(grant_id) {
            return Err("Invalid storage principal revocation request".into());
        }
        let payload = &request.authorization.payload;
        if payload.storage_scope_id != scope || payload.grant_id != grant_id {
            return Err("Storage principal revocation route binding mismatch".into());
        }
        let request_hash = request.request_hash()?;
        if payload.request_hash != request_hash {
            return Err("Storage principal revocation request hash mismatch".into());
        }

        // The scope gate serializes this decision against scope controller and grant changes.
        let observed = self
            .read_scope_authority(scope)?
            .ok_or("Storage scope authority is not registered")?;
        let observed_authority =
            meta_mesh_core::validate_scope_authority_at(&observed.snapshot, now_ms()? as i128)
                .map_err(|_| "Workspace scope authority is invalid")?;
        let controller_person_id = observed_authority.controller.person_id.clone();
        let owner_gate = self.identity_authority_gate(&controller_person_id)?;
        let _owner_guard = owner_gate
            .try_write()
            .map_err(|_| "Identity authority lock unavailable")?;
        let scope_gate = self.resource_scope_gate(scope)?;
        let _scope_guard = scope_gate
            .try_write()
            .map_err(|_| "Resource scope lock unavailable")?;
        let _guard = self.lock.lock().map_err(|_| "Storage lock unavailable")?;

        if let Some(stored) = self.read_resource_principal_revocation(scope, grant_id, origin)? {
            if stored.receipt.payload["requestHash"] == request_hash {
                return Ok(stored.receipt);
            }
            return Err("Storage principal grant ID has a conflicting revocation".into());
        }

        let accepted = self
            .read_scope_authority(scope)?
            .ok_or("Storage scope authority is not registered")?;
        let authority =
            meta_mesh_core::validate_scope_authority_at(&accepted.snapshot, now_ms()? as i128)
                .map_err(|_| "Workspace scope authority is invalid")?;
        if authority.controller.person_id != controller_person_id {
            return Err("Storage scope controller changed during principal revocation".into());
        }
        if payload.workspace_id != authority.scope_id {
            return Err("Storage principal revocation workspace mismatch".into());
        }
        if self.identity_is_retired(&controller_person_id)? {
            return Err("Storage owner Identity root has been retired".into());
        }
        let owner = self
            .read_identity_authority(&controller_person_id)?
            .ok_or("Storage owner Identity authority is not registered")?;
        payload.verify(
            &request.authorization,
            &owner.view,
            &authority,
            &public_key_id(&self.public_key()?)?,
            origin,
            scope,
        )?;

        // If this principal is still registered, revoke only its exact workspace grant epoch.
        let principal_path = self.resource_principal_path(scope, &payload.subject_person_id)?;
        if principal_path.exists() {
            let stored: StoredResourcePrincipalGrant = serde_json::from_slice(
                &fs::read(principal_path).map_err(|_| "Storage principal grant unavailable")?,
            )
            .map_err(|_| "Invalid stored storage principal grant")?;
            let principal = &stored.grant.payload;
            if principal.workspace_id != payload.workspace_id
                || principal.grant_id != grant_id
                || principal.subject_person_id != payload.subject_person_id
                || principal.policy_epoch != payload.policy_epoch
            {
                return Err("Storage principal revocation target is stale".into());
            }
        }

        let service_id = public_key_id(&self.public_key()?)?;
        let receipt = sign_json_envelope(
            &self.seed,
            serde_json::to_value(ResourcePrincipalRevocationReceiptPayload {
                kind: "rusty-resource-principal-revocation-receipt".into(),
                version: 1,
                service_id: service_id.clone(),
                origin: origin.to_owned(),
                storage_scope_id: scope.to_owned(),
                workspace_id: payload.workspace_id.clone(),
                grant_id: payload.grant_id.clone(),
                subject_person_id: payload.subject_person_id.clone(),
                policy_epoch: payload.policy_epoch,
                request_hash,
                committed_at: now_ms()?,
            })
            .map_err(|_| "Invalid storage principal revocation receipt")?,
            service_id,
            DOMAIN,
        )?;
        atomic_write(
            &self.resource_principal_revocation_path(scope, grant_id)?,
            &serde_json::to_vec(&StoredResourcePrincipalRevocation {
                receipt: receipt.clone(),
            })
            .map_err(|_| "Invalid storage principal revocation")?,
        )?;
        Ok(receipt)
    }
    pub fn with_telemetry(mut self, telemetry: Telemetry) -> Self {
        self.telemetry = telemetry;
        self
    }
    fn token_mac(&self, scope: &str, token: &str) -> Result<String, String> {
        if token.len() < 43 || token.len() > 128 || !valid_id(token) {
            return Err("Storage token must contain 43–128 base64url characters".into());
        }
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&self.seed).map_err(|_| "Invalid service key")?;
        mac.update(format!("storage/{scope}\0{token}").as_bytes());
        Ok(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
    }
    fn scope_dir(&self, scope: &str) -> Result<PathBuf, String> {
        if !valid_id(scope) {
            return Err("Invalid opaque scope ID".into());
        }
        Ok(self.directory.join("scopes").join(scope))
    }
    fn policy(&self, scope: &str) -> Result<ScopePolicy, String> {
        let policy: ScopePolicy = serde_json::from_slice(
            &fs::read(self.scope_dir(scope)?.join("policy.json"))
                .map_err(|_| "Scope unavailable")?,
        )
        .map_err(|_| "Invalid scope policy")?;
        if !matches!(policy.minimum_writer_version, 1 | 2) {
            return Err("Invalid scope writer policy".into());
        }
        Ok(policy)
    }
    fn authorize<'a>(
        &self,
        scope: &str,
        access: impl Into<StorageAuthorization<'a>>,
        write: bool,
    ) -> Result<ScopePolicy, String> {
        let policy = self.policy(scope)?;
        if policy.revoked {
            return Err("Storage access revoked".into());
        }
        let token = match access.into() {
            StorageAuthorization::Automation(access) => {
                if access.scope_id != scope
                    || access.policy_revision != policy.revision
                    || access.expires_at <= now_ms()?
                    || write && !access.write
                {
                    return Err("Invalid or expired automation service credential".into());
                }
                return Ok(policy);
            }
            StorageAuthorization::Legacy(token) => token,
        };
        let expected = URL_SAFE_NO_PAD
            .decode(if write {
                &policy.write_mac
            } else {
                &policy.read_mac
            })
            .map_err(|_| "Invalid storage policy")?;
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&self.seed).map_err(|_| "Invalid service key")?;
        mac.update(format!("storage/{scope}\0{token}").as_bytes());
        mac.verify_slice(&expected)
            .map_err(|_| "Storage access denied")?;
        Ok(policy)
    }
    #[cfg(test)]
    fn approve(&self, scope: &str, approval: ScopeApproval) -> Result<u64, String> {
        let _guard = self.lock.lock().map_err(|_| "Storage lock unavailable")?;
        let directory = self.scope_dir(scope)?;
        let existing_policy = if directory.join("policy.json").exists() {
            Some(self.policy(scope)?)
        } else {
            None
        };
        let revision = existing_policy.as_ref().map_or(0, |policy| policy.revision);
        if approval.expected_revision != revision {
            return Err("Storage policy revision conflict".into());
        }
        let next = revision
            .checked_add(1)
            .ok_or("Storage policy revision exhausted")?;
        let policy = ScopePolicy {
            revision: next,
            minimum_writer_version: existing_policy
                .as_ref()
                .map_or_else(legacy_writer_version, |policy| {
                    policy.minimum_writer_version
                }),
            requires_identity_proof: existing_policy
                .is_some_and(|policy| policy.requires_identity_proof),
            read_mac: self.token_mac(scope, &approval.read_token)?,
            write_mac: self.token_mac(scope, &approval.write_token)?,
            revoked: approval.revoked,
            owner_person_id: None,
            scope_purpose: None,
            completed_scope_purpose_update: None,
            completed_enrollment: None,
        };
        fs::create_dir_all(directory.join("objects")).map_err(|e| e.to_string())?;
        for ancestor in [
            self.directory.as_path(),
            self.directory.join("scopes").as_path(),
            directory.as_path(),
        ] {
            File::open(ancestor)
                .and_then(|f| f.sync_all())
                .map_err(|_| "Scope durability failed")?;
        }
        atomic_write(
            &directory.join("policy.json"),
            &serde_json::to_vec(&policy).map_err(|e| e.to_string())?,
        )?;
        Ok(next)
    }
    fn policy_revision(&self, scope: &str) -> Result<u64, String> {
        let path = self.scope_dir(scope)?.join("policy.json");
        if !path.exists() {
            return Ok(0);
        }
        Ok(self.policy(scope)?.revision)
    }
    fn create_challenge_unlocked(
        &self,
        scope: &str,
        person_id: &str,
        device_id: &str,
        device_key_id: &str,
        scope_purpose: Option<&str>,
        origin: &str,
    ) -> Result<SignedEnvelope<Value>, String> {
        let now = now_ms()?;
        let enrollment_dir = self.directory.join("enrollment");
        fs::create_dir_all(&enrollment_dir).map_err(|_| "Enrollment storage unavailable")?;
        let mut global_pending = 0usize;
        let mut scope_pending = 0usize;
        let mut controller_pending = 0usize;
        for entry in fs::read_dir(&enrollment_dir).map_err(|_| "Enrollment storage unavailable")? {
            let path = entry.map_err(|_| "Enrollment storage unavailable")?.path();
            if path.extension().is_none_or(|extension| extension != "json") {
                continue;
            }
            let pending: PendingChallenge = match fs::read(&path)
                .ok()
                .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            {
                Some(value) => value,
                None => return Err("Invalid enrollment state".into()),
            };
            if pending.expires_at <= now {
                fs::remove_file(&path).map_err(|_| "Enrollment storage unavailable")?;
            } else {
                global_pending += 1;
                if pending.person_id == person_id {
                    controller_pending += 1;
                    if pending.scope_id == scope {
                        scope_pending += 1;
                    }
                }
            }
        }
        if global_pending >= MAX_PENDING_CHALLENGES
            || scope_pending >= MAX_PENDING_CHALLENGES_PER_SCOPE
            || controller_pending >= MAX_PENDING_CHALLENGES_PER_SCOPE
        {
            return Err("Enrollment challenge capacity exceeded".into());
        }
        let revision = self.policy_revision(scope)?;
        let issued_at = now;
        let expires_at = issued_at
            .checked_add(ENROLLMENT_CHALLENGE_TTL_MS)
            .ok_or("Enrollment time overflow")?;
        let challenge_id = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>());
        let nonce = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>());
        let service_public_key = self.public_key()?;
        let service_id = public_key_id(&service_public_key)?;
        let mut challenge_payload = json!({
            "kind": "rusty-enrollment-challenge", "version": 1,
            "challengeId": challenge_id, "nonce": nonce, "serviceId": service_id,
            "publicOrigin": origin, "scopeId": scope, "personId": person_id,
            "deviceId": device_id, "deviceKeyId": device_key_id,
            "expectedRevision": revision, "issuedAt": issued_at, "expiresAt": expires_at
        });
        if let Some(scope_purpose) = scope_purpose {
            challenge_payload["scopePurpose"] = json!(scope_purpose);
        }
        let envelope = sign_json_envelope(&self.seed, challenge_payload, service_id, DOMAIN)?;
        let pending = PendingChallenge {
            scope_id: scope.into(),
            person_id: person_id.into(),
            device_id: device_id.into(),
            scope_purpose: scope_purpose.map(str::to_owned),
            expires_at,
            envelope: envelope.clone(),
        };
        atomic_write(
            &enrollment_dir.join(format!("{challenge_id}.json")),
            &serde_json::to_vec(&pending).map_err(|_| "Enrollment state invalid")?,
        )?;
        Ok(envelope)
    }
    fn approve_signed(
        &self,
        scope: &str,
        request: ScopeEnrollmentRequest,
        owner: &ResourceOwner,
        origin: &str,
    ) -> Result<SignedEnvelope<Value>, String> {
        let scope_gate = self.resource_scope_gate(scope)?;
        let _scope_guard = scope_gate
            .try_write()
            .map_err(|_| "Resource scope lock unavailable")?;
        let _guard = self.lock.lock().map_err(|_| "Storage lock unavailable")?;
        if !trusted_identity_matches(&request.identity, &owner.identity)
            || request.certificates.is_empty()
            || !self.management_authorized(
                owner,
                &request.identity,
                &request.device_id,
                &request.certificates,
                "scope",
                scope,
                "scope.policy",
                request.management_capability.as_ref(),
                origin,
            )?
        {
            return Err("Untrusted controller identity or device".into());
        }
        let device_public_key = verify_device_certificate_chain(
            &request.identity,
            &request.device_id,
            &request.certificates,
            "MATCH/1",
        )?;
        let device_key_id = public_key_id(&device_public_key)?;
        if device_key_id != request.device_id {
            return Err("Controller device key mismatch".into());
        }
        let challenge_id = request
            .challenge
            .payload
            .get("challengeId")
            .and_then(Value::as_str)
            .filter(|id| valid_id(id))
            .ok_or("Invalid enrollment challenge")?;
        let challenge_path = self
            .directory
            .join("enrollment")
            .join(format!("{challenge_id}.json"));
        let service_public_key = self.public_key()?;
        let service_id = public_key_id(&service_public_key)?;
        if request.challenge.signer_key_id != service_id
            || !verify_signed_envelope(&request.challenge, &service_public_key, DOMAIN)?
        {
            return Err("Enrollment challenge signature invalid".into());
        }
        let proof = &request.authorization.payload;
        let payload_challenge_id = proof.challenge_id.as_str();
        let challenge_payload = &request.challenge.payload;
        let read_hash = digest(request.read_token.as_bytes());
        let write_hash = digest(request.write_token.as_bytes());
        if !self.management_revision_matches("scope", scope, proof.management_revision)? {
            return Err("Controller management revision binding invalid".into());
        }
        if proof.kind != "rusty-scope-enrollment"
            || proof.version != 1
            || proof.scope_purpose.as_deref()
                != challenge_payload
                    .get("scopePurpose")
                    .and_then(Value::as_str)
            || proof
                .scope_purpose
                .as_deref()
                .is_some_and(|purpose| !valid_scope_purpose(purpose))
            || payload_challenge_id != challenge_id
            || Some(proof.nonce.as_str()) != challenge_payload.get("nonce").and_then(Value::as_str)
            || Some(proof.service_id.as_str())
                != challenge_payload.get("serviceId").and_then(Value::as_str)
            || proof.public_origin != origin
            || proof.scope_id != scope
            || proof.person_id != request.identity.person_id
            || proof.device_id != request.device_id
            || proof.device_key_id != device_key_id
            || Some(proof.expected_revision)
                != challenge_payload
                    .get("expectedRevision")
                    .and_then(Value::as_u64)
            || proof.read_token_hash != read_hash
            || proof.write_token_hash != write_hash
            || proof.revoked != request.revoked
            || Some(proof.expires_at) != challenge_payload.get("expiresAt").and_then(Value::as_u64)
            || request.authorization.signer_key_id != device_key_id
            || !verify_signed_envelope(&request.authorization, &device_public_key, "MATCH/1")?
        {
            return Err("Controller authorization signature or binding invalid".into());
        }
        let expected_revision = proof.expected_revision;
        let directory = self.scope_dir(scope)?;
        let current = if directory.join("policy.json").exists() {
            self.policy(scope)?
        } else {
            ScopePolicy {
                revision: 0,
                minimum_writer_version: legacy_writer_version(),
                requires_identity_proof: false,
                read_mac: String::new(),
                write_mac: String::new(),
                revoked: false,
                owner_person_id: None,
                scope_purpose: None,
                completed_scope_purpose_update: None,
                completed_enrollment: None,
            }
        };
        if self.identity_authority_enforced.load(Ordering::SeqCst) && proof.scope_purpose.is_none()
        {
            return Err("Strict Identity enforcement requires a scope purpose".into());
        }
        if current.scope_purpose.as_deref().is_some_and(|purpose| {
            proof
                .scope_purpose
                .as_deref()
                .is_some_and(|requested| requested != purpose)
        }) || (current.revision > 0
            && current.scope_purpose.is_none()
            && proof.scope_purpose.is_some())
        {
            return Err("Scope purpose is immutable; use the one-time migration route".into());
        }
        let normalized_request =
            serde_json::to_value(&request).map_err(|_| "Enrollment request invalid")?;
        let request_hash = digest(canonicalize_json(&normalized_request)?.as_bytes());
        if let Some(completed) = &current.completed_enrollment {
            if completed.request_hash == request_hash {
                let expected_receipt =
                    scope_enrollment_receipt_payload(scope, &request, &current, &service_id)?;
                if expected_revision.checked_add(1) != Some(current.revision)
                    || current.owner_person_id.as_ref() != Some(&request.identity.person_id)
                    || current.revoked != request.revoked
                    || current.read_mac != self.token_mac(scope, &request.read_token)?
                    || current.write_mac != self.token_mac(scope, &request.write_token)?
                    || completed.receipt.payload != expected_receipt
                    || completed.receipt.signer_key_id != service_id
                    || !verify_signed_envelope(&completed.receipt, &service_public_key, DOMAIN)?
                {
                    return Err("Completed enrollment receipt binding invalid".into());
                }
                // A previous rename can succeed while directory fsync reports failure.
                sync_directory(&directory).map_err(|_| "Enrollment durability failed")?;
                return Ok(completed.receipt.clone());
            }
        }
        let pending: PendingChallenge = serde_json::from_slice(
            &fs::read(&challenge_path).map_err(|_| "Enrollment challenge expired or consumed")?,
        )
        .map_err(|_| "Enrollment challenge invalid")?;
        if pending.envelope != request.challenge
            || pending.scope_id != scope
            || pending.person_id != request.identity.person_id
            || pending.device_id != request.device_id
            || pending.scope_purpose.as_deref() != proof.scope_purpose.as_deref()
            || pending.expires_at <= now_ms()?
        {
            return Err("Enrollment challenge binding or expiry invalid".into());
        }
        let concurrent_confirmation = expected_revision.checked_add(1) == Some(current.revision);
        let current_floor_confirmation = current.revision == expected_revision
            && proof.minimum_writer_version == Some(2)
            && current.minimum_writer_version == 2;
        // Equivalent explicit floor-2 confirmations from another owner device
        // preserve the canonical policy revision instead of creating divergent client state.
        if (concurrent_confirmation || current_floor_confirmation)
            && current.owner_person_id.as_ref() == Some(&request.identity.person_id)
            && current.revoked == request.revoked
            && proof.minimum_writer_version == Some(current.minimum_writer_version)
            && current.read_mac == self.token_mac(scope, &request.read_token)?
            && current.write_mac == self.token_mac(scope, &request.write_token)?
        {
            sync_directory(&directory).map_err(|_| "Enrollment durability failed")?;
            return sign_json_envelope(
                &self.seed,
                scope_enrollment_receipt_payload(scope, &request, &current, &service_id)?,
                &service_id,
                DOMAIN,
            );
        }
        if current.revision != expected_revision {
            return Err("Storage policy revision conflict".into());
        }
        if proof
            .minimum_writer_version
            .is_some_and(|version| !matches!(version, 1 | 2))
        {
            return Err("Unsupported minimum writer version".into());
        }
        if current
            .owner_person_id
            .as_ref()
            .is_some_and(|owner| owner != &request.identity.person_id)
        {
            return Err("Scope owner binding conflict".into());
        }
        let revision = current
            .revision
            .checked_add(1)
            .ok_or("Storage policy revision exhausted")?;
        let mut policy = ScopePolicy {
            revision,
            minimum_writer_version: current.minimum_writer_version.max(
                proof
                    .minimum_writer_version
                    .unwrap_or(current.minimum_writer_version),
            ),
            requires_identity_proof: current.requires_identity_proof,
            read_mac: self.token_mac(scope, &request.read_token)?,
            write_mac: self.token_mac(scope, &request.write_token)?,
            revoked: request.revoked,
            owner_person_id: Some(request.identity.person_id.clone()),
            scope_purpose: current
                .scope_purpose
                .clone()
                .or_else(|| proof.scope_purpose.clone()),
            completed_scope_purpose_update: current.completed_scope_purpose_update,
            completed_enrollment: None,
        };
        let receipt = sign_json_envelope(
            &self.seed,
            scope_enrollment_receipt_payload(scope, &request, &policy, &service_id)?,
            &service_id,
            DOMAIN,
        )?;
        policy.completed_enrollment = Some(CompletedScopeEnrollment {
            request_hash,
            receipt: receipt.clone(),
        });
        fs::create_dir_all(directory.join("objects")).map_err(|e| e.to_string())?;
        for ancestor in [
            self.directory.as_path(),
            self.directory.join("scopes").as_path(),
            directory.as_path(),
        ] {
            File::open(ancestor)
                .and_then(|file| file.sync_all())
                .map_err(|_| "Scope durability failed")?;
        }
        atomic_write(
            &directory.join("policy.json"),
            &serde_json::to_vec(&policy).map_err(|_| "Storage policy invalid")?,
        )?;
        fs::remove_file(&challenge_path).map_err(|_| "Enrollment challenge consume failed")?;
        File::open(
            challenge_path
                .parent()
                .ok_or("Enrollment storage unavailable")?,
        )
        .and_then(|file| file.sync_all())
        .map_err(|_| "Enrollment durability failed")?;
        Ok(receipt)
    }
    fn objects(&self, scope: &str) -> Result<Vec<ObjectMetadata>, String> {
        if let Some(cached) = self
            .inventories
            .lock()
            .map_err(|_| "Inventory cache unavailable")?
            .get(scope)
        {
            return Ok(cached.clone());
        }
        let mut objects = Vec::new();
        let manifest = self.checkpoint_manifest(scope)?;
        let floor = manifest.as_ref().map_or(0, |manifest| manifest.floor);
        let mut checkpoint_found = manifest.is_none();
        let mut scratch_sequence = None;
        for entry in fs::read_dir(self.scope_dir(scope)?.join("objects"))
            .map_err(|_| "Storage unavailable")?
        {
            let path = entry.map_err(|_| "Storage unavailable")?.path();
            if path
                .extension()
                .is_some_and(|extension| extension == "json")
            {
                let value: StoredObject =
                    serde_json::from_slice(&fs::read(&path).map_err(|_| "Storage unavailable")?)
                        .map_err(|_| "Invalid stored object")?;
                value.object.validate(scope)?;
                if value.object.id()? != value.object_id
                    || path.file_name().and_then(|name| name.to_str())
                        != Some(format!("{}.json", value.object_id).as_str())
                {
                    return Err("Stored object integrity failure".into());
                }
                if value.sequence <= floor {
                    continue;
                }
                if let Some(marker) = &value.checkpoint {
                    if !marker.valid_for(value.sequence) {
                        return Err("Checkpoint marker integrity failure".into());
                    }
                    scratch_sequence = Some(
                        scratch_sequence
                            .map_or(value.sequence, |previous: u64| previous.max(value.sequence)),
                    );
                }
                if let Some(manifest) = &manifest {
                    if value.sequence == manifest.sequence {
                        if !manifest.matches(&value) {
                            return Err("Checkpoint object integrity failure".into());
                        }
                        checkpoint_found = true;
                    }
                }
                objects.push(ObjectMetadata {
                    sequence: value.sequence,
                    object_id: value.object_id,
                });
                if objects.len() > MAX_SCOPE_OBJECTS + 1 {
                    return Err("Storage object capacity exceeded".into());
                }
            }
        }
        objects.sort_by_key(|value| value.sequence);
        if objects.len() > MAX_SCOPE_OBJECTS
            && scratch_sequence != objects.last().map(|object| object.sequence)
        {
            return Err("Storage object capacity exceeded".into());
        }
        if !checkpoint_found
            || objects
                .iter()
                .enumerate()
                .any(|(index, value)| floor.checked_add(index as u64 + 1) != Some(value.sequence))
        {
            return Err("Stored object sequence integrity failure".into());
        }
        let mut cache = self
            .inventories
            .lock()
            .map_err(|_| "Inventory cache unavailable")?;
        if cache.len() < 128 || cache.contains_key(scope) {
            cache.insert(scope.to_owned(), objects.clone());
        }
        Ok(objects)
    }
    fn save(
        &self,
        scope: &str,
        token: &str,
        object: BlindObject,
        request_id: &str,
    ) -> Result<SignedEnvelope<Value>, String> {
        self.save_for_writer(scope, token, object, request_id, legacy_writer_version())
    }
    fn save_for_writer(
        &self,
        scope: &str,
        token: &str,
        object: BlindObject,
        request_id: &str,
        writer_version: u8,
    ) -> Result<SignedEnvelope<Value>, String> {
        self.save_for_writer_at_sequence(scope, token, object, request_id, writer_version, 0)
    }
    fn save_for_writer_at_sequence<'a>(
        &self,
        scope: &str,
        token: impl Into<StorageAuthorization<'a>>,
        object: BlindObject,
        request_id: &str,
        writer_version: u8,
        observed_sequence: u64,
    ) -> Result<SignedEnvelope<Value>, String> {
        object.validate(scope)?;
        if !valid_id(request_id) {
            return Err("Invalid receipt challenge".into());
        }
        if observed_sequence > MAX_SAFE_JS_INTEGER {
            return Err("Invalid observed storage sequence".into());
        }
        let _guard = self.lock.lock().map_err(|_| "Storage lock unavailable")?;
        let policy = self.authorize(scope, token, true)?;
        require_writer_version(&policy, writer_version)?;
        let object_id = object.id()?;
        let path = self
            .scope_dir(scope)?
            .join("objects")
            .join(format!("{object_id}.json"));
        let sequence = if self
            .objects(scope)?
            .iter()
            .any(|entry| entry.object_id == object_id)
        {
            let stored: StoredObject =
                serde_json::from_slice(&fs::read(&path).map_err(|_| "Storage unavailable")?)
                    .map_err(|_| "Invalid stored object")?;
            if stored.object != object || stored.object_id != object_id {
                return Err("Stored object mismatch".into());
            }
            // A failed atomic write may have renamed the file before directory
            // fsync failed. Visibility alone cannot authorize a durable receipt.
            sync_directory(path.parent().ok_or("Invalid object path")?)
                .map_err(|_| "Durable storage commit failed")?;
            self.telemetry.emit(
                Level::Debug,
                "storage.object.reused",
                "upload",
                "ok",
                scope,
                0.0,
                json!({"bytes": path.metadata().map_or(0, |value| value.len())}),
            );
            stored.sequence
        } else {
            if self
                .checkpoint_manifest(scope)?
                .is_some_and(|manifest| observed_sequence < manifest.sequence)
            {
                return Err(CHECKPOINT_GENERATION_REQUIRED.into());
            }
            let objects = self.objects(scope)?;
            let used = self.scope_storage_bytes(scope)?;
            let bytes = serde_json::to_vec(&object).map_err(|e| e.to_string())?;
            if objects.len() >= MAX_SCOPE_OBJECTS
                || used.saturating_add(bytes.len() as u64 + 1024) > self.max_scope_bytes
            {
                self.telemetry.emit(Level::Error, "storage.quota.exceeded", "upload", "error", scope, 0.0,
                    json!({"stored_bytes": used, "object_count": objects.len(), "scope_limit_bytes": self.max_scope_bytes, "bytes": bytes.len(), "error_code": "capacity_exceeded"}));
                return Err("Storage capacity exceeded".into());
            }
            let sequence = objects.last().map_or(Ok(1), |value| {
                value
                    .sequence
                    .checked_add(1)
                    .ok_or("Object sequence exhausted")
            })?;
            let record = StoredObject {
                sequence,
                object_id: object_id.clone(),
                object: object.clone(),
                checkpoint: None,
            };
            if let Err(error) = atomic_write(
                &path,
                &serde_json::to_vec(&record).map_err(|e| e.to_string())?,
            ) {
                self.inventories
                    .lock()
                    .map_err(|_| "Inventory cache unavailable")?
                    .remove(scope);
                return Err(error);
            }
            if let Some(cached) = self
                .inventories
                .lock()
                .map_err(|_| "Inventory cache unavailable")?
                .get_mut(scope)
            {
                cached.push(ObjectMetadata {
                    sequence,
                    object_id: object_id.clone(),
                });
            }
            self.telemetry.emit(Level::Info, "storage.object.stored", "upload", "ok", scope, 0.0,
                json!({"bytes": bytes.len(), "stored_bytes_before": used, "stored_bytes": used.saturating_add(path.metadata().map_or(0, |value| value.len())), "object_count": objects.len() + 1, "scope_limit_bytes": self.max_scope_bytes}));
            sequence
        };
        let public_key = self.public_key()?;
        let service_id = public_key_id(&public_key)?;
        sign_json_envelope(
            &self.seed,
            json!({"kind": "blind-storage-receipt", "version": 2, "serviceId": service_id,
            "scopeId": scope, "keyEpoch": object.key_epoch, "objectId": object_id, "sequence": sequence,
            "policyRevision": policy.revision, "requestId": request_id}),
            service_id,
            DOMAIN,
        )
    }
}

#[cfg(test)]
thread_local! {
    static FAILED_DIRECTORY_SYNC: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

fn sync_directory(path: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    if FAILED_DIRECTORY_SYNC.with(|failure| failure.borrow().as_deref() == Some(path)) {
        return Err(std::io::Error::other("Injected directory sync failure"));
    }
    File::open(path)?.sync_all()
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path.parent().ok_or("Invalid storage path")?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let temporary = parent.join(format!(".pending-{}", rand::random::<u64>()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| {
        let mut file = options.open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        sync_directory(parent)?;
        Ok::<(), std::io::Error>(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result.map_err(|_| "Durable storage commit failed".into())
}

#[derive(Clone)]
struct HttpState {
    store: BlindStore,
    origin: String,
    relay_origin: Option<String>,
}
#[derive(Clone)]
struct VerifiedAutomationStorageAccess {
    scope_id: String,
    policy_revision: u64,
    expires_at: u64,
    write: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AutomationCredentialIssue {
    operation: AutomationOperationBinding,
}

enum ScopeIdentityAuthorization {
    Legacy,
    Automation(VerifiedAutomationStorageAccess),
    Issue(AutomationServiceCredentialPayload),
}

enum StorageAuthorization<'a> {
    Legacy(Cow<'a, str>),
    Automation(VerifiedAutomationStorageAccess),
}

impl<'a> From<&'a str> for StorageAuthorization<'a> {
    fn from(token: &'a str) -> Self {
        Self::Legacy(Cow::Borrowed(token))
    }
}

impl<'a> From<&'a String> for StorageAuthorization<'a> {
    fn from(token: &'a String) -> Self {
        token.as_str().into()
    }
}

impl<S: Send + Sync> FromRequestParts<S> for StorageAuthorization<'static> {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _: &S,
    ) -> Result<Self, Self::Rejection> {
        let token = bearer_token(&parts.headers)
            .ok_or_else(|| failure(StatusCode::UNAUTHORIZED, "Storage authentication required"))?;
        if token.starts_with(SERVICE_CREDENTIAL_PREFIX) {
            let access = parts
                .extensions
                .get::<VerifiedAutomationStorageAccess>()
                .ok_or_else(|| {
                    failure(
                        StatusCode::PRECONDITION_REQUIRED,
                        "Verified automation access required",
                    )
                })?;
            return Ok(Self::Automation(access.clone()));
        }
        Ok(Self::Legacy(Cow::Owned(token.to_owned())))
    }
}

fn parse_service_credential(token: &str) -> Result<AutomationServiceCredential, String> {
    let raw = token
        .strip_prefix(SERVICE_CREDENTIAL_PREFIX)
        .filter(|value| value.len() <= MAX_SERVICE_CREDENTIAL_BYTES)
        .and_then(|value| URL_SAFE_NO_PAD.decode(value).ok())
        .ok_or("Invalid automation service credential")?;
    serde_json::from_slice(&raw).map_err(|_| "Invalid automation service credential".into())
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|token| {
            !token.is_empty()
                && (token.len() <= 256
                    || (token.starts_with(SERVICE_CREDENTIAL_PREFIX)
                        && token.len() <= MAX_SERVICE_CREDENTIAL_BYTES))
        })
}

fn bearer(headers: &HeaderMap) -> Result<String, ApiError> {
    bearer_token(headers)
        .map(str::to_owned)
        .ok_or_else(|| failure(StatusCode::UNAUTHORIZED, "Storage authentication required"))
}
pub fn router(store: BlindStore, origin: String, origins: Vec<String>) -> Result<Router, String> {
    router_with_telemetry(store, origin, origins, Telemetry::disabled())
}
pub fn router_with_telemetry(
    store: BlindStore,
    origin: String,
    origins: Vec<String>,
    telemetry: Telemetry,
) -> Result<Router, String> {
    router_with_relay(store, origin, origins, telemetry, None)
}

fn iroh_relay_origin(input: &str) -> Result<String, String> {
    let invalid =
        || "Set RUSTY_IROH_RELAY_ORIGIN to an HTTPS relay origin, or HTTP on loopback".to_owned();
    let url = reqwest::Url::parse(input).map_err(|_| invalid())?;
    let is_loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if !(url.scheme() == "https" || (is_loopback && url.scheme() == "http"))
        || url.path() != "/"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid());
    }
    Ok(url.origin().ascii_serialization())
}

pub fn router_with_relay(
    store: BlindStore,
    origin: String,
    origins: Vec<String>,
    telemetry: Telemetry,
    relay_origin: Option<&str>,
) -> Result<Router, String> {
    let relay_origin = relay_origin.map(iroh_relay_origin).transpose()?;
    let cors_origins = origins
        .iter()
        .map(|value| value.parse())
        .collect::<Result<Vec<axum::http::HeaderValue>, _>>()
        .map_err(|_| "Invalid CORS origin")?;
    let service_page = crate::service_ui::page(&origins)?;
    let state = HttpState {
        store,
        origin,
        relay_origin,
    };
    let routes = Router::new()
        .route(
            "/",
            get(move || { let page = service_page.clone(); async move { axum::response::Html(page) } }),
        )
        .route("/assets/{name}", get(crate::service_ui::asset))
        .route(
            "/health",
            get(|State(state): State<HttpState>| async move { Json(json!({"status": "ok", "mode": "blind", "buildSha": crate::build_identity::build_sha(),
                "artifactSha256": crate::build_identity::artifact_sha256(), "sdkSha": crate::build_identity::sdk_sha(),
                "identityAuthorityEnforcement": state.store.identity_authority_enforcement(),
                "readers": reader_versions()})) }),
        )
        .route("/.well-known/mesh-keeper", get(discovery))
        .route("/.well-known/mesh-lighthouse", get(discovery))
        .route(
            "/v2/enrollment/challenge",
            axum::routing::post(enrollment_challenge),
        )
        .route("/v2/management/{kind}/{id}", put(management::update))
        .route(
            "/v2/management/{kind}/{id}/status",
            axum::routing::post(management::status),
        )
        .route(
            "/v2/identity/authority/{person_id}/status",
            get(identity_authority_status),
        )
        .route(
            "/v2/identity/authority",
            put(identity_authority_update).layer(DefaultBodyLimit::max(4 * 1024 * 1024)),
        )
        .route(
            "/v2/identity/catalog-access",
            put(identity_catalog_access::publish).layer(DefaultBodyLimit::max(identity_catalog_access::PUBLISH_MAX_BYTES)),
        )
        .route(
            "/v2/identity/catalog-access/request",
            axum::routing::post(identity_catalog_access::request_list)
                .layer(DefaultBodyLimit::max(identity_catalog_access::LIST_REQUEST_MAX_BYTES)),
        )
        .route(
            "/v2/identity/succession/{previous_person_id}/{transition_hash}",
            get(identity_root_succession_status),
        )
        .route(
            "/v2/identity/succession",
            put(identity_root_succession_update)
                .layer(DefaultBodyLimit::max(4 * 1024 * 1024)),
        )
        .route(
            "/v2/scopes/{scope}/purpose",
            put(scope_purpose_update).layer(DefaultBodyLimit::max(128 * 1024)),
        )
        .route(
            "/v2/scopes/{scope}/authority/status",
            get(scope_authority_status),
        )
        .route(
            "/v2/scopes/{scope}/authority",
            put(scope_authority_update).layer(DefaultBodyLimit::max(4 * 1024 * 1024)),
        )
        .route("/v2/scopes/{scope}", put(approve_scope))
        .route(
            "/v2/scopes/{scope}/checkpoint",
            axum::routing::post(checkpoint::checkpoint),
        )
        .route(
            "/v2/scopes/{scope}/principals/{grant_id}",
            put(storage_principal_grant).layer(DefaultBodyLimit::max(512 * 1024)),
        )
        .route(
            "/v2/scopes/{scope}/principals/{grant_id}/revocation",
            put(storage_principal_revocation).layer(DefaultBodyLimit::max(64 * 1024)),
        )
        .route("/v2/scopes/{scope}/credentials",
            axum::routing::post(automation_credential).layer(DefaultBodyLimit::max(1024)))
        .route("/v2/scopes/{scope}/objects", get(inventory))
        .route(
            "/v2/scopes/{scope}/objects/{object_id}",
            get(download).put(upload),
        )
        .route(
            "/v2/scopes/{scope}/blobs/{object_id}",
            get(blobs::download).put(blobs::upload),
        )
        .route(
            "/v2/scopes/{scope}/blob-coverage",
            axum::routing::post(blobs::coverage).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/v2/scopes/{scope}/archives/{object_id}",
            get(archives::download)
                .put(archives::upload)
                .layer(DefaultBodyLimit::max(360 * 1024)),
        )
        .route(
            "/v2/scopes/{scope}/archive-coverage",
            axum::routing::post(archives::coverage).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/v2/scopes/{scope}/archive-coverage/aggregate",
            axum::routing::post(archives::aggregate).layer(DefaultBodyLimit::max(64 * 1024)),
        );
    #[cfg(feature = "tincanban-publication")]
    let routes = publication::routes(routes);
    Ok(routes
        .layer(DefaultBodyLimit::max(MAX_OBJECT_BYTES * 2))
        .layer(from_fn_with_state(state.clone(), identity_request_gate))
        .layer(
            CorsLayer::new()
                .allow_origin(cors_origins)
                .allow_methods([
                    axum::http::Method::GET,
                    axum::http::Method::POST,
                    axum::http::Method::PUT,
                ])
                .allow_headers([
                    axum::http::header::AUTHORIZATION,
                    axum::http::header::CONTENT_TYPE,
                    axum::http::HeaderName::from_static("x-rusty-request-id"),
                    axum::http::HeaderName::from_static("x-rusty-identity-proof"),
                    axum::http::HeaderName::from_static("x-rusty-client"),
                    axum::http::HeaderName::from_static("x-rusty-build"),
                    axum::http::HeaderName::from_static("traceparent"),
                    axum::http::HeaderName::from_static("tracestate"),
                ]),
        )
        .layer(axum::middleware::from_fn_with_state(
            telemetry,
            observe_request,
        ))
        .with_state(state))
}
async fn identity_request_gate(
    State(state): State<HttpState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let path = request.uri().path_and_query().map_or_else(
        || request.uri().path().to_owned(),
        |value| value.as_str().to_owned(),
    );
    let path_only = request.uri().path().to_owned();
    if !path_only.starts_with("/v2/scopes/") || !path_only.contains('/') {
        return next.run(request).await;
    }
    let segments = path_only.split('/').collect::<Vec<_>>();
    if segments.len() < 5 || segments[1] != "v2" || segments[2] != "scopes" {
        return next.run(request).await;
    }
    let scope = segments[3];
    if !valid_id(scope) {
        return failure(StatusCode::BAD_REQUEST, "Invalid storage scope").into_response();
    }
    if segments[4] == "principals" {
        return next.run(request).await;
    }
    if matches!(
        segments.get(4),
        Some(&"purpose") | Some(&"authority") | Some(&"credentials")
    ) {
        return next.run(request).await;
    }
    let is_service_request = bearer_token(request.headers())
        .is_some_and(|token| token.starts_with(SERVICE_CREDENTIAL_PREFIX));
    if request.headers().get("x-rusty-identity-proof").is_none() {
        if is_service_request
            || state
                .store
                .identity_authority_enforced
                .load(Ordering::SeqCst)
        {
            return signed_scope_request_required();
        }
        if bearer_token(request.headers()).is_none() {
            return next.run(request).await;
        }
        let _scope_guard = match state.store.resource_scope_gate(scope).and_then(|gate| {
            gate.try_read_owned()
                .map_err(|_| "Resource scope lock unavailable".into())
        }) {
            Ok(guard) => guard,
            Err(_) => {
                return failure(StatusCode::CONFLICT, "Resource scope lock unavailable")
                    .into_response();
            }
        };
        if state
            .store
            .policy(scope)
            .is_ok_and(|policy| policy.requires_identity_proof)
        {
            return signed_scope_request_required();
        }
        return next.run(request).await;
    }
    let method = request.method().as_str().to_owned();
    let action = match (method.as_str(), path_only.as_str()) {
        ("GET", _) => "read",
        ("PUT", _) => "write",
        ("POST", route) if route.ends_with("/checkpoint") => "write",
        ("POST", _) => "read",
        _ => {
            return failure(StatusCode::METHOD_NOT_ALLOWED, "Unsupported storage method")
                .into_response();
        }
    };
    let token = match bearer(request.headers()) {
        Ok(token) => token,
        Err(error) => return error.into_response(),
    };
    let proof = match identity_proof(request.headers()) {
        Ok(proof) => proof,
        Err(error) => return error.into_response(),
    };
    let (mut parts, request_body) = request.into_parts();
    let body = match to_bytes(request_body, (MAX_OBJECT_BYTES * 2) as usize).await {
        Ok(body) => body,
        Err(_) => {
            return failure(StatusCode::BAD_REQUEST, "Storage request body unavailable")
                .into_response();
        }
    };
    let _guards = match lock_identity_scope(&state.store, &proof, scope).await {
        Ok(guards) => guards,
        Err(error) => return error.into_response(),
    };
    let verified = state.store.verify_identity_request_proof(
        &proof,
        scope,
        action,
        &token,
        &method,
        &path,
        &body,
        &state.origin,
    );
    match verified {
        Ok(ScopeIdentityAuthorization::Legacy) => {}
        Ok(ScopeIdentityAuthorization::Automation(access)) => {
            parts.extensions.insert(access);
        }
        Ok(ScopeIdentityAuthorization::Issue(_)) => {
            return failure(StatusCode::FORBIDDEN, "Invalid storage request").into_response();
        }
        Err(message) => return identity_request_error(&message).into_response(),
    }
    next.run(Request::from_parts(parts, Body::from(body))).await
}
fn identity_request_error(message: &str) -> ApiError {
    let status = if message.contains("not registered") {
        StatusCode::PRECONDITION_REQUIRED
    } else if message.contains("head") || message.contains("digest") {
        StatusCode::CONFLICT
    } else {
        StatusCode::FORBIDDEN
    };
    failure(status, message)
}

fn identity_proof(headers: &HeaderMap) -> Result<SignedEnvelope<Value>, ApiError> {
    let raw = headers
        .get("x-rusty-identity-proof")
        .and_then(|value| value.to_str().ok())
        .filter(|value| value.len() <= 48 * 1024)
        .and_then(|value| URL_SAFE_NO_PAD.decode(value).ok())
        .ok_or_else(|| {
            failure(
                StatusCode::PRECONDITION_REQUIRED,
                "Signed Identity request proof required",
            )
        })?;
    serde_json::from_slice(&raw)
        .map_err(|_| failure(StatusCode::BAD_REQUEST, "Invalid Identity request proof"))
}

fn signed_scope_request_required() -> Response {
    failure(
        StatusCode::PRECONDITION_REQUIRED,
        "Signed Identity request proof required",
    )
    .into_response()
}

async fn lock_identity_scope(
    store: &BlindStore,
    proof: &SignedEnvelope<Value>,
    scope: &str,
) -> Result<
    (
        tokio::sync::OwnedRwLockReadGuard<()>,
        tokio::sync::OwnedRwLockReadGuard<()>,
    ),
    ApiError,
> {
    let person_id = proof
        .payload
        .get("personId")
        .and_then(Value::as_str)
        .filter(|person_id| valid_id(person_id))
        .ok_or_else(|| failure(StatusCode::BAD_REQUEST, "Invalid Identity request proof"))?;
    let authority_gate = store.identity_authority_gate(person_id).map_err(|_| {
        failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "Identity authority unavailable",
        )
    })?;
    let authority_guard = authority_gate.read_owned().await;
    let scope_gate = store
        .resource_scope_gate(scope)
        .map_err(|_| failure(StatusCode::SERVICE_UNAVAILABLE, "Storage scope unavailable"))?;
    Ok((authority_guard, scope_gate.read_owned().await))
}

async fn automation_credential(
    State(state): State<HttpState>,
    RoutePath(scope): RoutePath<String>,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<Value>, ApiError> {
    if !valid_id(&scope) || uri.query().is_some() {
        return Err(failure(
            StatusCode::BAD_REQUEST,
            "Invalid automation credential request",
        ));
    }
    let proof = identity_proof(&headers)?;
    let _guards = lock_identity_scope(&state.store, &proof, &scope).await?;
    match state
        .store
        .issue_automation_credential(&scope, uri.path(), &proof, &state.origin, &body)
    {
        Ok(credential) => Ok(Json(json!({ "credential": credential }))),
        Err(message) if message == PRINCIPAL_REVOKED => {
            let receipt = proof
                .payload
                .get("grantId")
                .and_then(Value::as_str)
                .and_then(|grant_id| {
                    state
                        .store
                        .read_resource_principal_revocation(&scope, grant_id, &state.origin)
                        .ok()
                        .flatten()
                })
                .filter(|stored| {
                    stored.receipt.payload["subjectPersonId"] == proof.payload["personId"]
                        && stored.receipt.payload["policyEpoch"] == proof.payload["policyEpoch"]
                })
                .map(|stored| stored.receipt);
            Err((
                StatusCode::FORBIDDEN,
                Json(json!({ "message": message, "revocation": receipt })),
            ))
        }
        Err(message) if message == INVALID_AUTOMATION_OPERATION => {
            Err(failure(StatusCode::BAD_REQUEST, &message))
        }
        Err(message) => Err(identity_request_error(&message)),
    }
}

async fn observe_request(
    State(telemetry): State<Telemetry>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let started = std::time::Instant::now();
    let segments: Vec<_> = request.uri().path().split('/').collect();
    let scope = if segments.get(1) == Some(&"v2") && segments.get(2) == Some(&"scopes") {
        segments
            .get(3)
            .filter(|scope| valid_id(scope))
            .copied()
            .unwrap_or("")
    } else {
        ""
    }
    .to_owned();
    let operation = if segments.get(2) == Some(&"scopes") && segments.get(4) == Some(&"objects") {
        if request.method() == axum::http::Method::PUT {
            "upload"
        } else if segments.len() > 5 {
            "download"
        } else {
            "inventory"
        }
    } else if segments.get(4) == Some(&"checkpoint") {
        "checkpoint"
    } else if segments.get(2) == Some(&"enrollment") {
        "enroll"
    } else {
        "request"
    };
    let bytes = request
        .headers()
        .get("content-length")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0);
    let client = request
        .headers()
        .get("x-rusty-client")
        .and_then(|value| value.to_str().ok())
        .filter(|value| matches!(*value, "tincanban" | "automation"))
        .map(str::to_owned);
    let client_build = request
        .headers()
        .get("x-rusty-build")
        .and_then(|value| value.to_str().ok())
        .filter(|value| {
            matches!(value.len(), 40 | 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
        .map(str::to_owned);
    let traceparent = request
        .headers()
        .get("traceparent")
        .and_then(|value| value.to_str().ok())
        .filter(|value| value.len() <= 128)
        .map(str::to_owned);
    let tracestate = request
        .headers()
        .get("tracestate")
        .and_then(|value| value.to_str().ok())
        .filter(|value| value.len() <= 512)
        .map(str::to_owned);
    let response = next.run(request).await;
    let status = response.status();
    let level = if status.is_server_error() {
        Level::Error
    } else if status.is_client_error() {
        Level::Warn
    } else if operation == "upload" || operation == "enroll" || operation == "checkpoint" {
        Level::Info
    } else if operation == "inventory" || operation == "download" {
        Level::Debug
    } else {
        Level::Trace
    };
    let mut attrs = json!({"bytes": bytes});
    if let Some(client) = client {
        attrs["client"] = json!(client);
    }
    if let Some(build) = client_build {
        attrs["client_build"] = json!(build);
    }
    if !status.is_success() {
        attrs["error_code"] = json!(format!("http_{}", status.as_u16()));
    }
    telemetry.emit_with_parent(
        level,
        if status.is_client_error() || status.is_server_error() {
            "http.request.failed"
        } else {
            "http.request.completed"
        },
        operation,
        if status.is_success() { "ok" } else { "error" },
        &scope,
        started.elapsed().as_secs_f64() * 1000.0,
        attrs,
        traceparent.as_deref(),
        tracestate.as_deref(),
    );
    response
}
fn reader_versions() -> Value {
    let readers = json!({"scopePolicy": 2, "managementPolicy": 2, "archiveStorage": 1});
    #[cfg(feature = "tincanban-publication")]
    let readers = publication::add_reader_version(readers);
    readers
}

async fn discovery(State(state): State<HttpState>) -> Result<Json<Value>, ApiError> {
    let public_key = state.store.public_key().map_err(|_| {
        failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "Service identity unavailable",
        )
    })?;
    let service_id = public_key_id(&public_key).map_err(|_| {
        failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "Service identity unavailable",
        )
    })?;
    let mut descriptor = json!({"protocolVersions": [2], "publicOrigin": state.origin, "displayName": "Rusty", "buildSha": crate::build_identity::build_sha(),
            "artifactSha256": crate::build_identity::artifact_sha256(), "sdkSha": crate::build_identity::sdk_sha(),
            "readers": reader_versions(),
        "service": {"serviceId": service_id, "publicKey": public_key},
        "identityAuthorityEnforcement": state.store.identity_authority_enforcement(),
        "capabilities": {"modes": ["blind"], "encryptedObjectReplication": true, "applicationWrites": false, "classification": false, "snapshotCheckpoints":{"version":1,"observedSequence":true},"scopeManagement":{"version":1},"personManagement":{"version":1},"scopeEnrollmentRetry":{"version":1},"deviceAccessRestoration":{"version":1},"identityCatalogAccess":{"version":1,"maximumEntries":8,"maximumResponseBytes":393216,"maximumCiphertextBytes":49152},"encryptedBlobs":{"version":1,"maximumCiphertextBytes":1048592},"blobCoverage":{"version":1,"maximumObjects":33},"encryptedArchives":{"version":1,"maximumCiphertextBytes":262160},"archiveCoverageBatches":{"version":1,"maximumObjects":64},"archiveCoverageAggregates":{"version":1,"maximumChildren":8,"maximumHeight":31},"writerPolicy":{"version":1,"maximumWriterVersion":2},"automationCredentials":{"version":1,"maximumLifetimeMs":SERVICE_CREDENTIAL_LIFETIME_MS,"scopeIdentityProof":true,"workspaceMembership":true}}});
    #[cfg(feature = "tincanban-publication")]
    {
        descriptor["capabilities"]["publicBoardPublication"] = publication::capability();
    }
    if let Some(url) = state.relay_origin {
        descriptor["capabilities"]["irohRelay"] = json!({ "version": 1, "url": url });
    }
    Ok(Json(descriptor))
}

async fn enrollment_challenge(
    State(state): State<HttpState>,
    Json(request): Json<EnrollmentChallengeRequest>,
) -> Result<Json<Value>, ApiError> {
    if request.version != 1 || !valid_id(&request.scope_id) {
        return Err(failure(
            StatusCode::BAD_REQUEST,
            "Invalid enrollment request",
        ));
    }
    let owner = ResourceOwner {
        identity: request.identity.clone(),
    };
    if !state
        .store
        .management_authorized(
            &owner,
            &request.identity,
            &request.device_id,
            &request.certificates,
            "scope",
            &request.scope_id,
            "scope.policy",
            request.management_capability.as_ref(),
            &state.origin,
        )
        .map_err(|message| failure(StatusCode::SERVICE_UNAVAILABLE, &message))?
    {
        return Err(failure(
            StatusCode::FORBIDDEN,
            "Untrusted controller identity or device",
        ));
    }
    let device_public_key = verify_device_certificate_chain(
        &request.identity,
        &request.device_id,
        &request.certificates,
        "MATCH/1",
    )
    .map_err(|_| {
        failure(
            StatusCode::FORBIDDEN,
            "Untrusted controller certificate chain",
        )
    })?;
    let device_key_id = public_key_id(&device_public_key)
        .map_err(|_| failure(StatusCode::FORBIDDEN, "Invalid controller device key"))?;
    let store = state.store.clone();
    let owner = owner.clone();
    let origin = state.origin.clone();
    let challenge = tokio::task::spawn_blocking(move || {
        store.create_managed_enrollment_challenge(request, &owner, &origin, &device_key_id)
    })
    .await
    .map_err(|_| {
        failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "Enrollment storage unavailable",
        )
    })?
    .map_err(|message| {
        failure(
            if message.contains("Unauthorized") {
                StatusCode::FORBIDDEN
            } else if message.contains("capacity") {
                StatusCode::TOO_MANY_REQUESTS
            } else {
                StatusCode::CONFLICT
            },
            &message,
        )
    })?;
    Ok(Json(json!({"challenge": challenge})))
}
async fn approve_scope(
    State(state): State<HttpState>,
    RoutePath(scope): RoutePath<String>,
    Json(request): Json<ScopeEnrollmentRequest>,
) -> Result<Json<Value>, ApiError> {
    if !valid_id(&scope) {
        return Err(failure(StatusCode::BAD_REQUEST, "Invalid scope ID"));
    }
    let owner = ResourceOwner {
        identity: request.identity.clone(),
    };
    let origin = state.origin.clone();
    let receipt = tokio::task::spawn_blocking(move || {
        state.store.approve_signed(&scope, request, &owner, &origin)
    })
    .await
    .map_err(|_| failure(StatusCode::SERVICE_UNAVAILABLE, "Storage unavailable"))?
    .map_err(|message| {
        let status = if message.contains("expired")
            || message.contains("expiry")
            || message.contains("consumed")
        {
            StatusCode::GONE
        } else if message.contains("Untrusted")
            || message.contains("signature")
            || message.contains("binding")
        {
            StatusCode::FORBIDDEN
        } else if message.contains("revision conflict")
            || message.contains("owner binding conflict")
        {
            StatusCode::CONFLICT
        } else {
            StatusCode::BAD_REQUEST
        };
        failure(status, &message)
    })?;
    Ok(Json(json!({"receipt": receipt})))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct IdentityAuthorityStatusQuery {
    nonce: String,
}

async fn identity_authority_status(
    State(state): State<HttpState>,
    RoutePath(person_id): RoutePath<String>,
    Query(query): Query<IdentityAuthorityStatusQuery>,
) -> Result<Json<Value>, ApiError> {
    if !valid_id(&person_id) || !valid_nonce(&query.nonce) {
        return Err(failure(
            StatusCode::BAD_REQUEST,
            "Identity authority status nonce required",
        ));
    }
    let path_and_query = format!(
        "/v2/identity/authority/{person_id}/status?nonce={}",
        query.nonce
    );
    let request_hash = status_request_hash(&path_and_query).map_err(|_| {
        failure(
            StatusCode::BAD_REQUEST,
            "Invalid Identity authority status request",
        )
    })?;
    let status = tokio::task::spawn_blocking(move || {
        state.store.signed_identity_authority_status(
            &person_id,
            &state.origin,
            &query.nonce,
            &request_hash,
        )
    })
    .await
    .map_err(|_| {
        failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "Identity authority unavailable",
        )
    })?
    .map_err(|_| {
        failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "Identity authority unavailable",
        )
    })?;
    Ok(Json(json!({"status": status})))
}

async fn identity_authority_update(
    State(state): State<HttpState>,
    Json(request): Json<AuthorityUpdateRequest>,
) -> Result<Json<Value>, ApiError> {
    let origin = state.origin.clone();
    match tokio::task::spawn_blocking(move || {
        state.store.update_identity_authority(request, &origin)
    })
    .await
    .map_err(|_| {
        failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "Identity authority unavailable",
        )
    })? {
        Ok(receipt) => Ok(Json(json!({"receipt": receipt}))),
        Err((message, Some(authority_status))) => Err((
            StatusCode::CONFLICT,
            Json(json!({
                "code": "identity_authority_stale",
                "message": message,
                "authorityStatus": authority_status,
            })),
        )),
        Err((message, None)) => {
            let normalized = message.to_ascii_lowercase();
            let status = if normalized.contains("signature")
                || normalized.contains("revoked")
                || normalized.contains("active")
                || normalized.contains("authority")
                || normalized.contains("retired")
            {
                StatusCode::FORBIDDEN
            } else if normalized.contains("nonce") || normalized.contains("expiry") {
                StatusCode::CONFLICT
            } else {
                StatusCode::BAD_REQUEST
            };
            Err(failure(status, &message))
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct IdentityRootSuccessionStatusQuery {
    request_id: String,
    request_hash: String,
}

async fn identity_root_succession_status(
    State(state): State<HttpState>,
    RoutePath((previous_person_id, transition_hash)): RoutePath<(String, String)>,
    Query(query): Query<IdentityRootSuccessionStatusQuery>,
) -> Result<Json<Value>, ApiError> {
    let valid_transition_hash = URL_SAFE_NO_PAD
        .decode(&transition_hash)
        .is_ok_and(|bytes| bytes.len() == 32);
    if !valid_id(&previous_person_id) || !valid_transition_hash || !valid_nonce(&query.request_id) {
        return Err(failure(
            StatusCode::BAD_REQUEST,
            "Identity succession status request is invalid",
        ));
    }
    let origin = state.origin.clone();
    let status = tokio::task::spawn_blocking(move || {
        state.store.signed_identity_succession_status(
            &previous_person_id,
            &transition_hash,
            &query.request_id,
            &query.request_hash,
            &origin,
        )
    })
    .await
    .map_err(|_| {
        failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "Identity succession unavailable",
        )
    })?
    .map_err(|_| {
        failure(
            StatusCode::BAD_REQUEST,
            "Identity succession status binding is invalid",
        )
    })?;
    Ok(Json(json!({"status": status})))
}

async fn identity_root_succession_update(
    State(state): State<HttpState>,
    Json(request): Json<IdentityRootSuccessionRequest>,
) -> Result<Json<Value>, ApiError> {
    let origin = state.origin.clone();
    match tokio::task::spawn_blocking(move || {
        state
            .store
            .update_identity_root_succession(request, &origin)
    })
    .await
    .map_err(|_| {
        failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "Identity succession unavailable",
        )
    })? {
        Ok(receipt) => Ok(Json(json!({"receipt": receipt}))),
        Err((message, _status)) => {
            let code = if message.contains("signature")
                || message.contains("active")
                || message.contains("revoked")
                || message.contains("root has been retired")
            {
                StatusCode::FORBIDDEN
            } else if message.contains("stale")
                || message.contains("already")
                || message.contains("requires strict")
            {
                StatusCode::CONFLICT
            } else if message.contains("unavailable") || message.contains("Storage lock") {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::BAD_REQUEST
            };
            Err(failure(code, &message))
        }
    }
}

async fn scope_purpose_update(
    State(state): State<HttpState>,
    RoutePath(scope): RoutePath<String>,
    Json(request): Json<ScopePurposeUpdateRequest>,
) -> Result<Json<Value>, ApiError> {
    let scope_gate = state
        .store
        .resource_scope_gate(&scope)
        .map_err(|message| failure(StatusCode::BAD_REQUEST, &message))?;
    let scope_guard = scope_gate.write_owned().await;
    match tokio::task::spawn_blocking({
        let store = state.store.clone();
        let origin = state.origin.clone();
        move || store.update_scope_purpose_with_guard(&scope, request, &origin, scope_guard)
    })
    .await
    .map_err(|_| {
        failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "Scope classification unavailable",
        )
    })? {
        Ok(receipt) => Ok(Json(json!({"receipt": receipt}))),
        Err(message) => {
            let status = if message.contains("signature")
                || message.contains("active")
                || message.contains("owner")
                || message.contains("Identity authority")
            {
                StatusCode::FORBIDDEN
            } else if message.contains("immutable") || message.contains("eligible") {
                StatusCode::CONFLICT
            } else {
                StatusCode::BAD_REQUEST
            };
            Err(failure(status, &message))
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ScopeAuthorityStatusQuery {
    request_id: String,
    request_hash: String,
}

async fn scope_authority_status(
    State(state): State<HttpState>,
    RoutePath(scope): RoutePath<String>,
    Query(query): Query<ScopeAuthorityStatusQuery>,
) -> Result<Json<Value>, ApiError> {
    if !valid_id(&scope)
        || !valid_nonce(&query.request_id)
        || query.request_hash.len() != 43
        || scope_authority_status_request_hash(&scope, &query.request_id).map_err(|_| {
            failure(
                StatusCode::BAD_REQUEST,
                "Invalid scope authority status request",
            )
        })? != query.request_hash
    {
        return Err(failure(
            StatusCode::BAD_REQUEST,
            "Invalid scope authority status request",
        ));
    }
    let status = tokio::task::spawn_blocking(move || {
        state.store.signed_scope_authority_status(
            &scope,
            &state.origin,
            &query.request_id,
            &query.request_hash,
        )
    })
    .await
    .map_err(|_| {
        failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "Scope authority unavailable",
        )
    })?
    .map_err(|message| {
        let status = if message.contains("Person Identity") {
            StatusCode::CONFLICT
        } else {
            StatusCode::BAD_REQUEST
        };
        failure(status, &message)
    })?;
    Ok(Json(json!({"status": status})))
}

async fn scope_authority_update(
    State(state): State<HttpState>,
    RoutePath(scope): RoutePath<String>,
    Json(request): Json<ScopeAuthorityUpdateRequest>,
) -> Result<Json<Value>, ApiError> {
    let origin = state.origin.clone();
    match tokio::task::spawn_blocking(move || {
        state.store.update_scope_authority(&scope, request, &origin)
    })
    .await
    .map_err(|_| {
        failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "Scope authority unavailable",
        )
    })? {
        Ok(receipt) => Ok(Json(json!({"receipt": receipt}))),
        Err((message, Some(authority_status))) => Err((
            StatusCode::CONFLICT,
            Json(json!({
                "code": "scope_authority_stale",
                "message": message,
                "authorityStatus": authority_status,
            })),
        )),
        Err((message, None)) => {
            let status = if message.contains("signature")
                || message.contains("active")
                || message.contains("revoked")
                || message.contains("Identity authority")
            {
                StatusCode::FORBIDDEN
            } else if message.contains("immutable") || message.contains("already used") {
                StatusCode::CONFLICT
            } else {
                StatusCode::BAD_REQUEST
            };
            Err(failure(status, &message))
        }
    }
}

async fn storage_principal_grant(
    State(state): State<HttpState>,
    RoutePath((scope, grant_id)): RoutePath<(String, String)>,
    headers: HeaderMap,
    Json(request): Json<ResourcePrincipalGrantRequest>,
) -> Result<Response, ApiError> {
    let origin = state.origin.clone();
    let request_id = headers
        .get("x-rusty-request-id")
        .map(|value| {
            value
                .to_str()
                .map(str::to_owned)
                .map_err(|_| failure(StatusCode::BAD_REQUEST, "Invalid principal request ID"))
        })
        .transpose()?;
    let owner = &request.grant.payload.owner_person_id;
    if !valid_id(owner)
        || !valid_id(&scope)
        || !valid_id(&grant_id)
        || request.version != 1
        || request_id.as_deref().is_some_and(|id| !valid_nonce(id))
    {
        return Err(failure(
            StatusCode::BAD_REQUEST,
            "Invalid storage principal grant request",
        ));
    }
    let owner_gate = state
        .store
        .identity_authority_gate(owner)
        .map_err(|message| failure(StatusCode::SERVICE_UNAVAILABLE, &message))?;
    let scope_gate = state
        .store
        .resource_scope_gate(&scope)
        .map_err(|message| failure(StatusCode::SERVICE_UNAVAILABLE, &message))?;
    // Match the identity-before-scope order used by authenticated storage requests.
    let owner_guard = owner_gate.write_owned().await;
    let scope_guard = scope_gate.write_owned().await;
    let replacement = tokio::task::spawn_blocking(move || {
        let _guards = (owner_guard, scope_guard);
        state.store.register_resource_principal_grant_with_status(
            &scope,
            &grant_id,
            request,
            &origin,
            request_id.as_deref(),
        )
    })
    .await
    .map_err(|_| failure(StatusCode::SERVICE_UNAVAILABLE, "Storage grant unavailable"))?
    .map_err(|message| {
        let status = if message.contains("not registered") {
            StatusCode::PRECONDITION_REQUIRED
        } else if message.contains("stale") || message.contains("conflict") {
            StatusCode::CONFLICT
        } else if message.contains("signature") || message.contains("active") {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::BAD_REQUEST
        };
        failure(status, &message)
    })?;
    Ok(match replacement {
        Some(status) => Json(json!({ "replacement": status })).into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    })
}

async fn storage_principal_revocation(
    State(state): State<HttpState>,
    RoutePath((scope, grant_id)): RoutePath<(String, String)>,
    Json(request): Json<ResourcePrincipalRevocationRequest>,
) -> Result<Json<Value>, ApiError> {
    let origin = state.origin.clone();
    let receipt = tokio::task::spawn_blocking(move || {
        state
            .store
            .revoke_resource_principal(&scope, &grant_id, request, &origin)
    })
    .await
    .map_err(|_| {
        failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "Storage revocation unavailable",
        )
    })?
    .map_err(|message| {
        let status = if message.contains("not registered") {
            StatusCode::PRECONDITION_REQUIRED
        } else if message.ends_with("lock unavailable") {
            StatusCode::CONFLICT
        } else if message.contains("stale")
            || message.contains("conflict")
            || message.contains("changed")
        {
            StatusCode::CONFLICT
        } else if message.contains("signature")
            || message.contains("active")
            || message.contains("retired")
        {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::BAD_REQUEST
        };
        failure(status, &message)
    })?;
    Ok(Json(json!({ "receipt": receipt })))
}

async fn upload(
    State(state): State<HttpState>,
    RoutePath((scope, object_id)): RoutePath<(String, String)>,
    headers: HeaderMap,
    token: StorageAuthorization<'static>,
    Query(query): Query<WriterQuery>,
    Json(object): Json<BlindObject>,
) -> Result<Json<SignedEnvelope<Value>>, ApiError> {
    let request_id = headers
        .get("x-rusty-request-id")
        .and_then(|v| v.to_str().ok())
        .filter(|v| valid_id(v))
        .ok_or_else(|| failure(StatusCode::BAD_REQUEST, "Receipt challenge required"))?
        .to_owned();
    object
        .validate(&scope)
        .map_err(|message| failure(StatusCode::BAD_REQUEST, &message))?;
    if object
        .id()
        .map_err(|message| failure(StatusCode::BAD_REQUEST, &message))?
        != object_id
    {
        return Err(failure(
            StatusCode::BAD_REQUEST,
            "Ciphertext object hash mismatch",
        ));
    }
    let writer_version = query.writer_version;
    if query.observed_sequence > MAX_SAFE_JS_INTEGER {
        return Err(failure(
            StatusCode::BAD_REQUEST,
            "Invalid observed storage sequence",
        ));
    }
    let observed_sequence = query.observed_sequence;
    let receipt = tokio::task::spawn_blocking(move || {
        state.store.save_for_writer_at_sequence(
            &scope,
            token,
            object,
            &request_id,
            writer_version,
            observed_sequence,
        )
    })
    .await
    .map_err(|_| failure(StatusCode::SERVICE_UNAVAILABLE, "Storage unavailable"))?
    .map_err(|message| {
        if message == CHECKPOINT_GENERATION_REQUIRED {
            return (
                StatusCode::CONFLICT,
                Json(json!({"code":"checkpoint_generation_required","message":message})),
            );
        }
        if message.contains("Writer") || message.contains("writer") {
            return (
                StatusCode::UPGRADE_REQUIRED,
                Json(json!({"code":"writer_upgrade_required","message":message})),
            );
        }
        failure(
            if message.contains("access") || message.contains("Scope unavailable") {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            },
            &message,
        )
    })?;
    Ok(Json(receipt))
}
#[derive(Deserialize)]
struct InventoryQuery {
    #[serde(default)]
    after: u64,
}
async fn inventory(
    State(state): State<HttpState>,
    RoutePath(scope): RoutePath<String>,
    token: StorageAuthorization<'static>,
    Query(query): Query<InventoryQuery>,
) -> Result<Json<Value>, ApiError> {
    let result = tokio::task::spawn_blocking(move || {
        let _guard = state.store.lock.lock().map_err(|_| "Storage lock unavailable")?;
        state.store.authorize(&scope, token, false)?;
        let objects = state.store.objects(&scope)?;
        let page = objects.iter().filter(|o| o.sequence > query.after).take(128).map(|o| json!({"objectId": o.object_id, "sequence": o.sequence})).collect::<Vec<_>>();
        let cursor = page.last().and_then(|o| o["sequence"].as_u64()).unwrap_or(query.after);
        let manifest = state.store.checkpoint_manifest(&scope)?;
        Ok::<Value, String>(json!({"objects": page, "cursor": cursor, "hasMore": objects.last().is_some_and(|o| o.sequence > cursor),
            "compactedThrough":manifest.as_ref().map_or(0,|value|value.floor),"checkpointSequence":manifest.as_ref().map(|value|value.sequence),
            "maxSequence":objects.last().map_or(0,|value|value.sequence),"objectCount":objects.len()}))
    }).await.map_err(|_| failure(StatusCode::SERVICE_UNAVAILABLE, "Storage unavailable"))?.map_err(|message| failure(StatusCode::FORBIDDEN, &message))?;
    Ok(Json(result))
}
async fn download(
    State(state): State<HttpState>,
    RoutePath((scope, object_id)): RoutePath<(String, String)>,
    token: StorageAuthorization<'static>,
) -> Result<Json<BlindObject>, ApiError> {
    if !valid_id(&object_id) {
        return Err(failure(StatusCode::BAD_REQUEST, "Invalid object ID"));
    }
    let object = tokio::task::spawn_blocking(move || {
        let _guard = state
            .store
            .lock
            .lock()
            .map_err(|_| "Storage lock unavailable")?;
        state.store.authorize(&scope, token, false)?;
        let path = state
            .store
            .scope_dir(&scope)?
            .join("objects")
            .join(format!("{object_id}.json"));
        let stored: StoredObject =
            serde_json::from_slice(&fs::read(path).map_err(|_| "Object unavailable")?)
                .map_err(|_| "Invalid stored object")?;
        stored.object.validate(&scope)?;
        if state
            .store
            .checkpoint_manifest(&scope)?
            .is_some_and(|manifest| stored.sequence <= manifest.floor)
        {
            return Err("Object unavailable after checkpoint".into());
        }
        if stored.object_id != object_id || stored.object.id()? != object_id {
            return Err("Object integrity failure".into());
        }
        Ok::<BlindObject, String>(stored.object)
    })
    .await
    .map_err(|_| failure(StatusCode::SERVICE_UNAVAILABLE, "Storage unavailable"))?
    .map_err(|message| failure(StatusCode::FORBIDDEN, &message))?;
    Ok(Json(object))
}

#[cfg(test)]
#[path = "automation_access_tests.rs"]
mod automation_access_tests;
#[cfg(test)]
#[path = "catalog_access_tests.rs"]
mod catalog_access_tests;
#[cfg(test)]
#[path = "checkpoint_tests.rs"]
mod checkpoint_tests;
#[cfg(test)]
#[path = "blind_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "management_tests.rs"]
mod management_tests;
