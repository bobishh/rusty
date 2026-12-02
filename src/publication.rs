//! Optional Tincanban public projections. Private replication never reads these documents.
use super::*;
use meta_mesh_core::{WorkspaceRole, verify_workspace_grant};
#[cfg(test)]
use tincanban_authority::public_projection::validate_public_projection;
use tincanban_authority::public_projection::{
    public_projection_file_digests, public_projection_files, validate_automation_publication_delta,
    validate_public_projection_for_board,
};

const MAX_PUBLICATION_BYTES: usize = 2 * 1024 * 1024;

fn exact_keys_with_optional(value: &Value, required: &[&str], optional: &[&str]) -> bool {
    value.as_object().is_some_and(|object| {
        required.iter().all(|key| object.contains_key(*key))
            && object
                .keys()
                .all(|key| required.contains(&key.as_str()) || optional.contains(&key.as_str()))
    })
}

fn optional_management_revision(value: &Value) -> Result<Option<u64>, String> {
    match value.get("managementRevision") {
        None => Ok(None),
        Some(revision) => revision
            .as_u64()
            .map(Some)
            .ok_or_else(|| "Invalid management revision".into()),
    }
}

pub(super) fn capability() -> Value {
    json!({"version":1,"presentationVersion":1,"fieldConfigurationVersion":1,"deliveryVersion":1})
}

pub(super) fn add_reader_version(mut readers: Value) -> Value {
    readers["publicBoardPublication"] = json!(1);
    readers
}

pub(super) fn routes(router: Router<HttpState>) -> Router<HttpState> {
    router
        .route(
            "/v1/public/challenges",
            axum::routing::post(public_challenge),
        )
        .route(
            "/v1/public/boards/{board_id}",
            get(public_board).put(public_mutation),
        )
        .route("/v1/public/boards/{board_id}/files", put(public_asset))
        .route(
            "/v1/public/boards/{board_id}/files/{revision}/{sha256}",
            get(public_file),
        )
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PublicBoardDeliveryPolicy {
    kind: String,
    version: u8,
    workspace_id: String,
    board_id: String,
    generation: u64,
    access_epoch: u64,
    enabled: bool,
    accepted_grants: Vec<WorkspaceGrant>,
    revoked_grant_ids: Vec<String>,
    revoked_device_ids: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PublicBoardDeliveryPolicyEvidence {
    policy: SignedEnvelope<PublicBoardDeliveryPolicy>,
    owner_certificates: Vec<DeviceCertificate>,
}

// A verified policy's meaning must not depend on randomized signature bytes.
// The existing wire hash still binds the exact signed command and receipt.
fn public_delivery_policy_content_hash(
    evidence: &PublicBoardDeliveryPolicyEvidence,
) -> Result<String, String> {
    let value = json!({
        "policy": {
            "payload": evidence.policy.payload,
            "signerKeyId": evidence.policy.signer_key_id,
        },
        "ownerCertificates": evidence.owner_certificates,
    });
    canonicalize_json(&value).map(|canonical| digest(canonical.as_bytes()))
}

fn validate_public_board_delivery_policy(
    evidence: &PublicBoardDeliveryPolicyEvidence,
    owner: &ResourceOwner,
    board_id: &str,
    expected_generation: Option<u64>,
    now: u64,
) -> Result<(), String> {
    let policy = &evidence.policy;
    let payload = &policy.payload;
    let owner_identity = &owner.identity;
    if payload.kind != "rusty-public-board-delivery-policy"
        || payload.version != 1
        || payload.workspace_id.is_empty()
        || payload.workspace_id.len() > 128
        || payload.board_id != board_id
        || payload.generation == 0
        || payload.access_epoch == 0
        || !payload.enabled
        || payload.accepted_grants.len() > 1024
        || payload.revoked_grant_ids.len() > 4096
        || payload.revoked_device_ids.len() > 4096
        || expected_generation
            .is_some_and(|current| current.checked_add(1) != Some(payload.generation))
    {
        return Err("Invalid public delivery policy".into());
    }

    let signer_key = if verify_signed_envelope(policy, &owner_identity.public_key, "MATCH/1")? {
        owner_identity.public_key.clone()
    } else {
        let key = verify_device_certificate_chain(
            owner_identity,
            &policy.signer_key_id,
            &evidence.owner_certificates,
            "MATCH/1",
        )?;
        if !verify_signed_envelope(policy, &key, "MATCH/1")? {
            return Err("Invalid public delivery policy signature".into());
        }
        key
    };
    if public_key_id(&signer_key)? != policy.signer_key_id {
        return Err("Public delivery policy signer mismatch".into());
    }

    let revoked_grants = payload.revoked_grant_ids.iter().collect::<HashSet<_>>();
    let revoked_devices = payload.revoked_device_ids.iter().collect::<HashSet<_>>();
    if revoked_grants.len() != payload.revoked_grant_ids.len()
        || revoked_devices.len() != payload.revoked_device_ids.len()
        || payload.revoked_grant_ids.iter().any(String::is_empty)
        || payload.revoked_device_ids.iter().any(String::is_empty)
    {
        return Err("Invalid public delivery policy revocations".into());
    }
    let mut grant_ids = HashSet::new();
    for grant in &payload.accepted_grants {
        let grant_payload = &grant.payload;
        let role = verify_workspace_grant(
            grant,
            &payload.workspace_id,
            &grant_payload.person_id,
            owner_identity,
            &evidence.owner_certificates,
        )?;
        if !matches!(role, WorkspaceRole::Editor | WorkspaceRole::Automation)
            || !grant_ids.insert(grant_payload.grant_id.as_str())
            || revoked_grants.contains(&grant_payload.grant_id)
            || grant_payload.automation.as_ref().is_some_and(|scope| {
                scope.board_id != board_id
                    || scope.service.is_some()
                    || scope.is_expired_at(now.into())
            })
        {
            return Err("Invalid public delivery grant".into());
        }
    }
    Ok(())
}

pub(super) fn validate_source_heads(source_heads: &[String]) -> Result<String, String> {
    if source_heads.is_empty()
        || source_heads.len() > 256
        || source_heads.iter().any(|head| {
            head.len() != 64
                || !head
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
        || source_heads.windows(2).any(|pair| pair[0] >= pair[1])
    {
        return Err("Invalid public source heads".into());
    }
    let bytes = serde_json::to_vec(source_heads).map_err(|_| "Invalid public source heads")?;
    Ok(digest(&bytes))
}

pub(super) fn authorize_public_delivery_writer(
    publication: &PublicPublication,
    owner: &ResourceOwner,
    board_id: &str,
    identity: &PublicIdentity,
    device_id: &str,
    certificates: &[DeviceCertificate],
    grant: &WorkspaceGrant,
    source_heads: &[String],
    now: u64,
) -> Result<PublicDeliveryBinding, String> {
    let evidence = publication
        .delivery_policy
        .as_ref()
        .ok_or("Public delivery policy unavailable")?;
    validate_public_board_delivery_policy(evidence, owner, board_id, None, now)?;
    let policy = &evidence.policy.payload;
    if !policy.enabled
        || publication.withdrawn
        || !valid_id(device_id)
        || policy.revoked_device_ids.iter().any(|id| id == device_id)
    {
        return Err("Public delivery writer is not authorized".into());
    }
    let device_key = verify_device_certificate_chain(identity, device_id, certificates, "MATCH/1")?;
    if public_key_id(&device_key)? != device_id {
        return Err("Public delivery device mismatch".into());
    }
    let grant_payload = &grant.payload;
    let accepted = policy
        .accepted_grants
        .iter()
        .any(|accepted| accepted == grant);
    let role = verify_workspace_grant(
        grant,
        &policy.workspace_id,
        &identity.person_id,
        &owner.identity,
        &evidence.owner_certificates,
    )?;
    if !accepted
        || grant_payload.person_id != identity.person_id
        || !matches!(role, WorkspaceRole::Editor | WorkspaceRole::Automation)
        || policy
            .revoked_grant_ids
            .iter()
            .any(|id| id == &grant_payload.grant_id)
        || grant_payload.automation.as_ref().is_some_and(|scope| {
            scope.board_id != board_id || scope.service.is_some() || scope.is_expired_at(now.into())
        })
    {
        return Err("Public delivery writer is not authorized".into());
    }
    let source_heads_hash = validate_source_heads(source_heads)?;
    Ok(PublicDeliveryBinding {
        generation: policy.generation,
        grant_id: grant_payload.grant_id.clone(),
        role,
        source_heads: source_heads.to_vec(),
        source_heads_hash,
    })
}

pub(super) fn recover_publication_temps(directory: &Path) -> Result<(), String> {
    let root = directory.join("publications");
    if !root.exists() {
        return Ok(());
    }
    for namespace in ["records", "challenges", "files"] {
        let path = root.join(namespace);
        if !path.exists() {
            continue;
        }
        for entry in fs::read_dir(&path).map_err(|_| "Publication storage unavailable")? {
            let entry = entry.map_err(|_| "Publication storage unavailable")?;
            let name = entry.file_name();
            let name = name.to_str().ok_or("Invalid publication state filename")?;
            if name.strip_prefix(".pending-").is_some_and(|suffix| {
                !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
            }) {
                if !entry
                    .file_type()
                    .map_err(|_| "Invalid publication state file")?
                    .is_file()
                {
                    return Err("Invalid publication state file".into());
                }
                fs::remove_file(entry.path()).map_err(|_| "Publication recovery failed")?;
            }
        }
    }
    Ok(())
}
fn cleanup_orphan_public_files(directory: &Path) -> Result<(), String> {
    let root = directory.join("publications");
    let records = root.join("records");
    let files = root.join("files");
    if !records.exists() || !files.exists() {
        return Ok(());
    }
    let mut active = HashSet::new();
    for entry in fs::read_dir(records).map_err(|_| "Publication storage unavailable")? {
        let entry = entry.map_err(|_| "Publication storage unavailable")?;
        if !entry
            .file_type()
            .map_err(|_| "Invalid publication state file")?
            .is_file()
        {
            continue;
        }
        let record: PublicPublication = serde_json::from_slice(
            &fs::read(entry.path()).map_err(|_| "Publication storage unavailable")?,
        )
        .map_err(|_| "Invalid public publication")?;
        if let Some(projection) = record.projection.filter(|_| !record.withdrawn) {
            active.extend(public_projection_file_digests(&projection).map(str::to_owned));
        }
    }
    let now = SystemTime::now();
    let mut removed = 0usize;
    for entry in fs::read_dir(&files).map_err(|_| "Publication storage unavailable")? {
        if removed >= 32 {
            break;
        }
        let entry = entry.map_err(|_| "Publication storage unavailable")?;
        if !entry
            .file_type()
            .map_err(|_| "Invalid publication file")?
            .is_file()
        {
            continue;
        }
        let file_name = entry.file_name();
        let Some(hash) = file_name
            .to_str()
            .and_then(|name| name.strip_suffix(".bin"))
        else {
            continue;
        };
        if active.contains(hash) {
            continue;
        }
        let metadata = entry
            .metadata()
            .map_err(|_| "Publication file unavailable")?;
        if now
            .duration_since(metadata.modified().unwrap_or(now))
            .unwrap_or_default()
            .as_secs()
            < 24 * 60 * 60
        {
            continue;
        }
        fs::remove_file(entry.path()).map_err(|_| "Publication cleanup failed")?;
        removed += 1;
    }
    if removed > 0 {
        File::open(files)
            .and_then(|file| file.sync_all())
            .map_err(|_| "Publication durability failed")?;
    }
    Ok(())
}
pub(super) fn validate_publication_namespace(directory: &Path) -> Result<(), String> {
    let root = directory.join("publications");
    if !root.exists() {
        return Ok(());
    }
    if !fs::symlink_metadata(&root)
        .map_err(|_| "Publication storage unavailable")?
        .file_type()
        .is_dir()
    {
        return Err("Invalid publication storage".into());
    }
    for entry in fs::read_dir(&root).map_err(|_| "Publication storage unavailable")? {
        let entry = entry.map_err(|_| "Publication storage unavailable")?;
        let name = entry.file_name();
        let name = name.to_str().ok_or("Invalid publication storage entry")?;
        if !["records", "challenges", "files"].contains(&name)
            || !entry
                .file_type()
                .map_err(|_| "Invalid publication storage entry")?
                .is_dir()
        {
            return Err("Unknown publication storage entry".into());
        }
        for file in fs::read_dir(entry.path()).map_err(|_| "Publication storage unavailable")? {
            let file = file.map_err(|_| "Publication storage unavailable")?;
            let file_name = file.file_name();
            let file_name = file_name
                .to_str()
                .ok_or("Invalid publication state filename")?;
            if let Some(suffix) = file_name.strip_prefix(".pending-") {
                if !suffix.is_empty()
                    && suffix.bytes().all(|byte| byte.is_ascii_digit())
                    && file
                        .file_type()
                        .map_err(|_| "Invalid publication state file")?
                        .is_file()
                {
                    continue;
                }
            }
            let files_namespace = name == "files";
            let valid_file = if files_namespace {
                file_name.strip_suffix(".bin").is_some_and(|digest| {
                    digest.len() == 43
                        && digest
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                })
            } else {
                file_name.ends_with(".json") && valid_id(file_name.trim_end_matches(".json"))
            };
            if !file
                .file_type()
                .map_err(|_| "Invalid publication state file")?
                .is_file()
                || !valid_file
            {
                return Err("Unknown publication state file".into());
            }
        }
    }
    Ok(())
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct PublicChallengeRequest {
    version: u8,
    pub(super) board_id: String,
    pub(super) identity: PublicIdentity,
    pub(super) device_id: String,
    pub(super) certificates: Vec<DeviceCertificate>,
    pub(super) management_capability: Option<SignedEnvelope<Value>>,
    #[serde(default)]
    pub(super) delivery_grant: Option<WorkspaceGrant>,
    #[serde(default)]
    pub(super) source_heads: Option<Vec<String>>,
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PendingPublicChallenge {
    board_id: String,
    person_id: String,
    device_id: String,
    expires_at: u64,
    #[serde(default)]
    delivery_generation: Option<u64>,
    #[serde(default)]
    delivery_grant_id: Option<String>,
    #[serde(default)]
    source_heads_hash: Option<String>,
    envelope: SignedEnvelope<Value>,
}
#[derive(Clone)]
pub(super) struct PublicDeliveryBinding {
    generation: u64,
    grant_id: String,
    role: WorkspaceRole,
    source_heads: Vec<String>,
    source_heads_hash: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PublicMutationRequest {
    challenge: SignedEnvelope<Value>,
    identity: PublicIdentity,
    device_id: String,
    certificates: Vec<DeviceCertificate>,
    management_capability: Option<SignedEnvelope<Value>>,
    #[serde(default)]
    delivery_grant: Option<WorkspaceGrant>,
    #[serde(default)]
    source_heads: Option<Vec<String>>,
    #[serde(default)]
    delivery_policy: Option<PublicBoardDeliveryPolicyEvidence>,
    action: String,
    projection: Option<Value>,
    authorization: SignedEnvelope<Value>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PublicAssetRequest {
    challenge: SignedEnvelope<Value>,
    identity: PublicIdentity,
    device_id: String,
    certificates: Vec<DeviceCertificate>,
    management_capability: Option<SignedEnvelope<Value>>,
    #[serde(default)]
    delivery_grant: Option<WorkspaceGrant>,
    #[serde(default)]
    source_heads: Option<Vec<String>>,
    sha256: String,
    byte_length: u64,
    bytes: String,
    authorization: SignedEnvelope<Value>,
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct PublicPublication {
    board_id: String,
    pub(super) controller_person_id: String,
    pub(super) revision: u64,
    withdrawn: bool,
    projection: Option<Value>,
    projection_hash: String,
    #[serde(default)]
    delivery_policy: Option<PublicBoardDeliveryPolicyEvidence>,
    #[serde(default)]
    source_heads: Vec<String>,
}
impl BlindStore {
    pub(super) fn publication_paths(
        &self,
        board_id: &str,
    ) -> Result<(PathBuf, PathBuf, PathBuf), String> {
        if !valid_id(board_id) {
            return Err("Invalid board ID".into());
        }
        let root = self.directory.join("publications");
        Ok((
            root.join("records").join(format!("{board_id}.json")),
            root.join("challenges"),
            root,
        ))
    }
    pub(super) fn current_publication(
        &self,
        board_id: &str,
    ) -> Result<Option<PublicPublication>, String> {
        let (record_path, _, _) = self.publication_paths(board_id)?;
        if !record_path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(record_path).map_err(|_| "Public publication unavailable")?;
        let record: PublicPublication =
            serde_json::from_slice(&bytes).map_err(|_| "Invalid public publication")?;
        if record.board_id != board_id
            || record.revision == 0
            || (record.withdrawn && record.projection.is_some())
            || (!record.withdrawn && record.projection.is_none())
            || record
                .projection
                .as_ref()
                .is_some_and(|value| validate_public_projection_for_board(value, board_id).is_err())
        {
            return Err("Public publication integrity failure".into());
        }
        if let Some(projection) = &record.projection {
            if digest(canonicalize_json(projection)?.as_bytes()) != record.projection_hash {
                return Err("Public publication hash mismatch".into());
            }
        }
        Ok(Some(record))
    }
    fn publication_file(
        &self,
        board_id: &str,
        revision: u64,
        sha256: &str,
    ) -> Result<(Vec<u8>, String, String), String> {
        let _guard = self.lock.lock().map_err(|_| "Storage lock unavailable")?;
        let record = self
            .current_publication(board_id)?
            .filter(|record| !record.withdrawn)
            .ok_or("Public board unavailable")?;
        if revision == 0 || revision > record.revision {
            return Err("Public file revision is invalid or from the future".into());
        }
        let projection = record
            .projection
            .as_ref()
            .ok_or("Public file manifest unavailable")?;
        let entry = public_projection_files(projection)?
            .into_iter()
            .find(|entry| entry.sha256 == sha256)
            .ok_or("Public file is not in the active manifest")?;
        let bytes = fs::read(
            self.directory
                .join("publications")
                .join("files")
                .join(format!("{sha256}.bin")),
        )
        .map_err(|_| "Public file unavailable")?;
        if bytes.len() as u64 != entry.byte_length || digest(&bytes) != sha256 {
            return Err("Public file integrity failure".into());
        }
        Ok((
            bytes,
            entry.media_type.to_owned(),
            entry.filename.to_owned(),
        ))
    }
    #[cfg(test)]
    fn create_public_challenge(
        &self,
        board_id: &str,
        person_id: &str,
        device_id: &str,
        device_key_id: &str,
        origin: &str,
    ) -> Result<SignedEnvelope<Value>, String> {
        let _guard = self.lock.lock().map_err(|_| "Storage lock unavailable")?;
        self.create_public_challenge_unlocked(
            board_id,
            person_id,
            device_id,
            device_key_id,
            origin,
            None,
            None,
        )
    }
    pub(super) fn create_public_challenge_unlocked(
        &self,
        board_id: &str,
        person_id: &str,
        device_id: &str,
        device_key_id: &str,
        origin: &str,
        delivery: Option<&PublicDeliveryBinding>,
        owner_source_heads: Option<&[String]>,
    ) -> Result<SignedEnvelope<Value>, String> {
        let (record_path, challenge_dir, root) = self.publication_paths(board_id)?;
        fs::create_dir_all(&challenge_dir).map_err(|_| "Publication storage unavailable")?;
        File::open(&root)
            .and_then(|file| file.sync_all())
            .map_err(|_| "Publication durability failed")?;
        File::open(root.parent().ok_or("Publication storage unavailable")?)
            .and_then(|file| file.sync_all())
            .map_err(|_| "Publication durability failed")?;
        let now = now_ms()?;
        let mut pending_count = 0usize;
        for entry in fs::read_dir(&challenge_dir).map_err(|_| "Publication storage unavailable")? {
            let path = entry.map_err(|_| "Publication storage unavailable")?.path();
            if path.extension().is_none_or(|extension| extension != "json") {
                return Err("Invalid publication challenge state".into());
            }
            let pending: PendingPublicChallenge = serde_json::from_slice(
                &fs::read(&path).map_err(|_| "Invalid publication challenge state")?,
            )
            .map_err(|_| "Invalid publication challenge state")?;
            if pending.expires_at <= now {
                fs::remove_file(path).map_err(|_| "Publication storage unavailable")?;
            } else {
                pending_count += 1;
            }
        }
        if pending_count >= MAX_PENDING_CHALLENGES {
            return Err("Publication challenge capacity exceeded".into());
        }
        let current = if record_path.exists() {
            self.current_publication(board_id)?
                .ok_or("Public publication unavailable")?
        } else {
            PublicPublication {
                board_id: board_id.into(),
                controller_person_id: String::new(),
                revision: 0,
                withdrawn: false,
                projection: None,
                projection_hash: digest(b"null"),
                delivery_policy: None,
                source_heads: Vec::new(),
            }
        };
        let revision = current.revision;
        let issued_at = now;
        let expires_at = issued_at
            .checked_add(ENROLLMENT_CHALLENGE_TTL_MS)
            .ok_or("Publication time overflow")?;
        let challenge_id = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>());
        let nonce = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>());
        let service_id = public_key_id(&self.public_key()?)?;
        let source_heads_hash = delivery
            .map(|binding| binding.source_heads_hash.clone())
            .or_else(|| owner_source_heads.and_then(|heads| validate_source_heads(heads).ok()));
        let current_delivery_policy_hash = current
            .delivery_policy
            .as_ref()
            .map(|policy| {
                serde_json::to_value(policy)
                    .map_err(|_| "Public delivery policy invalid".to_owned())
                    .and_then(|value| canonicalize_json(&value))
            })
            .transpose()?
            .map(|canonical| digest(canonical.as_bytes()));
        let delivery_generation = delivery.map(|binding| binding.generation).or_else(|| {
            current
                .delivery_policy
                .as_ref()
                .map(|policy| policy.policy.payload.generation)
        });
        let delivery_policy_content_hash = current
            .delivery_policy
            .as_ref()
            .map(public_delivery_policy_content_hash)
            .transpose()?;
        let envelope = sign_json_envelope(
            &self.seed,
            json!({
                "kind":"rusty-publication-challenge", "version":1, "challengeId":challenge_id, "nonce":nonce,
                "serviceId":service_id, "publicOrigin":origin, "boardId":board_id, "personId":person_id,
                "deviceId":device_id, "deviceKeyId":device_key_id, "expectedRevision":revision,
                "issuedAt":issued_at, "expiresAt":expires_at, "withdrawn":current.withdrawn, "projectionHash":current.projection_hash
                ,"deliveryGeneration":delivery_generation,
                "deliveryGrantId":delivery.map(|binding| binding.grant_id.as_str()),
                "sourceHeadsHash":source_heads_hash,
                "currentSourceHeads":current.source_heads,
                "deliveryPolicyHash":current_delivery_policy_hash,
                "deliveryPolicyContentHash":delivery_policy_content_hash
            }),
            service_id,
            DOMAIN,
        )?;
        let pending = PendingPublicChallenge {
            board_id: board_id.into(),
            person_id: person_id.into(),
            device_id: device_id.into(),
            expires_at,
            delivery_generation: delivery.map(|binding| binding.generation),
            delivery_grant_id: delivery.map(|binding| binding.grant_id.clone()),
            source_heads_hash,
            envelope: envelope.clone(),
        };
        atomic_write(
            &challenge_dir.join(format!("{challenge_id}.json")),
            &serde_json::to_vec(&pending).map_err(|_| "Publication challenge invalid")?,
        )?;
        File::open(&root)
            .and_then(|file| file.sync_all())
            .map_err(|_| "Publication durability failed")?;
        Ok(envelope)
    }
    fn stage_public_file(
        &self,
        board_id: &str,
        request: PublicAssetRequest,
        owner: &ResourceOwner,
        origin: &str,
    ) -> Result<SignedEnvelope<Value>, String> {
        let _guard = self.lock.lock().map_err(|_| "Storage lock unavailable")?;
        if !valid_id(board_id) || request.certificates.is_empty() {
            return Err("Untrusted publication controller or device".into());
        }
        let current = self.current_publication(board_id)?;
        let delivery_binding = if trusted_identity_matches(&request.identity, &owner.identity) {
            if request.delivery_grant.is_some() {
                return Err("Owner publication cannot use a delivery grant".into());
            }
            request
                .source_heads
                .as_deref()
                .map(validate_source_heads)
                .transpose()?;
            if current
                .as_ref()
                .is_some_and(|record| !record.source_heads.is_empty())
                && request.source_heads.is_none()
            {
                return Err("Publication file staging requires a source frontier".into());
            }
            if !self.management_authorized(
                owner,
                &request.identity,
                &request.device_id,
                &request.certificates,
                "board",
                board_id,
                "publication.stage-file",
                request.management_capability.as_ref(),
                origin,
            )? {
                return Err("Untrusted publication controller or device".into());
            }
            None
        } else {
            if request.management_capability.is_some() {
                return Err("Public delivery writers cannot manage publication".into());
            }
            if !self.identity_device_certificate_matches(
                &request.identity,
                &request.device_id,
                &request.certificates,
            )? {
                return Err("Public delivery device is revoked or not registered".into());
            }
            let publication = current.as_ref().ok_or("Public publication unavailable")?;
            let grant = request
                .delivery_grant
                .as_ref()
                .ok_or("Missing public delivery grant")?;
            let source_heads = request
                .source_heads
                .as_deref()
                .ok_or("Missing public source heads")?;
            Some(authorize_public_delivery_writer(
                publication,
                owner,
                board_id,
                &request.identity,
                &request.device_id,
                &request.certificates,
                grant,
                source_heads,
                now_ms()?,
            )?)
        };
        if request.sha256.len() != 43
            || !request
                .sha256
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || request.byte_length > 16 * 1024 * 1024
        {
            return Err("Invalid public asset digest or size".into());
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(&request.bytes)
            .map_err(|_| "Invalid public asset bytes")?;
        if bytes.len() as u64 != request.byte_length || digest(&bytes) != request.sha256 {
            return Err("Public asset digest or size mismatch".into());
        }
        let device_public_key = verify_device_certificate_chain(
            &request.identity,
            &request.device_id,
            &request.certificates,
            "MATCH/1",
        )?;
        let device_key_id = public_key_id(&device_public_key)?;
        let (_, challenge_dir, root) = self.publication_paths(board_id)?;
        let challenge_id = request
            .challenge
            .payload
            .get("challengeId")
            .and_then(Value::as_str)
            .filter(|id| valid_id(id))
            .ok_or("Invalid publication challenge")?;
        let challenge_path = challenge_dir.join(format!("{challenge_id}.json"));
        let pending: PendingPublicChallenge = serde_json::from_slice(
            &fs::read(&challenge_path).map_err(|_| "Publication challenge expired or consumed")?,
        )
        .map_err(|_| "Publication challenge invalid")?;
        let service_id = public_key_id(&self.public_key()?)?;
        if pending.envelope != request.challenge
            || request.challenge.signer_key_id != service_id
            || !verify_signed_envelope(&request.challenge, &self.public_key()?, DOMAIN)?
            || pending.board_id != board_id
            || pending.person_id != request.identity.person_id
            || pending.device_id != request.device_id
            || pending.expires_at <= now_ms()?
        {
            return Err("Publication challenge binding, signature, or expiry invalid".into());
        }
        let challenge = &request.challenge.payload;
        let command = &request.authorization.payload;
        if !exact_keys_with_optional(
            command,
            &[
                "kind",
                "version",
                "challengeId",
                "nonce",
                "serviceId",
                "publicOrigin",
                "boardId",
                "action",
                "projectionHash",
                "expectedRevision",
                "expiresAt",
                "byteLength",
            ],
            &[
                "managementRevision",
                "deliveryGeneration",
                "deliveryGrantId",
                "sourceHeadsHash",
            ],
        ) || command["kind"] != "rusty-publication-command"
            || command["version"] != 1
            || command["challengeId"] != challenge["challengeId"]
            || command["nonce"] != challenge["nonce"]
            || command["serviceId"] != service_id
            || command["publicOrigin"] != origin
            || command["boardId"] != board_id
            || command["action"] != "stage-file"
            || command["projectionHash"] != request.sha256
            || command["expectedRevision"] != challenge["expectedRevision"]
            || command["expiresAt"] != challenge["expiresAt"]
            || command["byteLength"].as_u64() != Some(request.byte_length)
            || request.authorization.signer_key_id != device_key_id
            || !verify_signed_envelope(&request.authorization, &device_public_key, "MATCH/1")?
        {
            return Err("Public asset command signature or binding invalid".into());
        }
        match &delivery_binding {
            Some(binding)
                if pending.delivery_generation == Some(binding.generation)
                    && pending.delivery_grant_id.as_deref() == Some(&binding.grant_id)
                    && pending.source_heads_hash.as_deref()
                        == Some(binding.source_heads_hash.as_str())
                    && command.get("deliveryGeneration").and_then(Value::as_u64)
                        == Some(binding.generation)
                    && command.get("deliveryGrantId").and_then(Value::as_str)
                        == Some(binding.grant_id.as_str())
                    && command.get("sourceHeadsHash").and_then(Value::as_str)
                        == Some(binding.source_heads_hash.as_str()) => {}
            Some(_) => return Err("Public delivery binding mismatch".into()),
            None if pending.delivery_generation.is_none()
                && pending.delivery_grant_id.is_none()
                && command.get("deliveryGeneration").is_none()
                && command.get("deliveryGrantId").is_none() => {}
            None => return Err("Unexpected public delivery binding".into()),
        }
        let owner_source_heads_hash = if delivery_binding.is_none()
            && trusted_identity_matches(&request.identity, &owner.identity)
        {
            request
                .source_heads
                .as_deref()
                .map(validate_source_heads)
                .transpose()?
        } else {
            None
        };
        let expected_source_heads_hash = delivery_binding
            .as_ref()
            .map(|binding| binding.source_heads_hash.as_str())
            .or(owner_source_heads_hash.as_deref());
        if pending.source_heads_hash.as_deref() != expected_source_heads_hash
            || command.get("sourceHeadsHash").and_then(Value::as_str) != expected_source_heads_hash
        {
            return Err("Public source frontier binding mismatch".into());
        }
        let management_revision = optional_management_revision(command)?;
        if (delivery_binding.is_some() && management_revision.is_some())
            || (delivery_binding.is_none()
                && !self.management_revision_matches("board", board_id, management_revision)?)
        {
            return Err("Public asset management revision binding invalid".into());
        }
        let current_revision = current.as_ref().map(|record| record.revision).unwrap_or(0);
        if challenge["expectedRevision"].as_u64() != Some(current_revision) {
            return Err("Publication revision conflict".into());
        }
        let files = root.join("files");
        fs::create_dir_all(&files).map_err(|_| "Publication storage unavailable")?;
        File::open(&root)
            .and_then(|file| file.sync_all())
            .map_err(|_| "Publication durability failed")?;
        File::open(root.parent().ok_or("Publication storage unavailable")?)
            .and_then(|file| file.sync_all())
            .map_err(|_| "Publication durability failed")?;
        let path = files.join(format!("{}.bin", request.sha256));
        if path.exists() {
            let existing = fs::read(&path).map_err(|_| "Staged public asset unavailable")?;
            if existing != bytes {
                return Err("Staged public asset digest collision".into());
            }
            File::open(&path)
                .and_then(|file| {
                    file.set_times(fs::FileTimes::new().set_modified(SystemTime::now()))?;
                    file.sync_all()
                })
                .map_err(|_| "Staged public asset unavailable")?;
        } else {
            atomic_write(&path, &bytes)?;
        }
        fs::remove_file(&challenge_path).map_err(|_| "Publication challenge consume failed")?;
        File::open(&challenge_dir)
            .and_then(|file| file.sync_all())
            .map_err(|_| "Publication durability failed")?;
        File::open(&root)
            .and_then(|file| file.sync_all())
            .map_err(|_| "Publication durability failed")?;
        let authorization_value = serde_json::to_value(&request.authorization)
            .map_err(|_| "Publication command invalid")?;
        let authorization_hash = digest(canonicalize_json(&authorization_value)?.as_bytes());
        sign_json_envelope(
            &self.seed,
            json!({"kind":"rusty-public-asset-receipt", "version":1, "serviceId":service_id, "boardId":board_id,
            "sha256":request.sha256,"byteLength":request.byte_length,"challengeId":challenge_id,"authorizationHash":authorization_hash}),
            service_id,
            DOMAIN,
        )
    }
    fn mutate_publication(
        &self,
        board_id: &str,
        request: PublicMutationRequest,
        owner: &ResourceOwner,
        origin: &str,
    ) -> Result<SignedEnvelope<Value>, String> {
        let _guard = self.lock.lock().map_err(|_| "Storage lock unavailable")?;
        if !valid_id(board_id) || request.certificates.is_empty() {
            return Err("Untrusted publication controller or device".into());
        }
        let current = self.current_publication(board_id)?;
        let is_owner = trusted_identity_matches(&request.identity, &owner.identity);
        let delivery_binding = if is_owner {
            if request.delivery_grant.is_some() {
                return Err("Owner publication cannot use a delivery grant".into());
            }
            if !self.management_authorized(
                owner,
                &request.identity,
                &request.device_id,
                &request.certificates,
                "board",
                board_id,
                &format!("publication.{}", request.action),
                request.management_capability.as_ref(),
                origin,
            )? {
                return Err("Untrusted publication controller or device".into());
            }
            None
        } else {
            if request.action != "update"
                || request.management_capability.is_some()
                || request.delivery_policy.is_some()
            {
                return Err("Public delivery writers may only update content".into());
            }
            if !self.identity_device_certificate_matches(
                &request.identity,
                &request.device_id,
                &request.certificates,
            )? {
                return Err("Public delivery device is revoked or not registered".into());
            }
            let publication = current.as_ref().ok_or("Public publication unavailable")?;
            let grant = request
                .delivery_grant
                .as_ref()
                .ok_or("Missing public delivery grant")?;
            let source_heads = request
                .source_heads
                .as_deref()
                .ok_or("Missing public source heads")?;
            Some(authorize_public_delivery_writer(
                publication,
                owner,
                board_id,
                &request.identity,
                &request.device_id,
                &request.certificates,
                grant,
                source_heads,
                now_ms()?,
            )?)
        };
        let owner_source_heads_hash = if is_owner {
            request
                .source_heads
                .as_deref()
                .map(validate_source_heads)
                .transpose()?
        } else {
            None
        };
        if is_owner
            && request.action != "unpublish"
            && current
                .as_ref()
                .is_some_and(|record| !record.source_heads.is_empty())
            && request.source_heads.is_none()
        {
            return Err("Publication update requires a source frontier".into());
        }
        let device_public_key = verify_device_certificate_chain(
            &request.identity,
            &request.device_id,
            &request.certificates,
            "MATCH/1",
        )?;
        let device_key_id = public_key_id(&device_public_key)?;
        if device_key_id != request.device_id {
            return Err("Publication controller key mismatch".into());
        }
        if !["publish", "update", "unpublish"].contains(&request.action.as_str()) {
            return Err("Invalid publication action".into());
        }
        if request.action == "unpublish" && request.projection.is_some()
            || request.action != "unpublish" && request.projection.is_none()
        {
            return Err("Publication action and projection mismatch".into());
        }
        let projection = request.projection;
        let projection_hash = if let Some(value) = &projection {
            validate_public_projection_for_board(value, board_id)?;
            let bytes = canonicalize_json(value)?.into_bytes();
            if bytes.len() > MAX_PUBLICATION_BYTES {
                return Err("Public projection exceeds size limit".into());
            }
            digest(&bytes)
        } else {
            digest(b"null")
        };
        if delivery_binding
            .as_ref()
            .is_some_and(|binding| binding.role == WorkspaceRole::Automation)
        {
            let before = current
                .as_ref()
                .and_then(|record| record.projection.as_ref())
                .ok_or("Automation delivery requires an existing public projection")?;
            let after = projection
                .as_ref()
                .ok_or("Automation delivery cannot withdraw publication")?;
            let scope = request
                .delivery_grant
                .as_ref()
                .and_then(|grant| grant.payload.automation.as_ref())
                .ok_or("Automation delivery grant scope missing")?;
            validate_automation_publication_delta(before, after, board_id, scope)?;
        }
        let (record_path, challenge_dir, root) = self.publication_paths(board_id)?;
        fs::create_dir_all(root.join("records")).map_err(|_| "Publication storage unavailable")?;
        File::open(&root)
            .and_then(|file| file.sync_all())
            .map_err(|_| "Publication durability failed")?;
        File::open(root.parent().ok_or("Publication storage unavailable")?)
            .and_then(|file| file.sync_all())
            .map_err(|_| "Publication durability failed")?;
        let challenge_id = request
            .challenge
            .payload
            .get("challengeId")
            .and_then(Value::as_str)
            .filter(|value| valid_id(value))
            .ok_or("Invalid publication challenge")?;
        let challenge_path = challenge_dir.join(format!("{challenge_id}.json"));
        let pending: PendingPublicChallenge = serde_json::from_slice(
            &fs::read(&challenge_path).map_err(|_| "Publication challenge expired or consumed")?,
        )
        .map_err(|_| "Publication challenge invalid")?;
        let service_public_key = self.public_key()?;
        let service_id = public_key_id(&service_public_key)?;
        if pending.envelope != request.challenge
            || request.challenge.signer_key_id != service_id
            || !verify_signed_envelope(&request.challenge, &service_public_key, DOMAIN)?
            || pending.board_id != board_id
            || pending.person_id != request.identity.person_id
            || pending.device_id != request.device_id
            || pending.expires_at <= now_ms()?
        {
            return Err("Publication challenge binding, signature, or expiry invalid".into());
        }
        let command = &request.authorization.payload;
        let challenge_payload = &request.challenge.payload;
        if !exact_keys_with_optional(
            command,
            &[
                "kind",
                "version",
                "challengeId",
                "nonce",
                "serviceId",
                "publicOrigin",
                "boardId",
                "action",
                "projectionHash",
                "expectedRevision",
                "expiresAt",
            ],
            &[
                "managementRevision",
                "deliveryGeneration",
                "deliveryGrantId",
                "sourceHeadsHash",
                "deliveryPolicyHash",
            ],
        ) || command.get("kind").and_then(Value::as_str) != Some("rusty-publication-command")
            || command.get("version").and_then(Value::as_u64) != Some(1)
            || command.get("challengeId").and_then(Value::as_str) != Some(challenge_id)
            || command.get("nonce") != challenge_payload.get("nonce")
            || command.get("serviceId").and_then(Value::as_str) != Some(service_id.as_str())
            || command.get("publicOrigin").and_then(Value::as_str) != Some(origin)
            || command.get("boardId").and_then(Value::as_str) != Some(board_id)
            || command.get("action").and_then(Value::as_str) != Some(request.action.as_str())
            || command.get("projectionHash").and_then(Value::as_str)
                != Some(projection_hash.as_str())
            || command.get("expectedRevision") != challenge_payload.get("expectedRevision")
            || command.get("expiresAt") != challenge_payload.get("expiresAt")
            || request.authorization.signer_key_id != device_key_id
            || !verify_signed_envelope(&request.authorization, &device_public_key, "MATCH/1")?
        {
            return Err("Publication command signature or binding invalid".into());
        }
        match &delivery_binding {
            Some(binding)
                if pending.delivery_generation == Some(binding.generation)
                    && pending.delivery_grant_id.as_deref() == Some(&binding.grant_id)
                    && pending.source_heads_hash.as_deref()
                        == Some(binding.source_heads_hash.as_str())
                    && command.get("deliveryGeneration").and_then(Value::as_u64)
                        == Some(binding.generation)
                    && command.get("deliveryGrantId").and_then(Value::as_str)
                        == Some(binding.grant_id.as_str())
                    && command.get("sourceHeadsHash").and_then(Value::as_str)
                        == Some(binding.source_heads_hash.as_str()) => {}
            Some(_) => return Err("Public delivery binding mismatch".into()),
            None if pending.delivery_generation.is_none()
                && pending.delivery_grant_id.is_none()
                && command.get("deliveryGeneration").is_none()
                && command.get("deliveryGrantId").is_none() => {}
            None => return Err("Unexpected public delivery binding".into()),
        }
        let expected_source_heads_hash = delivery_binding
            .as_ref()
            .map(|binding| binding.source_heads_hash.as_str())
            .or(owner_source_heads_hash.as_deref());
        if pending.source_heads_hash.as_deref() != expected_source_heads_hash
            || command.get("sourceHeadsHash").and_then(Value::as_str) != expected_source_heads_hash
        {
            return Err("Public source frontier binding mismatch".into());
        }
        let delivery_policy_hash = request
            .delivery_policy
            .as_ref()
            .map(|evidence| {
                canonicalize_json(&serde_json::to_value(evidence).unwrap_or(Value::Null))
            })
            .transpose()?
            .map(|canonical| digest(canonical.as_bytes()));
        if command.get("deliveryPolicyHash").and_then(Value::as_str)
            != delivery_policy_hash.as_deref()
        {
            return Err("Public delivery policy binding mismatch".into());
        }
        let management_revision = optional_management_revision(command)?;
        if (delivery_binding.is_some() && management_revision.is_some())
            || (delivery_binding.is_none()
                && !self.management_revision_matches("board", board_id, management_revision)?)
        {
            return Err("Publication management revision binding invalid".into());
        }
        let expected_revision = challenge_payload
            .get("expectedRevision")
            .and_then(Value::as_u64)
            .ok_or("Invalid publication revision")?;
        let current_revision = current.as_ref().map(|record| record.revision).unwrap_or(0);
        if current_revision != expected_revision {
            return Err("Publication revision conflict".into());
        }
        if current
            .as_ref()
            .is_some_and(|record| record.controller_person_id != owner.identity.person_id)
        {
            return Err("Publication controller conflict".into());
        }
        if expected_revision == 0 && request.action != "publish"
            || expected_revision > 0
                && request.action == "publish"
                && !current.as_ref().is_some_and(|record| record.withdrawn)
            || current.as_ref().is_some_and(|record| record.withdrawn) && request.action == "update"
        {
            return Err("Publication action does not match current state".into());
        }
        if current
            .as_ref()
            .is_some_and(|record| record.withdrawn && record.delivery_policy.is_some())
            && request.action == "publish"
            && request.delivery_policy.is_none()
        {
            return Err("Re-enabling publication requires a fresh delivery policy".into());
        }
        let next_delivery_policy = if let Some(evidence) = &request.delivery_policy {
            let current_generation = current
                .as_ref()
                .and_then(|record| record.delivery_policy.as_ref())
                .map(|policy| policy.policy.payload.generation);
            validate_public_board_delivery_policy(
                evidence,
                owner,
                board_id,
                current_generation,
                now_ms()?,
            )?;
            if current_generation.is_none() && evidence.policy.payload.generation != 1 {
                return Err("Public delivery policy generation conflict".into());
            }
            if current
                .as_ref()
                .and_then(|record| record.delivery_policy.as_ref())
                .is_some_and(|existing| {
                    existing.policy.payload.workspace_id != evidence.policy.payload.workspace_id
                        || evidence.policy.payload.access_epoch
                            < existing.policy.payload.access_epoch
                })
            {
                return Err("Public delivery policy authority regression".into());
            }
            Some(evidence.clone())
        } else {
            current
                .as_ref()
                .and_then(|record| record.delivery_policy.clone())
        };
        if let Some(value) = &projection {
            for file in public_projection_files(value)? {
                let sha256 = file.sha256;
                let name = file.filename;
                let bytes = fs::read(
                    self.directory
                        .join("publications")
                        .join("files")
                        .join(format!("{sha256}.bin")),
                )
                .map_err(|_| format!("Public attachment {name} has not been staged"))?;
                if bytes.len() as u64 != file.byte_length || digest(&bytes) != sha256 {
                    return Err("Staged public attachment failed integrity validation".into());
                }
            }
        }
        let revision = expected_revision
            .checked_add(1)
            .ok_or("Publication revision exhausted")?;
        let withdrawn = request.action == "unpublish";
        let record = PublicPublication {
            board_id: board_id.into(),
            controller_person_id: current
                .as_ref()
                .map(|record| record.controller_person_id.clone())
                .unwrap_or_else(|| request.identity.person_id.clone()),
            revision,
            withdrawn,
            projection,
            projection_hash: projection_hash.clone(),
            delivery_policy: next_delivery_policy,
            source_heads: delivery_binding
                .as_ref()
                .map(|binding| binding.source_heads.clone())
                .or_else(|| request.source_heads.clone())
                .or_else(|| current.as_ref().map(|record| record.source_heads.clone()))
                .unwrap_or_default(),
        };
        let bytes = serde_json::to_vec(&record).map_err(|_| "Public publication invalid")?;
        self.retain_publication_owner(board_id, owner)?;
        atomic_write(&record_path, &bytes)?;
        fs::remove_file(&challenge_path).map_err(|_| "Publication challenge consume failed")?;
        File::open(&challenge_dir)
            .and_then(|file| file.sync_all())
            .map_err(|_| "Publication durability failed")?;
        let _ = cleanup_orphan_public_files(&self.directory);
        let authorization_value = serde_json::to_value(&request.authorization)
            .map_err(|_| "Publication command invalid")?;
        let authorization_hash = digest(canonicalize_json(&authorization_value)?.as_bytes());
        sign_json_envelope(
            &self.seed,
            json!({"kind":"rusty-publication-receipt", "version":1, "serviceId":service_id,
            "boardId":board_id,"controllerPersonId":request.identity.person_id,"revision":revision,"action":request.action,
            "projectionHash":projection_hash,"challengeId":challenge_id,"authorizationHash":authorization_hash,"withdrawn":withdrawn}),
            service_id,
            DOMAIN,
        )
    }
}

async fn public_challenge(
    State(state): State<HttpState>,
    Json(request): Json<PublicChallengeRequest>,
) -> Result<Json<Value>, ApiError> {
    if request.version != 1 || !valid_id(&request.board_id) {
        return Err(failure(
            StatusCode::BAD_REQUEST,
            "Invalid publication challenge request",
        ));
    }
    let owner = state
        .store
        .publication_owner(&request.board_id, &request.identity)
        .map_err(|message| failure(StatusCode::FORBIDDEN, &message))?;
    if request.delivery_grant.is_some() {
        let store = state.store.clone();
        let owner = owner.clone();
        let origin = state.origin.clone();
        let challenge = tokio::task::spawn_blocking(move || {
            store.create_public_delivery_challenge(request, &owner, &origin)
        })
        .await
        .map_err(|_| {
            failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "Publication storage unavailable",
            )
        })?
        .map_err(|message| {
            failure(
                if message.contains("capacity") {
                    StatusCode::TOO_MANY_REQUESTS
                } else if message.contains("authorized")
                    || message.contains("signature")
                    || message.contains("certificate")
                    || message.contains("device mismatch")
                {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::CONFLICT
                },
                &message,
            )
        })?;
        return Ok(Json(json!({"challenge":challenge})));
    }
    if !state
        .store
        .management_authorized(
            &owner,
            &request.identity,
            &request.device_id,
            &request.certificates,
            "board",
            &request.board_id,
            "publication.status",
            request.management_capability.as_ref(),
            &state.origin,
        )
        .map_err(|message| failure(StatusCode::SERVICE_UNAVAILABLE, &message))?
    {
        return Err(failure(
            StatusCode::FORBIDDEN,
            "Untrusted publication controller or device",
        ));
    }
    let key = verify_device_certificate_chain(
        &request.identity,
        &request.device_id,
        &request.certificates,
        "MATCH/1",
    )
    .map_err(|_| {
        failure(
            StatusCode::FORBIDDEN,
            "Untrusted publication controller certificate",
        )
    })?;
    let device_key_id = public_key_id(&key)
        .map_err(|_| failure(StatusCode::FORBIDDEN, "Invalid publication controller key"))?;
    if device_key_id != request.device_id {
        return Err(failure(
            StatusCode::FORBIDDEN,
            "Publication controller key mismatch",
        ));
    }
    let challenge = tokio::task::spawn_blocking({
        let store = state.store.clone();
        let owner = owner.clone();
        let origin = state.origin;
        move || store.create_managed_public_challenge(request, &owner, &origin, &device_key_id)
    })
    .await
    .map_err(|_| {
        failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "Publication storage unavailable",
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
    Ok(Json(json!({"challenge":challenge})))
}

async fn public_mutation(
    State(state): State<HttpState>,
    RoutePath(board_id): RoutePath<String>,
    Json(request): Json<PublicMutationRequest>,
) -> Result<Json<SignedEnvelope<Value>>, ApiError> {
    let owner = state
        .store
        .publication_owner(&board_id, &request.identity)
        .map_err(|message| failure(StatusCode::FORBIDDEN, &message))?;
    let origin = state.origin.clone();
    let receipt = tokio::task::spawn_blocking(move || {
        state
            .store
            .mutate_publication(&board_id, request, &owner, &origin)
    })
    .await
    .map_err(|_| {
        failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "Publication storage unavailable",
        )
    })?
    .map_err(|message| {
        let status = if message.contains("expired") || message.contains("consumed") {
            StatusCode::GONE
        } else if message.contains("Untrusted")
            || message.contains("signature")
            || message.contains("binding")
            || message.contains("key mismatch")
        {
            StatusCode::FORBIDDEN
        } else if message.contains("revision conflict")
            || message.contains("action does not match")
            || message.contains("controller conflict")
        {
            StatusCode::CONFLICT
        } else if message.contains("size limit") {
            StatusCode::PAYLOAD_TOO_LARGE
        } else {
            StatusCode::BAD_REQUEST
        };
        failure(status, &message)
    })?;
    Ok(Json(receipt))
}
async fn public_asset(
    State(state): State<HttpState>,
    RoutePath(board_id): RoutePath<String>,
    Json(request): Json<PublicAssetRequest>,
) -> Result<Json<SignedEnvelope<Value>>, ApiError> {
    let owner = state
        .store
        .publication_owner(&board_id, &request.identity)
        .map_err(|message| failure(StatusCode::FORBIDDEN, &message))?;
    let origin = state.origin.clone();
    let receipt = tokio::task::spawn_blocking(move || {
        state
            .store
            .stage_public_file(&board_id, request, &owner, &origin)
    })
    .await
    .map_err(|_| {
        failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "Publication storage unavailable",
        )
    })?
    .map_err(|message| {
        let status = if message.contains("expired") || message.contains("consumed") {
            StatusCode::GONE
        } else if message.contains("Untrusted")
            || message.contains("signature")
            || message.contains("binding")
            || message.contains("key mismatch")
        {
            StatusCode::FORBIDDEN
        } else if message.contains("revision conflict") {
            StatusCode::CONFLICT
        } else if message.contains("size") {
            StatusCode::PAYLOAD_TOO_LARGE
        } else {
            StatusCode::BAD_REQUEST
        };
        failure(status, &message)
    })?;
    Ok(Json(receipt))
}
fn safe_content_disposition(filename: &str) -> String {
    let fallback: String = filename
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || " ._-".contains(ch) {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let encoded: String = filename
        .as_bytes()
        .iter()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || b"!#$&+-.^_`|~".contains(byte) {
                (*byte as char).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect();
    format!(
        "attachment; filename=\"{}\"; filename*=UTF-8''{}",
        fallback.chars().take(120).collect::<String>(),
        encoded
    )
}
async fn public_file(
    State(state): State<HttpState>,
    RoutePath((board_id, revision, sha256)): RoutePath<(String, u64, String)>,
) -> axum::response::Response {
    if !valid_id(&board_id)
        || revision == 0
        || sha256.len() != 43
        || !sha256
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return public_json(
            StatusCode::BAD_REQUEST,
            json!({"message":"Invalid public file URL"}),
        );
    }
    let result = tokio::task::spawn_blocking(move || {
        state.store.publication_file(&board_id, revision, &sha256)
    })
    .await;
    let Ok(Ok((bytes, media_type, filename))) = result else {
        return public_json(
            StatusCode::NOT_FOUND,
            json!({"message":"Public file unavailable"}),
        );
    };
    let mut response = (StatusCode::OK, axum::body::Body::from(bytes)).into_response();
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        "no-store, max-age=0".parse().unwrap(),
    );
    response
        .headers_mut()
        .insert(axum::http::header::PRAGMA, "no-cache".parse().unwrap());
    response.headers_mut().insert(
        axum::http::header::X_CONTENT_TYPE_OPTIONS,
        "nosniff".parse().unwrap(),
    );
    response.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        media_type
            .parse()
            .unwrap_or_else(|_| "application/octet-stream".parse().unwrap()),
    );
    response.headers_mut().insert(
        axum::http::header::CONTENT_DISPOSITION,
        safe_content_disposition(&filename)
            .parse()
            .unwrap_or_else(|_| "attachment".parse().unwrap()),
    );
    response
}

fn public_json(status: StatusCode, value: Value) -> axum::response::Response {
    let mut response = (status, Json(value)).into_response();
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        "no-store, max-age=0".parse().unwrap(),
    );
    response
        .headers_mut()
        .insert(axum::http::header::PRAGMA, "no-cache".parse().unwrap());
    response
}
async fn public_board(
    State(state): State<HttpState>,
    RoutePath(board_id): RoutePath<String>,
) -> axum::response::Response {
    if !valid_id(&board_id) {
        return public_json(
            StatusCode::BAD_REQUEST,
            json!({"message":"Invalid board ID"}),
        );
    }
    let publication = match tokio::task::spawn_blocking({
        let store = state.store.clone();
        let id = board_id.clone();
        move || store.current_publication(&id)
    })
    .await
    {
        Ok(Ok(record)) => record,
        _ => {
            return public_json(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"message":"Public publication could not be validated"}),
            );
        }
    };
    let Some(record) = publication else {
        return public_json(
            StatusCode::NOT_FOUND,
            json!({"message":"Public board unavailable","revision":0,"withdrawn":false}),
        );
    };
    if record.withdrawn {
        return public_json(
            StatusCode::NOT_FOUND,
            json!({"message":"Public board unavailable","revision":record.revision,"withdrawn":true}),
        );
    }
    public_json(
        StatusCode::OK,
        json!({"boardId":record.board_id,"revision":record.revision,"projection":record.projection,"hash":record.projection_hash}),
    )
}
#[cfg(test)]
#[path = "publication_security_tests.rs"]
mod publication_security_tests;
