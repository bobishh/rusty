use super::*;
use crate::identity_authority::{
    ResourcePrincipalGrant, ResourcePrincipalRevocationAuthorization,
    test_authority_update_request, test_authority_view_with_devices,
    test_signed_identity_request_proof,
};
use meta_mesh_core::{
    ScopeAuthority, ScopeAuthoritySnapshot, ScopeGenesisPayloadInput, create_scope_genesis_payload,
    sign_scope_record,
};

fn identity(seed: &[u8; 32]) -> PublicIdentity {
    let public_key = public_key_from_seed(seed).unwrap();
    PublicIdentity {
        person_id: public_key_id(&public_key).unwrap(),
        public_key,
        display_name: String::new(),
    }
}

fn signed<T: Serialize, E: serde::de::DeserializeOwned>(
    payload: T,
    seed: &[u8; 32],
    signer_id: &str,
) -> SignedEnvelope<E> {
    let signed = sign_json_envelope(
        seed,
        serde_json::to_value(payload).unwrap(),
        signer_id,
        SIGNATURE_DOMAIN,
    )
    .unwrap();
    serde_json::from_value(serde_json::to_value(signed).unwrap()).unwrap()
}

#[tokio::test]
async fn standing_service_lease_requires_device_proof_and_stops_after_revocation() {
    assert_scoped_automation_access(false, false).await;
}

#[tokio::test]
async fn workspace_membership_keeps_storage_access_scoped_and_revocable() {
    assert_scoped_automation_access(true, false).await;
}

#[tokio::test]
async fn equivalent_membership_replaces_standing_automation_access_at_the_same_epoch() {
    assert_scoped_automation_access(true, true).await;
}

async fn assert_scoped_automation_access(portable: bool, migrate: bool) {
    let directory =
        std::env::temp_dir().join(format!("rusty-automation-access-{}", rand::random::<u64>()));
    let store = BlindStore::open(directory.clone()).unwrap();
    super::tests::approve_fixture(&store);
    let scope = "opaque-scope";
    let workspace = "workspace";
    let grant_id = "automation-approval";
    let origin = "https://rusty.example";
    let owner = identity(&[31; 32]);
    let worker = identity(&[41; 32]);
    let owner_device = identity(&[32; 32]).person_id;
    let owner_view = test_authority_view_with_devices(&owner, &[31; 32], &[(32, true)]);
    let worker_view = test_authority_view_with_devices(&worker, &[41; 32], &[(42, true)]);
    let issuer = public_key_id(&store.public_key().unwrap()).unwrap();

    for (view, device_seed) in [(&owner_view, &[32; 32]), (&worker_view, &[42; 32])] {
        store
            .update_identity_authority(
                test_authority_update_request(
                    view.clone(),
                    device_seed,
                    &issuer,
                    origin,
                    now_ms().unwrap(),
                ),
                origin,
            )
            .unwrap();
    }

    let snapshot = ScopeAuthoritySnapshot {
        genesis: sign_scope_record(
            &[32; 32],
            create_scope_genesis_payload(ScopeGenesisPayloadInput {
                scope_id: workspace.into(),
                creator: ScopeAuthority {
                    person_id: owner.person_id.clone(),
                    public_key: owner.public_key.clone(),
                    certificates: owner_view.certificates.clone(),
                },
            })
            .unwrap(),
            owner_device.clone(),
        )
        .unwrap(),
        grants: Vec::new(),
        grant_issuers: Vec::new(),
        revocations: Vec::new(),
        control_transfers: Vec::new(),
        succession_transfers: Vec::new(),
    };
    let policy_path = store.scope_dir(scope).unwrap().join("policy.json");
    let mut policy: Value = serde_json::from_slice(&fs::read(&policy_path).unwrap()).unwrap();
    policy["ownerPersonId"] = json!(owner.person_id);
    policy["scopePurpose"] = json!("workspace");
    atomic_write(&policy_path, &serde_json::to_vec(&policy).unwrap()).unwrap();
    atomic_write(
        &store.scope_authority_path(scope).unwrap(),
        &serde_json::to_vec(&StoredScopeAuthority {
            snapshot: snapshot.clone(),
            recent_updates: Vec::new(),
        })
        .unwrap(),
    )
    .unwrap();

    let request = |grant_id: &str, portable: bool, board_id: &str| {
        let mut workspace_grant_payload = json!({
            "kind": "workspace-grant", "version": 1, "grantId": grant_id,
            "workspaceId": workspace, "personId": worker.person_id, "role": "automation", "accessEpoch": 1,
            "automation": {
                "version": 2, "boardId": board_id, "fieldIds": ["source"],
                "columns": { "lead": "lead", "interview": "interview", "rejected": "rejected" },
                "service": { "version": 1, "definitionId": "job-intake", "issuerKeyId": issuer },
            },
        });
        if portable {
            workspace_grant_payload["automation"]
                .as_object_mut()
                .unwrap()
                .remove("service");
            workspace_grant_payload["automation"]["membership"] =
                json!({ "version": 1, "definitionId": "job-intake" });
        }
        let workspace_grant: WorkspaceGrant =
            signed(workspace_grant_payload, &[32; 32], &owner_device);
        let grant: SignedEnvelope<ResourcePrincipalGrant> = signed(
            ResourcePrincipalGrant {
                kind: "rusty-resource-principal-grant".into(),
                version: 1,
                service_id: issuer.clone(),
                origin: origin.into(),
                workspace_id: workspace.into(),
                resource_kind: "scope".into(),
                resource_id: scope.into(),
                scope_id: scope.into(),
                owner_person_id: owner.person_id.clone(),
                subject_person_id: worker.person_id.clone(),
                subject_public_key: worker.public_key.clone(),
                grant_id: grant_id.into(),
                policy_epoch: 1,
                read_token_hash: digest(b""),
                write_token_hash: None,
                actions: vec!["read".into(), "write".into()],
                workspace_grant,
                scope_authority: snapshot.clone(),
            },
            &[32; 32],
            &owner_device,
        );
        ResourcePrincipalGrantRequest { version: 1, grant }
    };
    let previous_request = || request("previous-automation-approval", false, "board");
    if migrate {
        let previous = previous_request();
        store
            .register_resource_principal_grant(
                scope,
                &previous.grant.payload.grant_id,
                previous.clone(),
                origin,
            )
            .unwrap();
        let other_board = request(grant_id, true, "another-board");
        assert!(
            store
                .register_resource_principal_grant(scope, grant_id, other_board, origin)
                .is_err()
        );
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = router(store.clone(), origin.into(), Vec::new()).unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let http = reqwest::Client::new();
    let owner_read = store
        .identity_authority_gate(&owner.person_id)
        .unwrap()
        .read_owned()
        .await;
    let registration = http
        .put(format!(
            "http://{address}/v2/scopes/{scope}/principals/{grant_id}"
        ))
        .json(&request(grant_id, portable, "board"))
        .send();
    tokio::pin!(registration);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(200), &mut registration)
            .await
            .is_err(),
        "registration must wait for the owner's in-flight read"
    );
    drop(owner_read);
    let registered = registration.await.unwrap();
    assert_eq!(
        registered.status(),
        StatusCode::NO_CONTENT,
        "{}",
        registered.text().await.unwrap_or_default()
    );
    if migrate {
        store
            .register_resource_principal_grant(
                scope,
                grant_id,
                request(grant_id, true, "board"),
                origin,
            )
            .unwrap();
        let previous = previous_request();
        assert!(
            store
                .register_resource_principal_grant(
                    scope,
                    &previous.grant.payload.grant_id,
                    previous.clone(),
                    origin
                )
                .is_err()
        );
    }
    let proof = |method: &str, action: &str, path: &str, token: &str, body: &[u8]| {
        let signed = test_signed_identity_request_proof(
            &worker_view,
            &[42; 32],
            origin,
            &issuer,
            scope,
            token,
            method,
            path,
            body,
            action,
            1,
            Some(grant_id.into()),
            now_ms().unwrap(),
        );
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&signed).unwrap())
    };
    let lease_path = "/v2/scopes/opaque-scope/credentials";
    let issue = || {
        http.post(format!("http://{address}{lease_path}")).header(
            "x-rusty-identity-proof",
            proof("POST", "issue", lease_path, "", b""),
        )
    };
    let inventory_path = "/v2/scopes/opaque-scope/objects";
    let inventory = || http.get(format!("http://{address}{inventory_path}"));

    assert_eq!(
        http.post(format!("http://{address}{lease_path}"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::PRECONDITION_REQUIRED
    );
    let issued = issue().send().await.unwrap();
    assert_eq!(
        issued.status(),
        StatusCode::OK,
        "{}",
        issued.text().await.unwrap_or_default()
    );
    let issued: Value = issued.json().await.unwrap();
    let token = issued["credential"].as_str().unwrap();
    assert!(store.authorize(scope, token, false).is_err());
    let read = || {
        inventory().bearer_auth(token).header(
            "x-rusty-identity-proof",
            proof("GET", "read", inventory_path, token, b""),
        )
    };
    assert_eq!(
        inventory()
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::PRECONDITION_REQUIRED
    );
    assert_eq!(read().send().await.unwrap().status(), StatusCode::OK);

    let operation = json!({ "kind": "workspace-changes", "signature": "A".repeat(86) });
    let operation_body = serde_json::to_vec(&json!({ "operation": operation })).unwrap();
    let attest = || {
        http.post(format!("http://{address}{lease_path}"))
            .header(
                "x-rusty-identity-proof",
                proof("POST", "issue", lease_path, "", &operation_body),
            )
            .body(operation_body.clone())
    };
    let attested_reply = attest().send().await.unwrap();
    if portable {
        assert!(!attested_reply.status().is_success());
    } else {
        assert_eq!(attested_reply.status(), StatusCode::OK);
        let attested = attested_reply.json::<Value>().await.unwrap();
        let attested_token = attested["credential"].as_str().unwrap();
        let operation_credential = parse_service_credential(attested_token).unwrap();
        assert_eq!(json!(operation_credential.payload.operation), operation);
        let ordinary_use = inventory().bearer_auth(attested_token).header(
            "x-rusty-identity-proof",
            proof("GET", "read", inventory_path, attested_token, b""),
        );
        assert_eq!(
            ordinary_use.send().await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
    }

    let mut revoke = ResourcePrincipalRevocationRequest {
        version: 1,
        authorization: signed(
            ResourcePrincipalRevocationAuthorization {
                kind: "rusty-resource-principal-revocation".into(),
                version: 1,
                service_id: issuer.clone(),
                origin: origin.into(),
                storage_scope_id: scope.into(),
                workspace_id: workspace.into(),
                grant_id: grant_id.into(),
                subject_person_id: worker.person_id.clone(),
                policy_epoch: 1,
                request_hash: String::new(),
            },
            &[32; 32],
            &owner_device,
        ),
    };
    revoke.authorization.payload.request_hash = revoke.request_hash().unwrap();
    revoke.authorization = signed(&revoke.authorization.payload, &[32; 32], &owner_device);
    let send_revocation = || {
        http.put(format!(
            "http://{address}/v2/scopes/{scope}/principals/{grant_id}/revocation"
        ))
        .json(&revoke)
    };
    let scope_use = store.resource_scope_gate(scope).unwrap().read_owned().await;
    assert_eq!(
        send_revocation().send().await.unwrap().status(),
        StatusCode::CONFLICT
    );
    drop(scope_use);
    let revoked_reply = send_revocation().send().await.unwrap();
    assert_eq!(revoked_reply.status(), StatusCode::OK);
    let receipt: SignedEnvelope<Value> =
        serde_json::from_value(revoked_reply.json::<Value>().await.unwrap()["receipt"].clone())
            .unwrap();

    assert_eq!(
        attest().send().await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    let revoked = issue().send().await.unwrap();
    assert_eq!(revoked.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        revoked.json::<Value>().await.unwrap()["revocation"],
        json!(receipt)
    );
    assert_eq!(read().send().await.unwrap().status(), StatusCode::FORBIDDEN);
    server.abort();
    let _ = server.await;
    drop(store);
    let restarted = BlindStore::open(directory.clone()).unwrap();
    assert_eq!(
        restarted
            .revoke_resource_principal(scope, grant_id, revoke, origin)
            .unwrap(),
        receipt
    );
    if migrate {
        let previous = previous_request();
        assert!(
            restarted
                .register_resource_principal_grant(
                    scope,
                    &previous.grant.payload.grant_id,
                    previous.clone(),
                    origin
                )
                .is_err()
        );
    }
    drop(restarted);
    fs::remove_dir_all(directory).unwrap();
}
