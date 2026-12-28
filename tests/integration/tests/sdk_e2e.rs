//! End-to-end integration test for `sm-sdk` (`SecretManagerClient` + `HarnessBrokerSession`)
//! against a live HTTP instance of `sm-api-wasi` backed by Podman PostgreSQL 17 (`sm_runtime` RLS).

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer, SigningKey};
use jiff::Timestamp;
use serde_json::{Value, json};
use sm_api_wasi::build_router;
use sm_api_wasi::state::{AppConfig, AppState};
use sm_authn_oidc::{JwkPublicKey, OidcConfig, OidcVerifier};
use sm_core::SmError;
use sm_crypto::DevLocalKms;
use sm_sdk::{CreateRunGrantParams, HarnessBrokerSession, SecretManagerClient, SecretRef};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;

struct PodmanPg {
    container_name: String,
    runtime_url: String,
}

impl Drop for PodmanPg {
    fn drop(&mut self) {
        let _ = Command::new("podman")
            .args(["rm", "-f", "-v", &self.container_name])
            .output();
    }
}

impl PodmanPg {
    async fn start() -> Self {
        let suffix = Uuid::now_v7().simple().to_string();
        let container_name = format!("sm-sdk-pg-{}", &suffix[..12]);
        let output = Command::new("podman")
            .args([
                "run",
                "-d",
                "--rm",
                "--name",
                &container_name,
                "--label",
                "sm.integration.test=true",
                "-e",
                "POSTGRES_DB=secret_manager",
                "-e",
                "POSTGRES_USER=postgres",
                "-e",
                "POSTGRES_PASSWORD=postgres",
                "-p",
                "127.0.0.1::5432",
                "docker.io/library/postgres:17-alpine",
            ])
            .output()
            .expect("podman available");
        assert!(output.status.success());

        let port_out = Command::new("podman")
            .args(["port", &container_name, "5432/tcp"])
            .output()
            .unwrap();
        let host_port: u16 = String::from_utf8_lossy(&port_out.stdout)
            .trim()
            .rsplit(':')
            .next()
            .and_then(|p| p.parse().ok())
            .unwrap();

        let admin_url = format!(
            "postgresql://postgres:postgres@127.0.0.1:{host_port}/secret_manager?sslmode=disable"
        );
        let runtime_url = format!(
            "postgresql://sm_runtime:sm_runtime_pass@127.0.0.1:{host_port}/secret_manager?sslmode=disable"
        );

        let cfg = wasi_pg_client::Config::from_uri(&admin_url).unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if let Ok(mut conn) = wasi_pg_client::Connection::connect(&cfg).await
                && conn.query("SELECT 1").await.is_ok()
            {
                let migrations_dir =
                    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../migrations/postgresql");
                let mut files: Vec<_> = std::fs::read_dir(&migrations_dir)
                    .unwrap()
                    .filter_map(|e| e.ok())
                    .filter(|e| e.file_name().to_string_lossy().ends_with(".sql"))
                    .collect();
                files.sort_by_key(|e| e.file_name());
                for f in files {
                    conn.batch_execute(&std::fs::read_to_string(f.path()).unwrap())
                        .await
                        .unwrap();
                }
                conn.batch_execute(
                    "CREATE ROLE sm_runtime LOGIN PASSWORD 'sm_runtime_pass' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS; \
                     GRANT USAGE ON SCHEMA public TO sm_runtime; \
                     GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO sm_runtime;",
                )
                .await
                .unwrap();
                let _ = conn.close().await;
                return Self {
                    container_name,
                    runtime_url,
                };
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        panic!("postgres did not become ready");
    }
}

fn sign_jwt(sk: &SigningKey, claims: Value) -> String {
    let header = json!({ "alg": "EdDSA", "kid": "sdk-k1", "typ": "at+jwt" });
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
    let msg = format!("{h}.{p}");
    let sig = sk.sign(msg.as_bytes());
    let s = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    format!("{msg}.{s}")
}

#[tokio::test]
async fn sdk_and_harness_broker_session_end_to_end() {
    let pg = PodmanPg::start().await;
    let sk = SigningKey::from_bytes(&[77u8; 32]);

    let mut keys = HashMap::new();
    keys.insert(
        "sdk-k1".to_string(),
        JwkPublicKey::Ed25519(sk.verifying_key()),
    );
    let oidc = OidcVerifier::with_static_keys(
        OidcConfig {
            primary_issuer: "https://oidc.sdk.test".into(),
            allowed_issuers: vec![],
            jwks_uri: "https://oidc.sdk.test/jwks".into(),
            expected_audience: "secret-manager".into(),
        },
        keys,
    );
    let kms = Arc::new(
        DevLocalKms::from_hex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
            .unwrap(),
    );
    let state = AppState {
        config: Arc::new(AppConfig {
            database_url: pg.runtime_url.clone(),
            oidc_issuer: "https://oidc.sdk.test".into(),
            oidc_jwks_uri: "https://oidc.sdk.test/jwks".into(),
            oidc_audience: "secret-manager".into(),
            oidc_allowed_issuers: vec![],
            mtls: sm_authn_oidc::MtlsConfig::default(),
            kms_provider: "dev-local".into(),
            kms_endpoint: None,
            kms_auth_token: None,
            dev_kms_key_hex: None,
            environment: "test".into(),
            max_payload_bytes: 65_536,
            cors_allowed_origins: vec![],
            ..AppConfig::default()
        }),
        db_config: Arc::new(wasi_pg_client::Config::from_uri(&pg.runtime_url).unwrap()),
        oidc,
        kms,
        quorum_kms: None,
    };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, build_router(state)).await;
    });

    let now = Timestamp::now().as_second();
    let owner_token = sign_jwt(
        &sk,
        json!({
            "iss": "https://oidc.sdk.test",
            "sub": "coordinator-owner",
            "aud": "secret-manager",
            "exp": now + 600,
            "scope": "secret-manager",
            "preferred_username": "coordinator"
        }),
    );

    let client =
        SecretManagerClient::new(format!("http://127.0.0.1:{port}"), &owner_token).unwrap();

    // 1. Provision org, project, secret, and encrypted version via sm-sdk
    let org = client
        .create_organization("harness-org", "Harness Org")
        .await
        .unwrap();
    let project = client
        .create_project(org.organization_id, "agents", "Agents", "Harness workloads")
        .await
        .unwrap();
    let envs = client
        .list_environments(org.organization_id, project.project_id)
        .await
        .unwrap();
    let secret = client
        .create_secret(
            org.organization_id,
            project.project_id,
            envs[0].environment_id,
            "OPENAI_API_KEY",
            "Upstream API credential",
            "api-token",
            BTreeMap::new(),
        )
        .await
        .unwrap();

    let canary = "sk-CANARY-SDK-TEST-000111222";
    let v1 = client
        .add_version(org.organization_id, secret.secret_id, canary.as_bytes())
        .await
        .unwrap();

    // 2. Trusted control-plane raw access works and redacts Debug output
    let raw = client
        .access_raw_payload(SecretRef {
            organization_id: org.organization_id,
            secret_id: secret.secret_id,
            version_id: Some(v1.version_id),
        })
        .await
        .unwrap();
    assert_eq!(raw.expose_utf8().unwrap(), canary);
    assert!(!format!("{raw:?}").contains(canary));

    // 3. HarnessBrokerSession: open bounded RunGrant, execute with delegated token, then revoke
    let mut bindings = BTreeMap::new();
    bindings.insert("llm-provider".to_string(), secret.secret_id);

    let session = HarnessBrokerSession::start(
        client.clone(),
        org.organization_id,
        &CreateRunGrantParams {
            run_id: None,
            parent_run_id: None,
            actor_id: "harness-worker-1".into(),
            approved_tools: vec!["provider.invoke".into()],
            allowed_bindings: bindings,
            max_uses: 3,
            ttl_seconds: 300,
        },
    )
    .await
    .unwrap();

    let delegated_token = sign_jwt(
        &sk,
        json!({
            "iss": "https://oidc.sdk.test",
            "sub": "coordinator-owner",
            "aud": "secret-manager",
            "exp": now + 300,
            "scope": "credential.use",
            "act": { "sub": "harness-worker-1" },
            "run_id": session.run_id().to_string(),
            "org_id": org.organization_id.to_string()
        }),
    );

    let outcome = session
        .use_binding(
            &delegated_token,
            "llm-provider",
            "provider.invoke",
            "complete",
            None,
            None,
            json!({ "model": "safe-model" }),
        )
        .await
        .unwrap();
    assert_eq!(outcome.disclosed_secret_bytes, 0);
    assert_eq!(outcome.remaining_uses, 2);
    assert!(outcome.credential_verified);

    // Delegated agent client attempting raw access MUST fail with Forbidden
    let agent_client = client.with_bearer_token(&delegated_token);
    let raw_err = agent_client
        .access_raw_payload(SecretRef {
            organization_id: org.organization_id,
            secret_id: secret.secret_id,
            version_id: Some(v1.version_id),
        })
        .await
        .expect_err("delegated agent must never access raw payload");
    assert!(matches!(raw_err, SmError::Forbidden(_)));

    // Revoke session -> subsequent broker use MUST fail with Forbidden
    let revoked_handle = session.handle("llm-provider", "provider.invoke", None);
    session.revoke().await.unwrap();
    let post_revoke = agent_client
        .execute_credential_use(&revoked_handle, "complete", None, json!({}))
        .await
        .expect_err("revoked run grant must reject further uses");
    assert!(matches!(post_revoke, SmError::Forbidden(_)));

    server.abort();
}
