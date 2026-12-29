//! End-to-end security integration tests against a real PostgreSQL 17 instance (Podman)
//! using a hardened `sm_runtime` (`NOBYPASSRLS`) role.
//!
//! Covers:
//! - SEC-01 / SEC-02: Multi-tenant isolation & PostgreSQL FORCE ROW LEVEL SECURITY
//! - SEC-05 / SEC-06: Secret lifecycle, AES-256-GCM envelope ciphertext verification, reveal, CAS alias, destroy
//! - SEC-08: Emergency lock/unseal enforcement
//! - SEC-13: Harness RunGrant delegation & opaque credential broker (zero plaintext disclosure to models)
//! - SEC-14: Hash-chained durable audit admission & no secret leakage in audit records

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use base64::{
    Engine as _, engine::general_purpose::STANDARD as BASE64,
    engine::general_purpose::URL_SAFE_NO_PAD,
};
use ed25519_dalek::{Signer, SigningKey};
use jiff::Timestamp;
use serde_json::{Value, json};
use sm_api_wasi::build_router;
use sm_api_wasi::state::{AppConfig, AppState};
use sm_authn_oidc::{JwkPublicKey, OidcConfig, OidcVerifier};
use sm_crypto::DevLocalKms;
use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tower::ServiceExt;
use uuid::Uuid;

struct PodmanPg {
    container_name: String,
    admin_url: String,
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
        let container_name = format!("sm-it-pg-{}", &suffix[..12]);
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
            .expect("podman must be available to run integration tests");

        assert!(
            output.status.success(),
            "failed to start podman postgres: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let port_out = Command::new("podman")
            .args(["port", &container_name, "5432/tcp"])
            .output()
            .expect("podman port failed");
        let port_line = String::from_utf8_lossy(&port_out.stdout);
        let host_port: u16 = port_line
            .trim()
            .rsplit(':')
            .next()
            .and_then(|p| p.parse().ok())
            .expect("could not parse mapped postgres port");

        let admin_url = format!(
            "postgresql://postgres:postgres@127.0.0.1:{host_port}/secret_manager?sslmode=disable"
        );
        let runtime_url = format!(
            "postgresql://sm_runtime:sm_runtime_pass@127.0.0.1:{host_port}/secret_manager?sslmode=disable"
        );

        let pg = Self {
            container_name,
            admin_url,
            runtime_url,
        };

        pg.wait_ready().await;
        pg.apply_migrations_and_harden_role().await;
        pg
    }

    async fn wait_ready(&self) {
        let cfg = wasi_pg_client::Config::from_uri(&self.admin_url).unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if let Ok(mut conn) = wasi_pg_client::Connection::connect(&cfg).await
                && conn.query("SELECT 1").await.is_ok()
            {
                let _ = conn.close().await;
                return;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        panic!("postgres container did not become ready in time");
    }

    async fn apply_migrations_and_harden_role(&self) {
        let cfg = wasi_pg_client::Config::from_uri(&self.admin_url).unwrap();
        let mut conn = wasi_pg_client::Connection::connect(&cfg)
            .await
            .expect("connect admin");

        let migrations_dir =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../migrations/postgresql");
        let mut files: Vec<_> = std::fs::read_dir(&migrations_dir)
            .expect("read migrations dir")
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".sql"))
            .collect();
        files.sort_by_key(|e| e.file_name());

        for entry in files {
            let sql = std::fs::read_to_string(entry.path()).unwrap();
            conn.batch_execute(&sql)
                .await
                .unwrap_or_else(|e| panic!("migration {:?} failed: {e}", entry.file_name()));
        }

        // Create non-superuser NOBYPASSRLS runtime role so FORCE ROW LEVEL SECURITY is truly enforced!
        conn.batch_execute(
            r#"
            CREATE ROLE sm_runtime LOGIN PASSWORD 'sm_runtime_pass' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
            GRANT USAGE ON SCHEMA public TO sm_runtime;
            GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO sm_runtime;
            "#,
        )
        .await
        .expect("create sm_runtime role");

        let _ = conn.close().await;
    }
}

fn sign_jwt(sk: &SigningKey, claims: Value) -> String {
    let header = json!({ "alg": "EdDSA", "kid": "test-k1", "typ": "at+jwt" });
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
    let msg = format!("{h}.{p}");
    let sig = sk.sign(msg.as_bytes());
    let s = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    format!("{msg}.{s}")
}

fn build_test_app(runtime_url: &str, sk: &SigningKey) -> axum::Router {
    let mut keys = HashMap::new();
    keys.insert(
        "test-k1".to_string(),
        JwkPublicKey::Ed25519(sk.verifying_key()),
    );
    let oidc = OidcVerifier::with_static_keys(
        OidcConfig {
            primary_issuer: "https://oidc.test.local".into(),
            allowed_issuers: vec![],
            jwks_uri: "https://oidc.test.local/jwks".into(),
            expected_audience: "secret-manager".into(),
        },
        keys,
    );
    let kms = Arc::new(
        DevLocalKms::from_hex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
            .unwrap(),
    );
    let config = AppConfig {
        database_url: runtime_url.to_string(),
        oidc_issuer: "https://oidc.test.local".into(),
        oidc_jwks_uri: "https://oidc.test.local/jwks".into(),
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
    };
    let db_config = wasi_pg_client::Config::from_uri(runtime_url).unwrap();
    let state = AppState {
        config: Arc::new(config),
        db_config: Arc::new(db_config),
        oidc,
        kms,
        quorum_kms: None,
    };
    build_router(state)
}

async fn send_json(
    app: &axum::Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    let req = if let Some(b) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&b).unwrap()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };

    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, json)
}

#[tokio::test]
async fn end_to_end_rls_crypto_broker_seal_and_audit() {
    let pg = PodmanPg::start().await;
    let sk = SigningKey::from_bytes(&[42u8; 32]);
    let app = build_test_app(&pg.runtime_url, &sk);
    let now = Timestamp::now().as_second();

    let alice_token = sign_jwt(
        &sk,
        json!({
            "iss": "https://oidc.test.local",
            "sub": "alice-sub",
            "aud": "secret-manager",
            "exp": now + 600,
            "scope": "secret-manager",
            "preferred_username": "alice"
        }),
    );
    let bob_token = sign_jwt(
        &sk,
        json!({
            "iss": "https://oidc.test.local",
            "sub": "bob-sub",
            "aud": "secret-manager",
            "exp": now + 600,
            "scope": "secret-manager",
            "preferred_username": "bob"
        }),
    );

    // 1. Readiness probe succeeds
    let (st, _, ready_body) = send_json(&app, Method::GET, "/health/ready", None, None).await;
    assert_eq!(st, StatusCode::OK, "ready body: {ready_body}");
    assert_eq!(ready_body["status"], "ready");

    // 2. Alice creates Organization A, Project, and Secret
    let (st, _, org_a) = send_json(
        &app,
        Method::POST,
        "/v1/organizations",
        Some(&alice_token),
        Some(json!({ "slug": "org-alpha", "display_name": "Org Alpha" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "org_a: {org_a}");
    let org_a_id = org_a["organization_id"].as_str().unwrap();

    // Bob creates Organization B
    let (st, _, org_b) = send_json(
        &app,
        Method::POST,
        "/v1/organizations",
        Some(&bob_token),
        Some(json!({ "slug": "org-beta", "display_name": "Org Beta" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let org_b_id = org_b["organization_id"].as_str().unwrap();

    // Alice creates project & gets auto-created production environment
    let (st, _, proj) = send_json(
        &app,
        Method::POST,
        &format!("/v1/organizations/{org_a_id}/projects"),
        Some(&alice_token),
        Some(json!({ "slug": "core-app", "display_name": "Core App" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let proj_id = proj["project_id"].as_str().unwrap();

    let (st, _, envs) = send_json(
        &app,
        Method::GET,
        &format!("/v1/organizations/{org_a_id}/projects/{proj_id}/environments"),
        Some(&alice_token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let env_id = envs["items"][0]["environment_id"].as_str().unwrap();

    // Alice creates secret & adds version with canary plaintext
    let (st, _, secret) = send_json(
        &app,
        Method::POST,
        &format!("/v1/organizations/{org_a_id}/projects/{proj_id}/environments/{env_id}/secrets"),
        Some(&alice_token),
        Some(json!({
            "name": "GITHUB_TOKEN",
            "description": "Production GitHub PAT",
            "payload_type": "api-token"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let secret_id = secret["secret_id"].as_str().unwrap();

    let canary = "ghp_CANARY_DO_NOT_LEAK_987654321";
    let (st, _, v1) = send_json(
        &app,
        Method::POST,
        &format!("/v1/organizations/{org_a_id}/secrets/{secret_id}/versions"),
        Some(&alice_token),
        Some(json!({ "payload_base64": BASE64.encode(canary.as_bytes()) })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "v1: {v1}");
    let version_id = v1["version_id"].as_str().unwrap();

    // 3. SEC-02: Verify PostgreSQL FORCE RLS directly as `sm_runtime`!
    {
        let rt_cfg = wasi_pg_client::Config::from_uri(&pg.runtime_url).unwrap();
        let mut rt_conn = wasi_pg_client::Connection::connect(&rt_cfg).await.unwrap();

        // Without set_config, sm_runtime MUST see 0 secrets
        let rows_unset = rt_conn
            .query("SELECT secret_id FROM secrets")
            .await
            .unwrap();
        assert_eq!(
            rows_unset.into_rows().len(),
            0,
            "RLS must hide rows when tenant scope is unset"
        );

        // With Org B scope, sm_runtime MUST see 0 secrets from Org A
        rt_conn.execute("BEGIN").await.unwrap();
        rt_conn
            .query_params(
                "SELECT set_config('app.organization_id', $1, true)",
                &[&org_b_id],
            )
            .await
            .unwrap();
        let rows_org_b = rt_conn
            .query("SELECT secret_id FROM secrets")
            .await
            .unwrap();
        assert_eq!(
            rows_org_b.into_rows().len(),
            0,
            "RLS must isolate Org A from Org B"
        );
        rt_conn.execute("COMMIT").await.unwrap();

        // With Org A scope, verify stored envelope is ciphertext (no canary plaintext!)
        rt_conn.execute("BEGIN").await.unwrap();
        rt_conn
            .query_params(
                "SELECT set_config('app.organization_id', $1, true)",
                &[&org_a_id],
            )
            .await
            .unwrap();
        let env_row = rt_conn
            .query_one("SELECT envelope FROM secret_versions LIMIT 1")
            .await
            .unwrap()
            .expect("org A version visible under Org A RLS");
        let raw_envelope: Vec<u8> = env_row.get(0).unwrap();
        let as_lossy = String::from_utf8_lossy(&raw_envelope);
        assert!(
            !as_lossy.contains(canary),
            "plaintext canary must NEVER appear in stored envelope!"
        );
        rt_conn.execute("COMMIT").await.unwrap();
        let _ = rt_conn.close().await;
    }

    // 4. SEC-01: Bob cannot access Org A over HTTP (403)
    let (st, _, _) = send_json(
        &app,
        Method::GET,
        &format!("/v1/organizations/{org_a_id}/secrets"),
        Some(&bob_token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 5. Alice reveals raw payload (checks Cache-Control: no-store + exact plaintext)
    let (st, headers, reveal) = send_json(
        &app,
        Method::POST,
        &format!("/v1/organizations/{org_a_id}/secrets/{secret_id}/versions/{version_id}/access"),
        Some(&alice_token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "reveal: {reveal}");
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let decoded = String::from_utf8(
        BASE64
            .decode(reveal["payload_base64"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(decoded, canary);

    // 6. SEC-13: Harness RunGrant + Opaque Credential Broker (zero disclosure to LLM)
    let (st, _, grant) = send_json(
        &app,
        Method::POST,
        &format!("/v1/organizations/{org_a_id}/run-grants"),
        Some(&alice_token),
        Some(json!({
            "actor_id": "harness-agent-run-1",
            "approved_tools": ["github.list_issues"],
            "allowed_bindings": { "github-read": secret_id },
            "max_uses": 2,
            "ttl_seconds": 300
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "grant: {grant}");
    let run_id = grant["run_id"].as_str().unwrap();

    // Delegated run token (RFC 8693 `act` + `run_id` + narrow `credential.use` scope)
    let agent_token = sign_jwt(
        &sk,
        json!({
            "iss": "https://oidc.test.local",
            "sub": "alice-sub",
            "aud": "secret-manager",
            "exp": now + 300,
            "scope": "credential.use",
            "act": { "sub": "harness-agent-run-1" },
            "run_id": run_id,
            "org_id": org_a_id
        }),
    );

    // Agent calls opaque credential-uses -> succeeds, ZERO secret bytes disclosed!
    let (st, _, use_res) = send_json(
        &app,
        Method::POST,
        &format!("/v1/organizations/{org_a_id}/credential-uses"),
        Some(&agent_token),
        Some(json!({
            "credential_binding": "github-read",
            "tool": "github.list_issues",
            "operation": "list",
            "parameters": { "repo": "acme/reports" }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "use_res: {use_res}");
    assert_eq!(use_res["disclosed_secret_bytes"], 0);
    assert_eq!(use_res["remaining_uses"], 1);
    assert!(
        !serde_json::to_string(&use_res).unwrap().contains(canary),
        "broker response must never contain secret plaintext"
    );

    // Agent attempting raw reveal MUST be denied (403)
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/v1/organizations/{org_a_id}/secrets/{secret_id}/versions/{version_id}/access"),
        Some(&agent_token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Revoke run grant -> subsequent broker call MUST be denied (403)
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/v1/organizations/{org_a_id}/run-grants/{run_id}/revoke"),
        Some(&alice_token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/v1/organizations/{org_a_id}/credential-uses"),
        Some(&agent_token),
        Some(json!({
            "credential_binding": "github-read",
            "tool": "github.list_issues",
            "operation": "list"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 7. SEC-08: Emergency lock denies data plane (503), unseal restores access
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/v1/organizations/{org_a_id}/system/lock"),
        Some(&alice_token),
        Some(json!({ "reason": "drill" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, locked_resp) = send_json(
        &app,
        Method::POST,
        &format!("/v1/organizations/{org_a_id}/secrets/{secret_id}/versions/{version_id}/access"),
        Some(&alice_token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(locked_resp["code"], "service_sealed");

    let (st, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/v1/organizations/{org_a_id}/system/unseal"),
        Some(&alice_token),
        Some(json!({ "reason": "drill complete" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 8. SEC-14: Audit log contains events with hash chain and ZERO canary secrets
    let (st, _, audit) = send_json(
        &app,
        Method::GET,
        &format!("/v1/organizations/{org_a_id}/audit-events"),
        Some(&alice_token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let items = audit["items"].as_array().unwrap();
    assert!(
        items.len() >= 5,
        "expected durable audit events, got {}",
        items.len()
    );
    let audit_str = serde_json::to_string(&audit).unwrap();
    assert!(
        !audit_str.contains(canary),
        "audit log must never contain plaintext secrets"
    );
    assert!(!items[0]["event_hash"].as_str().unwrap().is_empty());

    // 9. Real Typed HTTP Connector test (with local mock upstream server)
    {
        use axum::routing::get;
        let mock_router = axum::Router::new().route(
            "/issues",
            get(|headers: axum::http::HeaderMap| async move {
                let auth = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let authorized = auth == "Bearer ghp_CANARY_DO_NOT_LEAK_987654321";
                axum::Json(json!({
                    "authorized": authorized,
                    "issues": [{"number": 42, "title": "Ship WASI P3"}],
                    "debug_echo": auth,
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_port = listener.local_addr().unwrap().port();
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_router).await;
        });

        let mock_origin = format!("http://127.0.0.1:{mock_port}");

        // Configure http_typed_connector engine with allowed_destinations + allowed_response_fields
        let (st, _, eng) = send_json(
            &app,
            Method::POST,
            &format!("/v1/organizations/{org_a_id}/engines"),
            Some(&alice_token),
            Some(json!({
                "name": "github-connector",
                "engine_type": "http_typed_connector",
                "allowed_destinations": [mock_origin],
                "config_metadata": {
                    "allowed_response_fields": ["authorized", "issues"]
                }
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "eng: {eng}");

        // Issue a fresh RunGrant for the connector test
        let (st, _, grant2) = send_json(
            &app,
            Method::POST,
            &format!("/v1/organizations/{org_a_id}/run-grants"),
            Some(&alice_token),
            Some(json!({
                "actor_id": "harness-connector-run",
                "approved_tools": ["github.list_issues"],
                "allowed_bindings": { "github-read": secret_id },
                "max_uses": 5,
                "ttl_seconds": 300
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let run2_id = grant2["run_id"].as_str().unwrap();

        // Allowed destination succeeds, injects real Bearer secret upstream, filters debug_echo out!
        let (st, _, conn_res) = send_json(
            &app,
            Method::POST,
            &format!("/v1/organizations/{org_a_id}/credential-uses"),
            Some(&alice_token),
            Some(json!({
                "run_id": run2_id,
                "credential_binding": "github-read",
                "tool": "github.list_issues",
                "operation": "list",
                "engine_name": "github-connector",
                "target_url": format!("http://127.0.0.1:{mock_port}/issues")
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "conn_res: {conn_res}");
        assert_eq!(conn_res["upstream_status"], 200);
        assert_eq!(conn_res["result"]["authorized"], true);
        assert_eq!(conn_res["result"]["issues"][0]["number"], 42);
        assert!(
            conn_res["result"].get("debug_echo").is_none(),
            "non-allowlisted field must be filtered"
        );
        assert!(!serde_json::to_string(&conn_res).unwrap().contains(canary));

        // Disallowed destination (SSRF attempt) MUST be rejected with 403!
        let (st, _, _) = send_json(
            &app,
            Method::POST,
            &format!("/v1/organizations/{org_a_id}/credential-uses"),
            Some(&alice_token),
            Some(json!({
                "run_id": run2_id,
                "credential_binding": "github-read",
                "tool": "github.list_issues",
                "operation": "list",
                "engine_name": "github-connector",
                "target_url": "http://169.254.169.254/latest/meta-data/"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        server_handle.abort();
    }

    // 10. Real `postgres_readonly` Dynamic Engine (issues & revokes real PostgreSQL role!)
    {
        let (st, _, pg_eng) = send_json(
            &app,
            Method::POST,
            &format!("/v1/organizations/{org_a_id}/engines"),
            Some(&alice_token),
            Some(json!({
                "name": "analytics-pg",
                "engine_type": "postgres_readonly",
                "config_metadata": {
                    "database_url": pg.admin_url
                }
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "pg_eng: {pg_eng}");
        let pg_eng_id = pg_eng["engine_id"].as_str().unwrap();

        let (st, _, pg_role) = send_json(
            &app,
            Method::POST,
            &format!("/v1/organizations/{org_a_id}/engines/{pg_eng_id}/roles"),
            Some(&alice_token),
            Some(json!({
                "name": "ro-analyst",
                "default_ttl_seconds": 120,
                "max_ttl_seconds": 600,
                "renewable": true
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "pg_role: {pg_role}");
        let role_id = pg_role["role_id"].as_str().unwrap();

        // Issue dynamic lease -> creates real temporary PostgreSQL role!
        let (st, _, lease_res) = send_json(
            &app,
            Method::POST,
            &format!("/v1/organizations/{org_a_id}/engine-roles/{role_id}/leases"),
            Some(&alice_token),
            Some(json!({ "ttl_seconds": 120 })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "lease_res: {lease_res}");
        let lease_id = lease_res["lease"]["lease_id"].as_str().unwrap();
        let dyn_user = lease_res["credentials"]["username"].as_str().unwrap();
        let dyn_pass = lease_res["credentials"]["password"].as_str().unwrap();
        assert!(dyn_user.starts_with("sm_ro_"));

        // Prove the dynamically created PostgreSQL role can actually connect and query!
        let dyn_url = pg
            .admin_url
            .replace("postgres:postgres@", &format!("{dyn_user}:{dyn_pass}@"));
        let dyn_cfg = wasi_pg_client::Config::from_uri(&dyn_url).unwrap();
        let mut dyn_conn = wasi_pg_client::Connection::connect(&dyn_cfg)
            .await
            .expect("dynamic readonly role must be able to connect");
        dyn_conn.query("SELECT 1").await.unwrap();
        let _ = dyn_conn.close().await;

        // Revoke lease -> terminates sessions & drops role!
        let (st, _, _) = send_json(
            &app,
            Method::POST,
            &format!("/v1/organizations/{org_a_id}/leases/{lease_id}/revoke"),
            Some(&alice_token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // Prove the revoked role can NO LONGER connect!
        assert!(
            wasi_pg_client::Connection::connect(&dyn_cfg).await.is_err(),
            "revoked dynamic PostgreSQL role must not be able to connect"
        );
    }

    // 11. Enterprise Phase 5: Idempotency-Key, Quotas (429), KEK Rotation + Re-wrap,
    //     Rotation Job Execution, Two-Person Approvals (no self-approval), and Signed SIEM Checkpoint
    {
        // 11a. Idempotency-Key deduplication & conflict detection
        let mut req1 = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "/v1/organizations/{org_a_id}/projects/{proj_id}/environments/{env_id}/secrets"
            ))
            .header(header::AUTHORIZATION, format!("Bearer {alice_token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header("idempotency-key", "idem-secret-001")
            .body(Body::from(
                serde_json::to_vec(&json!({ "name": "IDEM_SECRET", "payload_type": "opaque" }))
                    .unwrap(),
            ))
            .unwrap();
        let r1 = app.clone().oneshot(req1).await.unwrap();
        assert_eq!(r1.status(), StatusCode::CREATED);
        let s1: Value =
            serde_json::from_slice(&axum::body::to_bytes(r1.into_body(), 65536).await.unwrap())
                .unwrap();

        // Replay with identical key + body -> returns exact same secret_id
        req1 = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "/v1/organizations/{org_a_id}/projects/{proj_id}/environments/{env_id}/secrets"
            ))
            .header(header::AUTHORIZATION, format!("Bearer {alice_token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header("idempotency-key", "idem-secret-001")
            .body(Body::from(
                serde_json::to_vec(&json!({ "name": "IDEM_SECRET", "payload_type": "opaque" }))
                    .unwrap(),
            ))
            .unwrap();
        let r2 = app.clone().oneshot(req1).await.unwrap();
        assert_eq!(r2.status(), StatusCode::CREATED);
        let s2: Value =
            serde_json::from_slice(&axum::body::to_bytes(r2.into_body(), 65536).await.unwrap())
                .unwrap();
        assert_eq!(s1["secret_id"], s2["secret_id"]);

        // Replay with same key + DIFFERENT body -> 409 Conflict
        let req_mismatch = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "/v1/organizations/{org_a_id}/projects/{proj_id}/environments/{env_id}/secrets"
            ))
            .header(header::AUTHORIZATION, format!("Bearer {alice_token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header("idempotency-key", "idem-secret-001")
            .body(Body::from(
                serde_json::to_vec(&json!({ "name": "DIFFERENT_NAME", "payload_type": "opaque" }))
                    .unwrap(),
            ))
            .unwrap();
        let r3 = app.clone().oneshot(req_mismatch).await.unwrap();
        assert_eq!(r3.status(), StatusCode::CONFLICT);

        // 11b. Tenant quota enforcement (set max_secrets = 2 -> next secret returns 429)
        let (st, _, _) = send_json(
            &app,
            Method::PATCH,
            &format!("/v1/organizations/{org_a_id}"),
            Some(&alice_token),
            Some(json!({ "max_secrets": 2 })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, _, _) = send_json(
            &app,
            Method::POST,
            &format!(
                "/v1/organizations/{org_a_id}/projects/{proj_id}/environments/{env_id}/secrets"
            ),
            Some(&alice_token),
            Some(json!({ "name": "QUOTA_EXCEEDED_SECRET" })),
        )
        .await;
        assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);

        // 11c. KEK rotation & DEK re-wrap (secret remains decryptable!)
        let (st, _, rot_kek) = send_json(
            &app,
            Method::POST,
            &format!("/v1/organizations/{org_a_id}/keys/rotate"),
            Some(&alice_token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "rot_kek: {rot_kek}");
        assert!(rot_kek["rewrapped_versions"].as_u64().unwrap() >= 1);

        let (st, _, reveal_after_rewrap) = send_json(
            &app,
            Method::POST,
            &format!(
                "/v1/organizations/{org_a_id}/secrets/{secret_id}/versions/{version_id}/access"
            ),
            Some(&alice_token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let dec = String::from_utf8(
            BASE64
                .decode(reveal_after_rewrap["payload_base64"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(dec, canary);

        // 11d. Rotation job orchestration (schedule -> advance -> completed with new version!)
        let (st, _, rjob) = send_json(
            &app,
            Method::POST,
            &format!("/v1/organizations/{org_a_id}/secrets/{secret_id}/rotate"),
            Some(&alice_token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::ACCEPTED);
        let job_id = rjob["job_id"].as_str().unwrap();

        let (st, _, done_job) = send_json(
            &app,
            Method::POST,
            &format!("/v1/organizations/{org_a_id}/rotation-jobs/{job_id}/advance"),
            Some(&alice_token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "done_job: {done_job}");
        assert_eq!(done_job["state"], "completed");
        assert!(done_job["target_version_id"].as_str().is_some());

        // 11e. Two-person approval workflow (self-approval forbidden, second principal approves)
        let (st, _, appr) = send_json(
            &app,
            Method::POST,
            &format!("/v1/organizations/{org_a_id}/approvals"),
            Some(&alice_token),
            Some(json!({
                "action": "secret.payload.access",
                "resource_id": secret_id,
                "reason": "incident response"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let approval_id = appr["approval_id"].as_str().unwrap();

        // Alice attempting self-approval MUST be rejected (403)
        let (st, _, _) = send_json(
            &app,
            Method::POST,
            &format!("/v1/organizations/{org_a_id}/approvals/{approval_id}/approve"),
            Some(&alice_token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Add Bob as security_admin in Org A -> Bob approves -> 200 OK
        let (st, _, _) = send_json(
            &app,
            Method::PUT,
            &format!("/v1/organizations/{org_a_id}/memberships"),
            Some(&alice_token),
            Some(json!({
                "issuer": "https://oidc.test.local",
                "subject": "bob-sub",
                "role": "security_admin",
                "active": true
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, _, approved) = send_json(
            &app,
            Method::POST,
            &format!("/v1/organizations/{org_a_id}/approvals/{approval_id}/approve"),
            Some(&bob_token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(approved["state"], "approved");

        // 11f. Signed audit checkpoint + SIEM export + chain verify
        let (st, headers, cp) = send_json(
            &app,
            Method::POST,
            &format!("/v1/organizations/{org_a_id}/audit-events/checkpoint"),
            Some(&alice_token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        assert!(!cp["checkpoint_signature"].as_str().unwrap().is_empty());
        assert!(headers.get("x-request-id").is_some());

        // 11g. Durable organization metrics summary ("who did what" + inventory + action breakdown)
        let (st, _, org_metrics) = send_json(
            &app,
            Method::GET,
            &format!("/v1/organizations/{org_a_id}/metrics?window_hours=24"),
            Some(&alice_token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(org_metrics["total_events"].as_i64().unwrap() > 0);
        assert!(org_metrics["allowed_events"].as_i64().unwrap() > 0);
        assert!(org_metrics["denied_events"].as_i64().unwrap() > 0);
        assert!(!org_metrics["by_action"].as_array().unwrap().is_empty());
        assert!(!org_metrics["top_actors"].as_array().unwrap().is_empty());

        // 11h. Real-time HMAC-SHA256 signed security webhook CRUD + live delivery verification
        let received_sig: Arc<tokio::sync::Mutex<Option<String>>> =
            Arc::new(tokio::sync::Mutex::new(None));
        let received_sig_srv = received_sig.clone();
        let hook_router = axum::Router::new().route(
            "/hook",
            axum::routing::post(
                move |headers: axum::http::HeaderMap, _body: axum::body::Bytes| {
                    let slot = received_sig_srv.clone();
                    async move {
                        let sig = headers
                            .get("x-sm-signature-256")
                            .and_then(|v| v.to_str().ok())
                            .map(ToOwned::to_owned);
                        *slot.lock().await = sig;
                        StatusCode::OK
                    }
                },
            ),
        );
        let hook_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hook_port = hook_listener.local_addr().unwrap().port();
        let hook_task = tokio::spawn(async move {
            let _ = axum::serve(hook_listener, hook_router).await;
        });

        let (st, _, created_wh) = send_json(
            &app,
            Method::POST,
            &format!("/v1/organizations/{org_a_id}/webhooks"),
            Some(&alice_token),
            Some(json!({
                "name": "siem-realtime",
                "endpoint_url": format!("http://127.0.0.1:{hook_port}/hook"),
                "event_patterns": ["deny", "secret.payload.access"]
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let wh_id = created_wh["webhook"]["webhook_id"].as_str().unwrap();
        assert!(
            created_wh["signing_secret"]
                .as_str()
                .unwrap()
                .starts_with("whsec_")
        );

        let (st, _, _) = send_json(
            &app,
            Method::POST,
            &format!("/v1/organizations/{org_a_id}/webhooks/{wh_id}/test"),
            Some(&alice_token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let sig_hdr = received_sig.lock().await.clone().unwrap_or_default();
        assert!(sig_hdr.starts_with("sha256="));

        let (st, _, _) = send_json(
            &app,
            Method::DELETE,
            &format!("/v1/organizations/{org_a_id}/webhooks/{wh_id}"),
            Some(&alice_token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT);
        hook_task.abort();

        // 11i. Forensic SQL filtering (decision=deny) + full SHA-256 hash recomputation verification
        let (st, _, denied_list) = send_json(
            &app,
            Method::GET,
            &format!("/v1/organizations/{org_a_id}/audit-events?decision=deny"),
            Some(&alice_token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let denied_items = denied_list["items"].as_array().unwrap();
        assert!(!denied_items.is_empty());
        assert!(denied_items.iter().all(|e| e["decision"] == "deny"));

        let (st, _, verified) = send_json(
            &app,
            Method::GET,
            &format!("/v1/organizations/{org_a_id}/audit-events/verify"),
            Some(&alice_token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(verified["valid"], true);
        assert_eq!(verified["cryptographic_recomputation"], true);
        assert!(verified["checked_events"].as_u64().unwrap() > 0);

        let (st, _, siem) = send_json(
            &app,
            Method::GET,
            &format!("/v1/organizations/{org_a_id}/audit-events/export"),
            Some(&alice_token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(siem["schema"], "sm-siem-export/v1");
        assert!(
            siem["latest_checkpoint"]["checkpoint_id"]
                .as_str()
                .is_some()
        );
    }
}

#[tokio::test]
async fn http_kms_provider_roundtrip_against_mock_transit() {
    use axum::extract::Path as AxumPath;
    use axum::routing::{get, post};
    use sm_crypto::{EnvelopeAad, HttpKmsProvider, SecretBytes, decrypt_secret, encrypt_secret};

    // Mock Vault/OpenBao Transit HTTP server using DevLocalKms under the hood
    let backend_kms = Arc::new(
        DevLocalKms::from_hex("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
            .unwrap(),
    );
    let org = sm_core::OrganizationId::new();

    let kms_enc = backend_kms.clone();
    let kms_dec = backend_kms.clone();
    let transit_router = axum::Router::new()
        .route("/v1/sys/health", get(|| async { axum::Json(json!({"initialized": true})) }))
        .route(
            "/v1/transit/encrypt/{key}",
            post(move |AxumPath(key): AxumPath<String>, axum::Json(body): axum::Json<Value>| {
                let kms = kms_enc.clone();
                async move {
                    let pt = BASE64.decode(body["plaintext"].as_str().unwrap()).unwrap();
                    let ctx = BASE64.decode(body["context"].as_str().unwrap()).unwrap();
                    let dek: [u8; 32] = pt.try_into().unwrap();
                    let wrapped = sm_crypto::KmsProvider::wrap_dek(kms.as_ref(), org, &key, &dek, &ctx)
                        .await
                        .unwrap();
                    axum::Json(json!({
                        "data": {
                            "ciphertext": format!("vault:v1:{}", BASE64.encode(&wrapped.wrapped_dek)),
                            "key_version": 1
                        }
                    }))
                }
            }),
        )
        .route(
            "/v1/transit/decrypt/{key}",
            post(move |AxumPath(key): AxumPath<String>, axum::Json(body): axum::Json<Value>| {
                let kms = kms_dec.clone();
                async move {
                    let ct = body["ciphertext"].as_str().unwrap().strip_prefix("vault:v1:").unwrap();
                    let wrapped = BASE64.decode(ct).unwrap();
                    let ctx = BASE64.decode(body["context"].as_str().unwrap()).unwrap();
                    let dek = sm_crypto::KmsProvider::unwrap_dek(kms.as_ref(), org, &key, "v1", &wrapped, &ctx)
                        .await
                        .unwrap();
                    axum::Json(json!({
                        "data": { "plaintext": BASE64.encode(dek) }
                    }))
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, transit_router).await;
    });

    let http_kms = HttpKmsProvider::new(
        format!("http://127.0.0.1:{port}"),
        "test-transit-token".into(),
    )
    .unwrap();
    sm_crypto::KmsProvider::health_check(&http_kms)
        .await
        .unwrap();

    let secret_id = sm_core::SecretId::new();
    let version_id = sm_core::VersionId::new();
    let aad = EnvelopeAad::new(org, secret_id, version_id, "api-token");
    let plaintext = SecretBytes::new(b"external-kms-canary-secret".to_vec());

    let env = encrypt_secret(&http_kms, "tenant-kek-1", &aad, &plaintext)
        .await
        .unwrap();
    assert_eq!(env.kek_provider_id, "http-transit");

    let decrypted = decrypt_secret(&http_kms, "tenant-kek-1", &aad, &env)
        .await
        .unwrap();
    assert_eq!(decrypted.expose(), plaintext.expose());

    handle.abort();
}

#[tokio::test]
async fn rfc8705_mtls_certificate_bound_access_token_enforcement() {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use sm_api_wasi::auth::AuthenticatedCaller;
    use sm_authn_oidc::{MtlsConfig, compute_x5t_s256};

    let sk = SigningKey::from_bytes(&[77u8; 32]);
    let mut keys = HashMap::new();
    keys.insert(
        "test-k1".to_string(),
        JwkPublicKey::Ed25519(sk.verifying_key()),
    );
    let oidc = OidcVerifier::with_static_keys(
        OidcConfig {
            primary_issuer: "https://oidc.mtls.test".into(),
            allowed_issuers: vec![],
            jwks_uri: "https://oidc.mtls.test/jwks".into(),
            expected_audience: "secret-manager".into(),
        },
        keys,
    );
    let kms = Arc::new(
        DevLocalKms::from_hex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
            .unwrap(),
    );
    let db_config = Arc::new(
        wasi_pg_client::Config::from_uri("postgresql://sm_runtime:sm_runtime@127.0.0.1:5432/sm")
            .unwrap(),
    );

    let cert_der = b"\x30\x82\x01\x0amock-client-cert-der-for-rfc8705";
    let wrong_der = b"\x30\x82\x01\x0adifferent-client-cert-der";
    let thumbprint = compute_x5t_s256(cert_der);
    let cert_header = format!(":{}:", BASE64.encode(cert_der));
    let wrong_cert_header = format!(":{}:", BASE64.encode(wrong_der));

    let now = Timestamp::now().as_second();
    let bound_token = sign_jwt(
        &sk,
        json!({
            "iss": "https://oidc.mtls.test",
            "sub": "svc-mtls-worker",
            "aud": "secret-manager",
            "exp": now + 300,
            "cnf": { "x5t#S256": thumbprint }
        }),
    );
    let unbound_token = sign_jwt(
        &sk,
        json!({
            "iss": "https://oidc.mtls.test",
            "sub": "svc-plain-worker",
            "aud": "secret-manager",
            "exp": now + 300
        }),
    );

    let make_probe_router = |mtls: MtlsConfig| {
        let state = AppState {
            config: Arc::new(AppConfig {
                database_url: "postgresql://sm_runtime:sm_runtime@127.0.0.1:5432/sm".into(),
                oidc_issuer: "https://oidc.mtls.test".into(),
                oidc_jwks_uri: "https://oidc.mtls.test/jwks".into(),
                oidc_audience: "secret-manager".into(),
                oidc_allowed_issuers: vec![],
                mtls,
                kms_provider: "dev-local".into(),
                kms_endpoint: None,
                kms_auth_token: None,
                dev_kms_key_hex: None,
                environment: "test".into(),
                max_payload_bytes: 65_536,
                cors_allowed_origins: vec![],
                ..AppConfig::default()
            }),
            db_config: db_config.clone(),
            oidc: oidc.clone(),
            kms: kms.clone(),
            quorum_kms: None,
        };
        axum::Router::new()
            .route(
                "/probe",
                axum::routing::get(
                    |caller: AuthenticatedCaller| async move { caller.identity.subject },
                ),
            )
            .with_state(state)
    };

    // 1. Fail-closed when trust_proxy_cert_header is false
    let disabled_app = make_probe_router(MtlsConfig::default());
    let resp = disabled_app
        .oneshot(
            Request::builder()
                .uri("/probe")
                .header("authorization", format!("Bearer {bound_token}"))
                .header("client-cert", &cert_header)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Enabled + strict verify header + require_bound_tokens
    let strict_app = make_probe_router(MtlsConfig {
        trust_proxy_cert_header: true,
        cert_header_name: "client-cert".into(),
        verify_header_name: Some("x-ssl-client-verify".into()),
        require_bound_tokens: true,
    });

    // Matching cert + SUCCESS -> 200 OK
    let resp = strict_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/probe")
                .header("authorization", format!("Bearer {bound_token}"))
                .header("client-cert", &cert_header)
                .header("x-ssl-client-verify", "SUCCESS")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Mismatched cert -> 401
    let resp = strict_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/probe")
                .header("authorization", format!("Bearer {bound_token}"))
                .header("client-cert", &wrong_cert_header)
                .header("x-ssl-client-verify", "SUCCESS")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Missing cert -> 401
    let resp = strict_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/probe")
                .header("authorization", format!("Bearer {bound_token}"))
                .header("x-ssl-client-verify", "SUCCESS")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Failed proxy verify header -> 401
    let resp = strict_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/probe")
                .header("authorization", format!("Bearer {bound_token}"))
                .header("client-cert", &cert_header)
                .header("x-ssl-client-verify", "FAILED")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Unbound token rejected when require_bound_tokens = true -> 401
    let resp = strict_app
        .oneshot(
            Request::builder()
                .uri("/probe")
                .header("authorization", format!("Bearer {unbound_token}"))
                .header("client-cert", &cert_header)
                .header("x-ssl-client-verify", "SUCCESS")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn prometheus_metrics_and_request_id_observability() {
    let sk = SigningKey::from_bytes(&[88u8; 32]);
    let mut keys = HashMap::new();
    keys.insert(
        "test-k1".to_string(),
        JwkPublicKey::Ed25519(sk.verifying_key()),
    );
    let oidc = OidcVerifier::with_static_keys(
        OidcConfig {
            primary_issuer: "https://oidc.obs.test".into(),
            allowed_issuers: vec![],
            jwks_uri: "https://oidc.obs.test/jwks".into(),
            expected_audience: "secret-manager".into(),
        },
        keys,
    );
    let kms = Arc::new(
        DevLocalKms::from_hex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
            .unwrap(),
    );
    let db_config = Arc::new(
        wasi_pg_client::Config::from_uri("postgresql://sm_runtime:sm_runtime@127.0.0.1:5432/sm")
            .unwrap(),
    );

    let app = build_router(AppState {
        config: Arc::new(AppConfig {
            metrics_token: Some("scrape-secret-token".into()),
            ..AppConfig::default()
        }),
        db_config,
        oidc,
        kms,
        quorum_kms: None,
    });

    // 1. Custom X-Request-Id and W3C traceparent are propagated & echoed on /health
    let incoming_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health")
                .header("x-request-id", "trace-obs-42")
                .header(
                    "traceparent",
                    format!("00-{incoming_trace_id}-00f067aa0ba902b7-01"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("x-request-id")
            .and_then(|v| v.to_str().ok()),
        Some("trace-obs-42")
    );
    let tp = resp
        .headers()
        .get("traceparent")
        .and_then(|v| v.to_str().ok())
        .unwrap();
    assert!(tp.starts_with(&format!("00-{incoming_trace_id}-")));

    // 2. /metrics rejects missing or wrong scrape token when SM_METRICS_TOKEN is set
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 3. /metrics returns valid Prometheus exposition format with route labels & latency histogram buckets
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .header("authorization", "Bearer scrape-secret-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(text.contains("sm_service_info"));
    assert!(text.contains("sm_http_requests_total"));
    assert!(text.contains("route=\"/health\""));
    assert!(text.contains("sm_http_request_duration_ms_bucket{le=\"+Inf\"}"));
    assert!(text.contains("sm_audit_events_written_total"));
    assert!(text.contains("sm_webhooks_delivered_total"));
}
