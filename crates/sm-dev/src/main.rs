//! Local development stack and WASI 0.3 (`wasmtime serve`) smoke test CLI.
//!
//! Usage:
//!   cargo run -p sm-dev -- smoke   # Ephemeral Postgres + WASI P3 API & Admin UI end-to-end smoke test
//!   cargo run -p sm-dev -- start   # Start persistent local Postgres (Podman) + apply migrations
//!   cargo run -p sm-dev -- stop    # Stop persistent local Postgres
//!   cargo run -p sm-dev -- status  # Inspect local dev stack status

use anyhow::{Context, bail};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use uuid::Uuid;

const PERSISTENT_PG_NAME: &str = "sm-dev-postgres";

struct ProcessGuard(Vec<Child>);
impl Drop for ProcessGuard {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct ContainerGuard(String);
impl Drop for ContainerGuard {
    fn drop(&mut self) {
        let _ = Command::new("podman")
            .args(["rm", "-f", "-v", &self.0])
            .output();
    }
}

fn free_port() -> anyhow::Result<u16> {
    let l = TcpListener::bind("127.0.0.1:0")?;
    Ok(l.local_addr()?.port())
}

async fn wait_for_pg(url: &str) -> anyhow::Result<()> {
    let cfg = wasi_pg_client::Config::from_uri(url)?;
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if let Ok(mut conn) = wasi_pg_client::Connection::connect(&cfg).await
            && conn.query("SELECT 1").await.is_ok()
        {
            let _ = conn.close().await;
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    bail!("PostgreSQL did not become ready within 30s");
}

async fn apply_migrations_and_role(admin_url: &str) -> anyhow::Result<()> {
    let cfg = wasi_pg_client::Config::from_uri(admin_url)?;
    let mut conn = wasi_pg_client::Connection::connect(&cfg).await?;

    let migrations_dir = Path::new("migrations/postgresql");
    let mut files: Vec<_> = std::fs::read_dir(migrations_dir)
        .context("read migrations/postgresql")?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".sql"))
        .collect();
    files.sort_by_key(|e| e.file_name());

    for entry in files {
        let sql = std::fs::read_to_string(entry.path())?;
        conn.batch_execute(&sql)
            .await
            .with_context(|| format!("applying {:?}", entry.file_name()))?;
    }

    conn.batch_execute(
        r#"
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sm_runtime') THEN
                CREATE ROLE sm_runtime LOGIN PASSWORD 'sm_runtime' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
            END IF;
        END $$;
        GRANT USAGE ON SCHEMA public TO sm_runtime;
        GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO sm_runtime;
        "#,
    )
    .await?;

    let _ = conn.close().await;
    Ok(())
}

async fn wait_for_http(client: &reqwest::Client, url: &str) -> anyhow::Result<reqwest::Response> {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Ok(resp) = client.get(url).send().await {
            return Ok(resp);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    bail!("HTTP endpoint {url} did not respond within 20s");
}

async fn run_wasi_smoke() -> anyhow::Result<()> {
    let api_wasm = Path::new("target/wasm32-wasip3/wasi-release/sm_api_wasi.wasm");
    let admin_wasm = Path::new("target/wasm32-wasip3/wasi-release/sm_admin_wasi.wasm");
    if !api_wasm.exists() || !admin_wasm.exists() {
        bail!(
            "WASI components not built yet. Run:\n  cargo build -p sm-api-wasi -p sm-admin-wasi --target wasm32-wasip3 --profile wasi-release"
        );
    }

    let suffix = Uuid::now_v7().simple().to_string();
    let pg_name = format!("sm-smoke-pg-{}", &suffix[..10]);
    tracing::info!(container = %pg_name, "starting ephemeral PostgreSQL 17 container");

    let out = Command::new("podman")
        .args([
            "run",
            "-d",
            "--rm",
            "--name",
            &pg_name,
            "--label",
            "sm.dev.smoke=true",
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
        .context("failed to run podman")?;
    if !out.status.success() {
        bail!(
            "podman run failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let _pg_guard = ContainerGuard(pg_name.clone());

    let port_out = Command::new("podman")
        .args(["port", &pg_name, "5432/tcp"])
        .output()?;
    let pg_port: u16 = String::from_utf8_lossy(&port_out.stdout)
        .trim()
        .rsplit(':')
        .next()
        .and_then(|p| p.parse().ok())
        .context("parse postgres host port")?;

    let admin_db_url = format!(
        "postgresql://postgres:postgres@127.0.0.1:{pg_port}/secret_manager?sslmode=disable"
    );
    let runtime_db_url = format!(
        "postgresql://sm_runtime:sm_runtime@127.0.0.1:{pg_port}/secret_manager?sslmode=disable"
    );

    wait_for_pg(&admin_db_url).await?;
    apply_migrations_and_role(&admin_db_url).await?;
    tracing::info!("PostgreSQL ready and migrated with hardened sm_runtime role");

    let api_port = free_port()?;
    let admin_port = free_port()?;

    let mut procs = ProcessGuard(Vec::new());

    tracing::info!(
        port = api_port,
        "launching sm_api_wasi.wasm via wasmtime serve (P3 async)"
    );
    let api_child = Command::new("wasmtime")
        .args([
            "serve",
            "--addr",
            &format!("127.0.0.1:{api_port}"),
            "-W",
            "component-model-async=y",
            "-S",
            "p3=y",
            "-S",
            "cli=y",
            "-S",
            "inherit-network=y",
            "-S",
            "inherit-env=y",
            "-S",
            "tcp=y",
            "-S",
            "allow-ip-name-lookup=y",
            api_wasm.to_str().unwrap(),
        ])
        .env("SM_DATABASE_URL", &runtime_db_url)
        .env("SM_ENVIRONMENT", "development")
        .env("SM_KMS_PROVIDER", "dev-local")
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .context("failed to spawn wasmtime serve for sm_api_wasi.wasm")?;
    procs.0.push(api_child);

    tracing::info!(
        port = admin_port,
        "launching sm_admin_wasi.wasm via wasmtime serve (P3 async)"
    );
    let admin_child = Command::new("wasmtime")
        .args([
            "serve",
            "--addr",
            &format!("127.0.0.1:{admin_port}"),
            "-W",
            "component-model-async=y",
            "-S",
            "p3=y",
            "-S",
            "cli=y",
            admin_wasm.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .context("failed to spawn wasmtime serve for sm_admin_wasi.wasm")?;
    procs.0.push(admin_child);

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;

    // 1. API /health
    let health_resp =
        wait_for_http(&client, &format!("http://127.0.0.1:{api_port}/health")).await?;
    assert_eq!(health_resp.status(), 200, "API /health must return 200");

    // 2. API /health/ready (proves WASI 0.3 P3 PostgreSQL connection via wasi-pg-client!)
    let ready_resp = client
        .get(format!("http://127.0.0.1:{api_port}/health/ready"))
        .send()
        .await?;
    let ready_status = ready_resp.status();
    let ready_json: serde_json::Value = ready_resp.json().await?;
    if ready_status != 200 || ready_json["status"] != "ready" {
        bail!("API /health/ready failed: status={ready_status}, body={ready_json}");
    }
    tracing::info!(body = %ready_json, "WASI API /health/ready PASSED (PostgreSQL over P3 sockets)");

    // 3. Admin UI / + headers + static assets + SPA fallback
    let idx_resp = wait_for_http(&client, &format!("http://127.0.0.1:{admin_port}/")).await?;
    assert_eq!(idx_resp.status(), 200);
    assert!(idx_resp.headers().contains_key("content-security-policy"));
    assert_eq!(
        idx_resp
            .headers()
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );

    let css_resp = client
        .get(format!("http://127.0.0.1:{admin_port}/style/bundle.css"))
        .send()
        .await?;
    assert_eq!(css_resp.status(), 200);

    let js_resp = client
        .get(format!("http://127.0.0.1:{admin_port}/js/index.js"))
        .send()
        .await?;
    assert_eq!(js_resp.status(), 200);

    let spa_resp = client
        .get(format!("http://127.0.0.1:{admin_port}/secrets/123"))
        .send()
        .await?;
    assert_eq!(spa_resp.status(), 200);

    let api_404 = client
        .get(format!("http://127.0.0.1:{admin_port}/v1/organizations"))
        .send()
        .await?;
    assert_eq!(api_404.status(), 404);

    tracing::info!("WASI Admin UI smoke checks PASSED");
    Ok(())
}

async fn start_persistent_pg() -> anyhow::Result<()> {
    let status = Command::new("podman")
        .args(["inspect", PERSISTENT_PG_NAME])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;

    if !status.success() {
        let out = Command::new("podman")
            .args([
                "run",
                "-d",
                "--name",
                PERSISTENT_PG_NAME,
                "-e",
                "POSTGRES_DB=secret_manager",
                "-e",
                "POSTGRES_USER=postgres",
                "-e",
                "POSTGRES_PASSWORD=postgres",
                "-p",
                "127.0.0.1:5439:5432",
                "docker.io/library/postgres:17-alpine",
            ])
            .output()?;
        if !out.status.success() {
            bail!(
                "failed to start {PERSISTENT_PG_NAME}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    } else {
        let _ = Command::new("podman")
            .args(["start", PERSISTENT_PG_NAME])
            .output();
    }

    let admin_url = "postgresql://postgres:postgres@127.0.0.1:5439/secret_manager?sslmode=disable";
    wait_for_pg(admin_url).await?;
    apply_migrations_and_role(admin_url).await?;
    println!("PostgreSQL dev stack ready:");
    println!(
        "  SM_DATABASE_URL=postgresql://sm_runtime:sm_runtime@127.0.0.1:5439/secret_manager?sslmode=disable"
    );
    Ok(())
}

fn stop_persistent_pg() -> anyhow::Result<()> {
    let _ = Command::new("podman")
        .args(["stop", PERSISTENT_PG_NAME])
        .output();
    println!("Stopped {PERSISTENT_PG_NAME}");
    Ok(())
}

fn status_persistent_pg() -> anyhow::Result<()> {
    let out = Command::new("podman")
        .args([
            "ps",
            "-a",
            "--filter",
            &format!("name=^{PERSISTENT_PG_NAME}$"),
        ])
        .output()?;
    print!("{}", String::from_utf8_lossy(&out.stdout));
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cmd = std::env::args().nth(1).unwrap_or_else(|| "status".into());
    match cmd.as_str() {
        "smoke" => run_wasi_smoke().await,
        "start" => start_persistent_pg().await,
        "stop" => stop_persistent_pg(),
        "status" => status_persistent_pg(),
        other => bail!("unknown command '{other}'. Use: smoke | start | stop | status"),
    }
}
