//! Native SQL migration runner for Enterprise WASM Secret Manager.
//! Usage: SM_DATABASE_URL=postgresql://... cargo run -p sm-migrate

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

const MIGRATION_ADVISORY_LOCK_ID: i64 = 849_217_403;
const MIGRATION_LOCK_TIMEOUT: &str = "10s";

fn parse_migration_version(name: &str) -> anyhow::Result<u32> {
    name.split_once('_')
        .and_then(|(prefix, _)| prefix.strip_prefix('V'))
        .and_then(|num| num.parse::<u32>().ok())
        .ok_or_else(|| anyhow::anyhow!("invalid migration filename format: {name}"))
}

fn ensure_unique_versions<'a>(names: impl IntoIterator<Item = &'a str>) -> anyhow::Result<()> {
    let mut versions: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    for name in names {
        let v = parse_migration_version(name)?;
        versions.entry(v).or_default().push(name.to_string());
    }
    let dups: Vec<String> = versions
        .iter()
        .filter(|(_, f)| f.len() > 1)
        .map(|(v, f)| format!("V{v}: {}", f.join(", ")))
        .collect();
    if !dups.is_empty() {
        anyhow::bail!("duplicate migration versions:\n{}", dups.join("\n"));
    }
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();

    let database_url = std::env::var("SM_DATABASE_URL")
        .unwrap_or_else(|_| "postgresql://localhost/secret_manager?sslmode=prefer".into());

    let config = wasi_pg_client::Config::from_uri(&database_url)?;
    let mut conn = wasi_pg_client::Connection::connect(&config).await?;

    conn.execute(&format!("SET lock_timeout = '{MIGRATION_LOCK_TIMEOUT}'"))
        .await?;
    conn.query(&format!(
        "SELECT pg_advisory_lock({MIGRATION_ADVISORY_LOCK_ID})"
    ))
    .await?;

    let migrations_dir = Path::new("migrations/postgresql");
    if !migrations_dir.exists() {
        anyhow::bail!(
            "migrations directory not found: {}",
            migrations_dir.display()
        );
    }

    conn.query(
        r#"
        CREATE TABLE IF NOT EXISTS _migrations (
            id SERIAL PRIMARY KEY,
            filename TEXT NOT NULL UNIQUE,
            applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
        "#,
    )
    .await?;

    let mut entries: Vec<_> = fs::read_dir(migrations_dir)?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".sql"))
        .collect();

    let names: Vec<String> = entries
        .iter()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    ensure_unique_versions(names.iter().map(String::as_str))?;

    entries.sort_by_key(|e| {
        let n = e.file_name().to_string_lossy().to_string();
        (parse_migration_version(&n).unwrap_or(0), n)
    });

    for entry in entries {
        let filename = entry.file_name().to_string_lossy().to_string();
        let applied = conn
            .query_params(
                "SELECT 1 FROM _migrations WHERE filename = $1",
                &[&filename],
            )
            .await?;
        if !applied.into_rows().is_empty() {
            tracing::info!("skip {filename} (already applied)");
            continue;
        }

        let sql = fs::read_to_string(entry.path())?;
        tracing::info!("apply {filename}");
        conn.execute("BEGIN").await?;
        let res: anyhow::Result<()> = async {
            conn.batch_execute(&sql)
                .await
                .map_err(|e| anyhow::anyhow!("failed to apply {filename}: {e}"))?;
            conn.execute_params(
                "INSERT INTO _migrations (filename) VALUES ($1)",
                &[&filename],
            )
            .await?;
            Ok(())
        }
        .await;
        if let Err(err) = res {
            let _ = conn.execute("ROLLBACK").await;
            return Err(err);
        }
        conn.execute("COMMIT").await?;
        tracing::info!("applied {filename} ok");
    }

    tracing::info!("migrations complete");
    Ok(())
}
