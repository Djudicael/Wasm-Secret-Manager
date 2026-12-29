//! `sm-cli` — Developer & CI/CD runner CLI for Enterprise WASM Secret Manager.
//!
//! Fetches secrets over HTTPS/OIDC and injects them directly into child process
//! environments (`sm-cli run --map DB_URL=<secret-id> -- <cmd> [args...]`) without
//! ever writing plaintext secrets to disk, plus operator commands for Shamir quorum unseal.

use anyhow::{Context, Result, bail};
use reqwest::Client;
use serde_json::{Value, json};
use sm_core::{OrganizationId, SecretId, VersionId};
use sm_sdk::{SecretManagerClient, SecretRef};
use std::process::ExitCode;
use tokio::process::Command;
use uuid::Uuid;
use zeroize::Zeroize;

#[tokio::main]
async fn main() -> ExitCode {
    match run_cli(std::env::args().skip(1).collect()).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("sm-cli error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    eprintln!(
        "sm-cli — Secret Manager Developer & CI/CD CLI

ENVIRONMENT:
  SM_API_URL          API base URL (default: http://127.0.0.1:8090)
  SM_ACCESS_TOKEN     OIDC Bearer access token
  SM_ORG_ID           Default organization UUID

COMMANDS:
  health
      Check API liveness and readiness.

  secrets list [--org <uuid>]
      List secrets metadata in an organization.

  secrets get <secret_uuid> [--org <uuid>] [--version <version_uuid>]
      Reveal active (or specified) secret version payload to stdout.

  run [--org <uuid>] --map ENV_VAR=<secret_uuid> [--map ...] -- <command> [args...]
      Fetch mapped secrets and run <command> with them injected into its environment.
      Secrets are never written to disk and are zeroized in memory after execution.

  export-env [--org <uuid>] --map ENV_VAR=<secret_uuid> [--map ...]
      Print KEY='VALUE' lines to stdout for CI pipelines.

  quorum status
  quorum init [--org <uuid>] --threshold <t> --shares <n>
  quorum unseal [--org <uuid>] --share <sm-share-v1:...>
  quorum seal [--org <uuid>]
      Manage autonomous Shamir quorum unseal KMS."
    );
}

fn api_base_url() -> String {
    std::env::var("SM_API_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "http://127.0.0.1:8090".into())
        .trim_end_matches('/')
        .to_string()
}

fn access_token() -> Result<String> {
    std::env::var("SM_ACCESS_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .context("SM_ACCESS_TOKEN environment variable is required")
}

fn resolve_org(flag_org: Option<&str>) -> Result<OrganizationId> {
    let raw = match flag_org {
        Some(s) => s.to_string(),
        None => std::env::var("SM_ORG_ID")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .context("organization ID required via --org <uuid> or SM_ORG_ID")?,
    };
    let uuid = Uuid::parse_str(raw.trim()).context("invalid organization UUID")?;
    Ok(OrganizationId::from_uuid(uuid))
}

async fn run_cli(args: Vec<String>) -> Result<ExitCode> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return Ok(ExitCode::SUCCESS);
    }

    match args[0].as_str() {
        "health" => {
            let client = Client::new();
            let base = api_base_url();
            let resp = client.get(format!("{base}/health/ready")).send().await?;
            let status = resp.status();
            let text = resp.text().await?;
            println!("{text}");
            if status.is_success() {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }
        "secrets" => handle_secrets(&args[1..]).await,
        "run" => handle_run(&args[1..]).await,
        "export-env" => handle_export_env(&args[1..]).await,
        "quorum" => handle_quorum(&args[1..]).await,
        other => {
            print_usage();
            bail!("unknown command '{other}'");
        }
    }
}

async fn handle_secrets(args: &[String]) -> Result<ExitCode> {
    if args.is_empty() {
        bail!("expected subcommand: list | get");
    }
    let token = access_token()?;
    let base = api_base_url();

    match args[0].as_str() {
        "list" => {
            let mut org_flag: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--org" && i + 1 < args.len() {
                    org_flag = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    bail!("unexpected argument '{}'", args[i]);
                }
            }
            let org = resolve_org(org_flag.as_deref())?;
            let client = Client::new();
            let resp = client
                .get(format!("{base}/v1/organizations/{org}/secrets"))
                .bearer_auth(&token)
                .send()
                .await?;
            if !resp.status().is_success() {
                bail!("API returned {}: {}", resp.status(), resp.text().await?);
            }
            let body: Value = resp.json().await?;
            println!("{}", serde_json::to_string_pretty(&body)?);
            Ok(ExitCode::SUCCESS)
        }
        "get" => {
            if args.len() < 2 {
                bail!("usage: sm-cli secrets get <secret_uuid> [--org <uuid>] [--version <uuid>]");
            }
            let secret_uuid = Uuid::parse_str(&args[1]).context("invalid secret UUID")?;
            let mut org_flag: Option<String> = None;
            let mut version_flag: Option<Uuid> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--org" if i + 1 < args.len() => {
                        org_flag = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--version" if i + 1 < args.len() => {
                        version_flag =
                            Some(Uuid::parse_str(&args[i + 1]).context("invalid version UUID")?);
                        i += 2;
                    }
                    other => bail!("unexpected argument '{other}'"),
                }
            }
            let org = resolve_org(org_flag.as_deref())?;
            let mut payload = fetch_secret_utf8(
                &base,
                &token,
                org,
                SecretId::from_uuid(secret_uuid),
                version_flag,
            )
            .await?;
            print!("{payload}");
            payload.zeroize();
            Ok(ExitCode::SUCCESS)
        }
        other => bail!("unknown secrets subcommand '{other}'"),
    }
}

#[derive(Debug, PartialEq, Eq)]
struct RunSpec {
    org: Option<String>,
    mappings: Vec<(String, Uuid)>,
    cmd: Vec<String>,
}

fn parse_run_args(args: &[String], require_cmd: bool) -> Result<RunSpec> {
    let mut org: Option<String> = None;
    let mut mappings = Vec::new();
    let mut cmd = Vec::new();
    let mut i = 0;

    while i < args.len() {
        if args[i] == "--" {
            cmd = args[i + 1..].to_vec();
            break;
        }
        match args[i].as_str() {
            "--org" if i + 1 < args.len() => {
                org = Some(args[i + 1].clone());
                i += 2;
            }
            "--map" if i + 1 < args.len() => {
                let raw = &args[i + 1];
                let (env_name, secret_str) = raw
                    .split_once('=')
                    .context("--map must have format ENV_VAR=<secret_uuid>")?;
                let env_name = env_name.trim();
                if env_name.is_empty()
                    || !env_name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    bail!("invalid environment variable name '{env_name}'");
                }
                let secret_uuid = Uuid::parse_str(secret_str.trim())
                    .with_context(|| format!("invalid secret UUID in --map {raw}"))?;
                mappings.push((env_name.to_string(), secret_uuid));
                i += 2;
            }
            other => bail!("unexpected argument '{other}'"),
        }
    }

    if mappings.is_empty() {
        bail!("at least one --map ENV_VAR=<secret_uuid> is required");
    }
    if require_cmd && cmd.is_empty() {
        bail!("missing child command after '--'");
    }
    Ok(RunSpec { org, mappings, cmd })
}

async fn handle_run(args: &[String]) -> Result<ExitCode> {
    let spec = parse_run_args(args, true)?;
    let org = resolve_org(spec.org.as_deref())?;
    let token = access_token()?;
    let base = api_base_url();

    let mut resolved: Vec<(String, String)> = Vec::with_capacity(spec.mappings.len());
    for (env_name, secret_uuid) in &spec.mappings {
        let value =
            fetch_secret_utf8(&base, &token, org, SecretId::from_uuid(*secret_uuid), None).await?;
        resolved.push((env_name.clone(), value));
    }

    let mut child = Command::new(&spec.cmd[0]);
    child.args(&spec.cmd[1..]);
    for (k, v) in &resolved {
        child.env(k, v);
    }

    let status = child
        .status()
        .await
        .with_context(|| format!("failed to spawn '{}'", spec.cmd[0]))?;

    // Zeroize secret values from parent memory immediately
    for (_, v) in &mut resolved {
        v.zeroize();
    }

    let code = status.code().unwrap_or(1);
    Ok(ExitCode::from(code.clamp(0, 255) as u8))
}

async fn handle_export_env(args: &[String]) -> Result<ExitCode> {
    let spec = parse_run_args(args, false)?;
    let org = resolve_org(spec.org.as_deref())?;
    let token = access_token()?;
    let base = api_base_url();

    for (env_name, secret_uuid) in &spec.mappings {
        let mut value =
            fetch_secret_utf8(&base, &token, org, SecretId::from_uuid(*secret_uuid), None).await?;
        println!("{env_name}={}", shell_quote_env_value(&value));
        value.zeroize();
    }
    Ok(ExitCode::SUCCESS)
}

async fn handle_quorum(args: &[String]) -> Result<ExitCode> {
    if args.is_empty() {
        bail!("expected subcommand: status | init | unseal | seal");
    }
    let token = access_token()?;
    let base = api_base_url();
    let client = Client::new();

    match args[0].as_str() {
        "status" => {
            let resp = client
                .get(format!("{base}/v1/system/quorum"))
                .bearer_auth(&token)
                .send()
                .await?;
            let status = resp.status();
            let text = resp.text().await?;
            println!("{text}");
            if status.is_success() {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }
        "init" => {
            let mut org_flag: Option<String> = None;
            let mut threshold: u8 = 3;
            let mut total_shares: u8 = 5;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--org" if i + 1 < args.len() => {
                        org_flag = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--threshold" if i + 1 < args.len() => {
                        threshold = args[i + 1].parse().context("invalid --threshold")?;
                        i += 2;
                    }
                    "--shares" if i + 1 < args.len() => {
                        total_shares = args[i + 1].parse().context("invalid --shares")?;
                        i += 2;
                    }
                    other => bail!("unexpected argument '{other}'"),
                }
            }
            let org = resolve_org(org_flag.as_deref())?;
            let resp = client
                .post(format!("{base}/v1/organizations/{org}/system/quorum/init"))
                .bearer_auth(&token)
                .json(&json!({ "threshold": threshold, "total_shares": total_shares }))
                .send()
                .await?;
            let status = resp.status();
            let text = resp.text().await?;
            println!("{text}");
            if status.is_success() {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }
        "unseal" => {
            let mut org_flag: Option<String> = None;
            let mut share: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--org" if i + 1 < args.len() => {
                        org_flag = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--share" if i + 1 < args.len() => {
                        share = Some(args[i + 1].clone());
                        i += 2;
                    }
                    other => bail!("unexpected argument '{other}'"),
                }
            }
            let org = resolve_org(org_flag.as_deref())?;
            let mut share_val = share.context("--share <sm-share-v1:...> is required")?;
            let resp = client
                .post(format!(
                    "{base}/v1/organizations/{org}/system/quorum/unseal"
                ))
                .bearer_auth(&token)
                .json(&json!({ "share": share_val }))
                .send()
                .await?;
            share_val.zeroize();
            let status = resp.status();
            let text = resp.text().await?;
            println!("{text}");
            if status.is_success() {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }
        "seal" => {
            let mut org_flag: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--org" && i + 1 < args.len() {
                    org_flag = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    bail!("unexpected argument '{}'", args[i]);
                }
            }
            let org = resolve_org(org_flag.as_deref())?;
            let resp = client
                .post(format!("{base}/v1/organizations/{org}/system/quorum/seal"))
                .bearer_auth(&token)
                .send()
                .await?;
            let status = resp.status();
            let text = resp.text().await?;
            println!("{text}");
            if status.is_success() {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }
        other => bail!("unknown quorum subcommand '{other}'"),
    }
}

async fn fetch_secret_utf8(
    base_url: &str,
    token: &str,
    org_id: OrganizationId,
    secret_id: SecretId,
    explicit_version: Option<Uuid>,
) -> Result<String> {
    let version_id = match explicit_version {
        Some(v) => VersionId::from_uuid(v),
        None => {
            // Resolve latest enabled version from secret versions list
            let http = Client::new();
            let resp = http
                .get(format!(
                    "{base_url}/v1/organizations/{org_id}/secrets/{secret_id}/versions"
                ))
                .bearer_auth(token)
                .send()
                .await?;
            if !resp.status().is_success() {
                bail!("failed to list secret versions ({})", resp.status());
            }
            let body: Value = resp.json().await?;
            let active_str = body
                .get("items")
                .and_then(|v| v.as_array())
                .and_then(|arr| {
                    arr.iter()
                        .find(|v| v.get("state").and_then(|s| s.as_str()) == Some("enabled"))
                })
                .and_then(|v| v.get("version_id"))
                .and_then(|v| v.as_str())
                .context("secret has no enabled version")?;
            VersionId::from_uuid(Uuid::parse_str(active_str)?)
        }
    };

    let sdk = SecretManagerClient::new(base_url, token)?;
    let payload = sdk
        .access_raw_payload(SecretRef {
            organization_id: org_id,
            secret_id,
            version_id: Some(version_id),
        })
        .await
        .map_err(|e| anyhow::anyhow!("secret reveal failed: {e}"))?;
    let utf8 = payload
        .expose_utf8()
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .to_string();
    Ok(utf8)
}

fn shell_quote_env_value(val: &str) -> String {
    let escaped = val.replace('\'', "'\"'\"'");
    format!("'{escaped}'")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_run_mappings_and_command() {
        let s1 = Uuid::now_v7();
        let s2 = Uuid::now_v7();
        let args: Vec<String> = vec![
            "--org".into(),
            "01900000-0000-7000-8000-000000000001".into(),
            "--map".into(),
            format!("DATABASE_URL={s1}"),
            "--map".into(),
            format!("API_KEY={s2}"),
            "--".into(),
            "cargo".into(),
            "test".into(),
        ];
        let spec = parse_run_args(&args, true).unwrap();
        assert_eq!(spec.mappings.len(), 2);
        assert_eq!(spec.mappings[0], ("DATABASE_URL".into(), s1));
        assert_eq!(spec.mappings[1], ("API_KEY".into(), s2));
        assert_eq!(spec.cmd, vec!["cargo", "test"]);
    }

    #[test]
    fn rejects_invalid_env_var_name() {
        let s1 = Uuid::now_v7();
        let args: Vec<String> = vec![
            "--map".into(),
            format!("BAD-NAME={s1}"),
            "--".into(),
            "echo".into(),
        ];
        assert!(parse_run_args(&args, true).is_err());
    }

    #[test]
    fn quotes_shell_values_safely() {
        assert_eq!(shell_quote_env_value("abc'def"), "'abc'\"'\"'def'");
    }
}
