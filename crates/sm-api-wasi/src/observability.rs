//! Lightweight, zero-dependency Prometheus / OpenMetrics registry and HTTP structured
//! request observability middleware (`wasm32-wasip3` + native).
//!
//! Never logs Authorization headers, client certificates, or secret payloads.

use crate::state::AppState;
use axum::extract::{Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};
use std::time::Instant;

static GLOBAL_METRICS: OnceLock<MetricsRegistry> = OnceLock::new();

pub fn metrics() -> &'static MetricsRegistry {
    GLOBAL_METRICS.get_or_init(MetricsRegistry::new)
}

/// Process-local Prometheus metrics registry (safe on both native Tokio and `wasm32-wasip3`).
pub struct MetricsRegistry {
    http_requests: RwLock<BTreeMap<(String, u16), u64>>,
    http_duration_ms_sum: AtomicU64,
    http_duration_ms_count: AtomicU64,
    auth_success_total: AtomicU64,
    auth_mtls_bound_total: AtomicU64,
    auth_failures: RwLock<BTreeMap<String, u64>>,
    policy_decisions: RwLock<BTreeMap<(String, String), u64>>,
    audit_events_written_total: AtomicU64,
    secret_reveals_total: AtomicU64,
    credential_uses_total: AtomicU64,
    leases_issued_total: AtomicU64,
    leases_revoked_total: AtomicU64,
}

impl MetricsRegistry {
    fn new() -> Self {
        Self {
            http_requests: RwLock::new(BTreeMap::new()),
            http_duration_ms_sum: AtomicU64::new(0),
            http_duration_ms_count: AtomicU64::new(0),
            auth_success_total: AtomicU64::new(0),
            auth_mtls_bound_total: AtomicU64::new(0),
            auth_failures: RwLock::new(BTreeMap::new()),
            policy_decisions: RwLock::new(BTreeMap::new()),
            audit_events_written_total: AtomicU64::new(0),
            secret_reveals_total: AtomicU64::new(0),
            credential_uses_total: AtomicU64::new(0),
            leases_issued_total: AtomicU64::new(0),
            leases_revoked_total: AtomicU64::new(0),
        }
    }

    pub fn record_http_request(&self, method: &str, status: u16, duration_ms: u64) {
        if let Ok(mut map) = self.http_requests.write() {
            *map.entry((method.to_string(), status)).or_insert(0) += 1;
        }
        self.http_duration_ms_sum
            .fetch_add(duration_ms, Ordering::Relaxed);
        self.http_duration_ms_count.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_auth_success(&self, mtls_bound: bool) {
        self.auth_success_total.fetch_add(1, Ordering::Relaxed);
        if mtls_bound {
            self.auth_mtls_bound_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_auth_failure(&self, reason: &str) {
        if let Ok(mut map) = self.auth_failures.write() {
            *map.entry(reason.to_string()).or_insert(0) += 1;
        }
    }

    pub fn record_policy_decision(&self, action: &str, allowed: bool) {
        let decision = if allowed { "allow" } else { "deny" };
        if let Ok(mut map) = self.policy_decisions.write() {
            *map.entry((action.to_string(), decision.to_string()))
                .or_insert(0) += 1;
        }
        if allowed {
            match action {
                "secret.payload.access" => {
                    self.secret_reveals_total.fetch_add(1, Ordering::Relaxed);
                }
                "credential.use" => {
                    self.credential_uses_total.fetch_add(1, Ordering::Relaxed);
                }
                "lease.issue" => {
                    self.leases_issued_total.fetch_add(1, Ordering::Relaxed);
                }
                "lease.revoke" => {
                    self.leases_revoked_total.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
        }
    }

    pub fn record_audit_event_written(&self) {
        self.audit_events_written_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Render Prometheus text exposition format (`text/plain; version=0.0.4`).
    pub fn render_prometheus(&self, kms_provider: &str, quorum_sealed: bool) -> String {
        let mut out = String::with_capacity(2048);

        let _ = writeln!(
            out,
            "# HELP sm_service_info Secret Manager runtime build and KMS provider metadata."
        );
        let _ = writeln!(out, "# TYPE sm_service_info gauge");
        let _ = writeln!(
            out,
            "sm_service_info{{version=\"{}\",kms_provider=\"{}\"}} 1",
            env!("CARGO_PKG_VERSION"),
            escape_label(kms_provider),
        );

        let _ = writeln!(
            out,
            "# HELP sm_kms_quorum_sealed Whether the autonomous quorum KMS is currently sealed (1=sealed, 0=ready)."
        );
        let _ = writeln!(out, "# TYPE sm_kms_quorum_sealed gauge");
        let _ = writeln!(
            out,
            "sm_kms_quorum_sealed {}",
            if quorum_sealed { 1 } else { 0 }
        );

        let _ = writeln!(
            out,
            "# HELP sm_http_requests_total Total HTTP requests handled by method and status code."
        );
        let _ = writeln!(out, "# TYPE sm_http_requests_total counter");
        if let Ok(map) = self.http_requests.read() {
            for ((method, status), count) in map.iter() {
                let _ = writeln!(
                    out,
                    "sm_http_requests_total{{method=\"{}\",status=\"{status}\"}} {count}",
                    escape_label(method)
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP sm_http_request_duration_ms_sum Cumulative HTTP request handling duration in milliseconds."
        );
        let _ = writeln!(out, "# TYPE sm_http_request_duration_ms_sum counter");
        let _ = writeln!(
            out,
            "sm_http_request_duration_ms_sum {}",
            self.http_duration_ms_sum.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP sm_http_request_duration_ms_count Total timed HTTP requests."
        );
        let _ = writeln!(out, "# TYPE sm_http_request_duration_ms_count counter");
        let _ = writeln!(
            out,
            "sm_http_request_duration_ms_count {}",
            self.http_duration_ms_count.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP sm_auth_success_total Total successful OIDC authentications."
        );
        let _ = writeln!(out, "# TYPE sm_auth_success_total counter");
        let _ = writeln!(
            out,
            "sm_auth_success_total {}",
            self.auth_success_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP sm_auth_mtls_bound_total Total successful RFC 8705 mTLS certificate-bound authentications."
        );
        let _ = writeln!(out, "# TYPE sm_auth_mtls_bound_total counter");
        let _ = writeln!(
            out,
            "sm_auth_mtls_bound_total {}",
            self.auth_mtls_bound_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP sm_auth_failures_total Total authentication failures by reason."
        );
        let _ = writeln!(out, "# TYPE sm_auth_failures_total counter");
        if let Ok(map) = self.auth_failures.read() {
            for (reason, count) in map.iter() {
                let _ = writeln!(
                    out,
                    "sm_auth_failures_total{{reason=\"{}\"}} {count}",
                    escape_label(reason)
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP sm_policy_decisions_total Total RBAC/ABAC policy decisions by action and decision."
        );
        let _ = writeln!(out, "# TYPE sm_policy_decisions_total counter");
        if let Ok(map) = self.policy_decisions.read() {
            for ((action, decision), count) in map.iter() {
                let _ = writeln!(
                    out,
                    "sm_policy_decisions_total{{action=\"{}\",decision=\"{}\"}} {count}",
                    escape_label(action),
                    escape_label(decision)
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP sm_audit_events_written_total Total durable hash-chained audit events persisted."
        );
        let _ = writeln!(out, "# TYPE sm_audit_events_written_total counter");
        let _ = writeln!(
            out,
            "sm_audit_events_written_total {}",
            self.audit_events_written_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP sm_secret_reveals_total Total admitted raw secret reveal operations."
        );
        let _ = writeln!(out, "# TYPE sm_secret_reveals_total counter");
        let _ = writeln!(
            out,
            "sm_secret_reveals_total {}",
            self.secret_reveals_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP sm_credential_uses_total Total admitted opaque Harness broker credential uses."
        );
        let _ = writeln!(out, "# TYPE sm_credential_uses_total counter");
        let _ = writeln!(
            out,
            "sm_credential_uses_total {}",
            self.credential_uses_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP sm_leases_issued_total Total admitted dynamic credential leases issued."
        );
        let _ = writeln!(out, "# TYPE sm_leases_issued_total counter");
        let _ = writeln!(
            out,
            "sm_leases_issued_total {}",
            self.leases_issued_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP sm_leases_revoked_total Total admitted dynamic credential leases revoked."
        );
        let _ = writeln!(out, "# TYPE sm_leases_revoked_total counter");
        let _ = writeln!(
            out,
            "sm_leases_revoked_total {}",
            self.leases_revoked_total.load(Ordering::Relaxed)
        );

        out
    }
}

fn escape_label(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Extract sanitized client IP from reverse-proxy headers (`X-Forwarded-For` first hop or `X-Real-IP`).
pub fn extract_client_ip(headers: &axum::http::HeaderMap) -> Option<String> {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(first) = xff.split(',').next().map(str::trim)
        && !first.is_empty()
        && first.len() <= 64
    {
        return Some(first.to_string());
    }
    headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .map(ToOwned::to_owned)
}

/// Propagates/generates `X-Request-Id`, records Prometheus HTTP metrics, and logs structured
/// request metadata without ever logging Authorization headers, certificates, or bodies.
pub async fn observability_middleware(mut req: Request, next: Next) -> Response {
    let start = Instant::now();
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let client_ip = extract_client_ip(req.headers());

    let request_id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| uuid::Uuid::now_v7().to_string());

    if let Ok(hv) = HeaderValue::from_str(&request_id) {
        req.headers_mut()
            .insert(HeaderName::from_static("x-request-id"), hv);
    }

    let mut response = next.run(req).await;
    let status = response.status().as_u16();
    let latency_ms = start.elapsed().as_millis() as u64;

    if let Ok(hv) = HeaderValue::from_str(&request_id) {
        response
            .headers_mut()
            .insert(HeaderName::from_static("x-request-id"), hv);
    }

    metrics().record_http_request(&method, status, latency_ms);

    tracing::info!(
        request_id = %request_id,
        method = %method,
        path = %path,
        status = status,
        latency_ms = latency_ms,
        client_ip = client_ip.as_deref().unwrap_or("-"),
        "http request completed"
    );

    response
}

/// `GET /metrics` — Prometheus / OpenMetrics scrape endpoint.
///
/// If `SM_METRICS_TOKEN` is configured, requires `Authorization: Bearer <SM_METRICS_TOKEN>`.
pub async fn prometheus_metrics_handler(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Response {
    if let Some(ref expected) = state.config.metrics_token {
        let provided = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| {
                v.strip_prefix("Bearer ")
                    .or_else(|| v.strip_prefix("bearer "))
            })
            .map(str::trim);
        if provided != Some(expected.as_str()) {
            return (
                StatusCode::UNAUTHORIZED,
                [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                "unauthorized metrics scrape\n",
            )
                .into_response();
        }
    }

    let quorum_sealed = state.quorum_kms.as_ref().is_some_and(|q| q.status().sealed);
    let body = metrics().render_prometheus(state.kms.provider_id(), quorum_sealed);
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response()
}
