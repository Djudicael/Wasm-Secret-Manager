//! SOTA zero-dependency observability & alerting (`wasm32-wasip3` + native):
//! - W3C Trace Context (`traceparent`) propagation & child span generation.
//! - `X-Request-Id` correlation echoed on every response.
//! - Prometheus / OpenMetrics exposition with route-normalized `MatchedPath` labels and
//!   real latency histogram buckets (`le="5|25|100|500|2000|+Inf"`) for p50/p95/p99.
//! - HMAC-SHA256 signed outbound security alert webhooks (SSRF-safe, fail-open).
//!
//! Never logs Authorization headers, client certificates, or secret payloads.

use crate::state::AppState;
use axum::extract::{MatchedPath, Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use sm_core::{AuditEvent, SmError};
use sm_crypto::compute_keyed_mac;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};
use std::time::{Duration, Instant};
use url::Url;

static GLOBAL_METRICS: OnceLock<MetricsRegistry> = OnceLock::new();

const LATENCY_BUCKETS_MS: [u64; 5] = [5, 25, 100, 500, 2000];
const WEBHOOK_TIMEOUT: Duration = Duration::from_secs(2);

pub fn metrics() -> &'static MetricsRegistry {
    GLOBAL_METRICS.get_or_init(MetricsRegistry::new)
}

/// Process-local Prometheus metrics registry (safe on both native Tokio and `wasm32-wasip3`).
pub struct MetricsRegistry {
    /// Key: `(method, matched_route, status_code)` — bounded cardinality via Axum `MatchedPath`.
    http_requests: RwLock<BTreeMap<(String, String, u16), u64>>,
    /// Cumulative histogram buckets matching `LATENCY_BUCKETS_MS` + `+Inf`.
    http_duration_buckets: [AtomicU64; 6],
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
    webhooks_delivered_total: AtomicU64,
    webhooks_failed_total: AtomicU64,
}

impl MetricsRegistry {
    fn new() -> Self {
        Self {
            http_requests: RwLock::new(BTreeMap::new()),
            http_duration_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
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
            webhooks_delivered_total: AtomicU64::new(0),
            webhooks_failed_total: AtomicU64::new(0),
        }
    }

    pub fn record_http_request(&self, method: &str, route: &str, status: u16, duration_ms: u64) {
        if let Ok(mut map) = self.http_requests.write() {
            *map.entry((method.to_string(), route.to_string(), status))
                .or_insert(0) += 1;
        }
        for (idx, &bound) in LATENCY_BUCKETS_MS.iter().enumerate() {
            if duration_ms <= bound {
                self.http_duration_buckets[idx].fetch_add(1, Ordering::Relaxed);
            }
        }
        self.http_duration_buckets[LATENCY_BUCKETS_MS.len()].fetch_add(1, Ordering::Relaxed);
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

    pub fn record_webhook_delivery(&self, ok: bool) {
        if ok {
            self.webhooks_delivered_total
                .fetch_add(1, Ordering::Relaxed);
        } else {
            self.webhooks_failed_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Render Prometheus text exposition format (`text/plain; version=0.0.4`).
    pub fn render_prometheus(&self, kms_provider: &str, quorum_sealed: bool) -> String {
        let mut out = String::with_capacity(4096);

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
            "# HELP sm_http_requests_total Total HTTP requests handled by method, route template, and status code."
        );
        let _ = writeln!(out, "# TYPE sm_http_requests_total counter");
        if let Ok(map) = self.http_requests.read() {
            for ((method, route, status), count) in map.iter() {
                let _ = writeln!(
                    out,
                    "sm_http_requests_total{{method=\"{}\",route=\"{}\",status=\"{status}\"}} {count}",
                    escape_label(method),
                    escape_label(route),
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP sm_http_request_duration_ms HTTP request latency histogram in milliseconds."
        );
        let _ = writeln!(out, "# TYPE sm_http_request_duration_ms histogram");
        for (idx, &bound) in LATENCY_BUCKETS_MS.iter().enumerate() {
            let _ = writeln!(
                out,
                "sm_http_request_duration_ms_bucket{{le=\"{bound}\"}} {}",
                self.http_duration_buckets[idx].load(Ordering::Relaxed)
            );
        }
        let _ = writeln!(
            out,
            "sm_http_request_duration_ms_bucket{{le=\"+Inf\"}} {}",
            self.http_duration_buckets[LATENCY_BUCKETS_MS.len()].load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "sm_http_request_duration_ms_sum {}",
            self.http_duration_ms_sum.load(Ordering::Relaxed)
        );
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

        let _ = writeln!(
            out,
            "# HELP sm_webhooks_delivered_total Total HMAC-signed security webhook alerts delivered."
        );
        let _ = writeln!(out, "# TYPE sm_webhooks_delivered_total counter");
        let _ = writeln!(
            out,
            "sm_webhooks_delivered_total {}",
            self.webhooks_delivered_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP sm_webhooks_failed_total Total security webhook deliveries that failed."
        );
        let _ = writeln!(out, "# TYPE sm_webhooks_failed_total counter");
        let _ = writeln!(
            out,
            "sm_webhooks_failed_total {}",
            self.webhooks_failed_total.load(Ordering::Relaxed)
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

/// Parse incoming W3C `traceparent` (`00-<32hex>-<16hex>-<2hex>`) or generate a fresh trace ID.
/// Returns `(trace_id, child_traceparent_header)`.
pub fn resolve_w3c_trace_context(headers: &axum::http::HeaderMap) -> (String, String) {
    let incoming_trace_id = headers
        .get("traceparent")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_traceparent_trace_id);

    let trace_id = incoming_trace_id.unwrap_or_else(|| {
        let mut bytes = [0u8; 16];
        if getrandom::fill(&mut bytes).is_err() {
            bytes = *uuid::Uuid::now_v7().as_bytes();
        }
        hex::encode(bytes)
    });

    let mut span_bytes = [0u8; 8];
    if getrandom::fill(&mut span_bytes).is_err() {
        span_bytes.copy_from_slice(&uuid::Uuid::now_v7().as_bytes()[..8]);
    }
    let span_id = hex::encode(span_bytes);
    let traceparent = format!("00-{trace_id}-{span_id}-01");
    (trace_id, traceparent)
}

fn parse_traceparent_trace_id(raw: &str) -> Option<String> {
    let parts: Vec<&str> = raw.trim().split('-').collect();
    if parts.len() != 4 || parts[0].len() != 2 || parts[1].len() != 32 || parts[2].len() != 16 {
        return None;
    }
    let tid = parts[1].to_ascii_lowercase();
    if tid.bytes().all(|b| b.is_ascii_hexdigit()) && tid.bytes().any(|b| b != b'0') {
        Some(tid)
    } else {
        None
    }
}

/// Extract W3C `trace_id` previously injected by `observability_middleware`.
pub fn extract_trace_id(headers: &axum::http::HeaderMap) -> Option<String> {
    headers
        .get("traceparent")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_traceparent_trace_id)
}

/// Propagates/generates W3C `traceparent` + `X-Request-Id`, records Prometheus HTTP metrics
/// with route-normalized labels and latency histograms, and logs structured request metadata
/// without ever logging Authorization headers, certificates, or bodies.
pub async fn observability_middleware(mut req: Request, next: Next) -> Response {
    let start = Instant::now();
    let method = req.method().as_str().to_string();
    let route_label = req
        .extensions()
        .get::<MatchedPath>()
        .map(|mp| mp.as_str().to_string())
        .unwrap_or_else(|| "unmatched".to_string());
    let client_ip = extract_client_ip(req.headers());

    let request_id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| uuid::Uuid::now_v7().to_string());

    let (trace_id, traceparent) = resolve_w3c_trace_context(req.headers());

    if let Ok(hv) = HeaderValue::from_str(&request_id) {
        req.headers_mut()
            .insert(HeaderName::from_static("x-request-id"), hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&traceparent) {
        req.headers_mut()
            .insert(HeaderName::from_static("traceparent"), hv);
    }

    let mut response = next.run(req).await;
    let status = response.status().as_u16();
    let latency_ms = start.elapsed().as_millis() as u64;

    if let Ok(hv) = HeaderValue::from_str(&request_id) {
        response
            .headers_mut()
            .insert(HeaderName::from_static("x-request-id"), hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&traceparent) {
        response
            .headers_mut()
            .insert(HeaderName::from_static("traceparent"), hv);
    }

    metrics().record_http_request(&method, &route_label, status, latency_ms);

    tracing::info!(
        request_id = %request_id,
        trace_id = %trace_id,
        method = %method,
        route = %route_label,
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

// ---------------------------------------------------------------------------
// Real-time HMAC-SHA256 Signed Security Alert Webhooks
// ---------------------------------------------------------------------------

/// Validate a security webhook destination URL (HTTPS, loopback in dev, or `.internal:9080` mesh).
pub fn validate_webhook_url(raw: &str) -> Result<String, SmError> {
    let trimmed = raw.trim();
    let url = Url::parse(trimmed)
        .map_err(|_| SmError::InvalidInput("invalid webhook endpoint_url".into()))?;
    let loopback = url.host_str() == Some("localhost")
        || matches!(url.host(), Some(url::Host::Ipv4(ip)) if ip.is_loopback())
        || matches!(url.host(), Some(url::Host::Ipv6(ip)) if ip.is_loopback());
    let mesh = url.host_str().is_some_and(|h| h.ends_with(".internal")) && url.port() == Some(9080);
    if !(url.scheme() == "https" || (url.scheme() == "http" && (loopback || mesh)))
        || !url.username().is_empty()
        || url.password().is_some()
        || trimmed.len() > 1024
    {
        return Err(SmError::InvalidInput(
            "webhook endpoint_url must use HTTPS (or loopback/mesh in dev) without credentials"
                .into(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Check if an audit event matches any subscription pattern (`*`, `deny`, exact action, or `prefix.*`).
pub fn webhook_pattern_matches(patterns: &[String], event: &AuditEvent) -> bool {
    for raw in patterns {
        let p = raw.trim();
        if p == "*" {
            return true;
        }
        if p.eq_ignore_ascii_case("deny") && event.decision == sm_core::AuditDecision::Deny {
            return true;
        }
        if let Some(prefix) = p.strip_suffix(".*") {
            if event.action.starts_with(prefix) {
                return true;
            }
        } else if p == event.action {
            return true;
        }
    }
    false
}

/// Deliver an HMAC-SHA256 signed security webhook alert (`X-SM-Signature-256: sha256=<hex>`).
/// Fail-open on transport errors so downstream SIEM/Slack outages never block secret operations.
pub async fn deliver_signed_webhook(endpoint_url: &str, signing_secret: &str, event: &AuditEvent) {
    let Ok(payload) = serde_json::to_vec(&serde_json::json!({
        "schema": "sm-security-webhook/v1",
        "event": event,
    })) else {
        return;
    };
    let sig_hex = compute_keyed_mac(signing_secret.as_bytes(), "sm-webhook-v1", &payload);
    let sig_header = format!("sha256={sig_hex}");
    let event_id = event.event_id.to_string();
    let trace_id = event.trace_id.as_deref().unwrap_or("");

    let ok = send_webhook_http(endpoint_url, &sig_header, &event_id, trace_id, payload)
        .await
        .is_ok();
    metrics().record_webhook_delivery(ok);
    if !ok {
        tracing::warn!(
            endpoint = %endpoint_url,
            event_id = %event_id,
            "security webhook delivery failed (fail-open)"
        );
    }
}

#[cfg(not(target_arch = "wasm32"))]
async fn send_webhook_http(
    url: &str,
    signature: &str,
    event_id: &str,
    trace_id: &str,
    body: Vec<u8>,
) -> Result<(), SmError> {
    let client = reqwest::Client::builder()
        .timeout(WEBHOOK_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| SmError::Unavailable("webhook client build error".into()))?;
    let mut req = client
        .post(url)
        .header("Content-Type", "application/json")
        .header("X-SM-Signature-256", signature)
        .header("X-SM-Event-Id", event_id)
        .body(body);
    if !trace_id.is_empty() {
        req = req.header("X-SM-Trace-Id", trace_id);
    }
    let resp = req
        .send()
        .await
        .map_err(|_| SmError::Unavailable("webhook unreachable".into()))?;
    if !resp.status().is_success() {
        return Err(SmError::Unavailable("webhook non-2xx".into()));
    }
    Ok(())
}

#[cfg(target_arch = "wasm32")]
async fn send_webhook_http(
    url: &str,
    signature: &str,
    event_id: &str,
    trace_id: &str,
    body: Vec<u8>,
) -> Result<(), SmError> {
    let mut builder = sm_wasi_http::Request::post(url)
        .header("Content-Type", "application/json")
        .header("X-SM-Signature-256", signature)
        .header("X-SM-Event-Id", event_id);
    if !trace_id.is_empty() {
        builder = builder.header("X-SM-Trace-Id", trace_id);
    }
    let req = builder
        .body(sm_wasi_http::Body::from(body))
        .map_err(|_| SmError::Unavailable("invalid webhook request".into()))?;
    let resp = sm_wasi_http::send_with_timeout(req, WEBHOOK_TIMEOUT)
        .await
        .map_err(|_| SmError::Unavailable("webhook unreachable".into()))?;
    if !resp.status().is_success() {
        return Err(SmError::Unavailable("webhook non-2xx".into()));
    }
    Ok(())
}
