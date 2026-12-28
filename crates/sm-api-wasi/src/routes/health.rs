//! Health, liveness, and readiness endpoints.

use crate::state::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;
use sm_repository::SystemRepo;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/health", get(health))
        .route("/health/live", get(live))
        .route("/health/ready", get(ready))
}

async fn health() -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "service": "wasm-secret-manager",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn live() -> impl IntoResponse {
    Json(json!({ "status": "live" }))
}

async fn ready(State(state): State<AppState>) -> Response {
    let mut conn = match state.connect().await {
        Ok(c) => c,
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "status": "not_ready", "reason": "database_unavailable" })),
            )
                .into_response();
        }
    };
    if SystemRepo.ping(&mut conn).await.is_err() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "not_ready", "reason": "database_ping_failed" })),
        )
            .into_response();
    }
    if state.kms.health_check().await.is_err() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "not_ready", "reason": "kms_unavailable" })),
        )
            .into_response();
    }
    let seal = SystemRepo.get_seal_status(&mut conn).await.ok();
    let seal_state = seal.as_ref().map(|s| s.state.as_str()).unwrap_or("unknown");

    let status_code = if seal.as_ref().is_some_and(|s| s.state.allows_data_plane()) {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    (
        status_code,
        Json(json!({
            "status": if status_code == StatusCode::OK { "ready" } else { "sealed" },
            "seal_state": seal_state,
            "kms_provider": state.kms.provider_id(),
        })),
    )
        .into_response()
}
