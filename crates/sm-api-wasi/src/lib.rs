//! Enterprise WASM Secret Manager — HTTP API component (`wasm32-wasip3` + native).
//!
//! Exports `wasip3::exports::http::handler::Guest` on `wasm32-wasip3` and builds
//! the exact same Axum router for both WASI and native execution.

pub mod auth;
pub mod error;
pub mod observability;
pub mod routes;
pub mod state;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderName, HeaderValue, Method, header};
use axum::middleware::{self, Next};
use axum::response::Response;
use state::{AppConfig, AppState};
use tower_http::cors::CorsLayer;

pub fn app_router() -> Router {
    let config = AppConfig::from_env().expect("valid SM_* environment configuration");
    app_router_with_config(config)
}

pub fn app_router_with_config(config: AppConfig) -> Router {
    let state = AppState::from_config(config).expect("failed to initialize AppState");
    build_router(state)
}

pub fn build_router(state: AppState) -> Router {
    let allowed_origins: Vec<HeaderValue> = state
        .config
        .cors_allowed_origins
        .iter()
        .filter_map(|o| HeaderValue::from_str(o).ok())
        .collect();

    let cors = if allowed_origins.is_empty() {
        CorsLayer::new()
    } else {
        CorsLayer::new()
            .allow_origin(allowed_origins)
            .allow_methods([
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::PATCH,
                Method::DELETE,
                Method::OPTIONS,
            ])
            .allow_headers([
                header::AUTHORIZATION,
                header::CONTENT_TYPE,
                HeaderName::from_static("x-request-id"),
                HeaderName::from_static("traceparent"),
                HeaderName::from_static("idempotency-key"),
                HeaderName::from_static("if-match"),
            ])
            .expose_headers([
                HeaderName::from_static("x-request-id"),
                HeaderName::from_static("traceparent"),
            ])
    };

    Router::new()
        .route(
            "/metrics",
            axum::routing::get(observability::prometheus_metrics_handler),
        )
        .merge(routes::health::router())
        .merge(routes::orgs::router())
        .merge(routes::secrets::router())
        .merge(routes::iam::router())
        .merge(routes::broker::router())
        .merge(routes::leases::router())
        .merge(routes::audit_system::router())
        .merge(routes::governance::router())
        .with_state(state)
        .layer(DefaultBodyLimit::max(1024 * 1024)) // 1 MiB global ceiling
        .layer(middleware::from_fn(security_headers_middleware))
        .layer(middleware::from_fn(observability::observability_middleware))
        .layer(cors)
}

async fn security_headers_middleware(req: axum::extract::Request, next: Next) -> Response {
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    response
}

#[cfg(target_arch = "wasm32")]
fn cached_router() -> &'static Router {
    static ROUTER: std::sync::OnceLock<Router> = std::sync::OnceLock::new();
    ROUTER.get_or_init(|| {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            )
            .try_init();
        app_router()
    })
}

#[cfg(target_arch = "wasm32")]
wasip3::http::service::export!(HttpServer);

#[cfg(target_arch = "wasm32")]
struct HttpServer;

#[cfg(target_arch = "wasm32")]
impl wasip3::exports::http::handler::Guest for HttpServer {
    async fn handle(
        request: wasip3::http::types::Request,
    ) -> Result<wasip3::http::types::Response, wasip3::http::types::ErrorCode> {
        sm_wasi_http::handle(cached_router().clone(), request).await
    }
}
