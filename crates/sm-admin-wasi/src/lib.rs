//! WASI 0.3 admin frontend server for Enterprise WASM Secret Manager.
//! Serves the pre-built `front/admin/dist` SPA entirely from compile-time embedded assets.

use axum::Router;
use axum::body::Body;
use axum::extract::Path;
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

const ADMIN_INDEX_HTML: &str = include_str!("../../../front/admin/dist/index.html");
const ADMIN_BUNDLE_JS: &[u8] = include_bytes!("../../../front/admin/dist/js/index.js");
const ADMIN_BUNDLE_CSS: &[u8] = include_bytes!("../../../front/admin/dist/style/bundle.css");

const CACHE_IMMUTABLE: &str = "public, max-age=31536000, immutable";
const CACHE_UNHASHED: &str = "public, max-age=300";
const ADMIN_CSP: &str = "default-src 'self'; script-src 'self'; style-src-elem 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self';";

pub fn app_router() -> Router {
    Router::new()
        .route("/", get(index_handler))
        .route("/index.html", get(index_handler))
        .route("/js/{*path}", get(js_handler))
        .route("/style/{*path}", get(css_handler))
        .route("/{*path}", get(spa_fallback_handler))
}

async fn index_handler() -> Response {
    let mut response = axum::response::Html(ADMIN_INDEX_HTML).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(ADMIN_CSP),
    );
    response
}

async fn spa_fallback_handler(Path(path): Path<String>) -> Response {
    if is_spa_path(&path) {
        index_handler().await
    } else {
        (StatusCode::NOT_FOUND, "not found").into_response()
    }
}

async fn js_handler(Path(path): Path<String>) -> Response {
    if is_hashed_js(&path) {
        static_asset(
            "text/javascript; charset=utf-8",
            ADMIN_BUNDLE_JS,
            CACHE_IMMUTABLE,
        )
    } else if path == "index.js" {
        static_asset(
            "text/javascript; charset=utf-8",
            ADMIN_BUNDLE_JS,
            CACHE_UNHASHED,
        )
    } else {
        (StatusCode::NOT_FOUND, "not found").into_response()
    }
}

async fn css_handler(Path(path): Path<String>) -> Response {
    if is_hashed_css(&path) {
        static_asset("text/css; charset=utf-8", ADMIN_BUNDLE_CSS, CACHE_IMMUTABLE)
    } else if matches!(path.as_str(), "bundle.css" | "main.css") {
        static_asset("text/css; charset=utf-8", ADMIN_BUNDLE_CSS, CACHE_UNHASHED)
    } else {
        (StatusCode::NOT_FOUND, "not found").into_response()
    }
}

fn static_asset(
    content_type: &'static str,
    body: &'static [u8],
    cache_control: &'static str,
) -> Response {
    let mut response = Response::new(Body::from(body));
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(cache_control),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

fn is_hex_hash(s: &str) -> bool {
    (6..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_hashed_js(path: &str) -> bool {
    path.rsplit('/')
        .next()
        .and_then(|f| f.strip_prefix("index."))
        .and_then(|r| r.strip_suffix(".js"))
        .is_some_and(is_hex_hash)
}

fn is_hashed_css(path: &str) -> bool {
    path.rsplit('/')
        .next()
        .and_then(|f| f.strip_prefix("bundle."))
        .and_then(|r| r.strip_suffix(".css"))
        .is_some_and(is_hex_hash)
}

fn is_spa_path(path: &str) -> bool {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        return true;
    }
    let segments: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    if segments.last().is_some_and(|s| s.contains('.')) {
        return false;
    }
    !matches!(
        segments[0],
        "v1" | "api" | "oidc" | "realms" | ".well-known" | "health" | "js" | "style"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spa_fallback_excludes_api_and_files() {
        assert!(is_spa_path("secrets"));
        assert!(is_spa_path("secrets/123"));
        assert!(is_spa_path("runs"));
        assert!(!is_spa_path("v1/organizations"));
        assert!(!is_spa_path("health/ready"));
        assert!(!is_spa_path("oidc/authorize"));
        assert!(!is_spa_path("favicon.ico"));
    }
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
