//! WASI 0.3 (P3 async) HTTP server and outbound client adapters.
//!
//! Bridges Axum routers to `wasip3::exports::http::handler::Guest` and provides
//! bounded, timeout-enforced outbound HTTP over `wasip3::http::client::send`.

#![cfg(target_arch = "wasm32")]

use std::time::Duration;

pub use axum::body::Body;
use axum::body::HttpBody;
pub use axum::http::Request;
use axum::http::Response;
use futures_concurrency::future::Race;
use tower::ServiceExt;
use wasip3::http::types::{self, ErrorCode};
use wasip3::http_compat::{
    http_from_wasi_request, http_from_wasi_response, http_into_wasi_request,
    http_into_wasi_response,
};

pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

fn duration_to_wasi_nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

/// Dispatch an incoming WASI 0.3 request through an Axum router.
pub async fn handle(
    router: axum::Router,
    request: types::Request,
) -> Result<types::Response, ErrorCode> {
    let request = http_from_wasi_request(request)?.map(Body::new);
    let response = router
        .oneshot(request)
        .await
        .unwrap_or_else(|never| match never {});
    http_into_wasi_response(response)
}

/// Send an outbound HTTP request over WASI 0.3 with [`DEFAULT_HTTP_TIMEOUT`].
pub async fn send(request: Request<Body>) -> Result<Response<Body>, ErrorCode> {
    send_with_timeout(request, DEFAULT_HTTP_TIMEOUT).await
}

/// Send an outbound HTTP request over WASI 0.3 with an explicit timeout.
pub async fn send_with_timeout(
    mut request: Request<Body>,
    timeout: Duration,
) -> Result<Response<Body>, ErrorCode> {
    if !request
        .headers()
        .contains_key(axum::http::header::CONTENT_LENGTH)
        && let Some(length) = request.body().size_hint().exact()
    {
        request.headers_mut().insert(
            axum::http::header::CONTENT_LENGTH,
            axum::http::HeaderValue::from(length),
        );
    }
    let request = http_into_wasi_request(request)?;
    let send_fut = async { wasip3::http::client::send(request).await };
    let timeout_fut = async {
        wasip3::clocks::monotonic_clock::wait_for(duration_to_wasi_nanos(timeout)).await;
        Err(ErrorCode::ConnectionReadTimeout)
    };
    let response = (send_fut, timeout_fut).race().await?;
    Ok(http_from_wasi_response(response)?.map(Body::new))
}

/// Read an HTTP response body with a bounded size limit and timeout.
pub async fn read_body_limited(
    response: Response<Body>,
    max_bytes: usize,
    timeout: Duration,
) -> Result<axum::body::Bytes, axum::Error> {
    let read_fut = async { axum::body::to_bytes(response.into_body(), max_bytes).await };
    let timeout_fut = async {
        wasip3::clocks::monotonic_clock::wait_for(duration_to_wasi_nanos(timeout)).await;
        Err(axum::Error::new(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "HTTP response body read timed out",
        )))
    };
    (read_fut, timeout_fut).race().await
}
