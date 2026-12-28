//! HTTP error mapping — stable problem codes, redacted messages, never leaks secrets.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use sm_core::SmError;

pub struct ApiError {
    pub inner: SmError,
    pub request_id: String,
}

impl ApiError {
    pub fn new(inner: SmError, request_id: impl Into<String>) -> Self {
        Self {
            inner,
            request_id: request_id.into(),
        }
    }
}

impl From<SmError> for ApiError {
    fn from(inner: SmError) -> Self {
        Self {
            inner,
            request_id: uuid::Uuid::now_v7().to_string(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = match &self.inner {
            SmError::Unauthenticated(_) => StatusCode::UNAUTHORIZED,
            SmError::Forbidden(_) => StatusCode::FORBIDDEN,
            SmError::NotFound(_) => StatusCode::NOT_FOUND,
            SmError::Conflict(_) => StatusCode::CONFLICT,
            SmError::PreconditionFailed(_) => StatusCode::PRECONDITION_FAILED,
            SmError::QuotaExceeded(_) => StatusCode::TOO_MANY_REQUESTS,
            SmError::InvalidInput(_) => StatusCode::BAD_REQUEST,
            SmError::Sealed(_) | SmError::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            SmError::ProviderUncertain(_) => StatusCode::BAD_GATEWAY,
            SmError::CryptoIntegrity(_) | SmError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };

        if status.is_server_error() {
            tracing::error!(
                request_id = %self.request_id,
                code = self.inner.problem_code(),
                detail = %self.inner,
                "request failed with server error"
            );
        }

        let body = Json(json!({
            "code": self.inner.problem_code(),
            "error": self.inner.public_message(),
            "request_id": self.request_id,
        }));
        (status, body).into_response()
    }
}
