//! Runtime configuration and shared Axum `AppState`.

use sm_authn_oidc::{MtlsConfig, OidcConfig, OidcVerifier};
use sm_core::SmError;
use sm_crypto::{DevLocalKms, HttpKmsProvider, KmsProvider};
use sm_repository::Connection;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub database_url: String,
    pub oidc_issuer: String,
    pub oidc_jwks_uri: String,
    pub oidc_audience: String,
    pub oidc_allowed_issuers: Vec<String>,
    pub mtls: MtlsConfig,
    pub kms_provider: String,
    pub kms_endpoint: Option<String>,
    pub kms_auth_token: Option<String>,
    pub dev_kms_key_hex: Option<String>,
    pub environment: String,
    pub max_payload_bytes: usize,
    pub cors_allowed_origins: Vec<String>,
}

impl AppConfig {
    pub fn from_env() -> Result<Self, SmError> {
        let database_url = std::env::var("SM_DATABASE_URL")
            .unwrap_or_else(|_| "postgresql://localhost:5432/secret_manager?sslmode=prefer".into());
        let oidc_issuer =
            std::env::var("SM_OIDC_ISSUER").unwrap_or_else(|_| "http://localhost:8080/oidc".into());
        let oidc_jwks_uri = std::env::var("SM_OIDC_JWKS_URI")
            .unwrap_or_else(|_| format!("{}/jwks", oidc_issuer.trim_end_matches('/')));
        let oidc_audience =
            std::env::var("SM_OIDC_AUDIENCE").unwrap_or_else(|_| "secret-manager".into());
        let oidc_allowed_issuers = std::env::var("SM_OIDC_ALLOWED_ISSUERS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        let mtls = MtlsConfig {
            trust_proxy_cert_header: std::env::var("SM_MTLS_TRUST_PROXY_CERT_HEADER")
                .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
                .unwrap_or(false),
            cert_header_name: std::env::var("SM_MTLS_CERT_HEADER")
                .ok()
                .map(|v| v.trim().to_ascii_lowercase())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "client-cert".into()),
            verify_header_name: std::env::var("SM_MTLS_VERIFY_HEADER")
                .ok()
                .map(|v| v.trim().to_ascii_lowercase())
                .filter(|v| !v.is_empty()),
            require_bound_tokens: std::env::var("SM_MTLS_REQUIRE_BOUND_TOKENS")
                .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
                .unwrap_or(false),
        };
        let kms_provider = std::env::var("SM_KMS_PROVIDER").unwrap_or_else(|_| "dev-local".into());
        let kms_endpoint = std::env::var("SM_KMS_ENDPOINT")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let kms_auth_token = std::env::var("SM_KMS_AUTH_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let dev_kms_key_hex = std::env::var("SM_DEV_KMS_KEY_HEX")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let environment = std::env::var("SM_ENVIRONMENT").unwrap_or_else(|_| "development".into());
        let max_payload_bytes = std::env::var("SM_MAX_PAYLOAD_BYTES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(65_536);
        let cors_allowed_origins = std::env::var("SM_CORS_ALLOWED_ORIGINS")
            .unwrap_or_else(|_| "http://localhost:3009".into())
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();

        Ok(Self {
            database_url,
            oidc_issuer,
            oidc_jwks_uri,
            oidc_audience,
            oidc_allowed_issuers,
            mtls,
            kms_provider,
            kms_endpoint,
            kms_auth_token,
            dev_kms_key_hex,
            environment,
            max_payload_bytes,
            cors_allowed_origins,
        })
    }
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub db_config: Arc<wasi_pg_client::Config>,
    pub oidc: OidcVerifier,
    pub kms: Arc<dyn KmsProvider>,
}

impl AppState {
    pub fn from_config(config: AppConfig) -> Result<Self, SmError> {
        let db_config = wasi_pg_client::Config::from_uri(&config.database_url)
            .map_err(|e| SmError::InvalidInput(format!("invalid SM_DATABASE_URL: {e}")))?;

        let oidc = OidcVerifier::new(OidcConfig {
            primary_issuer: config.oidc_issuer.clone(),
            allowed_issuers: config.oidc_allowed_issuers.clone(),
            jwks_uri: config.oidc_jwks_uri.clone(),
            expected_audience: config.oidc_audience.clone(),
        })?;

        let kms: Arc<dyn KmsProvider> = match config.kms_provider.as_str() {
            "dev-local" => {
                if config.environment.eq_ignore_ascii_case("production") {
                    return Err(SmError::InvalidInput(
                        "dev-local KMS provider is forbidden in production".into(),
                    ));
                }
                let hex = config
                    .dev_kms_key_hex
                    .as_deref()
                    .unwrap_or("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
                Arc::new(DevLocalKms::from_hex(hex)?)
            }
            "http" => {
                let endpoint = config.kms_endpoint.clone().ok_or_else(|| {
                    SmError::InvalidInput(
                        "SM_KMS_ENDPOINT is required for SM_KMS_PROVIDER=http".into(),
                    )
                })?;
                let token = config.kms_auth_token.clone().ok_or_else(|| {
                    SmError::InvalidInput(
                        "SM_KMS_AUTH_TOKEN is required for SM_KMS_PROVIDER=http".into(),
                    )
                })?;
                Arc::new(HttpKmsProvider::new(endpoint, token)?)
            }
            other => {
                return Err(SmError::InvalidInput(format!(
                    "unsupported SM_KMS_PROVIDER: {other}"
                )));
            }
        };

        Ok(Self {
            config: Arc::new(config),
            db_config: Arc::new(db_config),
            oidc,
            kms,
        })
    }

    pub async fn connect(&self) -> Result<Connection, SmError> {
        Connection::connect(&self.db_config).await
    }
}
