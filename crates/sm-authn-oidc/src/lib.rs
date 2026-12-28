//! OIDC access-token verification for OpenID Connect WASI Hub (`[REQ ID-01..04]`).
//!
//! - Validates Ed25519 (`EdDSA`) and post-quantum `ML-DSA-65` JWT signatures directly in pure Rust.
//! - Rejects OIDC ID tokens (`nonce` / `at_hash` / wrong `typ`), wrong issuer, wrong audience,
//!   expired or not-yet-valid tokens, and unsupported algorithms.
//! - Extracts RFC 8693 `act` (actor) and `run_id` delegation claims for Harness integration.
//! - Fetches JWKS over `sm-wasi-http` on `wasm32-wasip3` and `reqwest` on native, with strict
//!   URL validation (HTTPS, loopback, or node-local `.internal:9080` mesh) to prevent SSRF.

pub mod mtls;

pub use mtls::{
    MtlsConfig, compute_x5t_s256, decode_certificate_header, verify_certificate_binding,
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use jiff::Timestamp;
use ml_dsa::{MlDsa65, Signature as MlDsaSignature, VerifyingKey as MlDsaVerifyingKey};
use serde::Deserialize;
use signature::Verifier;
use sm_core::{OrganizationId, RunId, SmError};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use url::Url;

const MAX_JWKS_BYTES: usize = 65_536;
const JWKS_CACHE_TTL: Duration = Duration::from_secs(300);
const JWKS_MIN_REFRESH_INTERVAL: Duration = Duration::from_secs(30);
const CLOCK_SKEW_SECS: i64 = 30;
const ML_DSA_65_PUB_LEN: usize = 1952;

#[derive(Debug, Clone)]
pub struct OidcConfig {
    pub primary_issuer: String,
    pub allowed_issuers: Vec<String>,
    pub jwks_uri: String,
    pub expected_audience: String,
}

#[derive(Debug, Clone)]
pub struct VerifiedIdentity {
    pub issuer: String,
    pub subject: String,
    pub client_id: Option<String>,
    pub actor_subject: Option<String>,
    pub run_id: Option<RunId>,
    pub org_id: Option<OrganizationId>,
    pub scopes: Vec<String>,
    pub display_name: Option<String>,
    /// RFC 8705 §3.1 confirmation thumbprint (`cnf["x5t#S256"]`), if present on the JWT.
    pub cnf_x5t_s256: Option<String>,
}

#[derive(Clone)]
pub enum JwkPublicKey {
    Ed25519(EdVerifyingKey),
    MlDsa65(Box<MlDsaVerifyingKey<MlDsa65>>),
}

struct CachedJwks {
    keys: HashMap<String, JwkPublicKey>,
    fetched_at: Instant,
}

#[derive(Clone)]
pub struct OidcVerifier {
    config: Arc<OidcConfig>,
    cache: Arc<RwLock<Option<CachedJwks>>>,
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    typ: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ActorClaim {
    sub: String,
}

#[derive(Debug, Deserialize)]
struct ConfirmationClaim {
    #[serde(rename = "x5t#S256", default)]
    x5t_s256: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AccessTokenClaims {
    iss: String,
    sub: String,
    #[serde(default)]
    aud: Option<AudienceClaim>,
    exp: i64,
    #[serde(default)]
    nbf: Option<i64>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    scp: Option<Vec<String>>,
    #[serde(default)]
    act: Option<ActorClaim>,
    #[serde(default)]
    cnf: Option<ConfirmationClaim>,
    #[serde(default)]
    run_id: Option<String>,
    #[serde(default)]
    org_id: Option<String>,
    #[serde(default)]
    preferred_username: Option<String>,
    #[serde(default)]
    email: Option<String>,
    // ID-token-only claims used to reject misused ID tokens (`[REQ ID-01]`)
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    at_hash: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum AudienceClaim {
    Single(String),
    Multiple(Vec<String>),
}

impl AudienceClaim {
    fn contains(&self, target: &str) -> bool {
        match self {
            Self::Single(s) => s == target,
            Self::Multiple(list) => list.iter().any(|s| s == target),
        }
    }
}

/// Validate that an OIDC / JWKS URL is HTTPS, loopback (dev), or node-local mesh (`.internal:9080`).
pub fn validate_oidc_url(raw: &str) -> Result<Url, SmError> {
    let url = Url::parse(raw).map_err(|_| SmError::InvalidInput("invalid OIDC URL".into()))?;
    let loopback = url.host_str() == Some("localhost")
        || matches!(url.host(), Some(url::Host::Ipv4(ip)) if ip.is_loopback())
        || matches!(url.host(), Some(url::Host::Ipv6(ip)) if ip.is_loopback());
    let mesh = is_node_local_mesh(&url);
    let scheme_ok = url.scheme() == "https" || (url.scheme() == "http" && (loopback || mesh));
    if raw.len() > 2048
        || url.host().is_none()
        || !scheme_ok
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(SmError::InvalidInput(
            "OIDC URL violates allowed transport policy".into(),
        ));
    }
    Ok(url)
}

fn is_node_local_mesh(url: &Url) -> bool {
    let Some(host) = url.host_str().and_then(|h| h.strip_suffix(".internal")) else {
        return false;
    };
    let labels: Vec<_> = host.split('.').collect();
    url.port() == Some(9080)
        && labels.len() == 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Parse a JWKS JSON document into Ed25519 and ML-DSA-65 verification keys.
/// Rejects private key fields, duplicate `kid`s, and oversized documents.
pub fn parse_jwks(document: &[u8]) -> Result<HashMap<String, JwkPublicKey>, SmError> {
    if document.len() > MAX_JWKS_BYTES {
        return Err(SmError::Unavailable(
            "JWKS document exceeds size limit".into(),
        ));
    }
    let value: serde_json::Value = serde_json::from_slice(document)
        .map_err(|_| SmError::Unavailable("invalid JWKS JSON".into()))?;
    let list = value
        .get("keys")
        .and_then(|v| v.as_array())
        .ok_or_else(|| SmError::Unavailable("JWKS missing keys array".into()))?;
    if list.is_empty() || list.len() > 32 {
        return Err(SmError::Unavailable("JWKS key count out of bounds".into()));
    }

    let mut seen_kids = HashSet::new();
    let mut keys = HashMap::new();

    for raw in list {
        if !raw.is_object()
            || ["d", "k", "p", "q", "dp", "dq", "qi", "oth", "priv"]
                .iter()
                .any(|f| raw.get(f).is_some())
        {
            return Err(SmError::Unavailable(
                "JWKS contains forbidden private key material".into(),
            ));
        }
        if raw.get("use").is_some_and(|v| v != "sig") {
            continue;
        }
        let Some(kid) = raw.get("kid").and_then(|v| v.as_str()) else {
            continue;
        };
        if kid.is_empty() || kid.len() > 64 || !seen_kids.insert(kid.to_string()) {
            return Err(SmError::Unavailable(
                "JWKS contains invalid or duplicate kid".into(),
            ));
        }

        match raw.get("kty").and_then(|v| v.as_str()) {
            Some("OKP") => {
                if raw.get("crv").and_then(|v| v.as_str()) != Some("Ed25519") {
                    continue;
                }
                let Some(x_b64) = raw.get("x").and_then(|v| v.as_str()) else {
                    continue;
                };
                let x_bytes = URL_SAFE_NO_PAD
                    .decode(x_b64)
                    .map_err(|_| SmError::Unavailable("invalid Ed25519 JWK x".into()))?;
                let arr: [u8; 32] = x_bytes
                    .try_into()
                    .map_err(|_| SmError::Unavailable("invalid Ed25519 key length".into()))?;
                let vk = EdVerifyingKey::from_bytes(&arr)
                    .map_err(|_| SmError::Unavailable("invalid Ed25519 public key".into()))?;
                keys.insert(kid.to_string(), JwkPublicKey::Ed25519(vk));
            }
            Some("AKP") => {
                if raw.get("alg").and_then(|v| v.as_str()) != Some("ML-DSA-65") {
                    continue;
                }
                let Some(pub_b64) = raw.get("pub").and_then(|v| v.as_str()) else {
                    continue;
                };
                let pub_bytes = URL_SAFE_NO_PAD
                    .decode(pub_b64)
                    .map_err(|_| SmError::Unavailable("invalid ML-DSA-65 JWK pub".into()))?;
                if pub_bytes.len() != ML_DSA_65_PUB_LEN {
                    return Err(SmError::Unavailable("invalid ML-DSA-65 key length".into()));
                }
                let vk = MlDsaVerifyingKey::<MlDsa65>::decode(
                    pub_bytes
                        .as_slice()
                        .try_into()
                        .map_err(|_| SmError::Unavailable("ML-DSA-65 key slice error".into()))?,
                );
                keys.insert(kid.to_string(), JwkPublicKey::MlDsa65(Box::new(vk)));
            }
            _ => continue,
        }
    }

    Ok(keys)
}

impl OidcVerifier {
    pub fn new(config: OidcConfig) -> Result<Self, SmError> {
        validate_oidc_url(&config.primary_issuer)?;
        validate_oidc_url(&config.jwks_uri)?;
        for iss in &config.allowed_issuers {
            validate_oidc_url(iss)?;
        }
        Ok(Self {
            config: Arc::new(config),
            cache: Arc::new(RwLock::new(None)),
        })
    }

    /// Create a verifier preloaded with static keys (useful for unit and integration tests).
    pub fn with_static_keys(config: OidcConfig, keys: HashMap<String, JwkPublicKey>) -> Self {
        Self {
            config: Arc::new(config),
            cache: Arc::new(RwLock::new(Some(CachedJwks {
                keys,
                fetched_at: Instant::now(),
            }))),
        }
    }

    fn is_issuer_allowed(&self, iss: &str) -> bool {
        iss == self.config.primary_issuer || self.config.allowed_issuers.iter().any(|a| a == iss)
    }

    async fn resolve_key(&self, kid: &str) -> Result<JwkPublicKey, SmError> {
        // Fast path: check cached keys
        let should_refresh = {
            let guard = self.cache.read().unwrap();
            match guard.as_ref() {
                Some(cached) => {
                    if let Some(key) = cached.keys.get(kid)
                        && cached.fetched_at.elapsed() < JWKS_CACHE_TTL
                    {
                        return Ok(key.clone());
                    }
                    cached.fetched_at.elapsed() >= JWKS_MIN_REFRESH_INTERVAL
                }
                None => true,
            }
        };

        if should_refresh {
            let raw = fetch_jwks(&self.config.jwks_uri).await?;
            let parsed = parse_jwks(&raw)?;
            let mut guard = self.cache.write().unwrap();
            *guard = Some(CachedJwks {
                keys: parsed,
                fetched_at: Instant::now(),
            });
        }

        let guard = self.cache.read().unwrap();
        guard
            .as_ref()
            .and_then(|c| c.keys.get(kid).cloned())
            .ok_or_else(|| SmError::Unauthenticated("unknown signing key id".into()))
    }

    /// Verify a Bearer JWT access token and return the verified identity claims.
    pub async fn verify_access_token(&self, token: &str) -> Result<VerifiedIdentity, SmError> {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return Err(SmError::Unauthenticated("malformed JWT".into()));
        }
        let signing_input = format!("{}.{}", parts[0], parts[1]);

        let header_bytes = URL_SAFE_NO_PAD
            .decode(parts[0])
            .map_err(|_| SmError::Unauthenticated("invalid JWT header encoding".into()))?;
        let header: JwtHeader = serde_json::from_slice(&header_bytes)
            .map_err(|_| SmError::Unauthenticated("invalid JWT header JSON".into()))?;

        // Reject unsupported algorithms (never accept alg=none or symmetric HS*)
        if !matches!(header.alg.as_str(), "EdDSA" | "ML-DSA-65") {
            return Err(SmError::Unauthenticated("unsupported JWT algorithm".into()));
        }
        // Reject explicit ID token typ if present
        if let Some(ref typ) = header.typ
            && typ.eq_ignore_ascii_case("id+jwt")
        {
            return Err(SmError::Unauthenticated(
                "ID tokens are not accepted".into(),
            ));
        }

        let kid = header
            .kid
            .as_deref()
            .filter(|k| !k.is_empty())
            .ok_or_else(|| SmError::Unauthenticated("JWT missing kid header".into()))?;

        let sig_bytes = URL_SAFE_NO_PAD
            .decode(parts[2])
            .map_err(|_| SmError::Unauthenticated("invalid JWT signature encoding".into()))?;

        let key = self.resolve_key(kid).await?;
        verify_signature(&header.alg, &key, signing_input.as_bytes(), &sig_bytes)?;

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(parts[1])
            .map_err(|_| SmError::Unauthenticated("invalid JWT payload encoding".into()))?;
        let claims: AccessTokenClaims = serde_json::from_slice(&payload_bytes)
            .map_err(|_| SmError::Unauthenticated("invalid JWT claims JSON".into()))?;

        // Reject OIDC ID tokens (`[REQ ID-01]`)
        if claims.nonce.is_some() || claims.at_hash.is_some() {
            return Err(SmError::Unauthenticated(
                "OIDC ID tokens are not accepted on API endpoints".into(),
            ));
        }

        if !self.is_issuer_allowed(&claims.iss) {
            return Err(SmError::Unauthenticated("untrusted token issuer".into()));
        }

        let aud_ok = claims
            .aud
            .as_ref()
            .is_some_and(|a| a.contains(&self.config.expected_audience));
        if !aud_ok {
            return Err(SmError::Unauthenticated("token audience mismatch".into()));
        }

        let now = Timestamp::now().as_second();
        if claims.exp + CLOCK_SKEW_SECS < now {
            return Err(SmError::Unauthenticated("token expired".into()));
        }
        if let Some(nbf) = claims.nbf
            && nbf - CLOCK_SKEW_SECS > now
        {
            return Err(SmError::Unauthenticated("token not yet valid".into()));
        }

        if claims.sub.trim().is_empty() {
            return Err(SmError::Unauthenticated("token missing subject".into()));
        }

        let mut scopes = Vec::new();
        if let Some(scope_str) = claims.scope {
            scopes.extend(scope_str.split_whitespace().map(ToOwned::to_owned));
        }
        if let Some(scp_list) = claims.scp {
            scopes.extend(scp_list);
        }

        let run_id = match claims.run_id {
            Some(ref raw) => Some(RunId::from_uuid(
                uuid::Uuid::parse_str(raw)
                    .map_err(|_| SmError::Unauthenticated("invalid run_id claim".into()))?,
            )),
            None => None,
        };

        let org_id = match claims.org_id {
            Some(ref raw) => Some(OrganizationId::from_uuid(
                uuid::Uuid::parse_str(raw)
                    .map_err(|_| SmError::Unauthenticated("invalid org_id claim".into()))?,
            )),
            None => None,
        };

        Ok(VerifiedIdentity {
            issuer: claims.iss,
            subject: claims.sub,
            client_id: claims.client_id,
            actor_subject: claims.act.map(|a| a.sub),
            run_id,
            org_id,
            scopes,
            display_name: claims.preferred_username.or(claims.email),
            cnf_x5t_s256: claims
                .cnf
                .and_then(|c| c.x5t_s256)
                .filter(|s| !s.trim().is_empty()),
        })
    }
}

fn verify_signature(
    alg: &str,
    key: &JwkPublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), SmError> {
    match (alg, key) {
        ("EdDSA", JwkPublicKey::Ed25519(vk)) => {
            let sig = EdSignature::from_slice(signature)
                .map_err(|_| SmError::Unauthenticated("invalid EdDSA signature length".into()))?;
            vk.verify_strict(message, &sig)
                .map_err(|_| SmError::Unauthenticated("JWT signature verification failed".into()))
        }
        ("ML-DSA-65", JwkPublicKey::MlDsa65(vk)) => {
            let sig = MlDsaSignature::<MlDsa65>::try_from(signature).map_err(|_| {
                SmError::Unauthenticated("invalid ML-DSA-65 signature length".into())
            })?;
            vk.verify(message, &sig)
                .map_err(|_| SmError::Unauthenticated("JWT signature verification failed".into()))
        }
        _ => Err(SmError::Unauthenticated(
            "JWT algorithm does not match signing key type".into(),
        )),
    }
}

#[cfg(not(target_arch = "wasm32"))]
async fn fetch_jwks(uri: &str) -> Result<Vec<u8>, SmError> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(|e| SmError::Unavailable(format!("HTTP client error: {e}")))?;
    let resp = client.get(uri).send().await.map_err(|e| {
        tracing::warn!(error = %e, "JWKS fetch failed");
        SmError::Unavailable("identity provider unavailable".into())
    })?;
    if !resp.status().is_success() {
        return Err(SmError::Unavailable("JWKS endpoint returned error".into()));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|_| SmError::Unavailable("JWKS read failed".into()))?;
    if bytes.len() > MAX_JWKS_BYTES {
        return Err(SmError::Unavailable("JWKS exceeds size limit".into()));
    }
    Ok(bytes.to_vec())
}

#[cfg(target_arch = "wasm32")]
async fn fetch_jwks(uri: &str) -> Result<Vec<u8>, SmError> {
    let req = sm_wasi_http::Request::get(uri)
        .body(sm_wasi_http::Body::empty())
        .map_err(|e| SmError::Unavailable(format!("invalid JWKS request: {e}")))?;
    let resp = sm_wasi_http::send_with_timeout(req, Duration::from_secs(5))
        .await
        .map_err(|e| {
            tracing::warn!(error = ?e, "WASI JWKS fetch failed");
            SmError::Unavailable("identity provider unavailable".into())
        })?;
    if !resp.status().is_success() {
        return Err(SmError::Unavailable("JWKS endpoint returned error".into()));
    }
    let bytes = sm_wasi_http::read_body_limited(resp, MAX_JWKS_BYTES, Duration::from_secs(5))
        .await
        .map_err(|_| SmError::Unavailable("JWKS body read failed".into()))?;
    Ok(bytes.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn make_token(
        signing_key: &SigningKey,
        header: serde_json::Value,
        claims: serde_json::Value,
    ) -> String {
        let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        let msg = format!("{h}.{p}");
        let sig = signing_key.sign(msg.as_bytes());
        let s = URL_SAFE_NO_PAD.encode(sig.to_bytes());
        format!("{msg}.{s}")
    }

    #[tokio::test]
    async fn verifies_valid_eddsa_delegated_access_token() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let vk = sk.verifying_key();
        let mut keys = HashMap::new();
        keys.insert("k1".to_string(), JwkPublicKey::Ed25519(vk));

        let verifier = OidcVerifier::with_static_keys(
            OidcConfig {
                primary_issuer: "https://oidc.example".into(),
                allowed_issuers: vec![],
                jwks_uri: "https://oidc.example/jwks".into(),
                expected_audience: "secret-manager".into(),
            },
            keys,
        );

        let now = Timestamp::now().as_second();
        let run_id = uuid::Uuid::now_v7();
        let token = make_token(
            &sk,
            serde_json::json!({"alg": "EdDSA", "kid": "k1", "typ": "at+jwt"}),
            serde_json::json!({
                "iss": "https://oidc.example",
                "sub": "user-123",
                "aud": "secret-manager",
                "exp": now + 300,
                "scope": "credential.use",
                "act": {"sub": "harness-run-worker"},
                "cnf": {"x5t#S256": "abc123thumbprint"},
                "run_id": run_id.to_string()
            }),
        );

        let id = verifier.verify_access_token(&token).await.unwrap();
        assert_eq!(id.subject, "user-123");
        assert_eq!(id.actor_subject.as_deref(), Some("harness-run-worker"));
        assert_eq!(id.cnf_x5t_s256.as_deref(), Some("abc123thumbprint"));
        assert_eq!(id.run_id.map(|r| r.as_uuid()), Some(run_id));
        assert_eq!(id.scopes, vec!["credential.use"]);
    }

    #[tokio::test]
    async fn rejects_id_token_and_wrong_audience() {
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let mut keys = HashMap::new();
        keys.insert("k1".to_string(), JwkPublicKey::Ed25519(sk.verifying_key()));

        let verifier = OidcVerifier::with_static_keys(
            OidcConfig {
                primary_issuer: "https://oidc.example".into(),
                allowed_issuers: vec![],
                jwks_uri: "https://oidc.example/jwks".into(),
                expected_audience: "secret-manager".into(),
            },
            keys,
        );

        let now = Timestamp::now().as_second();
        let id_token = make_token(
            &sk,
            serde_json::json!({"alg": "EdDSA", "kid": "k1"}),
            serde_json::json!({
                "iss": "https://oidc.example",
                "sub": "user-123",
                "aud": "secret-manager",
                "exp": now + 300,
                "nonce": "abc"
            }),
        );
        assert!(verifier.verify_access_token(&id_token).await.is_err());

        let wrong_aud = make_token(
            &sk,
            serde_json::json!({"alg": "EdDSA", "kid": "k1"}),
            serde_json::json!({
                "iss": "https://oidc.example",
                "sub": "user-123",
                "aud": "other-service",
                "exp": now + 300
            }),
        );
        assert!(verifier.verify_access_token(&wrong_aud).await.is_err());
    }
}
