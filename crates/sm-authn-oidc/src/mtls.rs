//! OAuth 2.0 Mutual-TLS Certificate-Bound Access Tokens (RFC 8705 §3) for WASI 0.3.
//!
//! Designed to pair directly with `OpenID-Connect-WASI-Hub` (`0.4.0+`) behind a
//! first-hop TLS-terminating reverse proxy (Wasm-Cloud-Platform gateway, Envoy,
//! Caddy, Traefik, Nginx, HAProxy) that strips untrusted incoming certificate
//! headers and forwards the verified client certificate in `Client-Cert` (RFC 9440),
//! URL-encoded PEM, raw PEM, or raw Base64 DER.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use sm_core::SmError;

/// Runtime configuration for RFC 8705 mTLS certificate-bound access token verification.
#[derive(Debug, Clone)]
pub struct MtlsConfig {
    /// Whether to trust client certificate headers forwarded by a first-hop reverse proxy.
    ///
    /// Defaults to `false` (fail-closed) so untrusted callers cannot spoof mTLS headers
    /// when `sm-api-wasi` is not behind a proxy configured to strip and inject them.
    pub trust_proxy_cert_header: bool,
    /// HTTP header carrying the client certificate (default: `client-cert`, RFC 9440).
    pub cert_header_name: String,
    /// Optional HTTP header carrying the proxy's PKI chain verification status
    /// (e.g. `x-ssl-client-verify` with value `SUCCESS`, `VERIFIED`, or `0`).
    pub verify_header_name: Option<String>,
    /// When `true`, reject any access token that does not carry a `cnf.x5t#S256` thumbprint.
    pub require_bound_tokens: bool,
}

impl Default for MtlsConfig {
    fn default() -> Self {
        Self {
            trust_proxy_cert_header: false,
            cert_header_name: "client-cert".to_string(),
            verify_header_name: None,
            require_bound_tokens: false,
        }
    }
}

/// Compute RFC 8705 §3.1 `x5t#S256` thumbprint: `base64url_nopad(SHA-256(DER))`.
pub fn compute_x5t_s256(cert_der: &[u8]) -> String {
    let digest = Sha256::digest(cert_der);
    URL_SAFE_NO_PAD.encode(digest)
}

/// Decode a proxy-forwarded client certificate header value into raw DER bytes.
///
/// Supports the exact same 4 formats as `OpenID-Connect-WASI-Hub`:
/// - RFC 9440 Structured Fields Byte Sequence: `:BASE64_DER:`
/// - URL-encoded PEM or DER (e.g. Nginx `$ssl_client_escaped_cert`)
/// - Raw PEM (`-----BEGIN CERTIFICATE----- ... -----END CERTIFICATE-----`)
/// - Raw Base64-encoded DER (HAProxy / Traefik / Caddy)
pub fn decode_certificate_header(raw_value: &str) -> Result<Vec<u8>, SmError> {
    let trimmed = raw_value.trim();
    if trimmed.is_empty() {
        return Err(SmError::Unauthenticated(
            "empty client certificate header".into(),
        ));
    }

    // 1. RFC 9440 Byte Sequence: `:base64:`
    if trimmed.starts_with(':') && trimmed.ends_with(':') && trimmed.len() > 2 {
        let inner = &trimmed[1..trimmed.len() - 1];
        let compact: String = inner.chars().filter(|c| !c.is_whitespace()).collect();
        return STANDARD.decode(compact.as_bytes()).map_err(|_| {
            SmError::Unauthenticated("invalid RFC 9440 client certificate encoding".into())
        });
    }

    // 2. URL-encoded PEM or DER (e.g. Nginx `$ssl_client_escaped_cert`)
    let decoded_str = if trimmed.contains('%') {
        percent_decode_utf8(trimmed)?
    } else {
        trimmed.to_string()
    };

    // 3. PEM block
    if let Some(begin_idx) = decoded_str.find("-----BEGIN CERTIFICATE-----") {
        let start = begin_idx + "-----BEGIN CERTIFICATE-----".len();
        let end = decoded_str[start..]
            .find("-----END CERTIFICATE-----")
            .ok_or_else(|| {
                SmError::Unauthenticated("unterminated PEM client certificate".into())
            })?
            + start;
        let b64: String = decoded_str[start..end]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        return STANDARD
            .decode(b64.as_bytes())
            .map_err(|_| SmError::Unauthenticated("invalid PEM client certificate base64".into()));
    }

    // 4. Raw Base64 DER
    let compact: String = decoded_str.chars().filter(|c| !c.is_whitespace()).collect();
    STANDARD
        .decode(compact.as_bytes())
        .map_err(|_| SmError::Unauthenticated("invalid DER client certificate base64".into()))
}

/// Verify RFC 8705 §3 certificate-bound access token confirmation (`cnf.x5t#S256`).
///
/// - If `expected_x5t_s256` is `None`:
///   - Succeeds unless `config.require_bound_tokens` is `true` (in which case it fails closed).
/// - If `expected_x5t_s256` is `Some(expected)`:
///   - Requires `config.trust_proxy_cert_header == true` (fail-closed if disabled).
///   - If `config.verify_header_name` is set, requires `verify_header_value` to be `SUCCESS`,
///     `VERIFIED`, or `0`.
///   - Decodes `cert_header_value` into DER, computes `compute_x5t_s256(&der)`, and compares
///     in constant time against `expected`.
pub fn verify_certificate_binding(
    config: &MtlsConfig,
    expected_x5t_s256: Option<&str>,
    cert_header_value: Option<&str>,
    verify_header_value: Option<&str>,
) -> Result<(), SmError> {
    let Some(expected) = expected_x5t_s256.filter(|s| !s.trim().is_empty()) else {
        if config.require_bound_tokens {
            return Err(SmError::Unauthenticated(
                "mTLS certificate-bound access token (cnf.x5t#S256) is required".into(),
            ));
        }
        return Ok(());
    };

    if !config.trust_proxy_cert_header {
        return Err(SmError::Unauthenticated(
            "certificate-bound access token cannot be verified because mTLS proxy trust is disabled"
                .into(),
        ));
    }

    if config
        .verify_header_name
        .as_deref()
        .is_some_and(|n| !n.trim().is_empty())
    {
        let verified = verify_header_value.is_some_and(|v| {
            let s = v.trim();
            s.eq_ignore_ascii_case("SUCCESS") || s.eq_ignore_ascii_case("VERIFIED") || s == "0"
        });
        if !verified {
            return Err(SmError::Unauthenticated(
                "client certificate was not verified by reverse proxy".into(),
            ));
        }
    }

    let raw_cert = cert_header_value
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            SmError::Unauthenticated(
                "missing client certificate header for certificate-bound access token".into(),
            )
        })?;

    let der = decode_certificate_header(raw_cert)?;
    let presented_x5t = compute_x5t_s256(&der);

    if !constant_time_eq(presented_x5t.as_bytes(), expected.trim().as_bytes()) {
        return Err(SmError::Unauthenticated(
            "client certificate thumbprint does not match token cnf.x5t#S256".into(),
        ));
    }

    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn percent_decode_utf8(input: &str) -> Result<String, SmError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(SmError::Unauthenticated(
                    "truncated percent-encoding in client certificate header".into(),
                ));
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| {
        SmError::Unauthenticated("invalid UTF-8 in percent-decoded client certificate".into())
    })
}

fn hex_nibble(b: u8) -> Result<u8, SmError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(SmError::Unauthenticated(
            "invalid hex escape in client certificate header".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_DER: &[u8] = b"\x30\x82\x01\x0a\x02\x82\x01\x01sample-cert-der-bytes";

    #[test]
    fn decodes_all_four_proxy_header_formats() {
        let b64 = STANDARD.encode(SAMPLE_DER);

        // 1. RFC 9440 byte sequence
        let rfc9440 = format!(":{b64}:");
        assert_eq!(decode_certificate_header(&rfc9440).unwrap(), SAMPLE_DER);

        // 2. Raw PEM
        let pem = format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----");
        assert_eq!(decode_certificate_header(&pem).unwrap(), SAMPLE_DER);

        // 3. URL-encoded PEM (Nginx $ssl_client_escaped_cert)
        let escaped = pem
            .replace('%', "%25")
            .replace('\n', "%0A")
            .replace(' ', "%20")
            .replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D");
        assert_eq!(decode_certificate_header(&escaped).unwrap(), SAMPLE_DER);

        // 4. Raw Base64 DER
        assert_eq!(decode_certificate_header(&b64).unwrap(), SAMPLE_DER);
    }

    #[test]
    fn enforces_binding_fail_closed_and_verify_header() {
        let expected = compute_x5t_s256(SAMPLE_DER);
        let rfc9440 = format!(":{}:", STANDARD.encode(SAMPLE_DER));

        // Fail-closed when trust_proxy_cert_header is false
        let disabled = MtlsConfig::default();
        assert!(
            verify_certificate_binding(&disabled, Some(&expected), Some(&rfc9440), None).is_err()
        );
        // Unbound token passes when require_bound_tokens is false
        assert!(verify_certificate_binding(&disabled, None, None, None).is_ok());

        // Strict mode rejects unbound tokens
        let strict = MtlsConfig {
            trust_proxy_cert_header: true,
            cert_header_name: "client-cert".into(),
            verify_header_name: Some("x-ssl-client-verify".into()),
            require_bound_tokens: true,
        };
        assert!(
            verify_certificate_binding(&strict, None, Some(&rfc9440), Some("SUCCESS")).is_err()
        );

        // Valid bound token + matching cert + SUCCESS verify header passes
        assert!(
            verify_certificate_binding(&strict, Some(&expected), Some(&rfc9440), Some("SUCCESS"))
                .is_ok()
        );
        assert!(
            verify_certificate_binding(&strict, Some(&expected), Some(&rfc9440), Some("0")).is_ok()
        );

        // Failed proxy verify header is rejected
        assert!(
            verify_certificate_binding(&strict, Some(&expected), Some(&rfc9440), Some("FAILED"))
                .is_err()
        );
        assert!(
            verify_certificate_binding(&strict, Some(&expected), Some(&rfc9440), None).is_err()
        );

        // Missing cert header is rejected
        assert!(
            verify_certificate_binding(&strict, Some(&expected), None, Some("SUCCESS")).is_err()
        );

        // Mismatched certificate thumbprint is rejected
        let other_rfc9440 = format!(":{}:", STANDARD.encode(b"different-certificate-der"));
        assert!(
            verify_certificate_binding(
                &strict,
                Some(&expected),
                Some(&other_rfc9440),
                Some("SUCCESS")
            )
            .is_err()
        );
    }
}
