//! Strict ASCII identifier grammar (`[REQ TEN-02]`).
//! Rejects path traversal, double encoding, wildcards, whitespace, and control chars.

use crate::SmError;

const MAX_SLUG_LEN: usize = 64;
const MAX_SECRET_NAME_LEN: usize = 128;
const MAX_ALIAS_LEN: usize = 64;

fn validate_ascii_identifier(
    value: &str,
    field: &str,
    max_len: usize,
    allow_dot_and_underscore: bool,
) -> Result<(), SmError> {
    if value.is_empty() || value.len() > max_len {
        return Err(SmError::InvalidInput(format!(
            "{field} must be between 1 and {max_len} characters"
        )));
    }
    if value.contains("..")
        || value.contains('%')
        || value.contains('*')
        || value.contains('/')
        || value.contains('\\')
    {
        return Err(SmError::InvalidInput(format!(
            "{field} contains forbidden path or wildcard characters"
        )));
    }
    let bytes = value.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return Err(SmError::InvalidInput(format!(
            "{field} must start and end with an ASCII alphanumeric character"
        )));
    }
    let valid = bytes.iter().all(|b| {
        b.is_ascii_lowercase()
            || b.is_ascii_digit()
            || *b == b'-'
            || (allow_dot_and_underscore && (*b == b'_' || *b == b'.' || b.is_ascii_uppercase()))
    });
    if !valid {
        return Err(SmError::InvalidInput(format!(
            "{field} contains unsupported characters"
        )));
    }
    Ok(())
}

/// Lowercase slug for organizations, projects, environments, and engine names.
pub fn validate_slug(value: &str, field: &str) -> Result<(), SmError> {
    validate_ascii_identifier(value, field, MAX_SLUG_LEN, false)
}

/// Secret name within an environment (allows alphanumeric, `-`, `_`, `.`).
pub fn validate_secret_name(value: &str) -> Result<(), SmError> {
    validate_ascii_identifier(value, "name", MAX_SECRET_NAME_LEN, true)
}

/// Alias name (e.g. `current`, `previous`, `staging-v2`).
pub fn validate_alias_name(value: &str) -> Result<(), SmError> {
    validate_ascii_identifier(value, "alias", MAX_ALIAS_LEN, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_identifiers() {
        assert!(validate_slug("acme-corp", "slug").is_ok());
        assert!(validate_slug("prod-eu-1", "slug").is_ok());
        assert!(validate_secret_name("DB_PASSWORD_v1").is_ok());
        assert!(validate_secret_name("github.token").is_ok());
        assert!(validate_alias_name("current").is_ok());
    }

    #[test]
    fn rejects_traversal_wildcards_and_encoding() {
        for bad in [
            "",
            "-leading",
            "trailing-",
            "../etc/passwd",
            "foo%2fbar",
            "secret*",
            "a/b",
            "a\\b",
            "with space",
            "UPPER-slug",
        ] {
            assert!(validate_slug(bad, "slug").is_err(), "should reject {bad}");
        }
        assert!(validate_secret_name("foo..bar").is_err());
        assert!(validate_alias_name("latest*").is_err());
    }
}
