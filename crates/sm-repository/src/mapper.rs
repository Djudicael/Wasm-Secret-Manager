//! Row extraction helpers and SQLSTATE error mapping.

use sm_core::SmError;
use uuid::Uuid;
use wasi_pg_client::{PgError, Row, sqlstate};

pub fn pg_err(e: PgError) -> SmError {
    if let PgError::Server(ref s) = e {
        if s.code == sqlstate::UNIQUE_VIOLATION {
            return SmError::Conflict("duplicate resource".into());
        }
        if s.code == sqlstate::FOREIGN_KEY_VIOLATION {
            return SmError::InvalidInput("referenced parent resource does not exist".into());
        }
    }
    tracing::error!(error = %e, "postgres query failed");
    SmError::Internal("database error".into())
}

pub fn uuid(row: &Row, idx: usize) -> Result<Uuid, SmError> {
    row.get::<Uuid>(idx).map_err(pg_err)
}

pub fn opt_uuid(row: &Row, idx: usize) -> Result<Option<Uuid>, SmError> {
    row.get::<Option<Uuid>>(idx).map_err(pg_err)
}

pub fn string(row: &Row, idx: usize) -> Result<String, SmError> {
    row.get::<String>(idx).map_err(pg_err)
}

pub fn opt_string(row: &Row, idx: usize) -> Result<Option<String>, SmError> {
    row.get::<Option<String>>(idx).map_err(pg_err)
}

pub fn bool_(row: &Row, idx: usize) -> Result<bool, SmError> {
    row.get::<bool>(idx).map_err(pg_err)
}

pub fn i32_(row: &Row, idx: usize) -> Result<i32, SmError> {
    row.get::<i32>(idx).map_err(pg_err)
}

pub fn i64_(row: &Row, idx: usize) -> Result<i64, SmError> {
    row.get::<i64>(idx).map_err(pg_err)
}

pub fn ts(row: &Row, idx: usize) -> Result<jiff::Timestamp, SmError> {
    row.get::<jiff::Timestamp>(idx).map_err(pg_err)
}

pub fn opt_ts(row: &Row, idx: usize) -> Result<Option<jiff::Timestamp>, SmError> {
    row.get::<Option<jiff::Timestamp>>(idx).map_err(pg_err)
}

pub fn bytes(row: &Row, idx: usize) -> Result<Vec<u8>, SmError> {
    row.get::<Vec<u8>>(idx).map_err(pg_err)
}

pub fn opt_bytes(row: &Row, idx: usize) -> Result<Option<Vec<u8>>, SmError> {
    row.get::<Option<Vec<u8>>>(idx).map_err(pg_err)
}

pub fn json(row: &Row, idx: usize) -> Result<serde_json::Value, SmError> {
    row.get::<serde_json::Value>(idx).map_err(pg_err)
}
