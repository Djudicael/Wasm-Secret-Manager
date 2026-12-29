//! Database connection wrapper and tenant-scoped transaction helpers.

use sm_core::{OrganizationId, SmError};
use wasi_pg_client::{PgError, QueryResult, Row, ToSql};

pub struct Connection {
    inner: wasi_pg_client::Connection,
    in_tx: bool,
}

impl Connection {
    pub fn from_pg_client(conn: wasi_pg_client::Connection) -> Self {
        Self {
            inner: conn,
            in_tx: false,
        }
    }

    pub async fn connect(config: &wasi_pg_client::Config) -> Result<Self, SmError> {
        let conn = wasi_pg_client::Connection::connect(config)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "database connection failed");
                SmError::Unavailable("database unavailable".into())
            })?;
        Ok(Self::from_pg_client(conn))
    }

    pub async fn query(&mut self, sql: &str) -> Result<QueryResult, PgError> {
        self.inner.query(sql).await
    }

    pub async fn query_params(
        &mut self,
        sql: &str,
        params: &[&dyn ToSql],
    ) -> Result<QueryResult, PgError> {
        self.inner.query_params(sql, params).await
    }

    pub async fn query_one_params(
        &mut self,
        sql: &str,
        params: &[&dyn ToSql],
    ) -> Result<Option<Row>, PgError> {
        let res = self.inner.query_params(sql, params).await?;
        Ok(res.into_rows().into_iter().next())
    }

    pub async fn execute(&mut self, sql: &str) -> Result<wasi_pg_client::ExecuteResult, PgError> {
        self.inner.execute(sql).await
    }

    pub async fn execute_params(
        &mut self,
        sql: &str,
        params: &[&dyn ToSql],
    ) -> Result<u64, PgError> {
        let res = self.inner.query_params(sql, params).await?;
        Ok(res.rows_affected().unwrap_or(0))
    }

    pub async fn begin(&mut self) -> Result<(), PgError> {
        self.inner.execute("BEGIN").await?;
        self.in_tx = true;
        Ok(())
    }

    /// Set the transaction-local RLS tenant scope (`[REQ DB-01]`).
    /// Must be called inside an active transaction (`is_local = true`).
    pub async fn set_tenant_scope(&mut self, org_id: OrganizationId) -> Result<(), PgError> {
        let org_str = org_id.to_string();
        self.inner
            .query_params(
                "SELECT set_config('app.organization_id', $1, true)",
                &[&org_str],
            )
            .await?;
        Ok(())
    }

    pub async fn commit(&mut self) -> Result<(), PgError> {
        self.in_tx = false;
        let res = self.inner.execute("COMMIT").await?;
        if res.command_tag().as_str().eq_ignore_ascii_case("ROLLBACK") {
            return Err(PgError::InvalidState(
                "transaction was aborted and rolled back instead of committed".into(),
            ));
        }
        Ok(())
    }

    pub async fn rollback(&mut self) -> Result<(), PgError> {
        if !self.in_tx {
            return Ok(());
        }
        self.in_tx = false;
        self.inner.execute("ROLLBACK").await?;
        Ok(())
    }

    pub async fn close(&mut self) -> Result<(), PgError> {
        self.inner.close().await
    }
}

/// Execute an async block inside a transaction with verified RLS tenant scope.
#[macro_export]
macro_rules! with_tenant_tx {
    ($conn:expr, $org_id:expr, $body:block) => {{
        async {
            $conn.begin().await.map_err($crate::mapper::pg_err)?;
            if let Err(e) = $conn.set_tenant_scope($org_id).await {
                let _ = $conn.rollback().await;
                return Err($crate::mapper::pg_err(e));
            }
            let result: Result<_, sm_core::SmError> = async $body.await;
            match result {
                Ok(value) => {
                    $conn.commit().await.map_err($crate::mapper::pg_err)?;
                    Ok(value)
                }
                Err(err) => {
                    let _ = $conn.rollback().await;
                    Err(err)
                }
            }
        }
        .await
    }};
}
