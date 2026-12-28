//! System seal/lock state and readiness health check repository.

use crate::connection::Connection;
use crate::mapper;
use sm_core::*;

pub struct SystemRepo;

impl SystemRepo {
    pub async fn ping(&self, conn: &mut Connection) -> Result<(), SmError> {
        conn.query("SELECT 1").await.map_err(mapper::pg_err)?;
        Ok(())
    }

    pub async fn get_seal_status(
        &self,
        conn: &mut Connection,
    ) -> Result<SystemSealStatus, SmError> {
        let row = conn
            .query_one_params(
                "SELECT state, security_epoch, reason, updated_by, updated_at FROM system_seal_state WHERE singleton_id = 1",
                &[],
            )
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::Internal("system_seal_state missing".into()))?;

        let state_str = mapper::string(&row, 0)?;
        let state = SealState::from_db(&state_str)
            .ok_or_else(|| SmError::Internal(format!("unknown seal state: {state_str}")))?;
        Ok(SystemSealStatus {
            state,
            security_epoch: mapper::i64_(&row, 1)?,
            reason: mapper::string(&row, 2)?,
            updated_by: mapper::string(&row, 3)?,
            updated_at: mapper::ts(&row, 4)?,
        })
    }

    pub async fn set_seal_state(
        &self,
        conn: &mut Connection,
        new_state: SealState,
        reason: &str,
        updated_by: &str,
    ) -> Result<SystemSealStatus, SmError> {
        let state_str = new_state.as_str();
        let row = conn
            .query_one_params(
                "UPDATE system_seal_state SET state = $1, security_epoch = security_epoch + 1, reason = $2, updated_by = $3, updated_at = NOW() \
                 WHERE singleton_id = 1 \
                 RETURNING state, security_epoch, reason, updated_by, updated_at",
                &[&state_str, &reason, &updated_by],
            )
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::Internal("system_seal_state update failed".into()))?;
        let s_str = mapper::string(&row, 0)?;
        let state = SealState::from_db(&s_str).unwrap_or(new_state);
        Ok(SystemSealStatus {
            state,
            security_epoch: mapper::i64_(&row, 1)?,
            reason: mapper::string(&row, 2)?,
            updated_by: mapper::string(&row, 3)?,
            updated_at: mapper::ts(&row, 4)?,
        })
    }
}
