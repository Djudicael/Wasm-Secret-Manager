//! High-level Harness integration helper (`HarnessBrokerSession`).
//!
//! Encapsulates the exact agent run lifecycle required by `wasmcloud_platform_harness`:
//! 1. Coordinator opens a bounded `RunGrant` mapping logical bindings to immutable `SecretId`s.
//! 2. Worker/dispatcher executes typed operations via `use_binding(...)` with a delegated run token.
//! 3. Coordinator calls `revoke()` at end of run (or cancellation), invalidating the grant and any
//!    leases bound to that run independently of model cooperation (`[REQ ID-04]`, `[REQ AG-03]`).

use crate::client::SecretManagerClient;
use crate::types::*;
use sm_core::*;

pub struct HarnessBrokerSession {
    control_client: SecretManagerClient,
    org_id: OrganizationId,
    grant: RunGrant,
}

impl HarnessBrokerSession {
    /// Open a new bounded Harness run grant on the Secret Manager.
    pub async fn start(
        control_client: SecretManagerClient,
        org_id: OrganizationId,
        params: &CreateRunGrantParams,
    ) -> Result<Self, SmError> {
        let grant = control_client.create_run_grant(org_id, params).await?;
        Ok(Self {
            control_client,
            org_id,
            grant,
        })
    }

    pub fn run_id(&self) -> RunId {
        self.grant.run_id
    }

    pub fn grant(&self) -> &RunGrant {
        &self.grant
    }

    /// Construct an opaque [`CredentialHandle`] for a logical binding approved in this run.
    pub fn handle(
        &self,
        credential_binding: impl Into<String>,
        tool: impl Into<String>,
        engine_name: Option<String>,
    ) -> CredentialHandle {
        CredentialHandle {
            organization_id: self.org_id,
            run_id: self.grant.run_id,
            credential_binding: credential_binding.into(),
            tool: tool.into(),
            engine_name,
        }
    }

    /// Execute a typed operation using a delegated run token. Never returns secret bytes.
    #[allow(clippy::too_many_arguments)]
    pub async fn use_binding(
        &self,
        delegated_run_token: &str,
        credential_binding: &str,
        tool: &str,
        operation: &str,
        engine_name: Option<String>,
        target_url: Option<&str>,
        parameters: serde_json::Value,
    ) -> Result<CredentialUseOutcome, SmError> {
        let agent_client = self.control_client.with_bearer_token(delegated_run_token);
        let handle = self.handle(credential_binding, tool, engine_name);
        agent_client
            .execute_credential_use(&handle, operation, target_url, parameters)
            .await
    }

    /// Revoke the run grant and cascade-revoke any dynamic leases bound to this run.
    pub async fn revoke(self) -> Result<RunGrant, SmError> {
        self.control_client
            .revoke_run_grant(self.org_id, self.grant.run_id)
            .await
    }
}
