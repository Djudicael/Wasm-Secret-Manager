# Secrets, Versions, Aliases, and Rotation

Secrets are organized hierarchically inside each tenant:

```text
organization → project → environment (production / staging / custom) → secret → immutable version
```

Every secret version is encrypted before persistence using **AES-256-GCM** with a fresh 256-bit DEK and 96-bit OS CSPRNG nonce, bound to canonical length-framed AAD (`domain`, `format_version`, `algorithm_id`, `organization_id`, `secret_id`, `version_id`, `payload_type`). The DEK is wrapped by the tenant's KEK via `KmsProvider` and immediately zeroized in memory.

## Create a project and secret

1. Open **Secrets** (`/secrets`) in the left navigation.
2. If the organization has no projects yet, create one (the server automatically creates `production` and `staging` environments).
3. Select the target **Project** and **Environment**, enter a secret name (strict ASCII identifier grammar, e.g. `GITHUB_READ_TOKEN`), choose a payload type, and click **Create Secret**.

![Secrets list showing managed secrets, payload types, and version counts](assets/secrets/secrets-list.png)

## Add encrypted versions, manage aliases, and reveal

1. Click **Manage** on a secret to open its detail view (`/secrets/{id}`).
2. Paste the payload and click **Encrypt & Store Version**. Version `v1` automatically receives the `current` alias.
3. Use **Set current** to promote a newer enabled version via optimistic compare-and-swap, **Disable** / **Enable** to control acquisition eligibility, **Destroy** → **Finalize Destroy** to transition `destroy-pending` → `destroyed` (wiping `envelope = NULL`), or **Schedule Rotation** to enqueue a durable rotation job.
4. Clicking **Reveal** calls `POST /v1/organizations/{org}/secrets/{secret}/versions/{version}/access`, which requires the dedicated `secret.payload.access` permission, records a durable audit admission **before** decrypting, and responds with `Cache-Control: no-store`.

![Secret detail view showing immutable versions, current alias, and KMS wrapping metadata](assets/secrets/secret-detail.png)
