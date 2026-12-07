# Compute MCP — second Modal workspace ($30/month user-reported allotment)

Status 2026-12-07: credentials are **present as Cloudflare secret bindings** `MODAL_TOKEN_ID_2` and `MODAL_TOKEN_SECRET_2`; **not** validated against Modal; **not** actively usable by the present Cloudflare dispatcher. User reported a separate Modal Starter workspace with another $30/month of credits. Actual available balance, billing period and workspace ID have **not** been verified.

## Authentication and no-GitHub-Actions constraints

- Modal API tokens (usually `ak-` ID and `as-` secret) authenticate Modal Python/JavaScript SDK clients. They are **not** the `wk-` / `ws-` proxy tokens needed for HTTP Web Endpoint `Modal-Key` / `Modal-Secret` auth.
- Current `compute-mcp.mjs` supports HTTP posting to a deployed, specifically approved `*.modal.run` bridge only when explicit `MODAL_PROXY_TOKEN_ID` and `MODAL_PROXY_TOKEN_SECRET` are configured and `COMPUTE_MODAL_ENABLED=1`. Binding `MODAL_TOKEN_ID_2` to those names would be incorrect and is prohibited.
- Implementation path: a separate Modal SDK control plane using `MODAL_TOKEN_ID_2` / `MODAL_TOKEN_SECRET_2` only in trusted backend execution. If deploying the Modal endpoint via SDK, deploy an authenticated, exact SHA-pinned CORTEX job bridge with strict job idempotency, short-running admission, persisted job receipts, private artifact transfer, and real provider status polling.
- Cloudflare account-level authenticated D1 queue remains the only submitter. No GitHub Actions, public job URL, or credentials in notebooks, logs, database tables or Git repositories.

## Quota and safety

- User reports **$30 USD** of remaining free-tier credits for the secondary workspace. This is an assertion, not a balance measurement. Modal Starter currently includes $30 compute credit per month, and bills compute used beyond included amounts unless a workspace-level budget restricts spending.
- Apply a **workspace spending budget/limit in the Modal dashboard** and, separately, conservative per-job reservation accounting in D1. A D1 counter cannot cap charges from other jobs or users in the Modal workspace.
- Secondary workspace must have a separate budget/identity ledger from the previously exhausted primary workspace. Do not mix or transfer balances, tokens, quotas, or receipts across these workspaces.
- D1 register row `modal-secondary`, named bindings only and `enabled=0` until the SDK bridge, billing/usage check and a CPU canary have been verified.
- Keep current `COMPUTE_MODAL_ENABLED=0`, global `max_modal_jobs=0`, and project `allow_modal=0` unchanged until actual connection works. DO NOT submit any Modal job merely because the credentials exist.
- Before a GPU job, ensure the chosen cost model includes GPU + CPU/memory, maximum run duration, and committed in-flight reservations. Fail closed on missing price or ledger information and never auto-retry an uncertain Modal submission.

## Minimal database record (no credentials)

```sql
CREATE TABLE IF NOT EXISTS compute_modal_workspaces (
 alias TEXT PRIMARY KEY NOT NULL,
 token_id_binding TEXT NOT NULL,
 token_secret_binding TEXT NOT NULL,
 user_reported_monthly_credit_cents INTEGER NOT NULL CHECK(user_reported_monthly_credit_cents BETWEEN 0 AND 100000),
 verified_available_credit_cents INTEGER DEFAULT NULL,
 billing_period TEXT DEFAULT NULL,
 enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0,1)),
 bridge_verified INTEGER NOT NULL DEFAULT 0 CHECK(bridge_verified IN (0,1)),
 last_verified_ms INTEGER DEFAULT NULL
);
INSERT OR IGNORE INTO compute_modal_workspaces
(alias,token_id_binding,token_secret_binding,user_reported_monthly_credit_cents,enabled,bridge_verified)
VALUES ('modal-secondary','MODAL_TOKEN_ID_2','MODAL_TOKEN_SECRET_2',3000,0,0);
```

**Interpretation:** only a registry of the user's reported available resource. Neither the registry nor the secret names independently proves that the credits can be spent or that this workspace can launch compute.

References: https://modal.com/pricing ; https://modal.com/docs/sdk/js/latest ; https://modal.com/docs/cli/latest/workspace

## Cloudflare to Modal secondary: exact proxy-auth CPU canary (2026-12-07)

The second workspace's **Modal Proxy Auth tokens** have been set as `MODAL_PROXY_TOKEN_ID_2` (wk-) and `MODAL_PROXY_TOKEN_SECRET_2` (ws-) in the existing Cloudflare Worker. Do not copy their values to GitHub or D1.

An explicit **CPU-only adapter** now lives in `modal-secondary-bridge.mjs` and is integrated into the multi-repo compute queue. The Worker has no public job submission interface. The transport is HTTPS POST with Cloudflare-managed proxy secrets. All calls are pinned to this Modal deployment:

- App: `cortex-24b-modal-secondary` (Python Modal SDK v1.7.0)
- HTTPS: `https://andanotheroneandanotherone--cortex-24b-modal-secondary-bridge.us-east.modal.run`
- Approved immutable CORTEX commit: `f3ad3d51e656a3f1a979946998a05c980bce8eda`
- Entrypoint: `ci/modal/private_cpu_canary.py`
- Only operation: `submit_cpu_canary`; `ping` and `status` are read-only/control operations.
- The only permitted Modal job has `provider=modal`, `profile=remote`, `planned_gpu_seconds=0`, `timeout_seconds<=300`, source and SHA exactly as above. GPU operations and arbitrary Python uploads are rejected.

### Activation sequence / separate gates

1. Live Worker version includes the adapter and existing SQLite Durable Object bindings. Keep `COMPUTE_MODAL_ENABLED=0`; `compute_modal_workspaces.enabled=0` and `compute_projects.allow_modal=0`.
2. A private Durable Object alarm runs a **single authenticated `ping`** to the exact endpoint, checks `READY`, commit SHA match, `gpu_enabled=false`, `min_containers=0` and writes `compute_modal_workspaces.bridge_verified=1`. Failed probes are rate-limited to one/hour, never submitted as jobs.
3. Only after inspecting persisted evidence, set `compute_modal_workspaces.enabled=1`, project `allow_modal=1,max_modal_jobs=1,approved_sha=<above>` and shared `compute_global_budget.max_modal_jobs=1`. Then explicitly enable `COMPUTE_MODAL_ENABLED=1`.
4. Queue one D1 Modal CPU canary with exact `modal_endpoint`, `modal_payload_json={"op":"submit_cpu_canary"}`, source path, SHA and zero GPU planned seconds. The Worker reads the private GitHub script by GitHub App before reserving D1 capacity and sending the authenticated Modal request.
5. Modal returns a `fc-...` call ID stored as `modal:call:<id>` in `compute_jobs.receipt_url`. Polling periodically checks status over Modal Proxy Auth, accepts COMPLETE **only** after validating the Python canary fields plus independently calculated SHA-256 proof; no retries on provider uncertainty.
6. Keep all Modal GPU execution unavailable until a separate reviewed GPU implementation, an actual workspace budget/billing check, a documented rate model and explicit D1 USD reservation are in place.

**No GitHub Actions for job execution.** The one-time GitHub Actions deployment of the Modal Python bridge is already finished; ongoing calls originate from the existing Cloudflare Durable Object.

The previous `modal-sdk-node` prototype is not deployed; the live bridge is Python on Modal, not Node on Cloudflare. The existing generic `MODAL_PROXY_TOKEN_ID` and `MODAL_PROXY_TOKEN_SECRET` (without `_2`) are not used in this new path.

### Testing

Offline code checks covered exact repository, exact commit and path, CPU-only enforcement, reject untrusted URL and operations, proxy credential type, ping signature, call receipt validation, independently verified SHA256 completion and rejection of forged evidence. Runtime test must separately verify real HTTP proxy-auth ping and real CPU job receipt/result; do not treat an uploaded Worker version as proof of that.

## Diagnostic outcome 2026-12-07 12:46 UTC — REAL proxy authentication

- Deployed Cloudflare Worker version **33**: `18b09786-8d9e-4e13-85e0-d074730df3e8`, identical Postmaster scheduler/Kaggle behavior plus the Modal CPU-only transport.
- Both `_2` proxy token bindings were found as encrypted Cloudflare secrets and successfully passed the local type/prefix guard. The Durable Object made a genuine HTTPS proxy-authenticated `ping` request.
- Modal returned **HTTP 401 Unauthorized**. D1 persisted `compute_modal_workspaces.last_probe_error='modal-http-401'` and `bridge_verified=0` — this is **not** a successful HTTP bridge test. The status shows the endpoint did not accept the credentials; incorrect workspace/environment, revoked token, or mismatched ID/secret are possible.
- Verified Modal deployment workspace from GitHub Actions: **`andanotheroneandanotherone`**, environment **`main`**, app `cortex-24b-modal-secondary`. Create/recreate the Proxy Token in that exact workspace/environment and replace ONLY `MODAL_PROXY_TOKEN_ID_2` and `MODAL_PROXY_TOKEN_SECRET_2` as encrypted secrets on the Cloudflare Worker. Do not copy tokens to messages, logs or repository.
- Fails closed: `COMPUTE_MODAL_ENABLED=0`, global/project `max_modal_jobs=0`, D1 workspace `enabled=0`, `bridge_verified=0`. `cortex-modal-cpu-20261207a` is retained `QUEUED`, 0 planned GPU seconds, with no Modal receipt or execution.
- A failed probe is rate-limited to once per hour in D1; after the owner updates the credentials, explicitly clear `last_verified_ms` / `last_probe_error` for this disabled workspace and wait for the next Durable Object alarm. Only enable CPU jobs after a successful authenticated `READY` proof.
