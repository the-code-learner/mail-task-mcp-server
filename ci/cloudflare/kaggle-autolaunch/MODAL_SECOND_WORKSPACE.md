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
