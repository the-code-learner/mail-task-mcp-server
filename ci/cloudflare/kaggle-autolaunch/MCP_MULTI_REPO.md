# Compute MCP — multi-repository Kaggle & Modal orchestration

**Live Worker:** postmaster-v10-kaggle-autolaunch, extended with multi-repo compute queue.

## Authentication contract

**Account-authenticated Cloudflare MCP/API ONLY.** Other AI agents must connect the same Cloudflare account using the cloudflareAPI MCP connector. No public job submit, status, admin or secret endpoint is exposed. Worker HTTP always returns 404; workers.dev is disabled. Being able to guess the Worker URL or D1 UUID grants no access. Users without authorized Cloudflare account API access cannot enqueue jobs.

This is Cloudflare account-level authorization, NOT a new per-project login or RBAC system. For finer restrictions use scoped Cloudflare account permissions/tokens. NEVER copy API secrets into chat or GitHub.

## Cloudflare resources

- Compute queue D1 database: postmaster-compute-mcp, ID b364098a-920c-4349-ab1d-8f47f9472a86, Worker binding JOBS_DB.
- Shared Postmaster quota D1 database: postmaster-v10-kaggle-launches, ID e5601388-b983-4cfa-8ff3-6b41ceb53fb8, binding RUN_DB.
- Scheduler: existing KaggleAlarmClock Durable Object, roughly five-minute queue polling, no account Cron trigger and no GitHub Actions.
- Original Postmaster scheduler and the installed v9 Portainer deployment remain separate and unchanged.

## Instructions for a second AI agent

1. Connect the authorized cloudflareAPI MCP app for this Cloudflare account. Use its account-authenticated D1 REST query action, NOT Worker public HTTP.
2. Get the exact **public** GitHub repository owner/repo, an approved lowercase 40-hex commit SHA and a Python .py entry script at that commit. The Worker does not have a private-GitHub-repo token.
3. Create a compute_projects row for an explicitly authorized project. project_id must match [a-z][a-z0-9-]{2,43}; safe initial permissions: enabled=1, allow_internet=0, max_kaggle_gpu_seconds=0, allow_modal=0, max_modal_jobs=0.
4. Add a unique compute_jobs row (job_id matches the same ID pattern), with that approved_sha, source_path, provider=kaggle, profile=cpu, timeout_seconds=3600, planned_gpu_seconds=0 and not_before_ms <= current Date.now(). state defaults to QUEUED.
5. Check job state in the same authenticated D1 database: QUEUED, RESERVED, SUBMITTED, RUNNING, COMPLETE, FAILED, BLOCKED or UNCERTAIN. COMPLETE means the Kaggle notebook finished, NOT that tests inside passed. Inspect Kaggle logs/results separately.

## Using the connected Cloudflare MCP API

Within the cloudflareAPI execute action (where accountId and cloudflare.request are supplied by the connected account), query the D1 database:
```javascript
const db = 'b364098a-920c-4349-ab1d-8f47f9472a86';
const r = await cloudflare.request({
  method: 'POST',
  path: '/accounts/' + accountId + '/d1/database/' + db + '/query',
  body: { sql: 'SELECT project_id,github_repo,enabled FROM compute_projects ORDER BY project_id' },
});
return { success: r.success, rows: r.result?.[0]?.results ?? [] };
```

Register an approved project via parameter-bound SQL (do not interpolate untrusted strings):
```sql
INSERT INTO compute_projects
(project_id, github_repo, approved_sha, enabled, allow_internet,
 max_kaggle_gpu_seconds, allow_modal, max_modal_jobs, created_ms)
VALUES (?, ?, ?, 1, 0, 0, 0, 0, ?);
```
Bind [projectId, githubRepo, exactSha, String(Date.now())].

Queue a CPU notebook:
```sql
INSERT INTO compute_jobs
(job_id, project_id, approved_sha, source_path, provider, profile,
 timeout_seconds, planned_gpu_seconds, created_ms, not_before_ms)
VALUES (?, ?, ?, ?, 'kaggle', 'cpu', 3600, 0, ?, ?);
```
Bind [jobId, projectId, exactSha, 'ci/kaggle/entry.py', String(Date.now()), String(Date.now())].

Read status:
```sql
SELECT job_id, project_id, provider, profile, state, reserved_gpu_seconds,
       receipt_url, receipt_version, error_code
FROM compute_jobs ORDER BY created_ms DESC LIMIT 20;
```

## Shared compute quotas

Kaggle T4 requires explicit project GPU allowance, profile=t4 and planned_gpu_seconds equal to timeout_seconds (max 21600 seconds per job). The worker reserves T4 time in BOTH the project D1 ledger and Postmaster's original RUN_DB.kaggle_launches. Therefore all repositories share the same 30-hour Kaggle budget; concurrent or uncertain attempts cannot silently double-spend it. Uncertain API results retain reservations and are never auto-retried.

## Modal is ready but disabled

COMPUTE_MODAL_ENABLED=0, global max_modal_jobs=0, project allow_modal=0 by default. Existing MODAL_TOKEN_ID/MODAL_TOKEN_SECRET are Modal API SDK credentials; they are NOT Modal HTTP proxy credentials. To enable the optional verified Modal bridge later, add encrypted MODAL_PROXY_TOKEN_ID and MODAL_PROXY_TOKEN_SECRET, configure an exact approved https://*.modal.run endpoint, explicitly enable provider and quotas, and have the remote bridge verify the Git SHA and return an asynchronous job_id. No Modal call is made with the current configuration.

## Implementation

Worker entrypoint: ci/cloudflare/kaggle-autolaunch/worker.mjs
Multi-repo dispatcher: ci/cloudflare/kaggle-autolaunch/compute-mcp.mjs
Only Cloudflare MCP account-authenticated D1 writes may register jobs. No public HTTP route is necessary.
