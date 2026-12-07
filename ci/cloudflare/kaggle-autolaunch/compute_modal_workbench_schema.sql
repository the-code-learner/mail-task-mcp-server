-- General CORTEX source-pinned Modal workbench (2026-12-07).
-- Idempotent. Exact script code stays in private, SHA-pinned CORTEX image.
-- No GitHub App keys, Modal API credentials or Proxy Tokens in D1.
-- This is intentionally a SEPARATE queue from hardware-only GPU and
-- previously registered fixed-recipe original neural jobs.
CREATE TABLE IF NOT EXISTS compute_modal_workbench_apps (
 alias TEXT PRIMARY KEY NOT NULL
   CHECK(alias IN ('modal-secondary','modal-primary')),
 app_url TEXT NOT NULL,
 approved_sha TEXT DEFAULT NULL,
 eligible_from_cycle TEXT NOT NULL,
 enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0,1)),
 verified INTEGER NOT NULL DEFAULT 0 CHECK(verified IN (0,1)),
 last_probe_ms INTEGER DEFAULT NULL,
 error_code TEXT DEFAULT NULL,
 max_parallel_jobs INTEGER NOT NULL DEFAULT 1
   CHECK(max_parallel_jobs BETWEEN 1 AND 16),
 cycle_budget_cents INTEGER NOT NULL DEFAULT 2300
   CHECK(cycle_budget_cents BETWEEN 1 AND 2300)
);

CREATE TABLE IF NOT EXISTS compute_modal_workbench_jobs (
 job_id TEXT PRIMARY KEY NOT NULL
   CHECK(job_id LIKE 'cortex-run-%'),
 project_id TEXT NOT NULL REFERENCES compute_projects(project_id),
 source_sha TEXT NOT NULL,
 spec_json TEXT NOT NULL,
 state TEXT NOT NULL DEFAULT 'QUEUED'
   CHECK(state IN ('QUEUED','RESERVED','SUBMITTED','RUNNING',
                   'COMPLETE','FAILED','UNCERTAIN','BLOCKED')),
 workspace_alias TEXT DEFAULT NULL,
 reserve_cost_cents INTEGER NOT NULL DEFAULT 0
   CHECK(reserve_cost_cents BETWEEN 0 AND 2300),
 cycle TEXT DEFAULT NULL,
 created_ms INTEGER NOT NULL,
 attempt_ms INTEGER DEFAULT NULL,
 finished_ms INTEGER DEFAULT NULL,
 receipt_url TEXT DEFAULT NULL,
 evidence_sha256 TEXT DEFAULT NULL,
 evidence_json TEXT DEFAULT NULL,
 error_code TEXT DEFAULT NULL
);

CREATE TABLE IF NOT EXISTS compute_modal_workbench_events (
 event_id TEXT PRIMARY KEY NOT NULL,
 job_id TEXT NOT NULL REFERENCES compute_modal_workbench_jobs(job_id),
 event_ms INTEGER NOT NULL,
 event_type TEXT NOT NULL,
 details TEXT NOT NULL
);

INSERT OR IGNORE INTO compute_modal_workbench_apps
(alias,app_url,approved_sha,eligible_from_cycle,enabled,verified)
VALUES ('modal-secondary',
 'https://andanotheroneandanotherone--cortex24b-workbench2-bridge.us-east.modal.run',
 NULL,'2026-12',0,0);

INSERT OR IGNORE INTO compute_modal_workbench_apps
(alias,app_url,approved_sha,eligible_from_cycle,enabled,verified)
VALUES ('modal-primary',
 'https://the-code-learner--cortex24b-workbench1-bridge.us-east.modal.run',
 NULL,'2027-01',0,0);

-- Set approved_sha only after a real Modal deployment + Proxy Auth ping,
-- then allow exactly that version's jobs to reserve the shared budget.
SELECT alias,app_url,approved_sha,enabled,verified,last_probe_ms,
       cycle_budget_cents,max_parallel_jobs,error_code
FROM compute_modal_workbench_apps ORDER BY alias;
