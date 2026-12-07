-- CORTEX private dynamic Modal GPU: idempotent, account-authenticated JOBS_DB.
-- No Proxy Token, Modal API secret, GitHub App secret or raw source in D1.
-- This schema was initially installed live on 2026-12-07.
CREATE TABLE IF NOT EXISTS compute_modal_gpu_apps (
 alias TEXT PRIMARY KEY NOT NULL CHECK(alias IN ('modal-primary','modal-secondary')),
 app_url TEXT NOT NULL, approved_sha TEXT NOT NULL,
 eligible_from_cycle TEXT NOT NULL,
 enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0,1)),
 verified INTEGER NOT NULL DEFAULT 0 CHECK(verified IN (0,1)),
 last_probe_ms INTEGER DEFAULT NULL, error_code TEXT DEFAULT NULL
);

CREATE TABLE IF NOT EXISTS compute_modal_gpu_jobs (
 job_id TEXT PRIMARY KEY NOT NULL,
 project_id TEXT NOT NULL REFERENCES compute_projects(project_id),
 source_sha TEXT NOT NULL,
 source_path TEXT NOT NULL CHECK(source_path='ci/modal/private_gpu_canary.py'),
 kind TEXT NOT NULL CHECK(kind='cuda_driver_canary'),
 gpu_type TEXT NOT NULL CHECK(gpu_type IN ('T4','L4','A10','L40S','A100-80GB','H100','H200')),
 gpu_count INTEGER NOT NULL CHECK(gpu_count IN (1,2,4,8)),
 timeout_seconds INTEGER NOT NULL CHECK(timeout_seconds BETWEEN 30 AND 180),
 state TEXT NOT NULL DEFAULT 'QUEUED' CHECK(state IN
  ('QUEUED','RESERVED','SUBMITTED','RUNNING','COMPLETE','FAILED','UNCERTAIN','BLOCKED')),
 workspace_alias TEXT DEFAULT NULL,
 reserve_cost_cents INTEGER NOT NULL DEFAULT 0 CHECK(reserve_cost_cents BETWEEN 0 AND 200),
 cycle TEXT DEFAULT NULL, created_ms INTEGER NOT NULL, attempt_ms INTEGER DEFAULT NULL,
 finished_ms INTEGER DEFAULT NULL, receipt_url TEXT DEFAULT NULL,
 evidence_sha256 TEXT DEFAULT NULL, evidence_json TEXT DEFAULT NULL,
 error_code TEXT DEFAULT NULL,
 CHECK(gpu_count!=8 OR gpu_type='H200')
);

INSERT OR IGNORE INTO compute_modal_gpu_apps
 (alias,app_url,approved_sha,eligible_from_cycle,enabled,verified)
VALUES ('modal-secondary',
 'https://andanotheroneandanotherone--cortex24b-gpu2-bridge.us-east.modal.run',
 '1e4e0a8de57fc6886cf56c056a05aa67b01d4356','2026-12',0,0);

INSERT OR IGNORE INTO compute_modal_gpu_apps
 (alias,app_url,approved_sha,eligible_from_cycle,enabled,verified)
VALUES ('modal-primary',
 'https://the-code-learner--cortex24b-gpu1-bridge.us-east.modal.run',
 '1e4e0a8de57fc6886cf56c056a05aa67b01d4356','2027-01',0,0);


-- Audit any operator-only correction to a provider receipt, without
-- changing or resubmitting the existing FunctionCall.
CREATE TABLE IF NOT EXISTS compute_modal_gpu_audit_events (
 event_id TEXT PRIMARY KEY NOT NULL,
 job_id TEXT NOT NULL REFERENCES compute_modal_gpu_jobs(job_id),
 observed_ms INTEGER NOT NULL,
 event_type TEXT NOT NULL,
 note TEXT NOT NULL
);

-- Do not infer successful GPU access from preconfigured registry entries.
-- The Durable Object must first cryptographically verify the exact deployment,
-- then the operator must enable GPU dispatch only under real monthly billing.
SELECT alias,app_url,approved_sha,enabled,verified,last_probe_ms,error_code
FROM compute_modal_gpu_apps ORDER BY alias;
