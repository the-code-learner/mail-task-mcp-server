-- CORTEX source-pinned neural CUDA recipes, shared Modal workspace budget.
-- Idempotent schema for Cloudflare JOBS_DB, originally created 2026-12-07.
-- Only authorized Cloudflare account APIs may insert jobs. No secrets in D1.
CREATE TABLE IF NOT EXISTS compute_modal_neural_apps (
 alias TEXT PRIMARY KEY NOT NULL CHECK(alias IN ('modal-secondary')),
 app_url TEXT NOT NULL,
 approved_sha TEXT NOT NULL,
 enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0,1)),
 verified INTEGER NOT NULL DEFAULT 0 CHECK(verified IN (0,1)),
 last_probe_ms INTEGER DEFAULT NULL,
 error_code TEXT DEFAULT NULL
);

CREATE TABLE IF NOT EXISTS compute_modal_neural_jobs (
 job_id TEXT PRIMARY KEY NOT NULL,
 project_id TEXT NOT NULL REFERENCES compute_projects(project_id),
 source_sha TEXT NOT NULL,
 recipe_id TEXT NOT NULL CHECK(recipe_id IN
  ('mhc_kda_topk_ep2_cpu_adamw',
   'kda_fsdp2_resume_fp32',
   'hybrid_tiny_fsdp2_shards')),
 gpu_type TEXT NOT NULL CHECK(gpu_type IN ('T4','L4')),
 gpu_count INTEGER NOT NULL DEFAULT 2 CHECK(gpu_count=2),
 timeout_seconds INTEGER NOT NULL CHECK(timeout_seconds BETWEEN 120 AND 600),
 state TEXT NOT NULL DEFAULT 'QUEUED' CHECK(state IN
  ('QUEUED','RESERVED','SUBMITTED','RUNNING','COMPLETE','FAILED',
   'UNCERTAIN','BLOCKED')),
 workspace_alias TEXT DEFAULT NULL,
 reserve_cost_cents INTEGER NOT NULL DEFAULT 0
  CHECK(reserve_cost_cents BETWEEN 0 AND 200),
 cycle TEXT DEFAULT NULL,
 created_ms INTEGER NOT NULL,
 attempt_ms INTEGER DEFAULT NULL,
 finished_ms INTEGER DEFAULT NULL,
 receipt_url TEXT DEFAULT NULL,
 evidence_sha256 TEXT DEFAULT NULL,
 evidence_json TEXT DEFAULT NULL,
 error_code TEXT DEFAULT NULL
);

-- No direct enablement: only authenticated app SHA/proxy proof from the
-- existing private Durable Object may set enabled=1, verified=1.
INSERT OR IGNORE INTO compute_modal_neural_apps
(alias,app_url,approved_sha,enabled,verified)
VALUES (
 'modal-secondary',
 'https://andanotheroneandanotherone--cortex24b-neural2-bridge.us-east.modal.run',
 '0ddc9707c615d18f8155e567e3dd319facec40b0',
 0,0
);

SELECT alias,app_url,approved_sha,enabled,verified,last_probe_ms,error_code
FROM compute_modal_neural_apps ORDER BY alias;
