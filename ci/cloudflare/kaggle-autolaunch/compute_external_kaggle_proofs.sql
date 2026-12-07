-- Idempotent extension to existing JOBS_DB: read-only evidence for ONE
-- already-submitted CORTEX original Tiny EP2 Kaggle notebook.
-- No credentials, source files, provider submissions or GPU reservations.
-- Execute through account-authenticated Cloudflare D1 API.
CREATE TABLE IF NOT EXISTS compute_external_kaggle_proofs (
  proof_id TEXT PRIMARY KEY NOT NULL,
  owner TEXT NOT NULL,
  kernel_slug TEXT NOT NULL,
  source_sha TEXT NOT NULL,
  report_name TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'WAITING'
    CHECK (state IN (
      'WAITING','QUEUED','RUNNING','PREPARING','PENDING',
      'PROVIDER_COMPLETE_UNVERIFIED','GPU_PROOF_VERIFIED',
      'PROVIDER_ERROR','AUTH_ERROR','UNKNOWN'
    )),
  provider_phase TEXT DEFAULT NULL,
  last_checked_ms INTEGER DEFAULT NULL,
  evidence_sha256 TEXT DEFAULT NULL,
  evidence_json TEXT DEFAULT NULL,
  error_code TEXT DEFAULT NULL,
  verified_ms INTEGER DEFAULT NULL,
  last_output_host TEXT DEFAULT NULL,
  last_output_scheme TEXT DEFAULT NULL
);

-- Safe to apply again: it never changes the state of a prior proof.
INSERT OR IGNORE INTO compute_external_kaggle_proofs
(proof_id,owner,kernel_slug,source_sha,report_name,state)
VALUES (
  'original-ep2-cpu-offload-47692803180-1',
  'itsameeee','cortex-ep2-t4x2-cpu-offload-47692803180-1',
  '3d499885ace4243f7b6d1188998c52cbadbb22de',
  'cortex-native-ep2-t4x2-offload-result.json','WAITING'
);

-- Operators: never equate a nonempty receipt with validated source GPU proof.
SELECT proof_id,state,provider_phase,last_checked_ms,error_code,
       last_output_host,last_output_scheme,evidence_sha256,
       CASE WHEN evidence_json IS NULL THEN 0
            ELSE length(evidence_json) END evidence_bytes
FROM compute_external_kaggle_proofs
WHERE proof_id='original-ep2-cpu-offload-47692803180-1';
