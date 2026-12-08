/** Read-only Kaggle CORTEX private-source-bundle stdout receipt verifier.
 *
 * The pre-existing native Kaggle collector validates output JSON files for
 * six distinct original runners. This separate collector handles only FIVE
 * explicitly allowlisted, immutable, reviewed, one-file Python bundles.
 * It authenticates to Kaggle's version-locked ListKernelSessionOutput,
 * validates the source/Git-blob manifest fingerprint independently derived
 * from the GitHub App-reviewed bundle, and stores ONLY sanitized evidence.
 *
 * NO job launch, no retries, no GitHub Actions, no public HTTP route,
 * no logged Kaggle tokens or arbitrary provider output.
 */
const API = 'https://api.kaggle.com/v1/kernels.KernelsApiService/ListKernelSessionOutput';
const RECEIPT_PREFIX = 'CORTEX_SOURCE_CI_RECEIPT_JSON=';
const HEX40 = /^[a-f0-9]{40}$/;
const HEX64 = /^[a-f0-9]{64}$/;
const RANK_GRAD_KEYS = [
  'shared_encoder', 'kda_gate', 'sparse_layer1', 'sparse_layer2',
  'moe_router', 'mtp_head', 'mtp_transition'
];
const SPEC = Object.freeze({
  'cortex-kda-mtp-blobci-cpu-dec08a': {
    approved_sha: '75214f67d5010791adcf868f982812d3f98e47ad',
    source_path: 'ci/kaggle/private_kda_mtp_sourcebundle_cpu_20261208.py',
    embedded_sha: 'b4c64704ddcd5c310c7bac5b17bcbb57ef21f953',
    manifest_sha256: '50deac0796d597b6de1216e03f4348d767d39e7d7338799cdb5f795582b21638',
    schema: 'cortex-offline-private-source-bundle-cpu-v1',
    test_paths: [
      'tests/test_hybrid_kda_mtp.py',
      'tests/test_kda_checkpoint_layer.py',
      'tests/test_kda_mixed_precision.py',
      'tests/test_sequential_hybrid_mtp.py'
    ], count: 26, profile: 'cpu'
  },
  'cortex-mhc-bank-source-ci-dec08a': {
    approved_sha: '94a615c4b8e15f108961852805f144217afa1d73',
    source_path: 'ci/kaggle/private_mhc_shared_bank_sourcebundle_cpu_20261208.py',
    embedded_sha: 'd504c2c14e38635bd4ca9db19e1fd27accc3d5cb',
    manifest_sha256: '9f9dd0119d1ef8af2f62458a7869551de2cf81f57644bdadbd457ebd6150c44d',
    schema: 'cortex-offline-private-mhc-shared-bank-cpu-v1',
    test_paths: ['tests/test_mhc_shared_bank.py'], count: 24, profile: 'cpu'
  },
  'cortex-mhc-bank-amp-bf16-cpu-dec08a': {
    approved_sha: '126cb20122df832ea97f89d6bebb1db2b9c31b59',
    source_path: 'ci/kaggle/private_mhc_shared_bank_amp_cpu_20261208.py',
    embedded_sha: 'f2dfd326b8f36ff3241cc36167917eccf63f958a',
    manifest_sha256: '23b25b303191e68342069443a7c030fb1cb6dd5db19e8bce2c16d4f69cd693d7',
    schema: 'cortex-offline-private-mhc-shared-bank-amp-cpu-v1',
    test_paths: ['tests/test_mhc_shared_bank.py', 'tests/test_shared_bank_amp.py'],
    count: 25, profile: 'cpu'
  },
  'cortex-csa-topk-blobci-cpu-dec08a': {
    approved_sha: '7e33cefb1ac083bd453c0ab47ebd43b6526be52f',
    source_path: 'ci/kaggle/private_mhc_shared_bank_streaming_cpu_20261208.py',
    embedded_sha: '95f4fa890bdc8de034354b37455025c3ed6e3dc2',
    manifest_sha256: '9a2d22d2d6a766de276d2585b42445cc8365fc0cac60fbcda5e2abbf6976723d',
    schema: 'cortex-offline-private-mhc-streamed-bank-cpu-v1',
    test_paths: ['tests/test_shared_bank_amp.py', 'tests/test_shared_bank_streaming.py'],
    count: 25, profile: 'cpu'
  },
  'cortex-mhc-fim-mtp-e2e-cli-cpu-dec08a': {
    approved_sha: '8567a7dc60cad8ec1895e61c61add7204878310e',
    source_path: 'ci/kaggle/private_mhc_shared_streaming_e2e_cli_cpu_20261208.py',
    embedded_sha: '54bed3a381465bfa715ba04f9ebee0c0ae2c197d',
    manifest_sha256: '786b067019a93c36158ebf0ce75721fc21d6f0d78be499a7890a9400e24fdc6e',
    schema: 'cortex-offline-mhc-fim-mtp-full-cli-cpu-v1',
    test_paths: ['tests/test_shared_bank_streaming_cli.py', 'tests/test_mhc_mtp_cli.py'],
    count: 38, profile: 'cpu',
    expected_uncompressed_bytes: 190550
  },
  'cortex-csa-grad-e2e-cpu-dec08a': {
    approved_sha: '898591a4437b1b05cdca1bb04f26eecfc705f3d8',
    source_path: 'ci/kaggle/private_mhc_streamed_topk_grad_e2e_cpu_20261208.py',
    embedded_sha: 'e2752a054c66c30c1c645bc80b743e99b0e39c30',
    manifest_sha256: '1a72879d2a44ac7c53008f8f2328971420493ad46709dc7ba0699e5d0c12ffbc',
    schema: 'cortex-offline-mhc-streamed-topk-grad-e2e-cpu-v1',
    test_paths: [
      'tests/test_shared_bank_amp.py',
      'tests/test_shared_bank_streaming.py',
      'tests/test_shared_bank_streaming_cli.py',
      'tests/test_mhc_mtp_cli.py'
    ], count: 38, profile: 'cpu',
    expected_uncompressed_bytes: 197549
  },
  'cortex-csa-t4-proof-validator-cpu-dec08a': {
    approved_sha: '0d276e4ddcf921319ce59099ef81b4ead804a8e1',
    source_path: 'ci/kaggle/private_mhc_topk_t4x2_verifier_cpu_20261208.py',
    embedded_sha: '533a24b2a78f9c9d56a8a84427005e62404fb47f',
    manifest_sha256: 'f0bca750c869f139cbf18d7f0d5b8fc7fc58c2a21e852447dbd4ea0f841cbfc8',
    schema: 'cortex-offline-mhc-t4x2-receipt-verifier-cpu-v1',
    test_paths: ['tests/test_mhc_shared_topk_t4x2_receipt_validator.py'],
    count: 3, profile: 'cpu', expected_uncompressed_bytes: 106664
  },
  'cortex-csa-grad-t4x2-nccl-dec08a': {
    approved_sha: '84bb4a6eb97db606ca9b6b7149fc4b37b6576f81',
    source_path: 'ci/kaggle/private_mhc_shared_topk_autograd_t4x2_20261208.py',
    embedded_sha: '9da92e86baed6f378c1bc04bdadef9ccd7b3a7b4',
    manifest_sha256: '05f1104302ceb85b0af2a597c684110c6d473fadb8aec60fc26154c187a75b8a',
    schema: 'cortex-offline-mhc-streamed-topk-autograd-t4x2-neural-v1',
    test_paths: ['tests/test_mhc_shared_topk_autograd_t4x2_cuda.py'],
    count: 39, profile: 't4', expected_uncompressed_bytes: 208720,
    source_arch: 'mHC3-KDA-sharedKV-streamedTopK-replayed-sequentialMTP',
    scan_block_size: 3,
    required_grad_keys: [
      'topk_query_content', 'topk_query_position', 'topk_key_up',
      'shared_position_encoder'
    ]
  },
  'cortex-mhc-bank-t4x2-ampfix-dec08b': {
    approved_sha: '126cb20122df832ea97f89d6bebb1db2b9c31b59',
    source_path: 'ci/kaggle/private_mhc_shared_bank_sourcebundle_t4x2_ampfixed_20261208.py',
    embedded_sha: 'f2dfd326b8f36ff3241cc36167917eccf63f958a',
    manifest_sha256: 'ffddc40d0d6baa46e788a7a1d2851a93ad361c623143f12f21b2ddab480c038c',
    schema: 'cortex-offline-private-mhc-shared-bank-t4x2-v1',
    test_paths: ['tests/test_mhc_shared_bank_t4x2_cuda.py'],
    count: 25, profile: 't4'
  }
});
const JOB_IDS = Object.freeze(Object.keys(SPEC));
function denied(reason) {
  throw new Error('kaggle-source-bundle:' + reason);
}
function canonical(value) {
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (value !== null && typeof value === 'object')
    return '{' + Object.keys(value).sort()
      .map(k => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
  return JSON.stringify(value);
}
async function sha256(value) {
  const digest = await crypto.subtle.digest(
    'SHA-256', new TextEncoder().encode(value));
  return [...new Uint8Array(digest)]
    .map(x => x.toString(16).padStart(2, '0')).join('');
}
function sameArray(actual, expected) {
  return Array.isArray(actual) && actual.length === expected.length &&
    expected.every((value, i) => actual[i] === value);
}
export function sourceBundleSpec(jobId) {
  return SPEC[jobId] ?? null;
}
/** Kaggle's log is either an event array, a JSON-encoded event array or raw
 * stdout/stderr. Do not copy raw diagnostic output into D1 or console. */
export function parseKaggleSourceLog(raw) {
  if (typeof raw === 'string') {
    if (raw.length > 500000) denied('provider-log-oversized');
    const trimmed = raw.trim();
    if (trimmed.startsWith('[')) {
      let events;
      try { events = JSON.parse(trimmed); } catch { denied('provider-events-json'); }
      return parseKaggleSourceLog(events);
    }
    return raw;
  }
  if (!Array.isArray(raw) || raw.length > 10000)
    denied('provider-events-malformed');
  let log = '';
  for (const event of raw) {
    if (!event || typeof event !== 'object' ||
        Array.isArray(event) || typeof event.data !== 'string')
      denied('provider-event-invalid');
    const name = event.stream_name ?? event.streamName ?? 'stdout';
    if (name !== 'stdout' && name !== 'stderr') denied('provider-event-stream');
    // Python wrapper's receipt is written to stdout, never stderr.
    if (name === 'stdout') log += event.data;
    if (log.length > 500000) denied('provider-log-oversized');
  }
  return log;
}
export function extractSourceReceipt(raw) {
  const log = parseKaggleSourceLog(raw);
  if (!log) denied('provider-log-not-ready');
  const matched = log.split(/\r?\n/).filter(
    line => line.startsWith(RECEIPT_PREFIX));
  if (matched.length !== 1) denied('receipt-missing-or-ambiguous');
  const data = matched[0].slice(RECEIPT_PREFIX.length);
  if (data.length < 50 || data.length > 40000) denied('receipt-size-outside-bounds');
  let value;
  try { value = JSON.parse(data); } catch { denied('receipt-json-invalid'); }
  if (!value || Array.isArray(value) || typeof value !== 'object')
    denied('receipt-object-invalid');
  return value;
}
export async function verifyCortexBundleReceipt(job, receipt) {
  const expected = SPEC[job?.job_id];
  if (!expected || job.approved_sha !== expected.approved_sha ||
      job.source_path !== expected.source_path ||
      job.profile !== expected.profile || job.provider !== 'kaggle')
    denied('immutable-job-source-not-allowlisted');
  if (receipt.schema !== expected.schema ||
      receipt.source_sha !== expected.embedded_sha ||
      receipt.source_blob_manifest_sha256 !== expected.manifest_sha256 ||
      receipt.source_files !== expected.count ||
      !sameArray(receipt.test_paths, expected.test_paths) ||
      !Number.isSafeInteger(receipt.source_uncompressed_bytes) ||
      receipt.source_uncompressed_bytes < 5000 ||
      receipt.source_uncompressed_bytes > 256*1024 ||
      (expected.expected_uncompressed_bytes !== undefined &&
       receipt.source_uncompressed_bytes !== expected.expected_uncompressed_bytes))
    denied('private-source-manifest-or-test-list-mismatch');
  if (receipt.success === false ||
      (receipt.pytest_returncode !== null &&
       Number.isInteger(receipt.pytest_returncode) &&
       receipt.pytest_returncode !== 0) ||
      (receipt.torchrun_returncode !== undefined &&
       receipt.torchrun_returncode !== 0))
    denied('actual-neural-test-failed');
  if (receipt.success !== true ||
      typeof receipt.torch_version !== 'string' ||
      receipt.torch_version.length > 90 ||
      !Number.isFinite(receipt.elapsed_seconds) ||
      receipt.elapsed_seconds <= 0 ||
      receipt.elapsed_seconds > 1200)
    denied('test-success-fields-missing');
  const common = {
    schema: receipt.schema,
    source_sha: receipt.source_sha,
    source_blob_manifest_sha256: receipt.source_blob_manifest_sha256,
    source_files: receipt.source_files,
    source_uncompressed_bytes: receipt.source_uncompressed_bytes,
    test_paths: receipt.test_paths,
    torch_version: receipt.torch_version,
    elapsed_seconds: receipt.elapsed_seconds
  };
  if (expected.profile === 'cpu') {
    if (receipt.cpu_tests_only !== true ||
        receipt.pytest_returncode !== 0 ||
        typeof receipt.cuda_available_but_not_tested !== 'boolean')
      denied('cpu-pytest-result-not-verified');
    return {...common, profile: 'cpu', pytest_returncode: 0,
      physical_gpu_count: 0, github_actions_used: false};
  }
  if (receipt.cpu_tests_only !== false ||
      receipt.neural_training_cuda_required !== true ||
      receipt.expected_gpu_count !== 2 ||
      receipt.pytest_returncode !== null ||
      receipt.torchrun_returncode !== 0)
    denied('physical-gpu-neural-result-not-verified');
  const reports = receipt.two_rank_neural_reports;
  if (!Array.isArray(reports) || reports.length !== 2 ||
      !reports.every(r => r && typeof r === 'object' && !Array.isArray(r)) ||
      reports[0].rank !== 0 || reports[1].rank !== 1)
    denied('physical-two-rank-proof-missing');
  for (const r of reports) {
    if (r.world_size !== 2 || r.gpu_count !== 2 ||
        typeof r.device !== 'string' || !r.device.includes('T4') ||
        r.source_arch !==
          (expected.source_arch ?? 'mHC3-KDA-sharedKV-sequentialMTP') ||
        r.amp_dtype !== 'float16' ||
        r.kda_recurrent_state_dtype !== 'float32' ||
        r.optimizer_step !== 1 ||
        r.all_rank_weight_parity !== true ||
        r.full_chunk_cache_parity !== true ||
        r.target_greedy_parity !== true ||
        r.transactional_cache_parity !== true ||
        !Number.isSafeInteger(r.peak_cuda_allocated_bytes) ||
        r.peak_cuda_allocated_bytes <= 0 ||
        !Number.isSafeInteger(r.shared_bank_bytes) ||
        r.shared_bank_bytes <= 0 ||
        r.independent_bank_bytes_same_precision_estimate !== 2*r.shared_bank_bytes ||
        !HEX64.test(r.optimizer_model_digest_sha256 ?? '') ||
        !r.gradients || typeof r.gradients !== 'object' ||
        RANK_GRAD_KEYS.some(key => r.gradients[key] !== true))
      denied('physical-t4-neural-gradient-or-cache-proof-invalid');
    if (expected.scan_block_size !== undefined && (
        r.scan_block_size !== expected.scan_block_size ||
        r.selected_score_gradient_replay !== true ||
        r.autograd_training_tape_bounded !== true ||
        !Array.isArray(r.compute_capability) ||
        r.compute_capability.length !== 2 ||
        r.compute_capability[0] !== 7 ||
        r.compute_capability[1] !== 5 ||
        !Number.isSafeInteger(r.autograd_saved_tensors_short) ||
        r.autograd_saved_tensors_short < 1 ||
        r.autograd_saved_tensors_short >= 80 ||
        !Number.isSafeInteger(r.autograd_saved_tensors_long) ||
        r.autograd_saved_tensors_long < 1 ||
        r.autograd_saved_tensors_long > r.autograd_saved_tensors_short+3 ||
        (expected.required_grad_keys || []).some(key =>
          r.gradients[key] !== true)))
      denied('physical-t4-selected-score-autograd-or-tape-proof-invalid');
  }
  if (reports[0].optimizer_model_digest_sha256 !==
      reports[1].optimizer_model_digest_sha256)
    denied('nccl-two-rank-optimizer-divergence');
  const reportsDigest = await sha256(canonical(reports));
  if (receipt.two_rank_neural_evidence_sha256 !== reportsDigest)
    denied('rank-evidence-sha256-mismatch');
  return {...common, profile: 't4', torchrun_returncode: 0,
    physical_gpu_count: 2, physical_gpu_name: 'Tesla T4',
    peak_cuda_allocated_bytes_per_rank: reports.map(
      r => r.peak_cuda_allocated_bytes),
    optimizer_model_digest_sha256: reports[0].optimizer_model_digest_sha256,
    two_rank_neural_evidence_sha256: reportsDigest,
    github_actions_used: false};
}
async function readKaggleSourceReceipt(job, env, fetchFn) {
  const payload = {userName:env.KAGGLE_USERNAME,
    kernelSlug:'mcp-'+job.job_id,versionLabel:'v1',pageSize:100};
  const res = await fetchFn(API,{
    method:'POST',redirect:'manual',
    headers: {
      Authorization:'Bearer '+env.KAGGLE_API_TOKEN,
      'Content-Type':'application/json',Accept:'application/json'
    },
    body:JSON.stringify(payload),signal:AbortSignal.timeout(15000)
  });
  if (!res.ok || res.redirected ||
      Number(res.headers.get('content-length')||0)>2000000)
    denied('provider-log-list-unavailable');
  const response = await res.text();
  if (response.length > 2000000) denied('provider-log-list-oversized');
  let data;
  try { data = JSON.parse(response); } catch { denied('provider-response-json'); }
  if (!data || typeof data !== 'object' || Array.isArray(data))
    denied('provider-response-object-invalid');
  const stdout = data.log ?? data.outputLog ?? data.output_log ?? null;
  if (stdout === null) denied('provider-log-not-ready');
  return extractSourceReceipt(stdout);
}
/** Poll already submitted jobs only. Returns no raw notebook/code/log output. */
export async function pollCortexSourceBundleProofs(
    env,{fetchFn=fetch,now=Date.now(),maxJobs=2}={}) {
  if (!env.JOBS_DB || !env.KAGGLE_API_TOKEN || !env.KAGGLE_USERNAME)
    return {state:'NO_PROVIDER_OR_DB',checked:0};
  if (!Number.isSafeInteger(maxJobs) || maxJobs<1 || maxJobs>5)
    denied('unsafe-poll-batch-size');
  const db = env.JOBS_DB;
  const placeholders = JOB_IDS.map(()=>'?').join(',');
  const q = await db.prepare(
    'SELECT j.job_id,j.approved_sha,j.source_path,j.provider,j.profile,j.state,'+
    'COALESCE(p.attempt_count,0) attempts FROM compute_jobs j '+
    'LEFT JOIN compute_kaggle_ci_proofs p ON p.job_id=j.job_id '+
    'WHERE j.job_id IN ('+placeholders+') AND j.provider=\'kaggle\' '+
    'AND (j.state IN (\'COMPLETE\',\'FAILED\') OR '+
    '(j.state IN (\'SUBMITTED\',\'RUNNING\') AND j.profile=\'t4\' AND j.attempt_ms < ?)) '+
    'AND (p.job_id IS NULL OR (p.state=\'WAITING_OUTPUT\' AND '+
    'p.attempt_count < CASE WHEN j.profile=\'t4\' THEN 60 ELSE 5 END)) '+
    'ORDER BY COALESCE(p.last_checked_ms,0) ASC,j.created_ms ASC LIMIT ?'
  ).bind(...JOB_IDS,now-300000,maxJobs).all();
  if (!q.success) return {state:'D1_READ_ERROR',checked:0};
  const results = [];
  for (const job of q.results ?? []) {
    const expected = SPEC[job.job_id];
    if (!expected || expected.approved_sha !== job.approved_sha ||
        expected.source_path !== job.source_path ||
        expected.profile !== job.profile) {
      // Do not write a row for a job whose reviewed immutable source differs.
      results.push({job_id:job.job_id,state:'SOURCE_MISMATCH'});
      continue;
    }
    let state,code=null,evidence=null,hash=null;
    if (job.state === 'FAILED') {
      state='PROVIDER_FAILED';code='provider-terminal-failure';
    } else {
      try {
        const receipt = await readKaggleSourceReceipt(job,env,fetchFn);
        const summary = await verifyCortexBundleReceipt(job,receipt);
        evidence = canonical(summary);
        hash = await sha256(evidence);
        state=job.profile==='t4'?'GPU_PROOF_VERIFIED':'CPU_PROOF_VERIFIED';
      } catch (error) {
        const raw=String(error?.message ?? '');
        const reason=raw.startsWith('kaggle-source-bundle:')
          ?raw.slice('kaggle-source-bundle:'.length):'provider-read-transient';
        const hardFailure=(reason==='actual-neural-test-failed');
        // Unexpected notebook output cannot mark successful neural training.
        // For no output, bounded retries are read-only; never resubmit a job.
        state=hardFailure?'TESTS_FAILED':
          Number(job.attempts)>=(job.profile==='t4'?59:4)
            ?'PROOF_UNVERIFIED':'WAITING_OUTPUT';
        code=reason.slice(0,100);
      }
    }
    const saved=await db.prepare(
      'INSERT INTO compute_kaggle_ci_proofs '+
      '(job_id,approved_sha,source_path,profile,state,evidence_sha256,'+
      'evidence_json,error_code,last_checked_ms,attempt_count) '+
      'VALUES (?,?,?,?,?,?,?,?,?,1) ON CONFLICT(job_id) DO UPDATE SET '+
      'state=excluded.state,evidence_sha256=excluded.evidence_sha256,'+
      'evidence_json=excluded.evidence_json,error_code=excluded.error_code,'+
      'last_checked_ms=excluded.last_checked_ms,'+
      'attempt_count=compute_kaggle_ci_proofs.attempt_count+1 '+
      'WHERE compute_kaggle_ci_proofs.approved_sha=excluded.approved_sha '+
      'AND compute_kaggle_ci_proofs.source_path=excluded.source_path'
    ).bind(job.job_id,job.approved_sha,job.source_path,job.profile,state,
      hash,evidence,code,now).run();
    if (!saved.success || saved.meta?.changes!==1) continue;
    if (state==='GPU_PROOF_VERIFIED' &&
        (job.state==='SUBMITTED'||job.state==='RUNNING')) {
      // Only a real authenticated Kaggle 2-rank source proof can resolve an
      // uncertain status as COMPLETE. Never resubmit the same job.
      await db.prepare(
        'UPDATE compute_jobs SET state=\'COMPLETE\',finished_ms=? '+
        'WHERE job_id=? AND approved_sha=? AND state IN (\'SUBMITTED\',\'RUNNING\')'
      ).bind(now,job.job_id,job.approved_sha).run();
    }
    results.push({job_id:job.job_id,state});
  }
  return {state:'CHECKED',checked:q.results?.length??0,results};
}
