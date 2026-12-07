/**
 * Multi-repo compute queue. Only the authenticated Cloudflare account's
 * MCP/API access to JOBS_DB may enqueue jobs. There is NO public job route.
 * Host Worker polls this D1 queue from a Durable Object alarm. Modal is OFF.
 */
import { fetchPinnedPrivateGitHubPython } from './github-app-source.mjs';
import { fetchOriginalNative2DKaggleSource, originalNative2DNotebook } from './kaggle-native-source-bundle.mjs';
import { verifyModalCpuJob, submitModalCpu, refreshModalAccounts, reroutePendingModalCanaries } from './modal-dual-bridge.mjs';
const GITHUB_RAW = 'https://raw.githubusercontent.com/';
const KAGGLE_API = 'https://api.kaggle.com/v1/kernels.KernelsApiService/';
const MAX_SOURCE = 128 * 1024;
const REPO = /^[A-Za-z0-9_.-]{1,60}\/[A-Za-z0-9_.-]{1,90}$/;
const SHA = /^[0-9a-f]{40}$/;
const ID = /^[a-z][a-z0-9-]{2,43}$/;
const PATH = /^(?!\/)(?!.*(?:^|\/)\.{1,2}(?:\/|$))[a-zA-Z0-9_./-]{1,200}\.py$/;
const MODAL_HOST = /^[a-z0-9-]{3,110}\.modal\.run$/;
const STATES = new Set(['QUEUED', 'RESERVED', 'SUBMITTED', 'RUNNING', 'COMPLETE', 'FAILED', 'UNCERTAIN', 'BLOCKED']);

export function validateComputeJob(job, project) {
  const invalid = (reason) => { throw new Error('compute-job-denied:' + reason); };
  if (!job || !project || !ID.test(job.job_id) || !ID.test(project.project_id) ||
      job.project_id !== project.project_id || project.enabled !== 1) invalid('unapproved-project');
  if (!REPO.test(project.github_repo) || !SHA.test(project.approved_sha) ||
      !PATH.test(job.source_path) || job.approved_sha !== project.approved_sha) invalid('unreviewed-pinned-source');
  if (typeof job.source_path !== 'string' || job.source_path.includes('//') ||
      job.source_path.includes('\\') || project.github_repo.includes('..')) invalid('unsafe-source-path');
  if (!STATES.has(job.state) || job.state !== 'QUEUED') invalid('invalid-state');
  if (!Number.isSafeInteger(job.timeout_seconds) || job.timeout_seconds < 60 ||
      job.timeout_seconds > 21600) invalid('timeout');
  if (!Number.isSafeInteger(job.planned_gpu_seconds) || job.planned_gpu_seconds < 0 ||
      job.planned_gpu_seconds > 21600) invalid('quota');
  if (job.provider === 'kaggle' && (job.profile === 'cpu' || job.profile === 't4')) {
    if (job.planned_gpu_seconds !== (job.profile === 't4' ? job.timeout_seconds : 0))
      invalid('kaggle-budget-mismatch');
  } else if (job.provider === 'modal' && job.profile === 'remote') {
    // Modal bridge is a single SHA-pinned CORTEX CPU canary, never a generic
    // remote Python/GPU launcher. Reject any other D1-provided Modal payload.
    verifyModalCpuJob(job,project);
  } else invalid('unknown-provider-or-profile');
  return true;
}

export function allowedModalEndpoint(raw) {
  if (typeof raw !== 'string' || raw.length > 240) return null;
  try {
    const u = new URL(raw);
    if (u.protocol !== 'https:' || !MODAL_HOST.test(u.hostname) ||
        u.username || u.password || u.port || u.search || u.hash ||
        !/^\/[A-Za-z0-9_/-]{0,100}$/.test(u.pathname) ||
        u.pathname.includes('//')) return null;
    return u.href;
  } catch { return null; }
}

export function notebookFromPython(source, provenance=null) {
  if (typeof source !== 'string' || source.length < 1 || source.length > MAX_SOURCE ||
      source.indexOf('\u0000') !== -1) throw new Error('compute-source-rejected');
  const cells=[];
  if (provenance !== null) {
    if (!provenance || !SHA.test(provenance.sha) ||
        !REPO.test(provenance.repository) ||
        !PATH.test(provenance.sourcePath)) throw new Error('compute-notebook-provenance-invalid');
    // Separate initial code cell: Python from __future__ imports in the
    // approved script retain their required first-statement positioning.
    // These are public, immutable commit identifiers, NEVER bearer secrets.
    cells.push({
      cell_type:'code',id:'mcp-reviewed-source-identity',
      execution_count:null,metadata:{},outputs:[],
      source: 'POSTMASTER_APPROVED_SHA = '+JSON.stringify(provenance.sha)+'\n' +
        'POSTMASTER_APPROVED_REPO = '+JSON.stringify(provenance.repository)+'\n' +
        'POSTMASTER_SOURCE_PATH = '+JSON.stringify(provenance.sourcePath),
    });
  }
  cells.push({cell_type:'code',id:'mcp-approved-source',execution_count:null,
    metadata:{},outputs:[],source});
  return JSON.stringify({
    cells,
    metadata: {kernelspec: {display_name:'Python 3', language:'python', name:'python3'},
      language_info:{name:'python'}},
    nbformat:4, nbformat_minor:5,
  });
}

export function kagglePayload(job, project, owner, source) {
  if (!ID.test(job.job_id) || !/^[a-zA-Z0-9][a-zA-Z0-9_-]{1,39}$/.test(owner))
    throw new Error('compute-kaggle-owner-or-job');
  const slug = 'mcp-' + job.job_id;
  const request = {
    slug: owner + '/' + slug, newTitle: slug,
    text: source?.kind==='original-native-2d-bundle-v1'
      ? originalNative2DNotebook(source,{sha:project.approved_sha,
          repository:project.github_repo,sourcePath:job.source_path},notebookFromPython)
      : notebookFromPython(source,{sha:project.approved_sha,
          repository:project.github_repo,sourcePath:job.source_path}),
    kernelType:'notebook', language:'python',
    isPrivate:true, enableInternet: project.allow_internet === 1,
    enableGpu: job.profile === 't4', enableTpu:false,
    sessionTimeoutSeconds: job.timeout_seconds,
    kernelDataSources:[], datasetDataSources:[], competitionDataSources:[],
    modelDataSources:[], categoryIds:[],
  };
  if (job.profile === 't4') request.machineShape = 'NvidiaTeslaT4';
  return request;
}

export async function getPinnedPython(job, project, fetchFn = fetch, env = {}) {
  validateComputeJob(job,project);
  if ([
    'ci/kaggle/cortex_native_2d_cpu_worker_runner.py',
    'ci/kaggle/cortex_native_public_code_cpu_worker_runner.py'
  ].includes(job.source_path)) {
    const source=await fetchOriginalNative2DKaggleSource(job,project,env,fetchFn);
    notebookFromPython(source.runner);
    return source;
  }
  if (project.github_repo === 'the-code-learner/CORTEX' ||
      (env.GITHUB_APP_ALLOWED_REPO && env.GITHUB_APP_ALLOWED_REPO === project.github_repo)) {
    const source = await fetchPinnedPrivateGitHubPython({
      github_repo:project.github_repo,approved_sha:project.approved_sha,
      source_path:job.source_path,
    },env,fetchFn);
    notebookFromPython(source);
    return source;
  }
  const url = GITHUB_RAW + project.github_repo + '/' + project.approved_sha + '/' + job.source_path;
  const response = await fetchFn(url, {method:'GET', redirect:'manual',
    headers:{Accept:'text/plain','Cache-Control':'no-store'},
    signal:AbortSignal.timeout(20000)});
  if (!response.ok || response.url !== url ||
      Number(response.headers.get('content-length') || 0) > MAX_SOURCE)
    throw new Error('compute-pinned-source-unavailable');
  const source = await response.text();
  notebookFromPython(source);
  return source;
}

const CLAIM = `UPDATE compute_jobs
SET state='RESERVED', reserved_gpu_seconds=planned_gpu_seconds, attempt_ms=?
WHERE job_id=? AND state='QUEUED' AND
  (SELECT enabled FROM compute_projects WHERE project_id=compute_jobs.project_id)=1
  AND (provider <> 'modal' OR (
    (SELECT COUNT(*) FROM compute_jobs WHERE provider='modal' AND state IN ('RESERVED','SUBMITTED','RUNNING'))
    < (SELECT max_modal_jobs FROM compute_global_budget WHERE id=1)
    AND (SELECT COUNT(*) FROM compute_jobs AS modal_for_project
      WHERE modal_for_project.project_id=compute_jobs.project_id
      AND modal_for_project.provider='modal' AND modal_for_project.state IN ('RESERVED','SUBMITTED','RUNNING'))
    < (SELECT max_modal_jobs FROM compute_projects WHERE project_id=compute_jobs.project_id)
    AND EXISTS (
      SELECT 1 FROM compute_modal_workspaces AS account
      WHERE account.enabled=1 AND account.bridge_verified=1
      AND account.endpoint_url=compute_jobs.modal_endpoint
      AND account.approved_sha=compute_jobs.approved_sha
      AND account.usage_cycle=strftime('%Y-%m','now')
      AND account.usage_checked_ms >= (strftime('%s','now')*1000 - 21600000)
      AND account.billed_cost_cents=0
      AND account.metered_cost_cents BETWEEN 0 AND 2495
      AND account.verified_available_credit_cents >= 505
    )
  ))
  AND (provider <> 'kaggle' OR (
    (SELECT legacy_reserved_gpu_seconds FROM compute_global_budget WHERE id=1)
    + (SELECT COALESCE(SUM(reserved_gpu_seconds),0) FROM compute_jobs WHERE provider='kaggle')
    + planned_gpu_seconds <= (SELECT max_kaggle_gpu_seconds FROM compute_global_budget WHERE id=1)
    AND (SELECT COALESCE(SUM(reserved_gpu_seconds),0) FROM compute_jobs AS same_project
         WHERE same_project.project_id=compute_jobs.project_id AND same_project.provider='kaggle')
    + planned_gpu_seconds <= (SELECT max_kaggle_gpu_seconds FROM compute_projects
         WHERE project_id=compute_jobs.project_id)
  ))
RETURNING job_id, project_id, provider, profile, reserved_gpu_seconds`;

async function writeState(db, jobId, state, receipt) {
  if (!['SUBMITTED','UNCERTAIN','FAILED','BLOCKED'].includes(state))
    throw new Error('invalid-compute-state');
  const response = await db.prepare(
    "UPDATE compute_jobs SET state=?, receipt_url=?, receipt_version=?, error_code=?, finished_ms=? " +
    "WHERE job_id=? AND state='RESERVED'",
  ).bind(state, receipt?.url || null, receipt?.versionNumber || null,
    receipt?.errorCode || null,
    state === 'FAILED' || state === 'BLOCKED' ? Date.now() : null, jobId).run();
  if (!response.success || Number(response.meta?.changes) !== 1)
    throw new Error('compute-state-not-durable');
}

// Share the actual 30h quota with the ORIGINAL Postmaster scheduler.
// Both insert into RUN_DB.kaggle_launches. Separate database counters alone
// cannot guarantee a common quota: the original also sees these reservations.
async function reserveSharedGpu(env, job, now) {
  if (job.provider !== 'kaggle' || job.profile !== 't4') return true;
  if (!env.RUN_DB || typeof env.RUN_DB.prepare !== 'function')
    throw new Error('shared-Kaggle-D1-budget-unavailable');
  const r=await env.RUN_DB.prepare(
    "INSERT OR IGNORE INTO kaggle_launches " +
    "(slot_id,profile,source_sha,planned_gpu_seconds,state,reserved_at) " +
    "SELECT ?,'t4',?,?,'RESERVED',? WHERE " +
    "(SELECT COALESCE(SUM(planned_gpu_seconds),0) FROM kaggle_launches) + ? <= 108000"
  ).bind('mcp:'+job.job_id,job.approved_sha,job.planned_gpu_seconds,
    new Date(now).toISOString(),job.planned_gpu_seconds).run();
  if (!r.success) throw new Error('shared-Kaggle-D1-budget-write-failed');
  return Number(r.meta?.changes)===1;
}
async function closeSharedGpu(env,job,state,receipt) {
  if (job.provider !== 'kaggle' || job.profile !== 't4') return;
  const r=await env.RUN_DB.prepare(
    "UPDATE kaggle_launches SET state=?,response_version=?,response_url=? " +
    "WHERE slot_id=? AND state='RESERVED'"
  ).bind(state,receipt?.versionNumber||null,receipt?.url||null,
    'mcp:'+job.job_id).run();
  if (!r.success || Number(r.meta?.changes)!==1)
    throw new Error('shared-Kaggle-receipt-not-durable');
}

async function submitKaggle(job, project, source, env, fetchFn) {
  if (typeof env.KAGGLE_API_TOKEN !== 'string' || env.KAGGLE_API_TOKEN.length < 20 ||
      typeof env.KAGGLE_USERNAME !== 'string') throw new Error('kaggle-credentials-missing');
  const body=kagglePayload(job,project,env.KAGGLE_USERNAME,source);
  const r=await fetchFn(KAGGLE_API+'SaveKernel',{
    method:'POST',redirect:'manual', headers:{
      Authorization:'Bearer '+env.KAGGLE_API_TOKEN,
      'Content-Type':'application/json',Accept:'application/json'},
    body:JSON.stringify(body),signal:AbortSignal.timeout(25000),
  });
  if (!r.ok) throw new Error('kaggle-api-http-'+r.status);
  const data=await r.json();
  if (!data || data.error || !Number.isSafeInteger(data.versionNumber) ||
      data.versionNumber<1 || typeof data.url!=='string' ||
      !/^https:\/\/(www\.)?kaggle\.com\/code\//.test(data.url))
    throw new Error('kaggle-api-unconfirmed-receipt');
  return {versionNumber:data.versionNumber,url:data.url};
}

async function submitModal(job, project, env, fetchFn) {
  // All Modal HTTP calls go only to the pinned secondary-workspace endpoint.
  // Never send GitHub credentials or raw private source in the payload.
  return submitModalCpu(job,project,env,fetchFn);
}

/**
 * Called from the existing Durable Object alarm. This module has NO
 * HTTP entry point. Jobs are created only by authorized Cloudflare MCP
 * tools writing D1. No automatic retry of uncertain provider POSTs.
 */
export async function processComputeQueue(env, {now=Date.now(),fetchFn=fetch,maxJobs=2}={}) {
  if (!env.JOBS_DB || typeof env.JOBS_DB.prepare !== 'function')
    return {state:'NO_COMPUTE_DB',processed:0};
  const db=env.JOBS_DB;
  // One-time authenticated CPU-only bridge ping. This cannot submit a job:
  // D1 workspace remains disabled until its evidence is checked externally.
  try {
    await refreshModalAccounts(env,{fetchFn,now});
    if (env.COMPUTE_MODAL_ENABLED==='1') {
      await reroutePendingModalCanaries(env,{now});
    }
  } catch { /* missing billing, network or D1 fail closed */ }
  const r=await db.prepare(
    "SELECT j.*,p.github_repo,p.approved_sha AS project_sha,p.enabled,p.max_kaggle_gpu_seconds,"+
    "p.allow_modal,p.allow_internet FROM compute_jobs j JOIN compute_projects p "+
    "ON p.project_id=j.project_id WHERE j.state='QUEUED' AND j.not_before_ms<=? "+
    "AND (? = 1 OR j.provider <> 'modal') ORDER BY j.created_ms ASC LIMIT 12",
  ).bind(now,env.COMPUTE_MODAL_ENABLED==='1' ? 1 : 0).all();
  if (!r.success) throw new Error('compute-queue-read-failed');
  const results=[];
  let attempted=0;
  for(const job of r.results||[]) {
    if(attempted >= Math.max(1,Math.min(4,maxJobs))) break;
    const project={project_id:job.project_id, github_repo:job.github_repo,
      approved_sha:job.project_sha,enabled:job.enabled,
      allow_modal:job.allow_modal,allow_internet:job.allow_internet,
      max_kaggle_gpu_seconds:job.max_kaggle_gpu_seconds};
    if (job.provider==='modal' && env.COMPUTE_MODAL_ENABLED!=='1') {
      results.push({id:job.job_id,state:'MODAL_DISABLED'});continue;
    }
    let source;
    try {
      if (job.provider==='modal') {
        // The Modal CPU proof source was already packaged into an immutable,
        // separately verified Modal deployment. Never re-download or transmit
        // arbitrary Python at submission; enforce the exact pinned job instead.
        validateComputeJob(job,project);
        source=null;
      } else {
        source=await getPinnedPython(job,project,fetchFn,env);
      }
    } catch(e) {
      // Source admission rejects before either provider POST or budget
      // reservation. Keep the queue retryable, but persist ONLY an error
      // identifier vetted against an exact ASCII enum-like grammar, never
      // GitHub credentials, HTTP source contents, or provider response JSON.
      const raw=String(e?.message||e);
      // Source admission diagnostic is a controlled category only: even a
      // provider's response with arbitrary text is never persisted as-is.
      const fixed=[
        'original-native-import-closure-too-large',
        'original-native-source-unavailable-404',
        'original-native-source-unavailable-403',
        'original-native-source-response-too-large',
        'original-native-source-size-or-blob-denied',
        'original-native-total-bytes-over-budget',
        'original-native-full-2d-import-graph-incomplete',
        'original-native-source-git-sha-failed',
        'original-native-source-length-mismatch',
        'original-native-source-nonutf8',
        'original-native-source-unsafe-path',
        'original-native-token-rejected',
        'original-native-token-unrestricted',
        'original-native-installation-invalid',
        'gzip-bundle-over-limit','gzip-not-supported',
        'verified-preload-over-limit','untrusted-original-2d-bundle',
        'prelude-over-limit','bundle-json-too-large',
        'original-native-source-unsupported',
        'compute-source-rejected',
      ];
      const coded=fixed.find(k=>raw.includes(k));
      const safe=coded ? 'fixed-source-'+coded :
        /^(?:github-app-source-denied|original-native-source-bundle-denied|compute-job-denied):[a-z0-9-]{1,90}$/.test(raw)
        ? raw : (['TypeError','ReferenceError','SyntaxError','RangeError',
                    'TimeoutError','AggregateError'].includes(e?.name)
          ? 'source-runtime-'+e.name : 'source-unclassified-exception');
      try{
        await db.prepare(
          "INSERT INTO compute_source_admission_diagnostics "+
          "(job_id,error_code,checked_ms,attempts) VALUES (?,?,?,1) "+
          "ON CONFLICT(job_id) DO UPDATE SET error_code=excluded.error_code,"+
          "checked_ms=excluded.checked_ms,attempts=attempts+1"
        ).bind(job.job_id,safe,now).run();
      }catch{/* never change provider budget or retry semantics */}
      results.push({id:job.job_id,state:'SOURCE_INVALID',
        detail:safe});
      continue;
    }
    let claimed;
    try {const lock=await db.prepare(CLAIM).bind(now,job.job_id).all();
      claimed=lock.success && lock.results?.length===1;
    } catch(e){results.push({id:job.job_id,state:'CLAIM_ERROR'});continue;}
    if (!claimed){results.push({id:job.job_id,state:'BUDGET_OR_DUPLICATE'});continue;}
    attempted += 1;
    let sharedGpuReserved=false;
    try {
      sharedGpuReserved=await reserveSharedGpu(env,job,now);
      if (!sharedGpuReserved) {
        // No provider POST was attempted, so blocking is safe and final.
        await writeState(db,job.job_id,'BLOCKED',{errorCode:'shared-Kaggle-30h-cap'});
        results.push({id:job.job_id,state:'GLOBAL_GPU_BUDGET_EXHAUSTED'});
        continue;
      }
      const receipt=job.provider==='kaggle' ? await submitKaggle(job,project,source,env,fetchFn)
        : await submitModal(job,project,env,fetchFn);
      await closeSharedGpu(env,job,'SUBMITTED',receipt);
      await writeState(db,job.job_id,'SUBMITTED',receipt);
      results.push({id:job.job_id,state:'SUBMITTED',provider:job.provider});
    }catch(error){
      // A network timeout cannot prove if the provider accepted a POST.
      // Never automatically retry; keep both quota reservations.
      if (sharedGpuReserved) {
        try {await closeSharedGpu(env,job,'UNCERTAIN',null);} catch {}
      }
      await writeState(db,job.job_id,'UNCERTAIN',{
        errorCode:String(error?.message||error).slice(0,140),
      });
      results.push({id:job.job_id,state:'UNCERTAIN'});
    }
  }
  return {state:'PROCESSED',processed:results.length,results};
}

/** COMPLETE means remote notebook execution ended, not tests passed.
 * No quota refunds and no retry on failed/unknown status requests. */
export async function pollComputeKaggleJobs(env,{fetchFn=fetch,now=Date.now()}={}) {
  if (!env.JOBS_DB || !env.KAGGLE_API_TOKEN || !env.KAGGLE_USERNAME)
    return {checked:0,state:'NO_CREDENTIALS_OR_DB'};
  const db=env.JOBS_DB;
  const q=await db.prepare(
    "SELECT job_id,state FROM compute_jobs WHERE provider='kaggle' " +
    "AND state IN ('SUBMITTED','RUNNING') ORDER BY attempt_ms ASC LIMIT 4",
  ).all();
  if (!q.success) throw new Error('compute-status-read-failed');
  const results=[];
  for(const entry of q.results||[]) {
    try {
      const r=await fetchFn(KAGGLE_API+'GetKernelSessionStatus',{
        method:'POST',redirect:'manual',headers:{
          Authorization:'Bearer '+env.KAGGLE_API_TOKEN,
          'Content-Type':'application/json',Accept:'application/json'},
        // Match the already-verified read-only original EP2 collector: the
        // published private kernel version is v1. Without this selector
        // Kaggle can return a successful HTTP response with JSON null.
        body:JSON.stringify({userName:env.KAGGLE_USERNAME,
          kernelSlug:'mcp-'+entry.job_id,versionLabel:'v1'}),
        signal:AbortSignal.timeout(15000),
      });
      if(!r.ok)continue;
      const providerResponse=await r.json();
      const status=providerResponse?.status;
      // No Kaggle credentials or arbitrary response values are saved: only
      // an allowlisted status string or bounded structural diagnostic.
      const observed=(typeof status==='string' &&
        /^[a-zA-Z0-9._ -]{1,120}$/.test(status))
        ? status : (status===undefined||status===null
            ? 'MISSING_STATUS_KEYS_'+Object.keys(
                providerResponse && typeof providerResponse==='object'
                ? providerResponse : {}).filter(k=>/^[a-zA-Z0-9_]{1,24}$/.test(k))
                  .slice(0,8).join('_').slice(0,100)
            : 'NONSTRING_STATUS_'+typeof status);
      await db.prepare(
        'INSERT INTO compute_kaggle_provider_observations '+
        '(job_id,normalized_hint,observed_type,checked_ms) VALUES (?,?,?,?) '+
        'ON CONFLICT(job_id) DO UPDATE SET normalized_hint=excluded.normalized_hint,'+
        'observed_type=excluded.observed_type,checked_ms=excluded.checked_ms'
      ).bind(entry.job_id,observed.slice(0,120),typeof status,now).run();
      // Kaggle returns either bare statuses or KernelWorkerStatus-prefixed
      // enum strings. The old exact-only comparison could leave a terminal
      // T4 job stuck SUBMITTED forever with no checked evidence.
      const phase=typeof status==='string' && status.startsWith('KernelWorkerStatus.')
        ? status.slice('KernelWorkerStatus.'.length) : status;
      const safePhase=['QUEUED','PREPARING','PENDING','RUNNING',
        'COMPLETE','ERROR','CANCELLED'].includes(phase) ? phase : 'UNKNOWN';
      // Read-only provider telemetry. Does not resubmit, refund, retry GPU
      // or rely on GitHub Actions for status normalization.
      await db.prepare(
        'INSERT INTO compute_kaggle_provider_phases '+
        '(job_id,provider_phase,checked_ms,observation_count) VALUES (?,?,?,1) '+
        'ON CONFLICT(job_id) DO UPDATE SET provider_phase=excluded.provider_phase,'+
        'checked_ms=excluded.checked_ms,observation_count=observation_count+1'
      ).bind(entry.job_id,safePhase,now).run();
      const state=phase==='COMPLETE'?'COMPLETE':
        phase==='ERROR'||phase==='CANCELLED'?'FAILED':
        phase==='RUNNING'?'RUNNING':null;
      if (!state)continue;
      const x=await db.prepare(
        "UPDATE compute_jobs SET state=?, finished_ms=? " +
        "WHERE job_id=? AND state IN ('SUBMITTED','RUNNING')",
      ).bind(state,(state==='COMPLETE'||state==='FAILED')?now:null,entry.job_id).run();
      if(x.success&&Number(x.meta?.changes)===1)results.push({id:entry.job_id,state});
    } catch { /* transient read failure must never resubmit or consume quota */ }
  }
  return {checked:(q.results||[]).length,results};
}
