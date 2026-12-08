import { DurableObject } from 'cloudflare:workers';
import { processComputeQueue, pollComputeKaggleJobs } from './compute-mcp.mjs';
import { pollComputeKaggleCIProofs } from './kaggle-ci-worker-evidence.mjs';
import { pollDualModalCanaries } from './modal-dual-bridge.mjs';
import { pollExistingKaggleEp2 } from './kaggle-original-ep2-readonly.mjs';
import { refreshGpuApps, processGpuQueue, pollGpuJobs } from './modal-gpu-compute.mjs';
import { refreshNeuralApp, processNeuralQueue, pollNeuralJobs } from './modal-neural-compute.mjs';
import { refreshWorkbenchApps, processWorkbenchQueue, pollWorkbenchJobs } from './modal-workbench-compute.mjs';

/**
 * Postmaster MCP v10 OSS — private, host-only Kaggle CPU + T4 scheduler.
 *
 * No production Postmaster access, GitHub Actions, Modal API, public launch
 * route, or remote user-controlled code. Missing Kaggle secrets => inert.
 *
 * Kaggle SaveKernel JSON fields follow official Kaggle CLI + SDK; the
 * endpoint is POST https://api.kaggle.com/v1/kernels.KernelsApiService/SaveKernel.
 * A reservation or HTTP acknowledgment is NOT confirmation that a notebook
 * finished successfully.
 */
const CONFIG = Object.freeze({
  sourceSha: '18f60a9a32eef1e94ffc2d1cea2698d720f23d39',
  sourceBranch: 'ci/v10-kaggle-approved-test-18f60a9',
  sourceRepository: 'the-code-learner/mail-task-mcp-server',
  sourceFile: 'ci/kaggle/kernel-template.py',
  cron: '0 * * * *',
  timeWindowMs: 120 * 60 * 60 * 1000,
  dayMs: 24 * 60 * 60 * 1000,
  reservedGpuSecondsPerRun: 6 * 3600,
  gpuSoakSecondsPerRun: 5 * 3600,
  maxGpuBudgetSeconds: 30 * 3600,
  maxTemplateBytes: 256 * 1024,
});
const KAGGLE_API = 'https://api.kaggle.com/v1/kernels.KernelsApiService/SaveKernel';

function deny(reason) {
  throw new Error('postmaster-v10-kaggle-denied:' + reason);
}
function invariant(ok, reason) {
  if (!ok) deny(reason);
}
function protectCredentials(env) {
  if (env.KAGGLE_AUTORUN_ENABLED !== '1') return null;
  const token = env.KAGGLE_API_TOKEN;
  const owner = env.KAGGLE_USERNAME;
  if (typeof token !== 'string' || token.length < 20) return null;
  if (typeof owner !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9_-]{1,39}$/.test(owner)) return null;
  invariant(env.RUN_DB && typeof env.RUN_DB.prepare === 'function', 'dedicated-D1-lease-required');
  return {token, owner};
}
function pinnedSourceUrl() {
  return 'https://raw.githubusercontent.com/' + CONFIG.sourceRepository + '/' +
    CONFIG.sourceSha + '/' + CONFIG.sourceFile;
}
function renderSource(template, profile) {
  invariant(profile === 'cpu' || profile === 't4', 'invalid-profile');
  invariant(typeof template === 'string' && template.length > 500 &&
    template.length <= CONFIG.maxTemplateBytes, 'invalid-pinned-source-size');
  const replacements = {
    '__SOURCE_SHA__': CONFIG.sourceSha,
    '__SOURCE_BRANCH__': CONFIG.sourceBranch,
    '__MODE__': profile,
    '__T4_SOAK_SECONDS__': profile === 't4'
      ? String(CONFIG.gpuSoakSecondsPerRun) : '0',
  };
  for (const [needle, value] of Object.entries(replacements)) {
    invariant(template.split(needle).length === 2, 'missing-or-duplicate-template-placeholder');
    template = template.replace(needle, value);
  }
  invariant(!/__(?:SOURCE_SHA|SOURCE_BRANCH|MODE|T4_SOAK_SECONDS)__/.test(template),
    'unfinished-template-placeholder');
  return template;
}
async function loadReviewedSource() {
  const url = pinnedSourceUrl();
  let response;
  try {
    response = await fetch(url, {
      method: 'GET', redirect: 'manual',
      headers: {'Accept': 'text/plain', 'Cache-Control': 'no-store'},
      signal: AbortSignal.timeout(20000),
    });
  } catch {
    deny('reviewed-source-unreachable');
  }
  invariant(response.ok && response.url === url, 'reviewed-source-unavailable');
  const value = await response.text();
  invariant(value.length <= CONFIG.maxTemplateBytes && value.length > 500,
    'reviewed-source-length-out-of-range');
  renderSource(value, 'cpu');
  renderSource(value, 't4');
  return value;
}
function notebookPayload(renderedCode) {
  invariant(typeof renderedCode === 'string' && renderedCode.length > 500,
    'empty-reviewed-notebook-code');
  return JSON.stringify({
    cells: [{
      cell_type: 'code', id: 'postmaster-v10-suite',
      execution_count: null, metadata: {}, outputs: [],
      source: renderedCode,
    }],
    metadata: {
      kernelspec: {display_name: 'Python 3', language: 'python', name: 'python3'},
      language_info: {name: 'python'},
    },
    nbformat: 4, nbformat_minor: 5,
  });
}
function kernelRequest(owner, profile, source) {
  const isCpu = profile === 'cpu';
  const slug = isCpu
    ? 'postmaster-v10-cpu-security-notebook'
    : 'postmaster-v10-t4-compute-notebook';
  const result = {
    slug: owner + '/' + slug,
    newTitle: isCpu ? 'Postmaster v10 CPU security notebook' : 'Postmaster v10 T4 compute notebook',
    text: notebookPayload(renderSource(source, profile)),
    language: 'python',
    kernelType: 'notebook',
    isPrivate: true,
    enableInternet: true,
    enableGpu: !isCpu,
    enableTpu: false,
    sessionTimeoutSeconds: isCpu ? 3600 : CONFIG.reservedGpuSecondsPerRun,
    datasetDataSources: [],
    competitionDataSources: [],
    kernelDataSources: [],
    modelDataSources: [],
    categoryIds: [],
  };
  if (!isCpu) result.machineShape = 'NvidiaTeslaT4';
  return result;
}
async function getOrStartWindow(db, timestamp) {
  const started = await db.prepare(
    'INSERT OR IGNORE INTO kaggle_window (id,started_at_ms,expires_at_ms,source_sha) VALUES (1,?,?,?)',
  ).bind(timestamp, timestamp + CONFIG.timeWindowMs, CONFIG.sourceSha).run();
  invariant(started.success, 'cannot-start-durable-Kaggle-window');
  const window = await db.prepare(
    'SELECT started_at_ms,expires_at_ms,source_sha FROM kaggle_window WHERE id=1',
  ).first();
  invariant(window && Number.isSafeInteger(window.started_at_ms) &&
    Number.isSafeInteger(window.expires_at_ms) &&
    window.expires_at_ms - window.started_at_ms === CONFIG.timeWindowMs &&
    window.source_sha === CONFIG.sourceSha, 'untrusted-or-replayed-Kaggle-window');
  return window;
}
async function reserveSlot(db, slot, profile, timestamp) {
  const seconds = profile === 't4' ? CONFIG.reservedGpuSecondsPerRun : 0;
  // Unique slot, atomic budget SUM, no refunds on unknown Kaggle outcomes.
  const result = await db.prepare(
    "INSERT OR IGNORE INTO kaggle_launches " +
    "(slot_id,profile,source_sha,planned_gpu_seconds,state,reserved_at) " +
    "SELECT ?,?,?,?,'RESERVED',? " +
    "WHERE (SELECT COALESCE(SUM(planned_gpu_seconds),0) FROM kaggle_launches) + ? <= ?",
  ).bind(slot, profile, CONFIG.sourceSha, seconds,
    new Date(timestamp).toISOString(), seconds, CONFIG.maxGpuBudgetSeconds).run();
  invariant(result.success, 'cannot-reserve-durable-GPU-budget');
  return Number(result.meta && result.meta.changes || 0) === 1;
}
async function recordAttempt(db, slot, state, receipt) {
  const result = await db.prepare(
    "UPDATE kaggle_launches SET state=?,response_version=?,response_url=? " +
    "WHERE slot_id=? AND state='RESERVED'",
  ).bind(state,
    receipt ? receipt.versionNumber : null,
    receipt ? receipt.url.slice(0, 512) : null,
    slot).run();
  invariant(result.success && Number(result.meta && result.meta.changes) === 1,
    'Kaggle-attempt-receipt-not-durable');
}
async function callKaggle(token, request) {
  let response;
  try {
    response = await fetch(KAGGLE_API, {
      method: 'POST', redirect: 'manual',
      headers: {
        'Authorization': 'Bearer ' + token,
        'Content-Type': 'application/json',
        'Accept': 'application/json',
      },
      body: JSON.stringify(request),
      signal: AbortSignal.timeout(25000),
    });
  } catch {
    deny('Kaggle-submission-response-uncertain');
  }
  invariant(response.ok, 'Kaggle-submission-not-confirmed');
  const wire = await response.text();
  invariant(wire.length < 8192, 'Kaggle-receipt-untrusted');
  let body;
  try { body = JSON.parse(wire); } catch { deny('invalid-Kaggle-receipt'); }
  invariant(body && typeof body === 'object' && !body.error &&
    Number.isSafeInteger(body.versionNumber) && body.versionNumber >= 1 &&
    typeof body.url === 'string' &&
    /^https:\/\/(?:www\.)?kaggle\.com\//.test(body.url),
    'Kaggle-did-not-confirm-version');
  return {versionNumber: body.versionNumber, url: body.url};
}
export async function launchScheduled(event, env) {
  invariant(event && event.cron === CONFIG.cron &&
    Number.isSafeInteger(event.scheduledTime), 'untrusted-Cron-event');
  const credentials = protectCredentials(env);
  if (!credentials) return {state: 'WAITING_FOR_KAGGLE_SECRETS'};
  const now = event.scheduledTime;
  invariant(Number.isSafeInteger(now + CONFIG.timeWindowMs), 'invalid-schedule-time');
  const source = await loadReviewedSource();
  const window = await getOrStartWindow(env.RUN_DB, now);
  if (now < window.started_at_ms || now >= window.expires_at_ms)
    return {state: 'WINDOW_EXPIRED'};
  const slotIndex = Math.floor((now - window.started_at_ms) / CONFIG.dayMs);
  const completed = [];
  for (const profile of ['cpu', 't4']) {
    const slot = 'v10:' + window.started_at_ms + ':' + slotIndex + ':' + profile;
    if (!await reserveSlot(env.RUN_DB, slot, profile, now)) {
      completed.push({profile, state: 'ALREADY_RESERVED_OR_BUDGET_EXHAUSTED'});
      continue;
    }
    try {
      const receipt = await callKaggle(credentials.token,
        kernelRequest(credentials.owner, profile, source));
      await recordAttempt(env.RUN_DB, slot, 'SUBMITTED', receipt);
      completed.push({profile, state: 'SUBMITTED', version: receipt.versionNumber});
    } catch {
      // Uncertain POST may already have launched a job; never retry the slot.
      await recordAttempt(env.RUN_DB, slot, 'UNCERTAIN', null);
      completed.push({profile, state: 'UNCERTAIN'});
    }
  }
  return {state: 'FINISHED', window_slot: slotIndex, results: completed};
}
// Uses Cloudflare Durable Object alarms instead of account-limited Cron triggers.
// After initial one-time arming, no incoming requests or public bootstrap are
// necessary: the persistent alarm wakes autonomously every hour.
export class KaggleAlarmClock extends DurableObject {
  async fetch(request) {
    if (new URL(request.url).pathname !== '/seed')
      return new Response('Not found', {status: 404});
    const old = await this.ctx.storage.getAlarm();
    if (old === null || old <= Date.now())
      await this.ctx.storage.setAlarm(Date.now() + 60000);
    const next = await this.ctx.storage.getAlarm();
    return new Response(JSON.stringify({
      armed: next !== null, next_at_ms: next,
    }), {headers: {'Content-Type': 'application/json'}});
  }

  async alarm() {
    let stop = false;
    try {
      // Account-authenticated MCP/D1 queue; no public HTTP launch API.
      // Poll accepted MCP Kaggle notebooks; COMPLETE is not proof of test success.
      // Status read errors do not affect legacy Postmaster or cause retries.
      try { await pollComputeKaggleJobs(this.env); }
      catch (statusError) {
        console.error('MCP compute status read failed:',
          statusError instanceof Error ? statusError.message : 'untrusted-error');
      }
      // New source-SHA-pinned Kaggle CI proofs, not Kaggle status-only
      // COMPLETE. Does not launch jobs, access public app routes, or use Actions.
      try { await pollComputeKaggleCIProofs(this.env); }
      catch { console.error('CORTEX private Kaggle CI evidence collector denied safely'); }
      // Strict read-only monitor for the ONE already-submitted original Tiny
      // mHC/KDA/TopK EP2 Kaggle 2-T4 CPU-AdamW-offload notebook. Never pushes.
      try { await pollExistingKaggleEp2(this.env); }
      catch {
        console.error('CORTEX existing Kaggle EP2 read-only collector failed safely');
      }
      try { await pollDualModalCanaries(this.env); }
      catch (modalPollError) {
        console.error('MCP Modal CPU polling failed safely:',
          modalPollError instanceof Error ? modalPollError.message : 'untrusted-error');
      }
      // Separate source-locked GPU control plane. Ping/status calls consume
      // CPU only; dispatch requires COMPUTE_MODAL_GPU_ENABLED=1 and an atomic
      // per-workspace USD reservation in D1. No GPU on an unverified app.
      try { await refreshGpuApps(this.env); }
      catch { console.error('CORTEX Modal GPU preflight failed closed'); }
      try { await pollGpuJobs(this.env); }
      catch { console.error('CORTEX Modal GPU receipt polling failed safely'); }
      try {
        const gpu = await processGpuQueue(this.env);
        if (gpu.processed) console.log('CORTEX Modal GPU queue:', JSON.stringify(gpu));
      } catch { console.error('CORTEX Modal GPU dispatch denied safely'); }
      // Separate fixed-source original neural GPU pytest control plane. Both
      // hardware and neural queues share one D1 USD reservation and a global
      // single-GPU-job concurrency gate. An authenticated ping never runs GPU.
      try { await refreshNeuralApp(this.env); }
      catch { console.error('CORTEX private neural app preflight denied'); }
      try { await pollNeuralJobs(this.env); }
      catch { console.error('CORTEX private neural result polling failed safely'); }
      try {
        const neural = await processNeuralQueue(this.env);
        if (neural.processed)
          console.log('CORTEX neural GPU queue:', JSON.stringify(neural));
      } catch { console.error('CORTEX neural GPU dispatch failed closed'); }
      // General approved-source experiments: Python, pytest, torchrun,
      // per-job CPU/GPU/memory/duration and durable Modal Volume outputs.
      // Source and spend are checked on both the CPU Modal endpoint and D1.
      try { await refreshWorkbenchApps(this.env); }
      catch { console.error('CORTEX workbench app authentication failed closed'); }
      try { await pollWorkbenchJobs(this.env); }
      catch { console.error('CORTEX workbench receipt monitoring failed safely'); }
      try {
        const batch = await processWorkbenchQueue(this.env);
        if (batch.processed)
          console.log('CORTEX workbench:', JSON.stringify(batch));
      } catch { console.error('CORTEX workbench budget admission denied'); }
      // Compute queue failure must NEVER block the existing Postmaster tests.
      try {
        const compute = await processComputeQueue(this.env);
        if (compute.processed)
          console.log('MCP compute queue:', JSON.stringify(compute));
      } catch (computeError) {
        console.error('MCP compute queue failed safely:',
          computeError instanceof Error ? computeError.message : 'untrusted-error');
      }
      const result = await launchScheduled({
        cron: CONFIG.cron, scheduledTime: Date.now(),
      }, this.env);
      console.log('v10 Kaggle durable alarm:', JSON.stringify(result));
      stop = result.state === 'WINDOW_EXPIRED';
    } catch (error) {
      console.error('v10 Kaggle durable alarm failed:',
        error instanceof Error ? error.message : 'untrusted-error');
    } finally {
      // DO alarms are at-least-once, not periodic automatically. Re-arm only
      // while the 120-hour window remains open or credentials are missing.
      // D1 UNIQUE lease prevents duplicate CPU/T4 submissions on any retry.
      // Keep generic MCP queue alive even after legacy Postmaster window expires.
      // Five-minute polling needs no extra account Cron Trigger.
      // Keep five-minute cadence when idle, accelerate active source-pinned
      // Kaggle CPU CI or Modal jobs without changing provider reservations.
      // Keep the five-minute legacy Postmaster cadence when idle. Only while
      // *explicitly queued/running* CORTEX GPU tests exist, temporarily poll
      // once per minute for their receipts; do not activate any GPU here.
      // An UNCERTAIN job is not auto-retried and therefore does not trigger a
      // fast polling loop. A failed D1 lookup falls back to five minutes.
      let nextDelay = 5 * 60 * 1000;
      try {
        // Kaggle original PyTorch CPU/T4 proof polling must not depend
        // on Modal being enabled (the Modal free tier may be exhausted).
        // The atomic D1 queue itself decides whether 60s or 5min is
        // needed; no extra GPU/CI notebook is launched by this read.
        if (this.env.JOBS_DB) {
          const pending = await this.env.JOBS_DB.prepare(
            "SELECT " +
            "(SELECT COUNT(*) FROM compute_modal_gpu_jobs WHERE " +
            "state IN ('QUEUED','RESERVED','SUBMITTED','RUNNING')) + " +
            "(SELECT COUNT(*) FROM compute_modal_neural_jobs WHERE " +
            "state IN ('QUEUED','RESERVED','SUBMITTED','RUNNING')) + " +
            "(SELECT COUNT(*) FROM compute_modal_workbench_jobs WHERE " +
            "state IN ('QUEUED','RESERVED','SUBMITTED','RUNNING')) + " +
            // New Kaggle CPU CI jobs receive 60s polling for at most 45m.
            // Expired/UNCERTAIN/failed submissions never keep DO hot forever.
            // No new Kaggle push or GPU job is created by this read.
            "(SELECT COUNT(*) FROM compute_jobs WHERE provider='kaggle' " +
            "AND profile='cpu' AND created_ms >= ? " +
            "AND state IN ('QUEUED','RESERVED','SUBMITTED','RUNNING')) + " +
            // True Kaggle T4 neural original source CI may return a null
            // provider status even while a submitted notebook is alive.
            // Proof polling is entirely READ-ONLY, never allocates GPU;
            // accelerate until actual provider proof or 45-minute horizon.
            "(SELECT COUNT(*) FROM compute_jobs WHERE provider='kaggle' " +
            "AND profile='t4' AND source_path=" +
            "'ci/kaggle/cortex_native_public_code_cpu_worker_runner.py' " +
            "AND attempt_ms >= ? AND state IN ('SUBMITTED','RUNNING')) AS n"
          ).bind(Date.now() - 45 * 60 * 1000,
                 Date.now() - 45 * 60 * 1000).first();
          if (Number(pending?.n) > 0) nextDelay = 60 * 1000;
        }
      } catch { /* never interrupt durable alarm re-arming */ }
      await this.ctx.storage.setAlarm(Date.now() + nextDelay);
    }
  }
}

export default {
  async fetch() { return new Response('Not found', {status: 404}); },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(launchScheduled(event, env).then(
      result => console.log('v10 Kaggle scheduler:', JSON.stringify(result)),
      error => console.error('v10 Kaggle scheduler refused:',
        error instanceof Error ? error.message : 'untrusted-error'),
    ));
  },
};
// Deliberately no Modal usage: MODAL_TOKEN_ID/MODAL_TOKEN_SECRET are inert.
