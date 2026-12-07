/**
 * CORTEX-24B CPU-only bridge to the deployed Modal second workspace.
 * The HTTP edge enforces Modal Proxy Auth using wk-/ws- tokens.
 * No arbitrary source, GPU, billable policy overrides, or public submit routes.
 */
export const MODAL_SECONDARY_URL =
  'https://andanotheroneandanotherone--cortex-24b-modal-secondary-bridge.us-east.modal.run';
export const MODAL_SECONDARY_DEPLOY_SHA =
  '9cc657ff52fe379447774bd824bed6c59b43ec93';
export const MODAL_CPU_SOURCE_PATH = 'ci/modal/private_cpu_canary.py';
export const MODAL_CPU_PROOF_SCHEMA = 'cortex-private-repo-modal-cpu-v1';
const CALL_ID = /^fc-[a-zA-Z0-9-]{3,90}$/;
const JOB_ID = /^cortex-[a-z0-9-]{3,37}$/;
const MAX_RESPONSE_CHARS = 8192;

function fail(reason) { throw new Error('modal-secondary-denied:' + reason); }
function endpointAllowed(url) { return url === MODAL_SECONDARY_URL; }
function jsonPayload(input, limit=500) {
  if (typeof input !== 'string' || input.length > limit) fail('invalid-json-payload');
  let payload;
  try { payload = JSON.parse(input); }
  catch { fail('invalid-json-payload'); }
  if (!payload || Array.isArray(payload) || typeof payload !== 'object')
    fail('invalid-json-payload');
  return payload;
}

export function validateModalCpuCanaryJob(job,project) {
  if (!job || !project || project.project_id!=='cortex-24b' ||
      project.github_repo!=='the-code-learner/CORTEX' ||
      project.approved_sha!==MODAL_SECONDARY_DEPLOY_SHA ||
      job.approved_sha!==MODAL_SECONDARY_DEPLOY_SHA ||
      job.project_id!==project.project_id || !JOB_ID.test(job.job_id||''))
    fail('not-approved-cortex-source');
  if (job.provider!=='modal' || job.profile!=='remote' ||
      job.planned_gpu_seconds!==0 || job.timeout_seconds<60 ||
      job.timeout_seconds>300 || project.allow_modal!==1 ||
      project.enabled!==1 || job.source_path!==MODAL_CPU_SOURCE_PATH)
    fail('not-approved-cpu-only-job');
  if (!endpointAllowed(job.modal_endpoint)) fail('unapproved-modal-workspace-endpoint');
  const p=jsonPayload(job.modal_payload_json);
  if (Object.keys(p).length!==1 || p.op!=='submit_cpu_canary')
    fail('unapproved-modal-operation');
  return true;
}

export function proxyHeaders(env) {
  if (!env || typeof env!=='object' ||
      typeof env.MODAL_PROXY_TOKEN_ID_2!=='string' ||
      typeof env.MODAL_PROXY_TOKEN_SECRET_2!=='string' ||
      !/^wk-[a-zA-Z0-9_-]{8,200}$/.test(env.MODAL_PROXY_TOKEN_ID_2) ||
      !/^ws-[a-zA-Z0-9_-]{8,200}$/.test(env.MODAL_PROXY_TOKEN_SECRET_2))
    fail('proxy-credentials-unavailable-or-invalid');
  return {
    'Modal-Key':env.MODAL_PROXY_TOKEN_ID_2,
    'Modal-Secret':env.MODAL_PROXY_TOKEN_SECRET_2,
    'Content-Type':'application/json',
    Accept:'application/json',
  };
}

async function remoteRequest(env,payload,fetchFn,timeoutMs=25000) {
  const headers=proxyHeaders(env);
  const response=await fetchFn(MODAL_SECONDARY_URL,{
    method:'POST',redirect:'manual',headers,body:JSON.stringify(payload),
    signal:AbortSignal.timeout(timeoutMs),
  });
  // Never accept redirected token-bearing requests, even to another Modal host.
  if (!response || !response.ok || response.redirected)
    fail('modal-http-'+(response?.status||'unavailable'));
  const statedLen=Number(response.headers?.get?.('content-length')||0);
  if (!Number.isFinite(statedLen) || statedLen>MAX_RESPONSE_CHARS)
    fail('oversized-modal-response');
  const raw=await response.text();
  if (raw.length>MAX_RESPONSE_CHARS) fail('oversized-modal-response');
  return jsonPayload(raw,MAX_RESPONSE_CHARS);
}

export async function pingModalSecondary(env,fetchFn=fetch) {
  const data=await remoteRequest(env,{op:'ping'},fetchFn);
  if (data.ok!==true || data.state!=='READY' ||
      data.deployment_sha!==MODAL_SECONDARY_DEPLOY_SHA ||
      data.gpu_enabled!==false || data.min_containers!==0)
    fail('modal-ping-proof-mismatch');
  return {state:'VERIFIED',deployment_sha:data.deployment_sha};
}

/** Run once when D1 has not yet verified the newly deployed app.
 * Keep enabled=0 so an authenticated edge-ping alone cannot submit jobs.
 * This is called by the existing private DO alarm, not a public URL. */
export async function probeModalSecondary(env,{fetchFn=fetch,now=Date.now()}={}) {
  if (!env.JOBS_DB || !env.MODAL_PROXY_TOKEN_ID_2 ||
      !env.MODAL_PROXY_TOKEN_SECRET_2)
    return {state:'NOT_CONFIGURED'};
  const db=env.JOBS_DB;
  const r=await db.prepare(
    "SELECT alias,enabled,bridge_verified,last_verified_ms FROM compute_modal_workspaces " +
    "WHERE alias='modal-secondary'",
  ).first();
  if (!r || r.alias!=='modal-secondary') return {state:'NO_WORKSPACE_REGISTRY'};
  if (r.bridge_verified===1) return {state:'ALREADY_VERIFIED'};
  if (r.enabled!==0) return {state:'REGISTRY_NOT_FAIL_CLOSED'};
  // A failed probe never loops at the five-minute alarm cadence: one attempt
  // per hour, enforced by an atomic D1 claim, even with multiple DO alarms.
  if (r.last_verified_ms!==null && Number(r.last_verified_ms)>now-3600000)
    return {state:'PROBE_BACKOFF'};
  const claim=await db.prepare(
    "UPDATE compute_modal_workspaces SET last_verified_ms=? " +
    "WHERE alias='modal-secondary' AND enabled=0 AND bridge_verified=0 " +
    "AND (last_verified_ms IS NULL OR last_verified_ms<?)",
  ).bind(now,now-3600000).run();
  if (!claim.success || Number(claim.meta?.changes)!==1)
    return {state:'PROBE_ALREADY_CLAIMED'};
  try {
    const evidence=await pingModalSecondary(env,fetchFn);
    const updated=await db.prepare(
      "UPDATE compute_modal_workspaces SET bridge_verified=1,last_verified_ms=?,last_probe_error=NULL " +
      "WHERE alias='modal-secondary' AND enabled=0 AND bridge_verified=0",
    ).bind(now).run();
    if (!updated.success || Number(updated.meta?.changes)!==1)
      return {state:'VERIFICATION_NOT_DURABLE'};
    return evidence;
  } catch(e) {
    // Sanitize: never record Proxy Tokens, request/response bodies, or headers.
    const msg=String(e?.message||e);
    const reason=msg.startsWith('modal-secondary-denied:')
      ? msg.slice(23,110) : 'provider-temporarily-unavailable';
    // Store only a bounded, structured, secret-free error category. The
    // remote HTTP response, credentials and private source are never stored.
    const safe=/^(?:modal-http-[0-9]{3}|modal-ping-proof-mismatch|proxy-credentials-unavailable-or-invalid|oversized-modal-response|invalid-json-payload|provider-temporarily-unavailable)$/;
    const diagnostic=safe.test(reason)?reason:'provider-temporarily-unavailable';
    try {
      await db.prepare(
        "UPDATE compute_modal_workspaces SET last_probe_error=? " +
        "WHERE alias='modal-secondary' AND enabled=0 AND bridge_verified=0",
      ).bind(diagnostic).run();
    } catch { /* diagnostic failure cannot change provider or quota state */ }
    return {state:'NOT_VERIFIED',reason:diagnostic};
  }
}

export async function submitModalSecondaryCanary(job,project,env,fetchFn=fetch) {
  validateModalCpuCanaryJob(job,project);
  if (env.COMPUTE_MODAL_ENABLED!=='1') fail('compute-modal-disabled');
  const res=await remoteRequest(env,{
    op:'submit_cpu_canary',job_id:job.job_id,
    approved_sha:project.approved_sha,
  },fetchFn);
  if (res.ok!==true || res.state!=='SUBMITTED' ||
      res.job_id!==job.job_id ||
      res.deployment_sha!==MODAL_SECONDARY_DEPLOY_SHA ||
      !CALL_ID.test(res.call_id||'')) fail('invalid-modal-receipt');
  return {versionNumber:1,url:'modal:call:'+res.call_id};
}

export async function pollModalSecondaryCanaries(env,{fetchFn=fetch,now=Date.now()}={}) {
  if (!env.JOBS_DB || env.COMPUTE_MODAL_ENABLED!=='1')
    return {checked:0,state:'MODAL_DISABLED'};
  const db=env.JOBS_DB;
  const q=await db.prepare(
    "SELECT job_id,approved_sha,source_path,modal_endpoint,receipt_url " +
    "FROM compute_jobs WHERE provider='modal' AND profile='remote' " +
    "AND state IN ('SUBMITTED','RUNNING') ORDER BY attempt_ms ASC LIMIT 4",
  ).all();
  if (!q.success) throw new Error('modal-status-queue-read-failed');
  const outcomes=[];
  for(const entry of q.results||[]) {
    const callId=typeof entry.receipt_url==='string' &&
      entry.receipt_url.startsWith('modal:call:') ?
      entry.receipt_url.slice('modal:call:'.length):null;
    if (!JOB_ID.test(entry.job_id||'') ||
        entry.approved_sha!==MODAL_SECONDARY_DEPLOY_SHA ||
        entry.source_path!==MODAL_CPU_SOURCE_PATH ||
        !endpointAllowed(entry.modal_endpoint) || !CALL_ID.test(callId||'')){
      outcomes.push({id:entry.job_id,state:'INVALID_RECEIPT'});
      continue;
    }
    try {
      const body=await remoteRequest(env,{op:'status',call_id:callId},fetchFn);
      if (body.ok!==true || body.call_id!==callId) continue;
      let state=null,code=null;
      if (body.state==='RUNNING') state='RUNNING';
      else if (body.state==='FAILED') {state='FAILED';code='modal-cpu-exit-failed';}
      else if (body.state==='COMPLETE') {
        const proof=body.result;
        if (proof?.schema!==MODAL_CPU_PROOF_SCHEMA ||
            proof?.state!=='COMPLETE' ||
            proof?.source!=='the-code-learner/CORTEX (private)' ||
            proof?.job_id!==entry.job_id ||
            proof?.deployment_sha!==MODAL_SECONDARY_DEPLOY_SHA ||
            proof?.gpu_used!==false || proof?.dataset_used!==false ||
            proof?.model_weights_loaded!==false) {
          state='FAILED'; code='modal-cpu-invalid-proof';
        } else {
          const message=MODAL_CPU_PROOF_SCHEMA+'\n'+
            MODAL_SECONDARY_DEPLOY_SHA+'\n'+entry.job_id;
          const digest=new Uint8Array(await crypto.subtle.digest(
            'SHA-256',new TextEncoder().encode(message)));
          const hex=[...digest].map(n=>n.toString(16).padStart(2,'0')).join('');
          state=proof.proof_sha256===hex?'COMPLETE':'FAILED';
          if(state==='FAILED') code='modal-cpu-proof-hash-mismatch';
        }
      }
      if (!state) continue;
      const updated=await db.prepare(
        "UPDATE compute_jobs SET state=?,finished_ms=?,error_code=? " +
        "WHERE provider='modal' AND job_id=? AND receipt_url=? " +
        "AND state IN ('SUBMITTED','RUNNING')",
      ).bind(state,(state==='COMPLETE'||state==='FAILED')?now:null,
        code,entry.job_id,entry.receipt_url).run();
      if(updated.success && Number(updated.meta?.changes)===1)
        outcomes.push({id:entry.job_id,state,error_code:code});
    } catch { /* transient read failure must never resubmit provider job */ }
  }
  return {checked:(q.results||[]).length,results:outcomes};
}
