/**
 * CORTEX dual Modal workspace CPU bridge.
 * Neither GitHub Actions nor a public HTTP route is needed to dispatch jobs.
 * Selects only independently verified, budget-bounded workspaces and never
 * interprets API token bindings as HTTP proxy credentials.
 */
export const APPROVED_DEPLOY_SHA='9cc657ff52fe379447774bd824bed6c59b43ec93';
export const APPROVED_SOURCE='ci/modal/private_cpu_canary.py';
export const PROOF_SCHEMA='cortex-private-repo-modal-cpu-v1';
const MAX_MONTHLY_SAFE_CENTS=2500;  // $25 cap, $5 buffer under advertised $30.
const MAX_RECEIPT_BYTES=8192;
const CALL_ID=/^fc-[A-Za-z0-9-]{3,90}$/;
const JOB_ID=/^cortex-[a-z0-9-]{3,37}$/;
const SHA=/^[0-9a-f]{40}$/;
const ROUTES=Object.freeze({
  'modal-primary':Object.freeze({
    endpoint:'https://the-code-learner--cortex-24b-modal-primary-bridge.us-east.modal.run',
    firstCycle:'2027-01',priority:2,key:'MODAL_PROXY_TOKEN_ID',secret:'MODAL_PROXY_TOKEN_SECRET'
  }),
  'modal-secondary':Object.freeze({
    endpoint:'https://andanotheroneandanotherone--cortex-24b-modal-secondary-bridge.us-east.modal.run',
    firstCycle:'2026-12',priority:1,key:'MODAL_PROXY_TOKEN_ID_2',secret:'MODAL_PROXY_TOKEN_SECRET_2'
  }),
});
export function modalRoutes(){return ROUTES;}

function deny(code){throw new Error('modal-dual-denied:'+code);}
function monthUTC(now){
  const n=Number(now);
  if(!Number.isSafeInteger(n)||n<0)deny('invalid-clock');
  return new Date(n).toISOString().slice(0,7);
}
function rowMatches(row){
  const route=ROUTES[row?.alias];
  return route&&row.endpoint_url===route.endpoint&&row.approved_sha===APPROVED_DEPLOY_SHA&&
    row.priority===route.priority&&row.eligible_from_cycle===route.firstCycle;
}
export function selectModalAccount(rows,{now=Date.now(),costCents=5}={}){
  const cycle=monthUTC(now);
  if(!Array.isArray(rows)||!Number.isInteger(costCents)||costCents<0||costCents>100)
    deny('invalid-selection');
  const list=rows.filter(row=>rowMatches(row)&&
    row.enabled===1 && row.bridge_verified===1 &&
    row.usage_cycle===cycle && row.eligible_from_cycle<=cycle &&
    Number.isInteger(row.usage_checked_ms)&&
    now>=row.usage_checked_ms&&now-row.usage_checked_ms<6*60*60*1000 &&
    Number.isInteger(row.metered_cost_cents)&&
    row.metered_cost_cents>=0 && row.metered_cost_cents+costCents<=MAX_MONTHLY_SAFE_CENTS &&
    row.billed_cost_cents===0 &&
    Number.isInteger(row.verified_available_credit_cents)&&
    row.verified_available_credit_cents>=costCents+500
  ).sort((a,b)=>b.priority-a.priority);
  return list.length?list[0].alias:null;
}
export function verifyModalCpuJob(job,project) {
  const route=Object.values(ROUTES).find(x=>x.endpoint===job?.modal_endpoint);
  if(!route||!project||job.provider!=='modal'||job.profile!=='remote'||
      job.project_id!=='cortex-24b'||project.project_id!=='cortex-24b'||
      job.approved_sha!==APPROVED_DEPLOY_SHA||
      project.approved_sha!==APPROVED_DEPLOY_SHA||
      project.github_repo!=='the-code-learner/CORTEX'||
      job.source_path!==APPROVED_SOURCE||
      !JOB_ID.test(job.job_id||'') ||
      job.planned_gpu_seconds!==0 ||
      !Number.isInteger(job.timeout_seconds)||job.timeout_seconds>300||
      job.timeout_seconds<60||
      project.enabled!==1||project.allow_modal!==1 ||
      job.modal_payload_json!=='{"op":"submit_cpu_canary"}')
    deny('unapproved-cortex-cpu-job');
  return true;
}
function proxyHeaders(env,route) {
  const key=env?.[route.key],secret=env?.[route.secret];
  if(typeof key!=='string'||typeof secret!=='string'||
     !/^wk-[A-Za-z0-9_-]{8,200}$/.test(key)||
     !/^ws-[A-Za-z0-9_-]{8,200}$/.test(secret))
    deny('proxy-credentials-invalid');
  return {'Modal-Key':key,'Modal-Secret':secret,
    'Content-Type':'application/json',Accept:'application/json'};
}
async function requestModal(alias,payload,env,fetchFn,timeoutMs=25000) {
  const route=ROUTES[alias];
  if(!route)deny('unknown-workspace');
  const response=await fetchFn(route.endpoint,{
    method:'POST',redirect:'manual',headers:proxyHeaders(env,route),
    body:JSON.stringify(payload),signal:AbortSignal.timeout(timeoutMs)});
  if(!response||!response.ok||response.redirected)deny('modal-http-'+(response?.status||'unavailable'));
  const declared=Number(response.headers?.get?.('content-length')||0);
  if(!Number.isFinite(declared)||declared>MAX_RECEIPT_BYTES)deny('invalid-content-length');
  const text=await response.text();
  if(text.length>MAX_RECEIPT_BYTES)deny('oversized-response');
  let result;
  try {result=JSON.parse(text);}catch{deny('not-json');}
  if(!result||Array.isArray(result)||typeof result!=='object')deny('not-object');
  return result;
}
export async function inspectModalRoute(alias,env,{fetchFn=fetch,now=Date.now()}={}) {
  const ping=await requestModal(alias,{op:'ping'},env,fetchFn);
  if(ping.ok!==true||ping.state!=='READY'||ping.deployment_sha!==APPROVED_DEPLOY_SHA||
     ping.gpu_enabled!==false||ping.min_containers!==0)
    deny('deployment-proof-failed');
  const usage=await requestModal(alias,{op:'billing'},env,fetchFn);
  if(usage.ok!==true||usage.state!=='BILLING'||usage.deployment_sha!==APPROVED_DEPLOY_SHA||
     usage.cycle!==monthUTC(now)||usage.gpu_enabled!==false||
     !Number.isSafeInteger(usage.metered_cents)||usage.metered_cents<0||
     !Number.isSafeInteger(usage.billed_cents)||usage.billed_cents<0)
    deny('billing-proof-failed');
  const safe=usage.billed_cents===0&&usage.metered_cents<MAX_MONTHLY_SAFE_CENTS;
  return {alias,cycle:usage.cycle,metered_cents:usage.metered_cents,
    billed_cents:usage.billed_cents,remaining_cents:Math.max(0,3000-usage.metered_cents),
    safe,gpu_enabled:false};
}
/**
 * Called from an existing private Durable Object alarm. One D1 claim per hour
 * per workspace, one billing report (no GPU). Never automates a Modal GPU job.
 */
export async function refreshModalAccounts(env,{fetchFn=fetch,now=Date.now()}={}) {
  if(!env.JOBS_DB)return {state:'NO_DB'};
  const db=env.JOBS_DB;
  const r=await db.prepare(
    "SELECT alias,eligible_from_cycle,priority,endpoint_url,approved_sha,enabled,bridge_verified,"+
    "last_verified_ms,usage_cycle,usage_checked_ms,verified_available_credit_cents, "+
    "metered_cost_cents,billed_cost_cents FROM compute_modal_workspaces",
  ).all();
  if(!r.success)throw new Error('modal-registry-unavailable');
  const cycle=monthUTC(now),results=[];
  for(const row of r.results||[]) {
    if(!rowMatches(row)||row.eligible_from_cycle>cycle)continue;
    if(Number.isSafeInteger(row.last_verified_ms)&&row.last_verified_ms>now-3600000)continue;
    const claim=await db.prepare(
      "UPDATE compute_modal_workspaces SET last_verified_ms=? WHERE alias=? "+
      "AND (last_verified_ms IS NULL OR last_verified_ms<?)",
    ).bind(now,row.alias,now-3600000).run();
    if(!claim.success||Number(claim.meta?.changes)!==1)continue;
    try {
      const data=await inspectModalRoute(row.alias,env,{fetchFn,now});
      const updated=await db.prepare(
        "UPDATE compute_modal_workspaces SET enabled=?,bridge_verified=1,"+
        "usage_cycle=?,usage_checked_ms=?,metered_cost_cents=?,billed_cost_cents=?,"+
        "verified_available_credit_cents=?,last_probe_error=NULL "+
        "WHERE alias=? AND approved_sha=? AND endpoint_url=? AND last_verified_ms=?"
      ).bind(data.safe?1:0,cycle,now,data.metered_cents,data.billed_cents,
        data.remaining_cents,row.alias,APPROVED_DEPLOY_SHA,ROUTES[row.alias].endpoint,now).run();
      results.push({alias:row.alias,state:updated.success&&updated.meta?.changes===1?
        (data.safe?'ELIGIBLE_CPU':'CREDIT_GUARD_BLOCKED'):'NOT_DURABLE'});
    }catch(error) {
      // Fail closed on all network, proxy-token, billing, and proof errors.
      const msg=String(error?.message||'');
      const code=msg.startsWith('modal-dual-denied:')?
        msg.slice('modal-dual-denied:'.length):'provider-unavailable';
      const reason=/^(?:modal-http-[0-9]{3}|billing-proof-failed|deployment-proof-failed|proxy-credentials-invalid|not-json|not-object|oversized-response|invalid-content-length|provider-unavailable)$/.test(code)?
        code:'provider-unavailable';
      await db.prepare(
        "UPDATE compute_modal_workspaces SET enabled=0,bridge_verified=0,"+
        "verified_available_credit_cents=NULL,usage_checked_ms=NULL,last_probe_error=? "+
        "WHERE alias=? AND last_verified_ms=?"
      ).bind(reason,row.alias,now).run();
      results.push({alias:row.alias,state:'FAIL_CLOSED',reason});
    }
  }
  return {state:'CHECKED',results};
}
/** Queue-time selection never rewrites submitted/uncertain/completed jobs. */
export async function reroutePendingModalCanaries(env,{now=Date.now()}={}) {
  if(!env.JOBS_DB||env.COMPUTE_MODAL_ENABLED!=='1')return {state:'DISABLED'};
  const db=env.JOBS_DB;
  const all=await db.prepare("SELECT * FROM compute_modal_workspaces").all();
  if(!all.success)throw new Error('modal-registry-unavailable');
  const chosen=selectModalAccount(all.results||[],{now});
  if(!chosen)return {state:'NO_ELIGIBLE_ACCOUNT'};
  const target=ROUTES[chosen];
  const res=await db.prepare(
    "UPDATE compute_jobs SET modal_endpoint=? WHERE provider='modal' "+
    "AND project_id='cortex-24b' AND state='QUEUED' "+
    "AND approved_sha=? AND source_path=? AND planned_gpu_seconds=0 "+
    "AND modal_payload_json='{\"op\":\"submit_cpu_canary\"}' "+
    "AND modal_endpoint IN (?,?)"
  ).bind(target.endpoint,APPROVED_DEPLOY_SHA,APPROVED_SOURCE,
    ROUTES['modal-primary'].endpoint,ROUTES['modal-secondary'].endpoint).run();
  if(!res.success)throw new Error('modal-pending-route-update-failed');
  return {state:'SELECTED',workspace:chosen,retargeted:Number(res.meta?.changes)||0};
}
export async function submitModalCpu(job,project,env,fetchFn=fetch){
  verifyModalCpuJob(job,project);
  if(env.COMPUTE_MODAL_ENABLED!=='1')deny('disabled');
  const route=Object.entries(ROUTES).find(([,x])=>x.endpoint===job.modal_endpoint);
  if(!route)deny('unknown-endpoint');
  const data=await requestModal(route[0],{op:'submit_cpu_canary',job_id:job.job_id,
    approved_sha:APPROVED_DEPLOY_SHA},env,fetchFn);
  if(data.ok!==true||data.state!=='SUBMITTED'||data.job_id!==job.job_id||
     data.deployment_sha!==APPROVED_DEPLOY_SHA||!CALL_ID.test(data.call_id||''))
    deny('invalid-submission-receipt');
  return {versionNumber:1,url:'modal:call:'+route[0]+':'+data.call_id};
}
export async function pollDualModalCanaries(env,{fetchFn=fetch,now=Date.now()}={}){
  if(!env.JOBS_DB||env.COMPUTE_MODAL_ENABLED!=='1')return {checked:0,state:'DISABLED'};
  const db=env.JOBS_DB;
  const all=await db.prepare(
    "SELECT job_id,state,approved_sha,source_path,modal_endpoint,receipt_url FROM compute_jobs "+
    "WHERE provider='modal' AND state IN ('SUBMITTED','RUNNING') "+
    "ORDER BY attempt_ms ASC LIMIT 4").all();
  if(!all.success)throw new Error('modal-status-read-failed');
  const results=[];
  for(const job of all.results||[]){
    const match=/^modal:call:(modal-primary|modal-secondary):(fc-[A-Za-z0-9-]{3,90})$/.exec(job.receipt_url||'');
    const alias=match?.[1],callId=match?.[2];
    if(!alias||ROUTES[alias].endpoint!==job.modal_endpoint||
       job.approved_sha!==APPROVED_DEPLOY_SHA||job.source_path!==APPROVED_SOURCE||
       !JOB_ID.test(job.job_id||''))continue;
    try {
      const status=await requestModal(alias,{op:'status',call_id:callId},env,fetchFn);
      if(status.ok!==true||status.call_id!==callId)continue;
      let state=null,code=null;
      if(status.state==='RUNNING')state='RUNNING';
      else if(status.state==='FAILED'){state='FAILED';code='provider-failed';}
      else if(status.state==='COMPLETE'){
        const p=status.result;
        if(!p||p.schema!==PROOF_SCHEMA||p.job_id!==job.job_id||
           p.deployment_sha!==APPROVED_DEPLOY_SHA||p.state!=='COMPLETE'||
           p.source!=='the-code-learner/CORTEX (private)'||
           p.gpu_used!==false||p.dataset_used!==false||
           p.model_weights_loaded!==false){state='FAILED';code='proof-invalid';}
        else {
          const message=PROOF_SCHEMA+'\n'+APPROVED_DEPLOY_SHA+'\n'+job.job_id;
          const hash=new Uint8Array(await crypto.subtle.digest('SHA-256',
            new TextEncoder().encode(message)));
          const hex=[...hash].map(n=>n.toString(16).padStart(2,'0')).join('');
          state=p.proof_sha256===hex?'COMPLETE':'FAILED';
          if(state==='FAILED')code='proof-sha256-mismatch';
        }
      }
      if(!state)continue;
      const update=await db.prepare("UPDATE compute_jobs SET state=?,finished_ms=?,error_code=? "+
        "WHERE job_id=? AND receipt_url=? AND state IN ('SUBMITTED','RUNNING')"
      ).bind(state,(state==='COMPLETE'||state==='FAILED')?now:null,
        code,job.job_id,job.receipt_url).run();
      if(update.success&&Number(update.meta?.changes)===1)
        results.push({id:job.job_id,state});
    }catch{/* never retry uncertain provider work */}
  }
  return {checked:(all.results||[]).length,results};
}
