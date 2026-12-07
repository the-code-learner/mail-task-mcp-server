/**
 * CORTEX private general Modal workbench:
 * - any .py entrypoint from the EXACT reviewed CORTEX image snapshot
 * - Python, pytest, torchrun; dynamic GPU, CPU, memory, duration and arguments
 * - separate account/month billing, atomic D1 reservation, no public API
 * - Modal Volume persisted checkpoints, logs and source-/job-bound receipts
 *
 * GPU job execution is NEVER performed by Cloudflare or GitHub Actions.
 * Missing billing/auth/SHA/budget fails closed; uncertain submission NEVER
 * retries or releases its account reservation.
 */
export const WORKBENCH_SCHEMA='cortex-modal-workbench-v1';
const MAX_RESERVE_CENTS=2300,FRESH_MS=21600000;
export const WORKBENCH_PRICES=Object.freeze({
 T4:0.000164,L4:0.000222,A10:0.000306,L40S:0.000553,
 'A100-80GB':0.000747,H100:0.001192,H200:0.001386,
 B200:0.002081,B300:0.002497
});
export const WORKBENCH_ROUTES=Object.freeze({
 'modal-primary':Object.freeze({
  app:'cortex24b-workbench1',
  endpoint:'https://the-code-learner--cortex24b-workbench1-bridge.us-east.modal.run',
  key:'MODAL_PROXY_TOKEN_ID',secret:'MODAL_PROXY_TOKEN_SECRET',
  cycle:'2027-01',priority:2}),
 'modal-secondary':Object.freeze({
  app:'cortex24b-workbench2',
  endpoint:'https://andanotheroneandanotherone--cortex24b-workbench2-bridge.us-east.modal.run',
  key:'MODAL_PROXY_TOKEN_ID_2',secret:'MODAL_PROXY_TOKEN_SECRET_2',
  cycle:'2026-12',priority:1})
});
const JOB=/^cortex-run-[a-z0-9][a-z0-9-]{2,66}$/;
const HEX40=/^[0-9a-f]{40}$/;
const HEX64=/^[0-9a-f]{64}$/;
const CALL=/^fc-[A-Za-z0-9-]{3,90}$/;
const KEY=/^[A-Z][A-Z0-9_]{0,63}$/;
const DIRS=['ci/modal/','cortex/','training/','tests/','scripts/'];
const ENV_NAMES=new Set(['OMP_NUM_THREADS','NCCL_DEBUG','PYTHONHASHSEED','TOKENIZERS_PARALLELISM']);
const forbidden=['TOKEN','PASSWORD','SECRET','API_KEY','ACCESS_KEY','PRIVATE_KEY'];
function fail(message){throw new Error('workbench-denied:'+message);}
const isInt=v=>Number.isSafeInteger(v)&&typeof v==='number';
const isObject=v=>v!==null&&typeof v==='object'&&!Array.isArray(v);
const ascii=s=>typeof s==='string'&&/^[\x00-\x7F]*$/.test(s);
const cycleOf=now=>new Date(now).toISOString().slice(0,7);
export function canonicalJson(value){
 if(value===null)return 'null';
 if(value===true)return 'true';
 if(value===false)return 'false';
 if(typeof value==='number'){
  if(!isInt(value))fail('non-integer-canonical-value');
  return JSON.stringify(value);
 }
 if(typeof value==='string'){
  if(!ascii(value))fail('non-ascii-canonical-value');
  return JSON.stringify(value);
 }
 if(Array.isArray(value))return '['+value.map(canonicalJson).join(',')+']';
 if(isObject(value))
  return '{'+Object.keys(value).sort().map(k=>canonicalJson(k)+':'+canonicalJson(value[k])).join(',')+'}';
 fail('unsupported-canonical-value');
}
export async function sha256Text(text){
 const raw=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text));
 return [...new Uint8Array(raw)].map(x=>x.toString(16).padStart(2,'0')).join('');
}
export function validateWorkbenchSpec(spec,sha){
 if(!isObject(spec)||!HEX40.test(sha||'')||
    !JOB.test(spec.job_id||'')||spec.source_sha!==sha)
  fail('invalid-job-or-source');
 const keys=['job_id','source_sha','entrypoint','mode','argv','env','gpu','gpu_count',
   'cpu_millicores','memory_mb','timeout_seconds','dataset_subdir'];
 if(Object.keys(spec).some(k=>!keys.includes(k)))fail('unexpected-job-property');
 const path=spec.entrypoint;
 if(typeof path!=='string'||path.length<1||path.length>180||!ascii(path)||
    path.includes('\\')||path.includes('%')||path.startsWith('/')||
    path.includes('//')||path.split('/').some(s=>s==='.'||s==='..')||
    !path.endsWith('.py')||!DIRS.some(p=>path.startsWith(p)))
  fail('invalid-script-path');
 if(!['python','pytest','torchrun'].includes(spec.mode))fail('invalid-mode');
 if(spec.gpu===null){
  if(spec.gpu_count!==0||spec.mode==='torchrun')fail('invalid-cpu-profile');
 }else if(typeof spec.gpu!=='string'||
   !Object.prototype.hasOwnProperty.call(WORKBENCH_PRICES,spec.gpu)||
   ![1,2,4,8].includes(spec.gpu_count))
  fail('invalid-gpu-profile');
 if(!isInt(spec.cpu_millicores)||spec.cpu_millicores<125||spec.cpu_millicores>32000||
    !isInt(spec.memory_mb)||spec.memory_mb<512||spec.memory_mb>262144||
    !isInt(spec.timeout_seconds)||spec.timeout_seconds<60||
    spec.timeout_seconds>86400)
  fail('invalid-resource-shape');
 if(!Array.isArray(spec.argv)||spec.argv.length>64||
    spec.argv.some(s=>!ascii(s)||s.length>2048||s.includes('\0')))
  fail('invalid-script-arguments');
 if(!isObject(spec.env)||Object.keys(spec.env).length>32)
  fail('invalid-script-environment');
 for(const [key,value] of Object.entries(spec.env)){
  if(!KEY.test(key)||(!key.startsWith('CORTEX_')&&!ENV_NAMES.has(key))||
     forbidden.some(s=>key.includes(s))||
     !ascii(value)||value.length>2048||value.includes('\0'))
    fail('invalid-script-environment');
 }
 const ds=spec.dataset_subdir;
 if(typeof ds!=='string'||ds.length>140||!ascii(ds)||
    ds.startsWith('/')||ds.includes('\\')||ds.includes('%')||
    (ds!==''&&ds.split('/').some(s=>s===''||s==='.'||s==='..')))
  fail('invalid-dataset-path');
 const canon=canonicalJson(spec);
 if(new TextEncoder().encode(canon).length>16384)fail('oversize-job-spec');
 return spec;
}
export function workbenchReserveCents(spec){
 validateWorkbenchSpec(spec,spec.source_sha);
 const gpuRate=spec.gpu===null?0:WORKBENCH_PRICES[spec.gpu]*spec.gpu_count;
 const rate=gpuRate+0.0000131*spec.cpu_millicores/1000+
   0.00000222*spec.memory_mb/1024;
 const cents=Math.ceil((rate*spec.timeout_seconds*1.5+0.10)*100)+2;
 if(cents<1||cents>MAX_RESERVE_CENTS)fail('job-exceeds-account-budget');
 return cents;
}
function proxyHeaders(env,alias){
 const route=WORKBENCH_ROUTES[alias],key=route&&env?.[route.key],secret=route&&env?.[route.secret];
 if(typeof key!=='string'||typeof secret!=='string'||
    !/^wk-[A-Za-z0-9_-]{8,200}$/.test(key)||
    !/^ws-[A-Za-z0-9_-]{8,200}$/.test(secret))
  fail('proxy-auth-unavailable');
 return {'Modal-Key':key,'Modal-Secret':secret,
   'Content-Type':'application/json',Accept:'application/json'};
}
async function requestWorkbench(env,alias,body,{fetchFn=fetch}={}){
 const route=WORKBENCH_ROUTES[alias];
 if(!route)fail('unapproved-workspace');
 const response=await fetchFn(route.endpoint,{
   method:'POST',redirect:'manual',headers:proxyHeaders(env,alias),
   body:JSON.stringify(body),signal:AbortSignal.timeout(25000)});
 if(!response||!response.ok||response.redirected)
  fail('provider-http-'+(response?.status||'unavailable'));
 const len=Number(response.headers?.get?.('content-length')||0);
 if(!Number.isFinite(len)||len>32768)fail('response-oversize');
 const raw=await response.text();
 if(raw.length>32768)fail('response-oversize');
 let data;try{data=JSON.parse(raw);}catch{fail('invalid-provider-json');}
 if(!isObject(data))fail('invalid-provider-json');
 return data;
}
/** Authenticated CPU-only app check. No GPU can be scheduled by this operation. */
export async function inspectWorkbenchApp(env,alias,sourceSha,{fetchFn=fetch}={}){
 const route=WORKBENCH_ROUTES[alias];
 if(!route||!HEX40.test(sourceSha||''))fail('unapproved-app');
 const p=await requestWorkbench(env,alias,{op:'ping_workbench'},{fetchFn});
 if(p.ok!==true||p.state!=='READY'||p.app!==route.app||
    p.deployment_sha!==sourceSha||p.schema!==WORKBENCH_SCHEMA||
    p.source_pinned!==true||p.supports_cpu!==true||p.supports_gpu!==true||
    JSON.stringify(p.modes)!=='["python","pytest","torchrun"]'||
    !Array.isArray(p.gpu_families)||
    Object.keys(WORKBENCH_PRICES).some(g=>!p.gpu_families.includes(g))||
    !isInt(p.max_seconds)||p.max_seconds!==86400||
    p.volume_artifacts!==route.app+'-artifacts'||
    p.volume_datasets!==route.app+'-datasets')
  fail('app-identity-or-source-unverified');
 return {alias,source_sha:sourceSha};
}
export async function refreshWorkbenchApps(env,{fetchFn=fetch,now=Date.now()}={}){
 if(!env.JOBS_DB)return {state:'NO_DB'};
 const db=env.JOBS_DB,rows=await db.prepare(
   "SELECT w.alias,w.app_url,w.approved_sha,w.eligible_from_cycle,w.last_probe_ms,"+
   "a.enabled AS workspace_enabled,a.bridge_verified AS workspace_verified "+
   "FROM compute_modal_workbench_apps AS w JOIN compute_modal_workspaces AS a "+
   "ON a.alias=w.alias ORDER BY w.alias"
 ).all();
 if(!rows.success)throw new Error('workbench-app-ledger-unavailable');
 const out=[];
 for(const a of rows.results||[]){
  const route=WORKBENCH_ROUTES[a.alias];
  if(!route||a.app_url!==route.endpoint||!HEX40.test(a.approved_sha||'')||
     a.eligible_from_cycle!==route.cycle||route.cycle>cycleOf(now)||
     a.workspace_enabled!==1||a.workspace_verified!==1)continue;
  if(isInt(a.last_probe_ms)&&now-a.last_probe_ms<3600000)continue;
  const claim=await db.prepare(
    "UPDATE compute_modal_workbench_apps SET last_probe_ms=? WHERE alias=? "+
    "AND (last_probe_ms IS NULL OR last_probe_ms<?)"
  ).bind(now,a.alias,now-3600000).run();
  if(!claim.success||claim.meta?.changes!==1)continue;
  try{
   await inspectWorkbenchApp(env,a.alias,a.approved_sha,{fetchFn});
   const result=await db.prepare(
     "UPDATE compute_modal_workbench_apps SET enabled=1,verified=1,error_code=NULL "+
     "WHERE alias=? AND approved_sha=? AND last_probe_ms=?"
   ).bind(a.alias,a.approved_sha,now).run();
   out.push({alias:a.alias,state:result.success&&result.meta?.changes===1?
     'VERIFIED':'NOT_DURABLE'});
  }catch(err){
   const text=String(err?.message||'');
   const code=text.startsWith('workbench-denied:')?
     text.slice('workbench-denied:'.length):'provider-unavailable';
   // Fixed categorical diagnostics ONLY. Never store raw provider response,
   // signed URLs, request headers, Proxy Tokens or executable source.
   const reason=/^(?:provider-http-[0-9]{3}|proxy-auth-unavailable|app-identity-or-source-unverified|response-oversize|invalid-provider-json)$/.test(code)
     ?code:'provider-unavailable';
   await db.prepare(
     "UPDATE compute_modal_workbench_apps SET enabled=0,verified=0,error_code=? "+
     "WHERE alias=? AND last_probe_ms=?"
   ).bind(reason,a.alias,now).run();
   out.push({alias:a.alias,state:'FAIL_CLOSED',reason});
  }
 }
 return {state:'CHECKED',apps:out};
}
const ALLRESERVES=[
 "SELECT (SELECT COALESCE(SUM(reserve_cost_cents),0) FROM compute_modal_gpu_jobs",
 " WHERE workspace_alias=? AND cycle=?) +",
 "(SELECT COALESCE(SUM(reserve_cost_cents),0) FROM compute_modal_neural_jobs",
 " WHERE workspace_alias=? AND cycle=?) +",
 "(SELECT COALESCE(SUM(reserve_cost_cents),0) FROM compute_modal_workbench_jobs",
 " WHERE workspace_alias=? AND cycle=?) AS reserved"
].join(' ');
export function chooseWorkbenchAccount(rows,{now=Date.now(),reserve,existing={},sourceSha}={}){
 if(!HEX40.test(sourceSha||''))fail('unapproved-source-for-account-selection');
 const cycle=cycleOf(now);
 const valid=(rows||[]).filter(a=>{
  const route=WORKBENCH_ROUTES[a?.alias],used=existing[a.alias]||0;
  return route&&a.app_url===route.endpoint&&a.approved_sha===sourceSha&&
   a.eligible_from_cycle===route.cycle&&route.cycle<=cycle&&
   a.app_enabled===1&&a.app_verified===1&&
   a.workspace_enabled===1&&a.workspace_verified===1&&
   a.usage_cycle===cycle&&a.billed_cost_cents===0&&
   isInt(a.usage_checked_ms)&&now>=a.usage_checked_ms&&
   now-a.usage_checked_ms<FRESH_MS&&
   isInt(a.last_probe_ms)&&now>=a.last_probe_ms&&
   now-a.last_probe_ms<FRESH_MS&&
   isInt(a.metered_cost_cents)&&a.metered_cost_cents>=0&&
   isInt(a.verified_available_credit_cents)&&
   a.verified_available_credit_cents>=reserve+700&&
   isInt(a.cycle_budget_cents)&&a.cycle_budget_cents<=2300&&
   isInt(used)&&used>=0&&
   a.metered_cost_cents+used+reserve<=a.cycle_budget_cents;
 }).sort((a,b)=>WORKBENCH_ROUTES[b.alias].priority-WORKBENCH_ROUTES[a.alias].priority);
 return valid[0]||null;
}
const CLAIM_SQL=[
 "UPDATE compute_modal_workbench_jobs",
 "SET state='RESERVED',workspace_alias=?,reserve_cost_cents=?,cycle=?,attempt_ms=?",
 "WHERE job_id=? AND state='QUEUED' AND source_sha=? AND spec_json=?",
 "AND (json_extract(spec_json,'$.gpu') IS NULL OR (",
 " (SELECT COUNT(*) FROM compute_modal_gpu_jobs",
 "  WHERE state IN ('RESERVED','SUBMITTED','RUNNING','UNCERTAIN'))=0",
 " AND (SELECT COUNT(*) FROM compute_modal_neural_jobs",
 "  WHERE state IN ('RESERVED','SUBMITTED','RUNNING','UNCERTAIN'))=0",
 " AND (SELECT COUNT(*) FROM compute_modal_workbench_jobs AS other",
 "  WHERE other.state IN ('RESERVED','SUBMITTED','RUNNING','UNCERTAIN')",
 "  AND json_extract(other.spec_json,'$.gpu') IS NOT NULL)=0))",
 "AND (SELECT COUNT(*) FROM compute_modal_workbench_jobs",
 " WHERE state IN ('RESERVED','SUBMITTED','RUNNING','UNCERTAIN')) <",
 " (SELECT max_parallel_jobs FROM compute_modal_workbench_apps WHERE alias=?)",
 "AND EXISTS (SELECT 1 FROM compute_modal_workbench_apps w",
 " JOIN compute_modal_workspaces a ON a.alias=w.alias",
 " WHERE w.alias=? AND w.enabled=1 AND w.verified=1",
 " AND w.approved_sha=? AND w.app_url=?",
 " AND w.last_probe_ms>=? AND w.eligible_from_cycle<=?",
 " AND a.enabled=1 AND a.bridge_verified=1",
 " AND a.usage_cycle=? AND a.usage_checked_ms>=?",
 " AND a.billed_cost_cents=0 AND a.metered_cost_cents>=0",
 " AND a.verified_available_credit_cents>=?",
 " AND a.metered_cost_cents+?+",
 " (SELECT COALESCE(SUM(reserve_cost_cents),0) FROM compute_modal_gpu_jobs",
 "  WHERE workspace_alias=w.alias AND cycle=?) +",
 " (SELECT COALESCE(SUM(reserve_cost_cents),0) FROM compute_modal_neural_jobs",
 "  WHERE workspace_alias=w.alias AND cycle=?) +",
 " (SELECT COALESCE(SUM(reserve_cost_cents),0) FROM compute_modal_workbench_jobs",
 "  WHERE workspace_alias=w.alias AND cycle=?) <=w.cycle_budget_cents)",
 "RETURNING job_id"
].join(' ');
async function crossReserved(db,alias,cycle){
 const q=await db.prepare(ALLRESERVES).bind(alias,cycle,alias,cycle,alias,cycle).first();
 if(!q||!isInt(q.reserved))fail('shared-monthly-budget-unavailable');
 return q.reserved;
}
async function submitReservedWorkbench(env,alias,spec,reserve,hash,sha,now,fetchFn){
 const quote=await requestWorkbench(env,alias,{
   op:'quote_workbench',spec},{fetchFn});
 if(quote.ok!==true||quote.state!=='QUOTED'||quote.deployment_sha!==sha||
    quote.job_id!==spec.job_id||quote.spec_sha256!==hash||
    !isInt(quote.estimated_max_cents)||quote.estimated_max_cents<1||
    quote.estimated_max_cents>reserve)
  fail('provider-quote-invalid');
 const submit=await requestWorkbench(env,alias,{
   op:'submit_workbench',spec,approved_sha:sha,
   spec_sha256:hash,reserved_cents:reserve,requested_at_ms:now
 },{fetchFn});
 if(submit.ok!==true||submit.state!=='SUBMITTED'||
    submit.deployment_sha!==sha||submit.job_id!==spec.job_id||
    submit.spec_sha256!==hash||submit.reserved_cents!==reserve||
    !CALL.test(submit.call_id||''))
  fail('provider-receipt-invalid');
 return 'modal:workbench:'+alias+':'+submit.call_id;
}
export async function processWorkbenchQueue(env,{fetchFn=fetch,now=Date.now()}={}){
 if(!env.JOBS_DB||env.COMPUTE_MODAL_WORKBENCH_ENABLED!=='1')
  return {state:'DISABLED',processed:0};
 const db=env.JOBS_DB,cycle=cycleOf(now);
 const q=await db.prepare(
   "SELECT job_id,project_id,source_sha,spec_json,state FROM compute_modal_workbench_jobs "+
   "WHERE state='QUEUED' AND created_ms<=? ORDER BY created_ms LIMIT 1"
 ).bind(now).all();
 if(!q.success)throw new Error('workbench-queue-unavailable');
 const out=[];
 for(const job of q.results||[]){
  let spec,reserve,hash;
  try{
   spec=JSON.parse(job.spec_json);
   validateWorkbenchSpec(spec,job.source_sha);
   if(job.project_id!=='cortex-24b'||job.job_id!==spec.job_id)
    fail('wrong-project');
   reserve=workbenchReserveCents(spec);
   hash=await sha256Text(canonicalJson(spec));
  }catch{out.push({id:job.job_id,state:'INVALID_JOB'});continue;}
  const accounts=await db.prepare(
    "SELECT w.alias,w.app_url,w.approved_sha,w.eligible_from_cycle,w.max_parallel_jobs,"+
    "w.enabled AS app_enabled,w.verified AS app_verified,w.last_probe_ms,w.cycle_budget_cents,"+
    "a.enabled AS workspace_enabled,a.bridge_verified AS workspace_verified,"+
    "a.usage_cycle,a.usage_checked_ms,a.metered_cost_cents,a.billed_cost_cents,"+
    "a.verified_available_credit_cents FROM compute_modal_workbench_apps w "+
    "JOIN compute_modal_workspaces a ON a.alias=w.alias"
  ).all();
  if(!accounts.success)throw new Error('workbench-account-unavailable');
  const candidates=(accounts.results||[]).filter(a=>a.approved_sha===job.source_sha);
  const known={};
  for(const a of candidates){
   try{known[a.alias]=await crossReserved(db,a.alias,cycle);}
   catch{ /* missing one ledger must never admit that account */ }
  }
  const eligible=candidates.filter(a=>isInt(known[a.alias]));
  const account=chooseWorkbenchAccount(eligible,{now,reserve,existing:known,sourceSha:job.source_sha});
  if(!account){out.push({id:job.job_id,state:'NO_VERIFIED_CREDIT_OR_SOURCE'});continue;}
  const alias=account.alias,route=WORKBENCH_ROUTES[alias];
  const args=[alias,reserve,cycle,now,job.job_id,job.source_sha,job.spec_json,
    alias,alias,job.source_sha,route.endpoint,now-FRESH_MS,cycle,
    cycle,now-FRESH_MS,reserve+700,reserve,cycle,cycle,cycle];
  const claim=await db.prepare(CLAIM_SQL).bind(...args).all();
  if(!claim.success||claim.results?.length!==1){
   out.push({id:job.job_id,state:'CLAIM_REFUSED'});continue;
  }
  // Quote has not yet spawned GPU; a safe, explicit BLOCKED state is possible.
  // Once submit was attempted, uncertainty must retain the full reservation.
  let quoteApproved=false;
  try{
   const quote=await requestWorkbench(env,alias,{
     op:'quote_workbench',spec},{fetchFn});
   if(quote.ok!==true||quote.state!=='QUOTED'||quote.deployment_sha!==job.source_sha||
      quote.job_id!==job.job_id||quote.spec_sha256!==hash||
      !isInt(quote.estimated_max_cents)||quote.estimated_max_cents<1||
      quote.estimated_max_cents>reserve)
    fail('remote-quote-mismatch');
   quoteApproved=true;
   const receipt=await requestWorkbench(env,alias,{
     op:'submit_workbench',spec,approved_sha:job.source_sha,
     spec_sha256:hash,reserved_cents:reserve,requested_at_ms:now
   },{fetchFn});
   if(receipt.ok!==true||receipt.state!=='SUBMITTED'||
      receipt.deployment_sha!==job.source_sha||
      receipt.job_id!==job.job_id||receipt.spec_sha256!==hash||
      receipt.reserved_cents!==reserve||!CALL.test(receipt.call_id||''))
    fail('untrusted-provider-receipt');
   const record='modal:workbench:'+alias+':'+receipt.call_id;
   const w=await db.prepare(
     "UPDATE compute_modal_workbench_jobs SET state='SUBMITTED',receipt_url=? "+
     "WHERE job_id=? AND workspace_alias=? AND state='RESERVED'"
   ).bind(record,job.job_id,alias).run();
   out.push({id:job.job_id,state:w.success&&w.meta?.changes===1?
     'SUBMITTED':'UNCERTAIN',workspace:alias,cents_reserved:reserve});
  }catch{
   if(quoteApproved){
    await db.prepare(
      "UPDATE compute_modal_workbench_jobs SET state='UNCERTAIN',error_code='provider-submission-uncertain' "+
      "WHERE job_id=? AND state='RESERVED'"
    ).bind(job.job_id).run();
    out.push({id:job.job_id,state:'UNCERTAIN',workspace:alias});
   }else{
    await db.prepare(
      "UPDATE compute_modal_workbench_jobs "+
      "SET state='BLOCKED',reserve_cost_cents=0,error_code='pre-submit-quote-rejected' "+
      "WHERE job_id=? AND state='RESERVED'"
    ).bind(job.job_id).run();
    out.push({id:job.job_id,state:'BLOCKED',workspace:alias});
   }
  }
 }
 return {state:'PROCESSED',processed:out.length,results:out};
}
function matchesGpuName(wanted,name){
 if(typeof name!=='string'||name.length>120||!ascii(name))return false;
 const up=name.toUpperCase();
 if(wanted==='A100-80GB')
  return up.includes('A100')&&(up.includes('80GB')||up.includes('80 GB'));
 return up.includes(wanted.toUpperCase());
}
export async function verifyWorkbenchResult(result,spec){
 if(!isObject(result)||result.schema!==WORKBENCH_SCHEMA||
    result.source!=='the-code-learner/CORTEX (private)'||
    result.deployment_sha!==spec.source_sha||
    result.job_id!==spec.job_id||result.entrypoint!==spec.entrypoint||
    result.mode!==spec.mode||result.gpu_type!==spec.gpu||
    result.gpu_count!==spec.gpu_count||
    !['COMPLETE','FAILED'].includes(result.state)||
    (result.state==='COMPLETE'&&(result.ok!==true||result.return_code!==0||
      result.timed_out!==false))||
    (result.state==='FAILED'&&result.ok!==false)||
    !HEX64.test(result.spec_sha256||'')||
    !HEX64.test(result.proof_sha256||'')||
    typeof result.output_volume_path!=='string'||
    result.output_volume_path!=='jobs/'+spec.job_id+'/'||
    !Array.isArray(result.artifacts)||result.artifacts.length>128)
  fail('invalid-result-identity');
 const canonical=canonicalJson(spec);
 const digest=await sha256Text(canonical);
 if(digest!==result.spec_sha256)fail('incorrect-spec-hash');
 const physical=result.cuda;
 if(spec.gpu_count>0&&result.state==='COMPLETE'){
  if(!isObject(physical)||physical.available!==true||
     physical.device_count!==spec.gpu_count||
     physical.tensor_roundtrip!==true||
     !Array.isArray(physical.device_names)||
     physical.device_names.length!==spec.gpu_count||
     !physical.device_names.every(n=>matchesGpuName(spec.gpu,n)))
   fail('physical-cuda-gpu-proof-invalid');
 }else if(spec.gpu_count===0&&result.state==='COMPLETE'){
  if(!isObject(physical)||physical.available!==false||
     physical.device_count!==0)fail('cpu-result-gpu-claims');
 }
 for(const a of result.artifacts){
  if(!isObject(a)||typeof a.path!=='string'||
     a.path.startsWith('/')||a.path.includes('..')||
     a.path.includes('\\')||a.path.length>220||
     !isInt(a.size)||a.size<0||
     !(a.sha256===null||HEX64.test(a.sha256||'')))
   fail('unsafe-artifact-reference');
 }
 const fields=[WORKBENCH_SCHEMA,spec.source_sha,spec.job_id,digest,
   result.ok?'1':'0',String(result.return_code),
   result.log_sha256||'',String(spec.gpu_count),
   ...(isObject(physical)&&Array.isArray(physical.device_names)?physical.device_names:[])];
 const proof=await sha256Text(fields.join('\n'));
 if(proof!==result.proof_sha256)fail('provider-proof-sha-invalid');
 return true;
}
export async function pollWorkbenchJobs(env,{fetchFn=fetch,now=Date.now()}={}){
 if(!env.JOBS_DB)return {state:'NO_DB'};
 const db=env.JOBS_DB;
 const q=await db.prepare(
   "SELECT job_id,source_sha,spec_json,workspace_alias,receipt_url,attempt_ms "+
   "FROM compute_modal_workbench_jobs WHERE state IN ('SUBMITTED','RUNNING') "+
   "ORDER BY attempt_ms LIMIT 8"
 ).all();
 if(!q.success)throw new Error('workbench-status-ledger-unavailable');
 const out=[];
 for(const job of q.results||[]){
  const receipt=/^modal:workbench:(modal-primary|modal-secondary):(fc-[A-Za-z0-9-]{3,90})$/.exec(job.receipt_url||'');
  if(!receipt||receipt[1]!==job.workspace_alias)continue;
  try{
   const spec=JSON.parse(job.spec_json);
   validateWorkbenchSpec(spec,job.source_sha);
   const p=await requestWorkbench(env,job.workspace_alias,{
     op:'status_workbench',call_id:receipt[2]},{fetchFn});
   if(p.ok!==true||p.call_id!==receipt[2])continue;
   if(p.state==='RUNNING'||p.state==='UNKNOWN'){
    if(p.state==='RUNNING')
     await db.prepare(
       "UPDATE compute_modal_workbench_jobs SET state='RUNNING' "+
       "WHERE job_id=? AND state='SUBMITTED'"
     ).bind(job.job_id).run();
    continue;
   }
   if(!['COMPLETE','FAILED'].includes(p.state))continue;
   let state=p.state,code=null,raw=null,sha=null;
   try{
    await verifyWorkbenchResult(p.result,spec);
    raw=JSON.stringify(p.result);
    if(raw.length>32768)fail('oversize-result');
    sha=await sha256Text(raw);
    if(state==='FAILED')code='training-script-or-provider-failed';
   }catch{
    state='FAILED';code='result-source-or-proof-invalid';
   }
   const w=await db.prepare(
     "UPDATE compute_modal_workbench_jobs SET state=?,finished_ms=?,"+
     "evidence_json=?,evidence_sha256=?,error_code=? "+
     "WHERE job_id=? AND state IN ('SUBMITTED','RUNNING') AND receipt_url=?"
   ).bind(state,now,raw,sha,code,job.job_id,job.receipt_url).run();
   if(w.success&&w.meta?.changes===1)
    out.push({id:job.job_id,state,sha256:sha,error_code:code});
  }catch{ /* no status failure can ever automatically submit a new GPU */ }
 }
 return {state:'CHECKED',checked:q.results?.length||0,results:out};
}
