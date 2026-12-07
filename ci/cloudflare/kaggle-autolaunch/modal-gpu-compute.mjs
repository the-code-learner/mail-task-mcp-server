/**
 * CORTEX private dynamic Modal GPU: exact pinned hardware proof, D1 USD
 * reservations, authenticated HTTPS, no arbitrary Python or public API.
 * Single global in-flight GPU job; UNCERTAIN never retries or refunds.
 * Prices: vendor USD/sec observed 2026-12-07; reserve 150% + $0.10 + 1c.
 */
export const GPU_DEPLOY_SHA='1e4e0a8de57fc6886cf56c056a05aa67b01d4356';
export const GPU_SOURCE_PATH='ci/modal/private_gpu_canary.py';
export const GPU_PROOF_SCHEMA='cortex-private-modal-cuda-driver-v1';
const MAX_JOB_CENTS=200,MAX_CYCLE_CENTS=2300,FRESH_MS=21600000;
const JOB_ID=/^cortex-gpu-[a-z0-9-]{4,36}$/;
const CALL_ID=/^fc-[A-Za-z0-9-]{3,90}$/;
const HEX64=/^[a-f0-9]{64}$/;
export const GPU_RATES_USD_SEC=Object.freeze({
 T4:0.000164,L4:0.000222,A10:0.000306,L40S:0.000542,
 'A100-80GB':0.000694,H100:0.001097,H200:0.001261
});
const ROUTES=Object.freeze({
 'modal-primary':Object.freeze({
  endpoint:'https://the-code-learner--cortex24b-gpu1-bridge.us-east.modal.run',
  app:'cortex24b-gpu1',key:'MODAL_PROXY_TOKEN_ID',
  secret:'MODAL_PROXY_TOKEN_SECRET',cycle:'2027-01',priority:2}),
 'modal-secondary':Object.freeze({
  endpoint:'https://andanotheroneandanotherone--cortex24b-gpu2-bridge.us-east.modal.run',
  app:'cortex24b-gpu2',key:'MODAL_PROXY_TOKEN_ID_2',
  secret:'MODAL_PROXY_TOKEN_SECRET_2',cycle:'2026-12',priority:1})
});
export function modalGpuRoutes(){return ROUTES;}
const deny=code=>{throw new Error('modal-gpu-denied:'+code);};
function utcCycle(now){
 if(!Number.isSafeInteger(now)||now<0)deny('invalid-clock');
 return new Date(now).toISOString().slice(0,7);
}
export function gpuCostReserveCents(gpu,count,seconds){
 if(!Object.prototype.hasOwnProperty.call(GPU_RATES_USD_SEC,gpu)||
    !Number.isInteger(count)||![1,2,4,8].includes(count)||
    (count===8&&gpu!=='H200')||
    !Number.isInteger(seconds)||seconds<30||seconds>180)
   deny('invalid-gpu-config');
 const cost=(GPU_RATES_USD_SEC[gpu]*count+0.000020)*seconds*1.50+0.10;
 const cents=Math.ceil(cost*100)+1;
 if(cents>MAX_JOB_CENTS)deny('max-2usd-job-reservation');
 return cents;
}
export function validateGpuQueueJob(job){
 if(!job||job.project_id!=='cortex-24b'||
    !JOB_ID.test(job.job_id||'')||job.source_sha!==GPU_DEPLOY_SHA||
    job.source_path!==GPU_SOURCE_PATH||job.kind!=='cuda_driver_canary'||
    job.state!=='QUEUED')deny('unapproved-gpu-source-or-job');
 return gpuCostReserveCents(job.gpu_type,job.gpu_count,job.timeout_seconds);
}
function proxyHeaders(alias,env){
 const route=ROUTES[alias],key=route&&env?.[route.key],secret=route&&env?.[route.secret];
 if(typeof key!=='string'||typeof secret!=='string'||
    !/^wk-[A-Za-z0-9_-]{8,200}$/.test(key)||
    !/^ws-[A-Za-z0-9_-]{8,200}$/.test(secret))
   deny('proxy-credentials-invalid');
 return {'Modal-Key':key,'Modal-Secret':secret,
   'Content-Type':'application/json',Accept:'application/json'};
}
async function requestGpu(alias,env,body,{fetchFn=fetch}={}){
 const route=ROUTES[alias];
 if(!route)deny('unapproved-workspace');
 const response=await fetchFn(route.endpoint,{
   method:'POST',redirect:'manual',headers:proxyHeaders(alias,env),
   body:JSON.stringify(body),signal:AbortSignal.timeout(25000)});
 if(!response||!response.ok||response.redirected)
   deny('modal-http-'+(response?.status||'unavailable'));
 const stated=Number(response.headers?.get?.('content-length')||0);
 if(!Number.isFinite(stated)||stated>9000)deny('oversized-provider-reply');
 const raw=await response.text();
 if(raw.length>9000)deny('oversized-provider-reply');
 let value;
 try{value=JSON.parse(raw);}catch{deny('invalid-provider-json');}
 if(!value||Array.isArray(value)||typeof value!=='object')
   deny('invalid-provider-json');
 return value;
}
export async function inspectGpuApp(alias,env,{fetchFn=fetch}={}){
 const route=ROUTES[alias];
 if(!route)deny('unapproved-workspace');
 const p=await requestGpu(alias,env,{op:'ping_gpu'},{fetchFn});
 if(p.ok!==true||p.state!=='READY'||p.app!==route.app||
    p.deployment_sha!==GPU_DEPLOY_SHA||
    p.gpu_enabled!==true||p.min_containers!==0||
    p.max_seconds!==180||
    !Array.isArray(p.gpu_families)||
    !Object.keys(GPU_RATES_USD_SEC).every(k=>p.gpu_families.includes(k))||
    JSON.stringify(p.gpu_counts)!=='[1,2,4,8]')
   deny('gpu-app-identity-invalid');
 return {alias,endpoint:route.endpoint,deployment_sha:GPU_DEPLOY_SHA};
}
export async function refreshGpuApps(env,{fetchFn=fetch,now=Date.now()}={}){
 if(!env.JOBS_DB)return {state:'NO_DB'};
 const db=env.JOBS_DB,cycle=utcCycle(now),out=[];
 const q=await db.prepare(
   "SELECT g.alias,g.app_url,g.approved_sha,g.eligible_from_cycle,g.last_probe_ms,"+
   "a.enabled AS workspace_enabled,a.bridge_verified AS workspace_verified "+
   "FROM compute_modal_gpu_apps AS g JOIN compute_modal_workspaces AS a "+
   "ON a.alias=g.alias ORDER BY g.alias"
 ).all();
 if(!q.success)throw new Error('gpu-app-registry-unavailable');
 for(const entry of q.results||[]){
   const route=ROUTES[entry.alias];
   if(!route||entry.app_url!==route.endpoint||
      entry.approved_sha!==GPU_DEPLOY_SHA||
      entry.eligible_from_cycle!==route.cycle||
      route.cycle>cycle||entry.workspace_enabled!==1||
      entry.workspace_verified!==1)continue;
   if(Number.isSafeInteger(entry.last_probe_ms)&&now-entry.last_probe_ms<3600000)continue;
   const claim=await db.prepare(
     "UPDATE compute_modal_gpu_apps SET last_probe_ms=? WHERE alias=? "+
     "AND (last_probe_ms IS NULL OR last_probe_ms<?)"
   ).bind(now,entry.alias,now-3600000).run();
   if(!claim.success||Number(claim.meta?.changes)!==1)continue;
   try{
     await inspectGpuApp(entry.alias,env,{fetchFn});
     const w=await db.prepare(
       "UPDATE compute_modal_gpu_apps SET enabled=1,verified=1,error_code=NULL "+
       "WHERE alias=? AND approved_sha=? AND last_probe_ms=?"
     ).bind(entry.alias,GPU_DEPLOY_SHA,now).run();
     out.push({alias:entry.alias,state:w.success&&w.meta?.changes===1?
       'GPU_APP_AUTHENTICATED':'NOT_DURABLE'});
   }catch(error){
     const m=String(error?.message||'');
     const c=m.startsWith('modal-gpu-denied:')?m.slice('modal-gpu-denied:'.length):'provider-unavailable';
     const reason=/^(?:modal-http-[0-9]{3}|gpu-app-identity-invalid|proxy-credentials-invalid|oversized-provider-reply|invalid-provider-json)$/.test(c)?c:'provider-unavailable';
     await db.prepare(
       "UPDATE compute_modal_gpu_apps SET enabled=0,verified=0,error_code=? "+
       "WHERE alias=? AND last_probe_ms=?"
     ).bind(reason,entry.alias,now).run();
     out.push({alias:entry.alias,state:'FAIL_CLOSED',reason});
   }
 }
 return {state:'CHECKED',results:out};
}
export function chooseGpuWorkspace(rows,{now=Date.now(),reservationCents,existingReservations={}}={}){
 if(!Array.isArray(rows)||!Number.isInteger(reservationCents)||
    reservationCents<1||reservationCents>MAX_JOB_CENTS)
   deny('invalid-gpu-selection');
 const cycle=utcCycle(now);
 const valid=rows.filter(x=>{
   const route=ROUTES[x?.alias],used=existingReservations[x?.alias]||0;
   return route&&x.app_url===route.endpoint&&
     x.approved_sha===GPU_DEPLOY_SHA&&
     x.eligible_from_cycle===route.cycle&&route.cycle<=cycle&&
     x.app_enabled===1&&x.app_verified===1&&
     x.workspace_enabled===1&&x.workspace_verified===1&&
     x.usage_cycle===cycle&&x.billed_cost_cents===0&&
     Number.isInteger(x.usage_checked_ms)&&now>=x.usage_checked_ms&&
     now-x.usage_checked_ms<FRESH_MS&&
     Number.isInteger(x.last_probe_ms)&&now>=x.last_probe_ms&&
     now-x.last_probe_ms<FRESH_MS&&
     Number.isInteger(x.metered_cost_cents)&&x.metered_cost_cents>=0&&
     Number.isInteger(x.verified_available_credit_cents)&&
     x.verified_available_credit_cents>=reservationCents+700&&
     Number.isInteger(used)&&used>=0&&
     x.metered_cost_cents+used+reservationCents<=MAX_CYCLE_CENTS;
 }).sort((a,b)=>ROUTES[b.alias].priority-ROUTES[a.alias].priority);
 return valid.length?valid[0].alias:null;
}
async function gpuAccounts(db,now){
 const cycle=utcCycle(now);
 const a=await db.prepare(
   "SELECT g.alias,g.app_url,g.approved_sha,g.eligible_from_cycle,"+
   "g.enabled AS app_enabled,g.verified AS app_verified,g.last_probe_ms,"+
   "a.enabled AS workspace_enabled,a.bridge_verified AS workspace_verified,"+
   "a.usage_cycle,a.usage_checked_ms,a.metered_cost_cents,"+
   "a.billed_cost_cents,a.verified_available_credit_cents "+
   "FROM compute_modal_gpu_apps AS g "+
   "JOIN compute_modal_workspaces AS a ON a.alias=g.alias"
 ).all();
 const b=await db.prepare(
   "SELECT workspace_alias,COALESCE(SUM(reserve_cost_cents),0) AS reserved "+
   "FROM compute_modal_gpu_jobs WHERE cycle=? AND workspace_alias IS NOT NULL "+
   "GROUP BY workspace_alias"
 ).bind(cycle).all();
 if(!a.success||!b.success)deny('gpu-budget-read-failed');
 return {accounts:a.results||[],
   reservations:Object.fromEntries((b.results||[]).map(x=>[x.workspace_alias,x.reserved]))};
}
const CLAIM_SQL=[
 "UPDATE compute_modal_gpu_jobs",
 "SET state='RESERVED',workspace_alias=?,reserve_cost_cents=?,cycle=?,attempt_ms=?",
 "WHERE job_id=? AND state='QUEUED' AND source_sha=?",
 "AND (SELECT COUNT(*) FROM compute_modal_gpu_jobs",
 " WHERE state IN ('RESERVED','SUBMITTED','RUNNING','UNCERTAIN'))=0",
 "AND (SELECT COUNT(*) FROM compute_modal_neural_jobs",
 " WHERE state IN ('RESERVED','SUBMITTED','RUNNING','UNCERTAIN'))=0",
 "AND (SELECT COUNT(*) FROM compute_modal_workbench_jobs",
 " WHERE state IN ('RESERVED','SUBMITTED','RUNNING','UNCERTAIN')",
 " AND json_extract(spec_json,'$.gpu') IS NOT NULL)=0",
 "AND EXISTS (SELECT 1 FROM compute_modal_gpu_apps AS g",
 " JOIN compute_modal_workspaces AS a ON a.alias=g.alias",
 " WHERE g.alias=? AND g.enabled=1 AND g.verified=1",
 " AND g.approved_sha=? AND g.app_url=?",
 " AND g.eligible_from_cycle<=? AND g.last_probe_ms>=?",
 " AND a.enabled=1 AND a.bridge_verified=1",
 " AND a.usage_cycle=? AND a.usage_checked_ms>=?",
 " AND a.billed_cost_cents=0",
 " AND a.verified_available_credit_cents>=?",
 " AND a.metered_cost_cents+?+",
 " (SELECT COALESCE(SUM(reserve_cost_cents),0) FROM compute_modal_gpu_jobs AS earlier",
 "  WHERE earlier.workspace_alias=g.alias AND earlier.cycle=?) +",
 " (SELECT COALESCE(SUM(reserve_cost_cents),0) FROM compute_modal_neural_jobs AS neural",
 "  WHERE neural.workspace_alias=g.alias AND neural.cycle=?) +",
 " (SELECT COALESCE(SUM(reserve_cost_cents),0) FROM compute_modal_workbench_jobs AS wb",
 "  WHERE wb.workspace_alias=g.alias AND wb.cycle=?)<=2300)",
 "RETURNING job_id"
].join(' ');
async function submitCanary(alias,job,reserve,env,{fetchFn=fetch,now=Date.now()}={}){
 const q=await requestGpu(alias,env,{
   op:'quote_gpu',gpu:job.gpu_type,count:job.gpu_count,
   timeout_seconds:job.timeout_seconds},{fetchFn});
 if(q.ok!==true||q.state!=='QUOTED'||q.deployment_sha!==GPU_DEPLOY_SHA||
    q.gpu!==job.gpu_type||q.count!==job.gpu_count||
    q.timeout_seconds!==job.timeout_seconds||
    !Number.isInteger(q.estimated_max_cents)||
    q.estimated_max_cents<1||q.estimated_max_cents>reserve)
   deny('remote-gpu-quote-invalid');
 const p=await requestGpu(alias,env,{
   op:'submit_gpu_canary',job_id:job.job_id,
   approved_sha:GPU_DEPLOY_SHA,gpu:job.gpu_type,count:job.gpu_count,
   timeout_seconds:job.timeout_seconds,
   reserved_cents:reserve,requested_at_ms:now},{fetchFn});
 if(p.ok!==true||p.state!=='SUBMITTED'||p.job_id!==job.job_id||
    p.deployment_sha!==GPU_DEPLOY_SHA||p.gpu!==job.gpu_type||
    p.count!==job.gpu_count||p.timeout_seconds!==job.timeout_seconds||
    p.reserved_cents!==reserve||!CALL_ID.test(p.call_id||''))
   deny('invalid-gpu-receipt');
 return 'modal:gpu:'+alias+':'+p.call_id;
}
export async function processGpuQueue(env,{fetchFn=fetch,now=Date.now()}={}){
 if(!env.JOBS_DB||env.COMPUTE_MODAL_GPU_ENABLED!=='1')
   return {state:'GPU_DISPATCH_DISABLED',processed:0};
 const db=env.JOBS_DB,cycle=utcCycle(now);
 const q=await db.prepare(
   "SELECT job_id,project_id,source_sha,source_path,kind,gpu_type,gpu_count,"+
   "timeout_seconds,state,created_ms FROM compute_modal_gpu_jobs "+
   "WHERE state='QUEUED' AND created_ms<=? ORDER BY created_ms LIMIT 2"
 ).bind(now).all();
 if(!q.success)throw new Error('gpu-queue-read-failed');
 if(!q.results?.length)return {state:'EMPTY',processed:0};
 const {accounts,reservations}=await gpuAccounts(db,now);
 const results=[];
 for(const job of q.results.slice(0,1)){
   let cents;
   try{cents=validateGpuQueueJob(job);}
   catch{results.push({id:job.job_id,state:'INVALID_JOB'});continue;}
   const alias=chooseGpuWorkspace(accounts,{
     now,reservationCents:cents,existingReservations:reservations});
   if(!alias){results.push({id:job.job_id,state:'NO_VERIFIED_GPU_BUDGET'});continue;}
   const args=[alias,cents,cycle,now,job.job_id,GPU_DEPLOY_SHA,
     alias,GPU_DEPLOY_SHA,ROUTES[alias].endpoint,cycle,now-FRESH_MS,
     cycle,now-FRESH_MS,cents+700,cents,cycle,cycle,cycle];
   let claimed=false;
   try{
     const r=await db.prepare(CLAIM_SQL).bind(...args).all();
     claimed=r.success&&r.results?.length===1;
   }catch{results.push({id:job.job_id,state:'GPU_D1_CLAIM_ERROR'});continue;}
   if(!claimed){results.push({id:job.job_id,state:'BUDGET_OR_DUPLICATE'});continue;}
   try{
     const receipt=await submitCanary(alias,job,cents,env,{fetchFn,now});
     const w=await db.prepare(
       "UPDATE compute_modal_gpu_jobs SET state='SUBMITTED',receipt_url=? "+
       "WHERE job_id=? AND workspace_alias=? AND state='RESERVED'"
     ).bind(receipt,job.job_id,alias).run();
     results.push({id:job.job_id,state:w.success&&w.meta?.changes===1?
       'SUBMITTED':'UNCERTAIN',workspace:alias,cost_reserved_cents:cents});
   }catch{
     await db.prepare(
       "UPDATE compute_modal_gpu_jobs SET state='UNCERTAIN',error_code=? "+
       "WHERE job_id=? AND state='RESERVED'"
     ).bind('provider-response-untrusted',job.job_id).run();
     results.push({id:job.job_id,state:'UNCERTAIN',workspace:alias});
   }
 }
 return {state:'PROCESSED',processed:results.length,results};
}
function gpuNameMatches(expected,name){
 if(typeof name!=='string'||!/^[-A-Za-z0-9 _.,+:()\/]{1,120}$/.test(name))
   return false;
 const up=name.toUpperCase();
 if(expected==='A100-80GB')
   return up.includes('A100')&&(up.includes('80GB')||up.includes('80 GB'));
 return up.includes(expected.toUpperCase());
}
export async function verifyPhysicalGpuProof(result,job){
 if(!result||Array.isArray(result)||typeof result!=='object'||
   result.ok!==true||result.state!=='COMPLETE'||
   result.schema!==GPU_PROOF_SCHEMA||
   result.source!=='the-code-learner/CORTEX (private)'||
   result.deployment_sha!==GPU_DEPLOY_SHA||
   result.job_id!==job.job_id||
   result.gpu_type!==job.gpu_type||result.gpu_count!==job.gpu_count||
   result.gpu_used!==true||result.cuda_driver_init!==true||
   result.cuda_memory_roundtrip!==true||
   result.model_weights_loaded!==false||result.dataset_used!==false||
   result.training_performed!==false||
   !Number.isInteger(result.cuda_driver_version)||
   result.cuda_driver_version<11000||
   !Array.isArray(result.gpu_names)||result.gpu_names.length!==job.gpu_count||
   !result.gpu_names.every(n=>gpuNameMatches(job.gpu_type,n))||
   !Array.isArray(result.gpu_vram_bytes)||
   result.gpu_vram_bytes.length!==job.gpu_count||
   !result.gpu_vram_bytes.every(n=>Number.isSafeInteger(n)&&n>=8*1024**3)||
   !HEX64.test(result.roundtrip_sha256||'')||
   !HEX64.test(result.proof_sha256||''))
   deny('gpu-evidence-invalid');
 const block=new Uint8Array(4096);
 for(let i=0;i<4096;i++)block[i]=i%256;
 const hash=new Uint8Array(await crypto.subtle.digest('SHA-256',block));
 const blockHash=[...hash].map(n=>n.toString(16).padStart(2,'0')).join('');
 if(result.roundtrip_sha256!==blockHash)deny('gpu-roundtrip-hash-invalid');
 const fields=[GPU_PROOF_SCHEMA,GPU_DEPLOY_SHA,job.job_id,job.gpu_type,
   String(job.gpu_count),String(result.cuda_driver_version),blockHash,
   ...result.gpu_names,...result.gpu_vram_bytes.map(String)];
 const h=new Uint8Array(await crypto.subtle.digest('SHA-256',
   new TextEncoder().encode(fields.join('\n'))));
 const proof=[...h].map(n=>n.toString(16).padStart(2,'0')).join('');
 if(result.proof_sha256!==proof)deny('gpu-source-sha256-invalid');
 return true;
}
export async function pollGpuJobs(env,{fetchFn=fetch,now=Date.now()}={}){
 if(!env.JOBS_DB)return {state:'NO_DB'};
 const db=env.JOBS_DB;
 const q=await db.prepare(
   "SELECT job_id,source_sha,gpu_type,gpu_count,workspace_alias,receipt_url,attempt_ms,timeout_seconds "+
   "FROM compute_modal_gpu_jobs WHERE state IN ('SUBMITTED','RUNNING') "+
   "ORDER BY attempt_ms LIMIT 4"
 ).all();
 if(!q.success)throw new Error('gpu-poll-read-failed');
 const out=[];
 for(const job of q.results||[]){
   const match=/^modal:gpu:(modal-primary|modal-secondary):(fc-[A-Za-z0-9-]{3,90})$/.exec(job.receipt_url||'');
   if(!match||match[1]!==job.workspace_alias||
     job.source_sha!==GPU_DEPLOY_SHA||!JOB_ID.test(job.job_id||''))continue;
   try{
     const p=await requestGpu(job.workspace_alias,env,{
       op:'status_gpu',call_id:match[2]},{fetchFn});
     if(p.ok!==true||p.call_id!==match[2])continue;
     let state=null,code=null,raw=null,sha=null;
     if(p.state==='RUNNING')state='RUNNING';
     else if(p.state==='FAILED'){
       // Modal FunctionCall.get(timeout=0) can transiently throw even when the
       // *same call* later returns a valid result. Our first physical T4 call
       // demonstrated this. Never equate one early exception with terminal
       // GPU failure. Wait beyond the maximum bounded Function runtime plus
       // 2 minutes before accepting provider failure. No re-submission.
       const earliest=Number(job.attempt_ms)+
         Math.max(180,Number(job.timeout_seconds)||180)*1000+120000;
       if(!Number.isSafeInteger(job.attempt_ms)||now<earliest)
         continue;
       state='FAILED';code='provider-gpu-failed-after-grace';
     }
     else if(p.state==='COMPLETE'){
       try{
         await verifyPhysicalGpuProof(p.result,job);
         raw=JSON.stringify(p.result);
         if(raw.length>8192)deny('oversized-gpu-proof');
         const h=new Uint8Array(await crypto.subtle.digest('SHA-256',
           new TextEncoder().encode(raw)));
         sha=[...h].map(n=>n.toString(16).padStart(2,'0')).join('');
         state='COMPLETE';
       }catch{state='FAILED';code='physical-gpu-proof-invalid';}
     }
     if(!state)continue;
     const w=await db.prepare(
       "UPDATE compute_modal_gpu_jobs SET state=?,finished_ms=?,"+
       "evidence_json=?,evidence_sha256=?,error_code=? "+
       "WHERE job_id=? AND state IN ('SUBMITTED','RUNNING') AND receipt_url=?"
     ).bind(state,(state==='COMPLETE'||state==='FAILED')?now:null,
       raw,sha,code,job.job_id,job.receipt_url).run();
     if(w.success&&w.meta?.changes===1)
       out.push({id:job.job_id,state,error_code:code,evidence_sha256:sha});
   }catch{ /* status failure cannot ever re-submit provider GPU */ }
 }
 return {state:'CHECKED',checked:q.results?.length||0,results:out};
}
