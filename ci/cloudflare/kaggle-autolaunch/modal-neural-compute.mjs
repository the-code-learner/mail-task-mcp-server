/**
 * CORTEX original neural GPU recipe scheduler (no arbitrary Python).
 * Uses existing authenticated Modal Proxy Tokens and exact private source.
 * Enforces a COMMON workspace/month USD reservation ledger with the hardware
 * GPU canaries; never co-schedules, refunds, or retries UNCERTAIN provider work.
 */
export const NEURAL_SHA='0ddc9707c615d18f8155e567e3dd319facec40b0';
export const NEURAL_APP='cortex24b-neural2';
export const NEURAL_URL='https://andanotheroneandanotherone--cortex24b-neural2-bridge.us-east.modal.run';
export const NEURAL_SCHEMA='cortex-private-modal-neural-test-v1';
export const NEURAL_RECIPES=Object.freeze({
 mhc_kda_topk_ep2_cpu_adamw:
  'tests/test_mhc_ep2_device_oracle.py::test_real_two_physical_t4_cuda_nccl_ep_cpu_offload_vs_dense_oracle',
 kda_fsdp2_resume_fp32:
  'tests/test_kda_fsdp2_cuda.py::test_real_two_gpu_nccl_kda_shards_and_resume',
 hybrid_tiny_fsdp2_shards:
  'tests/test_hybrid_fsdp2_cuda.py::test_real_two_gpu_fsdp2_meta_shards_and_peak_vram',
});
const PRICE_USD_SEC=Object.freeze({T4:0.000164,L4:0.000222});
const USD_BUDGET_CENTS=2300,MAX_JOB_CENTS=200,FRESH_MS=21600000;
const JOB_ID=/^cortex-neural-[a-z0-9-]{4,36}$/;
const CALL_ID=/^fc-[A-Za-z0-9-]{3,90}$/;
const SHA64=/^[a-f0-9]{64}$/;
function deny(code){throw new Error('modal-neural-denied:'+code);}
function cycleUTC(now){
 if(!Number.isSafeInteger(now)||now<0)deny('invalid-clock');
 return new Date(now).toISOString().slice(0,7);
}
export function neuralCostReserve(recipe,gpu,count,secs){
 if(!Object.prototype.hasOwnProperty.call(NEURAL_RECIPES,recipe)||
    !Object.prototype.hasOwnProperty.call(PRICE_USD_SEC,gpu)||
    count!==2||!Number.isInteger(secs)||secs<120||secs>600||
    (recipe==='mhc_kda_topk_ep2_cpu_adamw'&&gpu!=='T4'))
   deny('unapproved-neural-profile');
 const estimate=((PRICE_USD_SEC[gpu]*count+0.000090)*secs*1.5+0.10);
 const cents=Math.ceil(estimate*100)+1; // conservatively round above Decimal
 if(cents>MAX_JOB_CENTS)deny('neural-usd-job-exceeds-2-dollar-cap');
 return cents;
}
export function validateNeuralJob(job){
 if(!job||job.project_id!=='cortex-24b'||job.state!=='QUEUED'||
    !JOB_ID.test(job.job_id||'')||job.source_sha!==NEURAL_SHA)
   deny('unapproved-source-or-job');
 return neuralCostReserve(job.recipe_id,job.gpu_type,job.gpu_count,
   job.timeout_seconds);
}
function proxyHeaders(env){
 const key=env?.MODAL_PROXY_TOKEN_ID_2,secret=env?.MODAL_PROXY_TOKEN_SECRET_2;
 if(typeof key!=='string'||typeof secret!=='string'||
    !/^wk-[A-Za-z0-9_-]{8,200}$/.test(key)||
    !/^ws-[A-Za-z0-9_-]{8,200}$/.test(secret))
   deny('proxy-credentials-invalid');
 return {'Modal-Key':key,'Modal-Secret':secret,
   'Content-Type':'application/json',Accept:'application/json'};
}
async function requestNeural(env,body,{fetchFn=fetch}={}){
 const response=await fetchFn(NEURAL_URL,{
   method:'POST',redirect:'manual',headers:proxyHeaders(env),
   body:JSON.stringify(body),signal:AbortSignal.timeout(25000)});
 if(!response||!response.ok||response.redirected)
   deny('modal-http-'+(response?.status||'unavailable'));
 const declared=Number(response.headers?.get?.('content-length')||0);
 if(!Number.isFinite(declared)||declared>32768)
   deny('neural-response-too-large');
 const raw=await response.text();
 if(raw.length>32768)deny('neural-response-too-large');
 let data;
 try{data=JSON.parse(raw);}catch{deny('neural-response-not-json');}
 if(!data||Array.isArray(data)||typeof data!=='object')
   deny('neural-response-not-object');
 return data;
}
/** Authenticated CPU-only ping to a new SHA-pinned neural app, no GPU use. */
export async function inspectNeuralApp(env,{fetchFn=fetch}={}){
 const p=await requestNeural(env,{op:'ping_neural'},{fetchFn});
 if(p.ok!==true||p.state!=='READY'||p.app!==NEURAL_APP||
    p.deployment_sha!==NEURAL_SHA||
    p.gpu_enabled!==true||p.min_containers!==0||
    p.max_seconds!==600||
    !Array.isArray(p.recipes)||
    JSON.stringify([...p.recipes].sort())!==JSON.stringify(Object.keys(NEURAL_RECIPES).sort())||
    JSON.stringify(p.gpu_families)!=='["L4","T4"]'||
    JSON.stringify(p.gpu_counts)!=='[2]')
   deny('neural-app-identity-invalid');
 return {state:'VERIFIED',deployment_sha:NEURAL_SHA};
}
export async function refreshNeuralApp(env,{fetchFn=fetch,now=Date.now()}={}){
 if(!env.JOBS_DB)return {state:'NO_DB'};
 const db=env.JOBS_DB;
 const entry=await db.prepare(
   "SELECT alias,app_url,approved_sha,enabled,verified,last_probe_ms "+
   "FROM compute_modal_neural_apps WHERE alias='modal-secondary'"
 ).first();
 if(!entry||entry.app_url!==NEURAL_URL||entry.approved_sha!==NEURAL_SHA)
   return {state:'UNAPPROVED_APP_REGISTRY'};
 if(Number.isSafeInteger(entry.last_probe_ms)&&now-entry.last_probe_ms<3600000)
   return {state:'RATE_LIMITED'};
 const claim=await db.prepare(
   "UPDATE compute_modal_neural_apps SET last_probe_ms=? WHERE alias='modal-secondary' "+
   "AND (last_probe_ms IS NULL OR last_probe_ms<?)"
 ).bind(now,now-3600000).run();
 if(!claim.success||Number(claim.meta?.changes)!==1)
   return {state:'OTHER_PREFLIGHT_IN_PROGRESS'};
 try{
   await inspectNeuralApp(env,{fetchFn});
   const result=await db.prepare(
     "UPDATE compute_modal_neural_apps SET enabled=1,verified=1,error_code=NULL "+
     "WHERE alias='modal-secondary' AND approved_sha=? AND last_probe_ms=?"
   ).bind(NEURAL_SHA,now).run();
   return {state:result.success&&Number(result.meta?.changes)===1?
     'NEURAL_APP_VERIFIED':'VERIFICATION_NOT_DURABLE'};
 }catch(err){
   const msg=String(err?.message||'');
   const code=msg.startsWith('modal-neural-denied:')?
     msg.slice('modal-neural-denied:'.length):'provider-unavailable';
   const safe=/^(?:modal-http-[0-9]{3}|neural-app-identity-invalid|proxy-credentials-invalid|neural-response-too-large|neural-response-not-json|neural-response-not-object)$/.test(code)
     ?code:'provider-unavailable';
   await db.prepare(
     "UPDATE compute_modal_neural_apps SET enabled=0,verified=0,error_code=? "+
     "WHERE alias='modal-secondary' AND last_probe_ms=?"
   ).bind(safe,now).run();
   return {state:'FAIL_CLOSED',reason:safe};
 }
}
const CLAIM_SQL=[
 "UPDATE compute_modal_neural_jobs",
 "SET state='RESERVED',workspace_alias='modal-secondary',",
 "reserve_cost_cents=?,cycle=?,attempt_ms=?",
 "WHERE job_id=? AND state='QUEUED' AND source_sha=?",
 "AND (SELECT COUNT(*) FROM compute_modal_gpu_jobs",
 " WHERE state IN ('RESERVED','SUBMITTED','RUNNING','UNCERTAIN'))=0",
 "AND (SELECT COUNT(*) FROM compute_modal_neural_jobs",
 " WHERE state IN ('RESERVED','SUBMITTED','RUNNING','UNCERTAIN'))=0",
 "AND (SELECT COUNT(*) FROM compute_modal_workbench_jobs",
 " WHERE state IN ('RESERVED','SUBMITTED','RUNNING','UNCERTAIN')",
 " AND json_extract(spec_json,'$.gpu') IS NOT NULL)=0",
 "AND EXISTS (SELECT 1 FROM compute_modal_neural_apps AS g",
 " JOIN compute_modal_workspaces AS a ON a.alias=g.alias",
 " WHERE g.alias='modal-secondary' AND g.enabled=1 AND g.verified=1",
 " AND g.approved_sha=? AND g.app_url=? AND g.last_probe_ms>=?",
 " AND a.enabled=1 AND a.bridge_verified=1",
 " AND a.usage_cycle=? AND a.usage_checked_ms>=?",
 " AND a.billed_cost_cents=0 AND a.metered_cost_cents>=0",
 " AND a.verified_available_credit_cents>=?",
 " AND (a.metered_cost_cents+?+",
 " (SELECT COALESCE(SUM(reserve_cost_cents),0) FROM compute_modal_gpu_jobs AS h",
 "  WHERE h.workspace_alias='modal-secondary' AND h.cycle=?) +",
 " (SELECT COALESCE(SUM(reserve_cost_cents),0) FROM compute_modal_neural_jobs AS n",
 "  WHERE n.workspace_alias='modal-secondary' AND n.cycle=?) +",
 " (SELECT COALESCE(SUM(reserve_cost_cents),0) FROM compute_modal_workbench_jobs AS wb",
 "  WHERE wb.workspace_alias='modal-secondary' AND wb.cycle=?))<=2300)",
 "RETURNING job_id"
].join(' ');
export async function processNeuralQueue(env,{fetchFn=fetch,now=Date.now()}={}){
 if(!env.JOBS_DB||env.COMPUTE_MODAL_NEURAL_ENABLED!=='1')
   return {state:'NEURAL_DISPATCH_DISABLED',processed:0};
 const db=env.JOBS_DB,cycle=cycleUTC(now);
 const waiting=await db.prepare(
   "SELECT job_id,project_id,source_sha,recipe_id,gpu_type,gpu_count,"+
   "timeout_seconds,state,created_ms FROM compute_modal_neural_jobs "+
   "WHERE state='QUEUED' AND created_ms<=? ORDER BY created_ms LIMIT 1"
 ).bind(now).all();
 if(!waiting.success)throw new Error('neural-queue-read-failed');
 const out=[];
 for(const job of waiting.results||[]){
   let cents;
   try{cents=validateNeuralJob(job);}
   catch{out.push({id:job.job_id,state:'INVALID_JOB'});continue;}
   // The SQL CLAIM is the authoritative *atomic* account budget check; do
   // not dispatch until it succeeds. This ledger includes ALL hardware and
   // neural GPU cost reservations for the same workspace/cycle.
   let claimed=false;
   try{
     const result=await db.prepare(CLAIM_SQL).bind(
       cents,cycle,now,job.job_id,NEURAL_SHA,
       NEURAL_SHA,NEURAL_URL,now-FRESH_MS,
       cycle,now-FRESH_MS,cents+700,cents,cycle,cycle,cycle
     ).all();
     claimed=result.success&&result.results?.length===1;
   }catch{out.push({id:job.job_id,state:'NEURAL_D1_CLAIM_ERROR'});continue;}
   if(!claimed){out.push({id:job.job_id,state:'NEURAL_BUDGET_OR_DUPLICATE'});continue;}
   try{
     const quote=await requestNeural(env,{
       op:'quote_neural',recipe:job.recipe_id,gpu:job.gpu_type,
       count:job.gpu_count,timeout_seconds:job.timeout_seconds},{fetchFn});
     if(quote.ok!==true||quote.state!=='QUOTED'||
        quote.deployment_sha!==NEURAL_SHA||
        quote.recipe!==job.recipe_id||quote.gpu!==job.gpu_type||
        quote.count!==job.gpu_count||quote.timeout_seconds!==job.timeout_seconds||
        !Number.isInteger(quote.estimated_max_cents)||
        quote.estimated_max_cents<=0||quote.estimated_max_cents>cents)
       deny('unapproved-provider-neural-quote');
     const submit=await requestNeural(env,{
       op:'submit_neural',job_id:job.job_id,approved_sha:NEURAL_SHA,
       recipe:job.recipe_id,gpu:job.gpu_type,count:job.gpu_count,
       timeout_seconds:job.timeout_seconds,reserved_cents:cents,
       requested_at_ms:now
     },{fetchFn});
     if(submit.ok!==true||submit.state!=='SUBMITTED'||
        submit.job_id!==job.job_id||submit.deployment_sha!==NEURAL_SHA||
        submit.recipe!==job.recipe_id||submit.gpu!==job.gpu_type||
        submit.count!==job.gpu_count||submit.timeout_seconds!==job.timeout_seconds||
        submit.reserved_cents!==cents||!CALL_ID.test(submit.call_id||''))
       deny('unapproved-provider-neural-receipt');
     const receipt='modal:neural:modal-secondary:'+submit.call_id;
     const w=await db.prepare(
       "UPDATE compute_modal_neural_jobs SET state='SUBMITTED',receipt_url=? "+
       "WHERE job_id=? AND state='RESERVED' AND workspace_alias='modal-secondary'"
     ).bind(receipt,job.job_id).run();
     out.push({id:job.job_id,state:w.success&&Number(w.meta?.changes)===1?
       'SUBMITTED':'UNCERTAIN',recipe:job.recipe_id,
       reserved_cents:cents});
   }catch{
     await db.prepare(
       "UPDATE compute_modal_neural_jobs SET state='UNCERTAIN',error_code=? "+
       "WHERE job_id=? AND state='RESERVED'"
     ).bind('neural-provider-response-untrusted',job.job_id).run();
     out.push({id:job.job_id,state:'UNCERTAIN',reserved_cents:cents});
   }
 }
 return {state:'PROCESSED',processed:out.length,results:out};
}
function pyJson(value){
 // Python json.dumps(sort_keys=True,separators=(',',':')) for vetted finite,
 // bounded ASCII-heavy result fields, reproducing the Modal source proof.
 if(value===null)return 'null';
 if(value===true)return 'true';
 if(value===false)return 'false';
 if(typeof value==='number'){
   if(!Number.isFinite(value))deny('nonfinite-neural-report-number');
   return JSON.stringify(value);
 }
 if(typeof value==='string'){
   return JSON.stringify(value).replace(/[\u007f-\uffff]/g,c=>
     '\\u'+c.charCodeAt(0).toString(16).padStart(4,'0'));
 }
 if(Array.isArray(value))return '['+value.map(pyJson).join(',')+']';
 if(typeof value==='object'){
   const keys=Object.keys(value).sort();
   return '{'+keys.map(k=>pyJson(k)+':'+pyJson(value[k])).join(',')+'}';
 }
 deny('unexpected-neural-proof-data-type');
}
function neuralGpuNameMatches(gpu,name){
 if(typeof name!=='string'||!/^[-A-Za-z0-9 _.,+:()\/]{1,120}$/.test(name))
   return false;
 return name.toUpperCase().includes(gpu);
}
export async function verifyNeuralProof(result,job){
 if(!result||Array.isArray(result)||typeof result!=='object'||
    result.ok!==true||result.state!=='COMPLETE'||result.schema!==NEURAL_SCHEMA||
    result.source!=='the-code-learner/CORTEX (private)'||
    result.deployment_sha!==NEURAL_SHA||result.job_id!==job.job_id||
    result.recipe!==job.recipe_id||
    result.pytest_node_id!==NEURAL_RECIPES[job.recipe_id]||
    result.gpu_used!==true||result.gpu_type!==job.gpu_type||
    result.gpu_count!==2||result.cuda_available!==true||
    result.nccl_available!==true||
    result.pytest_passed!==1||result.pytest_failed!==0||
    result.pytest_skipped!==0||result.training_performed!==true||
    result.model_scale!=='original-Tiny-not-24B'||
    result.model_weights_loaded_from_external_source!==false||
    !SHA64.test(result.logs_sha256||'')||
    typeof result.stdout_tail!=='string'||result.stdout_tail.length>1200||
    typeof result.stderr_tail!=='string'||result.stderr_tail.length>1200||
    typeof result.torch_version!=='string'||result.torch_version.length>100||
    !Array.isArray(result.gpu_names)||result.gpu_names.length!==2||
    !result.gpu_names.every(n=>neuralGpuNameMatches(job.gpu_type,n))||
    !Array.isArray(result.gpu_vram_bytes)||result.gpu_vram_bytes.length!==2||
    !result.gpu_vram_bytes.every(n=>Number.isSafeInteger(n)&&n>=8*1024**3)||
    !SHA64.test(result.proof_sha256||''))
   deny('neural-identity-or-hardware-proof-invalid');
 if(job.recipe_id==='mhc_kda_topk_ep2_cpu_adamw'){
   const p=result.original_report;
   if(!p||Array.isArray(p)||typeof p!=='object'||
      p.schema!=='cortex-native-ep2-full-mhc-kda-topk-gradient-adamw-v1-ep-adamw-cpu-offload-v1'||
      p.expert_adamw_cpu_offload!==true||p.backend!=='nccl'||
      p.device_type!=='cuda'||p.physical_cuda_two_gpu_verified!==true||
      p.world_size!==2||p.ep_size!==2||p.global_experts!==32||
      p.disjoint_owned_experts_per_rank_per_layer!==16||p.mhc_streams!==3||
      p.kda_reference!==true||p.compressed_topk_reference!==true||
      !['same_weight_full_model_forward_passed',
        'global_mean_full_model_gradients_passed',
        'adamw_full_model_all_parameter_parity_passed',
        'full_chunk_and_greedy_mhc_cache_passed',
        'actual_ep2_autograd_all_to_all']
        .every(k=>p[k]===true)||
      !Number.isFinite(p.source_heldout_validation_loss)||
      !(p.source_heldout_validation_loss>0&&p.source_heldout_validation_loss<100)||
      !SHA64.test(p.source_manifest_digest||'')||
      !SHA64.test(p.train_sha256||'')||
      !SHA64.test(p.val_sha256||'')||
      p.train_sha256===p.val_sha256||
      p.nonexpert_weights_replicated_not_fsdp!==true||
      p.tied_257_vocab_row_updated!==true||
      p.cuda_peak_includes_full_dense_oracle_and_validation!==true||
      p.not_a_24b_or_fused_or_fully_sharded_model!==true||
      !Array.isArray(p.ranks)||p.ranks.length!==2||
      !SHA64.test(result.original_report_sha256||''))
     deny('original-ep2-neural-report-invalid');
   for(let rank=0;rank<2;rank++){
     const x=p.ranks[rank],t=x?.ep_cpu_adamw_transfer_telemetry;
     if(!x||x.rank!==rank||x.device!=='cuda:'+rank||
        x.backend!=='nccl'||x.cuda_available!==true||
        x.nccl_available!==true||
        x.shared_parameters_replicated!==true||
        x.expert_parameters_disjoint!==true||
        x.full_dense_reference_in_same_process!==true||
        x.global_source_train_tokens!==16||
        !Number.isFinite(x.elapsed_distributed_plus_dense_reference_seconds)||
        x.elapsed_distributed_plus_dense_reference_seconds<=0||
        !Number.isSafeInteger(x.device_total_vram_bytes)||
        x.device_total_vram_bytes!==result.gpu_vram_bytes[rank]||
        !Number.isSafeInteger(x.peak_allocated_bytes)||
        !Number.isSafeInteger(x.peak_reserved_bytes)||
        x.peak_allocated_bytes<=0||
        x.peak_allocated_bytes>x.peak_reserved_bytes||
        x.peak_reserved_bytes>x.device_total_vram_bytes||
        x.gpu_name!==result.gpu_names[rank]||
        x.ep_cpu_adamw_offload!==true||
        JSON.stringify(x.owned_global_expert_ids_per_layer)!==
          JSON.stringify(Array.from({length:16},(_,i)=>rank*16+i))||
        !t||t.completed_optimizer_steps!==1||
        !['cpu_master_weight_bytes','cpu_adamw_moment_bytes',
          'cuda_gradient_to_cpu_logical_bytes',
          'cpu_weight_to_cuda_logical_bytes'].every(k=>
          Number.isSafeInteger(t[k])&&t[k]>0)||
        t.cpu_master_grads_retained_after_step!==0)
       deny('original-neural-per-rank-optimizer-invalid');
   }
 }else if(result.original_report!==null||result.original_report_sha256!==null)
   deny('unexpected-unapproved-neural-report');
 const without={...result};
 delete without.proof_sha256;
 const raw=pyJson(without);
 const sha=new Uint8Array(await crypto.subtle.digest('SHA-256',
   new TextEncoder().encode(raw)));
 const digest=[...sha].map(n=>n.toString(16).padStart(2,'0')).join('');
 if(digest!==result.proof_sha256)deny('neural-receipt-sha256-mismatch');
 return true;
}
export async function pollNeuralJobs(env,{fetchFn=fetch,now=Date.now()}={}){
 if(!env.JOBS_DB)return {state:'NO_DB'};
 const db=env.JOBS_DB;
 const q=await db.prepare(
   "SELECT job_id,source_sha,recipe_id,gpu_type,gpu_count,timeout_seconds,"+
   "workspace_alias,receipt_url,attempt_ms "+
   "FROM compute_modal_neural_jobs WHERE state IN ('SUBMITTED','RUNNING') "+
   "ORDER BY attempt_ms LIMIT 2"
 ).all();
 if(!q.success)throw new Error('neural-poll-read-failed');
 const results=[];
 for(const job of q.results||[]){
   const match=/^modal:neural:modal-secondary:(fc-[A-Za-z0-9-]{3,90})$/.exec(
     job.receipt_url||'');
   if(!match||job.workspace_alias!=='modal-secondary'||
      job.source_sha!==NEURAL_SHA||!JOB_ID.test(job.job_id||''))
     continue;
   try{
     const response=await requestNeural(env,{
       op:'status_neural',call_id:match[1]},{fetchFn});
     if(response.ok!==true||response.call_id!==match[1])continue;
     let state=null,code=null,raw=null,sha=null;
     if(response.state==='RUNNING')state='RUNNING';
     else if(response.state==='PENDING_ERROR'){
       // A transient FunctionCall.get(timeout=0) exception is NOT terminal.
       const earliest=Number(job.attempt_ms)+
         (Number(job.timeout_seconds)||600)*1000+180000;
       if(!Number.isSafeInteger(job.attempt_ms)||now<earliest)continue;
       state='FAILED';code='neural-provider-error-after-grace';
     }else if(response.state==='COMPLETE'){
       try{
         await verifyNeuralProof(response.result,job);
         raw=JSON.stringify(response.result);
         if(raw.length>25000)deny('neural-evidence-too-large');
         const sum=new Uint8Array(await crypto.subtle.digest('SHA-256',
           new TextEncoder().encode(raw)));
         sha=[...sum].map(x=>x.toString(16).padStart(2,'0')).join('');
         state='COMPLETE';
       }catch{state='FAILED';code='neural-proof-invalid';}
     }
     if(!state)continue;
     const w=await db.prepare(
       "UPDATE compute_modal_neural_jobs SET state=?,finished_ms=?,"+
       "evidence_json=?,evidence_sha256=?,error_code=? "+
       "WHERE job_id=? AND receipt_url=? AND state IN ('SUBMITTED','RUNNING')"
     ).bind(state,(state==='COMPLETE'||state==='FAILED')?now:null,
       raw,sha,code,job.job_id,job.receipt_url).run();
     if(w.success&&Number(w.meta?.changes)===1)
       results.push({id:job.job_id,state,error_code:code,evidence_sha256:sha});
   }catch{ /* no GPU retries ever due to receipt read errors */ }
 }
 return {state:'CHECKED',checked:q.results?.length||0,results};
}
