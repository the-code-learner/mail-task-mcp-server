import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {GPU_DEPLOY_SHA,GPU_SOURCE_PATH,GPU_PROOF_SCHEMA,
 GPU_RATES_USD_SEC,modalGpuRoutes,gpuCostReserveCents,
 validateGpuQueueJob,chooseGpuWorkspace,inspectGpuApp,
 processGpuQueue,verifyPhysicalGpuProof,pollGpuJobs}
 from './modal-gpu-compute.mjs';

const r=modalGpuRoutes(),dec=Date.parse('2026-12-07T15:00:00Z');
const jan=Date.parse('2027-01-03T15:00:00Z');
const env={COMPUTE_MODAL_GPU_ENABLED:'1',
 MODAL_PROXY_TOKEN_ID:'wk-primary-for-offline-test12345',
 MODAL_PROXY_TOKEN_SECRET:'ws-primary-for-offline-test12345',
 MODAL_PROXY_TOKEN_ID_2:'wk-secondary-for-offline-test12345',
 MODAL_PROXY_TOKEN_SECRET_2:'ws-secondary-for-offline-test12345'};
const job={job_id:'cortex-gpu-modal-t4-20261207a',project_id:'cortex-24b',
 source_sha:GPU_DEPLOY_SHA,source_path:GPU_SOURCE_PATH,kind:'cuda_driver_canary',
 gpu_type:'T4',gpu_count:1,timeout_seconds:60,state:'QUEUED',created_ms:dec-100};
const row=(alias,time,extra={})=>({...{
 alias,app_url:r[alias].endpoint,approved_sha:GPU_DEPLOY_SHA,
 eligible_from_cycle:r[alias].cycle,app_enabled:1,app_verified:1,
 workspace_enabled:1,workspace_verified:1,
 last_probe_ms:time-1200,usage_cycle:new Date(time).toISOString().slice(0,7),
 usage_checked_ms:time-1200,metered_cost_cents:1,billed_cost_cents:0,
 verified_available_credit_cents:2999
},...extra});
const response=data=>new Response(JSON.stringify(data),{status:200,headers:{
 'Content-Type':'application/json'}});
const blockHash=createHash('sha256').update(Buffer.from(
 Array.from({length:4096},(_,i)=>i%256))).digest('hex');
async function goodPhysicalProof(j=job){
 const names=['Tesla T4'];const vram=[15636037632],driver=12090;
 const values=[GPU_PROOF_SCHEMA,GPU_DEPLOY_SHA,j.job_id,j.gpu_type,
  String(j.gpu_count),String(driver),blockHash,...names,...vram.map(String)];
 return {
  ok:true,state:'COMPLETE',schema:GPU_PROOF_SCHEMA,
  source:'the-code-learner/CORTEX (private)',deployment_sha:GPU_DEPLOY_SHA,
  job_id:j.job_id,gpu_type:j.gpu_type,gpu_count:j.gpu_count,gpu_used:true,
  cuda_driver_init:true,cuda_memory_roundtrip:true,cuda_driver_version:driver,
  gpu_names:names,gpu_vram_bytes:vram,roundtrip_sha256:blockHash,
  proof_sha256:createHash('sha256').update(values.join('\n')).digest('hex'),
  model_weights_loaded:false,dataset_used:false,training_performed:false,
 };
}
test('vendor-rate reservation is conservative and hard-capped',()=>{
 const t4=gpuCostReserveCents('T4',1,60);
 assert.ok(t4>=12&&t4<=25);
 assert.ok(gpuCostReserveCents('H200',8,120)>t4);
 assert.throws(()=>gpuCostReserveCents('H200',8,180));
 assert.throws(()=>gpuCostReserveCents('T4',8,60));
 assert.throws(()=>gpuCostReserveCents('A100',2,60));
 assert.throws(()=>gpuCostReserveCents('T4',1,181));
 assert.throws(()=>gpuCostReserveCents('T4',true,60));
 assert.ok(Object.keys(GPU_RATES_USD_SEC).length>=7);
});
test('workspace per-cycle failover never uses unverified provider or missing budget',()=>{
 const q=gpuCostReserveCents('T4',1,60);
 assert.equal(chooseGpuWorkspace([row('modal-primary',dec),row('modal-secondary',dec)],
  {now:dec,reservationCents:q}),'modal-secondary');
 assert.equal(chooseGpuWorkspace([row('modal-primary',jan),row('modal-secondary',jan)],
  {now:jan,reservationCents:q}),'modal-primary');
 assert.equal(chooseGpuWorkspace([row('modal-primary',jan,{billed_cost_cents:1}),
  row('modal-secondary',jan)],{now:jan,reservationCents:q}),'modal-secondary');
 for(const change of [
  {app_verified:0},{app_enabled:0},{workspace_enabled:0},
  {workspace_verified:0},{billed_cost_cents:1},{usage_cycle:'2026-11'},
  {usage_checked_ms:dec-86400000},{last_probe_ms:dec-86400000},
  {verified_available_credit_cents:null},{approved_sha:'0'.repeat(40)},
  {app_url:'https://evil.modal.run'},{metered_cost_cents:2450},
 ])assert.equal(chooseGpuWorkspace([row('modal-secondary',dec,change)],
   {now:dec,reservationCents:q}),null);
});
test('reject arbitrary scripts, source changes, provider profiles and unknown GPU',()=>{
 assert.equal(validateGpuQueueJob(job),gpuCostReserveCents('T4',1,60));
 for(const patch of [
  {source_sha:'0'.repeat(40)},{source_path:'ci/evil.py'},
  {job_id:'arbitrary-exec'},{kind:'train_uploaded_python'},
  {gpu_type:'B300'},{gpu_type:'T4',gpu_count:8},
  {gpu_count:3},{timeout_seconds:500},
 ])assert.throws(()=>validateGpuQueueJob({...job,...patch}));
});
test('Modal Ping authenticates exact GPU app without scheduling a GPU',async()=>{
 const calls=[];
 const fn=async(url,opt)=>{
  calls.push({url,opt});
  return response({ok:true,state:'READY',
   app:r['modal-secondary'].app,deployment_sha:GPU_DEPLOY_SHA,
   gpu_enabled:true,min_containers:0,max_seconds:180,
   gpu_families:Object.keys(GPU_RATES_USD_SEC),gpu_counts:[1,2,4,8]});
 };
 assert.equal((await inspectGpuApp('modal-secondary',env,{fetchFn:fn})).alias,'modal-secondary');
 assert.equal(calls.length,1);
 assert.equal(calls[0].url,r['modal-secondary'].endpoint);
 assert.equal(calls[0].opt.headers['Modal-Key'],env.MODAL_PROXY_TOKEN_ID_2);
 assert.deepEqual(JSON.parse(calls[0].opt.body),{op:'ping_gpu'});
});
test('GPU physical evidence requires a genuine source/digest/driver-memory proof',async()=>{
 const p=await goodPhysicalProof();
 assert.equal(await verifyPhysicalGpuProof(p,job),true);
 for(const change of [
  {gpu_used:false},{cuda_memory_roundtrip:false},{gpu_count:2},
  {cuda_driver_version:10000},{proof_sha256:'0'.repeat(64)},
  {roundtrip_sha256:'0'.repeat(64)},{gpu_names:['fake NVIDIA']},
  {gpu_vram_bytes:[1]},{training_performed:true},
  {deployment_sha:'0'.repeat(40)},
 ])await assert.rejects(verifyPhysicalGpuProof({...p,...change},job),/modal-gpu-denied:/);
});
function mockDb({reserveClaim=true,poll=false}={}){
 const updates=[],queries=[];
 return {
  updates,queries,
  prepare(sql){
   return {
    bind(...args){return {
     async all(){
      queries.push({sql,args});
      if(sql.includes('FROM compute_modal_gpu_jobs WHERE state='))
       return {success:true,results:[job]};
      if(sql.includes('GROUP BY workspace_alias'))
       return {success:true,results:[]};
      if(sql.includes('RETURNING job_id'))
       return {success:true,results:reserveClaim?[{job_id:job.job_id}]:[]};
      throw Error('unapproved bound SQL');
     },
     async run(){updates.push({sql,args});return {success:true,meta:{changes:1}};}
    };},
    async all(){
     queries.push({sql,args:[]});
     if(sql.includes('FROM compute_modal_gpu_apps AS g'))
      return {success:true,results:[row('modal-secondary',dec)]};
     if(sql.includes("state IN ('SUBMITTED','RUNNING')"))
      return {success:true,results:[{...job,workspace_alias:'modal-secondary',
       receipt_url:'modal:gpu:modal-secondary:fc-mock123456',attempt_ms:dec-1000,timeout_seconds:60}]};
     throw Error('unapproved unbound SQL');
    }
   };
  }
 };
}
test('dispatch cannot perform GPU without explicit Cloudflare enable flag',async()=>{
 const db=mockDb();
 const x=await processGpuQueue({...env,JOBS_DB:db,
  COMPUTE_MODAL_GPU_ENABLED:'0'},{now:dec,fetchFn:async()=>{throw Error('must not fetch')}});
 assert.equal(x.state,'GPU_DISPATCH_DISABLED');
 assert.equal(db.queries.length,0);
});
test('atomic D1 reservation precedes quote and submit; bound to exact GPU profile',async()=>{
 const db=mockDb(),calls=[];
 const fn=async(url,opt)=>{
  const body=JSON.parse(opt.body);calls.push({url,body,headers:opt.headers});
  assert.equal(url,r['modal-secondary'].endpoint);
  if(body.op==='quote_gpu')return response({ok:true,state:'QUOTED',
   deployment_sha:GPU_DEPLOY_SHA,gpu:'T4',count:1,timeout_seconds:60,
   estimated_max_cents:gpuCostReserveCents('T4',1,60)-1});
  if(body.op==='submit_gpu_canary')return response({ok:true,state:'SUBMITTED',
   deployment_sha:GPU_DEPLOY_SHA,job_id:job.job_id,
   gpu:'T4',count:1,timeout_seconds:60,
   reserved_cents:body.reserved_cents,call_id:'fc-mock123456'});
  throw Error('unapproved operation');
 };
 const x=await processGpuQueue({...env,JOBS_DB:db},{now:dec,fetchFn:fn});
 assert.equal(x.results[0].state,'SUBMITTED');
 assert.deepEqual(calls.map(c=>c.body.op),['quote_gpu','submit_gpu_canary']);
 assert.equal(calls[1].body.approved_sha,GPU_DEPLOY_SHA);
 assert.equal(db.queries.some(q=>q.sql.includes('RETURNING job_id')),true);
 assert.equal(db.updates[0].args[0],'modal:gpu:modal-secondary:fc-mock123456');
});
test('failed remote submission becomes UNCERTAIN with no retry or refund',async()=>{
 const db=mockDb(),calls=[];
 const fn=async(url,opt)=>{calls.push(JSON.parse(opt.body).op);
  if(calls.length===1)return response({ok:true,state:'QUOTED',
    deployment_sha:GPU_DEPLOY_SHA,gpu:'T4',count:1,timeout_seconds:60,
    estimated_max_cents:gpuCostReserveCents('T4',1,60)-1});
  throw Error('synthetic provider disconnect after claim');
 };
 const x=await processGpuQueue({...env,JOBS_DB:db},{now:dec,fetchFn:fn});
 assert.equal(x.results[0].state,'UNCERTAIN');
 assert.equal(calls.length,2);
 assert.equal(db.updates[0].args[0],'provider-response-untrusted');
});
test('status receipt SHA256 accepted after the original physical report only',async()=>{
 const db=mockDb(),proof=await goodPhysicalProof();
 const fetchFn=async()=>response({ok:true,state:'COMPLETE',
  call_id:'fc-mock123456',result:proof});
 const x=await pollGpuJobs({...env,JOBS_DB:db},{now:dec,fetchFn});
 assert.equal(x.results[0].state,'COMPLETE');
 assert.match(x.results[0].evidence_sha256,/^[a-f0-9]{64}$/);
 assert.equal(db.updates[0].args[0],'COMPLETE');
});


test('duplicate D1 GPU lease never calls provider',async()=>{
 const db=mockDb({reserveClaim:false});
 const x=await processGpuQueue({...env,JOBS_DB:db},{now:dec,
  fetchFn:async()=>{throw Error('must never contact provider');}});
 assert.equal(x.results[0].state,'BUDGET_OR_DUPLICATE');
 assert.equal(db.updates.length,0);
});
test('untrusted provider GPU quote cannot launch GPU and retains reservation',async()=>{
 const db=mockDb(),calls=[];
 const x=await processGpuQueue({...env,JOBS_DB:db},{
  now:dec,fetchFn:async(url,opt)=>{
   calls.push(JSON.parse(opt.body).op);
   return response({ok:true,state:'QUOTED',deployment_sha:GPU_DEPLOY_SHA,
     gpu:'T4',count:1,timeout_seconds:60,estimated_max_cents:999999});
  }});
 assert.equal(x.results[0].state,'UNCERTAIN');
 assert.deepEqual(calls,['quote_gpu']);
 assert.equal(db.updates[0].args[0],'provider-response-untrusted');
});
test('counterfeit CUDA proof is FAILED, never COMPLETE',async()=>{
 const db=mockDb(),proof=await goodPhysicalProof();
 proof.gpu_names=['an imaginary GPU'];
 const x=await pollGpuJobs({...env,JOBS_DB:db},{now:dec,
  fetchFn:async()=>response({ok:true,state:'COMPLETE',
    call_id:'fc-mock123456',result:proof})});
 assert.equal(x.results[0].state,'FAILED');
 assert.equal(x.results[0].evidence_sha256,null);
 assert.equal(db.updates[0].args[4],'physical-gpu-proof-invalid');
});


test('transient Modal FunctionCall failure is NOT a terminal GPU failure',async()=>{
 const db=mockDb();
 const x=await pollGpuJobs({...env,JOBS_DB:db},{now:dec,
  fetchFn:async()=>response({ok:true,state:'FAILED',call_id:'fc-mock123456'})});
 assert.equal(x.results.length,0);
 assert.equal(db.updates.length,0);
});
test('late repeated provider failure can terminally close same call without resubmit',async()=>{
 const db=mockDb();
 const x=await pollGpuJobs({...env,JOBS_DB:db},{now:dec+600000,
  fetchFn:async()=>response({ok:true,state:'FAILED',call_id:'fc-mock123456'})});
 assert.equal(x.results[0].state,'FAILED');
 assert.equal(db.updates[0].args[4],'provider-gpu-failed-after-grace');
});
