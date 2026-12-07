import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {NEURAL_SHA,NEURAL_APP,NEURAL_URL,NEURAL_RECIPES,NEURAL_SCHEMA,
 neuralCostReserve,validateNeuralJob,inspectNeuralApp,refreshNeuralApp,
 processNeuralQueue,verifyNeuralProof,pollNeuralJobs}
 from './modal-neural-compute.mjs';

const dec=Date.parse('2026-12-07T16:00:00Z');
const job={
 job_id:'cortex-neural-original-ep2-20261207a',
 project_id:'cortex-24b',source_sha:NEURAL_SHA,
 recipe_id:'mhc_kda_topk_ep2_cpu_adamw',
 gpu_type:'T4',gpu_count:2,timeout_seconds:600,state:'QUEUED',
 created_ms:dec-1000,
};
const env={COMPUTE_MODAL_NEURAL_ENABLED:'1',
 MODAL_PROXY_TOKEN_ID_2:'wk-test-secondary-neural-token123456',
 MODAL_PROXY_TOKEN_SECRET_2:'ws-test-secondary-neural-secret123456'};
const reply=data=>new Response(JSON.stringify(data),{status:200,headers:{
 'Content-Type':'application/json'}});
const inner=()=>{
 const rows=Array.from({length:2},(_,rank)=>({
  rank,device:'cuda:'+rank,gpu_name:'Tesla T4',ep_cpu_adamw_offload:true,
  backend:'nccl',cuda_available:true,nccl_available:true,
  shared_parameters_replicated:true,expert_parameters_disjoint:true,
  full_dense_reference_in_same_process:true,global_source_train_tokens:16,
  elapsed_distributed_plus_dense_reference_seconds:3.1,
  device_total_vram_bytes:15651373056,
  peak_allocated_bytes:400000,peak_reserved_bytes:600000,
  owned_global_expert_ids_per_layer:Array.from({length:16},(_,i)=>rank*16+i),
  ep_cpu_adamw_transfer_telemetry:{
   completed_optimizer_steps:1,cpu_master_weight_bytes:100,
   cpu_adamw_moment_bytes:200,cuda_gradient_to_cpu_logical_bytes:300,
   cpu_weight_to_cuda_logical_bytes:400,cpu_master_grads_retained_after_step:0
  }
 }));
 return {
  schema:'cortex-native-ep2-full-mhc-kda-topk-gradient-adamw-v1-ep-adamw-cpu-offload-v1',
  expert_adamw_cpu_offload:true,world_size:2,backend:'nccl',device_type:'cuda',
  physical_cuda_two_gpu_verified:true,global_experts:32,ep_size:2,
  disjoint_owned_experts_per_rank_per_layer:16,mhc_streams:3,
  kda_reference:true,compressed_topk_reference:true,
  same_weight_full_model_forward_passed:true,
  global_mean_full_model_gradients_passed:true,
  adamw_full_model_all_parameter_parity_passed:true,
  full_chunk_and_greedy_mhc_cache_passed:true,
  actual_ep2_autograd_all_to_all:true,
  source_heldout_validation_loss:5.5,
  source_manifest_digest:'c'.repeat(64),train_sha256:'d'.repeat(64),
  val_sha256:'e'.repeat(64),
  nonexpert_weights_replicated_not_fsdp:true,
  tied_257_vocab_row_updated:true,
  cuda_peak_includes_full_dense_oracle_and_validation:true,
  not_a_24b_or_fused_or_fully_sharded_model:true,
  ranks:rows,
 };
};
function canonical(v){
 if(v===null)return 'null';
 if(typeof v==='number'||typeof v==='boolean')return JSON.stringify(v);
 if(typeof v==='string')return JSON.stringify(v).replace(/[\u007f-\uffff]/g,
  x=>'\\u'+x.charCodeAt(0).toString(16).padStart(4,'0'));
 if(Array.isArray(v))return '['+v.map(canonical).join(',')+']';
 return '{'+Object.keys(v).sort().map(k=>canonical(k)+':'+canonical(v[k])).join(',')+'}';
}
function proof(j=job){
 const data={
  ok:true,state:'COMPLETE',schema:NEURAL_SCHEMA,source:'the-code-learner/CORTEX (private)',
  deployment_sha:NEURAL_SHA,job_id:j.job_id,recipe:j.recipe_id,
  pytest_node_id:NEURAL_RECIPES[j.recipe_id],gpu_used:true,
  gpu_type:j.gpu_type,gpu_count:2,gpu_names:['Tesla T4','Tesla T4'],
  gpu_vram_bytes:[15651373056,15651373056],torch_version:'2.8.0+cu128',
  cuda_available:true,nccl_available:true,
  pytest_passed:1,pytest_failed:0,pytest_skipped:0,
  training_performed:true,model_scale:'original-Tiny-not-24B',
  model_weights_loaded_from_external_source:false,
  stdout_tail:'1 passed in 32.12s',stderr_tail:'',
  logs_sha256:'a'.repeat(64),
  original_report_sha256:'b'.repeat(64),
  original_report:inner(),
 };
 return {...data,proof_sha256:createHash('sha256').update(canonical(data)).digest('hex')};
}
test('exact original neural recipe is approved for two actual T4 GPUs',()=>{
 const cost=neuralCostReserve(job.recipe_id,job.gpu_type,2,600);
 assert.ok(cost>=49&&cost<=60);
 assert.equal(validateNeuralJob(job),cost);
 assert.equal(Object.keys(NEURAL_RECIPES).length,3);
});
test('reject arbitrary scripts, wrong SHA, fake source, 8 GPUs, unlimited run',()=>{
 for(const delta of [
  {job_id:'arbitrary-test'}, {source_sha:'0'.repeat(40)},
  {state:'RESERVED'},{recipe_id:'run_code'},
  {gpu_type:'H200'}, {gpu_type:'L4'}, {gpu_count:8},
  {timeout_seconds:3600},{timeout_seconds:10},
 ])assert.throws(()=>validateNeuralJob({...job,...delta}),/modal-neural-denied:/);
});
test('GPU neural app ping must match SHA, recipes and private HTTP endpoint',async()=>{
 const calls=[];
 const fn=async(url,opt)=>{
  calls.push({url,opt});
  return reply({ok:true,state:'READY',app:NEURAL_APP,
   deployment_sha:NEURAL_SHA,gpu_enabled:true,min_containers:0,
   max_seconds:600,recipes:Object.keys(NEURAL_RECIPES).sort(),
   gpu_families:['L4','T4'],gpu_counts:[2]});
 };
 assert.equal((await inspectNeuralApp(env,{fetchFn:fn})).state,'VERIFIED');
 assert.equal(calls.length,1);
 assert.equal(calls[0].url,NEURAL_URL);
 assert.deepEqual(JSON.parse(calls[0].opt.body),{op:'ping_neural'});
 assert.equal(calls[0].opt.headers['Modal-Key'],env.MODAL_PROXY_TOKEN_ID_2);
});
test('reject wrong neural source identity from Modal',async()=>{
 await assert.rejects(inspectNeuralApp(env,{fetchFn:async()=>reply({
  ok:true,state:'READY',app:NEURAL_APP,deployment_sha:'0'.repeat(40),
  gpu_enabled:true,min_containers:0,max_seconds:600,
  recipes:Object.keys(NEURAL_RECIPES).sort(),gpu_families:['L4','T4'],
  gpu_counts:[2]})}),/neural-app-identity-invalid/);
});
test('independent source/rank/gradient/optimizer neural proof validates',async()=>{
 assert.equal(await verifyNeuralProof(proof(),job),true);
 for(const modify of [
  p=>{p.pytest_passed=0;},
  p=>{p.training_performed=false;},
  p=>{p.gpu_names[1]='fake';},
  p=>{p.original_report.global_experts=31;},
  p=>{p.original_report.train_sha256=p.original_report.val_sha256;},
  p=>{p.original_report.source_manifest_digest='invalid';},
  p=>{p.original_report.ranks[0].backend='gloo';},
  p=>{p.original_report.ranks[1].device_total_vram_bytes=1;},
  p=>{p.original_report.ranks[0].peak_allocated_bytes=900000;},
  p=>{p.original_report.adamw_full_model_all_parameter_parity_passed=false;},
  p=>{p.original_report.ranks[1].ep_cpu_adamw_transfer_telemetry.completed_optimizer_steps=0;},
  p=>{p.original_report.ranks[0].owned_global_expert_ids_per_layer=[1,2,3];},
  p=>{p.proof_sha256='0'.repeat(64);},
 ]){
  const x=proof();modify(x);
  await assert.rejects(verifyNeuralProof(x,job),/modal-neural-denied:/);
 }
});
function dbMock(claimResult=true){
 const log=[];
 const db={prepare(sql){
  return {
   bind(...args){return {
    async all(){
     log.push({sql,args,kind:'all'});
     if(sql.includes('FROM compute_modal_neural_jobs ')&&
        sql.includes("WHERE state='QUEUED'"))
       return {success:true,results:[job]};
     if(sql.includes('RETURNING job_id'))
       return {success:true,results:claimResult?[{job_id:job.job_id}]:[]};
     throw Error('unapproved bound SQL');
    },
    async run(){log.push({sql,args,kind:'run'});return {success:true,meta:{changes:1}};}
   }},
   async all(){log.push({sql,args:[],kind:'all'});
    if(sql.includes("state IN ('SUBMITTED','RUNNING')"))
     return {success:true,results:[{...job,
       receipt_url:'modal:neural:modal-secondary:fc-mock123456',
       workspace_alias:'modal-secondary',attempt_ms:dec-1000}]};
    throw Error('unapproved unbound SQL');
   }
  };
 }};
 return {db,log};
}
test('flag disabled never submits a GPU to provider',async()=>{
 const {db,log}=dbMock();
 const x=await processNeuralQueue({...env,JOBS_DB:db,
  COMPUTE_MODAL_NEURAL_ENABLED:'0'},{now:dec});
 assert.equal(x.state,'NEURAL_DISPATCH_DISABLED');
 assert.equal(log.length,0);
});
test('atomic claim gates profile and shared hardware reservation before submission',async()=>{
 const {db,log}=dbMock(),calls=[];
 const fn=async(url,opt)=>{
  const p=JSON.parse(opt.body);calls.push({url,p});
  if(p.op==='quote_neural')return reply({
   ok:true,state:'QUOTED',deployment_sha:NEURAL_SHA,
   recipe:job.recipe_id,gpu:'T4',count:2,timeout_seconds:600,
   estimated_max_cents:neuralCostReserve(job.recipe_id,'T4',2,600)-1});
  if(p.op==='submit_neural')return reply({
   ok:true,state:'SUBMITTED',deployment_sha:NEURAL_SHA,
   job_id:job.job_id,recipe:job.recipe_id,
   gpu:'T4',count:2,timeout_seconds:600,
   reserved_cents:p.reserved_cents,call_id:'fc-mock123456'});
  throw Error('unsupported provider operation');
 };
 const x=await processNeuralQueue({...env,JOBS_DB:db},{fetchFn:fn,now:dec});
 assert.equal(x.results[0].state,'SUBMITTED');
 assert.deepEqual(calls.map(x=>x.p.op),['quote_neural','submit_neural']);
 assert.ok(log.some(x=>x.sql.includes('compute_modal_gpu_jobs')&&
   x.sql.includes("RETURNING job_id")));
 assert.ok(log.some(x=>x.sql.includes('evidence_json')===false&&x.kind==='run'));
});
test('uncertain provider result cannot be automatically re-run or refunded',async()=>{
 const {db,log}=dbMock();
 const x=await processNeuralQueue({...env,JOBS_DB:db},{now:dec,
  fetchFn:async()=>{throw Error('provider connection interrupted')}});
 assert.equal(x.results[0].state,'UNCERTAIN');
 assert.ok(log.some(x=>x.sql.includes("state='UNCERTAIN'")));
});
test('polling preserves early provider error and only accepts source-checked proof',async()=>{
 const d=dbMock(),x=await pollNeuralJobs({...env,JOBS_DB:d.db},{
  now:dec,fetchFn:async()=>reply({ok:true,state:'PENDING_ERROR',call_id:'fc-mock123456'})});
 assert.equal(x.results.length,0);
 assert.equal(d.log.filter(x=>x.kind==='run').length,0);
 const d2=dbMock();
 const good=await pollNeuralJobs({...env,JOBS_DB:d2.db},{
  now:dec,fetchFn:async()=>reply({ok:true,state:'COMPLETE',
   call_id:'fc-mock123456',result:proof()})});
 assert.equal(good.results[0].state,'COMPLETE');
 assert.match(good.results[0].evidence_sha256,/^[a-f0-9]{64}$/);
});
