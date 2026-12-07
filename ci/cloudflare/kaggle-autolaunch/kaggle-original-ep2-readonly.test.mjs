import test from 'node:test';
import assert from 'node:assert/strict';
import {
  verifyExistingEp2SourceReport, normalizeProviderPhase,
  inspectExistingKaggleEp2, pollExistingKaggleEp2,
} from './kaggle-original-ep2-readonly.mjs';
import {createHash} from 'node:crypto';

const SHA='3d499885ace4243f7b6d1188998c52cbadbb22de';
const KERNEL='cortex-ep2-t4x2-cpu-offload-47692803180-1';
const FILE='cortex-native-ep2-t4x2-offload-result.json';
const ID='original-ep2-cpu-offload-47692803180-1';
const SECRET='test-only-kaggle-token-long-enough-1234567';
const env={KAGGLE_API_TOKEN:SECRET,KAGGLE_USERNAME:'itsameeee'};
const trueFields=[
 'tied_257_vocab_row_updated','same_weight_full_model_forward_passed',
 'global_mean_full_model_gradients_passed','adamw_full_model_all_parameter_parity_passed',
 'full_chunk_and_greedy_mhc_cache_passed','nonexpert_weights_replicated_not_fsdp',
 'actual_ep2_autograd_all_to_all','cuda_peak_includes_full_dense_oracle_and_validation',
 'not_a_24b_or_fused_or_fully_sharded_model'
];
const hex=n=>String(n).repeat(64);
function makeReport(){
 const names=['Tesla T4','Tesla T4'];
 const ranks=names.map((gpu_name,rank)=>({
  rank,device:'cuda:'+rank,backend:'nccl',gpu_name,
  cuda_available:true,nccl_available:true,
  shared_parameters_replicated:true,expert_parameters_disjoint:true,
  full_dense_reference_in_same_process:true,
  owned_global_expert_ids_per_layer:Array.from({length:16},(_,i)=>i+rank*16),
  peak_allocated_bytes:400000,peak_reserved_bytes:600000,
  device_total_vram_bytes:15000000,global_source_train_tokens:16,
  elapsed_distributed_plus_dense_reference_seconds:5.0,
  ep_cpu_adamw_offload:true,
  ep_cpu_adamw_transfer_telemetry:{
   cpu_master_weight_bytes:100,cpu_adamw_moment_bytes:200,
   cuda_gradient_to_cpu_logical_bytes:300,cpu_weight_to_cuda_logical_bytes:400,
   completed_optimizer_steps:1,cpu_master_grads_retained_after_step:0
  }
 }));
 return {
  schema:'cortex-native-ep2-kaggle-t4x2-offload-v1',source_sha:SHA,
  passed:true,gpu_proof_passed:true,ep_cpu_adamw_offload:true,cuda:true,nccl:true,
  gpu_count:2,pytest_returncode:0,torch_version:'2.11.0+cu130',gpu_names:names,
  original_native_ep2_evidence:{
   schema:'cortex-native-ep2-full-mhc-kda-topk-gradient-adamw-v1-ep-adamw-cpu-offload-v1',
   expert_adamw_cpu_offload:true,cuda_offload_only_ep2_not_dp2ep2:true,
   backend:'nccl',device_type:'cuda',physical_cuda_two_gpu_verified:true,
   world_size:2,global_experts:32,ep_size:2,
   disjoint_owned_experts_per_rank_per_layer:16,mhc_streams:3,
   kda_reference:true,compressed_topk_reference:true,
   source_manifest_digest:hex('a'),train_sha256:hex('b'),val_sha256:hex('c'),
   source_heldout_validation_loss:3.14,
   ranks,...Object.fromEntries(trueFields.map(f=>[f,true]))
  }
 };
}
const asResponse=(data,status=200)=>new Response(
 typeof data==='string'?data:JSON.stringify(data),{status,headers:{
 'Content-Type':'application/json'}});
function providerMock(report=makeReport()){
 const calls=[];
 const fn=async (url,options)=>{
  calls.push({url,method:options.method,authorization:options.headers?.Authorization||null,
    data:options.body?JSON.parse(options.body):null});
  if(url.endsWith('/GetKernelSessionStatus'))
    return asResponse({status:'COMPLETE'});
  if(url.endsWith('/ListKernelSessionOutput'))
    return asResponse({files:[{
      fileName:FILE,url:'https://storage.googleapis.com/kaggle-kernel-output/'+FILE
    }]});
  if(url.startsWith('https://storage.googleapis.com/'))
    return asResponse(report);
  throw Error('unapproved remote URL');
 };
 return {fn,calls};
}
test('exact source, original GPU, gradients and CPU offload proof admitted',()=>{
 assert.equal(verifyExistingEp2SourceReport(makeReport()).physical_gpu_verified,true);
});
test('forged GPU, owner, source, optimizer, rank and heldout are denied',()=>{
 const bad=[
  r=>{r.gpu_proof_passed=false;},
  r=>{r.ep_cpu_adamw_offload=false;},
  r=>{r.source_sha='0'.repeat(40);},
  r=>{r.original_native_ep2_evidence.global_experts=31;},
  r=>{r.original_native_ep2_evidence.global_mean_full_model_gradients_passed=false;},
  r=>{r.original_native_ep2_evidence.ranks[1].device='cuda:0';},
  r=>{r.original_native_ep2_evidence.ranks[1].owned_global_expert_ids_per_layer=[1,2];},
  r=>{r.original_native_ep2_evidence.ranks[1].peak_reserved_bytes=100;},
  r=>{r.original_native_ep2_evidence.ranks[0].ep_cpu_adamw_transfer_telemetry.completed_optimizer_steps=0;},
  r=>{r.original_native_ep2_evidence.source_heldout_validation_loss=Infinity;},
  r=>{r.original_native_ep2_evidence.train_sha256=r.original_native_ep2_evidence.val_sha256;},
 ];
 for(const change of bad) {
  const x=makeReport();change(x);
  assert.throws(()=>verifyExistingEp2SourceReport(x),/ep2-kaggle-readonly:/);
 }
});
test('only exact enum is trusted, not misleading status descriptions',()=>{
 assert.equal(normalizeProviderPhase({status:'COMPLETE'}),'COMPLETE');
 assert.equal(normalizeProviderPhase({status:'KernelWorkerStatus.QUEUED'}),'QUEUED');
 for(const raw of ['INCOMPLETE','COMPLETED','complete',{},42,
                    'QUEUED;COMPLETE','ERROR COMPLETE']){
  assert.equal(normalizeProviderPhase({status:raw}),'UNKNOWN');
 }
});
test('API status QUEUED never fetches notebook output',async()=>{
 const calls=[];
 const fetchFn=async (url,opt)=>{
  calls.push({url,opt});
  return asResponse({status:'KernelWorkerStatus.QUEUED'});
 };
 const x=await inspectExistingKaggleEp2(env,{fetchFn});
 assert.equal(x.state,'QUEUED');assert.equal(calls.length,1);
 assert.equal(JSON.parse(calls[0].opt.body).kernelSlug,KERNEL);
});
test('COMPLETE provider + exact signed output + full proof is REQUIRED',async()=>{
 const {fn,calls}=providerMock();
 const x=await inspectExistingKaggleEp2(env,{fetchFn:fn});
 assert.equal(x.state,'GPU_PROOF_VERIFIED');
 assert.equal(x.proof.world_size,2);
 assert.equal(x.proof.original_mhc_kda_topk,true);
 assert.match(x.sha256,/^[a-f0-9]{64}$/);
 assert.equal(x.sha256,createHash('sha256').update(x.raw).digest('hex'));
 assert.deepEqual(calls.map(c=>c.method),['POST','POST','GET']);
 assert.ok(calls.slice(0,2).every(c=>c.authorization==='Bearer '+SECRET));
 assert.equal(calls[2].authorization,null);
 assert.equal(calls[0].data.versionLabel,'v1');
});
test('Kaggle can finish without evidence: never report GPU PASS',async()=>{
 const fetchFn=async url=>url.endsWith('GetKernelSessionStatus')
 ?asResponse({status:'COMPLETE'}):asResponse({files:[]});
 const x=await inspectExistingKaggleEp2(env,{fetchFn});
 assert.equal(x.state,'PROVIDER_COMPLETE_UNVERIFIED');
});
test('untrusted signed URL and redirected provider never receive secrets',async()=>{
 const badUrlFn=async url=>url.endsWith('GetKernelSessionStatus')
 ?asResponse({status:'COMPLETE'}):asResponse({files:[{
   fileName:FILE,url:'https://attacker.invalid/steal'
 }]});
 await assert.rejects(inspectExistingKaggleEp2(env,{fetchFn:badUrlFn}),
 /unapproved-provider-output-url/);
 const redirectFn=async()=>new Response('',{status:302,headers:{Location:'https://attacker.invalid'}});
 await assert.rejects(inspectExistingKaggleEp2(env,{fetchFn:redirectFn}),
 /http-302/);
});
test('provider report proof persisted to D1 only after one atomic claim',async()=>{
 const writes=[];
 const db={prepare(sql) {return {
  bind(...args){return {
   async first(){return {proof_id:ID,owner:'itsameeee',kernel_slug:KERNEL,
       source_sha:SHA,report_name:FILE,state:'WAITING',last_checked_ms:null};},
   async run(){writes.push({sql,args});return {success:true,meta:{changes:1}};}
  }}
 }}};
 const {fn}=providerMock();
 const x=await pollExistingKaggleEp2({...env,JOBS_DB:db},{fetchFn:fn,now:1796653000000});
 assert.equal(x.state,'GPU_PROOF_VERIFIED');
 assert.equal(x.gpu_verified,true);
 assert.equal(writes.length,2);
 assert.equal(writes[1].args[0],'GPU_PROOF_VERIFIED');
 assert.ok(writes[1].args[4]?.includes('"gpu_count":2'));
 assert.equal(JSON.stringify(writes).includes(SECRET),false);
});
test('anonymous/invalid owner has no Kaggle request',async()=>{
 await assert.rejects(inspectExistingKaggleEp2({
  KAGGLE_API_TOKEN:SECRET,KAGGLE_USERNAME:'other'
 }),/kaggle-credential-or-owner-not-configured/);
});

test('unrecognized provider storage reports ONLY URL hostname/scheme, never signed query',async()=>{
 const writes=[];
 const db={prepare(sql) {return {
  bind(...args){return {
   async first(){return {proof_id:ID,owner:'itsameeee',kernel_slug:KERNEL,
      source_sha:SHA,report_name:FILE,state:'WAITING',last_checked_ms:null};},
   async run(){writes.push({sql,args});return {success:true,meta:{changes:1}};}
  }}
 }}};
 const signed='https://secure-output.example.com/secret/report.json?X-Goog-Signature=PRIVATE_SENTINEL&Token=DO_NOT_LOG';
 const fetchFn=async url=>url.endsWith('GetKernelSessionStatus')
   ?asResponse({status:'COMPLETE'}):
    asResponse({files:[{fileName:FILE,url:signed}]});
 const r=await pollExistingKaggleEp2({...env,JOBS_DB:db},{fetchFn,now:1796653000123});
 assert.equal(r.state,'UNKNOWN');
 assert.equal(r.error_code,'unapproved-provider-output-url');
 assert.equal(r.safe_output_host,'secure-output.example.com');
 assert.equal(r.safe_output_scheme,'https');
 assert.ok(writes[1].sql.includes('last_output_host=?'));
 assert.equal(writes[1].args[2],'secure-output.example.com');
 assert.equal(writes[1].args[3],'https');
 assert.equal(JSON.stringify(writes).includes('PRIVATE_SENTINEL'),false);
 assert.equal(JSON.stringify(r).includes('DO_NOT_LOG'),false);
});

test('Kaggle-hosted HTTPS output uses exact www.kaggleusercontent.com, never bearer',async()=>{
 const calls=[];
 const fn=async(url,opt)=>{
   calls.push({url,headers:opt.headers});
   if(url.endsWith('/GetKernelSessionStatus'))return asResponse({status:'COMPLETE'});
   if(url.endsWith('/ListKernelSessionOutput'))return asResponse({files:[{
     fileName:FILE,url:'https://www.kaggleusercontent.com/kf/1234/opaque-token/path/ep2.json'
   }]});
   if(url.startsWith('https://www.kaggleusercontent.com/'))return asResponse(makeReport());
   throw Error('unexpected network URL');
 };
 const x=await inspectExistingKaggleEp2(env,{fetchFn:fn});
 assert.equal(x.state,'GPU_PROOF_VERIFIED');
 assert.equal(calls.length,3);
 assert.equal(calls[2].headers?.Authorization,undefined);
 assert.ok(calls.slice(0,2).every(c=>c.headers.Authorization==='Bearer '+SECRET));
});
