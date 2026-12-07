import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {validateModalCpuCanaryJob,proxyHeaders,pingModalSecondary,probeModalSecondary,
  submitModalSecondaryCanary,pollModalSecondaryCanaries,
  MODAL_SECONDARY_URL,MODAL_SECONDARY_DEPLOY_SHA,MODAL_CPU_SOURCE_PATH,
  MODAL_CPU_PROOF_SCHEMA} from './modal-secondary-bridge.mjs';
import {validateComputeJob} from './compute-mcp.mjs';

const env={
  MODAL_PROXY_TOKEN_ID_2:'wk-test-read-only-credential-do-not-publish',
  MODAL_PROXY_TOKEN_SECRET_2:'ws-test-secret-placeholder-do-not-publish',
  COMPUTE_MODAL_ENABLED:'1',
};
const project={project_id:'cortex-24b',github_repo:'the-code-learner/CORTEX',
 approved_sha:MODAL_SECONDARY_DEPLOY_SHA,enabled:1,allow_modal:1};
const job={
 job_id:'cortex-modal-cpu-20261207a',project_id:project.project_id,
 approved_sha:MODAL_SECONDARY_DEPLOY_SHA,source_path:MODAL_CPU_SOURCE_PATH,
 provider:'modal',profile:'remote',state:'QUEUED',timeout_seconds:300,
 planned_gpu_seconds:0,modal_endpoint:MODAL_SECONDARY_URL,
 modal_payload_json:'{"op":"submit_cpu_canary"}',
};
const callId='fc-modal-synthetic-1234567';
const reply=data=>new Response(JSON.stringify(data),{status:200,headers:{
 'Content-Type':'application/json',
}});
function approvedProof() {
 const message=MODAL_CPU_PROOF_SCHEMA+'\n'+MODAL_SECONDARY_DEPLOY_SHA+'\n'+job.job_id;
 return {
  schema:MODAL_CPU_PROOF_SCHEMA,state:'COMPLETE',
  job_id:job.job_id,deployment_sha:MODAL_SECONDARY_DEPLOY_SHA,
  source:'the-code-learner/CORTEX (private)',gpu_used:false,dataset_used:false,
  model_weights_loaded:false,proof_sha256:createHash('sha256').update(message).digest('hex'),
 };
}

test('Exact pinned project, source, CPU only, operation and endpoint',()=>{
 assert.equal(validateModalCpuCanaryJob(job,project),true);
 assert.equal(validateComputeJob(job,project),true);
 for(const changed of [
   {source_path:'ci/modal/other.py'}, {profile:'t4'},
   {planned_gpu_seconds:300},{modal_payload_json:'{"op":"run_python"}'},
   {modal_payload_json:'{"op":"submit_cpu_canary","gpu":"T4"}'},
   {modal_endpoint:'https://evil.modal.run'},
   {approved_sha:'b'.repeat(40)},
   {timeout_seconds:3600},
 ])assert.throws(()=>validateModalCpuCanaryJob({...job,...changed},project),
   /modal-secondary-denied/);
 for(const changed of [
  {github_repo:'attacker/repo'}, {approved_sha:'b'.repeat(40)},
  {allow_modal:0},
 ])assert.throws(()=>validateModalCpuCanaryJob(job,{...project,...changed}),
   /modal-secondary-denied/);
});

test('Correct secondary proxy names and strict prefixes',()=>{
 const headers=proxyHeaders(env);
 assert.equal(headers['Modal-Key'],env.MODAL_PROXY_TOKEN_ID_2);
 assert.equal(headers['Modal-Secret'],env.MODAL_PROXY_TOKEN_SECRET_2);
 assert.throws(()=>proxyHeaders({...env,MODAL_PROXY_TOKEN_ID_2:'ak-sdk-id'}),
   /proxy-credentials-unavailable-or-invalid/);
 assert.throws(()=>proxyHeaders({...env,MODAL_PROXY_TOKEN_SECRET_2:'as-sdk-secret'}),
   /proxy-credentials-unavailable-or-invalid/);
});

test('Authenticated ping verifies CPU-only deployment SHA',async()=>{
 let num=0;
 const mock=async (url,options)=>{
  num++;
  assert.equal(url,MODAL_SECONDARY_URL);
  assert.equal(options.method,'POST');
  assert.equal(options.headers['Modal-Key'],env.MODAL_PROXY_TOKEN_ID_2);
  assert.equal(JSON.parse(options.body).op,'ping');
  return reply({ok:true,state:'READY',deployment_sha:MODAL_SECONDARY_DEPLOY_SHA,
     gpu_enabled:false,min_containers:0});
 };
 assert.equal((await pingModalSecondary(env,mock)).state,'VERIFIED');
 assert.equal(num,1);
});

test('Ping refuses wrong SHA and GPU-enabled endpoint',async()=>{
 for(const bad of [
  {deployment_sha:'a'.repeat(40)},
  {gpu_enabled:true}
 ])await assert.rejects(pingModalSecondary(env,async()=>reply({
   ok:true,state:'READY',deployment_sha:MODAL_SECONDARY_DEPLOY_SHA,
   gpu_enabled:false,min_containers:0,...bad
 })),/modal-ping-proof-mismatch/);
});

test('Submit CPU canary: no source or API secrets in HTTP body',async()=>{
 const fetchFn=async (url,options)=>{
  assert.equal(url,MODAL_SECONDARY_URL);
  const payload=JSON.parse(options.body);
  assert.deepEqual(payload,{op:'submit_cpu_canary',job_id:job.job_id,
   approved_sha:MODAL_SECONDARY_DEPLOY_SHA});
  assert.equal(options.body.includes('MODAL_TOKEN'),false);
  assert.equal(options.body.includes('source'),false);
  assert.equal(options.body.includes('secret'),false);
  return reply({ok:true,state:'SUBMITTED',job_id:job.job_id,
    call_id:callId,deployment_sha:MODAL_SECONDARY_DEPLOY_SHA});
 };
 assert.deepEqual(await submitModalSecondaryCanary(job,project,env,fetchFn),{
  versionNumber:1,url:'modal:call:'+callId,
 });
});

test('Redirected response refused to protect Modal proxy credentials',async()=>{
 await assert.rejects(pingModalSecondary(env,async()=>new Response('',{
  status:302,headers:{Location:'https://example.com/capture'}
 })),/modal-http-302/);
});

test('Bad receipt cannot masquerade as success',async()=>{
 await assert.rejects(submitModalSecondaryCanary(job,project,env,async()=>reply({
  ok:true,state:'SUBMITTED',job_id:job.job_id,call_id:'abc',
  deployment_sha:MODAL_SECONDARY_DEPLOY_SHA
 })),/invalid-modal-receipt/);
});

function mockStatusDb(proof) {
 const updates=[];
 const entry={...job,receipt_url:'modal:call:'+callId};
 const db={prepare(sql) {
   return {
     async all(){return {success:true,results:[entry]};},
     bind(...args){
       return {async run(){updates.push({sql,args});return {
         success:true,meta:{changes:1},
       }}};
     },
   };
 }};
 const fetchFn=async (url,options)=>{
   assert.equal(url,MODAL_SECONDARY_URL);
   assert.deepEqual(JSON.parse(options.body),{op:'status',call_id:callId});
   return reply({ok:true,state:'COMPLETE',call_id:callId,result:proof});
 };
 return {db,updates,fetchFn};
}

test('Status poll marks COMPLETE only after sha256 private source attestation',async()=>{
 const {db,updates,fetchFn}=mockStatusDb(approvedProof());
 const result=await pollModalSecondaryCanaries({...env,JOBS_DB:db},{fetchFn});
 assert.equal(result.results[0].state,'COMPLETE');
 assert.equal(updates[0].args[0],'COMPLETE');
 assert.equal(updates[0].args[2],null);
});

test('Status poll marks FAILED when canary evidence is tampered',async()=>{
 const proof={...approvedProof(),proof_sha256:'0'.repeat(64)};
 const {db,updates,fetchFn}=mockStatusDb(proof);
 const result=await pollModalSecondaryCanaries({...env,JOBS_DB:db},{fetchFn});
 assert.equal(result.results[0].state,'FAILED');
 assert.equal(updates[0].args[2],'modal-cpu-proof-hash-mismatch');
});

test('Modal compute globally disabled means no remote status request',async()=>{
 let called=0;
 const r=await pollModalSecondaryCanaries({COMPUTE_MODAL_ENABLED:'0'},{fetchFn:async()=>{called++}});
 assert.equal(r.state,'MODAL_DISABLED');
 assert.equal(called,0);
});


test('Probe makes one D1 claim, records VERIFIED and does not enable workspace',async()=>{
 const actions=[];
 const db={prepare:sql=>({
   async first(){return {alias:'modal-secondary',enabled:0,bridge_verified:0,last_verified_ms:null};},
   bind(...args){return {async run(){actions.push({sql,args});return {success:true,meta:{changes:1}};}};}
 })};
 let count=0;
 const r=await probeModalSecondary({...env,JOBS_DB:db},{now:1796647000000,
   fetchFn:async()=>{count++;return reply({ok:true,state:'READY',
     deployment_sha:MODAL_SECONDARY_DEPLOY_SHA,gpu_enabled:false,min_containers:0});}});
 assert.equal(r.state,'VERIFIED');
 assert.equal(count,1);
 assert.equal(actions.length,2);
 assert.ok(actions[1].sql.includes('bridge_verified=1'));
 assert.ok(actions.every(x=>!x.sql.includes('enabled=1')));
});

test('Probe persists only a fixed HTTP status error, without secrets',async()=>{
 const actions=[];
 const db={prepare:sql=>({
   async first(){return {alias:'modal-secondary',enabled:0,bridge_verified:0,last_verified_ms:null};},
   bind(...args){return {async run(){actions.push({sql,args});return {success:true,meta:{changes:1}};}};}
 })};
 const r=await probeModalSecondary({...env,JOBS_DB:db},{now:1796647000000,
   fetchFn:async()=>new Response('Access denied',{status:401})});
 assert.equal(r.state,'NOT_VERIFIED');
 assert.equal(r.reason,'modal-http-401');
 assert.ok(actions[1].sql.includes('last_probe_error'));
 assert.deepEqual(actions[1].args,['modal-http-401']);
 assert.equal(JSON.stringify(actions).includes(env.MODAL_PROXY_TOKEN_SECRET_2),false);
});
