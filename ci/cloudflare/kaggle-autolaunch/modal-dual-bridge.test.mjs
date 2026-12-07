import test from 'node:test';
import assert from 'node:assert/strict';
import {
 APPROVED_DEPLOY_SHA,APPROVED_SOURCE,modalRoutes,selectModalAccount,
 verifyModalCpuJob,inspectModalRoute,submitModalCpu,refreshModalAccounts,
 reroutePendingModalCanaries,
} from './modal-dual-bridge.mjs';
import {validateComputeJob,processComputeQueue} from './compute-mcp.mjs';

const routes=modalRoutes();
const dec=Date.parse('2026-12-07T12:00:00Z');
const jan=Date.parse('2027-01-03T12:00:00Z');
const row=(alias,time,extra={})=>({
 alias,enabled:1,bridge_verified:1,priority:routes[alias].priority,
 eligible_from_cycle:routes[alias].firstCycle,
 endpoint_url:routes[alias].endpoint,approved_sha:APPROVED_DEPLOY_SHA,
 usage_cycle:new Date(time).toISOString().slice(0,7),
 usage_checked_ms:time-2000,metered_cost_cents:10,billed_cost_cents:0,
 verified_available_credit_cents:2990,...extra,
});
const project={project_id:'cortex-24b',github_repo:'the-code-learner/CORTEX',
 approved_sha:APPROVED_DEPLOY_SHA,enabled:1,allow_modal:1};
const job={
 job_id:'cortex-modal-cpu-20261207a',project_id:'cortex-24b',state:'QUEUED',
 approved_sha:APPROVED_DEPLOY_SHA,source_path:APPROVED_SOURCE,
 provider:'modal',profile:'remote',timeout_seconds:300,planned_gpu_seconds:0,
 modal_endpoint:routes['modal-secondary'].endpoint,
 modal_payload_json:'{"op":"submit_cpu_canary"}',
};
const env={COMPUTE_MODAL_ENABLED:'1',
 MODAL_PROXY_TOKEN_ID:'wk-primary-valid-for-offline-test',
 MODAL_PROXY_TOKEN_SECRET:'ws-primary-valid-for-offline-test',
 MODAL_PROXY_TOKEN_ID_2:'wk-secondary-valid-for-offline-test',
 MODAL_PROXY_TOKEN_SECRET_2:'ws-secondary-valid-for-offline-test'};
const response=data=>new Response(JSON.stringify(data),{status:200,headers:{
 'Content-Type':'application/json'}});
test('December uses secondary, January prefers independently verified primary',()=>{
 assert.equal(selectModalAccount([row('modal-primary',dec),row('modal-secondary',dec)],{now:dec}),'modal-secondary');
 assert.equal(selectModalAccount([row('modal-primary',jan),row('modal-secondary',jan)],{now:jan}),'modal-primary');
});
test('Automatically falls back when primary lacks current-cycle money',()=>{
 const rows=[row('modal-primary',jan,{metered_cost_cents:4500,billed_cost_cents:1450}),
 row('modal-secondary',jan)];
 assert.equal(selectModalAccount(rows,{now:jan}),'modal-secondary');
});
test('Missing billing data, stale evidence, billed cost and endpoint drift block selection',()=>{
 for(const bad of [
  {bridge_verified:0}, {enabled:0}, {usage_cycle:'2026-11'},
  {usage_checked_ms:dec-24*3600000},{billed_cost_cents:1},
  {metered_cost_cents:3000},{verified_available_credit_cents:null},
  {endpoint_url:'https://evil.modal.run'},
 ])assert.equal(selectModalAccount([row('modal-secondary',dec,bad)],{now:dec}),null);
});
test('Generic compute validator enforces exact source and CPU-only operation',()=>{
 assert.equal(verifyModalCpuJob(job,project),true);
 assert.equal(validateComputeJob(job,project),true);
 for(const bad of [
  {planned_gpu_seconds:1},{profile:'t4'},{source_path:'ci/other.py'},
  {approved_sha:'0'.repeat(40)},{modal_endpoint:'https://evil.modal.run'},
  {modal_payload_json:'{"op":"execute-python"}'},
 ])assert.throws(()=>validateComputeJob({...job,...bad},project));
});
test('Authenticated monthly billing proof is required for routing',async()=>{
 const calls=[];
 const fetchFn=async (url,opt)=>{
  calls.push({url,operation:JSON.parse(opt.body).op,key:opt.headers['Modal-Key']});
  assert.equal(url,routes['modal-secondary'].endpoint);
  if(JSON.parse(opt.body).op==='ping')
   return response({ok:true,state:'READY',gpu_enabled:false,
     min_containers:0,deployment_sha:APPROVED_DEPLOY_SHA});
  return response({ok:true,state:'BILLING',cycle:'2026-12',
   deployment_sha:APPROVED_DEPLOY_SHA, gpu_enabled:false,
   metered_cents:25,billed_cents:0});
 };
 const proof=await inspectModalRoute('modal-secondary',env,{fetchFn,now:dec});
 assert.equal(proof.safe,true);
 assert.deepEqual(calls.map(x=>x.operation),['ping','billing']);
 assert.ok(calls.every(x=>x.key===env.MODAL_PROXY_TOKEN_ID_2));
});
test('Billing from different month cannot activate a workspace',async()=>{
 const f=async (url,opt)=>JSON.parse(opt.body).op==='ping'
   ? response({ok:true,state:'READY',gpu_enabled:false,min_containers:0,
     deployment_sha:APPROVED_DEPLOY_SHA})
   : response({ok:true,state:'BILLING',cycle:'2027-01',gpu_enabled:false,
     deployment_sha:APPROVED_DEPLOY_SHA,metered_cents:0,billed_cents:0});
 await assert.rejects(inspectModalRoute('modal-secondary',env,{fetchFn:f,now:dec}),
   /billing-proof-failed/);
});
test('Job receipt binds provider call ID to the selected workspace',async()=>{
 const resp=await submitModalCpu(job,project,env,async(url,opt)=>{
   assert.equal(url,routes['modal-secondary'].endpoint);
   const p=JSON.parse(opt.body);
   assert.deepEqual(p,{op:'submit_cpu_canary',job_id:job.job_id,
     approved_sha:APPROVED_DEPLOY_SHA});
   return response({ok:true,state:'SUBMITTED',job_id:job.job_id,
     deployment_sha:APPROVED_DEPLOY_SHA,call_id:'fc-example123456'});
 });
 assert.equal(resp.url,'modal:call:modal-secondary:fc-example123456');
});
test('Preflight only checks the workspace eligible for current UTC month',async()=>{
 const queried=[],writes=[];
 const mockDb={prepare(sql) {return {
  async all(){return {success:true,results:[row('modal-primary',dec),
     row('modal-secondary',dec)]};},
  bind(...args){return {async run(){writes.push({sql,args});return {
    success:true,meta:{changes:1}};}};}
 };}};
 const res=await refreshModalAccounts({...env,JOBS_DB:mockDb},{
  now:dec,fetchFn:async(url,opt)=>{
    queried.push(url);
    const p=JSON.parse(opt.body);
    return response(p.op==='ping'
     ? {ok:true,state:'READY',gpu_enabled:false,min_containers:0,
         deployment_sha:APPROVED_DEPLOY_SHA}
     : {ok:true,state:'BILLING',cycle:'2026-12',gpu_enabled:false,
         deployment_sha:APPROVED_DEPLOY_SHA,metered_cents:50,billed_cents:0});
  }});
 assert.equal(res.results[0].state,'ELIGIBLE_CPU');
 assert.ok(queried.every(url=>url===routes['modal-secondary'].endpoint));
 assert.ok(writes.some(x=>x.sql.includes('enabled=?')));
});


test('Actual compute queue submits only pinned packaged Modal CPU source; never fetches private Python again',async()=>{
 const networkCalls=[],storageCalls=[];
 const dataRow={...job,github_repo:project.github_repo,
   project_sha:project.approved_sha,enabled:1,allow_modal:1,max_kaggle_gpu_seconds:900,
   allow_internet:0,not_before_ms:dec-1};
 const db={prepare(sql) {return {
   bind(...args){return {
     async all(){
       storageCalls.push({method:'all',sql,args});
       if(sql.includes('SELECT j.*'))return {success:true,results:[dataRow]};
       if(sql.includes('UPDATE compute_jobs')&&sql.includes('RETURNING'))
         return {success:true,results:[{job_id:job.job_id}]};
       throw Error('mock-unapproved-query');
     },
     async run(){
       storageCalls.push({method:'run',sql,args});
       return {success:true,meta:{changes:1}};
     }
   };},
   async all(){
     storageCalls.push({method:'all',sql});
     if(sql.includes('FROM compute_modal_workspaces'))return {success:true,results:[]};
     if(sql.includes('SELECT * FROM compute_modal_workspaces'))return {success:true,results:[]};
     throw Error('mock-unapproved-unbound-query');
   },
   async first(){return null;},
 };}};
 const fetchFn=async(url,opt)=>{
   const payload=JSON.parse(opt.body);
   networkCalls.push({url,operation:payload.op});
   assert.equal(url,routes['modal-secondary'].endpoint);
   assert.equal(payload.op,'submit_cpu_canary');
   return response({ok:true,state:'SUBMITTED',job_id:job.job_id,
     deployment_sha:APPROVED_DEPLOY_SHA,call_id:'fc-mocked123456'});
 };
 const result=await processComputeQueue({...env,JOBS_DB:db},{now:dec,fetchFn,maxJobs:2});
 assert.equal(result.state,'PROCESSED');
 assert.deepEqual(result.results,[{id:job.job_id,state:'SUBMITTED',provider:'modal'}]);
 assert.deepEqual(networkCalls.map(x=>x.operation),['submit_cpu_canary']);
 assert.equal(storageCalls.filter(x=>x.sql.includes('RETURNING')).length,1);
 assert.ok(storageCalls.some(x=>x.sql.includes('state=?')));
});
