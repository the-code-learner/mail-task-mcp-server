import test from 'node:test';
import assert from 'node:assert/strict';
import {
 WORKBENCH_SCHEMA,WORKBENCH_ROUTES,WORKBENCH_PRICES,
 canonicalJson,sha256Text,validateWorkbenchSpec,workbenchReserveCents,
 chooseWorkbenchAccount,inspectWorkbenchApp,processWorkbenchQueue,
 pollWorkbenchJobs,verifyWorkbenchResult,
} from './modal-workbench-compute.mjs';

const SHA='a'.repeat(40);
const now=Date.parse('2026-12-07T16:00:00Z');
const route=WORKBENCH_ROUTES['modal-secondary'];
const env={
 COMPUTE_MODAL_WORKBENCH_ENABLED:'1',
 MODAL_PROXY_TOKEN_ID_2:'wk-testonlysafesynthetic12345',
 MODAL_PROXY_TOKEN_SECRET_2:'ws-testonlysafesynthetic12345',
};
function spec(patch={}){
 return {
  job_id:'cortex-run-offline-unit',source_sha:SHA,
  entrypoint:'ci/modal/workbench_smoke.py',mode:'python',
  argv:['--steps','2'],env:{CORTEX_EXPERIMENT:'offline'},
  gpu:null,gpu_count:0,cpu_millicores:1000,memory_mb:2048,
  timeout_seconds:3600,dataset_subdir:'',...patch,
 };
}
function account(time=now,patch={}){
 return {
  alias:'modal-secondary',app_url:route.endpoint,
  approved_sha:SHA,eligible_from_cycle:route.cycle,
  app_enabled:1,app_verified:1,last_probe_ms:time-2000,
  workspace_enabled:1,workspace_verified:1,
  usage_cycle:new Date(time).toISOString().slice(0,7),
  usage_checked_ms:time-2000,metered_cost_cents:1,
  billed_cost_cents:0,verified_available_credit_cents:2999,
  cycle_budget_cents:2300,max_parallel_jobs:1,...patch,
 };
}
const response=data=>new Response(JSON.stringify(data),{status:200,headers:{
 'Content-Type':'application/json'}});
function appPing(){
 return {ok:true,state:'READY',app:route.app,deployment_sha:SHA,
  schema:WORKBENCH_SCHEMA,source_pinned:true,supports_cpu:true,
  supports_gpu:true,modes:['python','pytest','torchrun'],
  gpu_families:Object.keys(WORKBENCH_PRICES).sort(),max_seconds:86400,
  volume_artifacts:route.app+'-artifacts',
  volume_datasets:route.app+'-datasets'};
}
async function resultFor(s=spec(),changes={}){
 const hash=await sha256Text(canonicalJson(s));
 const physical=s.gpu_count>0
   ?{available:true,device_count:s.gpu_count,
     device_names:Array(s.gpu_count).fill('Tesla T4'),
     tensor_roundtrip:true,torch_version:'2.9.1'}
   :{available:false,device_count:0,device_names:[],tensor_roundtrip:false};
 const result={
  schema:WORKBENCH_SCHEMA,ok:true,state:'COMPLETE',
  source:'the-code-learner/CORTEX (private)',
  deployment_sha:s.source_sha,job_id:s.job_id,
  spec_sha256:hash,entrypoint:s.entrypoint,mode:s.mode,
  gpu_type:s.gpu,gpu_count:s.gpu_count,cuda:physical,
  return_code:0,timed_out:false,log_sha256:'1'.repeat(64),
  log_bytes:500,log_truncated:false,
  output_volume_path:'jobs/'+s.job_id+'/',
  artifacts:[{path:'checkpoints/tiny-adamw-state.pt',
              size:15112,sha256:'2'.repeat(64)}],
 };
 Object.assign(result,changes);
 const fields=[WORKBENCH_SCHEMA,s.source_sha,s.job_id,hash,
  result.ok?'1':'0',String(result.return_code),result.log_sha256||'',
  String(s.gpu_count),...result.cuda.device_names];
 result.proof_sha256=await sha256Text(fields.join('\n'));
 return result;
}
function dbMock({claim=true,queueSpec=spec(),existingReceipt=false,
                  invalidBudget=false}={}){
 const trace=[],stored=[];
 const q={job_id:queueSpec.job_id,project_id:'cortex-24b',
  source_sha:queueSpec.source_sha,spec_json:JSON.stringify(queueSpec),
  state:'QUEUED'};
 const database={
  trace,stored,
  prepare(sql){
   return {
    bind(...args){return{
      async all(){
       trace.push({op:'all-bound',sql,args});
       if(sql.includes('SELECT job_id,project_id,source_sha,spec_json,state'))
        return {success:true,results:[q]};
       if(sql.includes('RETURNING job_id'))
        return {success:true,results:claim?[{job_id:q.job_id}]:[]};
       throw Error('unapproved-bound-read');
      },
      async first(){
       trace.push({op:'first-bound',sql,args});
       if(sql.includes('AS reserved'))return {reserved:0};
       throw Error('unapproved-bound-first');
      },
      async run(){stored.push({sql,args});return {success:true,meta:{changes:1}};}
    };},
    async all(){
     trace.push({op:'all-unbound',sql});
     if(sql.includes('FROM compute_modal_workbench_apps w'))
      return {success:true,results:[account(now,invalidBudget?{billed_cost_cents:2}:{})]};
     if(sql.includes("state IN ('SUBMITTED','RUNNING')"))
      return {success:true,results:[{...q,receipt_url:
        'modal:workbench:modal-secondary:fc-mocked12345',
        workspace_alias:'modal-secondary',attempt_ms:now-6000}]};
     throw Error('unapproved-unbound-read');
    }
   };
  }
 };
 return database;
}
test('long tasks are admitted solely when budget covers them',()=>{
 const s=spec();
 assert.equal(validateWorkbenchSpec(s,SHA),s);
 assert.ok(workbenchReserveCents(s)>0);
 assert.ok(workbenchReserveCents(s)<2300);
 const huge=spec({gpu:'H200',gpu_count:8,mode:'torchrun',
   timeout_seconds:3600});
 assert.throws(()=>workbenchReserveCents(huge),/job-exceeds-account-budget/);
});
test('source pin, arbitrary Python paths, and forbidden secrets fail closed',()=>{
 for(const bad of [
  {source_sha:'0'.repeat(40)},{entrypoint:'../../evil.py'},
  {entrypoint:'/tmp/evil.py'},{entrypoint:'research_results/p.py'},
  {entrypoint:'training/../../../x.py'},{env:{CORTEX_API_KEY:'fake'}},
  {env:{MODAL_TOKEN_ID:'fake'}},{gpu:'B999',gpu_count:1},
  {gpu:'T4',gpu_count:3},{cpu_millicores:0},{memory_mb:1},
  {timeout_seconds:86401},{argv:['bad\0arg']},
  {script_body:'print(123)'},
 ])assert.throws(()=>validateWorkbenchSpec(spec(bad),SHA),/workbench-denied:/);
});
test('stable JSON hash independent of property insertion order',async()=>{
 const x=spec(),y=Object.fromEntries(Object.entries(x).reverse());
 assert.equal(canonicalJson(x),canonicalJson(y));
 assert.equal(await sha256Text(canonicalJson(x)),await sha256Text(canonicalJson(y)));
});
test('separate account cycle, billed cost and stale proof forbid admission',()=>{
 const s=spec(),cost=workbenchReserveCents(s);
 assert.equal(chooseWorkbenchAccount([account()],{now,reserve:cost,sourceSha:SHA,existing:{
   'modal-secondary':0}}).alias,'modal-secondary');
 for(const bad of [
  {app_enabled:0},{app_verified:0},{workspace_enabled:0},
  {workspace_verified:0},{billed_cost_cents:2},
  {usage_checked_ms:now-86400000},{last_probe_ms:now-86400000},
  {verified_available_credit_cents:0},
  {approved_sha:'0'.repeat(40)},
  {app_url:'https://example.com'},
  {metered_cost_cents:2300},
 ])assert.equal(chooseWorkbenchAccount([account(now,bad)],
  {now,reserve:cost,sourceSha:SHA}),null);
});
test('workbench Modal CPU ping validates actual SHA/Volume and protected app',async()=>{
 const events=[];
 const fetchFn=async(url,opt)=>{
  events.push({url,headers:opt.headers,op:JSON.parse(opt.body).op});
  return response(appPing());
 };
 const r=await inspectWorkbenchApp(env,'modal-secondary',SHA,{fetchFn});
 assert.equal(r.source_sha,SHA);
 assert.equal(events.length,1);
 assert.equal(events[0].op,'ping_workbench');
 assert.equal(events[0].url,route.endpoint);
 assert.equal(events[0].headers['Modal-Key'],env.MODAL_PROXY_TOKEN_ID_2);
});
test('worker never contacts Modal until D1 global budget claim succeeds',async()=>{
 const db=dbMock({claim:false});
 const result=await processWorkbenchQueue({...env,JOBS_DB:db},{now,
  fetchFn:async()=>{throw Error('MUST_NOT_RUN_MODAL');}});
 assert.equal(result.results[0].state,'CLAIM_REFUSED');
 assert.equal(db.stored.length,0);
});
test('disabled backend cannot even read D1 queue',async()=>{
 const db=dbMock();
 const x=await processWorkbenchQueue({...env,JOBS_DB:db,
  COMPUTE_MODAL_WORKBENCH_ENABLED:'0'},{now,
  fetchFn:async()=>{throw Error('unexpected');}});
 assert.equal(x.state,'DISABLED');
 assert.equal(db.trace.length,0);
});
test('verified quote precedes exactly one approved source-locked provider spawn',async()=>{
 const db=dbMock(),events=[],s=spec();
 const hash=await sha256Text(canonicalJson(s));
 const cents=workbenchReserveCents(s);
 const fetchFn=async (url,opt)=>{
  const body=JSON.parse(opt.body);
  events.push(body.op);
  if(body.op==='quote_workbench')return response({
    ok:true,state:'QUOTED',deployment_sha:SHA,
    job_id:s.job_id,spec_sha256:hash,
    estimated_max_cents:cents-1});
  if(body.op==='submit_workbench')return response({
    ok:true,state:'SUBMITTED',deployment_sha:SHA,
    job_id:s.job_id,spec_sha256:hash,reserved_cents:cents,
    call_id:'fc-mocked12345'});
  throw Error('unauthorized operation');
 };
 const x=await processWorkbenchQueue({...env,JOBS_DB:db},{now,fetchFn});
 assert.equal(x.results[0].state,'SUBMITTED');
 assert.deepEqual(events,['quote_workbench','submit_workbench']);
 assert.ok(db.trace.some(z=>z.sql?.includes('RETURNING job_id')));
 assert.equal(db.stored[0].args[0],
  'modal:workbench:modal-secondary:fc-mocked12345');
});
test('unverified quote never spawns GPU, blocked before provider submit',async()=>{
 const db=dbMock(),events=[];
 const x=await processWorkbenchQueue({...env,JOBS_DB:db},{now,
  fetchFn:async (url,opt)=>{
    events.push(JSON.parse(opt.body).op);
    return response({ok:true,state:'QUOTED',deployment_sha:SHA,
      job_id:spec().job_id,spec_sha256:'0'.repeat(64),
      estimated_max_cents:1});
  }});
 assert.equal(x.results[0].state,'BLOCKED');
 assert.deepEqual(events,['quote_workbench']);
 assert.equal(db.stored[0].args[0],spec().job_id);
});
test('network loss after submit retains UNCERTAIN without retry',async()=>{
 const db=dbMock(),events=[],s=spec(),hash=await sha256Text(canonicalJson(s));
 const x=await processWorkbenchQueue({...env,JOBS_DB:db},{now,
  fetchFn:async(url,opt)=>{
   const body=JSON.parse(opt.body);events.push(body.op);
   if(events.length===1)return response({ok:true,state:'QUOTED',
     deployment_sha:SHA,job_id:s.job_id,spec_sha256:hash,
     estimated_max_cents:1});
   throw Error('provider connection lost after potential launch');
  }});
 assert.equal(x.results[0].state,'UNCERTAIN');
 assert.deepEqual(events,['quote_workbench','submit_workbench']);
 assert.ok(db.stored[0].sql.includes("state='UNCERTAIN'"));
});
test('true completed CPU result has independent job SHA256 and artifacts',async()=>{
 const s=spec(),report=await resultFor(s);
 assert.equal(await verifyWorkbenchResult(report,s),true);
 assert.equal(report.output_volume_path,'jobs/'+s.job_id+'/');
});
test('forged GPU result and tampered digest cannot claim COMPLETE',async()=>{
 const s=spec({gpu:'T4',gpu_count:2,mode:'torchrun'});
 const good=await resultFor(s);
 assert.equal(await verifyWorkbenchResult(good,s),true);
 const wrong={...good,cuda:{...good.cuda,device_names:['fake NVIDIA','fake NVIDIA']}};
 await assert.rejects(verifyWorkbenchResult(wrong,s),/workbench-denied:/);
 await assert.rejects(verifyWorkbenchResult({...good,proof_sha256:'0'.repeat(64)},s),
  /workbench-denied:/);
 await assert.rejects(verifyWorkbenchResult({...good,output_volume_path:'/etc'},s),
  /workbench-denied:/);
});
test('receipt polling persists original verified job once, no new provider call',async()=>{
 const s=spec(),db=dbMock(),result=await resultFor(s),events=[];
 const responseFn=async (url,opt)=>{
  events.push(JSON.parse(opt.body).op);
  return response({ok:true,state:'COMPLETE',call_id:'fc-mocked12345',result});
 };
 const x=await pollWorkbenchJobs({...env,JOBS_DB:db},{now,fetchFn:responseFn});
 assert.equal(x.results[0].state,'COMPLETE');
 assert.match(x.results[0].sha256,/^[a-f0-9]{64}$/);
 assert.deepEqual(events,['status_workbench']);
 assert.equal(db.stored[0].args[0],'COMPLETE');
});
