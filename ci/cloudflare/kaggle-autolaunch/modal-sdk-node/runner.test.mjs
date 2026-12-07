import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {createModalSdkRunner,credentialNames,sanitizeModalJob} from './runner.mjs';
import {trustedBearer,createBridgeServer} from './server.mjs';

const SRC = "from __future__ import annotations\nprint('private canary')\n";
const DIGEST = createHash('sha256').update(SRC).digest('hex');
const SHA='6ea677794aeaeac01531e786020561b98b86426b';
const ENV={
  MODAL_TOKEN_ID:'ak-placeholder-primary', MODAL_TOKEN_SECRET:'as-placeholder-primary',
  MODAL_TOKEN_ID_2:'ak-placeholder-secondary',MODAL_TOKEN_SECRET_2:'as-placeholder-secondary',
  MODAL_SDK_BRIDGE_AUTH:'test-internal-bearer-that-is-at-least-32-chars-long',
};
const job={
  jobId:'cortex-cpu-test-20261207',projectId:'cortex-24b',repo:'the-code-learner/CORTEX',
  commitSha:SHA,sourcePath:'ci/kaggle/private_source_probe.py',source:SRC,
  sourceSha256:DIGEST,workspace:'modal-secondary',profile:'cpu',timeoutSeconds:300,
};
function mock(){
 const calls=[];
 const sb={
   sandboxId:'sb-synthetic123456',
   filesystem:{
     async writeText(source,path){calls.push(['write',source,path]);},
     async readText(path){calls.push(['read',path]);return '0';}
   },
   async exec(command,opts){calls.push(['exec',command,opts]);return {};},
   async poll(){calls.push(['poll']);return null;},
   async terminate(){calls.push(['terminate']);},
   detach(){calls.push(['detach']);},
 };
 const clients=[];
 class FakeClient{
   constructor(options){calls.push(['client',options]);clients.push(this);}
   apps={fromName:async(...a)=>{calls.push(['app',...a]);return {};}};
   images={fromRegistry:(s)=>{calls.push(['image',s]);return {};}};
   sandboxes={
     fromName:async(...a)=>{calls.push(['fromName',...a]);throw Object.assign(new Error('not found'),{name:'NotFoundError'});},
     create:async(a,b,opts)=>{calls.push(['create',opts]);return sb;},
     fromId:async(id)=>{calls.push(['fromId',id]);return sb;},
   };
   close(){calls.push(['close']);}
 }
 return {FakeClient,calls,sb,clients};
}
test('checks approved SHA, identity, Python and digest',()=>{
 assert.equal(sanitizeModalJob(job).sourceSha256,DIGEST);
 for(const patch of [
  {repo:'external/repository'}, {commitSha:'main'}, {source:'print("changed")'},
  {sourcePath:'../secrets.py'}, {source:'A'.repeat(131073)},
  {workspace:'unknown'}, {profile:'cuda'}, {timeoutSeconds:3601}
 ]) assert.throws(()=>sanitizeModalJob({...job,...patch}),/modal-sdk-denied/);
});
test('CPU runner selects _2 credentials, uploads private source, enables blocked network',async()=>{
 const {FakeClient,calls}=mock();
 const runner=createModalSdkRunner({ModalClient:FakeClient,env:ENV});
 const result=await runner.submit(job);
 assert.equal(result.state,'SUBMITTED');
 assert.equal(result.sandboxId,'sb-synthetic123456');
 const opts=calls.find(x=>x[0]==='client')[1];
 assert.equal(opts.tokenId,ENV.MODAL_TOKEN_ID_2);
 assert.equal(opts.tokenSecret,ENV.MODAL_TOKEN_SECRET_2);
 const create=calls.find(x=>x[0]==='create')[1];
 assert.equal(create.blockNetwork,true);
 assert.equal(create.gpu,undefined);
 assert.equal(create.timeoutMs,300000);
 assert.ok(calls.some(x=>x[0]==='write'&&x[1]===SRC));
 assert.ok(calls.some(x=>x[0]==='exec'&&x[1][0]==='sh'));
 assert.ok(calls.some(x=>x[0]==='detach'));
 assert.ok(calls.some(x=>x[0]==='close'));
});
test('primary workspace uses original token pair',async()=>{
 const {FakeClient,calls}=mock();
 const runner=createModalSdkRunner({ModalClient:FakeClient,env:ENV});
 await runner.submit({...job,workspace:'modal-primary'});
 assert.equal(calls.find(x=>x[0]==='client')[1].tokenId,ENV.MODAL_TOKEN_ID);
});
test('GPU refuses to allocate if workspace quota has not been verified',async()=>{
 const {FakeClient,calls}=mock();
 const runner=createModalSdkRunner({ModalClient:FakeClient,env:ENV});
 await assert.rejects(runner.submit({...job,profile:'t4',
   maxCostCents:100,estimatedCostCents:50}),/gpu-budget-unverified/);
 assert.equal(calls.length,0);
});
test('credential pairs cannot be mixed',async()=>{
 const {FakeClient,calls}=mock();
 const runner=createModalSdkRunner({ModalClient:FakeClient,env:{...ENV,MODAL_TOKEN_SECRET_2:''}});
 await assert.rejects(runner.submit(job),/credentials-unavailable/);
 assert.equal(calls.length,0);
});
test('poll reads exit marker and terminates sandbox',async()=>{
 const {FakeClient,calls}=mock();
 const runner=createModalSdkRunner({ModalClient:FakeClient,env:ENV});
 const receipt=await runner.status({workspace:'modal-secondary',sandboxId:'sb-synthetic123456'});
 assert.equal(receipt.state,'COMPLETE');
 assert.equal(receipt.exitCode,0);
 assert.equal(receipt.terminated,true);
 assert.ok(calls.some(x=>x[0]==='terminate'));
});
test('Bearer auth must be full-length and constant-time',()=>{
 const secret=ENV.MODAL_SDK_BRIDGE_AUTH;
 assert.equal(trustedBearer('Bearer '+secret,secret),true);
 assert.equal(trustedBearer('Bearer '+secret.slice(1),secret),false);
 assert.equal(trustedBearer('Bearer ',secret),false);
 assert.equal(trustedBearer('Bearer abc','abc'),false);
});
test('private bridge denies unauthenticated POST and never initializes SDK',async()=>{
 let initialized=0;
 const server=createBridgeServer({env:ENV,
   ModalClientFactory:async()=>{initialized++;throw Error('must not import');}});
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 try{
   const url='http://127.0.0.1:'+server.address().port;
   const bad=await fetch(url+'/v1/submit',{method:'POST',
     body:JSON.stringify(job),headers:{'Content-Type':'application/json'}});
   assert.equal(bad.status,401);
   assert.equal(initialized,0);
   const health=await fetch(url+'/health');
   assert.equal(health.status,200);
   assert.equal((await health.json()).gpuEnabled,false);
 }finally{await new Promise(resolve=>server.close(resolve));}
});
test('private bridge authenticated request returns sanitized SDK receipt',async()=>{
 const server=createBridgeServer({env:ENV,
   ModalClientFactory:async()=>class Fake{},
   createRunner:({env})=>({submit:async p=>{
     assert.equal(p.source,SRC);
     assert.equal(env.MODAL_TOKEN_ID_2,ENV.MODAL_TOKEN_ID_2);
     return {state:'SUBMITTED',jobId:p.jobId,workspace:p.workspace,sandboxId:'sb-example'};
   }})});
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 try{
   const url='http://127.0.0.1:'+server.address().port;
   const r=await fetch(url+'/v1/submit',{method:'POST',headers:{
     'Content-Type':'application/json','Authorization':'Bearer '+ENV.MODAL_SDK_BRIDGE_AUTH},
      body:JSON.stringify(job)});
   assert.equal(r.status,202);
   const receipt=await r.json();
   assert.equal(receipt.state,'SUBMITTED');
   assert.equal(JSON.stringify(receipt).includes(SRC),false);
   assert.equal(JSON.stringify(receipt).includes(ENV.MODAL_TOKEN_SECRET_2),false);
 }finally{await new Promise(resolve=>server.close(resolve));}
});
test('recognized SDK workspace bindings',()=>{
 assert.deepEqual(credentialNames('modal-secondary'),['MODAL_TOKEN_ID_2','MODAL_TOKEN_SECRET_2']);
 assert.deepEqual(credentialNames('modal-primary'),['MODAL_TOKEN_ID','MODAL_TOKEN_SECRET']);
 assert.throws(()=>credentialNames('modal-third'));
});
