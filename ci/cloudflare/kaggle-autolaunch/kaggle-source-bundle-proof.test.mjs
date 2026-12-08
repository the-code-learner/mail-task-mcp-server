import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createHash} from 'node:crypto';
import {extractSourceReceipt, parseKaggleSourceLog,
  sourceBundleSpec, verifyCortexBundleReceipt, pollCortexSourceBundleProofs}
  from './kaggle-source-bundle-proof.mjs';

const JOB = 'cortex-csa-topk-blobci-cpu-dec08a';
const GPU_JOB = 'cortex-mhc-bank-t4x2-ampfix-dec08b';
const GRADS = [
  'shared_encoder', 'kda_gate', 'sparse_layer1', 'sparse_layer2',
  'moe_router', 'mtp_head', 'mtp_transition'
];
function canonical(x) {
  if (Array.isArray(x)) return '[' + x.map(canonical).join(',') + ']';
  if (x!==null && typeof x==='object')
    return '{'+Object.keys(x).sort().map(
      k=>JSON.stringify(k)+':'+canonical(x[k])).join(',')+'}';
  return JSON.stringify(x);
}
function job(id=JOB,state='COMPLETE',attempts=0) {
  const s=sourceBundleSpec(id);
  return {job_id:id,provider:'kaggle',approved_sha:s.approved_sha,
    source_path:s.source_path,profile:s.profile,state,attempts};
}
function receipt(id=JOB) {
  const spec=sourceBundleSpec(id);
  return {
    schema:spec.schema,source_sha:spec.embedded_sha,
    source_blob_manifest_sha256:spec.manifest_sha256,
    source_files:spec.count,source_uncompressed_bytes:112000,
    test_paths:spec.test_paths,elapsed_seconds:21.1,
    torch_version:'2.10.0+cpu',success:true,
    cpu_tests_only:true,pytest_returncode:0,
    cuda_available_but_not_tested:false,
    test_output_tail:'MALICIOUS RAW TEST OUTPUT MUST NOT PERSIST'
  };
}
function gpuReceipt() {
  const r=receipt(GPU_JOB);
  r.cpu_tests_only=false;
  r.pytest_returncode=null;
  r.torchrun_returncode=0;
  r.neural_training_cuda_required=true;
  r.expected_gpu_count=2;
  const reports=[0,1].map(rank=>({
    rank,world_size:2,gpu_count:2,device:'Tesla T4',
    source_arch:'mHC3-KDA-sharedKV-sequentialMTP',
    amp_dtype:'float16',kda_recurrent_state_dtype:'float32',
    optimizer_step:1,all_rank_weight_parity:true,
    full_chunk_cache_parity:true,target_greedy_parity:true,
    transactional_cache_parity:true,
    peak_cuda_allocated_bytes:10240000,
    shared_bank_bytes:624,independent_bank_bytes_same_precision_estimate:1248,
    optimizer_model_digest_sha256:'a'.repeat(64),
    gradients:Object.fromEntries(GRADS.map(k=>[k,true]))
  }));
  r.two_rank_neural_reports=reports;
  r.two_rank_neural_evidence_sha256=createHash('sha256')
    .update(canonical(reports)).digest('hex');
  return r;
}
function fakeDb(j,spy) {
  return {prepare(sql) {
    spy.queries.push(sql);
    return {bind(...values) {
      spy.bound.push(values);
      return {
        all:async()=>({success:true,results:[j]}),
        run:async()=>({success:true,meta:{changes:1}})
      };
    }};
  }};
}
function mockKaggle(log,spy) {
  return async(url,opts)=>{
    spy.fetches.push({url,opts});
    assert.equal(url,'https://api.kaggle.com/v1/kernels.KernelsApiService/ListKernelSessionOutput');
    assert.equal(opts.redirect,'manual');
    assert.equal(opts.method,'POST');
    assert.equal(opts.headers.Authorization,'Bearer test-secret-token');
    assert.equal(JSON.parse(opts.body).versionLabel,'v1');
    return {ok:true,redirected:false,
      headers:{get:()=>null},text:async()=>JSON.stringify({
        files:[], log:[{stream_name:'stdout',data:log}]
      })};
  };
}

test('allowlisted sources pin both embedded code and exact Git-blob closure',()=>{
  assert.equal(sourceBundleSpec('no-such-job'),null);
  const a=sourceBundleSpec(JOB);
  assert.equal(a.source_path,
    'ci/kaggle/private_mhc_shared_bank_streaming_cpu_20261208.py');
  assert.match(a.manifest_sha256,/^[a-f0-9]{64}$/);
  assert.equal(a.count,25);
  assert.equal(sourceBundleSpec(GPU_JOB).profile,'t4');
});

test('read stdout from Kaggle event JSON, concatenated chunks, not stderr',()=>{
  const text='CORTEX_SOURCE_CI_RECEIPT_JSON='+JSON.stringify(receipt())+'\n';
  const chunks=[{stream_name:'stderr',data:text},
    {stream_name:'stdout',data:text.slice(0,30)},
    {stream_name:'stdout',data:text.slice(30)}];
  assert.deepEqual(extractSourceReceipt(JSON.stringify(chunks)),receipt());
  assert.deepEqual(extractSourceReceipt(chunks),receipt());
  assert.deepEqual(extractSourceReceipt(text),receipt());
  assert.equal(parseKaggleSourceLog([{stream_name:'stderr',data:'secret'}]),'');
  assert.throws(()=>extractSourceReceipt('no-evidence'),/receipt-missing-or-ambiguous/);
  assert.throws(()=>extractSourceReceipt(text+text),/receipt-missing-or-ambiguous/);
  assert.throws(()=>extractSourceReceipt('[{"data":"invalid"}'),/provider-events-json/);
  assert.throws(()=>extractSourceReceipt(text+'x'.repeat(500001)),/provider-log-oversized/);
});

test('CPU source+manifest+pytest return code success is verified and SANITIZED',async()=>{
  const result=await verifyCortexBundleReceipt(job(),receipt());
  assert.equal(result.pytest_returncode,0);
  assert.equal(result.profile,'cpu');
  assert.equal(result.physical_gpu_count,0);
  assert.equal(result.test_output_tail,undefined);
});

test('source mismatch cannot verify a different committed model or test set',async()=>{
  const cases=[
    x=>x.source_sha='b'.repeat(40),
    x=>x.source_blob_manifest_sha256='0'.repeat(64),
    x=>x.test_paths=['tests/shortcut.py'],
    x=>x.source_files=1,
    x=>x.success=false,
    x=>x.pytest_returncode=1,
    x=>x.cpu_tests_only=false
  ];
  for (const change of cases) {
    const r=receipt();change(r);
    await assert.rejects(verifyCortexBundleReceipt(job(),r),
      /kaggle-source-bundle:/);
  }
  const different=job();
  different.approved_sha='0'.repeat(40);
  await assert.rejects(verifyCortexBundleReceipt(different,receipt()),
    /immutable-job-source-not-allowlisted/);
});

test('full FIM/MTP CLI compressed 38-blob sourcepack has an exact 190550-byte reviewed code closure',async()=>{
  const id='cortex-mhc-fim-mtp-e2e-cli-cpu-dec08a';
  const spec=sourceBundleSpec(id);
  assert.equal(spec.profile,'cpu');
  assert.equal(spec.count,38);
  assert.equal(spec.expected_uncompressed_bytes,190550);
  const proof=receipt(id);
  proof.source_uncompressed_bytes=190550;
  const accepted=await verifyCortexBundleReceipt(job(id),proof);
  assert.equal(accepted.pytest_returncode,0);
  assert.equal(accepted.source_files,38);
  const bad={...proof,source_uncompressed_bytes:190551};
  await assert.rejects(verifyCortexBundleReceipt(job(id),bad),
    /private-source-manifest-or-test-list-mismatch/);
  const stale={...proof,source_sha:'0'.repeat(40)};
  await assert.rejects(verifyCortexBundleReceipt(job(id),stale),
    /private-source-manifest-or-test-list-mismatch/);
});

test('autograd TopK sourcepack requires exact 38 blobs, four suites and bytes',async()=>{
  const id='cortex-csa-grad-e2e-cpu-dec08a';
  const spec=sourceBundleSpec(id);
  assert.equal(spec.profile,'cpu');
  assert.equal(spec.count,38);
  assert.equal(spec.expected_uncompressed_bytes,197549);
  assert.equal(spec.test_paths.length,4);
  const proof=receipt(id);
  proof.source_uncompressed_bytes=197549;
  const accepted=await verifyCortexBundleReceipt(job(id),proof);
  assert.equal(accepted.pytest_returncode,0);
  assert.equal(accepted.source_files,38);
  assert.equal(accepted.source_sha,
    'e2752a054c66c30c1c645bc80b743e99b0e39c30');
  const mutated=[
    {...proof,source_uncompressed_bytes:197550},
    {...proof,source_sha:'0'.repeat(40)},
    {...proof,test_paths:['tests/test_shared_bank_streaming.py']},
    {...proof,source_blob_manifest_sha256:'a'.repeat(64)},
    {...proof,success:false}
  ];
  for (const bad of mutated)
    await assert.rejects(verifyCortexBundleReceipt(job(id),bad),
      /kaggle-source-bundle:/);
});

test('NCCL two physical T4 synchronized real gradient receipt accepts only exact assertions',async()=>{
  const checked=await verifyCortexBundleReceipt(job(GPU_JOB),gpuReceipt());
  assert.equal(checked.physical_gpu_count,2);
  assert.equal(checked.profile,'t4');
  assert.equal(checked.optimizer_model_digest_sha256,'a'.repeat(64));
  assert.equal(checked.test_output_tail,undefined);
});

test('source-bound CPU adversarial T4 validator is NOT hardware evidence',async()=>{
  const id='cortex-csa-t4-proof-validator-cpu-dec08a';
  const spec=sourceBundleSpec(id);
  assert.equal(spec.profile,'cpu');
  assert.equal(spec.count,3);
  assert.equal(spec.expected_uncompressed_bytes,106664);
  const proof=receipt(id);
  proof.source_uncompressed_bytes=106664;
  const accepted=await verifyCortexBundleReceipt(job(id),proof);
  assert.equal(accepted.profile,'cpu');
  assert.equal(accepted.pytest_returncode,0);
  assert.equal(accepted.physical_gpu_count,0);
  assert.equal(accepted.source_files,3);
  for(const field of ['source_sha','source_blob_manifest_sha256','source_uncompressed_bytes']){
    const bad=JSON.parse(JSON.stringify(proof));
    bad[field]=field==='source_uncompressed_bytes'?106665:'0'.repeat(field==='source_sha'?40:64);
    await assert.rejects(verifyCortexBundleReceipt(job(id),bad),
      /kaggle-source-bundle:/);
  }
  const forgery=JSON.parse(JSON.stringify(proof));
  forgery.pytest_returncode=1;
  await assert.rejects(verifyCortexBundleReceipt(job(id),forgery),
    /actual-neural-test-failed/);
});

test('new physical T4x2 source-locked streamed TopK selected-score autograd proof',async()=>{
  const id='cortex-csa-grad-t4x2-nccl-dec08a';
  const spec=sourceBundleSpec(id);
  assert.equal(spec.profile,'t4');
  assert.equal(spec.count,39);
  assert.equal(spec.expected_uncompressed_bytes,208720);
  const proof=await gpuReceipt();
  proof.schema=spec.schema;
  proof.source_sha=spec.embedded_sha;
  proof.source_blob_manifest_sha256=spec.manifest_sha256;
  proof.source_files=39;
  proof.source_uncompressed_bytes=208720;
  proof.test_paths=spec.test_paths;
  for (const rank of proof.two_rank_neural_reports) {
    rank.source_arch=spec.source_arch;
    rank.scan_block_size=3;
    rank.compute_capability=[7,5];
    rank.selected_score_gradient_replay=true;
    rank.autograd_training_tape_bounded=true;
    rank.autograd_saved_tensors_short=26;
    rank.autograd_saved_tensors_long=26;
    for (const key of spec.required_grad_keys)rank.gradients[key]=true;
  }
  async function digest() {
    proof.two_rank_neural_evidence_sha256=await sha256(
      canonical(proof.two_rank_neural_reports));
  }
  await digest();
  const valid=await verifyCortexBundleReceipt(job(id),proof);
  assert.equal(valid.profile,'t4');
  assert.equal(valid.source_files,39);
  assert.equal(valid.torchrun_returncode,0);
  assert.equal(valid.physical_gpu_count,2);
  for (const mutate of [
    r=>r.autograd_saved_tensors_long=99,
    r=>r.autograd_training_tape_bounded=false,
    r=>r.gradients.topk_key_up=false,
    r=>r.compute_capability=[8,0],
    r=>r.scan_block_size=0,
    r=>r.selected_score_gradient_replay=false,
    r=>r.source_arch='old-source-arch',
  ]) {
    const bad=JSON.parse(JSON.stringify(proof));
    mutate(bad.two_rank_neural_reports[0]);
    // Recompute the rank SHA to prove the semantic gate rejects each
    // forged assertion even when the attacker supplies a consistent hash.
    bad.two_rank_neural_evidence_sha256=await sha256(
      canonical(bad.two_rank_neural_reports));
    await assert.rejects(verifyCortexBundleReceipt(job(id),bad),
      /kaggle-source-bundle:/);
  }
  const invalid=JSON.parse(JSON.stringify(proof));
  invalid.source_uncompressed_bytes=208719;
  await assert.rejects(verifyCortexBundleReceipt(job(id),invalid),
    /private-source-manifest-or-test-list-mismatch/);
});

test('GPU refuses single rank, forged GPU, false gradient, inconsistent weights and digest',async()=>{
  const mutations=[
    r=>r.two_rank_neural_reports.pop(),
    r=>r.two_rank_neural_reports[0].device='NVIDIA L4',
    r=>r.two_rank_neural_reports[0].gradients.shared_encoder=false,
    r=>r.two_rank_neural_reports[1].optimizer_model_digest_sha256='b'.repeat(64),
    r=>r.two_rank_neural_evidence_sha256='c'.repeat(64),
    r=>r.expected_gpu_count=1,
    r=>r.cpu_tests_only=true,
    r=>r.torchrun_returncode=1,
    r=>r.two_rank_neural_reports[0].target_greedy_parity=false
  ];
  for (const change of mutations) {
    const r=gpuReceipt();change(r);
    await assert.rejects(verifyCortexBundleReceipt(job(GPU_JOB),r),
      /kaggle-source-bundle:/);
  }
});

test('read-only monitor stores only sanitized CPU proof, NEVER calls Kaggle SaveKernel',async()=>{
  const spy={queries:[],bound:[],fetches:[]};
  const r=receipt(),j=job();
  const env={JOBS_DB:fakeDb(j,spy),
    KAGGLE_API_TOKEN:'test-secret-token',KAGGLE_USERNAME:'itsameeee'};
  const answer=await pollCortexSourceBundleProofs(env,{
    fetchFn:mockKaggle('CORTEX_SOURCE_CI_RECEIPT_JSON='+JSON.stringify(r)+'\n',spy),
    now:1796756000000});
  assert.equal(answer.checked,1);
  assert.equal(answer.results[0].state,'CPU_PROOF_VERIFIED');
  assert.equal(spy.fetches.length,1);
  assert.equal(spy.queries.length,2);
  assert.match(spy.queries[0],/ORDER BY COALESCE\(p.last_checked_ms,0\) ASC/);
  assert.match(spy.queries[1],/INSERT INTO compute_kaggle_ci_proofs/);
  const written=spy.bound[1];
  assert.equal(written[4],'CPU_PROOF_VERIFIED');
  assert.match(written[5],/^[a-f0-9]{64}$/);
  assert.doesNotMatch(written[6],/MALICIOUS RAW TEST OUTPUT/);
  assert.doesNotMatch(JSON.stringify(answer),/test-secret-token/);
});

test('two-rank proof may close uncertain SUBMITTED status read-only, no retry',async()=>{
  const spy={queries:[],bound:[],fetches:[]};
  const env={JOBS_DB:fakeDb(job(GPU_JOB,'SUBMITTED',0),spy),
    KAGGLE_API_TOKEN:'test-secret-token',KAGGLE_USERNAME:'itsameeee'};
  const answer=await pollCortexSourceBundleProofs(env,{
    fetchFn:mockKaggle(
      'CORTEX_SOURCE_CI_RECEIPT_JSON='+JSON.stringify(gpuReceipt())+'\n',spy),
    now:1796756000000});
  assert.equal(answer.results[0].state,'GPU_PROOF_VERIFIED');
  assert.equal(spy.queries.length,3);
  assert.match(spy.queries[2],/UPDATE compute_jobs SET state='COMPLETE'/);
  assert.equal(spy.fetches.length,1);
});

test('FAILED provider is never promoted to test PASS or resubmitted',async()=>{
  const spy={queries:[],bound:[],fetches:[]};
  const env={JOBS_DB:fakeDb(job(JOB,'FAILED',0),spy),
    KAGGLE_API_TOKEN:'test-secret-token',KAGGLE_USERNAME:'itsameeee'};
  const answer=await pollCortexSourceBundleProofs(env,{now:1796756000000,
    fetchFn:()=>{throw new Error('forbidden network call');}});
  assert.equal(answer.results[0].state,'PROVIDER_FAILED');
  assert.equal(spy.fetches.length,0);
  assert.equal(spy.queries.length,2);
});

test('empty provider output never claims PASS; source mismatch never writes',async()=>{
  const spy={queries:[],bound:[],fetches:[]};
  const env={JOBS_DB:fakeDb(job(),spy),
    KAGGLE_API_TOKEN:'test-secret-token',KAGGLE_USERNAME:'itsameeee'};
  const answer=await pollCortexSourceBundleProofs(env,{
    now:1796756000000,fetchFn:mockKaggle('',spy)});
  assert.equal(answer.results[0].state,'WAITING_OUTPUT');
  assert.equal(spy.bound[1][5],null);
  const forged=job();forged.approved_sha='0'.repeat(40);
  const spy2={queries:[],bound:[],fetches:[]};
  const result=await pollCortexSourceBundleProofs({
    ...env,JOBS_DB:fakeDb(forged,spy2)},{
    now:1796756000000,fetchFn:()=>{throw new Error('no provider access allowed');}});
  assert.equal(result.results[0].state,'SOURCE_MISMATCH');
  assert.equal(spy2.queries.length,1);
});

test('missing provider secrets produces inert no-op',async()=>{
  assert.deepEqual(await pollCortexSourceBundleProofs({}),
    {state:'NO_PROVIDER_OR_DB',checked:0});
});
