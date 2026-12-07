/**
 * Source/owner-pinned READ-ONLY Kaggle provider collector.
 * Monitors ONE already-submitted 2026-12-06 CORTEX original Tiny EP2 offload
 * notebook. It CANNOT push/re-run a notebook, request GPU, or change compute
 * budget. Only independently verified two-real-T4 report can count as PASS.
 * Does not expose an HTTP endpoint or transmit tokens to D1.
 */
const API='https://api.kaggle.com/v1/kernels.KernelsApiService/';
const PROOF_ID='original-ep2-cpu-offload-47692803180-1';
const OWNER='itsameeee';
const KERNEL='cortex-ep2-t4x2-cpu-offload-47692803180-1';
const SHA='3d499885ace4243f7b6d1188998c52cbadbb22de';
const FILE='cortex-native-ep2-t4x2-offload-result.json';
const REPORT='cortex-native-ep2-kaggle-t4x2-offload-v1';
const INNER='cortex-native-ep2-full-mhc-kda-topk-gradient-adamw-v1-ep-adamw-cpu-offload-v1';
const PHASES=new Set(['QUEUED','PREPARING','PENDING','RUNNING','COMPLETE','ERROR','CANCELLED']);
const SHA64=/^[a-f0-9]{64}$/;
const TIMEOUT_MS=15000;
const STATUS_BYTES=20000,LIST_BYTES=100000,REPORT_BYTES=64000;
const REQUIRED_TRUE=[
 'tied_257_vocab_row_updated','same_weight_full_model_forward_passed',
 'global_mean_full_model_gradients_passed','adamw_full_model_all_parameter_parity_passed',
 'full_chunk_and_greedy_mhc_cache_passed','nonexpert_weights_replicated_not_fsdp',
 'actual_ep2_autograd_all_to_all','cuda_peak_includes_full_dense_oracle_and_validation',
 'not_a_24b_or_fused_or_fully_sharded_model'
];

function reject(reason){throw new Error('ep2-kaggle-readonly:'+reason);}
const exact=(obj,field,value)=>obj?.[field]===value;
const positiveInt=value=>Number.isSafeInteger(value)&&value>0;
const safeString=value=>typeof value==='string'&&value.length>0;
const safeSha=value=>typeof value==='string'&&SHA64.test(value);

export function verifyExistingEp2SourceReport(report) {
  if(!report||Array.isArray(report)||typeof report!=='object' ||
     !exact(report,'schema',REPORT)||!exact(report,'source_sha',SHA)||
     report.ep_cpu_adamw_offload!==true||
     report.passed!==true||report.gpu_proof_passed!==true||
     report.cuda!==true||report.nccl!==true||
     report.gpu_count!==2||report.pytest_returncode!==0||
     !safeString(report.torch_version)||
     !Array.isArray(report.gpu_names)||report.gpu_names.length!==2||
     !report.gpu_names.every(safeString))reject('report-identity-or-GPU-invalid');
  const p=report.original_native_ep2_evidence;
  if(!p||Array.isArray(p)||typeof p!=='object' ||
     p.schema!==INNER||p.expert_adamw_cpu_offload!==true||
     p.cuda_offload_only_ep2_not_dp2ep2!==true||
     p.backend!=='nccl'||p.device_type!=='cuda'||
     p.physical_cuda_two_gpu_verified!==true||
     p.world_size!==2||p.global_experts!==32||p.ep_size!==2||
     p.disjoint_owned_experts_per_rank_per_layer!==16||p.mhc_streams!==3||
     p.kda_reference!==true||p.compressed_topk_reference!==true||
     !REQUIRED_TRUE.every(x=>p[x]===true)||
     !['source_manifest_digest','train_sha256','val_sha256'].every(k=>safeSha(p[k]))||
     p.train_sha256===p.val_sha256||
     typeof p.source_heldout_validation_loss!=='number'||
     !Number.isFinite(p.source_heldout_validation_loss)||
     !(p.source_heldout_validation_loss>0&&p.source_heldout_validation_loss<100)||
     !Array.isArray(p.ranks)||p.ranks.length!==2)
    reject('native-model-or-source-or-gradient-proof-invalid');
  for(let rank=0;rank<2;rank++){
    const row=p.ranks[rank],t=row?.ep_cpu_adamw_transfer_telemetry;
    const ids=Array.from({length:16},(_,i)=>i+rank*16);
    if(!row||Array.isArray(row)||row.rank!==rank||
       row.device!=='cuda:'+rank||row.backend!=='nccl'||
       row.gpu_name!==report.gpu_names[rank]||
       row.cuda_available!==true||row.nccl_available!==true||
       row.shared_parameters_replicated!==true||
       row.expert_parameters_disjoint!==true||
       row.full_dense_reference_in_same_process!==true||
       JSON.stringify(row.owned_global_expert_ids_per_layer)!==JSON.stringify(ids)||
       row.global_source_train_tokens!==16||
       !Number.isFinite(row.elapsed_distributed_plus_dense_reference_seconds)||
       row.elapsed_distributed_plus_dense_reference_seconds<=0||
       !positiveInt(row.peak_allocated_bytes)||
       !positiveInt(row.peak_reserved_bytes)||
       !positiveInt(row.device_total_vram_bytes)||
       row.peak_allocated_bytes>row.peak_reserved_bytes||
       row.peak_reserved_bytes>row.device_total_vram_bytes||
       row.ep_cpu_adamw_offload!==true||
       !t||Array.isArray(t)||
       !['cpu_master_weight_bytes','cpu_adamw_moment_bytes',
          'cuda_gradient_to_cpu_logical_bytes','cpu_weight_to_cuda_logical_bytes']
         .every(x=>positiveInt(t[x]))||
       t.completed_optimizer_steps!==1||
       t.cpu_master_grads_retained_after_step!==0)
      reject('rank-'+rank+'-physical-owner-or-offload-proof-invalid');
  }
  return {source_sha:SHA,world_size:2,physical_gpu_verified:true,
    original_mhc_kda_topk:true,offload_cpu_adamw:true,
    gpu_names:report.gpu_names,train_sha256:p.train_sha256,
    val_sha256:p.val_sha256,source_manifest_digest:p.source_manifest_digest,
    peak_allocated_bytes:p.ranks.map(x=>x.peak_allocated_bytes)};
}

function responseGuard(response,limit){
  if(!response||!response.ok||response.redirected)reject('http-'+(response?.status||'unavailable'));
  const len=Number(response.headers?.get?.('content-length')||0);
  if(!Number.isFinite(len)||len>limit)reject('oversize-response');
}
async function rpc(name,env,request,fetchFn,limit){
  const token=env.KAGGLE_API_TOKEN;
  if(typeof token!=='string'||token.length<20||env.KAGGLE_USERNAME!==OWNER)
    reject('kaggle-credential-or-owner-not-configured');
  const result=await fetchFn(API+name,{
    method:'POST',redirect:'manual',
    headers:{Authorization:'Bearer '+token,'Content-Type':'application/json',Accept:'application/json'},
    body:JSON.stringify(request),signal:AbortSignal.timeout(TIMEOUT_MS)});
  responseGuard(result,limit);
  const text=await result.text();
  if(text.length>limit)reject('oversize-response');
  try{return JSON.parse(text);}catch{reject('invalid-json');}
}
export function normalizeProviderPhase(response){
  const s=response?.status;
  if(typeof s!=='string')return 'UNKNOWN';
  const status=s.startsWith('KernelWorkerStatus.')?s.slice(19):s;
  return PHASES.has(status)?status:'UNKNOWN';
}
function deniedOutputURL(u) {
  const err=new Error('ep2-kaggle-readonly:unapproved-provider-output-url');
  // On the next read-only alarm, record ONLY the provider supplied hostname
  // and scheme as bounded categorical diagnostics. Never persist full signed
  // URL, token query, path, username/password or opaque signed credentials.
  const h=u?.hostname?.toLowerCase();
  err.safeOutputHost=typeof h==='string' && /^[a-z0-9.-]{1,120}$/.test(h)
    ?h:'invalid';
  err.safeOutputScheme=u?.protocol==='https:'?'https':
    u?.protocol==='http:'?'http':'other';
  throw err;
}
function outputURL(raw){
  if(typeof raw!=='string'||raw.length>5000)deniedOutputURL(null);
  let u;
  try {u=new URL(raw);}catch{deniedOutputURL(null);}
  // A Kaggle output URL comes from an authenticated file-list. Never attach a
  // Kaggle bearer token to a third-party host; never follow redirects.
  if(u.protocol!=='https:'||
     !['storage.googleapis.com','www.kaggle.com','kaggle.com',
       'www.kaggleusercontent.com'].includes(u.hostname)||
     u.username||u.password)
    deniedOutputURL(u);
  return u.toString();
}
export async function inspectExistingKaggleEp2(env,{fetchFn=fetch}={}) {
  const request={userName:OWNER,kernelSlug:KERNEL,versionLabel:'v1'};
  const data=await rpc('GetKernelSessionStatus',env,request,fetchFn,STATUS_BYTES);
  const phase=normalizeProviderPhase(data);
  if(phase==='UNKNOWN')return {state:'UNKNOWN',phase};
  if(phase==='QUEUED'||phase==='PREPARING'||phase==='PENDING'||phase==='RUNNING')
    return {state:phase,phase};
  if(phase==='ERROR'||phase==='CANCELLED')
    return {state:'PROVIDER_ERROR',phase};
  const output=await rpc('ListKernelSessionOutput',env,{...request,pageSize:100},
    fetchFn,LIST_BYTES);
  if(!Array.isArray(output?.files)||output.files.length>100||
     (output.nextPageToken&&typeof output.nextPageToken!=='string'))
    reject('invalid-kaggle-output-list');
  const matching=output.files.filter(x=>x&&
    (x.fileName===FILE||x.file_name===FILE));
  if(matching.length!==1)
    return {state:'PROVIDER_COMPLETE_UNVERIFIED',phase,reason:'evidence-file-missing-or-ambiguous'};
  const file=matching[0],url=outputURL(file.url);
  // Signed storage URL only, explicitly without Authorization or Proxy tokens.
  const response=await fetchFn(url,{
    method:'GET',redirect:'manual',headers:{Accept:'application/json'},
    signal:AbortSignal.timeout(TIMEOUT_MS),
  });
  responseGuard(response,REPORT_BYTES);
  const raw=await response.text();
  if(raw.length>REPORT_BYTES)reject('oversize-report');
  let report;
  try{report=JSON.parse(raw);}catch{reject('invalid-report-json');}
  const proof=verifyExistingEp2SourceReport(report);
  const digest=new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(raw)));
  const sha256=[...digest].map(n=>n.toString(16).padStart(2,'0')).join('');
  return {state:'GPU_PROOF_VERIFIED',phase,sha256,raw,proof};
}
const SAFE_ERROR=/^(?:http-[0-9]{3}|kaggle-credential-or-owner-not-configured|oversize-response|invalid-json|invalid-kaggle-output-list|unapproved-provider-output-url|oversize-report|invalid-report-json|report-identity-or-GPU-invalid|native-model-or-source-or-gradient-proof-invalid|rank-[01]-physical-owner-or-offload-proof-invalid)$/;
export async function pollExistingKaggleEp2(env,{fetchFn=fetch,now=Date.now()}={}) {
  if(!env.JOBS_DB)return {state:'NO_DB'};
  const db=env.JOBS_DB;
  const row=await db.prepare(
    "SELECT proof_id,owner,kernel_slug,source_sha,report_name,state,last_checked_ms FROM compute_external_kaggle_proofs WHERE proof_id=?"
  ).bind(PROOF_ID).first();
  if(!row||row.owner!==OWNER||row.kernel_slug!==KERNEL||
     row.source_sha!==SHA||row.report_name!==FILE)
    return {state:'UNAPPROVED_REGISTRY'};
  if(row.state==='GPU_PROOF_VERIFIED')return {state:'ALREADY_VERIFIED'};
  if(Number.isSafeInteger(row.last_checked_ms)&&row.last_checked_ms>now-900000)
    return {state:'RATE_LIMITED'};
  const claim=await db.prepare(
    "UPDATE compute_external_kaggle_proofs SET last_checked_ms=? "+
    "WHERE proof_id=? AND state!='GPU_PROOF_VERIFIED' "+
    "AND (last_checked_ms IS NULL OR last_checked_ms<?)"
  ).bind(now,PROOF_ID,now-900000).run();
  if(!claim.success||Number(claim.meta?.changes)!==1)return {state:'ALREADY_CLAIMED'};
  let outcome;
  try {outcome=await inspectExistingKaggleEp2(env,{fetchFn});}
  catch(e) {
    const err=String(e?.message||'');
    const reason=err.startsWith('ep2-kaggle-readonly:')?err.slice('ep2-kaggle-readonly:'.length):'provider-unavailable';
    const diagnostic=SAFE_ERROR.test(reason)?reason:'provider-unavailable';
    const state=diagnostic==='http-401'?'AUTH_ERROR':'UNKNOWN';
    const safeHost=typeof e?.safeOutputHost==='string'&&
      /^[a-z0-9.-]{1,120}$/.test(e.safeOutputHost)?e.safeOutputHost:null;
    const safeScheme=['https','http','other'].includes(e?.safeOutputScheme)
      ?e.safeOutputScheme:null;
    await db.prepare(
      "UPDATE compute_external_kaggle_proofs SET state=?,error_code=?,"+
      "last_output_host=?,last_output_scheme=? WHERE proof_id=? AND last_checked_ms=?"
    ).bind(state,diagnostic,safeHost,safeScheme,PROOF_ID,now).run();
    return {state,error_code:diagnostic,safe_output_host:safeHost,
      safe_output_scheme:safeScheme};
  }
  const verified=outcome.state==='GPU_PROOF_VERIFIED';
  const saved=await db.prepare(
    "UPDATE compute_external_kaggle_proofs SET state=?,provider_phase=?,error_code=?,evidence_sha256=?,evidence_json=?,verified_ms=?,last_output_host=NULL,last_output_scheme=NULL "+
    "WHERE proof_id=? AND last_checked_ms=? AND state!='GPU_PROOF_VERIFIED'"
  ).bind(outcome.state,outcome.phase||null,
    outcome.reason||null,verified?outcome.sha256:null,
    verified?outcome.raw:null,verified?now:null,PROOF_ID,now).run();
  if(!saved.success||Number(saved.meta?.changes)!==1)
    return {state:'NOT_DURABLE'};
  return {state:outcome.state,phase:outcome.phase,
    evidence_sha256:verified?outcome.sha256:null,
    gpu_verified:verified};
}
