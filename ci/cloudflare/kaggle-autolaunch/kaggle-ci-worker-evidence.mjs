/** Read-only Kaggle neural CI artifact verifier. NEVER submits or retries. */
const API='https://api.kaggle.com/v1/kernels.KernelsApiService/';
const HEX40=/^[a-f0-9]{40}$/,HEX64=/^[a-f0-9]{64}$/;
const RECIPES={
'ci/kaggle/cortex_native_ep2_worker_snapshot.py':['cortex_ep2_native_cold_worker_proof.json','cortex-worker-source-pinned-original-MHC3-KDA-TopK-E32-EP2-2step-COLD-v1'],
'ci/kaggle/cortex_native_mtp_ci_worker_snapshot.py':['cortex_mtp_source_ci_proof.json','cortex-worker-original-mhc3-mtp-19tests-5matched-ablation-v1'],
'ci/kaggle/cortex_original_source_data_ci_worker_snapshot.py':['cortex_source_code_ci_proof.json','cortex-worker-source-manifest-documents-ci-v1'],
'ci/kaggle/cortex_native_2d_cpu_worker_runner.py':['cortex_2d_cpu_original_native_bundle_proof.json','cortex-worker-original-source-full-2D-native-4and8rank-ci-v1'],
'ci/kaggle/cortex_native_public_code_cpu_worker_runner.py':['cortex_upstream_real_code_cpu_proof.json','cortex-worker-original-four-upstream-repos-native-4rank-and-FIM-v1'],
'ci/kaggle/cortex_native_fim_worker_snapshot.py':['cortex_fim_original_ci_proof.json','cortex-worker-original-mhc3-FIM-15tests-two-seed-training-v1']
};
function fail(s){throw new Error('kaggle-ci:'+s);}
function canonical(x){
 if(Array.isArray(x))return '['+x.map(canonical).join(',')+']';
 if(x!==null && typeof x==='object')
  return '{'+Object.keys(x).sort().map(k=>JSON.stringify(k)+':'+canonical(x[k])).join(',')+'}';
 return JSON.stringify(x);
}
async function sha(text){
 const raw=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text));
 return [...new Uint8Array(raw)].map(n=>n.toString(16).padStart(2,'0')).join('');
}
function verify(o,j){
 // Preserve original immutable FIM 15-test evidence while accepting only the
 // explicitly pinned source SHA of its independent 27-test migration successor.
 const fimV2=(j.source_path==='ci/kaggle/cortex_native_fim_worker_snapshot.py' &&
   j.approved_sha==='b915f10e7115168e3eebf0391dccea2902c44a19');
 const fimV3=(j.source_path==='ci/kaggle/cortex_native_fim_worker_snapshot.py' &&
   j.approved_sha==='7e537dee5cb4e5475fe8551fa80eb36e95464de4');
 const fimV1=(j.source_path==='ci/kaggle/cortex_native_fim_worker_snapshot.py' &&
   j.approved_sha==='340ecccc8c9688c5ab72a96c81a75d03ab190bf8');
 const publicV1=(j.source_path==='ci/kaggle/cortex_native_public_code_cpu_worker_runner.py' &&
   j.approved_sha==='01566dcc9330c6c548fd920609152f11a8b8f4ff');
 const publicV2=(j.source_path==='ci/kaggle/cortex_native_public_code_cpu_worker_runner.py' &&
   j.approved_sha==='b74c1769a22d4a50f8dbffade6ebd76ce5b1f79d');
 const publicV3=(j.source_path==='ci/kaggle/cortex_native_public_code_cpu_worker_runner.py' &&
   j.approved_sha==='e1b12348e467cc17b2d26755292b7a51ad96200d');
 const publicV4=(j.source_path==='ci/kaggle/cortex_native_public_code_cpu_worker_runner.py' &&
   !publicV1&&!publicV2&&!publicV3 && HEX40.test(j.approved_sha));
 const expectedSchema=publicV4
   ? 'cortex-worker-original-four-upstream-repos-native-4and8rank-FIM-neardup-free-v4'
   : publicV3
   ? 'cortex-worker-original-four-upstream-repos-native-4and8rank-FIM-neardup-v3'
   : publicV2
   ? 'cortex-worker-original-four-upstream-repos-native-4and8rank-FIM-v2'
   : (fimV3
       ? 'cortex-worker-original-mhc3-FIM-29tests-sparse-migration-two-seed-training-v3'
       : (fimV2
          ? 'cortex-worker-original-mhc3-FIM-27tests-migration-two-seed-training-v2'
          : RECIPES[j.source_path]?.[1]));
 if(j.source_path==='ci/kaggle/cortex_native_fim_worker_snapshot.py' &&
    !fimV1&&!fimV2&&!fimV3)fail('unreviewed-fim-immutable-snapshot');
 if(j.source_path==='ci/kaggle/cortex_native_public_code_cpu_worker_runner.py' &&
    !publicV1&&!publicV2&&!publicV3&&!publicV4)fail('unreviewed-public-upstream-neural-source-sha');
 if(!o||Array.isArray(o)||typeof o!=='object'||
   !RECIPES[j.source_path]||o.schema!==expectedSchema||
   !HEX40.test(j.approved_sha)||!HEX64.test(o.proof_sha256))
   fail('source-or-schema');
 if(j.source_path.includes('ep2_worker_snapshot')){
  const cuda=j.profile==='t4';
  if(!['cpu','t4'].includes(j.profile)||o.source_approved_sha!==j.approved_sha||
    o.device_type!==(cuda?'cuda':'cpu')||
    o.physical_cuda_two_t4!==cuda||o.native_cuda_nccl!==cuda||
    o.original_dense_reference_forward_backward_adamw!==true||
    o.original_disjoint_32_experts_three_mhc_streams!==true||
    o.native_cpu_fp32_master_offload!==true||o.native_optimizer_step_count!==2||
    o.original_native_uninterrupted_vs_new_2rank_process_cold_sha_exact!==true||
    o.original_heldout_loss_exact_on_cold_restart!==true||
    o.tampered_code_source_precheckpoint_rejected!==true||
    o.source_generated_engineering_fixtures_only!==true||
    o.full_24b_pretraining!==false||o.shared_dp2_fsdp2!==false||
    o.github_actions_used!==false||
    !HEX64.test(o.global_native_model_optimizer_sha256)||
    !HEX64.test(o.train_source_digest)||!HEX64.test(o.heldout_source_digest)||
    o.train_source_digest===o.heldout_source_digest||
    !Number.isFinite(o.native_source_heldout_lm_ce)||
    !Number.isSafeInteger(o.source_modules_git_blob_sha1_verified)||
    o.source_modules_git_blob_sha1_verified<15)
    fail('ep2-neural-model-or-resume');
 }else if(j.source_path==='ci/kaggle/cortex_native_2d_cpu_worker_runner.py'){
  const four=o.original_rank_evidence?.DP2EP2;
  const eight=o.original_rank_evidence?.DP1EP8;
  if(j.profile!=='cpu'||o.approved_source_sha!==j.approved_sha||
    !HEX64.test(o.source_bundle_sha256)||o.original_full_trainer_git_sha_covered!==true||
    o.original_2D_trainer_complete!==true||o.real_os_rank_count_total_independent_gates!==12||
    o.real_original_cpu_pytest_passed!==6||
    o.root_tied_shared_dp2_fsdp2!==true||o.dp1_singleton_not_interrank_fsdp2!==true||
    o.original_training_adamw_and_checkpoint_verified!==true||
    o.code_repo_split_source_manifest_verified!==true||
    o.physical_cuda_gpu_count!==0||o.original_24b_trained!==false||
    o.external_corpus_licenses_verified!==false||o.github_actions_used!==false||
    !four||!eight||
    four.test_count!==5||four.actual_os_ranks!==4||four.original_mhc_streams!==3||
    four.global_experts!==32||!HEX64.test(four.original_distributed_proof_sha256)||
    four.strict_native_optimizer_cold_resume!==true||four.source_tamper_fail_closed!==true||
    four.real_cuda_used!==false||
    eight.test_count!==1||eight.actual_os_ranks!==8||eight.original_mhc_streams!==3||
    eight.global_experts!==32||!HEX64.test(eight.original_distributed_proof_sha256)||
    eight.strict_native_optimizer_cold_resume!==true||
    eight.source_tamper_fail_closed!==true||eight.real_cuda_used!==false)
    fail('complete-original-2d-four-eight-rank-native-proof');
 }else if(j.source_path==='ci/kaggle/cortex_native_public_code_cpu_worker_runner.py'){
  const sourceExpected={
    requests:'7675eaf15a181dada66c02bb0468dc00d6f523b3',
    flask:'34ef1a57217878e21daba0bc4f20ded293a33e7e',
    pytest:'0db8651b32a7b2bb2b69e6538d32cc90c32de5d9',
    httpx:'301d0874d55961649626b9c68194a99b946f8581'
  };
  const licenseExpected={
    requests:'67db8588217f266eb561f75fae738656325deac9',
    flask:'9d227a0cc43c3268d15722b763bd94ad298645a1',
    pytest:'c3f1657fce94589bd1ec7cead810639047f3d359',
    httpx:'ab79d16a3f4c6c894c028d1f7431811e8711b42b'
  };
  const exactExternalMap=(value,expected)=>value&&
    typeof value==='object'&&!Array.isArray(value)&&
    JSON.stringify(Object.keys(value).sort())===
      JSON.stringify(Object.keys(expected).sort())&&
    Object.keys(expected).every(key=>value[key]===expected[key]);
  const matched=o.matched_fim_runs;
  const nativeRealDp2Cpu=publicV4&&j.profile==='cpu'&&[
    '42ee23bbc149f27eb79b5093203725fe574924d3',
    'ceda59c26fdb5de6f03fa68748f5e4d5c5f7cad4'
  ].includes(j.approved_sha);
 const realCudaT4=publicV4&&j.profile==='t4';
  if((j.profile!=='cpu'&&!realCudaT4)||
    o.approved_original_cortex_sha!==j.approved_sha||
    !HEX64.test(o.source_bundle_sha256)||o.real_public_upstream_repository_count!==4||
    o.real_public_upstream_code_files!==4||o.real_public_upstream_license_blobs!==4||
    o.real_public_upstream_git_content_sha_verified!==true||
    JSON.stringify(o.repo_disjoint_train)!=='["pytest","requests"]'||
    JSON.stringify(o.repo_disjoint_heldout)!=='["flask","httpx"]'||
    !exactExternalMap(o.verified_upstream_original_git_blob_sha1,sourceExpected)||
    !exactExternalMap(o.verified_upstream_original_license_sha1,licenseExpected)||
    !HEX64.test(o.source_manifest_sha256)||!HEX64.test(o.train_code_sha256)||
    !HEX64.test(o.heldout_code_sha256)||o.train_code_sha256===o.heldout_code_sha256||
    o.real_original_4rank_mhc3_dp2ep2_fsdp2_E32_optimizer_cold!==true||
    o.real_external_code_128_heldout_windows_sha_equal!==true||
    !Number.isFinite(o.real_external_code_mean_heldout_lm_loss)||
    o.real_external_code_mean_heldout_lm_loss<=0||
    o.real_original_cpu_pytests_passed!==(publicV4?50:publicV3?31:publicV2?11:10)||
    ((publicV2||publicV3||publicV4) && (
      o.real_original_8rank_mhc3_dp1ep8_E32_optimizer_cold!==true||
      o.native_DP1_singleton_not_interrank_FSDP2!==true||
      o.total_true_OS_processes_in_independent_neural_gates!==12||
      !HEX64.test(o.real_original_eight_rank_proof_sha256)||
      o.real_eight_rank_64_heldout_windows_sha_equal!==true||
      !Number.isFinite(o.real_eight_rank_mean_upstream_heldout_lm_loss)||
      o.real_eight_rank_mean_upstream_heldout_lm_loss<=0))||
    o.native_8step_two_seed_matched_external_FIM_MTP!==true||
    !Array.isArray(matched)||matched.length!==2||
    matched[0]?.seed!==2027||matched[1]?.seed!==2028||
    !matched.every(f=>Number.isFinite(f.baseline_ce)&&
      Number.isFinite(f.mtp_ce)&&f.baseline_ce>0&&f.mtp_ce>0&&
      HEX64.test(f.proof_sha256))||
    !HEX64.test(o.real_original_four_rank_proof_sha256)||
    ((publicV3||publicV4) && (
      o.real_upstream_normalized_lexical_and_AST_overlap_measured!==true||
      o.real_upstream_cross_split_pair_count!==4||
      o.real_upstream_normalized_12token_lexical_overlap!==true||
      o.real_upstream_normalized_AST_large_function_overlap!==true||
      !HEX64.test(o.upstream_lexical_AST_overlap_sha256)||
      !Array.isArray(o.upstream_lexical_AST_overlap_pairwise_observations)||
      o.upstream_lexical_AST_overlap_pairwise_observations.length!==4||
      !o.upstream_lexical_AST_overlap_pairwise_observations.every(p=>
        p&&typeof p==='object'&&
        ['pytest','requests'].includes(p.train_repository)&&
        ['flask','httpx'].includes(p.heldout_repository)&&
        p.is_a_contamination_free_certificate===false&&
        Number.isSafeInteger(p.cross_split_normalized_shingle_matches)&&
        p.cross_split_normalized_shingle_matches>=0&&
        Number.isSafeInteger(p.identical_normalized_large_function_fingerprints)&&
        p.identical_normalized_large_function_fingerprints>=0)))||
    (publicV4 && (
      o.real_heldout_free_generation_fim_eval_verified!==true||
      o.real_heldout_fim_free_generation_seed_count!==2||
      o.real_heldout_fim_free_generation_test_cases!==19||
      !matched.every(f=>Number.isSafeInteger(f.baseline_fim_exact)&&
        0<=f.baseline_fim_exact&&f.baseline_fim_exact<=2&&
        Number.isSafeInteger(f.mtp_fim_exact)&&
        0<=f.mtp_fim_exact&&f.mtp_fim_exact<=2&&
        HEX64.test(f.matched_free_generation_sha256))))||
    o.verified_license_bytes_but_no_comprehensive_legal_audit!==true||
    o.near_duplicate_or_dataset_contamination_audited!==false||
    o.general_coding_task_success_measured!==false||
    o.full_24b_model_pretrained!==false||
    o.physical_cuda_gpu_count!==(realCudaT4?2:0)||
    (realCudaT4&&(
      o.real_original_2T4_source_cuda_distributed_training!==true||
      o.real_original_2T4_GPU_new_process_adamw_resume_exact!==true||
      !HEX64.test(o.real_original_2T4_GPU_evidence_sha256)||
      !HEX64.test(o.real_original_2T4_GPU_model_sha256)||
      !Number.isFinite(o.real_original_2T4_GPU_source_heldout_ce)||
      o.real_original_2T4_GPU_source_heldout_ce<=0))||
    (!realCudaT4&&o.real_original_2T4_source_cuda_distributed_training===true)||
    (nativeRealDp2Cpu&&(
      o.actual_original_2rank_native_DP2_FSDP2_CPU_cold_verified!==true||
      !HEX64.test(o.actual_original_2rank_DP2_FSDP2_CPU_proof_sha256)))||
    o.github_actions_used!==false)
    fail('real-public-upstream-four-source-2d-native-and-fim');
 }else if(j.source_path==='ci/kaggle/cortex_native_fim_worker_snapshot.py'){
  const runs=o.real_fim_training_results;
  if(j.profile!=='cpu'||o.source_sha!==j.approved_sha||
    o.original_git_blobs_verified!==(fimV2||fimV3?24:22)||
    o.real_cpu_pytest_passed!==(fimV3?29:(fimV2?27:15))||
    ((fimV2||fimV3) && (o.native_migration_test_cases!==(fimV3?14:12) ||
     o.original_legacy_byte256_to_fim261_adamw_migration!==true ||
     o.original_legacy_embedding_rows_preserved!==256))||
    (fimV3 && o.sparse_moe_uninitialized_optimizer_owners_preserved!==true)||
    o.real_mhc3_native_fim_training_runs!==2||
    o.real_native_training_steps_per_seed!==8||
    o.native_fim_vocabulary!==261||
    o.true_source_manifest_train_heldout_isolation!==true||
    o.exact_mtp_v2_optimizer_cold_restart!==true||
    o.matched_baseline_mtp_source_batches!==true||
    o.original_mhc_kda_topk!==true||o.generated_fixture_only!==true||
    o.physical_cuda_gpu_count!==0||o.full_24b_pretraining!==false||
    o.github_actions_used!==false||
    !Array.isArray(runs)||runs.length!==2||
    new Set(runs.map(r=>r.seed)).size!==2||
    ![2026,2027].every(k=>runs.some(r=>r.seed===k))||
    !runs.every(r=>r.steps===8&&r.exact_optimizer_and_model_cold_resume===true&&
      r.matched_source_training_coordinates===true&&
      Number.isFinite(r.baseline_heldout_ce)&&
      Number.isFinite(r.mtp_heldout_ce)&&HEX64.test(r.report_sha256)))
    fail('original-native-fim-15tests-cold-training');
 }else if(j.source_path==='ci/kaggle/cortex_original_source_data_ci_worker_snapshot.py'){
  if(j.profile!=='cpu'||o.approved_sha!==j.approved_sha||
    o.original_git_blobs_verified!==5||o.original_pytest_passed!==14||
    o.repository_split_independent!==true||o.source_sha_manifest_admission!==true||
    o.path_traversal_symlink_and_duplicates_refused!==true||
    o.real_code_byte_rank_determinism!==true||o.real_pytorch_cpu!==true||
    o.external_source_rights_verified!==false||
    o.full_24b_pretraining!==false||o.github_actions_used!==false)
    fail('source-byte-manifest-14tests');
 }else{
  if(j.profile!=='cpu'||o.source_sha!==j.approved_sha||
    o.original_file_git_blobs_verified!==17||
    o.real_pytorch_cpu_tests!==19||o.real_native_mtp_ablation_runs!==5||
    o.ablation_steps_each!==12||o.original_mtp_parallel_heads_optin!==true||
    o.all_checkpoints_exact!==true||o.greedy_speculation_exact!==true||
    o.physical_gpu_used!==false||o.full_24b_pretraining!==false||
    o.established_quality_improvement!==false||o.github_actions_used!==false||
    !Array.isArray(o.ablation_runs)||o.ablation_runs.length!==5)
    fail('mtp-neural-unit-or-ablation');
  const actual=new Set(o.ablation_runs.map(r=>r.seed+'-'+r.horizons));
  if(actual.size!==5||
    !['2026-2','2026-3','2026-4','2027-3','2028-3'].every(x=>actual.has(x))||
    !o.ablation_runs.every(r=>
      r.resume_model_optimizer_exact===true&&
      r.main_model_greedy_speculative_exact===true&&HEX64.test(r.report_sha256)&&
      Number.isFinite(r.heldout_baseline_ce)&&Number.isFinite(r.heldout_mtp_ce)))
    fail('mtp-matched-cold-checkpoint');
 }
 const {proof_sha256,...body}=o;
 return canonical(body);
}
function signedOutput(raw){
 if(typeof raw!=='string'||raw.length>6000)fail('unsafe-output-link');
 let u;try{u=new URL(raw)}catch{fail('bad-output-url')}
 if(u.protocol!=='https:'||
   !['www.kaggleusercontent.com','storage.googleapis.com','www.kaggle.com','kaggle.com'].includes(u.hostname)||
   u.username||u.password||u.port||u.hash)fail('untrusted-output-host');
 return u.href;
}
/** Strict bounded multi-page Kaggle output discovery. Large original neural
 * notebooks can expose >100 source/__pycache__ files even when the proof is
 * one small JSON object. Collect ONLY exact filename hits, NEVER mirror or
 * fetch arbitrary output/source. Every provider call is authenticated and
 * the output proof still receives the identical SHA/source/schema checks.
 * One original notebook is never re-submitted in this function.
 */
async function listExactEvidenceFiles(j,env,fetchFn,wanted){
 const items=[];
 const seen=new Set();
 let pageToken=null;
 for(let page=0;page<6;page++){
  const payload={userName:env.KAGGLE_USERNAME,
    kernelSlug:'mcp-'+j.job_id,versionLabel:'v1',pageSize:100};
  if(pageToken!==null)payload.pageToken=pageToken;
  const response=await fetchFn(API+'ListKernelSessionOutput',{
   method:'POST',redirect:'manual',headers:{
     Authorization:'Bearer '+env.KAGGLE_API_TOKEN,
     'Content-Type':'application/json',Accept:'application/json'
   },body:JSON.stringify(payload),signal:AbortSignal.timeout(15000)});
  if(!response.ok||response.redirected||
     Number(response.headers.get('content-length')||0)>100000)
    fail('provider-list-not-verified');
  const data=await response.json();
  if(!Array.isArray(data?.files))
    fail('provider-list-files-missing');
  if(data.files.length>100)
    fail('provider-list-page-over-limit');
  for(const entry of data.files){
    if(entry&&typeof entry==='object'&&
       String(entry.fileName||entry.file_name||'').split('/').pop()===wanted){
      items.push(entry);
      if(items.length>1)fail('missing-or-ambiguous-proof');
    }
  }
  const next=data.nextPageToken??data.next_page_token??null;
  if(next===null||next==='')return items;
  if(typeof next!=='string'||next.length>2048||
     !/^[A-Za-z0-9._~+%/=-]+$/.test(next)||seen.has(next))
    fail('provider-list-pagination-token-invalid');
  seen.add(next);pageToken=next;
 }
 fail('provider-list-pagination-over-limit');
}
/** Independent physical dual-T4 proof: re-read provider-delivered GPU output,
 * not just a source-authored summary boolean. Never infer GPU PASS from a
 * successful Kaggle notebook status or a CPU-only PyTorch result.
 * This is a true distributed original Tiny test; NOT full 24B training.
 */
function verifyOriginalDualT4Evidence(g,outer,approvedSha){
 const h=HEX64;
 if(!g||Array.isArray(g)||typeof g!=='object'||
   g.schema!=='cortex-original-real-upstream-2physical-T4-NCCL-disjoint-FIM-MTP-AdamW-v1'||
   g.approved_original_source_sha!==approvedSha||
   g.real_nvidia_t4_physical_devices!==2||
   g.true_separate_cuda_os_rank_count!==2||
   g.real_nccl_allreduce_gpu_gradient_training!==true||
   g.real_mhc3_kda_compressed_topk_original_mtp!==true||
   g.real_four_upstream_git_python_repositories!==true||
   g.sha_verified_real_source_disjoint_global_windows!==true||
   g.real_RAM_to_sha_disk_new_2rank_process_cold_optimizer_model_exact!==true||
   g.original_cuda_incremental_cache_full_prefix_greedy_verified!==true||
   g.actual_original_gpu_mtp_adamw_steps_per_rank!==4||
   g.full_24b_model_trained!==false||
   g.gpu_24b_hardware_speedup_measured!==false||
   g.github_actions_used!==false||
   !h.test(g.proof_sha256)||g.proof_sha256!==outer.real_original_2T4_GPU_evidence_sha256||
   !h.test(g.gpu_model_sha256)||
   g.gpu_model_sha256!==outer.real_original_2T4_GPU_model_sha256||
   !h.test(g.gpu_optimizer_sha256)||
   !Number.isFinite(g.mean_heldout_fim_ce)||
   g.mean_heldout_fim_ce<=0||
   g.mean_heldout_fim_ce!==outer.real_original_2T4_GPU_source_heldout_ce||
   !Array.isArray(g.gpu_names)||g.gpu_names.length!==2||
   !g.gpu_names.every(x=>typeof x==='string'&&x.includes('T4'))||
   !Array.isArray(g.gpu_peak_memory_bytes)||g.gpu_peak_memory_bytes.length!==2||
   !g.gpu_peak_memory_bytes.every(x=>Number.isSafeInteger(x)&&x>0)||
   !Array.isArray(g.real_rank_receipts)||g.real_rank_receipts.length!==2||
   !Array.isArray(g.cold_checkpoint_creation_rank_receipts)||
   g.cold_checkpoint_creation_rank_receipts.length!==2||
   !Array.isArray(g.new_process_resume_rank_receipts)||
   g.new_process_resume_rank_receipts.length!==2)
   fail('original-real-two-T4-evidence-schema-or-source');
 for(let i=0;i<2;i++){
   const r=g.real_rank_receipts[i],
     p=g.cold_checkpoint_creation_rank_receipts[i],
     c=g.new_process_resume_rank_receipts[i];
   if(!r||!p||!c||r.rank!==i||p.rank!==i||c.rank!==i||
     r.local_cuda_index!==i||c.local_cuda_index!==i||
     r.actual_nccl_backend!=='nccl'||c.actual_nccl_backend!=='nccl'||
     !r.gpu_name.includes('T4')||!c.gpu_name.includes('T4')||
     !Array.isArray(r.cuda_compute_capability)||
     JSON.stringify(r.cuda_compute_capability)!=='[7,5]'||
     !Number.isFinite(r.gpu_total_bytes)||r.gpu_total_bytes<12*1024**3||
     typeof r.torch_cuda_version!=='string'||!r.torch_cuda_version||
     r.actual_original_GPU_MTP_adamw_updates!==4||
     p.actual_original_GPU_MTP_adamw_updates!==2||
     c.actual_original_GPU_MTP_adamw_updates!==2||
     r.cold_checkpoint_disk_sha256!==null||
     !h.test(p.cold_checkpoint_disk_sha256)||
     p.cold_checkpoint_disk_sha256!==c.cold_checkpoint_disk_sha256||
     !h.test(r.model_sha256)||r.model_sha256!==c.model_sha256||
     !h.test(r.adamw_full_state_sha256)||
     r.adamw_full_state_sha256!==c.adamw_full_state_sha256||
     !h.test(r.original_source_train_sha256)||
     r.original_source_train_sha256!==c.original_source_train_sha256||
     !h.test(r.original_source_heldout_sha256)||
     r.original_source_heldout_sha256!==c.original_source_heldout_sha256||
     !h.test(r.source_manifest_sha256)||
     r.source_manifest_sha256!==c.source_manifest_sha256||
     !Array.isArray(r.source_train_batch_sha256)||
     r.source_train_batch_sha256.length!==4||
     !r.source_train_batch_sha256.every(x=>h.test(x))||
     !Array.isArray(p.source_train_batch_sha256)||
     p.source_train_batch_sha256.length!==2||
     !Array.isArray(c.source_train_batch_sha256)||
     c.source_train_batch_sha256.length!==2||
     r.source_train_batch_sha256.slice(0,2).join(',')!==p.source_train_batch_sha256.join(',')||
     r.source_train_batch_sha256.slice(2).join(',')!==c.source_train_batch_sha256.join(',')||
     r.actual_train_losses.join(',')!==p.actual_train_losses.concat(c.actual_train_losses).join(',')||
     !Number.isFinite(r.heldout_fim_cross_entropy)||
     r.heldout_fim_cross_entropy!==c.heldout_fim_cross_entropy)
     fail('original-real-two-T4-NCCL-rank-cold-adamw');
 }
 const ranks=g.real_rank_receipts;
 if(ranks[0].model_sha256!==ranks[1].model_sha256||
    ranks[0].gpu_name!==g.gpu_names[0]||
    ranks[1].gpu_name!==g.gpu_names[1]||
    ranks[0].original_source_train_sha256!==ranks[1].original_source_train_sha256||
    ranks[0].original_source_heldout_sha256!==ranks[1].original_source_heldout_sha256||
    ranks[0].source_manifest_sha256!==ranks[1].source_manifest_sha256||
    ranks[0].original_source_train_sha256===ranks[0].original_source_heldout_sha256||
    (ranks[0].heldout_fim_cross_entropy+ranks[1].heldout_fim_cross_entropy)/2!==
    g.mean_heldout_fim_ce||
    !ranks.every((r,i)=>r.source_train_batch_sha256.every((sha,step)=>
      sha!==ranks[1-i].source_train_batch_sha256[step])))
   fail('original-real-two-T4-source-not-disjoint-or-model-not-synchronized');
 const speculation=g.rank0_actual_learned_MTP_GPU_speculation;
 const previous=ranks[0].verified_mtp_future_inference;
 const coldSpec=g.new_process_resume_rank_receipts[0].verified_mtp_future_inference;
 if(!speculation||!previous||!coldSpec||
   JSON.stringify(speculation)!==JSON.stringify(previous)||
   speculation.exact_full_prefix_greedy_token_parity!==true||
   speculation.learned_future_heads_exercised!==true||
   speculation.teacher_middle_not_in_prompt!==true||
   speculation.mtpspeedup_not_assumed!==true||
   !Number.isSafeInteger(speculation.generated_tokens)||
   speculation.generated_tokens<2||speculation.generated_tokens>4||
   !Number.isSafeInteger(speculation.drafted_tokens)||
   speculation.drafted_tokens<speculation.generated_tokens||
   !Number.isSafeInteger(speculation.verified_accepted_tokens)||
   speculation.verified_accepted_tokens<0||
   speculation.verified_accepted_tokens>speculation.drafted_tokens||
   !Number.isSafeInteger(speculation.draft_forward_calls)||
   speculation.draft_forward_calls<1||
   !Number.isFinite(speculation.gpu_draft_wall_seconds)||
   speculation.gpu_draft_wall_seconds<=0||
   !Number.isFinite(speculation.gpu_full_prefix_greedy_wall_seconds)||
   speculation.gpu_full_prefix_greedy_wall_seconds<=0||
   speculation.generated_tokens!==coldSpec.generated_tokens||
   speculation.drafted_tokens!==coldSpec.drafted_tokens||
   speculation.verified_accepted_tokens!==coldSpec.verified_accepted_tokens||
   coldSpec.exact_full_prefix_greedy_token_parity!==true||
   coldSpec.learned_future_heads_exercised!==true||
   ranks[1].verified_mtp_future_inference!==null)
   fail('original-real-two-T4-MTP-learned-future-GPU-draft-not-verified');
 const dec=ranks[0].free_generation;
 if(!dec||dec.evaluated_holes!==2||
    dec.incremental_cache_used!==true||
    dec.incremental_vs_full_prefix_greedy_parity_verified!==true||
    dec.free_generation_not_teacher_forced!==true||
    dec.ground_truth_length_not_used_as_stop_condition!==true||
    !h.test(dec.proof_sha256))
    fail('original-real-two-T4-FIM-cached-decode');
 return canonical(Object.fromEntries(
   Object.entries(g).filter(([k])=>k!=='proof_sha256')));
}

/** Independently verify the SECOND genuine Kaggle artifact from the
 * original source-locking DP2 native FSDP2+AdamW PyTorch DCP program.
 * This only verifies a CPU/Gloo 2-rank Tiny gate, NOT CUDA H200 or
 * four GPU orthogonal DP2×EP2. Trust no run status or summary boolean.
 */
function verifyNativeDp2CpuFSDP2Evidence(g,outer,approvedSha){
 if(!g||Array.isArray(g)||typeof g!=='object'||
   g.schema!=='cortex-original-2physical-T4-FSDP2-DP2-EP1-E32-cold-DCP-v1'||
   g.source_sha!==approvedSha||
   g.original_4_upstream_git_python_repos_sha_attested!==true||
   g.source_train_heldout_repo_disjoint!==true||
   g.physical_T4x2!==false||g.actual_backend!=='gloo'||
   g.physical_os_ranks!==2||g.actual_E32_mhc3_kda_topk!==true||
   g.true_native_FSDP2_DP2_shard_of_mhc_transport_and_attention!==true||
   g.real_original_source_FIM_neural_AdamW_four_vs_2plus2_exact!==true||
   g.sha256_verified_disk_PyTorch_DCP_native_cold!==true||
   g.real_tied_embedding_replicated!==true||
   g.EP_topology!=='EP1 only: no 4GPU 2D EP2 proof'||
   g.full_24b_physically_trained!==false||
   g.github_actions_used!==false||
   g.independent_full_vs_cold_original_real_source_checksum!==true||
   !HEX64.test(g.proof_sha256)||
   g.proof_sha256!==outer.actual_original_2rank_DP2_FSDP2_CPU_proof_sha256)
   fail('original-native-DP2-CPU-FSDP2-source-or-schema');
 for(let i=0;i<2;i++){
   const r=g['rank'+i+'_reference'],cold=g['rank'+i+'_cold'];
   if(!r||!cold||r.schema!==g.schema||cold.schema!==g.schema||
      r.rank!==i||cold.rank!==i||
      r.phase!=='full'||cold.phase!=='resume'||
      r.backend!=='gloo'||cold.backend!=='gloo'||
      r.device_type!=='cpu'||cold.device_type!=='cpu'||
      r.physically_cuda!==false||cold.physically_cuda!==false||
      r.local_cuda_index!==null||cold.local_cuda_index!==null||
      r.max_cuda_allocated_bytes!==0||cold.max_cuda_allocated_bytes!==0||
      r.true_native_FSDP2_sharded_parameter_count<3||
      r.true_native_FSDP2_sharded_parameter_count!==
      cold.true_native_FSDP2_sharded_parameter_count||
      !HEX64.test(r.source_manifest_sha256)||
      !HEX64.test(r.source_train_sha256)||!HEX64.test(r.source_val_sha256)||
      r.source_train_sha256===r.source_val_sha256||
      r.source_manifest_sha256!==cold.source_manifest_sha256||
      r.source_train_sha256!==cold.source_train_sha256||
      r.source_val_sha256!==cold.source_val_sha256||
      !HEX64.test(r.exact_native_model_optimizer_local_sha256)||
      r.exact_native_model_optimizer_local_sha256!==
      cold.exact_native_model_optimizer_local_sha256||
      r.real_native_pytorch_DCP_file_manifest_sha256!==null||
      !HEX64.test(cold.real_native_pytorch_DCP_file_manifest_sha256)||
      !Array.isArray(r.source_rank_batch_sha256)||
      r.source_rank_batch_sha256.length!==4||
      !r.source_rank_batch_sha256.every(x=>HEX64.test(x))||
      !Array.isArray(cold.source_rank_batch_sha256)||
      cold.source_rank_batch_sha256.length!==2||
      !cold.source_rank_batch_sha256.every(x=>HEX64.test(x))||
      r.source_rank_batch_sha256.slice(2).join(',')!==
      cold.source_rank_batch_sha256.join(',')||
      !Array.isArray(r.real_train_loss_per_step)||
      r.real_train_loss_per_step.length!==4||
      !r.real_train_loss_per_step.every(x=>Number.isFinite(x)&&x>0)||
      !Array.isArray(cold.real_train_loss_per_step)||
      cold.real_train_loss_per_step.length!==2||
      r.real_train_loss_per_step.slice(2).join(',')!==
      cold.real_train_loss_per_step.join(',')||
      !Number.isFinite(r.real_original_heldout_fim_ce)||
      r.real_original_heldout_fim_ce<=0||
      r.real_original_heldout_fim_ce!==cold.real_original_heldout_fim_ce||
      r.real_two_rank_E32_FSDP2_DP2_EP1_only!==true||
      r.not_a_4rank_2D_DP2xEP2_proof!==true||
      r.not_full_24b_pretraining!==true||
      r.github_actions_used!==false)
      fail('original-native-DP2-real-2rank-CPU-FSDP2-cold-evidence');
 }
 if(g.rank0_reference.source_train_sha256!==
    g.rank1_reference.source_train_sha256||
    g.rank0_reference.source_val_sha256!==
    g.rank1_reference.source_val_sha256||
    g.rank0_reference.source_manifest_sha256!==
    g.rank1_reference.source_manifest_sha256||
    !g.rank0_reference.source_rank_batch_sha256.every((x,i)=>
      x!==g.rank1_reference.source_rank_batch_sha256[i]))
   fail('original-native-DP2-Gloo-global-source-collision');
 return canonical(Object.fromEntries(
   Object.entries(g).filter(([k])=>k!=='proof_sha256')));
}

async function readEvidence(j,env,fetchFn){
 const wanted=RECIPES[j.source_path][0];
 const items=await listExactEvidenceFiles(j,env,fetchFn,wanted);
 if(items.length!==1)fail('missing-or-ambiguous-proof');
 // Provider-signed storage URL only. NEVER forward Kaggle API credentials.
 const res=await fetchFn(signedOutput(items[0].url),{
   method:'GET',redirect:'manual',headers:{Accept:'application/json'},
   signal:AbortSignal.timeout(15000)});
 if(!res.ok||res.redirected||
   Number(res.headers.get('content-length')||0)>100000)
   fail('provider-proof-not-verified');
 const raw=await res.text();
 if(raw.length>100000)fail('provider-proof-oversized');
 let obj;try{obj=JSON.parse(raw)}catch{fail('provider-proof-invalid-json')}
 const canon=verify(obj,j);
 if(await sha(canon)!==obj.proof_sha256)fail('provider-self-sha-invalid');
 if(j.profile==='cpu'&&[
     '42ee23bbc149f27eb79b5093203725fe574924d3',
     'ceda59c26fdb5de6f03fa68748f5e4d5c5f7cad4'
   ].includes(j.approved_sha)&&j.source_path===
    'ci/kaggle/cortex_native_public_code_cpu_worker_runner.py'){
   const extras=await listExactEvidenceFiles(
     j,env,fetchFn,'native-fsdp2-cpu-report.json');
   if(extras.length!==1)fail('real-native-DP2-FSDP2-CPU-file-missing');
   const extra=await fetchFn(signedOutput(extras[0].url),{
     method:'GET',redirect:'manual',headers:{Accept:'application/json'},
     signal:AbortSignal.timeout(15000)});
   if(!extra.ok||extra.redirected||
      Number(extra.headers.get('content-length')||0)>100000)
     fail('original-native-DP2-source-provider-denied');
   const rawExtra=await extra.text();
   if(rawExtra.length>100000)fail('original-native-DP2-artifact-oversized');
   let native;try{native=JSON.parse(rawExtra)}
   catch{fail('original-native-DP2-artifact-JSON')}
   const nativeCanon=verifyNativeDp2CpuFSDP2Evidence(native,obj,j.approved_sha);
   if(await sha(nativeCanon)!==native.proof_sha256)
     fail('original-native-DP2-independent-disk-proof-SHA-invalid');
 }
 if(j.profile==='t4'&&j.source_path===
    'ci/kaggle/cortex_native_public_code_cpu_worker_runner.py'){
   const gpuItems=await listExactEvidenceFiles(
     j,env,fetchFn,'source-physical-T4x2-evidence.json');
   if(gpuItems.length!==1)fail('two-physical-T4-proof-file-missing');
   const gpuRes=await fetchFn(signedOutput(gpuItems[0].url),{
     method:'GET',redirect:'manual',headers:{Accept:'application/json'},
     signal:AbortSignal.timeout(15000)});
   if(!gpuRes.ok||gpuRes.redirected||
      Number(gpuRes.headers.get('content-length')||0)>100000)
     fail('two-physical-T4-proof-provider-denied');
   const gpuRaw=await gpuRes.text();
   if(gpuRaw.length>100000)fail('two-physical-T4-proof-oversized');
   let gpu;try{gpu=JSON.parse(gpuRaw)}catch{fail('two-physical-T4-proof-json')}
   const gpuCanon=verifyOriginalDualT4Evidence(gpu,obj,j.approved_sha);
   if(await sha(gpuCanon)!==gpu.proof_sha256)
     fail('two-physical-T4-self-SHA-invalid');
 }
 return {json:JSON.stringify(obj),sha256:await sha(raw)};
}
/** Read a bounded Kaggle-produced unittest log after a terminal ERROR.
 * Only logs, no credential forwarding and no raw notebook/code acquisition.
 */
async function readFailureTrace(j,env,fetchFn){
 const allowed={
  'ci/kaggle/cortex_native_mtp_ci_worker_snapshot.py':'native-mtp-pytest.log',
  'ci/kaggle/cortex_original_source_data_ci_worker_snapshot.py':'source-data-ci.log',
  'ci/kaggle/cortex_native_2d_cpu_worker_runner.py':'dp2ep2.log',
  'ci/kaggle/cortex_native_public_code_cpu_worker_runner.py':'upstream-original-ci.log',
  'ci/kaggle/cortex_native_fim_worker_snapshot.py':'fim-original-pytest.log'
 };
 const wanted=allowed[j.source_path];
 if(!wanted)return {state:'NO_ALLOWED_TEST_LOG',tail:null,digest:null};
 const response=await fetchFn(API+'ListKernelSessionOutput',{
  method:'POST',redirect:'manual',headers:{
    Authorization:'Bearer '+env.KAGGLE_API_TOKEN,
    'Content-Type':'application/json',Accept:'application/json'
  },body:JSON.stringify({userName:env.KAGGLE_USERNAME,
     kernelSlug:'mcp-'+j.job_id,versionLabel:'v1',pageSize:100}),
  signal:AbortSignal.timeout(15000)
 });
 if(!response.ok||response.redirected||
   Number(response.headers.get('content-length')||0)>100000)
   return{state:'PROVIDER_LIST_UNAVAILABLE',tail:null,digest:null};
 const listing=await response.json();
 // Kaggle SDK kernels_logs() reads the *log* property of this exact
 // authenticated ListKernelSessionOutput response. A notebook raising
 // before publishing its output files often returns an empty files
 // array but a useful original Python traceback in listing.log.
 // This path is strictly read-only; never relaunch the kernel.
 const boundedProviderLog=(
   typeof listing?.log==='string'&&listing.log.length<=125000
   ?listing.log:null);
 const redactedDiagnostic=raw=>{
   const tail=raw.split('\n').filter(l=>
     /(?:Traceback|Exception|Error|FAILED|AssertionError|ModuleNotFoundError|ImportError|RuntimeError|PermissionError|FileNotFoundError|KeyError|TypeError|ValueError|torchrun|Worker failed|[0-9]+ passed|[0-9]+ failed|^E\s)/.test(l))
     .slice(-30).join('\n').slice(-6500).replace(
       /(?:ghp_|github_pat_|kaggle_api_key|Bearer\s+)[A-Za-z0-9_+=./-]{8,}/gi,
       '[REDACTED_TOKEN]');
   return tail;
 };
 if(!Array.isArray(listing?.files)||listing.files.length>100){
   if(boundedProviderLog){
     const filtered=redactedDiagnostic(boundedProviderLog);
     return {state:'KAGGLE_EXECUTION_LOG_DIAGNOSED',
       tail:filtered,digest:await sha(boundedProviderLog)};
   }
   return{state:'PROVIDER_LIST_INVALID',tail:null,digest:null};
 }
 const candidates=listing.files.filter(f=>f&&
   String(f.fileName||f.file_name||'').split('/').pop()===wanted);
 if(candidates.length!==1){
   if(boundedProviderLog){
     return {state:'KAGGLE_EXECUTION_LOG_DIAGNOSED',
       tail:redactedDiagnostic(boundedProviderLog),
       digest:await sha(boundedProviderLog)};
   }
   return{state:'NO_TEST_LOG_IN_OUTPUT',tail:null,digest:null};
 }
 const url=signedOutput(candidates[0].url);
 const output=await fetchFn(url,{method:'GET',redirect:'manual',
   headers:{Accept:'text/plain'},signal:AbortSignal.timeout(15000)});
 if(!output.ok||output.redirected||
   Number(output.headers.get('content-length')||0)>100000)
   return{state:'TEST_LOG_FETCH_UNAVAILABLE',tail:null,digest:null};
 const raw=await output.text();
 if(raw.length>100000)
   return{state:'TEST_LOG_OVERSIZE',tail:null,digest:null};
 const digest=await sha(raw);
 // Do not store arbitrary notebook code/credentials, only diagnostic lines.
 const lines=raw.split('\n').filter(l=>
   /(?:Error|Traceback|FAILED|AssertionError|ModuleNotFoundError|ImportError|RuntimeError|[0-9]+ passed|[0-9]+ failed|^E\s)/.test(l))
   .slice(-25).join('\n').slice(-6500).replace(
    /(?:ghp_|github_pat_|kaggle_api_key|Bearer\s+)[A-Za-z0-9_+=./-]{8,}/gi,
    '[REDACTED_TOKEN]');
 return{state:'TEST_LOG_DIAGNOSED',tail:lines,digest};
}

/** Rechecks completed kernels until verified or bounded terminal unverified.
 * This never launches Kaggle, Modal or GitHub Actions and never releases quota.
 */
/** The current Kaggle GetKernelSessionStatus API may emit JSON null
 * before or after a T4 kernel has finished; NO state can be inferred from
 * a missing status string. A source-bound real GPU proof is stronger than
 * that ephemeral status endpoint: poll read-only provider file metadata
 * after five minutes, and accept only the two independent SHA256 proofs
 * with exact physical CUDA ranks/NCCL AdamW/FIM MTP source receipts.
 * No notebook submission, GPU reservation or retry happens here.
 */
export async function pollComputeKaggleCIProofs(env,{fetchFn=fetch,now=Date.now()}={}){
 if(!env.JOBS_DB||!env.KAGGLE_API_TOKEN||!env.KAGGLE_USERNAME)
   return {state:'NO_PROVIDER_OR_DB',checked:0};
 const db=env.JOBS_DB;
 const q=await db.prepare(
  "SELECT j.job_id,j.approved_sha,j.source_path,j.profile,j.state,"+
  "COALESCE(p.attempt_count,0) attempts FROM compute_jobs j "+
  "LEFT JOIN compute_kaggle_ci_proofs p ON p.job_id=j.job_id "+
  "WHERE j.provider='kaggle' AND (j.state IN ('COMPLETE','FAILED') OR "+ 
  " (j.state IN ('SUBMITTED','RUNNING') AND j.profile='t4' AND " +
  "j.source_path IN ('ci/kaggle/cortex_native_ep2_worker_snapshot.py'," +
  "'ci/kaggle/cortex_native_public_code_cpu_worker_runner.py') AND " +
  "j.attempt_ms < ?)) "+
  "AND j.source_path IN ('ci/kaggle/cortex_native_ep2_worker_snapshot.py',"+
  "'ci/kaggle/cortex_native_mtp_ci_worker_snapshot.py',"+
  "'ci/kaggle/cortex_original_source_data_ci_worker_snapshot.py',"+
  "'ci/kaggle/cortex_native_2d_cpu_worker_runner.py',"+
  "'ci/kaggle/cortex_native_public_code_cpu_worker_runner.py',"+
  "'ci/kaggle/cortex_native_fim_worker_snapshot.py') "+
  "AND (p.job_id IS NULL OR " +
  "((p.state='WAITING_OUTPUT' OR (j.profile='t4' AND " +
  "p.state='PROOF_UNVERIFIED')) AND p.attempt_count < CASE WHEN " +
  "j.profile='t4' THEN 60 ELSE 5 END) OR " +
  "(j.state='FAILED' AND (NOT EXISTS (SELECT 1 FROM " +
  "compute_kaggle_ci_diagnostics d WHERE d.job_id=j.job_id) OR " +
  "EXISTS (SELECT 1 FROM compute_kaggle_ci_diagnostics d " +
  "WHERE d.job_id=j.job_id AND d.state IN " +
  "('NO_TEST_LOG_IN_OUTPUT','PROVIDER_LIST_INVALID') AND " +
  "d.checked_ms < 1796739300000)))) "+
  // Give completed, not-yet-attested immutable PyTorch notebooks
  // priority over old provider-failed diagnostics. Otherwise an
  // historical 'NO_TEST_LOG_IN_OUTPUT' row can occupy both result slots
  // indefinitely and starve every NEW real 50-case CPU proof.
  // Remaining old failed-job log diagnostics still receive bounded
  // read-only rechecks once the new source proofs have been serviced.
  "ORDER BY CASE " +
  "WHEN j.state='COMPLETE' AND p.job_id IS NULL THEN 0 " +
  "WHEN j.state='COMPLETE' AND p.state='WAITING_OUTPUT' THEN 1 " +
  "WHEN j.state IN ('SUBMITTED','RUNNING') AND j.profile='t4' THEN 2 " +
  "WHEN j.state='FAILED' THEN 3 ELSE 4 END, " +
  "j.created_ms DESC LIMIT 2").bind(now-300000).all();
 if(!q.success)return {state:'D1_READ_ERROR',checked:0};
 const results=[];
 for(const j of q.results||[]){
  let state,code=null,body=null,hash=null;
  if(j.state==='FAILED'){
   state='PROVIDER_FAILED';code='provider-terminal-failure';
   try{
    const diag=await readFailureTrace(j,env,fetchFn);
    await db.prepare(
      "INSERT INTO compute_kaggle_ci_diagnostics "+
      "(job_id,state,output_sha256,log_tail,checked_ms) "+
      "VALUES (?,?,?,?,?) ON CONFLICT(job_id) DO UPDATE SET "+
      "state=excluded.state,output_sha256=excluded.output_sha256,"+
      "log_tail=excluded.log_tail,checked_ms=excluded.checked_ms"
    ).bind(j.job_id,diag.state,diag.digest,diag.tail,now).run();
   }catch{/* never retry/repost failed neural job on diagnostic outage */}
  }
  else{
   try{const item=await readEvidence(j,env,fetchFn);
     state=j.profile==='t4'?'GPU_PROOF_VERIFIED':'CPU_PROOF_VERIFIED';
     body=item.json;hash=item.sha256;
   }catch(e){
     // A T4 GPU can sit in Kaggle's physical accelerator queue while
     // output listing legitimately has no files. Continue bounded,
     // read-only source proof checks: no resubmission or quota charge.
     // The first five misses are NOT definitive GPU failures.
     const maxReadAttempts=j.profile==='t4'?60:5;
     state=Number(j.attempts)>=maxReadAttempts-1
       ?'PROOF_UNVERIFIED':'WAITING_OUTPUT';
     const msg=String(e?.message||e);
     code=/^kaggle-ci:[a-z0-9-]+$/.test(msg)
       ?msg.slice('kaggle-ci:'.length):'provider-read-transient';
   }
  }
  const update=await db.prepare(
   "INSERT INTO compute_kaggle_ci_proofs "+
   "(job_id,approved_sha,source_path,profile,state,evidence_sha256,"+
   "evidence_json,error_code,last_checked_ms,attempt_count) "+
   "VALUES (?,?,?,?,?,?,?,?,?,1) ON CONFLICT(job_id) DO UPDATE SET "+
   "state=excluded.state,evidence_sha256=excluded.evidence_sha256,"+
   "evidence_json=excluded.evidence_json,error_code=excluded.error_code,"+
   "last_checked_ms=excluded.last_checked_ms,"+
   "attempt_count=compute_kaggle_ci_proofs.attempt_count+1 "+
   "WHERE compute_kaggle_ci_proofs.approved_sha=excluded.approved_sha"
  ).bind(j.job_id,j.approved_sha,j.source_path,j.profile,
    state,hash,body,code,now).run();
  if(update.success && state==='GPU_PROOF_VERIFIED' &&
      j.state!=='COMPLETE'){
    // A validated source-SHA+device+optimizer evidence artifact is an
    // independent provider completion receipt, even when Kaggle's status
    // endpoint returned HTTP 200 / JSON null. No GPU is resubmitted.
    await db.prepare(
      "UPDATE compute_jobs SET state='COMPLETE',finished_ms=? "+
      "WHERE job_id=? AND state IN ('SUBMITTED','RUNNING')"
    ).bind(now,j.job_id).run();
  }
  if(update.success)results.push({job_id:j.job_id,state});
 }
 return {state:'CHECKED',checked:q.results?.length||0,results};
}
