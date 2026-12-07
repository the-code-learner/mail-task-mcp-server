/** Offline adversarial source-receipt regressions; never accesses providers.
 *
 * Run: node --test ci/cloudflare/kaggle-autolaunch/kaggle-ci-v4-offline.test.mjs
 * Historical v3 and future immutable v4 proofs must remain distinct.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';

const here = import.meta.dirname;
const workerSource = readFileSync(here+'/kaggle-ci-worker-evidence.mjs','utf8');
const importerSource = readFileSync(here+'/github-app-source.mjs','utf8');
const verify = runInNewContext(
    workerSource.replace(/^export\s+/gm,'')+'\nverify',
    {crypto:globalThis.crypto,URL,TextEncoder});
const H = 'a'.repeat(64), H2='b'.repeat(64), SHA='c'.repeat(40);
const OLD='e1b12348e467cc17b2d26755292b7a51ad96200d';
const root='ci/kaggle/cortex_native_public_code_cpu_worker_runner.py';

function report() {
  const sources={requests:'7675eaf15a181dada66c02bb0468dc00d6f523b3',
                 flask:'34ef1a57217878e21daba0bc4f20ded293a33e7e',
                 pytest:'0db8651b32a7b2bb2b69e6538d32cc90c32de5d9',
                 httpx:'301d0874d55961649626b9c68194a99b946f8581'};
  const licenses={requests:'67db8588217f266eb561f75fae738656325deac9',
                  flask:'9d227a0cc43c3268d15722b763bd94ad298645a1',
                  pytest:'c3f1657fce94589bd1ec7cead810639047f3d359',
                  httpx:'ab79d16a3f4c6c894c028d1f7431811e8711b42b'};
  return {
    schema:'cortex-worker-original-four-upstream-repos-native-4and8rank-FIM-neardup-free-v4',
    approved_original_cortex_sha:SHA,source_bundle_sha256:H,
    proof_sha256:H,
    real_public_upstream_repository_count:4,
    real_public_upstream_code_files:4,real_public_upstream_license_blobs:4,
    real_public_upstream_git_content_sha_verified:true,
    repo_disjoint_train:['pytest','requests'],
    repo_disjoint_heldout:['flask','httpx'],
    verified_upstream_original_git_blob_sha1:sources,
    verified_upstream_original_license_sha1:licenses,
    source_manifest_sha256:H,train_code_sha256:H,
    heldout_code_sha256:H2,
    real_original_4rank_mhc3_dp2ep2_fsdp2_E32_optimizer_cold:true,
    real_external_code_128_heldout_windows_sha_equal:true,
    real_external_code_mean_heldout_lm_loss:5.5,
    real_original_cpu_pytests_passed:50,
    real_original_8rank_mhc3_dp1ep8_E32_optimizer_cold:true,
    native_DP1_singleton_not_interrank_FSDP2:true,
    total_true_OS_processes_in_independent_neural_gates:12,
    real_original_eight_rank_proof_sha256:H,
    real_eight_rank_64_heldout_windows_sha_equal:true,
    real_eight_rank_mean_upstream_heldout_lm_loss:5.5,
    native_8step_two_seed_matched_external_FIM_MTP:true,
    matched_fim_runs:[2027,2028].map(seed=>({
      seed,baseline_ce:5.5,mtp_ce:5.5,proof_sha256:H,
      baseline_fim_exact:0,mtp_fim_exact:0,
      matched_free_generation_sha256:H,
    })),
    real_original_four_rank_proof_sha256:H,
    real_upstream_normalized_lexical_and_AST_overlap_measured:true,
    real_upstream_cross_split_pair_count:4,
    real_upstream_normalized_12token_lexical_overlap:true,
    real_upstream_normalized_AST_large_function_overlap:true,
    upstream_lexical_AST_overlap_sha256:H,
    upstream_lexical_AST_overlap_pairwise_observations:[
      ['pytest','flask'],['pytest','httpx'],
      ['requests','flask'],['requests','httpx'],
    ].map(([train_repository,heldout_repository])=>({
      train_repository,heldout_repository,
      is_a_contamination_free_certificate:false,
      cross_split_normalized_shingle_matches:0,
      identical_normalized_large_function_fingerprints:0,
    })),
    real_heldout_free_generation_fim_eval_verified:true,
    real_heldout_fim_free_generation_seed_count:2,
    real_heldout_fim_free_generation_test_cases:19,
    verified_license_bytes_but_no_comprehensive_legal_audit:true,
    near_duplicate_or_dataset_contamination_audited:false,
    general_coding_task_success_measured:false,
    full_24b_model_pretrained:false,
    physical_cuda_gpu_count:0,
    github_actions_used:false,
  };
}
const job={source_path:root,approved_sha:SHA,profile:'cpu'};
function rejected(name,mutate) {
 test(name,()=>{
   const value=report();mutate(value);
   assert.throws(()=>verify(value,job),/kaggle-ci:/);
 });
}
test('future pinned-source proof v4 accepts only complete fixed original recipe',()=>{
 assert.ok(verify(report(),job).includes('real_heldout_free_generation_fim_eval_verified'));
});
test('historical immutable source v3 remains supported as its own schema',()=>{
 const value=report();value.schema='cortex-worker-original-four-upstream-repos-native-4and8rank-FIM-neardup-v3';
 value.approved_original_cortex_sha=OLD;
 value.real_original_cpu_pytests_passed=31;
 assert.ok(verify(value,{...job,approved_sha:OLD}).includes('real_original_cpu_pytests_passed'));
});
rejected('different immutable source cannot impersonate pinned v4',v=>{v.approved_original_cortex_sha=OLD});
rejected('v4 rejects missing free-generation proof',v=>{delete v.real_heldout_free_generation_fim_eval_verified});
rejected('v4 rejects incomplete test counts',v=>{v.real_original_cpu_pytests_passed=49});
rejected('v4 rejects bad free-generation count',v=>{v.matched_fim_runs[0].mtp_fim_exact=3});
rejected('v4 rejects malformed sample hash',v=>{v.matched_fim_runs[1].matched_free_generation_sha256='bad'});
rejected('v4 rejects unreviewed full 24B training claims',v=>{v.full_24b_model_pretrained=true});
rejected('v4 rejects corrupted independent source split',v=>{v.repo_disjoint_train=['flask','httpx']});
rejected('v4 does not accept a mismatched historic v3 label',v=>{v.schema='cortex-worker-original-four-upstream-repos-native-4and8rank-FIM-neardup-v3'});
test('new snapshots require BOTH source overlap and FIM free decoding roots',()=>{
 for(const root of [
   'training/code_corpus_neardup_audit.py',
   'tests/test_original_public_code_neardup_audit.py',
   'training/native_tiny_fim_completion_eval.py',
   'tests/test_native_tiny_fim_completion_eval.py'
 ])assert.ok(importerSource.includes(root));
 assert.ok(importerSource.includes('const needFreeFim=needNeardup&&approved_sha!==legacyNeardup;'));
});
