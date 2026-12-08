/** The one reviewed, full ORIGINAL CORTEX FSDP2 distributed CPU test recipe.
 * Uses private GitHub App pinned exact-source graph; no public Git clone.
 * Cloudflare never forwards App tokens, secret keys or URLs to Kaggle.
 * Kaggle runs completely offline and rechecks every Git blob before import.
 */
import {
  fetchPinnedPrivateGitHubPython,
  fetchPinnedPrivateGitHubOriginal2DBundle,
} from './github-app-source.mjs';

const APPROVED_RUNNERS=Object.freeze([
  'ci/kaggle/cortex_native_2d_cpu_worker_runner.py',
  'ci/kaggle/cortex_native_public_code_cpu_worker_runner.py'
]);
const EXACT_REPO='the-code-learner/CORTEX';
const SHA40=/^[a-f0-9]{40}$/;

function reject(reason){throw new Error('original-native-source-bundle-denied:'+reason);}

async function makeSourcePrelude(bundle,publicCode=false) {
  if(!bundle||!SHA40.test(bundle.approved_sha)||
     !Number.isSafeInteger(bundle.file_count)||bundle.file_count<22||
     bundle.file_count>(publicCode?120:90)||!Number.isSafeInteger(bundle.total_bytes)||
     bundle.total_bytes<150000||bundle.total_bytes>1800000||
     !Array.isArray(bundle.files)||bundle.files.length!==bundle.file_count)
    reject('untrusted-original-2d-bundle');
  const json=JSON.stringify(bundle);
  if(json.length>2200000)reject('bundle-json-too-large');
  const sourceBytes=new TextEncoder().encode(json);
  let zipped;
  try {
    const compressed=new Blob([sourceBytes]).stream().pipeThrough(
      new CompressionStream('gzip'));
    zipped=new Uint8Array(await new Response(compressed).arrayBuffer());
  }catch{reject('gzip-not-supported');}
  if(!zipped.length||zipped.length>950000)reject('gzip-bundle-over-limit');
  let binary='';
  for(let offset=0;offset<zipped.length;offset+=8192)
    binary+=String.fromCharCode(...zipped.subarray(offset,offset+8192));
  const b64=btoa(binary);
  if(b64.length>1300000)reject('prelude-over-limit');
  const code=[
   'import base64, gzip, hashlib, json, os, pathlib, re, sys',
   '_CORTEX_GZIP = base64.b64decode('+JSON.stringify(b64)+', validate=True)',
   '_CORTEX_SNAPSHOT = json.loads(gzip.decompress(_CORTEX_GZIP).decode("utf-8"))',
   'if _CORTEX_SNAPSHOT.get("approved_sha") != POSTMASTER_APPROVED_SHA:',
   '    raise PermissionError("original neural 2D commit provenance mismatch")',
   '_CORTEX_FILES = _CORTEX_SNAPSHOT.get("files")',
   'if not isinstance(_CORTEX_FILES, list) or not 22 <= len(_CORTEX_FILES) <= (120 if POSTMASTER_SOURCE_PATH=="ci/kaggle/cortex_native_public_code_cpu_worker_runner.py" else 90):',
   '    raise PermissionError("original neural transitive module graph incomplete")',
   '_CORTEX_ROOT = pathlib.Path("/kaggle/working/cortex-pinned-full-source-2d")',
   '_CORTEX_ROOT.mkdir(parents=True,exist_ok=False)',
   '_CORTEX_SEEN=set()',
   '_CORTEX_TOTAL=0',
   'for _item in _CORTEX_FILES:',
   '    _path=_item.get("path")',
   '    _code=_item.get("source")',
   '    _digest=_item.get("sha")',
   '    _is_py=isinstance(_path,str) and bool(re.fullmatch(r"(?:cortex|training|tests)/[a-zA-Z0-9_/-]+\\.py",_path))',
   '    _is_upstream_license=(isinstance(_path,str) and POSTMASTER_SOURCE_PATH=="ci/kaggle/cortex_native_public_code_cpu_worker_runner.py" and bool(re.fullmatch(r"tests/fixtures/upstream_real_code_v1/(?:requests|flask|pytest|httpx)/LICENSE\\.txt",_path)))',
   '    if (not isinstance(_path,str) or not (_is_py or _is_upstream_license) or',
   '        ".." in _path or "//" in _path or _path in _CORTEX_SEEN or',
   '        not isinstance(_code,str) or not re.fullmatch(r"[a-f0-9]{40}",_digest)):',
   '        raise PermissionError("original 2D source path or blob invalid")',
   '    _CORTEX_SEEN.add(_path)',
   '    _raw=_code.encode("utf-8")',
   '    _CORTEX_TOTAL+=len(_raw)',
   '    if _CORTEX_TOTAL>1800000:',
   '        raise PermissionError("original 2D code resource budget exceeded")',
   '    _actual=hashlib.sha1(b"blob "+str(len(_raw)).encode()+b"\\x00"+_raw).hexdigest()',
   '    if _actual!=_digest:',
   '        raise PermissionError("original 2D trainer Git object content mismatch")',
   '    _file=_CORTEX_ROOT/_path',
   '    if not _file.resolve().is_relative_to(_CORTEX_ROOT.resolve()):',
   '        raise PermissionError("original trainer path escape")',
   '    _file.parent.mkdir(parents=True,exist_ok=True)',
   '    _file.write_bytes(_raw)',
   'if not {"training/mhc_dp2ep2_native_checkpoint.py",',
   '        "tests/test_mhc_original_four_rank_repo_heldout_cold_resume.py",',
   '        "tests/test_mhc_original_eight_rank_repo_heldout_cold_resume.py"}.issubset(_CORTEX_SEEN):',
   '    raise PermissionError("full source original trainer or tests missing")',
   'if POSTMASTER_SOURCE_PATH=="ci/kaggle/cortex_native_public_code_cpu_worker_runner.py":',
   '    _public={"training/public_upstream_code_corpus.py","training/native_tiny_fim_ablation.py","tests/test_original_public_upstream_code_neural.py"}',
   '    _public.update("tests/fixtures/upstream_real_code_v1/"+r+"/"+filename for r in ("requests","flask","pytest","httpx") for filename in ("sample.py","LICENSE.txt"))',
   '    if not _public.issubset(_CORTEX_SEEN):',
   '        raise PermissionError("missing authentic reviewed upstream source or license blob")',
   'if (len((_CORTEX_ROOT/"training/mhc_dp2ep2_native_checkpoint.py").read_bytes()) <125000):',
   '    raise PermissionError("replaced full original FSDP2 with incomplete stub")',
   'os.environ["POSTMASTER_APPROVED_SHA"]=POSTMASTER_APPROVED_SHA',
   'os.environ["CORTEX_FULL_SOURCE_ROOT"]=str(_CORTEX_ROOT)',
   'os.environ["CORTEX_FULL_SOURCE_BUNDLE_SHA256"]=hashlib.sha256(_CORTEX_GZIP).hexdigest()',
   'os.environ["CORTEX_GITHUB_ACTIONS_USED"]="0"',
   'os.environ["PYTHONPATH"]=str(_CORTEX_ROOT)',
   'sys.path.insert(0,str(_CORTEX_ROOT))',
   'print("CORTEX_FULL_NATIVE_2D_SOURCE_VERIFIED",len(_CORTEX_SEEN),_CORTEX_TOTAL,POSTMASTER_APPROVED_SHA)',
  ].join('\n');
  if(code.length>1450000)reject('verified-preload-over-limit');
  return code;
}

export async function fetchOriginalNative2DKaggleSource(job,project,env,fetchFn=fetch){
  // This is NOT a generic Kaggle GPU source exception. The original
  // multi-module 2D code graph is still GitHub-App SHA1 verified and
  // completely offline. Physical T4 is admitted ONLY for the reviewed
  // public-original-code runner under a project-approved, bounded GPU
  // reservation. Original plain 2D runner remains strictly CPU.
  const sourceBoundDualT4=job?.profile==='t4'&&
    job?.source_path==='ci/kaggle/cortex_native_public_code_cpu_worker_runner.py'&&
    Number.isSafeInteger(job?.planned_gpu_seconds)&&
    job.planned_gpu_seconds>=60&&job.planned_gpu_seconds<=1800&&
    job.planned_gpu_seconds===job.timeout_seconds&&
    Number.isSafeInteger(project?.max_kaggle_gpu_seconds)&&
    project.max_kaggle_gpu_seconds>=job.planned_gpu_seconds;
  if(!job||!project||!APPROVED_RUNNERS.includes(job.source_path)||
    job.provider!=='kaggle'||!(job.profile==='cpu'||sourceBoundDualT4)||
    project.github_repo!==EXACT_REPO||project.allow_internet!==0||
    !SHA40.test(project.approved_sha)||
    env.GITHUB_APP_ALLOWED_REPO!==EXACT_REPO)
    reject('unapproved-original-native-hardware-or-repository');
  const pinned={
    github_repo:project.github_repo,
    approved_sha:project.approved_sha,
    source_path:job.source_path,
  };
  // No raw provider error strings are logged: a failed runner fetch,
  // upstream/transitive source closure or gzip notebook preflight has
  // a distinct fixed admission category, BEFORE any provider POST.
  let runner,bundle,preload;
  try { runner=await fetchPinnedPrivateGitHubPython(pinned,env,fetchFn); }
  catch {reject('reviewed-runner-fetch-failed');}
  try { bundle=await fetchPinnedPrivateGitHubOriginal2DBundle(pinned,env,fetchFn); }
  catch(e) {
    const error=String(e?.message||'');
    // Strict fixed taxonomy only. Distinguish missing upstream Git path,
    // permission/rate limit, malformed source metadata or blob mismatch
    // WITHOUT logging network response text, App JWTs, signed URLs or source.
    const distinct=[
      ['original-native-graphql-http-403','graphql-read-forbidden'],
      ['original-native-graphql-http-429','graphql-rate-limited'],
      ['original-native-graphql-http-','graphql-http-unavailable'],
      ['original-native-graphql-invalid-query-result','graphql-query-invalid'],
      ['original-native-graphql-source-not-complete','graphql-blob-truncated'],
      ['original-native-graphql-source-size-or-utf8','graphql-utf8-length'],
      ['original-native-graphql-original-git-blob-mismatch','graphql-blob-sha'],
      ['original-native-graphql-response-oversized','graphql-response-oversize'],
      ['original-native-graphql-unsafe-batch','graphql-batch-denied'],
      ['original-native-import-closure-too-large','closure-file-limit'],
      ['original-native-total-bytes-over-budget','closure-byte-limit'],
      ['original-native-source-unavailable-404','github-file-missing'],
      ['original-native-source-unavailable-403','github-read-forbidden'],
      ['original-native-source-unavailable-429','github-rate-limited'],
      ['original-native-source-response-too-large','github-json-oversize'],
      ['original-native-source-size-or-blob-denied','github-content-metadata'],
      ['original-native-source-length-mismatch','github-length-mismatch'],
      ['original-native-source-git-sha-failed','github-blob-hash-mismatch'],
      ['original-native-source-nonutf8','github-non-utf8'],
      ['original-native-source-null-byte','github-null-byte'],
      ['original-native-source-unsafe-path','import-path-denied'],
      ['original-native-token-rejected','github-app-token-rejected'],
      ['original-native-token-unrestricted','github-app-token-scopes'],
      ['original-native-installation-invalid','github-app-installation'],
      ['original-native-source-network-error','github-http-read'],
      ['original-native-full-2d-import-graph-incomplete','graph-incomplete']
    ];
    for(const [needle,label] of distinct)
      if(error.includes(needle))reject('reviewed-source-'+label);
    reject('reviewed-original-closure-fetch-failed');
  }
  try { preload=await makeSourcePrelude(bundle,
    job.source_path==='ci/kaggle/cortex_native_public_code_cpu_worker_runner.py'); }
  catch {reject('reviewed-original-gzip-preflight-failed');}
  return{kind:'original-native-2d-bundle-v1',runner,preload,
         file_count:bundle.file_count,
         approved_sha:project.approved_sha};
}

export function originalNative2DNotebook(source,provenance,notebookFromPython){
  if(!source||source.kind!=='original-native-2d-bundle-v1'||
     !SHA40.test(source.approved_sha)||
     provenance?.sha!==source.approved_sha||
     !APPROVED_RUNNERS.includes(provenance.sourcePath)||
     typeof source.runner!=='string'||source.runner.length<1000||
     typeof source.preload!=='string'||source.preload.length<2000||
     source.preload.length>1450000)
    reject('notebook-input-or-provenance-invalid');
  const baseline=JSON.parse(notebookFromPython(source.runner,provenance));
  if(!Array.isArray(baseline.cells)||baseline.cells.length!==2)
    reject('notebook-identity-cell-missing');
  baseline.cells.splice(1,0,{
    cell_type:'code',id:'cloudflare-verified-full-original-2d-source',
    execution_count:null,metadata:{},outputs:[],
    source:source.preload,
  });
  return JSON.stringify(baseline);
}
