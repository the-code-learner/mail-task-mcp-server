/**
 * Restricted GitHub App source fetch for the Cloudflare compute queue.
 *
 * The app's private key exists ONLY as a Cloudflare secret. The short-lived
 * installation token never reaches Kaggle, D1, notebook source, or logs.
 * The only authorized repository is GITHUB_APP_ALLOWED_REPO.
 * The caller must enforce approved commit SHA and source path.
 */
const GITHUB_API = 'https://api.github.com';
const SOURCE_MAX_BYTES = 128 * 1024;
const REPO_NAME = /^[A-Za-z0-9_.-]{1,60}\/[A-Za-z0-9_.-]{1,90}$/;
const COMMIT_SHA = /^[0-9a-f]{40}$/;
const PY_PATH = /^(?!\/)(?!.*(?:^|\/)\.{1,2}(?:\/|$))[a-zA-Z0-9_./-]{1,200}\.py$/;
const GH_HEADERS = Object.freeze({
  Accept: 'application/vnd.github+json',
  'X-GitHub-Api-Version': '2022-11-28',
  'User-Agent': 'postmaster-compute-cloudflare-worker',
});

function fail(reason) { throw new Error('github-app-source-denied:' + reason); }
function b64bytes(b64) {
  const clean = b64.replace(/\s+/g, '');
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean) || clean.length % 4 === 1) fail('invalid-base64');
  const raw = atob(clean);
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}
function b64url(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}
function derLen(length) {
  if (length < 0x80) return Uint8Array.of(length);
  if (length < 0x100) return Uint8Array.of(0x81, length);
  if (length < 0x10000) return Uint8Array.of(0x82, length >> 8, length & 255);
  fail('pem-too-long');
}
function concat(...arrays) {
  const total = arrays.reduce((n, x) => n + x.length, 0);
  const out = new Uint8Array(total); let offset = 0;
  for (const part of arrays) { out.set(part, offset); offset += part.length; }
  return out;
}
function asn1(tag, value) { return concat(Uint8Array.of(tag), derLen(value.length), value); }
function pemToPkcs8(pem) {
  if (typeof pem !== 'string' || pem.length > 20000) fail('missing-github-private-key');
  const m = pem.trim().match(/^-----BEGIN (RSA PRIVATE KEY|PRIVATE KEY)-----\s*([A-Za-z0-9+/=\s]+)\s*-----END \1-----$/);
  if (!m) fail('invalid-github-private-key');
  const bytes = b64bytes(m[2]);
  if (m[1] === 'PRIVATE KEY') return bytes;
  // GitHub normally issues PKCS#1 "RSA PRIVATE KEY" files. WebCrypto
  // accepts PKCS#8 only; wrap the DER RSAPrivateKey without new dependencies.
  const rsaIdentifier = Uint8Array.from([0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,
    0xf7,0x0d,0x01,0x01,0x01,0x05,0x00]);
  return asn1(0x30, concat(Uint8Array.of(0x02,0x01,0x00),
    rsaIdentifier, asn1(0x04,bytes)));
}

export async function makeAppJwt(env, {nowMs = Date.now(), cryptoApi = crypto} = {}) {
  const appId = String(env.GITHUB_APP_ID || '');
  if (!/^[1-9]\d{0,14}$/.test(appId)) fail('missing-github-app-id');
  const iat = Math.floor(nowMs / 1000) - 60;
  const exp = iat + 9 * 60; // <10 min; GitHub rejects >10 minute JWT.
  const encoded = s => b64url(new TextEncoder().encode(JSON.stringify(s)));
  const input = encoded({alg:'RS256',typ:'JWT'}) + '.' +
    encoded({iat,exp,iss:appId});
  let key;
  try {
    key = await cryptoApi.subtle.importKey('pkcs8',pemToPkcs8(env.GITHUB_APP_PRIVATE_KEY),
      {name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['sign']);
  } catch { fail('github-private-key-unusable'); }
  let signature;
  try {
    signature = await cryptoApi.subtle.sign('RSASSA-PKCS1-v1_5',
      key,new TextEncoder().encode(input));
  } catch { fail('github-signing-failed'); }
  return input + '.' + b64url(new Uint8Array(signature));
}

export async function fetchPinnedPrivateGitHubPython(
  {github_repo, approved_sha, source_path}, env, fetchFn=fetch
) {
  if (!REPO_NAME.test(github_repo) || !COMMIT_SHA.test(approved_sha) ||
      !PY_PATH.test(source_path) || source_path.includes('//') ||
      github_repo.includes('..')) fail('invalid-pinned-source');
  if (env.GITHUB_APP_ALLOWED_REPO !== github_repo)
    fail('repo-not-explicitly-allowlisted');
  const installId = String(env.GITHUB_APP_INSTALLATION_ID || '');
  if (!/^[1-9]\d{0,15}$/.test(installId))
    fail('missing-github-app-installation');
  const [owner,repo] = github_repo.split('/');
  const jwt = await makeAppJwt(env);
  const tokenUrl = GITHUB_API + '/app/installations/' + installId + '/access_tokens';
  let tokenResult;
  try {
    tokenResult = await fetchFn(tokenUrl, {
      method:'POST',redirect:'manual',signal:AbortSignal.timeout(15000),
      headers:{...GH_HEADERS,Authorization:'Bearer ' + jwt,
        'Content-Type':'application/json'},
      body:JSON.stringify({repositories:[repo],permissions:{contents:'read'}}),
    });
  } catch { fail('installation-token-network-error'); }
  if (!tokenResult.ok || tokenResult.redirected)
    fail('installation-token-rejected-' + tokenResult.status);
  if (Number(tokenResult.headers?.get('content-length')||0) > 16000)
    fail('installation-token-response-large');
  let tokenBody;
  try { tokenBody = await tokenResult.json(); }
  catch { fail('invalid-installation-token-json'); }
  if (typeof tokenBody.token !== 'string' || tokenBody.token.length < 20 ||
      typeof tokenBody.expires_at !== 'string' ||
      Date.parse(tokenBody.expires_at) < Date.now() + 30000 ||
      tokenBody.permissions?.contents !== 'read')
    fail('installation-token-not-restricted');
  // No token storage or return to notebook; strictly bound HTTPS API path.
  const fileUrl = GITHUB_API + '/repos/' + owner + '/' + repo +
    '/contents/' + source_path.split('/').map(encodeURIComponent).join('/') +
    '?ref=' + approved_sha;
  let sourceResult;
  try {
    sourceResult = await fetchFn(fileUrl,{
      method:'GET',redirect:'manual',signal:AbortSignal.timeout(20000),
      headers:{...GH_HEADERS,Authorization:'Bearer ' + tokenBody.token},
    });
  } catch { fail('private-source-network-error'); }
  if (!sourceResult.ok || sourceResult.redirected)
    fail('private-source-unavailable-' + sourceResult.status);
  if (Number(sourceResult.headers?.get('content-length')||0) > 190000)
    fail('private-source-response-large');
  let file;
  try { file=await sourceResult.json(); }
  catch { fail('private-source-invalid-json'); }
  if (file.type !== 'file' || file.encoding !== 'base64' ||
      !Number.isSafeInteger(file.size) || file.size < 1 ||
      file.size > SOURCE_MAX_BYTES || typeof file.content !== 'string' ||
      !/^[0-9a-f]{40}$/.test(file.sha || ''))
    fail('private-source-invalid-content');
  const bytes = b64bytes(file.content);
  if (bytes.length !== file.size || bytes.length > SOURCE_MAX_BYTES)
    fail('private-source-size-mismatch');
  // Verify Git blob SHA-1, not just a JSON-supplied content field.
  const prefix = new TextEncoder().encode('blob ' + bytes.length + '\0');
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-1',
    concat(prefix,bytes)));
  const hash = [...digest].map(n=>n.toString(16).padStart(2,'0')).join('');
  if (hash !== file.sha) fail('private-source-blob-hash-mismatch');
  let source;
  try {source = new TextDecoder('utf-8',{fatal:true}).decode(bytes);}
  catch {fail('private-source-not-utf8');}
  if (!source || source.includes('\0')) fail('private-source-invalid-python');
  return source;
}


/** Reviewed original CORTEX FSDP2/EP expert + 4/8rank test transitive source.
 *
 * One short-lived private GitHub App installation token is used ONLY inside
 * this Worker for the exact approved immutable commit. Never passes a token
 * to D1, Kaggle, Python, Modal or notebook artifacts. Git blob SHA-1 is
 * checked for EACH file, including full 138K original 2D neural trainer.
 *
 * Unlike fetchPinnedPrivateGitHubPython (single-script 128 KiB gate),
 * this separate whitelist accepts only the 4/8-rank native CPU CI roots,
 * bounded total module count and source bytes, and never an arbitrary path
 * list from D1. No source download at all until authenticated queue admits
 * this single reviewed CI recipe.
 */
export async function fetchPinnedPrivateGitHubOriginal2DBundle(
  {github_repo,approved_sha,source_path},env,fetchFn=fetch
) {
  const reviewedPublicCode=(source_path===
    'ci/kaggle/cortex_native_public_code_cpu_worker_runner.py');
  if(github_repo!=='the-code-learner/CORTEX'||
    !['ci/kaggle/cortex_native_2d_cpu_worker_runner.py',
      'ci/kaggle/cortex_native_public_code_cpu_worker_runner.py']
      .includes(source_path)||
    !COMMIT_SHA.test(approved_sha)||
    env.GITHUB_APP_ALLOWED_REPO!==github_repo)
    fail('original-native-2d-bundle-not-allowlisted');

  const roots=[
    'training/mhc_dp2ep2_native_checkpoint.py',
    'tests/test_mhc_original_four_rank_repo_heldout_cold_resume.py',
    'tests/test_mhc_native_four_gloo_authoritative_streamed_EP_v3.py',
    'tests/test_mhc_original_eight_rank_repo_heldout_cold_resume.py',
    'tests/test_mhc_native_eight_gloo_dp1ep8_sequential_v3.py',
    'cortex/__init__.py','cortex/attention/__init__.py','training/__init__.py'
  ];
  if(reviewedPublicCode){
    // Historical source pins retain their original immutable test recipe.
    // Every NEW reviewed pinned source must include BOTH the source overlap
    // audit and independent free-decoding FIM tests; this eliminates a
    // Cloudflare redeploy for each new CORTEX commit SHA.
    const legacyFour='01566dcc9330c6c548fd920609152f11a8b8f4ff';
    const legacyEight='b74c1769a22d4a50f8dbffade6ebd76ce5b1f79d';
    const legacyNeardup='e1b12348e467cc17b2d26755292b7a51ad96200d';
    const needNeardup=![legacyFour,legacyEight].includes(approved_sha);
    const needFreeFim=needNeardup&&approved_sha!==legacyNeardup;
    roots.push(
      'training/public_upstream_code_corpus.py',
      'training/native_tiny_fim_ablation.py',
      'tests/test_original_public_upstream_code_neural.py',
      ...(needNeardup ? ['training/code_corpus_neardup_audit.py',
                         'tests/test_original_public_code_neardup_audit.py'] : []),
      ...(needFreeFim ? ['training/native_tiny_fim_completion_eval.py',
                         'tests/test_native_tiny_fim_completion_eval.py'] : []),
      ...(approved_sha===legacyFour
         ? [] : ['tests/test_original_public_upstream_code_eight_rank.py']),
      ...['requests','flask','pytest','httpx'].flatMap(id=>[
        'tests/fixtures/upstream_real_code_v1/'+id+'/sample.py',
        'tests/fixtures/upstream_real_code_v1/'+id+'/LICENSE.txt'
      ])
    );
    // The Kaggle bundle is NOT assembled from the runner's import graph:
    // this list is the immutable root inventory. The first original dual
    // T4 script was otherwise absent even though its Python runner called
    // ast.parse() and imported it lazily. Gate new executables by exact
    // reviewed source SHA, preserving the historical 50-test CPU snapshots.
    const realCudaRevisions=new Set([
      '4e3b95795a5cc01cd68a38d6ded33a84d05bc2da',
      '42ee23bbc149f27eb79b5093203725fe574924d3',
      // Real source Tiny DP2 native FSDP2 corrected to the actual
      // MHCResearchHybridTiny.forward ABI (FIM labels, no segment kwarg).
      'ceda59c26fdb5de6f03fa68748f5e4d5c5f7cad4'
    ]);
    if(realCudaRevisions.has(approved_sha))
      roots.push('training/cortex_t4x2_original_source_cuda_gate.py');
    if(approved_sha==='42ee23bbc149f27eb79b5093203725fe574924d3' ||
       approved_sha==='ceda59c26fdb5de6f03fa68748f5e4d5c5f7cad4')
      roots.push('training/native_tiny_gpu_fsdp2_dp2_source_gate.py');
  }
  const installId=String(env.GITHUB_APP_INSTALLATION_ID||'');
  if(!/^[1-9]\d{0,15}$/.test(installId))fail('original-native-installation-invalid');
  const jwt=await makeAppJwt(env);
  const grant=await fetchFn(GITHUB_API+'/app/installations/'+installId+'/access_tokens',{
    method:'POST',redirect:'manual',signal:AbortSignal.timeout(15000),
    headers:{...GH_HEADERS,Authorization:'Bearer '+jwt,
      'Content-Type':'application/json'},
    body:JSON.stringify({repositories:['CORTEX'],permissions:{contents:'read'}})
  });
  if(!grant.ok||grant.redirected)fail('original-native-token-rejected');
  if(Number(grant.headers?.get('content-length')||0)>16000)
    fail('original-native-token-oversized');
  const token=await grant.json();
  if(typeof token?.token!=='string'||token.token.length<20||
    token.permissions?.contents!=='read'||
    Date.parse(token.expires_at)<Date.now()+30000)
    fail('original-native-token-unrestricted');

  const validPath=p=>(/^(?:cortex|training|tests)\/[a-zA-Z0-9_/-]+\.py$/.test(p)||
    (reviewedPublicCode&&/^tests\/fixtures\/upstream_real_code_v1\/(?:requests|flask|pytest|httpx)\/LICENSE\.txt$/.test(p)))&&
    !p.includes('//')&&!p.split('/').includes('..')&&p.length<=195;
  const dirs=['cortex','cortex/attention','training','tests'];
  function dependencies(path,source){
    const dependencies=[];
    const dotted=/(?:^|\n)\s*(?:from|import)\s+((?:cortex|training)(?:\.[A-Za-z0-9_]+)+)\b/g;
    for(const match of source.matchAll(dotted)) {
      const file=match[1].replace(/\./g,'/')+'.py';
      if(validPath(file))dependencies.push(file);
    }
    const current=path.slice(0,path.lastIndexOf('/'));
    const relative=/(?:^|\n)\s*from\s+(\.{1,2})([A-Za-z0-9_.]*)\s+import\s+/g;
    for(const match of source.matchAll(relative)){
      if(!['cortex','cortex/attention','training'].includes(current))continue;
      const dir=match[1]==='..'?current.slice(0,current.lastIndexOf('/')):current;
      if(!dir||!match[2])continue;
      const file=dir+'/'+match[2].replace(/\./g,'/')+'.py';
      if(validPath(file))dependencies.push(file);
    }
    return dependencies;
  }
  const sources=new Map();
  const requested=new Set(roots);
  let byteCount=0;
  async function getOne(file){
    if(!validPath(file))fail('original-native-source-unsafe-path');
    const [owner,repo]=github_repo.split('/');
    const path=file.split('/').map(encodeURIComponent).join('/');
    const u=GITHUB_API+'/repos/'+owner+'/'+repo+'/contents/'+path+
      '?ref='+approved_sha;
    const r=await fetchFn(u,{
      method:'GET',redirect:'manual',signal:AbortSignal.timeout(20000),
      headers:{...GH_HEADERS,Authorization:'Bearer '+token.token},
    });
    if(!r.ok||r.redirected)fail('original-native-source-unavailable-'+r.status);
    if(Number(r.headers?.get('content-length')||0)>500000)
      fail('original-native-source-response-too-large');
    const body=await r.json();
    if(body?.type!=='file'||body.encoding!=='base64'||
      !Number.isSafeInteger(body.size)||body.size<1||body.size>300000||
      !/^[a-f0-9]{40}$/.test(body.sha||'')||
      typeof body.content!=='string')
      fail('original-native-source-size-or-blob-denied');
    const bytes=b64bytes(body.content);
    if(bytes.length!==body.size)fail('original-native-source-length-mismatch');
    const header=new TextEncoder().encode('blob '+bytes.length+'\0');
    const hash=new Uint8Array(await crypto.subtle.digest('SHA-1',
      concat(header,bytes)));
    const hex=[...hash].map(n=>n.toString(16).padStart(2,'0')).join('');
    if(hex!==body.sha)fail('original-native-source-git-sha-failed');
    let source;
    try{source=new TextDecoder('utf-8',{fatal:true}).decode(bytes);}
    catch{fail('original-native-source-nonutf8');}
    if(source.includes('\0'))fail('original-native-source-null-byte');
    return {path:file,sha:hex,source,bytes:bytes.length};
  }

  /** Bulk immutable Git-object read for reviewed public-code CI.
   * Cloudflare Workers Free permits 50 external subrequests per invocation;
   * 4 additional real upstream code and license blobs plus transitive model
   * modules would exceed that limit if fetched one REST URL per blob.
   * This path packs six exact Git objects into ONE GraphQL subrequest;
   * each Git blob is independently SHA-1 verified afterward. No public raw
   * access, no branch fallback, no token to notebook, no arbitrary path.
   */
  async function getGraphQLBatch(files){
    if(!reviewedPublicCode||!Array.isArray(files)||files.length<1||
       files.length>6||files.some(p=>!validPath(p)))
      fail('original-native-graphql-unsafe-batch');
    const [owner,name]=github_repo.split('/');
    const fields=files.map((file,i)=>(
      'f'+i+': object(expression:'+JSON.stringify(approved_sha+':'+file)+
      ') { ... on Blob { oid byteSize isBinary isTruncated text } }'
    )).join('\n');
    const query='query{repository(owner:'+JSON.stringify(owner)+
       ',name:'+JSON.stringify(name)+'){'+fields+'}}';
    const response=await fetchFn(GITHUB_API.replace(/\/$/,'')+'/graphql',{
      method:'POST',redirect:'manual',signal:AbortSignal.timeout(25000),
      headers:{...GH_HEADERS,Authorization:'Bearer '+token.token,
        'Content-Type':'application/json'},
      body:JSON.stringify({query}),
    });
    if(!response.ok||response.redirected)
      fail('original-native-graphql-http-'+response.status);
    if(Number(response.headers?.get('content-length')||0)>1800000)
      fail('original-native-graphql-response-oversized');
    const result=await response.json();
    if(!result||!result.data?.repository||
       (Array.isArray(result.errors)&&result.errors.length>0))
      fail('original-native-graphql-invalid-query-result');
    const fetched=[];
    for(let i=0;i<files.length;i++){
      const obj=result.data.repository['f'+i];
      if(!obj||!Number.isSafeInteger(obj.byteSize)||
         obj.byteSize<1||obj.byteSize>300000||
         obj.isBinary!==false||obj.isTruncated===true||
         typeof obj.text!=='string'||
         !/^[0-9a-f]{40}$/.test(obj.oid||''))
        fail('original-native-graphql-source-not-complete');
      const bytes=new TextEncoder().encode(obj.text);
      if(bytes.length!==obj.byteSize||obj.text.includes('\0'))
        fail('original-native-graphql-source-size-or-utf8');
      const header=new TextEncoder().encode('blob '+bytes.length+'\0');
      const actual=new Uint8Array(await crypto.subtle.digest('SHA-1',
        concat(header,bytes)));
      const hex=[...actual].map(n=>n.toString(16).padStart(2,'0')).join('');
      if(hex!==obj.oid)
        fail('original-native-graphql-original-git-blob-mismatch');
      fetched.push({
        path:files[i],sha:hex,source:obj.text,bytes:bytes.length
      });
    }
    return fetched;
  }

  // Snapshot all transitive original CORTEX Python imports from a single
  // commit; no branch checkout, public raw fallback, pip install or notebook
  // Internet needed. Concurrency is bounded to six provider requests.
  while(true){
    const next=[...requested].filter(x=>!sources.has(x)).slice(0,6);
    if(next.length===0)break;
    if(requested.size>(reviewedPublicCode?120:90))fail('original-native-import-closure-too-large');
    const fetched=reviewedPublicCode
      ? await getGraphQLBatch(next)
      : await Promise.all(next.map(getOne));
    for(const item of fetched){
      sources.set(item.path,item);
      byteCount+=item.bytes;
      if(byteCount>1800000)fail('original-native-total-bytes-over-budget');
      for(const path of dependencies(item.path,item.source))
        requested.add(path);
    }
  }
  if(sources.size<22||sources.size>(reviewedPublicCode?120:90)||
     !sources.has('training/mhc_dp2ep2_native_checkpoint.py')||
     sources.get('training/mhc_dp2ep2_native_checkpoint.py').bytes<125000||
     !sources.has('tests/test_mhc_original_four_rank_repo_heldout_cold_resume.py')||
     !sources.has('tests/test_mhc_original_eight_rank_repo_heldout_cold_resume.py'))
    fail('original-native-full-2d-import-graph-incomplete');
  return {
    approved_sha,
    file_count:sources.size,
    total_bytes:byteCount,
    files:[...sources.values()].sort((a,b)=>a.path.localeCompare(b.path))
      .map(x=>({path:x.path,sha:x.sha,source:x.source}))
  };
}
