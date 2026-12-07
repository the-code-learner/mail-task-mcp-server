import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,verify} from 'node:crypto';
import {makeAppJwt,fetchPinnedPrivateGitHubPython} from './github-app-source.mjs';
import {getPinnedPython} from './compute-mcp.mjs';

const REPO='the-code-learner/CORTEX';
const SHA='a'.repeat(40);
const PATH='ci/kaggle/private_test.py';
const SOURCE="print('private CORTEX test')\n";
const {privateKey,publicKey}=generateKeyPairSync('rsa',{modulusLength:2048});
const pemPkcs1=privateKey.export({format:'pem',type:'pkcs1'}).toString();
const pemPkcs8=privateKey.export({format:'pem',type:'pkcs8'}).toString();

function env(pem=pemPkcs1) {
  return {
    GITHUB_APP_ID:'123456',GITHUB_APP_INSTALLATION_ID:'43210',
    GITHUB_APP_ALLOWED_REPO:REPO,GITHUB_APP_PRIVATE_KEY:pem,
  };
}
const params={github_repo:REPO,approved_sha:SHA,source_path:PATH};
function validJob(){
  return {job_id:'cortex-private-test',project_id:'cortex-24b',approved_sha:SHA,
    source_path:PATH,provider:'kaggle',profile:'cpu',state:'QUEUED',
    timeout_seconds:120,planned_gpu_seconds:0};
}
function validProject() {
  return {project_id:'cortex-24b',github_repo:REPO,approved_sha:SHA,
    enabled:1,allow_internet:0,allow_modal:0,max_kaggle_gpu_seconds:0};
}
function fakeGitHub({badHash=false}={}){
  const byte=Buffer.from(SOURCE,'utf8');
  const hash=createHash('sha1').update('blob '+byte.length+'\0').update(byte).digest('hex');
  const seen=[];
  const fetchFn=async (url,options)=>{
    seen.push({url,method:options.method,authorization:options.headers.Authorization});
    if (url.endsWith('/access_tokens')) {
      assert.equal(options.method,'POST');
      assert.deepEqual(JSON.parse(options.body),{
        repositories:['CORTEX'],permissions:{contents:'read'},
      });
      const jwt=options.headers.Authorization.replace(/^Bearer /,'');
      const parts=jwt.split('.');
      assert.equal(parts.length,3);
      assert.equal(verify('RSA-SHA256',Buffer.from(parts[0]+'.'+parts[1]),
        publicKey,Buffer.from(parts[2],'base64url')),true);
      return new Response(JSON.stringify({
        token:'ghs_test_not_a_real_secret_xxxxxxxxx',
        expires_at:new Date(Date.now()+3600_000).toISOString(),
        permissions:{contents:'read'},
      }),{status:201,headers:{'Content-Type':'application/json'}});
    }
    assert.equal(url,'https://api.github.com/repos/the-code-learner/CORTEX/contents/'+PATH+'?ref='+SHA);
    assert.equal(options.method,'GET');
    assert.equal(options.headers.Authorization,'Bearer ghs_test_not_a_real_secret_xxxxxxxxx');
    return new Response(JSON.stringify({
      type:'file', encoding:'base64', content:byte.toString('base64'),
      size:byte.length, sha:badHash?'0'.repeat(40):hash,
    }),{status:200,headers:{'Content-Type':'application/json'}});
  };
  return {fetchFn,seen};
}

test('GitHub PKCS#1 and PKCS#8 keys create verifiable RS256 JWTs',async()=>{
  for (const pem of [pemPkcs1,pemPkcs8]) {
    const jwt=await makeAppJwt(env(pem));
    const [h,p,s]=jwt.split('.');
    assert.deepEqual(JSON.parse(Buffer.from(h,'base64url').toString('utf8')),
      {alg:'RS256',typ:'JWT'});
    assert.equal(JSON.parse(Buffer.from(p,'base64url').toString('utf8')).iss,'123456');
    assert.equal(verify('RSA-SHA256',Buffer.from(h+'.'+p),
      publicKey,Buffer.from(s,'base64url')),true);
  }
});

test('Private read requests a restricted installation token and checks Git SHA-1 blob',async()=>{
  const mock=fakeGitHub();
  const result=await fetchPinnedPrivateGitHubPython(params,env(),mock.fetchFn);
  assert.equal(result,SOURCE);
  assert.equal(mock.seen.length,2);
  assert.equal(mock.seen[0].url,'https://api.github.com/app/installations/43210/access_tokens');
  assert.equal(mock.seen[1].url.includes('raw.githubusercontent.com'),false);
});

test('Fail closed on mismatched allowlist and never access network',async()=>{
  const mock=fakeGitHub();
  await assert.rejects(
    fetchPinnedPrivateGitHubPython(params,{...env(),GITHUB_APP_ALLOWED_REPO:'elsewhere/repo'},mock.fetchFn),
    /repo-not-explicitly-allowlisted/);
  assert.equal(mock.seen.length,0);
});

test('Fail closed on altered or inconsistent Git blob',async()=>{
  const mock=fakeGitHub({badHash:true});
  await assert.rejects(
    fetchPinnedPrivateGitHubPython(params,env(),mock.fetchFn),
    /blob-hash-mismatch/);
  assert.equal(mock.seen.length,2);
});

test('CORTEX dispatcher never falls back to public raw when credentials missing',async()=>{
  let called=0;
  await assert.rejects(
    getPinnedPython(validJob(),validProject(),async()=>{called++;throw Error('must not fetch');},
      {GITHUB_APP_ALLOWED_REPO:REPO}),
    /missing-github-app-installation/);
  assert.equal(called,0);
});

test('Dispatcher accepts approved pinned private source',async()=>{
  const mock=fakeGitHub();
  const result=await getPinnedPython(validJob(),validProject(),mock.fetchFn,env());
  assert.equal(result,SOURCE);
  assert.equal(mock.seen.length,2);
});
