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
