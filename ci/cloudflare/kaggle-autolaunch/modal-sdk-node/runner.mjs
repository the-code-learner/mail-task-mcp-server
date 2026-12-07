/**
 * Modal SDK runner. Node 22+, modal@0.12.0. NEVER import into Cloudflare
 * Workers: Modal uses gRPC over outbound HTTP/2, unsupported in workerd.
 *
 * The only external secret inputs are process environment bindings.
 * Source is a SHA-256 verified private Python script, supplied by a trusted
 * Worker after GitHub App pinned-commit retrieval. No GitHub token goes here.
 */
import { createHash } from 'node:crypto';

const ID = /^[a-z][a-z0-9-]{2,43}$/;
const SHA = /^[a-f0-9]{40}$/;
const SHA256 = /^[a-f0-9]{64}$/;
const APP = 'cortex-24b-compute';
const MAX_SOURCE_BYTES = 128 * 1024;
const REPO = 'the-code-learner/CORTEX';
const WORKSPACES = Object.freeze({
  'modal-primary': ['MODAL_TOKEN_ID','MODAL_TOKEN_SECRET'],
  'modal-secondary': ['MODAL_TOKEN_ID_2','MODAL_TOKEN_SECRET_2'],
});
export const SDK_VERSION = '0.12.0';

export function sanitizeModalJob(job, policy = {}) {
  const deny = reason => { throw new Error('modal-sdk-denied:' + reason); };
  if (!job || typeof job !== 'object' || Array.isArray(job)) deny('invalid-job');
  const {jobId, projectId, repo, commitSha, sourcePath, source, sourceSha256,
    workspace, profile, timeoutSeconds} = job;
  if (!ID.test(jobId||'') || projectId !== 'cortex-24b') deny('job-identity');
  if (repo !== REPO || !SHA.test(commitSha||'') ||
      typeof sourcePath !== 'string' || sourcePath.length > 200 ||
      !/^(?!.*(?:^|\/)\.{1,2}(?:\/|$))[A-Za-z0-9_./-]+\.py$/.test(sourcePath) ||
      sourcePath.includes('//')) deny('unapproved-source');
  if (typeof source !== 'string' || !source || source.includes('\0'))
    deny('invalid-python');
  const bytes = Buffer.byteLength(source,'utf8');
  if (bytes < 1 || bytes > MAX_SOURCE_BYTES) deny('oversized-source');
  const digest = createHash('sha256').update(source,'utf8').digest('hex');
  if (!SHA256.test(sourceSha256||'') || digest !== sourceSha256)
    deny('source-digest-mismatch');
  if (!Object.hasOwn(WORKSPACES,workspace)) deny('unknown-workspace');
  if (!Number.isInteger(timeoutSeconds) ||
      timeoutSeconds < 60 || timeoutSeconds > 3600) deny('timeout');
  if (profile !== 'cpu' && profile !== 't4') deny('profile');
  if (profile === 't4') {
    // GPU remains off unless independent billing verification and the D1
    // budget reservation have BOTH occurred.
    if (policy.gpuEnabled !== true ||
        policy.verifiedBudgetReservation !== true ||
        !Number.isInteger(job.maxCostCents) || job.maxCostCents < 1 ||
        !Number.isInteger(job.estimatedCostCents) ||
        job.estimatedCostCents < 1 ||
        job.estimatedCostCents > job.maxCostCents) deny('gpu-budget-unverified');
  }
  return {...job, sourceSha256:digest, timeoutMs:timeoutSeconds * 1000};
}

export function credentialNames(workspace) {
  if (!Object.hasOwn(WORKSPACES,workspace)) throw new Error('modal-sdk-unknown-workspace');
  return WORKSPACES[workspace].slice();
}

export function createModalSdkRunner({ModalClient,env,policy={}}) {
  if (typeof ModalClient !== 'function') throw new TypeError('ModalClient required');
  if (!env || typeof env !== 'object') throw new TypeError('env required');
  function clientFor(workspace) {
    const [idName,secretName] = credentialNames(workspace);
    const tokenId = env[idName],tokenSecret = env[secretName];
    if (typeof tokenId !== 'string' || tokenId.length < 8 ||
        typeof tokenSecret !== 'string' || tokenSecret.length < 8)
      throw new Error('modal-sdk-credentials-unavailable:' + workspace);
    return new ModalClient({tokenId,tokenSecret,
      timeoutMs:15000,maxRetries:0,logLevel:'error'});
  }

  async function submit(raw) {
    const job = sanitizeModalJob(raw,policy);
    const client = clientFor(job.workspace);
    let sandbox;
    try {
      // Sandbox name provides a provider-side idempotency key.
      try {
        sandbox = await client.sandboxes.fromName(APP,job.jobId,{includeTerminated:true});
      } catch (e) {
        if (e?.name !== 'NotFoundError' && e?.code !== 'NOT_FOUND') throw e;
      }
      if (sandbox) return {state:'EXISTS',jobId:job.jobId,workspace:job.workspace,
        sandboxId:sandbox.sandboxId,sourceSha256:job.sourceSha256};
      const app = await client.apps.fromName(APP,{createIfMissing:true});
      const image = client.images.fromRegistry(job.profile==='cpu'
        ? 'python:3.11-slim'
        : 'pytorch/pytorch:2.5.1-cuda12.1-cudnn9-runtime');
      const options={
        name:job.jobId, timeoutMs:job.timeoutMs,
        cpu:1, memoryMiB:2048,blockNetwork:true,
        tags:{project:'cortex-24b',workspace:job.workspace},
      };
      if (job.profile==='t4') options.gpu='T4';
      sandbox=await client.sandboxes.create(app,image,options);
      // A failure after create is UNCERTAIN, never auto-retry a GPU job.
      try {
        await sandbox.filesystem.writeText(job.source,'/tmp/cortex_source.py');
        const command = 'python -u /tmp/cortex_source.py > /tmp/cortex_stdout.log 2> /tmp/cortex_stderr.log; result=$?; printf "%s" "$result" > /tmp/cortex_exit_code; exit "$result"';
        await sandbox.exec(['sh','-c',command],{timeoutMs:job.timeoutMs});
      } catch {
        const err=new Error('modal-sdk-launch-uncertain');
        err.sandboxId=sandbox.sandboxId;
        throw err;
      }
      return {state:'SUBMITTED',jobId:job.jobId,workspace:job.workspace,
        sandboxId:sandbox.sandboxId,sourceSha256:job.sourceSha256};
    } finally {
      try { sandbox?.detach?.(); } catch {}
      client.close?.();
    }
  }

  async function status({workspace,sandboxId}) {
    if (!/^sb-[a-zA-Z0-9-]{3,100}$/.test(sandboxId||''))
      throw new Error('modal-sdk-invalid-sandbox-id');
    const client=clientFor(workspace);
    try {
      const sandbox=await client.sandboxes.fromId(sandboxId);
      let exitText=null;
      try {
        exitText=await sandbox.filesystem.readText('/tmp/cortex_exit_code');
      } catch(e) {
        if (e?.name !== 'SandboxFilesystemNotFoundError' &&
            e?.code !== 'NOT_FOUND') throw e;
      }
      if (exitText!==null) {
        const n=Number(String(exitText).trim());
        if (!Number.isInteger(n) || n<0 || n>255)
          return {state:'UNCERTAIN',sandboxId,reason:'invalid-exit-code'};
        // Release resources promptly on the next poll.
        let terminated=false;
        try {await sandbox.terminate();terminated=true;} catch {}
        return {state:n===0?'COMPLETE':'FAILED',sandboxId,exitCode:n,terminated};
      }
      const exit=await sandbox.poll();
      return {state:exit===null?'RUNNING':'UNCERTAIN',sandboxId,
        reason:exit===null?undefined:'sandbox-exited-without-status-file'};
    } finally {client.close?.();}
  }
  return {submit,status};
}
