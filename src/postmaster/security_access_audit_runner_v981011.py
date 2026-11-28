"""Explicit browser-run Access checks: fixed same-origin GET probes only.

No remote URL from a user-provided hostname is fetched by Postmaster.
The browser deliberately omits credentials for one request and includes its
ordinary same-origin session for a comparison request. Tokenized URLs always
contain invalid placeholders so no recipient click/open/download is generated.
Results are observational evidence, NEVER a Cloudflare policy certification.
"""
from __future__ import annotations

import json
from .security_access_audit_v98109 import ROUTES
from .security_access_audit_probe_v981012 import PUBLIC_AUDIT_MARKER

_SAFE_PROBES = {
    "/": "/",
    "/dashboard/*": "/dashboard/view/system",
    "/mcp*": "/mcp",
    "/health*": "/health",
    "/files/*": "/files/__postmaster_audit_invalid_file__",
    "/t/c/*": "/t/c/{installation-private-audit-token}",
    "/track/open/*": "/track/open/__postmaster_audit_invalid_token__.gif",
    "/t/i/*": "/t/i/__postmaster_audit_invalid_token__",
    "/api/amp/*": "/api/amp/__postmaster_audit_invalid_token__",
}
AUDIT_PROBES: tuple[dict[str, str], ...] = tuple(
    {"family": path, "path": _SAFE_PROBES[path], "baseline": baseline}
    for path, _description, baseline in ROUTES
)

AUDIT_SCRIPT = r"""<script id="postmaster-access-audit-v981011">
(() => {
  'use strict';
  const tests = __POSTMASTER_AUDIT_PROBES__;
  const MAX_MS = 4000;
  let lastReport = null;
  let running = false;

  // Intentionally bounded, same-origin, anonymous vs current-session requests.
  // No form-entered hostname can become a network destination.
  async function probe(path, credentials) {
    const ctrl = new AbortController();
    const timeout = setTimeout(() => ctrl.abort(), MAX_MS);
    try {
      const url = new URL(path, location.origin);
      const res = await fetch(url.href, {
        method:'GET', mode:'same-origin', credentials,
        redirect:'manual', cache:'no-store',
        referrerPolicy:'no-referrer', signal:ctrl.signal
      });
      // Do not download emails, files, streams, login pages or image bytes.
      if (res.body) res.body.cancel().catch(() => {});
      if (res.type === 'opaqueredirect') return {kind:'redirect',status:null,originMarker:false};
      if (res.type === 'opaque') return {kind:'opaque',status:null,originMarker:false};
      const status = res.status;
      const originMarker = (
        res.headers.has('x-postmaster-fragment') ||
        res.headers.has('x-postmaster-webgui') ||
        res.headers.has('x-postmaster-webgui-design')
      );
      const kind = status === 401 || status === 403 ? 'denied' :
        status === 404 || status === 405 || status === 410 ? 'missing' :
        status >= 200 && status < 300 ? 'success' :
        status >= 300 && status < 400 ? 'redirect' : 'error';
      const auditMarker = res.headers.get('x-postmaster-audit-probe')==='tc-v1';
      return {kind,status,originMarker,auditMarker};
    } catch (err) {
      return {kind:ctrl.signal.aborted ? 'timeout' : 'network_error',
        status:null,originMarker:false};
    } finally {
      clearTimeout(timeout);
    }
  }

  function classify(item, expectedPublic) {
    const anon=item.anonymous, auth=item.authorized;
    if (expectedPublic) {
      if(anon.kind==='denied' || anon.kind==='redirect'){
        return {level:'warning',label:'Public callback may be blocked',
          note:'Anonymous request was denied or redirected; verify a valid disposable token.'};
      }
      if(item.family==='/t/c/*' && anon.kind==='success' &&
          anon.status===204 && anon.auditMarker){
        return {level:'likely',label:'Synthetic public link probe confirmed',
          note:'The public /t/c/* test handler responded without cookies. No tracking, recipient, file or real link was used; real tracked links need separate validation.'};
      }
      if(anon.kind==='success'){
        return {level:'neutral',label:'Anonymous HTTP response observed',
          note:'The response may come from an intermediate proxy; real capabilities still need separate validation.'};
      }
      return {level:'unknown',label:'Public access not established',
        note:'Invalid test token, missing route, HTTP error or network failure.'};
    }
    if (anon.kind==='success' && anon.originMarker) {
      return {level:'warning',label:'Origin exposed without credentials',
        note:'Origin application marker was returned on an anonymous success response.'};
    }
    if (anon.kind==='success'){
      return {level:'warning',label:'Possible exposure (HTTP 2xx)',
        note:'May also be an identity-provider page; response body was not read.'};
    }
    if ((anon.kind==='denied' || anon.kind==='redirect') &&
        auth.kind==='success' && auth.originMarker) {
      return {level:'likely',label:'Likely authentication gate',
        note:'Anonymous request denied/redirected; authorized request reached Postmaster. Provider not independently proven.'};
    }
    if (anon.kind==='denied' || anon.kind==='redirect') {
      return {level:'neutral',label:'Anonymous request denied / redirected',
        note:'The responsible gateway and authorized functionality have not been verified.'};
    }
    return {level:'unknown',label:'Protection not verified',
      note:'404/405, timeout, network error or another ambiguous response.'};
  }

  function statusLabel(result) {
    if(result.status!==null)return 'HTTP '+result.status +
      (result.auditMarker?' · Synthetic audit probe':(result.originMarker?' · Postmaster marker':''));
    return ({
      redirect:'Redirect (not followed)',opaque:'Opaque',
      timeout:'Timed out',network_error:'Network/CORS failure'
    })[result.kind] || 'Unverified';
  }

  function display(row,item) {
    if(!row)return;
    const cell=row.querySelector('[data-pm-audit-result]');
    if(!cell)return;
    const headline=document.createElement('strong');
    headline.className='pm-audit-result pm-audit-'+item.verdict.level;
    headline.textContent=item.verdict.label;
    const anon=document.createElement('div');
    anon.className='small muted';
    anon.textContent='Anonymous: '+statusLabel(item.anonymous);
    const auth=document.createElement('div');
    auth.className='small muted';
    auth.textContent='With session: '+statusLabel(item.authorized);
    const note=document.createElement('div');
    note.className='small muted';
    note.textContent=item.verdict.note;
    cell.replaceChildren(headline,anon,auth,note);
  }

  function currentHost(form) {
    const raw=(form.querySelector('input[name="audit_hostname"]')?.value||'')
      .trim().toLowerCase();
    if(!raw)return location.hostname.toLowerCase();
    if(!/^[a-z0-9.-]{1,253}$/.test(raw) || raw.includes('..'))return null;
    return raw.endsWith('.')?raw.slice(0,-1):raw;
  }

  document.addEventListener('click', async event => {
    const btn=event.target.closest?.('[data-pm-audit-run]');
    if(!btn || running)return;
    const panel=btn.closest('#postmaster-access-audit');
    const form=panel?.querySelector('form[data-pm-audit-form]');
    const live=panel?.querySelector('[data-pm-audit-status]');
    const download=panel?.querySelector('[data-pm-audit-download]');
    if(!panel || !form || !live || !download)return;
    const requested=currentHost(form);
    const here=location.hostname.toLowerCase().replace(/\.$/,'');
    if(!requested || requested!==here){
      live.textContent='Audit not started: the configured hostname must match this WebUI hostname. Open Postmaster on the intended hostname; arbitrary remote hosts are never probed.';
      return;
    }
    if(location.protocol!=='https:'){
      live.textContent='Audit not started: use Postmaster over HTTPS to test the external Access gateway.';
      return;
    }
    // The installation token is only in the authenticated Settings
    // fragment. This globally served JavaScript contains no real token.
    const privateTcProbe=panel.dataset.pmAuditTcProbe||'';
    if(!/^\/t\/c\/[A-Za-z0-9_-]{43}$/.test(privateTcProbe)){
      live.textContent='Audit not started: installation-specific synthetic token is unavailable. Check private persistent storage permissions.';
      return;
    }
    // Explicit user gesture authorizes fixed GETs and one stateless token.
    running=true;btn.disabled=true;download.hidden=true;lastReport=null;
    const declared=new Set([...form.querySelectorAll('input[name="audit_public"]:checked')]
      .map(input=>input.value));
    const provider=form.querySelector('select[name="audit_provider"]')?.value||'other';
    panel.querySelectorAll('tr[data-pm-audit-route]').forEach(row=>{
      const field=row.querySelector('[data-pm-audit-expected]');
      if(field)field.textContent=declared.has(row.dataset.pmAuditRoute)
        ?'Public (declared)':'Access required (declared)';
    });
    const report={
      version:1,createdAt:new Date().toISOString(),hostname:here,provider,
      scope:'Browser-origin only; not a full Cloudflare policy or origin-bypass certification',
      method:'GET', tokenType:'synthetic /t/c/* probe; invalid placeholders elsewhere',credentials:'omit and same-origin',
      checks:[]
    };
    let completed=0;
    live.textContent='Running credential-free and authenticated checks… 0/'+tests.length;
    try{
      // Bounded at three route pairs at a time; each request has a 4s timeout.
      for(let i=0;i<tests.length;i+=3){
        await Promise.all(tests.slice(i,i+3).map(async test=>{
          const actualPath=test.family==='/t/c/*'?privateTcProbe:test.path;
          const [anonymous,authorized]=await Promise.all([
            probe(actualPath,'omit'),probe(actualPath,'same-origin')
          ]);
          const expectedPublic=declared.has(test.family);
          const item={
            family:test.family,
            probe:test.family==='/t/c/*'?'/t/c/{private-audit-token}':test.path,
            expected:expectedPublic?'public':'protected',
            anonymous,authorized
          };
          item.verdict=classify(item,expectedPublic);
          report.checks.push(item);
          display([...panel.querySelectorAll('tr[data-pm-audit-route]')]
            .find(row=>row.dataset.pmAuditRoute===test.family),item);
          completed++;
          live.textContent='Running checks… '+completed+'/'+tests.length;
        }));
      }
      report.checks.sort((a,b)=>tests.findIndex(x=>x.family===a.family)-
        tests.findIndex(x=>x.family===b.family));
      lastReport=report;
      download.hidden=false;
      const warnings=report.checks.filter(x=>x.verdict.level==='warning').length;
      live.textContent='Audit complete: '+completed+' route families checked; '+
        warnings+' require attention. This is a browser-based sample, NOT a certified security audit.';
    } finally {
      running=false;btn.disabled=false;
    }
  });

  document.addEventListener('click', event=>{
    const btn=event.target.closest?.('[data-pm-audit-download]');
    if(!btn || !lastReport)return;
    // The report contains only anonymized probe templates and HTTP
    // outcomes. No installation token, cookies, redirects or body bytes.
    const blob=new Blob([JSON.stringify(lastReport,null,2)+'\n'],
      {type:'application/json'});
    const url=URL.createObjectURL(blob);
    const link=document.createElement('a');
    link.href=url;
    link.download='postmaster-access-audit-'+lastReport.createdAt.slice(0,10)+'.json';
    document.body.append(link);link.click();link.remove();
    setTimeout(()=>URL.revokeObjectURL(url),0);
  });
})();
</script>""".replace(
    "__POSTMASTER_AUDIT_PROBES__", json.dumps(AUDIT_PROBES, ensure_ascii=True)
)

__all__ = ["AUDIT_PROBES", "AUDIT_SCRIPT"]
