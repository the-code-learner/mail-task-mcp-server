"""Provider-neutral Access route inventory, planning and browser audit UI.

The initial GET preview makes no network requests. The explicit Run audit
button issues fixed credential-free and normal-session same-origin GET probes
from the *browser*; the Postmaster server never fetches a supplied hostname.
No Cloudflare API changes, settings persistence or credential collection.
"""
from __future__ import annotations

import re
from html import escape
from typing import Any
from urllib.parse import urlsplit

from starlette.requests import Request
from .security_access_audit_probe_v981012 import get_synthetic_probe_path


ROUTES: tuple[tuple[str, str, str], ...] = (
    ("/", "WebGUI / authenticated control plane", "protected"),
    ("/dashboard/*", "Mail, settings, Files, previews, uploads and diagnostics", "protected"),
    ("/mcp*", "MCP transport and client endpoints", "protected"),
    ("/health*", "Health / diagnostics (if exposed)", "protected"),
    ("/files/*", "Legacy signed file URL (NOT needed by tracked downloads)", "protected"),
    ("/t/c/*", "Tracked links and terminal Stored File downloads", "public"),
    ("/track/open/*", "Email open pixels (optional externally accessible feature)", "conditional"),
    ("/t/i/*", "Hosted email images and image-based open tracking", "conditional"),
    ("/api/amp/*", "AMP-for-Email callbacks", "conditional"),
)
_PUBLIC_CHOICES = tuple(x[0] for x in ROUTES if x[2] != "protected")
_HOSTNAME = re.compile(r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")
_PROVIDER_LABELS = {
    "cloudflare": "Cloudflare Access",
    "other": "Other identity-aware proxy",
    "none": "No external access protection",
}


def _hostname(value: str) -> str:
    """Display only a safe hostname, never trust it as a network destination."""
    candidate = str(value or "").strip().lower()
    if not _HOSTNAME.fullmatch(candidate) or ".." in candidate or "." not in candidate:
        return ""
    parsed = urlsplit("https://" + candidate)
    return candidate if parsed.hostname == candidate else ""


def runtime_route_inventory(request: Request, *, limit: int = 256) -> list[tuple[str, str]]:
    """List actual runtime-registered routes without invoking their handlers.

    Bounded to avoid expensive introspection on unexpected or nested ASGI
    applications. Does not assume that route definitions prove edge protection.
    """
    app = request.scope.get("app")
    router = getattr(app, "router", None)
    found: set[tuple[str, str]] = set()

    def walk(routes: Any, prefix: str, depth: int) -> None:
        if depth > 5 or len(found) >= limit or not routes:
            return
        for route in routes:
            if len(found) >= limit:
                break
            part = str(getattr(route, "path", "") or "")
            full = (prefix.rstrip("/") + "/" + part.lstrip("/")) if prefix else (part or "/")
            if full == "":
                full = "/"
            methods = getattr(route, "methods", None)
            if methods:
                found.add((full, ", ".join(sorted(str(method) for method in methods))))
            else:
                found.add((full, "Mounted / ASGI"))
            children = getattr(route, "routes", None)
            if children is None:
                children = getattr(getattr(route, "app", None), "routes", None)
            if children:
                walk(children, full, depth + 1)

    walk(getattr(router, "routes", None), "", 0)
    return sorted(found, key=lambda entry: (entry[0].casefold(), entry[1]))


def access_audit_panel(request: Request) -> str:
    """Render a bounded access plan plus optional browser-run security samples.

    The preview is a local GET form. Explicit browser probes never make
    server-side network connections, follow redirects, or modify policies.
    """
    q = request.query_params
    provider = str(q.get("audit_provider") or "cloudflare").strip().lower()
    if provider not in _PROVIDER_LABELS:
        provider = "other"
    raw_host = str(q.get("audit_hostname") or "").strip()
    host = _hostname(raw_host)
    has_preview = str(q.get("audit_preview") or "") == "1"
    selected = set(q.getlist("audit_public"))
    if not has_preview:
        selected = {"/t/c/*"}
    selected.intersection_update(_PUBLIC_CHOICES)
    hostname_note = (
        '<p class="small muted">The preview is local. Run audit only tests '
        'the current WebUI hostname from your browser, never an arbitrary host.</p>'
        if host else
        '<p class="small muted">Use a public hostname such as '
        '<code>postmaster.example.com</code>, without a scheme or path. '
        'Leave blank to use the current WebUI hostname. No Access tokens '
        'or API credentials are needed.</p>'
    )
    options = "".join(
        '<option value="' + k + '"' + (' selected' if k == provider else '') + '>'
        + escape(v) + '</option>'
        for k, v in _PROVIDER_LABELS.items()
    )
    checks = "".join(
        '<label><input type="checkbox" name="audit_public" value="' + escape(path, quote=True) + '"'
        + (" checked" if path in selected else "") + '> <code>' + escape(path)
        + '</code> — ' + escape(detail) + '</label>'
        for path, detail, _ in ROUTES if path in _PUBLIC_CHOICES
    )
    rows = []
    for path, description, baseline in ROUTES:
        declaration = "Public (declared)" if path in selected else "Access required (declared)"
        note = (
            "Required for tracked file delivery" if path == "/t/c/*" else
            "Optional feature: public access exposes the callback" if baseline == "conditional" else
            "Legacy signed endpoint; tracked file downloads do not need it" if path == "/files/*" else
            "Authenticated control plane"
        )
        rows.append(
            '<tr data-pm-audit-route="' + escape(path, quote=True) + '">'
            '<td><code>' + escape(path) + '</code></td>'
            '<td>' + escape(description) + '</td>'
            '<td data-pm-audit-expected>' + escape(declaration) + '</td>'
            '<td>' + escape(note) + '</td>'
            '<td data-pm-audit-result>Not tested</td></tr>'
        )
    warning = (
        '<p class="small muted">These GET samples do not prove that Cloudflare '
        'Access, another proxy, DNS, the Tunnel, or the origin firewall rules '
        'are correct. Redirects and 401/403 may be issued by a gateway or the '
        'origin; 404/405 on invalid tokens cannot prove public delivery. '
        'Separately verify anonymous mutating methods (without real actions), '
        'authorized clients, alternate origins/ports and one disposable valid '
        'tracked link. No security certification is produced.</p>'
    )
    inventory = runtime_route_inventory(request)
    inventory_markup = (
        '<details class="pm-audit-route-inventory"><summary>Runtime HTTP route inventory ('
        + str(len(inventory)) + ' registered entries)</summary>'
        + ('<p class="small muted">These routes are registered by the live runtime. '
           'This listing does not test Cloudflare policies, other hostnames or '
           'direct-origin reachability.</p><div class="scroll"><table><thead>'
           '<tr><th>Registered path</th><th>Methods</th></tr></thead><tbody>'
           + ''.join('<tr><td><code>' + escape(path) + '</code></td><td>'
                     + escape(methods) + '</td></tr>' for path, methods in inventory)
           + '</tbody></table></div>' if inventory else
           '<p class="small muted">Runtime route inventory unavailable '
           'in this view; only the route-family checklist is shown.</p>')
        + '</details>'
    )
    return (
        '<section class="v985-settings-card" id="postmaster-access-audit" '
        'data-pm-audit-tc-probe="' + escape(get_synthetic_probe_path(), quote=True) + '">'

        '<h3>External access security audit — controlled browser checks</h3>'
        '<p>Independent of Cloudflare, provider domains and local deployment files. '
        'Only <code>/t/c/*</code> is required by current public tracked download '
        'links. Other mail callbacks are optional and may stop working for external '
        'recipients if placed behind interactive authentication.</p>'
        '<form method="get" action="/" data-pm-audit-form="1">'
        '<input type="hidden" name="ui_view" value="system">'
        '<input type="hidden" name="settings_tab" value="access">'
        '<input type="hidden" name="audit_preview" value="1">'
        '<div class="v951-formgrid">'
        '<label>Access provider <select name="audit_provider">' + options + '</select></label>'
        '<label>Public hostname (optional)'
        '<input name="audit_hostname" maxlength="253" autocomplete="off" '
        'placeholder="postmaster.example.com" value="' + escape(raw_host[:253], quote=True)
        + '"></label></div>' + hostname_note +
        '<p><strong>Declare paths accessible without an Access login</strong></p>'
        '<div class="v951-checks">' + checks + '</div>'
        '<p class="small muted">These are declarations only. Preview makes '
        'no network requests and does not change Cloudflare policies.</p>'
        '<button type="submit">Preview access matrix</button></form>'
        '<div class="pm-audit-actions">'
        '<button type="button" class="primary" data-pm-audit-run="1">'
        'Run audit (GET checks)</button>'
        '<button type="button" data-pm-audit-download="1" hidden>'
        'Download JSON report</button></div>'
        '<p class="small muted">Run audit sends at most 18 bounded GET requests '
        'to this browser\'s current HTTPS origin only: each route is tested '
        'without cookies and then with your existing session. The /t/c/* test '
        'uses a private, installation-generated synthetic 204 capability that '
        'cannot record tracking events or access files. Other tokenized paths '        'use invalid test tokens. The private audit token is not exported. '
        'No redirects are followed and no response bodies are read. '
        'No email is sent, no real link is clicked and no Access policy '
        'is changed.</p>'
        '<p class="small" role="status" aria-live="polite" '
        'data-pm-audit-status>Not started. Use Run audit to check selected expectations.</p>'
        '<div class="scroll"><table><thead><tr>'
        '<th>Route family</th><th>Purpose</th><th>Expected policy</th>'
        '<th>Impact</th><th>Actual result</th></tr></thead><tbody>'
        + "".join(rows) + '</tbody></table></div>'
        + warning + inventory_markup +
        '<details><summary>How to verify the deployment</summary>'
        '<ol><li>Review the access applications and their exact hostname/path '
        'matching, including bypass policies and authorization identities.</li>'
        '<li>Run the browser audit on the public HTTPS hostname; then test '
        'anonymous GET/HEAD and safe unauthenticated mutation attempts from '
        'an independent network, without real tracking tokens.</li>'
        '<li>Verify authorized browser sessions and MCP clients still function.</li>'
        '<li>Audit tunnel routes, DNS, reverse proxy, origin firewall and direct '
        'IP/port exposure; no Access policy protects an origin bypass.</li>'
        '<li>For <code>/t/c/*</code>, the installation-specific synthetic 204 '
        'probe verifies public routing without creating click events or '
        'sharing a file. Real tracked-link delivery still requires a '
        'separate disposable valid link and explicit authorization.</li></ol>'
        '</details></section>'
    )


__all__ = ["ROUTES", "access_audit_panel", "_hostname", "runtime_route_inventory"]
