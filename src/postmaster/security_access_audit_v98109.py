"""Read-only, provider-neutral access audit planning for the Settings WebUI.

This is an operator-supplied checklist, NOT remote reachability verification.
No network requests, Cloudflare API calls, secrets, or persistence are performed.
"""
from __future__ import annotations

import re
from html import escape
from typing import Any
from urllib.parse import urlsplit

from starlette.requests import Request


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


def access_audit_panel(request: Request) -> str:
    """Render an in-browser checklist with user-entered, non-secret deployment inputs.

    Inputs remain in the GET URL solely as a temporary planning preview.
    They are never stored, used to fetch a host, or applied as access policy.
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
        '<p class="small muted">Hostname shown for documentation only. '
        'No network request or DNS lookup is made.</p>'
        if host else
        '<p class="small muted">Use a public hostname such as '
        '<code>postmaster.example.com</code>, without a scheme or path. '
        'No credentials or Cloudflare tokens are required.</p>'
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
            '<tr><td><code>' + escape(path) + '</code></td>'
            '<td>' + escape(description) + '</td>'
            '<td>' + escape(declaration) + '</td>'
            '<td>' + escape(note) + '</td>'
            '<td>Not tested</td></tr>'
        )
    warning = (
        '<p class="small muted">This checklist does not prove that Cloudflare '
        'Access, another proxy, DNS, the Tunnel, or origin firewall rules are '
        'correct. Test anonymous GET/HEAD/POST and authorized client access '
        'from outside your network. Verify that the origin cannot be reached '
        'directly. Review every declared exception before changing policies.</p>'
    )
    return (
        '<section class="v985-settings-card" id="postmaster-access-audit">'
        '<h3>External access security audit — planning only</h3>'
        '<p>Independent of Cloudflare, provider domains and local deployment files. '
        'Only <code>/t/c/*</code> is required by current public tracked download '
        'links. Other mail callbacks are optional and may stop working for external '
        'recipients if placed behind interactive authentication.</p>'
        '<form method="get" action="/">'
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
        '<p class="small muted">These are declarations only. The preview will not '
        'save them, change Cloudflare policies, or send network requests.</p>'
        '<button type="submit">Preview access matrix</button></form>'
        '<div class="scroll"><table><thead><tr>'
        '<th>Route family</th><th>Purpose</th><th>Expected policy</th>'
        '<th>Impact</th><th>Actual result</th></tr></thead><tbody>'
        + "".join(rows) + '</tbody></table></div>'
        + warning +
        '<details><summary>How to verify the deployment</summary>'
        '<ol><li>Review the access applications and their exact hostname/path '
        'matching, including bypass policies and authorization identities.</li>'
        '<li>Test each route anonymously from an external network and confirm '
        'the expected login / denial, without using real tracking tokens.</li>'
        '<li>Verify authorized browser sessions and MCP clients still function.</li>'
        '<li>Audit tunnel routes, DNS, reverse proxy, origin firewall and direct '
        'IP/port exposure; no Access policy protects an origin bypass.</li>'
        '<li>For <code>/t/c/*</code>, test a disposable valid tracked link '
        'with explicit authorization, not a production recipient token.</li></ol>'
        '</details></section>'
    )


__all__ = ["ROUTES", "access_audit_panel", "_hostname"]
