"""Opt-in real WSGI/HTML admin console for v10 signed WIT contract reviews.

Trusted middleware, NOT an incoming HTTP header or form field, provides the
authenticated Core actor and session. This WSGI application checks session,
same-origin POST, session-bound host-keyed CSRF, small exact form schema and
one-time content-digest confirmation. No plugin can approve itself.

It deliberately does NOT attach to the deployed v9 WebGUI/MCP. The host
must mount it behind a genuine HTTPS reverse proxy with trusted auth
middleware and a separate host-provisioned CSRF secret. No raw publisher
package or user credentials are accepted via the browser.
"""
from __future__ import annotations

from dataclasses import dataclass,field
import hashlib
import hmac
from html import escape
from io import BytesIO
import re
import secrets
from typing import Callable,Mapping
from urllib.parse import parse_qs

from .plugin_core_sqlite_reviewed_wit_v10 import (
    CoreSqliteReviewedWitPolicy,
)
from .plugin_extension_surfaces_v10 import SurfaceDenied
from .plugin_signed_wasm_package_v10 import VerifiedSignedWasm
from .plugin_core_wit_import_catalog_v10 import PinnedWitImportContract
from .plugin_wit_permission_review_v10 import (
    CoreSignedWitPermissionReviewer,
)
from .plugin_signed_wit_admin_flow_v10 import (
    CoreSignedWitAdminReviewFlow,
)
from .plugin_tool_catalog_v10 import TrustedCaller

_PATH="/admin/v10/wit"
_MAX_FORM_BYTES=8192
_ACTION_KEYS={
    "/stage": frozenset({"csrf","installation_id","artifact_sha256"}),
    "/approve": frozenset({"csrf","request_id","review_digest","confirm"}),
    "/retire": frozenset({"csrf","installation_id","artifact_sha256","review_id","confirm"}),
    "/resume": frozenset({"csrf","installation_id","artifact_sha256","confirm"}),
    "/block-publisher": frozenset({"csrf","installation_id","artifact_sha256","confirm"}),
    "/permissions": frozenset({"csrf","installation_id","artifact_sha256"}),
    "/select-resources": frozenset({"csrf","installation_id","artifact_sha256"}),
    "/save-resources": frozenset({
        "csrf","installation_id","artifact_sha256","review_digest","confirm",
    }),
    "/owner-grant": frozenset({
        "csrf","installation_id","artifact_sha256",
        "owner_principal_id","requirement_index",
    }),
    "/owner-revoke": frozenset({
        "csrf","owner_principal_id","resource_id",
    }),
    "/owner-confirm": frozenset({
        "csrf","request_id","review_digest","confirm",
    }),
}


class CoreWitAdminConsoleDenied(SurfaceDenied):
    """Untrusted WSGI request, expired session or invalid admin action."""


@dataclass(frozen=True,repr=False)
class AuthenticatedCoreAdmin:
    """ONLY trusted middleware may create and return this host identity."""

    caller:TrustedCaller
    session_id:str


_CSS="""
:root{color-scheme:light;--ink:#1e293b;--muted:#52647d;--line:#d5dde7;--blue:#1c5db4;--bg:#f4f6fa;--card:#fff;--warn:#794908}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:1040px;margin:0 auto;padding:32px 22px 80px}header{background:#122c4e;color:white;padding:26px 28px;border-radius:14px}
h1{font-size:26px;margin:0 0 7px}h2{font-size:19px;margin:0 0 12px}h3{font-size:17px;margin:0 0 12px}p{margin:8px 0}
.lead{color:#d8e6fa;max-width:800px}.note{font-size:13px;color:var(--muted)}
section{margin-top:24px}.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:20px;margin-top:12px;box-shadow:0 2px 6px #14233a09}
.tag{display:inline-block;background:#e8f1ff;color:#194985;border-radius:6px;padding:2px 8px;font-size:12px;font-weight:650}
.tag.warning{background:#fff0d6;color:#81510b}.actions{display:flex;gap:12px;flex-wrap:wrap;margin-top:14px}
button,.button{border:0;border-radius:8px;background:var(--blue);color:white;padding:10px 16px;font-weight:650;cursor:pointer;font-size:14px}
button.danger{background:#8c2c32}button.secondary{background:#e5edf7;color:#223a5a}
label{display:block;font-weight:600;margin:12px 0 6px}input[type=checkbox]{width:17px;height:17px;vertical-align:middle}
code,.mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px;word-break:break-all}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:10px;border-bottom:1px solid var(--line)}
th{color:var(--muted);font-size:12px;letter-spacing:.025em}strong{font-weight:680}
.warning-panel{border-left:4px solid #bf812d;background:#fff8e9;padding:12px 14px;border-radius:6px;margin:16px 0}
a{color:#1d5baa}a:focus,button:focus,input:focus{outline:3px solid #eb9c21;outline-offset:3px}
footer{padding:30px 0 5px;color:var(--muted);font-size:12px}
@media(max-width:620px){main{padding:14px 11px}header{padding:18px}table{font-size:12px}th,td{padding:6px}}
"""


def _e(value:object)->str:
    return escape(str(value),quote=True)


def _hidden(name:str,value:object)->str:
    return (
        '<input type="hidden" name="'+_e(name)
        +'" value="'+_e(value)+'">'
    )


@dataclass(frozen=True,repr=False)
class HostSelectedWitResourcePlan:
    """Trusted Core resource selector: NEVER input from a plugin or HTML.

    This preview does not grant anything. For an upgrade, previous must be
    an original active Core WIT pinned snapshot and old resource tuple.
    """

    generation:int
    selected_resources:tuple[str,...]=field(repr=False)
    previous:PinnedWitImportContract|None=field(default=None,repr=False)
    previous_resources:tuple[str,...]|None=field(default=None,repr=False)


class CoreWitAdminConsoleWSGI:
    """A usable optional HTML frontend; no web routes installed automatically.

    The host-injected identity provider MUST be a direct trusted middleware
    integration. The WSGI environ is not itself proof of identity.
    """

    def __init__(
        self,*,flow:CoreSignedWitAdminReviewFlow,
        policy:CoreSqliteReviewedWitPolicy,
        trusted_identity:Callable[[Mapping],AuthenticatedCoreAdmin|None],
        verified_inventory:Callable[[],tuple[VerifiedSignedWasm,...]],
        allowed_origin:str,csrf_host_key:bytes,
        permission_reviewer:CoreSignedWitPermissionReviewer|None=None,
        trusted_resource_selection:Callable[
            [TrustedCaller,VerifiedSignedWasm],HostSelectedWitResourcePlan,
        ]|None=None,
        selected_inventory:object|None=None,
        owner_assignment_flow:object|None=None,
        show_system_settings:bool=False,
    )->None:
        if owner_assignment_flow is not None:
            from .plugin_signed_wit_owner_assignment_v10 import (
                CoreSignedWitOwnerAssignmentFlow,
            )
            if (
                not isinstance(owner_assignment_flow,CoreSignedWitOwnerAssignmentFlow)
                or owner_assignment_flow._admin is not flow
                or owner_assignment_flow._inventory is not selected_inventory
                or selected_inventory is None
            ):
                raise TypeError(
                    "trusted signed WIT resource ownership must bind the same original admin and persisted resource inventory"
                )
        if selected_inventory is not None:
            # Local import deliberately avoids a cycle: the host selection
            # inventory reuses the original HostSelectedWitResourcePlan type.
            from .plugin_signed_wit_host_resource_inventory_v10 import (
                CoreSignedWitHostResourceInventory,
            )
            if (
                not isinstance(selected_inventory,CoreSignedWitHostResourceInventory)
                or selected_inventory._flow is not flow
                or selected_inventory._reviewer is not permission_reviewer
                or selected_inventory._select is not trusted_resource_selection
                or selected_inventory._verified_inventory is not verified_inventory
            ):
                raise TypeError(
                    "original signed host resource selection inventory must share admin/core trust"
                )
        if (
            not isinstance(flow,CoreSignedWitAdminReviewFlow)
            or not isinstance(policy,CoreSqliteReviewedWitPolicy)
            or flow._policy is not policy
            or not callable(trusted_identity)
            or not callable(verified_inventory)
            or type(allowed_origin) is not str
            or re.fullmatch(r"https://[a-zA-Z0-9.-]+(?::[1-9][0-9]{0,4})?",allowed_origin) is None
            or type(csrf_host_key) is not bytes
            or len(csrf_host_key)!=32
            or ((permission_reviewer is None)!=(trusted_resource_selection is None))
            or (permission_reviewer is not None and (
                not isinstance(permission_reviewer,CoreSignedWitPermissionReviewer)
                or permission_reviewer._reviewed_policy is not policy
                or not callable(trusted_resource_selection)
            ))
        ):
            raise TypeError("paired Core admin policy, trusted HTTPS auth middleware and CSRF host key required")
        self._flow=flow
        self._policy=policy
        self._identity=trusted_identity
        self._inventory=verified_inventory
        self._origin=allowed_origin
        self._csrf_key=csrf_host_key
        self._permission_reviewer=permission_reviewer
        self._trusted_resources=trusted_resource_selection
        self._selected_inventory=selected_inventory
        self._owner_assignment=owner_assignment_flow
        self._show_system_settings=bool(show_system_settings)

    def _auth(self,environ:Mapping)->AuthenticatedCoreAdmin:
        try:
            identity=self._identity(environ)
        except Exception as exc:
            raise CoreWitAdminConsoleDenied("authenticated Core middleware unavailable") from exc
        if (
            not isinstance(identity,AuthenticatedCoreAdmin)
            or not isinstance(identity.caller,TrustedCaller)
            or type(identity.session_id) is not str
        ):
            raise CoreWitAdminConsoleDenied("untrusted administrative HTTP principal")
        return identity

    def _csrf(self,identity:AuthenticatedCoreAdmin)->str:
        document={
            "v":1,"tenant":identity.caller.tenant_id,
            "actor":identity.caller.principal_id,
            "session":identity.session_id,
            "origin":self._origin,
        }
        import json
        return hmac.new(
            self._csrf_key,
            b"postmaster.v10.admin.wit.csrf.v1\0"
            +json.dumps(document,sort_keys=True,separators=(",",":")).encode(),
            hashlib.sha256,
        ).hexdigest()

    def _inventory_for(self,identity:AuthenticatedCoreAdmin)->tuple[VerifiedSignedWasm,...]:
        try:
            inventory=self._inventory()
        except Exception as exc:
            raise CoreWitAdminConsoleDenied("trusted signed package inventory unavailable") from exc
        if (
            type(inventory) is not tuple
            or len(inventory)>128
            or any(not isinstance(item,VerifiedSignedWasm) for item in inventory)
            or len({
                (item.artifact.installation_id,item.artifact.artifact_sha256)
                for item in inventory
            })!=len(inventory)
        ):
            raise CoreWitAdminConsoleDenied("ambiguous or unreviewed host package inventory")
        for item in inventory:
            self._policy._verifier.assert_verified_current(item)
        return inventory

    def _resolve(self,identity:AuthenticatedCoreAdmin,form:dict)->VerifiedSignedWasm:
        candidates=tuple(
            item for item in self._inventory_for(identity)
            if item.artifact.installation_id==form.get("installation_id")
            and item.artifact.artifact_sha256==form.get("artifact_sha256")
        )
        if len(candidates)!=1:
            raise CoreWitAdminConsoleDenied("signed package not in Core host inventory")
        return candidates[0]

    def _parse_form(self,environ:Mapping,suffix:str,identity:AuthenticatedCoreAdmin)->dict:
        if (
            environ.get("HTTP_ORIGIN")!=self._origin
            or environ.get("CONTENT_TYPE")!="application/x-www-form-urlencoded"
            or environ.get("wsgi.url_scheme")!="https"
            or suffix not in _ACTION_KEYS
        ):
            raise CoreWitAdminConsoleDenied("untrusted browser origin, protocol or form action")
        size=environ.get("CONTENT_LENGTH")
        if type(size) is not str or not size.isdecimal() or not 1<=int(size)<=_MAX_FORM_BYTES:
            raise CoreWitAdminConsoleDenied("unbounded administrative HTML form")
        stream=environ.get("wsgi.input")
        if stream is None or not hasattr(stream,"read"):
            raise CoreWitAdminConsoleDenied("missing bounded form input")
        raw=stream.read(int(size))
        if type(raw) is not bytes or len(raw)!=int(size) or b"\x00" in raw:
            raise CoreWitAdminConsoleDenied("invalid administrative form bytes")
        try:
            decoded=raw.decode("utf-8","strict")
            parsed=parse_qs(
                decoded,strict_parsing=True,keep_blank_values=False,
                max_num_fields=12,encoding="utf-8",errors="strict",
            )
        except (UnicodeError,ValueError) as exc:
            raise CoreWitAdminConsoleDenied("invalid administrative form encoding") from exc
        if (
            set(parsed)!=_ACTION_KEYS[suffix]
            or any(len(values)!=1 or len(values[0])>256 for values in parsed.values())
        ):
            raise CoreWitAdminConsoleDenied("unexpected administrative form field or duplicates")
        fields={k:v[0] for k,v in parsed.items()}
        if not hmac.compare_digest(fields["csrf"],self._csrf(identity)):
            raise CoreWitAdminConsoleDenied("stale or cross-session Core admin CSRF token")
        if suffix in ("/approve","/retire","/resume","/block-publisher","/save-resources","/owner-confirm") and fields.get("confirm")!="yes":
            raise CoreWitAdminConsoleDenied("explicit administrative checkbox confirmation required")
        return fields

    def _chrome(self,identity:AuthenticatedCoreAdmin,title:str,body:str,nonce:str)->bytes:
        html=(
            '<!doctype html><html lang="en"><head>'
            '<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>'+_e(title)+' — Postmaster v10 plugin security</title>'
            '<style nonce="'+_e(nonce)+'">'+_CSS+'</style></head>'
            '<body><main><header><h1>Plugin security · v10</h1>'
            '<p class="lead">Review signed capabilities before installation. '
            'Publisher signatures, Core contract approval and user resource permissions are separate decisions.</p>'
            '<p class="lead">Tenant: '
            +_e(identity.caller.tenant_id)
            +' · Administrator: '+_e(identity.caller.principal_id)
            +'</p></header><nav class="actions"><a href="'+_PATH+'">Plugin reviews</a>'
            +('<a href="/admin/v10/settings">System Settings</a>' if self._show_system_settings else '')
            +'</nav>'
            +body+'<footer>Development-only administrator console. Approval never installs a plugin or grants data access.</footer>'
            '</main></body></html>'
        )
        return html.encode("utf-8")

    def _action_form(
        self,*,suffix:str,csrf:str,fields:dict[str,str],
        button_label:str,danger:bool=False,
        confirm:bool=False,
        confirm_text:str="I confirm this exact signed contract action",
    )->str:
        hidden=_hidden("csrf",csrf)+"".join(
            _hidden(k,v) for k,v in fields.items()
        )
        checkbox=(
            '<label><input type="checkbox" name="confirm" value="yes" required>'
            ' '+_e(confirm_text)+'</label>'
            if confirm else ""
        )
        return (
            '<form method="post" action="'+_PATH+suffix+'" autocomplete="off">'
            +hidden+checkbox
            +'<button type="submit" class="'+("danger" if danger else "")
            +'">'+_e(button_label)+'</button></form>'
        )

    def _list(self,identity:AuthenticatedCoreAdmin)->str:
        csrf=self._csrf(identity)
        reviews=self._policy.reviews_for_tenant_by_host(identity.caller.tenant_id)
        revoked_keys=self._policy.blocked_publisher_keys_for_tenant_by_host(
            identity.caller.tenant_id,
        )
        blocked={(x["publisher_id"],x["publisher_key_id"]) for x in revoked_keys}
        try:
            inventory=self._inventory_for(identity)
        except SurfaceDenied:
            if self._owner_assignment is None:
                raise
            # Revoking old owner ACL must remain available when a
            # previously installed publisher is no longer trusted.
            # Do NOT render an unverified former package.
            inventory=()
        status=self._policy.audit_status_by_host()
        parts=[
            '<section><h2>Signed packages</h2>'
            '<p class="note">These packages were verified by trusted Core host code. '
            'They have not gained runtime resource permissions.</p>'
        ]
        for item in inventory:
            artifact=item.artifact
            row=(
                '<article class="card">'
                +(
                    '<span class="tag warning">Publisher signing key blocked</span>'
                    if (
                        item.manifest.publisher_id,
                        item.manifest.publisher_key_id,
                    ) in blocked else
                    '<span class="tag">Verified publisher signature</span>'
                )
                +'<h3>'+_e(artifact.plugin_id)+'</h3>'
                '<p>Publisher: <strong>'+_e(item.manifest.publisher_id)+'</strong></p>'
                '<p class="note">Installation: <span class="mono">'
                +_e(artifact.installation_id)+'</span></p>'
                '<p class="note">WIT: <span class="mono">'
                +_e(item.wit_contract.digest)+'</span></p>'
                '<p class="note">Declared imports: '+str(len(item.wit_contract.imports))+'</p>'
                +(
                    '<p class="warning-panel">Publisher key blocked for this tenant. '
                    'This package cannot be reviewed or installed.</p>'
                    if (
                        item.manifest.publisher_id,
                        item.manifest.publisher_key_id,
                    ) in blocked else
                    '<div class="actions">'
                    +self._action_form(
                        suffix="/stage",csrf=csrf,
                        fields={
                            "installation_id":artifact.installation_id,
                            "artifact_sha256":artifact.artifact_sha256,
                        },button_label="Review requested capabilities",
                    )
                    +self._action_form(
                        suffix="/block-publisher",csrf=csrf,
                        fields={
                            "installation_id":artifact.installation_id,
                            "artifact_sha256":artifact.artifact_sha256,
                        },
                        button_label="Permanently block this publisher key in this tenant",
                        danger=True,confirm=True,
                    )+'</div>'
                )+'</article>'
            )
            parts.append(row)
        if not inventory:
            parts.append('<p class="card">No signed bundles in the trusted host inventory.</p>')
        parts.append('</section><section><h2>Active Core contract approvals</h2>'
                     '<p class="note">User permissions and plugin activation are handled independently.</p>')
        for review in reviews:
            matches=[
                item for item in inventory
                if item.artifact.plugin_id==review["plugin_id"]
                and item.wit_contract.digest==review["manifest_sha256"]
                and item.manifest.publisher_id==review["publisher_id"]
                and item.manifest.publisher_key_id==review["publisher_key_id"]
            ]
            parts.append(
                '<article class="card"><span class="tag warning">Core-approved contract</span>'
                '<h3>'+_e(review["plugin_id"])+'</h3>'
                '<p>Publisher: '+_e(review["publisher_id"])+'</p>'
                '<p class="note">Review ID: <span class="mono">'+_e(review["review_id"])+'</span></p>'
                '<p class="note">Manifest: <span class="mono">'
                +_e(review["manifest_sha256"])+'</span></p>'
            )
            if len(matches)==1:
                artifact=matches[0].artifact
                selected={
                    "installation_id":artifact.installation_id,
                    "artifact_sha256":artifact.artifact_sha256,
                }
                parts.append('<div class="actions">')
                if self._permission_reviewer is not None:
                    parts.append(self._action_form(
                        suffix="/permissions",csrf=csrf,
                        fields=selected,
                        button_label="Compare selected resource permissions",
                    ))
                if self._selected_inventory is not None:
                    parts.append(self._action_form(
                        suffix="/select-resources",csrf=csrf,
                        fields=selected,
                        button_label="Review and save installed resource selection",
                    ))
                parts.append(self._action_form(
                    suffix="/resume",csrf=csrf,fields=selected,
                    button_label="Re-attest after restart",confirm=True,
                ))
                parts.append(self._action_form(
                    suffix="/retire",csrf=csrf,
                    fields={**selected,"review_id":review["review_id"]},
                    button_label="Revoke this contract",confirm=True,danger=True,
                ))
                parts.append('</div>')
            else:
                parts.append(
                    '<p class="warning-panel">A matching host-trusted package is unavailable. '
                    'Revoke through a trusted offline Core security operation.</p>'
                )
            parts.append('</article>')
        if not reviews:
            parts.append('<p class="card">No active reviewed contracts for this tenant.</p>')
        if revoked_keys:
            parts.append('</section><section><h2>Blocked publisher keys</h2>')
            for blocked_key in revoked_keys:
                parts.append(
                    '<article class="card"><span class="tag warning">Irreversibly blocked</span>'
                    '<h3>'+_e(blocked_key["publisher_id"])+'</h3>'
                    '<p class="note">Signing key: <span class="mono">'
                    +_e(blocked_key["publisher_key_id"])+'</span></p>'
                    '<p class="note">Blocked by: '
                    +_e(blocked_key["authorized_actor"])+'</p></article>'
                )
        if self._owner_assignment is not None:
            parts.append(self._owner_acl_list(identity,csrf,inventory))
        parts.append(
            '</section><section><h2>Audit integrity</h2><div class="card">'
            '<p>Authenticated review events: <strong>'+str(status["events"])+'</strong></p>'
            '<p class="note">Shared policy chain head: <span class="mono">'
            +_e(status["chain_head"])+'</span></p>'
            '<p class="note">This audit chain detects partial tampering, not historical whole-database rollback.</p>'
            '</div></section>'
        )
        return "".join(parts)

    def _owner_acl_list(
        self,identity:AuthenticatedCoreAdmin,csrf:str,
        packages:tuple[VerifiedSignedWasm,...],
    )->str:
        """Show host-verified owners only, plus historical revocation.

        Old ACL revocation must still be offered even if the publisher is
        blocked, the original contact moved or the signed plugin is gone.
        New owner assignments require the original currently saved plan.
        """
        flow=self._owner_assignment
        candidates=flow.verified_owners_by_host(
            caller=identity.caller,session_id=identity.session_id,
        )
        active=flow.active_assignments_by_host(
            caller=identity.caller,session_id=identity.session_id,
        )
        current={(r["owner_principal_id"],r["resource_id"]) for r in active}
        result=[
            '</section><section><h2>Resource owners</h2>'
            '<p class="note">Select who is allowed to authorize each resource. '
            'Assigning an owner does NOT grant any plugin access; the owner '
            'must approve every requested capability independently.</p>'
        ]
        for item in active:
            result.append(
                '<article class="card"><span class="tag">Original Core owner ACL</span>'
                '<p>Owner: <code>'+_e(item["owner_principal_id"])+'</code></p>'
                '<p>Resource: <code>'+_e(item["resource_id"])+'</code></p>'
                '<p>Current ACL revision: '+str(item["revision"])+'</p>'
                +self._action_form(
                    suffix="/owner-revoke",csrf=csrf,
                    fields={
                        "owner_principal_id":item["owner_principal_id"],
                        "resource_id":item["resource_id"],
                    },
                    button_label="Review revoking this resource owner",
                    danger=True,
                )+'</article>'
            )
        if not active:
            result.append(
                '<p class="card">No resources assigned to a verified Core owner yet.</p>'
            )
        for verified in packages:
            try:
                plan=flow._current_plan(identity.caller,verified)
            except SurfaceDenied:
                # A retired or tampered original signing package cannot
                # OFFER NEW ownership. Historic ACL revoke above remains.
                continue
            unique=set()
            for index,requirement in enumerate(plan.requirements):
                resource=requirement.resource_id
                if resource in unique:
                    continue
                unique.add(resource)
                available=[]
                for owner in candidates:
                    if (owner.principal_id,resource) in current:
                        continue
                    available.append(self._action_form(
                        suffix="/owner-grant",csrf=csrf,
                        fields={
                            "installation_id":verified.artifact.installation_id,
                            "artifact_sha256":verified.artifact.artifact_sha256,
                            "owner_principal_id":owner.principal_id,
                            "requirement_index":str(index),
                        },
                        button_label="Review assigning this resource owner",
                    ))
                if available:
                    result.append(
                        '<article class="card">'
                        '<h3>Assign host-verified resource owner</h3>'
                        '<p>Plugin: <code>'+_e(plan.plugin_id)+'</code></p>'
                        '<p>Selected resource: <code>'+_e(resource)+'</code></p>'
                        '<p class="note">Saved installation generation: '
                        +str(plan.generation)+'</p>'
                        '<div class="actions">'+"".join(available)+'</div>'
                        '</article>'
                    )
        return "".join(result)

    def _owner_acl_stage(
        self,identity:AuthenticatedCoreAdmin,form:dict,
        *,revoke:bool,
    )->str:
        flow=self._owner_assignment
        if flow is None:
            raise CoreWitAdminConsoleDenied(
                "original owner-ACL administration not enabled"
            )
        if revoke:
            # Historical reductions remain possible after the original
            # owner was DELETED from the trusted owner directory or the
            # WIT publisher signing key was blocked. The browser may
            # select only a CURRENT original Core ACL row, never invent
            # a new user/resource pair from HTTP fields.
            existing=[
                row for row in flow.active_assignments_by_host(
                    caller=identity.caller,session_id=identity.session_id,
                )
                if row["owner_principal_id"]==form["owner_principal_id"]
                and row["resource_id"]==form["resource_id"]
            ]
            if len(existing)!=1:
                raise CoreWitAdminConsoleDenied(
                    "original existing resource owner ACL unavailable"
                )
            owner=TrustedCaller(
                existing[0]["owner_principal_id"],identity.caller.tenant_id,
            )
            request=flow.stage_revoke_by_host(
                caller=identity.caller,session_id=identity.session_id,
                owner=owner,resource_id=form["resource_id"],
            )
        else:
            candidates=flow.verified_owners_by_host(
                caller=identity.caller,session_id=identity.session_id,
            )
            selected=[
                owner for owner in candidates
                if owner.principal_id==form["owner_principal_id"]
            ]
            if len(selected)!=1:
                raise CoreWitAdminConsoleDenied(
                    "original Core verified resource owner unavailable"
                )
            owner=selected[0]
            verified=self._resolve(identity,form)
            try:
                index=int(form["requirement_index"])
            except (TypeError,ValueError) as exc:
                raise CoreWitAdminConsoleDenied(
                    "invalid signed selected resource slot"
                ) from exc
            request=flow.stage_grant_by_host(
                caller=identity.caller,session_id=identity.session_id,
                verified=verified,owner=owner,requirement_index=index,
            )
        decision=flow.preview_by_host(
            caller=identity.caller,session_id=identity.session_id,
            request_id=request,
        )
        granting=decision["allow"]
        return (
            '<section><h2>Confirm original resource-owner ACL</h2>'
            '<div class="warning-panel">'
            +(
                'Revoking this resource owner also revokes all previously '
                'owner-consented plugin grants for this exact owner/resource.'
                if not granting else
                'This action gives a verified owner the RIGHT TO APPROVE '
                'the resource, but grants NO plugin capabilities.'
            )+'</div><article class="card">'
            '<p>Owner: <code>'+_e(decision["owner_principal_id"])+'</code></p>'
            '<p>Resource: <code>'+_e(decision["resource_id"])+'</code></p>'
            '<p>Capability: <code>'+_e(decision["capability"])+'</code></p>'
            '<p>Action: <strong>'+("Assign owner" if granting else "Revoke owner")
            +'</strong></p>'
            '<p>Original ACL revision: '
            +str(decision["expected_acl_revision"])+'</p>'
            '<p class="note">One-time decision fingerprint: <code>'
            +_e(decision["review_digest"])+'</code></p>'
            +self._action_form(
                suffix="/owner-confirm",
                csrf=self._csrf(identity),
                fields={
                    "request_id":decision["request_id"],
                    "review_digest":decision["review_digest"],
                },
                button_label=(
                    "Confirm this exact resource owner"
                    if granting else "Confirm revoking this resource owner"
                ),
                danger=not granting,confirm=True,
                confirm_text=(
                    "I confirm this exact resource-owner ACL change; "
                    "this is NOT a plugin permission grant"
                ),
            )+'</article></section>'
        )

    def _owner_acl_confirm(
        self,identity:AuthenticatedCoreAdmin,form:dict,
    )->str:
        flow=self._owner_assignment
        if flow is None:
            raise CoreWitAdminConsoleDenied(
                "original resource-owner ACL management unavailable"
            )
        receipt=flow.commit_by_host(
            caller=identity.caller,session_id=identity.session_id,
            request_id=form["request_id"],
            displayed_review_digest=form["review_digest"],
            user_confirmed=True,
        )
        return (
            '<section><article class="card">'
            '<h2>Original resource owner ACL updated</h2>'
            '<p>Owner: <code>'+_e(receipt.owner_principal_id)+'</code></p>'
            '<p>Resource: <code>'+_e(receipt.resource_id)+'</code></p>'
            '<p>Operation: <strong>'
            +("Owner assigned" if receipt.allowed else "Owner revoked")
            +'</strong></p>'
            '<p>Current ACL revision: '+str(receipt.acl_revision)+'</p>'
            '<p>Previous consent grants revoked: '
            +str(receipt.retired_scoped_grants)+'</p>'
            '<p class="note">No new plugin grants were issued. '
            'The owner must explicitly approve each selected capability.</p>'
            '</article></section>'
        )

    def _stage(self,identity:AuthenticatedCoreAdmin,form:dict)->str:
        item=self._resolve(identity,form)
        request=self._flow.stage_by_host(
            caller=identity.caller,session_id=identity.session_id,verified=item,
        )
        review=self._flow.preview_by_host(
            caller=identity.caller,session_id=identity.session_id,
            request_id=request,
        )
        rows="".join(
            "<tr><td>"+str(item["slot"])+"</td><td>"+_e(item["service"])
            +"."+_e(item["operation"])+"</td><td><code>"
            +_e(item["capability"])+"</code></td><td>"
            +_e(str(item["result_range"]))+"</td></tr>"
            for item in review["capabilities"]
        )
        dependencies="".join(
            '<span class="tag warning">'+_e(x)+'</span> '
            for x in review["additional_permissions"]
        ) or '<span class="tag">No remote network dependency declared</span>'
        return (
            '<section><h2>Review exact signed capability contract</h2>'
            '<div class="warning-panel"><strong>Contract approval is not user permission.</strong> '
            'Contacts, files, external destinations and every WIT operation still '
            'require their own selected-resource grants.</div>'
            '<article class="card"><p>Publisher: <strong>'+_e(review["publisher_id"])+'</strong></p>'
            '<p>Plugin: <strong>'+_e(review["plugin_id"])+'</strong></p>'
            '<p class="note">Manifest SHA-256: <span class="mono">'
            +_e(review["signed_wit_sha256"])+'</span></p>'
            '<h3>Requested services ('+str(review["slot_count"])+')</h3>'
            '<table><thead><tr><th>Slot</th><th>Trusted Core service</th>'
            '<th>Required user capability</th><th>Scalar range</th></tr></thead>'
            '<tbody>'+rows+'</tbody></table><h3>Independent dependencies</h3>'
            '<p>'+dependencies+'</p>'
            '<p class="note">This staged request expires in '
            +str(review["expires_in_seconds"])+' seconds.</p>'
            '<p>Approval content digest:</p><p class="mono">'
            +_e(review["review_digest"])+'</p>'
            +self._action_form(
                suffix="/approve",csrf=self._csrf(identity),
                fields={"request_id":review["request_id"],
                        "review_digest":review["review_digest"]},
                button_label="Approve this exact contract",confirm=True,
            )+'</article></section>'
        )

    def _permission_preview(
        self,identity:AuthenticatedCoreAdmin,form:dict,
    )->str:
        """Show per-resource selected grant diff; no new user privileges."""
        if self._permission_reviewer is None:
            raise CoreWitAdminConsoleDenied(
                "Core selected-resource reviewer is not enabled"
            )
        verified=self._resolve(identity,form)
        # A reviewed signed contract must still be current; a publisher
        # tombstone, replaced service or rollback witness denies preview.
        self._policy.match_signed_package_by_host(
            tenant_id=identity.caller.tenant_id,verified=verified,
        )
        try:
            chosen=self._trusted_resources(identity.caller,verified)
        except Exception as exc:
            raise CoreWitAdminConsoleDenied(
                "trusted Core resource inventory unavailable"
            ) from exc
        if (
            not isinstance(chosen,HostSelectedWitResourcePlan)
            or type(chosen.generation) is not int
            or not 1<=chosen.generation<=1_000_000
            or type(chosen.selected_resources) is not tuple
            or len(chosen.selected_resources)!=len(verified.wit_contract.imports)
        ):
            raise CoreWitAdminConsoleDenied(
                "trusted host-selected resource grant plan required"
            )
        plan=self._permission_reviewer.preview_by_host(
            caller=identity.caller,tenant_id=identity.caller.tenant_id,
            verified=verified,generation=chosen.generation,
            selected_resources=chosen.selected_resources,
            previous=chosen.previous,
            previous_resources=chosen.previous_resources,
            host_authenticated=True,host_is_administrator=True,
        )
        view=self._permission_reviewer.human_view_by_host(
            plan,caller=identity.caller,
            host_authenticated=True,host_is_administrator=True,
        )
        rows="".join(
            "<tr><td><code>"+_e(row["capability"])+"</code></td>"
            "<td><code>"+_e(row["resource_id"])+"</code></td>"
            "<td>"+_e(row["scope"])+"</td>"
            "<td>"+_e(row["visibility"])+"</td>"
            "<td>"+_e(row["change"])+"</td></tr>"
            for row in view["requirements"]
        )
        removed="".join(
            "<li><code>"+_e(item["capability"])+"</code> · "
            +_e(item["resource_id"])+" · "+_e(item["visibility"])+"</li>"
            for item in view["removed"]
        ) or "<li>No removed requirements for this review.</li>"
        return (
            '<section><h2>Selected-resource permission comparison</h2>'
            '<div class="warning-panel"><strong>No permissions have been granted.</strong> '
            'This is a read-only review of the proposed installation, '
            'not an authorization button. Each selected resource must be '
            'approved separately by the Core Permission Broker.</div>'
            '<article class="card"><p>Plugin: <strong>'
            +_e(view["plugin_id"])+'</strong></p>'
            '<p>Installation generation: '+str(view["generation"])+'</p>'
            '<p>Previous generation: '+_e(view["previous_generation"])+'</p>'
            '<table><thead><tr><th>Capability</th><th>Selected resource</th>'
            '<th>Scope</th><th>Visibility</th><th>Upgrade change</th></tr></thead>'
            '<tbody>'+rows+'</tbody></table>'
            '<h3>Removed requirements</h3><ul>'+removed+'</ul>'
            '<p class="note">Integrity fingerprint: <span class="mono">'
            +_e(view["review_digest"])+'</span></p>'
            '<p class="note">The fingerprint is not an approval token.</p>'
            '<p class="note">grants_issued=false · requires_explicit_approval=true</p>'
            '</article></section>'
        )

    def _preview_selected_resource_commit(
        self,identity:AuthenticatedCoreAdmin,form:dict,
    )->str:
        """Show the exact selected resources BEFORE host-policy commit.

        A signed publisher admin approval is still not a resource grant.
        The browser may not choose any contact, endpoint or wildcard: this
        view resolves only the Core's original trusted resource selector.
        """
        if self._selected_inventory is None:
            raise CoreWitAdminConsoleDenied(
                "durable selected-resource inventory not enabled"
            )
        verified=self._resolve(identity,form)
        plan=self._selected_inventory.host_preview_by_host(
            caller=identity.caller,session_id=identity.session_id,
            verified=verified,
        )
        view=self._permission_reviewer.human_view_by_host(
            plan,caller=identity.caller,
            host_authenticated=True,host_is_administrator=True,
        )
        rows="".join(
            '<tr><td><code>'+_e(row["capability"])+'</code></td>'
            '<td><code>'+_e(row["resource_id"])+'</code></td>'
            '<td>'+_e(row["visibility"])+'</td>'
            '<td>'+_e(row["change"])+'</td></tr>'
            for row in view["requirements"]
        )
        return (
            '<section><h2>Confirm host-selected resources</h2>'
            '<div class="warning-panel">'
            '<strong>This is an installation resource policy change, NOT a user data grant.</strong> '
            'Changing the saved selection revokes all older scoped plugin permissions. '
            'Each owner must approve every new selected resource separately.</div>'
            '<article class="card"><h3>'+_e(view["plugin_id"])+'</h3>'
            '<p>Installed generation: '+str(view["generation"])+'</p>'
            '<p>Signed WIT: <code>'+_e(view["signed_wit_sha256"])+'</code></p>'
            '<table><thead><tr><th>Requested capability</th>'
            '<th>Host-selected resource</th><th>Visibility</th>'
            '<th>Upgrade status</th></tr></thead><tbody>'
            +rows+'</tbody></table>'
            '<p class="note">Exact selected-scope review fingerprint: '
            '<code>'+_e(plan.review_digest)+'</code></p>'
            +self._action_form(
                suffix="/save-resources",
                csrf=self._csrf(identity),
                fields={
                    "installation_id":verified.artifact.installation_id,
                    "artifact_sha256":verified.artifact.artifact_sha256,
                    "review_digest":plan.review_digest,
                },
                button_label="Save this exact installed resource selection",
                danger=True,confirm=True,
            )+'</article></section>'
        )

    def _save_selected_resources(
        self,identity:AuthenticatedCoreAdmin,form:dict,
    )->str:
        if self._selected_inventory is None:
            raise CoreWitAdminConsoleDenied(
                "host-selected resource persistence not enabled"
            )
        verified=self._resolve(identity,form)
        receipt=self._selected_inventory.commit_by_host(
            caller=identity.caller,
            session_id=identity.session_id,
            verified=verified,
            displayed_review_digest=form["review_digest"],
            user_confirmed=True,
        )
        return (
            '<section><article class="card">'
            '<h2>Host-selected resources saved</h2>'
            '<p>Installation: <code>'+_e(receipt.installation_id)+'</code></p>'
            '<p>Generation: '+str(receipt.generation)+'</p>'
            '<p>Host selection revision: '+str(receipt.revision)+'</p>'
            '<p>Independent requirements: '
            +str(receipt.selected_requirement_count)+'</p>'
            '<p class="note">HMAC-signed selected scope: <code>'
            +_e(receipt.signed_review_digest)+'</code></p>'
            '<p><strong>No user permissions have been issued.</strong> '
            'An authenticated resource owner must separately confirm '
            'each selected capability.</p></article></section>'
        )

    def _retire(self,identity:AuthenticatedCoreAdmin,form:dict)->str:
        verified=self._resolve(identity,form)
        with self._policy._lock:
            try:
                original=self._policy.match_signed_package_by_host(
                    tenant_id=identity.caller.tenant_id,verified=verified,
                )
            except SurfaceDenied:
                # After restart re-attestation is deliberately a separate
                # explicit action; do not silently revive a signed review
                # merely because the browser submitted a revoke form.
                raise CoreWitAdminConsoleDenied(
                    "Core signed review not locally re-attested; use resume first"
                )
        if not self._flow.retire_by_host(
            caller=identity.caller,session_id=identity.session_id,
            review=original,expected_review_id=form["review_id"],
            user_confirmed=True,
        ):
            raise CoreWitAdminConsoleDenied("signed review already retired")
        return (
            '<section><article class="card"><h2>Contract revoked</h2>'
            '<p>Original review: <span class="mono">'+_e(form["review_id"])
            +'</span></p><p>No selected-resource user grants were issued.</p></article></section>'
        )

    def _resume(self,identity:AuthenticatedCoreAdmin,form:dict)->str:
        verified=self._resolve(identity,form)
        reviewed=self._flow.resume_by_host(
            caller=identity.caller,session_id=identity.session_id,
            verified=verified,user_confirmed=True,
        )
        return (
            '<section><article class="card"><h2>Contract re-attested</h2>'
            '<p>Original shared review: <span class="mono">'
            +_e(reviewed.review_id)+'</span></p>'
            '<p>This action did not activate an installation or issue new permissions.</p>'
            '</article></section>'
        )

    def __call__(self,environ:dict,start_response:Callable)->list[bytes]:
        nonce=secrets.token_urlsafe(18)
        headers=[
            ("Content-Type","text/html; charset=utf-8"),
            ("Cache-Control","no-store, private, max-age=0"),
            ("Pragma","no-cache"),
            ("X-Content-Type-Options","nosniff"),
            ("X-Frame-Options","DENY"),
            ("Referrer-Policy","no-referrer"),
            ("Content-Security-Policy",
             "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
             "form-action 'self'; style-src 'nonce-"+nonce+"'"),
        ]
        status="200 OK"
        try:
            if environ.get("wsgi.url_scheme")!="https":
                raise CoreWitAdminConsoleDenied("trusted HTTPS required")
            identity=self._auth(environ)
            # Even GET listings must be protected by the SAME live active
            # Core auth session and administrator allowlist as any mutation.
            # Validate an active host session for GET and POST without
            # holding a BROKER SQLite writer transaction while the action
            # re-enters the administrative flow; nested BEGIN IMMEDIATE on
            # separate connections would deadlock. Every mutation repeats
            # its OWN live-session check under the full policy fence.
            with self._flow._authenticated(identity.caller,identity.session_id):
                pass
            method=environ.get("REQUEST_METHOD")
            path=environ.get("PATH_INFO")
            if method=="GET" and path==_PATH and not environ.get("QUERY_STRING"):
                title="Signed WIT plugins"
                body=self._list(identity)
            elif method=="POST" and type(path) is str and path.startswith(_PATH):
                suffix=path[len(_PATH):]
                form=self._parse_form(environ,suffix,identity)
                if suffix=="/stage":
                    title="Approve signed capabilities"
                    body=self._stage(identity,form)
                elif suffix=="/approve":
                    review=self._flow.approve_by_host(
                        caller=identity.caller,session_id=identity.session_id,
                        request_id=form["request_id"],
                        displayed_review_digest=form["review_digest"],
                        user_confirmed=True,
                    )
                    title="Contract approved"
                    body=(
                        '<section><article class="card"><h2>Signed contract approved</h2>'
                        '<p>Reviewed publisher: '+_e(review.publisher_id)+'</p>'
                        '<p class="note">Audit witness: <span class="mono">'
                        +_e(review.review_id)+'</span></p>'
                        '<p>Further selected-resource user approvals remain required.</p>'
                        '</article></section>'
                    )
                elif suffix=="/retire":
                    title="Contract revoked"
                    body=self._retire(identity,form)
                elif suffix=="/resume":
                    title="Contract re-attested"
                    body=self._resume(identity,form)
                elif suffix=="/permissions":
                    title="Selected resource grant comparison"
                    body=self._permission_preview(identity,form)
                elif suffix=="/select-resources":
                    title="Review installed resource selection"
                    body=self._preview_selected_resource_commit(identity,form)
                elif suffix=="/save-resources":
                    title="Host resource selection saved"
                    body=self._save_selected_resources(identity,form)
                elif suffix=="/owner-grant":
                    title="Review selected resource-owner assignment"
                    body=self._owner_acl_stage(identity,form,revoke=False)
                elif suffix=="/owner-revoke":
                    title="Review revoking original resource owner"
                    body=self._owner_acl_stage(identity,form,revoke=True)
                elif suffix=="/owner-confirm":
                    title="Original resource-owner ACL updated"
                    body=self._owner_acl_confirm(identity,form)
                elif suffix=="/block-publisher":
                    verified=self._resolve(identity,form)
                    if not self._flow.block_publisher_key_for_tenant_by_host(
                        caller=identity.caller,session_id=identity.session_id,
                        verified=verified,user_confirmed=True,
                    ):
                        raise CoreWitAdminConsoleDenied(
                            "publisher signing key already blocked for tenant"
                        )
                    title="Publisher signing key blocked"
                    body=(
                        '<section><article class="card">'
                        '<h2>Publisher key permanently blocked for this tenant</h2>'
                        '<p>The shared Core review registry now rejects all '
                        'contracts from this signing key for the selected tenant.</p>'
                        '<p>No user grants were issued.</p></article></section>'
                    )
                else:
                    raise CoreWitAdminConsoleDenied("unrecognized admin action")
            else:
                status="404 Not Found"
                title="Not found"
                body='<section class="card"><h2>Page not found</h2></section>'
            # A concurrent logout immediately before response delivery
            # still invalidates rendered sensitive administrator metadata.
            with self._flow._authenticated(identity.caller,identity.session_id):
                pass
            response=self._chrome(identity,title,body,nonce)
        except (SurfaceDenied,ValueError,TypeError):
            status="403 Forbidden"
            response=(
                '<!doctype html><html lang="en"><meta charset="utf-8">'
                '<title>Permission denied</title><h1>Administrative action denied</h1>'
                '<p>Reauthenticate and review the current signed contract.</p></html>'
            ).encode()
        except Exception:
            # No exception, token, signed package or Core identity is ever
            # reflected to an unauthenticated browser request.
            status="500 Internal Server Error"
            response=(
                '<!doctype html><html lang="en"><meta charset="utf-8">'
                '<title>Unavailable</title><h1>Administrative service unavailable</h1>'
                '</html>'
            ).encode()
        headers.append(("Content-Length",str(len(response))))
        start_response(status,headers)
        return [response]


__all__=[
    "CoreWitAdminConsoleWSGI","CoreWitAdminConsoleDenied",
    "AuthenticatedCoreAdmin","HostSelectedWitResourcePlan",
]
