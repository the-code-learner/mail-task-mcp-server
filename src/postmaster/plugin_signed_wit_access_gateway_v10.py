"""Opt-in verified Cloudflare Access gateway for BOTH v10 signed WIT pages.

This is the FIRST integration between the existing RS256/JWKS Core Access
session bridge and the two real signed WIT admin/owner WSGI applications.
No headers, query params or guest wire data can choose principal, tenant,
session or role. The only recognized credential is a locally verified
CF-Access-Jwt-Assertion JWT (issuer+aud+signature+expiry) bound to the
existing host Core authority database. Core admin/owner roles retain
independent tenant/admin allowlists and selected resource ACL checks.

The gateway is an UNMOUNTED, explicitly opted-in WSGI callable. No
production server, MCP endpoint, FastAPI route or v9 WebGUI imports it.
"""
from __future__ import annotations

from dataclasses import dataclass
import hmac
from typing import Callable,Mapping
from urllib.parse import urlsplit

from .plugin_access_jwt_v10 import (
    AccessAuthenticationDenied,CoreAccessSessionBridge,
    CoreRequestIdentity,
)
from .plugin_core_sqlite_reviewed_wit_v10 import CoreSqliteReviewedWitPolicy
from .plugin_extension_surfaces_v10 import SurfaceDenied
from .plugin_signed_wit_admin_console_v10 import (
    AuthenticatedCoreAdmin,CoreWitAdminConsoleWSGI,
    HostSelectedWitResourcePlan,
)
from .plugin_signed_wit_admin_flow_v10 import CoreSignedWitAdminReviewFlow
from .plugin_signed_wit_owner_consent_web_v10 import (
    AuthenticatedCoreResourceOwner,CoreSignedWitOwnerConsentWSGI,
)
from .plugin_signed_wit_owner_grant_flow_v10 import CoreSignedWitOwnerGrantFlow
from .plugin_signed_wasm_package_v10 import VerifiedSignedWasm
from .plugin_tool_catalog_v10 import TrustedCaller
from .system_settings_v10 import SystemSettingsV10
from .file_store import FileStore
from .webgui_file_stream_v10 import CoreFileStoreUploadWSGI
from .webgui_system_settings_v10 import CoreSystemSettingsWSGI
from .webgui_workspace_v10 import WORKSPACE_PATH,render_workspace
from .core_v10_scheduled_mail_consent_web import (
    CoreOriginalScheduledMailOwnerWSGI,
)
from .core_v10_authenticated_mail_consent import (
    AuthenticatedOriginalMailOwnerConsentV10,
)
from .core_v10_scheduled_smtp_guard import (
    OriginalScheduledSMTPSourceGrantV10,
)
from .core_v10_scheduled_mail_source_inventory import (
    SourcePinnedOriginalScheduledMailInventoryV10,
)
from .plugin_wit_permission_review_v10 import (
    CoreSignedWitPermissionReviewer,SignedWitPermissionReview,
)

_ADMIN="/admin/v10/wit"
_OWNER="/owner/v10/wit"
_OWNER_MAIL="/owner/v10/mail"
_SETTINGS="/admin/v10/settings"
_FILES="/admin/v10/files"
_FILES_UPLOAD="/admin/v10/files/upload"
_FILES_DOWNLOAD="/admin/v10/files/download/"
_IDENTITY_MARKER=object()  # Unforgeable through WSGI HTTP string keys.
_MAX_RESPONSE=512*1024


class CoreSignedWitAccessGatewayDenied(SurfaceDenied):
    """Signed-WIT browser gateway denied untrusted request identity."""


@dataclass(frozen=True)
class CoreSignedWitGatewayPaths:
    admin_path:str=_ADMIN
    resource_owner_path:str=_OWNER
    original_scheduled_mail_owner_path:str=_OWNER_MAIL
    system_settings_path:str=_SETTINGS
    file_store_path:str=_FILES
    file_store_upload_path:str=_FILES_UPLOAD
    private_file_download_prefix:str=_FILES_DOWNLOAD


class CoreSignedWitAccessGateway:
    """Trusted Core-only optional WSGI router and verified JWT middleware.

    Requirements for host integration:
      - explicitly opt in; never register in v9's app or expose directly
      - trusted upstream HTTPS scheme/Host, no direct origin bypass
      - separately configured Cloudflare Access issuer, AUD, JWKS and
        host-owned subject-to-tenant resolver
      - original Core auth ledger and permission grant broker are shared
      - separately provisioned administrator+owner browser CSRF keys
      - host-owned inventories; no request-driven resource selection
      - ordinary Core installer/actor ACLs remain required independently

    The same authenticated identity is injected into BOTH pages using an
    object-keyed private WSGI context; no module-level per-request mutable
    global and no extra user principal supplied by any browser form.
    """

    def __init__(
        self,*,bridge:CoreAccessSessionBridge,
        admin_flow:CoreSignedWitAdminReviewFlow,
        reviewed_policy:CoreSqliteReviewedWitPolicy,
        owner_flow:CoreSignedWitOwnerGrantFlow,
        verified_inventory:Callable[[],tuple[VerifiedSignedWasm,...]],
        trusted_signed_plans:Callable[
            [TrustedCaller],tuple[SignedWitPermissionReview,...],
        ],
        permission_reviewer:CoreSignedWitPermissionReviewer,
        trusted_resource_selection:Callable[
            [TrustedCaller,VerifiedSignedWasm],HostSelectedWitResourcePlan,
        ],
        allowed_origin:str,
        admin_csrf_host_key:bytes,
        owner_csrf_host_key:bytes,
        explicit_development_opt_in:bool=False,
        selected_inventory:object|None=None,
        owner_assignment_flow:object|None=None,
        system_settings:SystemSettingsV10|None=None,
        settings_csrf_host_key:bytes|None=None,
        file_store_status:Callable[[],dict]|None=None,
        file_store_upload:FileStore|None=None,
        file_upload_csrf_host_key:bytes|None=None,
        scheduled_mail_owner_consent:AuthenticatedOriginalMailOwnerConsentV10|None=None,
        scheduled_mail_grants:Callable[
            [CoreRequestIdentity],tuple[OriginalScheduledSMTPSourceGrantV10,...],
        ]|None=None,
        scheduled_mail_csrf_host_key:bytes|None=None,
        scheduled_mail_source_inventory:SourcePinnedOriginalScheduledMailInventoryV10|None=None,
    )->None:
        if owner_assignment_flow is not None:
            from .plugin_signed_wit_owner_assignment_v10 import (
                CoreSignedWitOwnerAssignmentFlow,
            )
            if (
                not isinstance(owner_assignment_flow,CoreSignedWitOwnerAssignmentFlow)
                or selected_inventory is None
                or owner_assignment_flow._inventory is not selected_inventory
                or owner_assignment_flow._admin is not admin_flow
                or owner_assignment_flow._authority is not bridge._authority
            ):
                raise TypeError(
                    "authenticated original Core resource owner ACL lifecycle must share exact signed WIT policy"
                )
        if selected_inventory is not None:
            from .plugin_signed_wit_host_resource_inventory_v10 import (
                CoreSignedWitHostResourceInventory,
            )
            # Prevent a host configuration bug from secretly supplying an
            # unpersisted in-memory WIT plan to the owner browser. Both
            # pages must read the SAME stored binding and actual broker.
            if (
                not isinstance(selected_inventory,CoreSignedWitHostResourceInventory)
                or selected_inventory._flow is not admin_flow
                or selected_inventory._reviewer is not permission_reviewer
                or selected_inventory._select is not trusted_resource_selection
                or selected_inventory._verified_inventory is not verified_inventory
                or owner_flow._selected_inventory is not selected_inventory
                or getattr(trusted_signed_plans,"__self__",None) is not selected_inventory
                or getattr(trusted_signed_plans,"__func__",None)
                    is not CoreSignedWitHostResourceInventory.plans_for_owner_by_host
            ):
                raise TypeError(
                    "both signed WIT pages must use the same persistent host selection inventory"
                )
        parsed=urlsplit(allowed_origin) if type(allowed_origin) is str else None
        if (
            explicit_development_opt_in is not True
            or not isinstance(bridge,CoreAccessSessionBridge)
            or not isinstance(admin_flow,CoreSignedWitAdminReviewFlow)
            or not isinstance(reviewed_policy,CoreSqliteReviewedWitPolicy)
            or not isinstance(owner_flow,CoreSignedWitOwnerGrantFlow)
            or not isinstance(permission_reviewer,CoreSignedWitPermissionReviewer)
            or bridge._authority is not admin_flow._authority
            or bridge._authority is not owner_flow._authority
            or admin_flow._policy is not reviewed_policy
            or owner_flow._reviewer is not permission_reviewer
            or permission_reviewer._reviewed_policy is not reviewed_policy
            or not callable(verified_inventory)
            or not callable(trusted_signed_plans)
            or not callable(trusted_resource_selection)
            or parsed is None or parsed.scheme!="https"
            or not parsed.hostname or parsed.username or parsed.password
            or parsed.path or parsed.query or parsed.fragment
            or parsed.port is not None and not 1<=parsed.port<=65535
            or type(admin_csrf_host_key) is not bytes
            or len(admin_csrf_host_key)!=32
            or type(owner_csrf_host_key) is not bytes
            or len(owner_csrf_host_key)!=32
            or hmac.compare_digest(admin_csrf_host_key,owner_csrf_host_key)
        ):
            raise TypeError(
                "explicit opt-in verified Access + original Core signing, "
                "owner grants, inventories and independent HTTPS CSRF keys required"
            )
        if (
            (system_settings is None) != (settings_csrf_host_key is None)
            or (system_settings is not None and (
                not isinstance(system_settings,SystemSettingsV10)
                or type(settings_csrf_host_key) is not bytes
                or len(settings_csrf_host_key)!=32
                or hmac.compare_digest(settings_csrf_host_key,admin_csrf_host_key)
                or hmac.compare_digest(settings_csrf_host_key,owner_csrf_host_key)
            ))
            or (file_store_status is not None and (
                system_settings is None or not callable(file_store_status)
            ))
            or (file_store_upload is None) != (file_upload_csrf_host_key is None)
            or (file_store_upload is not None and (
                system_settings is None
                or not isinstance(file_store_upload, FileStore)
                or file_store_upload._settings is not system_settings
                or type(file_upload_csrf_host_key) is not bytes
                or len(file_upload_csrf_host_key) != 32
                or any(hmac.compare_digest(file_upload_csrf_host_key, secret)
                       for secret in (
                           admin_csrf_host_key, owner_csrf_host_key,
                           settings_csrf_host_key,
                       ) if secret is not None)
            ))
        ):
            raise TypeError("independent v10 System Settings store and CSRF host key required")
        if (
            (scheduled_mail_owner_consent is None)!=(
                scheduled_mail_grants is None
            )
            or (scheduled_mail_owner_consent is None)!=(
                scheduled_mail_csrf_host_key is None
            )
            or (scheduled_mail_owner_consent is not None and (
                not isinstance(
                    scheduled_mail_owner_consent,AuthenticatedOriginalMailOwnerConsentV10
                )
                or scheduled_mail_owner_consent._bridge is not bridge
                or not callable(scheduled_mail_grants)
                or type(scheduled_mail_csrf_host_key) is not bytes
                or len(scheduled_mail_csrf_host_key)!=32
                or any(
                    hmac.compare_digest(scheduled_mail_csrf_host_key,key)
                    for key in (
                        admin_csrf_host_key,owner_csrf_host_key,
                        settings_csrf_host_key,file_upload_csrf_host_key,
                        scheduled_mail_owner_consent._key,
                    ) if key is not None
                )
            ))
        ):
            raise TypeError(
                "Core scheduled-mail owner requires shared original signed Access "
                "bridge and independent original-owner browser CSRF key"
            )
        if (
            scheduled_mail_source_inventory is not None
            and (
                not isinstance(
                    scheduled_mail_source_inventory,SourcePinnedOriginalScheduledMailInventoryV10
                )
                or scheduled_mail_owner_consent is None
                or scheduled_mail_source_inventory.authority is not scheduled_mail_owner_consent
                or scheduled_mail_grants is not scheduled_mail_source_inventory
            )
        ):
            raise TypeError(
                "original signed mail browser source must be bound to exact "
                "pinned source and original owner consent authority"
            )
        self._bridge=bridge
        self._workspace_mail_read=None
        self._workspace_tasks_read=None
        self._workspace_knowledge_read=None
        self._workspace_files_read=None
        self._workspace_database_read=None
        self._workspace_events_read=None
        self._authority=bridge._authority
        self._origin=allowed_origin
        self._host=parsed.netloc
        self._admin=CoreWitAdminConsoleWSGI(
            flow=admin_flow,policy=reviewed_policy,
            trusted_identity=self._admin_identity,
            verified_inventory=verified_inventory,
            permission_reviewer=permission_reviewer,
            trusted_resource_selection=trusted_resource_selection,
            allowed_origin=allowed_origin,
            csrf_host_key=admin_csrf_host_key,
            selected_inventory=selected_inventory,
            owner_assignment_flow=owner_assignment_flow,
            show_system_settings=system_settings is not None,
        )
        self._owner=CoreSignedWitOwnerConsentWSGI(
            flow=owner_flow,
            trusted_identity=self._owner_identity,
            trusted_signed_plans=trusted_signed_plans,
            allowed_origin=allowed_origin,
            csrf_host_key=owner_csrf_host_key,
        )
        self._settings=(
            CoreSystemSettingsWSGI(
                store=system_settings,admin_flow=admin_flow,
                trusted_identity=self._admin_identity,
                allowed_origin=allowed_origin,
                csrf_host_key=settings_csrf_host_key,
                file_store_status=file_store_status,
                show_file_upload=file_store_upload is not None,
            ) if system_settings is not None else None
        )
        self._mail=(
            CoreOriginalScheduledMailOwnerWSGI(
                authority=scheduled_mail_owner_consent,
                trusted_identity=self._identity,
                trusted_source_grants=scheduled_mail_grants,
                allowed_origin=allowed_origin,
                csrf_host_key=scheduled_mail_csrf_host_key,
                trusted_source_inventory=scheduled_mail_source_inventory,
                explicit_development_opt_in=True,
            ) if scheduled_mail_owner_consent is not None else None
        )
        self._files=(
            CoreFileStoreUploadWSGI(
                store=file_store_upload,
                settings=system_settings,
                admin_flow=admin_flow,
                trusted_identity=self._admin_identity,
                revalidate_identity=self._revalidate_admin,
                allowed_origin=allowed_origin,
                csrf_host_key=file_upload_csrf_host_key,
            ) if file_store_upload is not None else None
        )

    def _revalidate_admin(
        self, environ:Mapping, auth:AuthenticatedCoreAdmin
    )->None:
        _, current=self._authenticate(environ)
        if (current!=self._identity(environ)
            or current.caller!=auth.caller
            or current.host_session_id!=auth.session_id):
            raise CoreSignedWitAccessGatewayDenied(
                "Core upload login changed during transfer"
            )

    @staticmethod
    def _identity(environ:Mapping)->CoreRequestIdentity:
        identity=environ.get(_IDENTITY_MARKER)
        if not isinstance(identity,CoreRequestIdentity):
            raise CoreSignedWitAccessGatewayDenied(
                "verified Core WSGI request context unavailable"
            )
        return identity

    def _admin_identity(self,environ:Mapping)->AuthenticatedCoreAdmin:
        authenticated=self._identity(environ)
        return AuthenticatedCoreAdmin(
            authenticated.caller,authenticated.host_session_id,
        )

    def _owner_identity(self,environ:Mapping)->AuthenticatedCoreResourceOwner:
        authenticated=self._identity(environ)
        return AuthenticatedCoreResourceOwner(
            authenticated.caller,authenticated.host_session_id,
        )

    def _authenticate(self,environ:Mapping)->tuple[str,CoreRequestIdentity]:
        # Authentication is done using the EXISTING locally signed RS256
        # CoreAccessSessionBridge; a forwarded email or an external proxy
        # header without a genuine matching signed token has zero authority.
        if (
            not isinstance(environ,Mapping)
            or environ.get("wsgi.url_scheme")!="https"
            or environ.get("HTTP_HOST")!=self._host
        ):
            raise CoreSignedWitAccessGatewayDenied(
                "signed WIT access requires configured HTTPS host"
            )
        matches=[
            value for key,value in environ.items()
            if isinstance(key,str)
            and key.upper()=="HTTP_CF_ACCESS_JWT_ASSERTION"
        ]
        if (
            len(matches)!=1
            or type(matches[0]) is not str
            or not 1<=len(matches[0])<=8192
            or any(c in matches[0] for c in ("\r","\n",","," ","\t"))
        ):
            raise CoreSignedWitAccessGatewayDenied(
                "one original signed Cloudflare Access assertion required"
            )
        token=matches[0]
        try:
            verified=self._bridge.authenticate_headers({
                "Cf-Access-Jwt-Assertion":token,
            })
        except (AccessAuthenticationDenied,ValueError,TypeError) as exc:
            raise CoreSignedWitAccessGatewayDenied(
                "original signed Cloudflare Access and Core session unavailable"
            ) from exc
        return token,verified

    @staticmethod
    def _route(environ:Mapping)->str|None:
        path=environ.get("PATH_INFO")
        if (
            type(path) is not str or len(path)>128
            or "//" in path or "\\" in path or "%" in path
            or environ.get("SCRIPT_NAME") not in (None,"")
        ):
            return None
        if path==WORKSPACE_PATH:
            return "workspace"
        if path==_ADMIN or path.startswith(_ADMIN+"/"):
            return "admin"
        if path==_OWNER or path.startswith(_OWNER+"/"):
            return "owner"
        if path in (
            _OWNER_MAIL,_OWNER_MAIL+"/approve",_OWNER_MAIL+"/revoke",
            _OWNER_MAIL+"/preview",_OWNER_MAIL+"/review",
        ):
            return "mail"
        if path==_SETTINGS:
            return "settings"
        if path in (_FILES, _FILES_UPLOAD):
            return "files"
        if path.startswith(_FILES_DOWNLOAD) and len(path)>len(_FILES_DOWNLOAD):
            return "files_download"
        return None

    @staticmethod
    def _simple(
        start_response:Callable,status:str,reason:str,
    )->list[bytes]:
        # Never echo credential, principal, route parameters or resources.
        response=(
            "<!doctype html><html lang='en'><meta charset='utf-8'>"
            "<title>Unavailable</title><h1>"+reason+"</h1></html>"
        ).encode("ascii")
        start_response(status,[
            ("Content-Type","text/html; charset=utf-8"),
            ("Cache-Control","no-store, private, max-age=0"),
            ("X-Frame-Options","DENY"),
            ("X-Content-Type-Options","nosniff"),
            ("Referrer-Policy","no-referrer"),
            ("Content-Security-Policy",
             "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"),
            ("Content-Length",str(len(response))),
        ])
        return [response]

    def bind_workspace_events_read_by_host(self,read):
        """One-time trusted native event inventory binding."""
        if self._workspace_events_read is not None or not callable(read):
            raise CoreSignedWitAccessGatewayDenied("workspace events binding denied")
        self._workspace_events_read=read

    def bind_workspace_database_read_by_host(self,read):
        if self._workspace_database_read is not None or not callable(read):
            raise CoreSignedWitAccessGatewayDenied("workspace database binding denied")
        self._workspace_database_read=read

    def bind_workspace_resources_read_by_host(self,knowledge,files):
        if (self._workspace_knowledge_read is not None or self._workspace_files_read is not None
            or not callable(knowledge) or not callable(files)):
            raise CoreSignedWitAccessGatewayDenied("workspace resources binding denied")
        self._workspace_knowledge_read=knowledge
        self._workspace_files_read=files

    def bind_workspace_tasks_read_by_host(self,read):
        """One-time trusted read-only scheduler binding, not HTTP registration."""
        if self._workspace_tasks_read is not None or not callable(read):
            raise CoreSignedWitAccessGatewayDenied("workspace Tasks binding denied")
        self._workspace_tasks_read=read

    def bind_workspace_mail_read_by_host(self,read):
        """One-time trusted Core assembly hook; no HTTP registration route."""
        if self._workspace_mail_read is not None or not callable(read):
            raise CoreSignedWitAccessGatewayDenied("workspace Mail binding denied")
        self._workspace_mail_read=read

    def __call__(self,environ:dict,start_response:Callable)->list[bytes]:
        route=self._route(environ)
        if route is None:
            return self._simple(
                start_response,"404 Not Found","Page not found",
            )
        if (route=="settings" and self._settings is None
            or route in ("files","files_download") and self._files is None
            or route=="mail" and self._mail is None):
            return self._simple(
                start_response,"404 Not Found","Page not found",
            )
        try:
            token,original=self._authenticate(environ)
        except CoreSignedWitAccessGatewayDenied:
            return self._simple(
                start_response,"403 Forbidden","Authentication required",
            )
        # The context marker is an unguessable object key not constructible
        # by HTTP headers. Copy so no upstream middleware or concurrent
        # request can alter the identity while the Core handler executes.
        protected=dict(environ)
        protected[_IDENTITY_MARKER]=original
        def workspace(env,respond):
            available={"plugins","consent"}
            if self._settings is not None:available.add("settings")
            if self._files is not None:available.add("files")
            if self._mail is not None:available.add("mail")
            read=self._workspace_mail_read
            tasks=self._workspace_tasks_read
            knowledge=self._workspace_knowledge_read
            files=self._workspace_files_read
            database=self._workspace_database_read
            events=self._workspace_events_read
            return render_workspace(env,available=frozenset(available),start_response=respond,
                mail_read=(lambda **args:read(self._identity(env),**args)) if read is not None else None,
                tasks_read=(lambda **args:tasks(self._identity(env),**args)) if tasks is not None else None,
                knowledge_read=(lambda **args:knowledge(self._identity(env),**args)) if knowledge is not None else None,
                files_read=(lambda **args:files(self._identity(env),**args)) if files is not None else None,
                database_read=(lambda **args:database(self._identity(env),**args)) if database is not None else None,
                events_read=(lambda **args:events(self._identity(env),**args)) if events is not None else None)
        application=(
            workspace if route=="workspace" else
            self._admin if route=="admin" else
            self._owner if route=="owner" else
            self._mail if route=="mail" else
            self._settings if route=="settings" else self._files
        )
        captured=[]
        def hold_response(status,headers,exc_info=None):
            if captured or type(status) is not str or type(headers) is not list:
                raise CoreSignedWitAccessGatewayDenied(
                    "unexpected signed WIT WSGI response"
                )
            captured.append((status,headers))
        if route=="files_download":
            # Byte-stream exception to the 512 KiB browser-page limit: the
            # private Core FileStore has already opened and verified the
            # original blob inode, and owns its file descriptor. Revalidate
            # the signed JWT + original Core session *for every chunk*
            # instead of buffering large file responses in memory.
            result=None
            try:
                result=application(protected,hold_response)
                if len(captured)!=1:
                    raise CoreSignedWitAccessGatewayDenied(
                        "original Core download response unavailable"
                    )
                status,headers=captured[0]
                if (status not in ("200 OK","404 Not Found")
                    or any(
                        type(k) is not str or type(v) is not str
                        or k.lower() in (
                            "set-cookie","location","transfer-encoding",
                        )
                        for k,v in headers
                    )
                    or not any(k.lower()=="content-length" for k,v in headers)):
                    raise CoreSignedWitAccessGatewayDenied(
                        "untrusted Core download response metadata"
                    )
                self._revalidate_admin(protected,self._admin_identity(protected))
            except (SurfaceDenied,AccessAuthenticationDenied,TypeError,ValueError):
                if result is not None and callable(getattr(result,"close",None)):
                    result.close()
                return self._simple(
                    start_response,"403 Forbidden","Authentication required",
                )
            except Exception:
                if result is not None and callable(getattr(result,"close",None)):
                    result.close()
                return self._simple(
                    start_response,"503 Service Unavailable","Service unavailable",
                )
            start_response(status,headers)
            def stream_verified_chunks():
                try:
                    for part in result:
                        if type(part) is not bytes or len(part)>1024*1024:
                            raise CoreSignedWitAccessGatewayDenied(
                                "unbounded private Core file chunk"
                            )
                        # No successful JWT/session lease = no next private
                        # chunk. The declared Content-Length prevents a
                        # partial stream from looking like a complete file.
                        self._revalidate_admin(protected,self._admin_identity(protected))
                        yield part
                finally:
                    closer=getattr(result,"close",None)
                    if callable(closer):
                        closer()
            return stream_verified_chunks()
        try:
            result=application(protected,hold_response)
            try:
                chunks=[]
                size=0
                for chunk in result:
                    if type(chunk) is not bytes:
                        raise CoreSignedWitAccessGatewayDenied(
                            "invalid signed WIT WSGI response body"
                        )
                    size+=len(chunk)
                    if size>_MAX_RESPONSE:
                        raise CoreSignedWitAccessGatewayDenied(
                            "signed WIT WSGI response exceeds maximum"
                        )
                    chunks.append(chunk)
            finally:
                closer=getattr(result,"close",None)
                if callable(closer):
                    closer()
            if len(captured)!=1:
                raise CoreSignedWitAccessGatewayDenied(
                    "signed WIT page did not return a response"
                )
            # Reverify token freshness AND original Core session after
            # application execution, before emitting any private HTML.
            # Logout, JWT expiry or local session revocation in the middle
            # of the request must not leak the rendered original resource.
            _,current=self._authenticate(protected)
            if current!=original:
                raise CoreSignedWitAccessGatewayDenied(
                    "signed WIT Core login changed during response"
                )
        except (SurfaceDenied,AccessAuthenticationDenied,TypeError,ValueError):
            return self._simple(
                start_response,"403 Forbidden","Authentication required",
            )
        except Exception:
            return self._simple(
                start_response,"503 Service Unavailable","Service unavailable",
            )
        status,headers=captured[0]
        # Never forward an untrusted Set-Cookie or external redirect from
        # optional administrative/owner pages.
        if any(
            type(k) is not str or type(v) is not str
            or k.lower() in ("set-cookie","location","transfer-encoding")
            for k,v in headers
        ):
            return self._simple(
                start_response,"503 Service Unavailable","Service unavailable",
            )
        start_response(status,headers)
        return chunks


__all__=[
    "CoreSignedWitAccessGateway","CoreSignedWitGatewayPaths",
    "CoreSignedWitAccessGatewayDenied",
]
