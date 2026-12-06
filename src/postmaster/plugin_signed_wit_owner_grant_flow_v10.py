"""Opt-in resource-owner confirmed signed WIT scoped grant lifecycle.

The publisher/admin WIT review is NOT the resource owner's grant. This Core
host-only service requires a separate revocable authenticated owner session
and an ORIGINAL host-provisioned per-resource owner ACL:

   v10_actor_resource_acl(capability="resources.approve_plugin_access")

The owner must explicitly approve EACH selected requirement separately;
provider.read_scalar and network.http.request are distinct approvals. Each
successful consent writes one original ScopedPermissionBroker SQLite grant,
its ordinary grant audit event, and owner-ACL provenance under ONE broker
BEGIN IMMEDIATE transaction. No guest/plugin/MCP method can grant itself
access. Browser adapters must obtain caller+session from trusted middleware.

A removed/transferred owner ACL invalidates consent-backed grants at the
actual ScopedPermissionBroker authorize AND final decision fence.
"""
from __future__ import annotations

from dataclasses import dataclass,field
import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
import time
from typing import Callable

from .plugin_authority_ledger_v10 import CoreAuthorityLedger
from .plugin_extension_surfaces_v10 import SurfaceDenied
from .plugin_permissions_v10 import (
    PermissionRequest,PluginPermissionDenied,_validate_grant,
)
from .plugin_scoped_permissions_v10 import (
    ScopedPermissionBroker,ScopedInstallation,_assert_active,
    _owner_consent_still_valid,
)
from .plugin_tool_catalog_v10 import TrustedCaller
from .plugin_signed_wit_host_resource_inventory_v10 import (
    CoreSignedWitHostResourceInventory,
)
from .plugin_wit_permission_review_v10 import (
    CoreSignedWitPermissionReviewer,SignedWitPermissionReview,
    SignedWitRequirement,
)

_OWNER_CAPABILITY="resources.approve_plugin_access"
_DOMAIN=b"postmaster.v10.signed-wit-owner-resource-consent.v1\0"
_MAX_PENDING=128


class CoreOwnerGrantDenied(SurfaceDenied):
    """No original selected resource owner consent or expired/revoked stage."""


@dataclass(repr=False)
class _PendingGrant:
    request_id:str
    digest:str
    plan:SignedWitPermissionReview=field(repr=False)
    requirement:SignedWitRequirement=field(repr=False)
    requirement_index:int
    owner:TrustedCaller
    session_id:str=field(repr=False)
    session_revision:int
    owner_acl_revision:int
    installation_revision:int
    created_monotonic:float=field(repr=False)
    expires_monotonic:float=field(repr=False)


class CoreSignedWitOwnerGrantFlow:
    """Five separate original selected-resource grants, never auto-approved."""

    def __init__(
        self,*,authority:CoreAuthorityLedger,
        scoped:ScopedPermissionBroker,
        reviewer:CoreSignedWitPermissionReviewer,
        review_key:bytes,ttl_seconds:int=180,
        grant_ttl_seconds:int=3600,
        monotonic_clock:Callable[[],float]=time.monotonic,
        selected_inventory:CoreSignedWitHostResourceInventory|None=None,
    )->None:
        if (
            not isinstance(authority,CoreAuthorityLedger)
            or not isinstance(scoped,ScopedPermissionBroker)
            or not isinstance(reviewer,CoreSignedWitPermissionReviewer)
            or authority._broker is not scoped._broker
            or reviewer._catalog._authority is not authority
            or reviewer._catalog._services._scoped is not scoped
            or reviewer._reviewed_policy is None
            or type(review_key) is not bytes or len(review_key)!=32
            or type(ttl_seconds) is not int or not 30<=ttl_seconds<=900
            or type(grant_ttl_seconds) is not int
            or not 60<=grant_ttl_seconds<=30*24*3600
            or not callable(monotonic_clock)
            or (selected_inventory is not None and (
                not isinstance(selected_inventory,CoreSignedWitHostResourceInventory)
                or selected_inventory._scoped is not scoped
                or selected_inventory._reviewer is not reviewer
            ))
        ):
            raise TypeError(
                "Core authority, original selected-grant broker, signed review and private consent key required"
            )
        self._authority=authority
        self._scoped=scoped
        self._reviewer=reviewer
        self._selected_inventory=selected_inventory
        self._key=review_key
        self._ttl=ttl_seconds
        self._grant_ttl=grant_ttl_seconds
        self._clock=monotonic_clock
        self._lock=threading.RLock()
        self._pending:dict[str,_PendingGrant]={}

    @property
    def owner_capability(self)->str:
        return _OWNER_CAPABILITY

    def _identity(self,plan:SignedWitPermissionReview)->ScopedInstallation:
        if (
            not isinstance(plan,SignedWitPermissionReview)
            or plan._verified is None
        ):
            raise CoreOwnerGrantDenied("original signed Core WIT resource plan required")
        return ScopedInstallation.from_host(
            plan.tenant_id,plan._verified.artifact,plan.generation,
        )

    def _checked_owner_under_fence(
        self,db:sqlite3.Connection,*,owner:TrustedCaller,
        session_id:str,identity:ScopedInstallation,
        requirement:SignedWitRequirement,
        original_session_rev:int|None=None,
        original_owner_acl_rev:int|None=None,
        original_installation_rev:int|None=None,
    )->tuple[int,int,int]:
        if (
            not isinstance(owner,TrustedCaller)
            or owner.tenant_id!=identity.tenant_id
            or not owner.principal_id
            or owner.principal_id.startswith("plugin:")
            or type(session_id) is not str
            or not 32<=len(session_id)<=64
            or not isinstance(requirement,SignedWitRequirement)
            or requirement.scope!="selected"
            or requirement.visibility not in ("full","none")
        ):
            raise CoreOwnerGrantDenied("trusted authenticated resource owner required")
        now=int(time.time())
        session=db.execute(
            "SELECT revision,expires_at,revoked_at FROM v10_core_sessions "
            "WHERE session_id=? AND tenant_id=? AND principal_id=?",
            (session_id,owner.tenant_id,owner.principal_id),
        ).fetchone()
        acl=db.execute(
            "SELECT allowed,revision FROM v10_actor_resource_acl "
            "WHERE tenant_id=? AND principal_id=? AND resource_id=? "
            "AND capability=?",
            (
                owner.tenant_id,owner.principal_id,
                requirement.resource_id,_OWNER_CAPABILITY,
            ),
        ).fetchone()
        installation=db.execute(
            "SELECT revision,enabled,generation,plugin_id,artifact_sha256 "
            "FROM v10_plugin_installations WHERE tenant_id=? "
            "AND installation_id=?",
            (identity.tenant_id,identity.installation_id),
        ).fetchone()
        if (
            session is None
            or session["revoked_at"] is not None
            or session["expires_at"]<=now
            or acl is None or acl["allowed"]!=1
            or installation is None
            or installation["enabled"]!=1
            or installation["generation"]!=identity.generation
            or installation["plugin_id"]!=identity.plugin_id
            or installation["artifact_sha256"]!=identity.artifact_sha256
            or (original_session_rev is not None
                and session["revision"]!=original_session_rev)
            or (original_owner_acl_rev is not None
                and acl["revision"]!=original_owner_acl_rev)
            or (original_installation_rev is not None
                and installation["revision"]!=original_installation_rev)
        ):
            raise CoreOwnerGrantDenied(
                "owner session, exact selected resource authority or installation changed"
            )
        return (
            int(session["revision"]),int(acl["revision"]),
            int(installation["revision"]),
        )

    def _digest(self,pending:_PendingGrant)->str:
        obj={
            "v":1,"id":pending.request_id,
            "tenant":pending.owner.tenant_id,
            "owner":pending.owner.principal_id,
            "session":pending.session_id,
            "session_revision":pending.session_revision,
            "owner_acl_revision":pending.owner_acl_revision,
            "installation_revision":pending.installation_revision,
            "plugin":pending.plan.plugin_id,
            "installation":pending.plan.installation_id,
            "artifact_sha256":pending.plan.artifact_sha256,
            "generation":pending.plan.generation,
            "signed_review":pending.plan.review_digest,
            "manifest_sha256":pending.plan.manifest_sha256,
            "publisher_key_id":pending.plan.publisher_key_id,
            "index":pending.requirement_index,
            "capability":pending.requirement.capability,
            "service":pending.requirement.service,
            "operation":pending.requirement.operation,
            "resource":pending.requirement.resource_id,
            "visibility":pending.requirement.visibility,
            "expiry_seconds":self._ttl,
            "grant_ttl":self._grant_ttl,
        }
        wire=json.dumps(
            obj,sort_keys=True,separators=(",",":"),
            ensure_ascii=True,allow_nan=False,
        ).encode("ascii")
        return hmac.new(self._key,_DOMAIN+wire,hashlib.sha256).hexdigest()

    def stage_by_host(
        self,*,owner:TrustedCaller,session_id:str,
        plan:SignedWitPermissionReview,requirement_index:int,
    )->str:
        """Authenticated owner stages ONE exact signed resource dependency."""
        if (
            not isinstance(plan,SignedWitPermissionReview)
            or type(requirement_index) is not int
            or not 0<=requirement_index<len(plan.requirements)
            or not isinstance(owner,TrustedCaller)
            or owner.tenant_id!=plan.tenant_id
            # The same person may be BOTH host administrator and a
            # resource owner in a single-user OSS installation, but must
            # still complete TWO separate approval transactions.
            or plan._reviewed_policy is not self._reviewer._reviewed_policy
            or plan._reviewed_witness is None
        ):
            # Resource owner authority is independent of publisher-admin
            # authority, even when both roles belong to one local user.
            raise CoreOwnerGrantDenied(
                "separate resource owner and original reviewed WIT slot required"
            )
        requirement=plan.requirements[requirement_index]
        if requirement.requires_reapproval is not True:
            raise CoreOwnerGrantDenied("signed WIT grant item requires explicit user approval")
        identity=self._identity(plan)
        with self._reviewer._verifier.trust._lock:
            self._reviewer.assert_current_by_host(plan)
            if self._selected_inventory is not None:
                self._selected_inventory.assert_live_resources_by_host(plan)
            with self._scoped._broker._lock,self._scoped._broker._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                if self._selected_inventory is not None:
                    self._selected_inventory.assert_current_under_broker_fence(
                        db,plan,
                    )
                revs=self._checked_owner_under_fence(
                    db,owner=owner,session_id=session_id,
                    identity=identity,requirement=requirement,
                )
        now=self._clock()
        pending=_PendingGrant(
            secrets.token_hex(16),"",plan,requirement,
            requirement_index,owner,session_id,*revs,now,now+self._ttl,
        )
        pending.digest=self._digest(pending)
        with self._lock:
            self._pending={
                k:v for k,v in self._pending.items()
                if self._clock()<v.expires_monotonic
            }
            if len(self._pending)>=_MAX_PENDING:
                raise CoreOwnerGrantDenied("too many pending original owner approvals")
            self._pending[pending.request_id]=pending
        return pending.request_id

    def _snapshot(
        self,*,owner:TrustedCaller,session_id:str,request_id:str,
    )->_PendingGrant:
        if type(request_id) is not str or len(request_id)!=32:
            raise CoreOwnerGrantDenied("invalid resource owner approval reference")
        with self._lock:
            pending=self._pending.get(request_id)
        if (
            pending is None
            or pending.owner!=owner
            or pending.session_id!=session_id
            or self._clock()>=pending.expires_monotonic
            or not hmac.compare_digest(self._digest(pending),pending.digest)
        ):
            raise CoreOwnerGrantDenied("original selected resource consent expired or changed")
        return pending

    def preview_by_host(
        self,*,owner:TrustedCaller,session_id:str,request_id:str,
    )->dict:
        pending=self._snapshot(
            owner=owner,session_id=session_id,request_id=request_id,
        )
        self._reviewer.assert_current_by_host(pending.plan)
        if self._selected_inventory is not None:
            self._selected_inventory.assert_live_resources_by_host(pending.plan)
        identity=self._identity(pending.plan)
        with self._scoped._broker._lock,self._scoped._broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if self._selected_inventory is not None:
                self._selected_inventory.assert_current_under_broker_fence(
                    db,pending.plan,
                )
            self._checked_owner_under_fence(
                db,owner=owner,session_id=session_id,
                identity=identity,requirement=pending.requirement,
                original_session_rev=pending.session_revision,
                original_owner_acl_rev=pending.owner_acl_revision,
                original_installation_rev=pending.installation_revision,
            )
        return {
            "request_id":pending.request_id,
            "review_digest":pending.digest,
            "owner_id":pending.owner.principal_id,
            "tenant_id":pending.owner.tenant_id,
            "plugin_id":pending.plan.plugin_id,
            "installation_id":pending.plan.installation_id,
            "installation_generation":pending.plan.generation,
            "capability":pending.requirement.capability,
            "selected_resource":pending.requirement.resource_id,
            "scope":"selected",
            "visibility":pending.requirement.visibility,
            "change":pending.requirement.change,
            "grant_duration_seconds":self._grant_ttl,
            "expires_in_seconds":max(
                0,int(pending.expires_monotonic-self._clock()),
            ),
            "requires_separate_explicit_confirmation":True,
            "grant_issued":False,
        }

    def approve_by_host(
        self,*,owner:TrustedCaller,session_id:str,
        request_id:str,displayed_review_digest:str,
        user_confirmed:bool,
    )->int:
        if user_confirmed is not True:
            raise CoreOwnerGrantDenied("explicit individual resource-owner approval required")
        with self._lock:
            pending=self._snapshot(
                owner=owner,session_id=session_id,request_id=request_id,
            )
            if (
                type(displayed_review_digest) is not str
                or not hmac.compare_digest(displayed_review_digest,pending.digest)
            ):
                raise CoreOwnerGrantDenied(
                    "selected resource owner displayed digest changed"
                )
            identity=self._identity(pending.plan)
            requirement=pending.requirement
            with self._reviewer._verifier.trust._lock:
                self._reviewer.assert_current_by_host(pending.plan)
                if self._selected_inventory is not None:
                    self._selected_inventory.assert_live_resources_by_host(pending.plan)
                with self._scoped._broker._lock,self._scoped._broker._connect() as db:
                    db.execute("BEGIN IMMEDIATE")
                    if self._selected_inventory is not None:
                        self._selected_inventory.assert_current_under_broker_fence(
                            db,pending.plan,
                        )
                    self._checked_owner_under_fence(
                        db,owner=owner,session_id=session_id,
                        identity=identity,requirement=requirement,
                        original_session_rev=pending.session_revision,
                        original_owner_acl_rev=pending.owner_acl_revision,
                        original_installation_rev=pending.installation_revision,
                    )
                    # Consume the exact stage only AFTER caller/session/
                    # permission checks: unrelated users cannot destroy
                    # someone else's pending approval. Consumption precedes
                    # any persistent grant write.
                    del self._pending[pending.request_id]
                    # WIT uses a host-reviewed Core *import* operation
                    # (e.g. contacts.read_engagement); the PermissionBroker
                    # requires the separate capability operation it grants
                    # (contacts.list_full). Never treat the WIT import name
                    # as an independently grantable broker capability.
                    permitted_service,separator,permitted_operation=(
                        requirement.capability.rpartition(".")
                    )
                    if not separator:
                        raise CoreOwnerGrantDenied(
                            "invalid signed WIT capability for scoped broker"
                        )
                    request=PermissionRequest(
                        permitted_service,permitted_operation,
                        requirement.resource_id,
                    )
                    _validate_grant(
                        request.service,request.operation,
                        "selected",requirement.visibility,
                        (requirement.resource_id,),
                    )
                    if (
                        requirement.capability!=request.service+"."+request.operation
                    ):
                        raise CoreOwnerGrantDenied(
                            "signed WIT required capability differs from selected grant"
                        )
                    _assert_active(db,identity)
                    rows=db.execute(
                        "SELECT id,scope,allowed_resources FROM v10_scoped_plugin_grants "
                        "WHERE tenant_id=? AND installation_id=? "
                        "AND plugin_id=? AND artifact_sha256=? AND generation=? "
                        "AND service=? AND operation=? "
                        "AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)",
                        (
                            identity.tenant_id,identity.installation_id,
                            identity.plugin_id,identity.artifact_sha256,
                            identity.generation,request.service,request.operation,
                            int(time.time()),
                        ),
                    ).fetchall()
                    for row in rows:
                        try:
                            resources=json.loads(row["allowed_resources"])
                        except (TypeError,ValueError) as exc:
                            raise CoreOwnerGrantDenied(
                                "existing scoped grants are malformed"
                            ) from exc
                        overlaps=(
                            row["scope"]=="all_authorized"
                            or (row["scope"]=="selected"
                                and isinstance(resources,list)
                                and requirement.resource_id in resources)
                        )
                        if not overlaps:
                            continue
                        if _owner_consent_still_valid(db,int(row["id"])):
                            raise CoreOwnerGrantDenied(
                                "selected resource already authorized for installed plugin"
                            )
                        # The earlier consent is no longer valid because
                        # its owner ACL revision was revoked/replaced. Make
                        # that old grant an explicit audited tombstone in the
                        # SAME transaction, never revive it on reapproval.
                        db.execute(
                            "UPDATE v10_scoped_plugin_grants SET revoked_at=? "
                            "WHERE id=? AND revoked_at IS NULL",
                            (int(time.time()),int(row["id"])),
                        )
                        db.execute(
                            "INSERT INTO v10_scoped_permission_audit "
                            "(grant_id,tenant_id,installation_id,plugin_id,"
                            "artifact_sha256,generation,event,actor,created_at) "
                            "VALUES(?,?,?,?,?,?,?,?,?)",
                            (
                                int(row["id"]),identity.tenant_id,
                                identity.installation_id,identity.plugin_id,
                                identity.artifact_sha256,identity.generation,
                                "stale_owner_consent_retired",owner.principal_id,
                                int(time.time()),
                            ),
                        )
                    now=int(time.time())
                    expiry=now+self._grant_ttl
                    inserted=db.execute(
                        "INSERT INTO v10_scoped_plugin_grants "
                        "(tenant_id,installation_id,plugin_id,artifact_sha256,"
                        "generation,service,operation,scope,visibility,"
                        "allowed_resources,expires_at,granted_by,granted_at) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (
                            identity.tenant_id,identity.installation_id,
                            identity.plugin_id,identity.artifact_sha256,
                            identity.generation,request.service,request.operation,
                            "selected",requirement.visibility,
                            json.dumps([requirement.resource_id]),
                            expiry,owner.principal_id,now,
                        ),
                    )
                    grant_id=int(inserted.lastrowid)
                    db.execute(
                        "INSERT INTO v10_scoped_owner_consent "
                        "(grant_id,tenant_id,owner_principal_id,resource_id,"
                        "capability,owner_acl_revision,signed_review_digest,"
                        "request_id,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                        (
                            grant_id,identity.tenant_id,owner.principal_id,
                            requirement.resource_id,_OWNER_CAPABILITY,
                            pending.owner_acl_revision,pending.plan.review_digest,
                            pending.request_id,now,
                        ),
                    )
                    db.execute(
                        "INSERT INTO v10_scoped_permission_audit "
                        "(grant_id,tenant_id,installation_id,plugin_id,"
                        "artifact_sha256,generation,event,actor,created_at)"
                        " VALUES(?,?,?,?,?,?,?,?,?)",
                        (
                            grant_id,identity.tenant_id,identity.installation_id,
                            identity.plugin_id,identity.artifact_sha256,
                            identity.generation,"owner_granted",
                            owner.principal_id,now,
                        ),
                    )
                    return grant_id

    def revoke_by_host(
        self,*,owner:TrustedCaller,session_id:str,
        plan:SignedWitPermissionReview,
        grant_id:int,displayed_review_digest:str,
        user_confirmed:bool,
    )->None:
        """The original consent owner can revoke exactly their own grant.

        Resource ownership may already have been removed: revoking the
        original grant is still permitted because it can only REDUCE access.
        An administrator may also revoke through original ScopedBroker API.
        """
        if (
            user_confirmed is not True
            or not isinstance(owner,TrustedCaller)
            or owner.principal_id.startswith("plugin:")
            or not isinstance(plan,SignedWitPermissionReview)
            or owner.tenant_id!=plan.tenant_id
            or type(grant_id) is not int or grant_id<1
            or type(displayed_review_digest) is not str
            or not hmac.compare_digest(
                displayed_review_digest,plan.review_digest,
            )
        ):
            raise CoreOwnerGrantDenied("original consent owner, grant and explicit revocation required")
        identity=self._identity(plan)
        with self._scoped._broker._lock,self._scoped._broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            session=db.execute(
                "SELECT expires_at,revoked_at FROM v10_core_sessions "
                "WHERE tenant_id=? AND principal_id=? AND session_id=?",
                (owner.tenant_id,owner.principal_id,session_id),
            ).fetchone()
            consent=db.execute(
                "SELECT owner_principal_id,tenant_id,resource_id,"
                "signed_review_digest FROM v10_scoped_owner_consent "
                "WHERE grant_id=?",
                (grant_id,),
            ).fetchone()
            if (
                session is None or session["revoked_at"] is not None
                or session["expires_at"]<=int(time.time())
                or consent is None
                or consent["owner_principal_id"]!=owner.principal_id
                or consent["tenant_id"]!=identity.tenant_id
                or consent["signed_review_digest"]!=plan.review_digest
                or not any(
                    req.resource_id==consent["resource_id"]
                    for req in plan.requirements
                )
            ):
                raise CoreOwnerGrantDenied("original consent owner or active Core session unavailable")
            changed=db.execute(
                "UPDATE v10_scoped_plugin_grants SET revoked_at=? "
                "WHERE id=? AND tenant_id=? AND installation_id=? "
                "AND plugin_id=? AND artifact_sha256=? AND generation=? "
                "AND revoked_at IS NULL",
                (
                    int(time.time()),grant_id,identity.tenant_id,
                    identity.installation_id,identity.plugin_id,
                    identity.artifact_sha256,identity.generation,
                ),
            ).rowcount
            if changed!=1:
                raise CoreOwnerGrantDenied(
                    "original resource owner grant already revoked or changed"
                )
            db.execute(
                "INSERT INTO v10_scoped_permission_audit "
                "(grant_id,tenant_id,installation_id,plugin_id,"
                "artifact_sha256,generation,event,actor,created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    grant_id,identity.tenant_id,identity.installation_id,
                    identity.plugin_id,identity.artifact_sha256,
                    identity.generation,"owner_revoked",
                    owner.principal_id,int(time.time()),
                ),
            )

    def _active_owner_session_under_fence(
        self,db:sqlite3.Connection,*,owner:TrustedCaller,session_id:str,
    )->None:
        if (
            not isinstance(owner,TrustedCaller)
            or not owner.principal_id
            or owner.principal_id.startswith("plugin:")
            or type(session_id) is not str
            or not 32<=len(session_id)<=64
        ):
            raise CoreOwnerGrantDenied("authenticated original owner required")
        row=db.execute(
            "SELECT expires_at,revoked_at FROM v10_core_sessions "
            "WHERE tenant_id=? AND principal_id=? AND session_id=?",
            (owner.tenant_id,owner.principal_id,session_id),
        ).fetchone()
        if (
            row is None or row["revoked_at"] is not None
            or row["expires_at"]<=int(time.time())
        ):
            raise CoreOwnerGrantDenied(
                "original resource owner Core session expired or revoked"
            )

    def eligible_requirements_by_host(
        self,*,owner:TrustedCaller,session_id:str,
        plan:SignedWitPermissionReview,
    )->tuple[dict,...]:
        """Only show requirements for resources actually owned by actor.

        A signed publisher request or host administrator's review does not
        entitle another principal to discover selected resource IDs.
        """
        if (
            not isinstance(plan,SignedWitPermissionReview)
            or not isinstance(owner,TrustedCaller)
            or owner.tenant_id!=plan.tenant_id
            or plan._reviewed_policy is not self._reviewer._reviewed_policy
            or plan._reviewed_witness is None
        ):
            raise CoreOwnerGrantDenied("unapproved signed resource-owner review")
        identity=self._identity(plan)
        with self._reviewer._verifier.trust._lock:
            self._reviewer.assert_current_by_host(plan)
            if self._selected_inventory is not None:
                self._selected_inventory.assert_live_resources_by_host(plan)
            visible=[]
            with self._scoped._broker._lock,self._scoped._broker._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                if self._selected_inventory is not None:
                    self._selected_inventory.assert_current_under_broker_fence(
                        db,plan,
                    )
                self._active_owner_session_under_fence(
                    db,owner=owner,session_id=session_id,
                )
                for idx,requirement in enumerate(plan.requirements):
                    try:
                        self._checked_owner_under_fence(
                            db,owner=owner,session_id=session_id,
                            identity=identity,requirement=requirement,
                        )
                    except CoreOwnerGrantDenied:
                        continue
                    capability_service,_,capability_operation=(
                        requirement.capability.rpartition(".")
                    )
                    grants=db.execute(
                        "SELECT id,scope,allowed_resources "
                        "FROM v10_scoped_plugin_grants WHERE tenant_id=? "
                        "AND installation_id=? AND plugin_id=? "
                        "AND artifact_sha256=? AND generation=? "
                        "AND service=? AND operation=? AND revoked_at IS NULL "
                        "AND (expires_at IS NULL OR expires_at>?)",
                        (
                            identity.tenant_id,identity.installation_id,
                            identity.plugin_id,identity.artifact_sha256,
                            identity.generation,capability_service,
                            capability_operation,int(time.time()),
                        ),
                    ).fetchall()
                    already_authorized=False
                    for grant in grants:
                        try:
                            resources=json.loads(grant["allowed_resources"])
                        except (TypeError,ValueError):
                            raise CoreOwnerGrantDenied(
                                "existing Core selected grant scope invalid"
                            )
                        covers=(
                            grant["scope"]=="all_authorized"
                            or (grant["scope"]=="selected"
                                and isinstance(resources,list)
                                and requirement.resource_id in resources)
                        )
                        if (
                            covers and _owner_consent_still_valid(
                                db,int(grant["id"]),
                            )
                        ):
                            already_authorized=True
                            break
                    # An already authorized requirement belongs in the
                    # previous-grants section; do not offer a redundant
                    # consent button that will necessarily be rejected.
                    if already_authorized:
                        continue
                    visible.append({
                        "index":idx,"capability":requirement.capability,
                        "resource_id":requirement.resource_id,
                        "scope":"selected","visibility":requirement.visibility,
                        "change":requirement.change,
                        "installation_id":plan.installation_id,
                        "artifact_sha256":plan.artifact_sha256,
                        "generation":plan.generation,
                        "signed_review_digest":plan.review_digest,
                    })
            return tuple(visible)

    def owner_consents_by_host(
        self,*,owner:TrustedCaller,session_id:str,
    )->tuple[dict,...]:
        """Owner-only history of their own active grant receipts, no URLs.

        Listing an old consent is allowed even if ownership was transferred
        or the publisher was blocked, so the owner can still revoke it.
        Private resource ID is withheld once original owner ACL changes.
        """
        with self._scoped._broker._lock,self._scoped._broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._active_owner_session_under_fence(
                db,owner=owner,session_id=session_id,
            )
            rows=db.execute(
                "SELECT c.grant_id,c.owner_principal_id,c.resource_id,"
                "c.owner_acl_revision,c.capability AS owner_capability,"
                "c.signed_review_digest,g.tenant_id,g.plugin_id,"
                "g.installation_id,g.artifact_sha256,g.generation,"
                "g.service,g.operation,g.visibility,g.expires_at,"
                "g.revoked_at "
                "FROM v10_scoped_owner_consent AS c "
                "JOIN v10_scoped_plugin_grants AS g ON g.id=c.grant_id "
                "WHERE c.tenant_id=? AND c.owner_principal_id=? "
                "AND g.revoked_at IS NULL "
                "ORDER BY c.grant_id DESC LIMIT 257",
                (owner.tenant_id,owner.principal_id),
            ).fetchall()
            if len(rows)>256:
                raise CoreOwnerGrantDenied(
                    "too many individual signed owner consents to display"
                )
            display=[]
            for row in rows:
                acl=db.execute(
                    "SELECT allowed,revision FROM v10_actor_resource_acl "
                    "WHERE tenant_id=? AND principal_id=? AND resource_id=? "
                    "AND capability=?",
                    (
                        owner.tenant_id,owner.principal_id,
                        row["resource_id"],row["owner_capability"],
                    ),
                ).fetchone()
                still_owned=(
                    acl is not None and acl["allowed"]==1
                    and acl["revision"]==row["owner_acl_revision"]
                )
                display.append({
                    "grant_id":row["grant_id"],
                    "plugin_id":row["plugin_id"],
                    "installation_id":row["installation_id"],
                    "generation":row["generation"],
                    "capability":row["service"]+"."+row["operation"],
                    "resource_id":row["resource_id"] if still_owned else None,
                    "owner_acl_current":still_owned,
                    "visibility":row["visibility"],
                    "expires_at":row["expires_at"],
                    "expired":row["expires_at"] is not None
                        and row["expires_at"]<=int(time.time()),
                    "signed_review_digest":row["signed_review_digest"],
                })
            return tuple(display)

    def revoke_stored_consent_by_host(
        self,*,owner:TrustedCaller,session_id:str,
        grant_id:int,displayed_review_digest:str,
        user_confirmed:bool,
    )->None:
        """Revoke an original consent even after signer/installation retires.

        No active Core WIT review is required for a reducing operation.
        Only the original consenting principal can revoke, with a live
        session, exact signed digest and explicit confirmation.
        """
        if (
            user_confirmed is not True
            or type(grant_id) is not int or grant_id<1
            or type(displayed_review_digest) is not str
            or len(displayed_review_digest)!=64
        ):
            raise CoreOwnerGrantDenied("exact owner grant and confirmation required")
        with self._scoped._broker._lock,self._scoped._broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._active_owner_session_under_fence(
                db,owner=owner,session_id=session_id,
            )
            row=db.execute(
                "SELECT g.tenant_id,g.installation_id,g.plugin_id,"
                "g.artifact_sha256,g.generation,c.owner_principal_id,"
                "c.signed_review_digest FROM v10_scoped_owner_consent AS c "
                "JOIN v10_scoped_plugin_grants AS g ON c.grant_id=g.id "
                "WHERE c.grant_id=? AND c.tenant_id=? "
                "AND g.revoked_at IS NULL",
                (grant_id,owner.tenant_id),
            ).fetchone()
            if (
                row is None
                or row["tenant_id"]!=owner.tenant_id
                or row["owner_principal_id"]!=owner.principal_id
                or not hmac.compare_digest(
                    displayed_review_digest,row["signed_review_digest"],
                )
            ):
                raise CoreOwnerGrantDenied(
                    "original signed resource consent not owned or stale"
                )
            now=int(time.time())
            changed=db.execute(
                "UPDATE v10_scoped_plugin_grants SET revoked_at=? "
                "WHERE id=? AND tenant_id=? AND revoked_at IS NULL",
                (now,grant_id,owner.tenant_id),
            ).rowcount
            if changed!=1:
                raise CoreOwnerGrantDenied("original resource consent already retired")
            db.execute(
                "INSERT INTO v10_scoped_permission_audit "
                "(grant_id,tenant_id,installation_id,plugin_id,"
                "artifact_sha256,generation,event,actor,created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    grant_id,row["tenant_id"],row["installation_id"],
                    row["plugin_id"],row["artifact_sha256"],
                    row["generation"],"owner_revoked",
                    owner.principal_id,now,
                ),
            )

    def pending_count_by_host(self)->int:
        with self._lock:
            return sum(
                self._clock()<entry.expires_monotonic
                for entry in self._pending.values()
            )


__all__=["CoreSignedWitOwnerGrantFlow","CoreOwnerGrantDenied"]
