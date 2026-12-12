"""Opt-in Core admin reviewed ownership ACL lifecycle for signed WIT v10.

Resource-selection is NOT an ownership assignment; ownership is NOT a
plugin capability grant. A trusted human administrator, authenticated by
the original revocable Core session, explicitly assigns an approved owner
to ONE host-selected resource. That owner must STILL separately consent
to each plugin WIT capability before any resource grant exists.

Only verified host-provisioned owner identities can be assigned. The
original v10_actor_resource_acl is the sole authoritative owner ACL;
writes and signed audit happen in one original PermissionBroker SQLite
BEGIN IMMEDIATE. No plugin/guest/MCP/HTTP user can mint its own owner ACL.

Original owner ACL revocation MUST remain possible after publisher signing
key revocation, package removal, contact deletion or Core service shutdown.
It requires an exact existing ACL row, selected trusted owner, active admin
session, a one-use HMAC confirmation, and atomically retires all original
consent-backed scoped grants for that owner/resource without touching other
resource owners or tenant scopes. Reassigning later uses a new ACL revision
and never revives older owner consents.

All identities and session IDs originate in trusted Core host middleware.
Never supply a guest-provided caller or session to this host-only service.
"""
from __future__ import annotations

from dataclasses import dataclass,field
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import threading
import time
from typing import Callable

from .plugin_authority_ledger_v10 import CoreAuthorityLedger,_SUBJECT
from .plugin_extension_surfaces_v10 import SurfaceDenied
from .plugin_signed_wit_admin_flow_v10 import CoreSignedWitAdminReviewFlow
from .plugin_signed_wit_host_resource_inventory_v10 import (
    CoreSignedWitHostResourceInventory,
)
from .plugin_signed_wasm_package_v10 import VerifiedSignedWasm
from .plugin_tool_catalog_v10 import TrustedCaller
from .plugin_wit_permission_review_v10 import SignedWitPermissionReview

_OWNER_CAP="resources.approve_plugin_access"
_DOMAIN=b"postmaster.v10.signed-wit.admin-owner-acl.v1\0"
_AUDIT_DOMAIN=b"postmaster.v10.signed-wit.admin-owner-acl-audit.v1\0"
_MAX_PENDING=128
_MAX_OWNERS=64
_MAX_HISTORY=512
_REVIEW_DIGEST=re.compile(r"[a-f0-9]{64}\Z")
_REQ_ID=re.compile(r"[a-f0-9]{32}\Z")


class CoreWitOwnershipDenied(SurfaceDenied):
    """Untrusted Core owner assignment, stale consent or session revoked."""


@dataclass(frozen=True)
class CoreWitOwnershipReceipt:
    """Host-visible ACL decision; never a guest authorization token."""
    tenant_id:str
    owner_principal_id:str
    resource_id:str
    allowed:bool
    acl_revision:int
    retired_scoped_grants:int


@dataclass(repr=False)
class _PendingOwnerACL:
    request_id:str
    digest:str
    caller:TrustedCaller
    session_id:str=field(repr=False)
    owner:TrustedCaller
    resource_id:str
    allowed:bool
    expected_acl_revision:int
    previous_allowed:bool
    signed_review_digest:str
    plan:SignedWitPermissionReview|None=field(repr=False)
    created_monotonic:float=field(repr=False)
    expires_monotonic:float=field(repr=False)


class CoreSignedWitOwnerAssignmentFlow:
    """Original Core admin + selected resource + independently chosen owner."""

    def __init__(
        self,*,authority:CoreAuthorityLedger,
        admin_flow:CoreSignedWitAdminReviewFlow,
        selected_inventory:CoreSignedWitHostResourceInventory,
        verified_owners_for_tenant:Callable[[str],tuple[TrustedCaller,...]],
        confirmation_key:bytes,
        ttl_seconds:int=180,
        monotonic_clock:Callable[[],float]=time.monotonic,
    )->None:
        if (
            not isinstance(authority,CoreAuthorityLedger)
            or not isinstance(admin_flow,CoreSignedWitAdminReviewFlow)
            or not isinstance(selected_inventory,CoreSignedWitHostResourceInventory)
            or admin_flow._authority is not authority
            or selected_inventory._authority is not authority
            or selected_inventory._flow is not admin_flow
            or not callable(verified_owners_for_tenant)
            or type(confirmation_key) is not bytes
            or len(confirmation_key)!=32
            or type(ttl_seconds) is not int
            or not 30<=ttl_seconds<=900
            or not callable(monotonic_clock)
        ):
            raise TypeError(
                "original signed selected Core policy, real admin session, "
                "trusted owner directory and private confirmation key required"
            )
        self._authority=authority
        self._admin=admin_flow
        self._inventory=selected_inventory
        self._owners=verified_owners_for_tenant
        self._key=confirmation_key
        self._ttl=ttl_seconds
        self._clock=monotonic_clock
        self._lock=threading.RLock()
        self._pending:dict[str,_PendingOwnerACL]={}
        with authority._broker._lock,authority._broker._connect() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS v10_signed_wit_owner_acl_audit (
                    id INTEGER PRIMARY KEY,
                    request_id TEXT NOT NULL UNIQUE,
                    tenant_id TEXT NOT NULL,
                    admin_principal_id TEXT NOT NULL,
                    owner_principal_id TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    capability TEXT NOT NULL,
                    previous_acl_revision INTEGER NOT NULL,
                    new_acl_revision INTEGER NOT NULL,
                    allowed INTEGER NOT NULL CHECK(allowed IN(0,1)),
                    signed_review_digest TEXT NOT NULL,
                    retired_grants INTEGER NOT NULL,
                    created_at INTEGER NOT NULL,
                    event_mac TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_v10_signed_wit_owner_acl
                    ON v10_signed_wit_owner_acl_audit
                    (tenant_id,owner_principal_id,resource_id,new_acl_revision);
                """
            )

    def _checked_owners(self,tenant_id:str)->tuple[TrustedCaller,...]:
        try:
            candidates=self._owners(tenant_id)
        except Exception as exc:
            raise CoreWitOwnershipDenied(
                "original Core trusted owner directory unavailable"
            ) from exc
        if (
            type(candidates) is not tuple
            or len(candidates)>_MAX_OWNERS
            or any(
                not isinstance(item,TrustedCaller)
                or item.tenant_id!=tenant_id
                or not item.principal_id
                or item.principal_id.startswith("plugin:")
                for item in candidates
            )
            or len(set(candidates))!=len(candidates)
        ):
            raise CoreWitOwnershipDenied(
                "invalid or ambiguous trusted signed WIT resource owner directory"
            )
        return candidates

    def verified_owners_by_host(
        self,*,caller:TrustedCaller,session_id:str,
    )->tuple[TrustedCaller,...]:
        with self._admin._authenticated(caller,session_id):
            pass
        return self._checked_owners(caller.tenant_id)

    def _current_plan(
        self,caller:TrustedCaller,verified:VerifiedSignedWasm,
    )->SignedWitPermissionReview:
        if not isinstance(verified,VerifiedSignedWasm):
            raise CoreWitOwnershipDenied("original signed Core package required")
        found=[
            plan for plan in self._inventory.plans_for_tenant_by_host(caller.tenant_id)
            if plan.installation_id==verified.artifact.installation_id
            and plan.plugin_id==verified.artifact.plugin_id
            and plan.artifact_sha256==verified.artifact.artifact_sha256
            and plan.manifest_sha256==verified.wit_contract.digest
        ]
        if len(found)!=1:
            raise CoreWitOwnershipDenied(
                "exact current admin-selected signed WIT resource plan unavailable"
            )
        self._inventory.assert_current_by_host(found[0])
        return found[0]

    def _check_admin_under_fence(
        self,db:sqlite3.Connection,*,caller:TrustedCaller,
        session_id:str,
    )->None:
        self._inventory._active_admin_under_fence(
            db,caller=caller,session_id=session_id,
        )

    @staticmethod
    def _acl(
        db:sqlite3.Connection,owner:TrustedCaller,resource_id:str,
    )->tuple[int,bool]:
        current=db.execute(
            "SELECT allowed,revision FROM v10_actor_resource_acl "
            "WHERE tenant_id=? AND principal_id=? AND resource_id=? "
            "AND capability=?",
            (
                owner.tenant_id,owner.principal_id,resource_id,_OWNER_CAP,
            ),
        ).fetchone()
        if current is None:
            return 0,False
        if (
            type(current["revision"]) is not int
            or current["revision"]<1
            or current["allowed"] not in (0,1)
        ):
            raise CoreWitOwnershipDenied(
                "original owner ACL row malformed"
            )
        return current["revision"],bool(current["allowed"])

    def _digest(self,pending:_PendingOwnerACL)->str:
        document={
            "v":1,
            "request":pending.request_id,
            "admin":pending.caller.principal_id,
            "tenant":pending.caller.tenant_id,
            "session":pending.session_id,
            "owner":pending.owner.principal_id,
            "resource":pending.resource_id,
            "capability":_OWNER_CAP,
            "allow":pending.allowed,
            "old_revision":pending.expected_acl_revision,
            "old_allowed":pending.previous_allowed,
            "signed_review":pending.signed_review_digest,
        }
        raw=json.dumps(
            document,sort_keys=True,separators=(",",":"),
        ).encode("utf-8")
        return hmac.new(
            self._key,_DOMAIN+raw,hashlib.sha256,
        ).hexdigest()

    def _stage(
        self,*,caller:TrustedCaller,session_id:str,
        owner:TrustedCaller,resource_id:str,
        allowed:bool,plan:SignedWitPermissionReview|None,
    )->str:
        if (
            not isinstance(caller,TrustedCaller)
            or not isinstance(owner,TrustedCaller)
            or owner.tenant_id!=caller.tenant_id
            or owner.principal_id.startswith("plugin:")
            or not _SUBJECT.fullmatch(owner.principal_id)
            or (allowed and owner not in self._checked_owners(caller.tenant_id))
            or type(resource_id) is not str
            or not resource_id or len(resource_id)>128
            or type(allowed) is not bool
        ):
            raise CoreWitOwnershipDenied(
                "host-selected exact resource owner unavailable"
            )
        if allowed:
            if (
                not isinstance(plan,SignedWitPermissionReview)
                or plan.tenant_id!=caller.tenant_id
                or resource_id not in {r.resource_id for r in plan.requirements}
            ):
                raise CoreWitOwnershipDenied(
                    "owner must be assigned ONLY a selected signed WIT resource"
                )
            self._inventory.assert_current_by_host(plan)
        else:
            if plan is not None:
                raise CoreWitOwnershipDenied(
                    "reducing ownership must use original existing ACL only"
                )
        with self._authority._broker._lock,self._authority._broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._check_admin_under_fence(
                db,caller=caller,session_id=session_id,
            )
            if plan is not None:
                self._inventory.assert_current_under_broker_fence(db,plan)
            revision,prior=self._acl(db,owner,resource_id)
            if prior==allowed:
                raise CoreWitOwnershipDenied(
                    "resource owner ACL already in requested state"
                )
        now=self._clock()
        pending=_PendingOwnerACL(
            secrets.token_hex(16),"",caller,session_id,
            owner,resource_id,allowed,revision,prior,
            plan.review_digest if plan is not None else "",
            plan,now,now+self._ttl,
        )
        pending.digest=self._digest(pending)
        with self._lock:
            self._pending={
                k:v for k,v in self._pending.items()
                if self._clock()<v.expires_monotonic
            }
            if len(self._pending)>=_MAX_PENDING:
                raise CoreWitOwnershipDenied(
                    "too many pending original owner ACL approvals"
                )
            self._pending[pending.request_id]=pending
        return pending.request_id

    def stage_grant_by_host(
        self,*,caller:TrustedCaller,session_id:str,
        verified:VerifiedSignedWasm,owner:TrustedCaller,
        requirement_index:int,
    )->str:
        """Assign management right for ONE saved resource, not plugin grants."""
        if (
            type(requirement_index) is not int
            or requirement_index<0
        ):
            raise CoreWitOwnershipDenied(
                "exact selected signed WIT resource index required"
            )
        plan=self._current_plan(caller,verified)
        if requirement_index>=len(plan.requirements):
            raise CoreWitOwnershipDenied(
                "selected signed WIT resource no longer available"
            )
        return self._stage(
            caller=caller,session_id=session_id,
            owner=owner,resource_id=plan.requirements[requirement_index].resource_id,
            allowed=True,plan=plan,
        )

    def stage_revoke_by_host(
        self,*,caller:TrustedCaller,session_id:str,
        owner:TrustedCaller,resource_id:str,
    )->str:
        """Revoke a previously assigned owner even AFTER signer retirement.

        A resource id is only accepted if the original authoritative owner
        ACL already has allowed=1. There is NO current signed package
        dependency for reducing a former owner's existing rights.
        """
        return self._stage(
            caller=caller,session_id=session_id,
            owner=owner,resource_id=resource_id,
            allowed=False,plan=None,
        )

    def _snapshot(
        self,*,caller:TrustedCaller,session_id:str,
        request_id:str,
    )->_PendingOwnerACL:
        if type(request_id) is not str or _REQ_ID.fullmatch(request_id) is None:
            raise CoreWitOwnershipDenied(
                "invalid original selected owner ACL approval reference"
            )
        with self._lock:
            item=self._pending.get(request_id)
        if (
            item is None
            or item.caller!=caller
            or item.session_id!=session_id
            or self._clock()>=item.expires_monotonic
            or not hmac.compare_digest(self._digest(item),item.digest)
        ):
            raise CoreWitOwnershipDenied(
                "original owner ACL confirmation expired or changed"
            )
        return item

    def preview_by_host(
        self,*,caller:TrustedCaller,session_id:str,request_id:str,
    )->dict:
        pending=self._snapshot(
            caller=caller,session_id=session_id,request_id=request_id,
        )
        if (
            pending.allowed
            and pending.owner not in self._checked_owners(caller.tenant_id)
        ):
            raise CoreWitOwnershipDenied(
                "original owner eligibility changed before granting ownership"
            )
        if pending.plan is not None:
            self._inventory.assert_current_by_host(pending.plan)
        with self._authority._broker._lock,self._authority._broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._check_admin_under_fence(
                db,caller=caller,session_id=session_id,
            )
            if pending.plan is not None:
                self._inventory.assert_current_under_broker_fence(
                    db,pending.plan,
                )
            if self._acl(db,pending.owner,pending.resource_id)!=(
                pending.expected_acl_revision,pending.previous_allowed,
            ):
                raise CoreWitOwnershipDenied(
                    "resource ownership changed after initial admin preview"
                )
        return {
            "request_id":pending.request_id,
            "review_digest":pending.digest,
            "tenant_id":pending.caller.tenant_id,
            "owner_principal_id":pending.owner.principal_id,
            "resource_id":pending.resource_id,
            "capability":_OWNER_CAP,
            "allow":pending.allowed,
            "expected_acl_revision":pending.expected_acl_revision,
            "signed_review_digest":pending.signed_review_digest,
            "expires_in_seconds":max(
                0,int(pending.expires_monotonic-self._clock()),
            ),
            "requires_explicit_confirmation":True,
            "plugin_permissions_granted":False,
        }

    def commit_by_host(
        self,*,caller:TrustedCaller,session_id:str,
        request_id:str,displayed_review_digest:str,
        user_confirmed:bool,
    )->CoreWitOwnershipReceipt:
        if (
            user_confirmed is not True
            or type(displayed_review_digest) is not str
            or _REVIEW_DIGEST.fullmatch(displayed_review_digest) is None
        ):
            raise CoreWitOwnershipDenied(
                "original owner ACL change requires an explicit confirmation"
            )
        with self._lock:
            pending=self._snapshot(
                caller=caller,session_id=session_id,
                request_id=request_id,
            )
            if not hmac.compare_digest(
                displayed_review_digest,pending.digest,
            ):
                raise CoreWitOwnershipDenied(
                    "original owner ACL review fingerprint mismatch"
                )
            if (
                pending.allowed
                and pending.owner not in self._checked_owners(caller.tenant_id)
            ):
                raise CoreWitOwnershipDenied(
                    "chosen original resource owner no longer verified by Core"
                )
            if pending.plan is not None:
                self._inventory.assert_current_by_host(pending.plan)
            # Original Core DB BEGIN IMMEDIATE serializes owner ACL updates
            # with all owner-grant stages/commit and runtime broker decisions.
            with self._authority._broker._lock,self._authority._broker._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                self._check_admin_under_fence(
                    db,caller=caller,session_id=session_id,
                )
                if pending.plan is not None:
                    self._inventory.assert_current_under_broker_fence(
                        db,pending.plan,
                    )
                revision,prior=self._acl(
                    db,pending.owner,pending.resource_id,
                )
                if (revision,prior)!=(
                    pending.expected_acl_revision,pending.previous_allowed
                ) or prior==pending.allowed:
                    raise CoreWitOwnershipDenied(
                        "original owner ACL changed before confirmation"
                    )
                next_revision=revision+1
                now=int(time.time())
                db.execute(
                    "INSERT INTO v10_actor_resource_acl "
                    "(tenant_id,principal_id,resource_id,capability,allowed,revision) "
                    "VALUES(?,?,?,?,?,?) "
                    "ON CONFLICT(tenant_id,principal_id,resource_id,capability) "
                    "DO UPDATE SET allowed=excluded.allowed,"
                    "revision=excluded.revision",
                    (
                        pending.owner.tenant_id,pending.owner.principal_id,
                        pending.resource_id,_OWNER_CAP,int(pending.allowed),
                        next_revision,
                    ),
                )
                retired=0
                if not pending.allowed:
                    # All AND ONLY this ORIGINAL owner's previously
                    # consent-backed grants for the exact resource are
                    # retired in this same SQLite transaction. Existing
                    # ordinary unrelated grants and other owners are not
                    # touched.
                    rows=db.execute(
                        "SELECT g.id,g.installation_id,g.plugin_id,"
                        "g.artifact_sha256,g.generation "
                        "FROM v10_scoped_owner_consent AS c "
                        "JOIN v10_scoped_plugin_grants AS g "
                        "ON g.id=c.grant_id "
                        "WHERE c.tenant_id=? AND c.owner_principal_id=? "
                        "AND c.resource_id=? AND c.capability=? "
                        "AND g.revoked_at IS NULL",
                        (
                            pending.owner.tenant_id,
                            pending.owner.principal_id,pending.resource_id,
                            _OWNER_CAP,
                        ),
                    ).fetchall()
                    if len(rows)>10_000:
                        raise CoreWitOwnershipDenied(
                            "original owner grant inventory exceeds safe revoke batch"
                        )
                    for row in rows:
                        updated=db.execute(
                            "UPDATE v10_scoped_plugin_grants SET revoked_at=? "
                            "WHERE id=? AND revoked_at IS NULL",
                            (now,row["id"]),
                        ).rowcount
                        if updated!=1:
                            raise CoreWitOwnershipDenied(
                                "original owner grant changed while revoking"
                            )
                        db.execute(
                            "INSERT INTO v10_scoped_permission_audit "
                            "(grant_id,tenant_id,installation_id,plugin_id,"
                            "artifact_sha256,generation,event,actor,created_at) "
                            "VALUES(?,?,?,?,?,?,?,?,?)",
                            (
                                row["id"],pending.owner.tenant_id,
                                row["installation_id"],row["plugin_id"],
                                row["artifact_sha256"],row["generation"],
                                "owner_acl_revoked",caller.principal_id,now,
                            ),
                        )
                    retired=len(rows)
                audit={
                    "request_id":pending.request_id,
                    "tenant_id":pending.owner.tenant_id,
                    "admin_principal_id":caller.principal_id,
                    "owner_principal_id":pending.owner.principal_id,
                    "resource_id":pending.resource_id,
                    "capability":_OWNER_CAP,
                    "previous_acl_revision":revision,
                    "new_acl_revision":next_revision,
                    "allowed":int(pending.allowed),
                    "signed_review_digest":pending.signed_review_digest,
                    "retired_grants":retired,
                    "created_at":now,
                }
                seal=hmac.new(
                    self._key,_AUDIT_DOMAIN+json.dumps(
                        audit,sort_keys=True,separators=(",",":"),
                    ).encode("utf-8"),hashlib.sha256,
                ).hexdigest()
                db.execute(
                    "INSERT INTO v10_signed_wit_owner_acl_audit "
                    "(request_id,tenant_id,admin_principal_id,owner_principal_id,"
                    "resource_id,capability,previous_acl_revision,"
                    "new_acl_revision,allowed,signed_review_digest,"
                    "retired_grants,created_at,event_mac)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    tuple(audit.values())+(seal,),
                )
            del self._pending[pending.request_id]
            return CoreWitOwnershipReceipt(
                pending.owner.tenant_id,pending.owner.principal_id,
                pending.resource_id,pending.allowed,next_revision,retired,
            )

    def active_assignments_by_host(
        self,*,caller:TrustedCaller,session_id:str,
    )->tuple[dict,...]:
        """Only authenticated admin sees CURRENT original tenant owner ACLs.

        Including an owner later removed from the verified owner directory
        is essential for an administrator to REVOKE orphaned authority.
        No such identity may be newly granted ownership.
        """
        with self._authority._broker._lock,self._authority._broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._check_admin_under_fence(
                db,caller=caller,session_id=session_id,
            )
            rows=db.execute(
                "SELECT principal_id,resource_id,revision FROM "
                "v10_actor_resource_acl WHERE tenant_id=? "
                "AND capability=? AND allowed=1 "
                "ORDER BY principal_id,resource_id LIMIT 513",
                (caller.tenant_id,_OWNER_CAP),
            ).fetchall()
            if len(rows)>_MAX_HISTORY:
                raise CoreWitOwnershipDenied(
                    "too many original resource owner ACLs to display"
                )
            return tuple({
                "owner_principal_id":row["principal_id"],
                "resource_id":row["resource_id"],
                "revision":row["revision"],
                "capability":_OWNER_CAP,
            } for row in rows
            if type(row["principal_id"]) is str
            and _SUBJECT.fullmatch(row["principal_id"])
            and not row["principal_id"].startswith("plugin:"))

    def audit_status_by_host(
        self,*,caller:TrustedCaller,session_id:str,
    )->dict:
        with self._authority._broker._lock,self._authority._broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._check_admin_under_fence(
                db,caller=caller,session_id=session_id,
            )
            rows=db.execute(
                "SELECT request_id,tenant_id,admin_principal_id,"
                "owner_principal_id,resource_id,capability,"
                "previous_acl_revision,new_acl_revision,allowed,"
                "signed_review_digest,retired_grants,created_at,event_mac "
                "FROM v10_signed_wit_owner_acl_audit "
                "WHERE tenant_id=? ORDER BY id ASC LIMIT 10001",
                (caller.tenant_id,),
            ).fetchall()
            if len(rows)>10_000:
                raise CoreWitOwnershipDenied(
                    "original owner ACL audit validation exceeds capacity"
                )
            for row in rows:
                audit={k:row[k] for k in row.keys() if k!="event_mac"}
                mac=hmac.new(
                    self._key,_AUDIT_DOMAIN+json.dumps(
                        audit,sort_keys=True,separators=(",",":"),
                    ).encode("utf-8"),hashlib.sha256,
                ).hexdigest()
                if not (
                    type(row["event_mac"]) is str
                    and hmac.compare_digest(mac,row["event_mac"])
                ):
                    raise CoreWitOwnershipDenied(
                        "owner ACL decision audit authentication failed"
                    )
            return {
                "tenant_id":caller.tenant_id,
                "ownership_changes":len(rows),
                "scope":"resources.approve_plugin_access",
            }


__all__=[
    "CoreSignedWitOwnerAssignmentFlow",
    "CoreWitOwnershipReceipt","CoreWitOwnershipDenied",
]
