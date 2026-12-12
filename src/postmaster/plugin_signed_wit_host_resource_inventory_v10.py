"""Host-owned durable signed WIT selected-resource inventory (v10 opt-in).

Not a permission grant, owner ACL or guest configuration. The authenticated
Core administrator explicitly binds ONE reviewed Ed25519 signed WIT contract
and its EXACT host-selected resources to the CURRENT installation generation.
The original admin WIT review does not choose or grant resource access.

Persistence uses the SAME original Core Permission Broker SQLite database
as its installation/session/owner scoped grants. Changes to this binding
atomically revoke all older selected scoped grants for that installation.
Every owner-grant stage/commit must check the original current HMAC-sealed
selection under the broker BEGIN IMMEDIATE fence; otherwise a revoked
host resource choice could outlive its original administration review.

HMAC validates database rows, not database version monotonicity. A complete
replay of BOTH an older broker database AND its history can only be prevented
by an independently durable external witness (not supplied here).
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import sqlite3
import time
from typing import Callable,Mapping

from .plugin_authority_ledger_v10 import CoreAuthorityLedger
from .plugin_core_sqlite_reviewed_wit_v10 import CoreSqliteReviewedWitPolicy
from .plugin_extension_surfaces_v10 import SurfaceDenied
from .plugin_permissions_v10 import PluginPermissionDenied
from .plugin_scoped_permissions_v10 import (
    ScopedPermissionBroker,ScopedInstallation,_assert_active,
)
from .plugin_signed_wit_admin_console_v10 import HostSelectedWitResourcePlan
from .plugin_signed_wit_admin_flow_v10 import CoreSignedWitAdminReviewFlow
from .plugin_signed_wasm_package_v10 import VerifiedSignedWasm
from .plugin_tool_catalog_v10 import TrustedCaller,TENANT_RE
from .plugin_wit_permission_review_v10 import (
    CoreSignedWitPermissionReviewer,SignedWitPermissionReview,
)

_SEAL=b"postmaster.v10.signed-wit.host-resource-inventory.v1\0"
_AUDIT_SEAL=b"postmaster.v10.signed-wit.host-resource-inventory-audit.v1\0"
_MAX_PLANS=128
_MAX_GENERATION=1_000_000


class CoreHostWitInventoryDenied(SurfaceDenied):
    """The host's original selected-resource binding is stale/untrusted."""


@dataclass(frozen=True)
class CoreHostWitSelectedReceipt:
    """Safe host-only audit receipt; not a plugin authorization token."""
    tenant_id:str
    installation_id:str
    generation:int
    revision:int
    signed_review_digest:str
    selected_requirement_count:int


class CoreSignedWitHostResourceInventory:
    """Original host-selected, HMAC-sealed signed WIT resource plan ledger."""

    def __init__(
        self,*,authority:CoreAuthorityLedger,
        scoped:ScopedPermissionBroker,
        admin_flow:CoreSignedWitAdminReviewFlow,
        reviewer:CoreSignedWitPermissionReviewer,
        trusted_verified_inventory:Callable[
            [],tuple[VerifiedSignedWasm,...],
        ],
        trusted_resource_selection:Callable[
            [TrustedCaller,VerifiedSignedWasm],HostSelectedWitResourcePlan,
        ],
        resource_may_be_selected:Callable[
            [str,str,str],bool,
        ],
        host_seal_key:bytes,
    )->None:
        if (
            not isinstance(authority,CoreAuthorityLedger)
            or not isinstance(scoped,ScopedPermissionBroker)
            or not isinstance(admin_flow,CoreSignedWitAdminReviewFlow)
            or not isinstance(reviewer,CoreSignedWitPermissionReviewer)
            or authority._broker is not scoped._broker
            or admin_flow._authority is not authority
            or admin_flow._policy is not reviewer._reviewed_policy
            or reviewer._catalog._authority is not authority
            or reviewer._catalog._services._scoped is not scoped
            or not callable(trusted_verified_inventory)
            or not callable(trusted_resource_selection)
            or not callable(resource_may_be_selected)
            or type(host_seal_key) is not bytes
            or len(host_seal_key)!=32
        ):
            raise TypeError(
                "original Core admin/session, signed review, scoped broker, "
                "trusted selected inventory/resolver and 32-byte seal required"
            )
        self._authority=authority
        self._scoped=scoped
        self._flow=admin_flow
        self._reviewer=reviewer
        self._verified_inventory=trusted_verified_inventory
        self._select=trusted_resource_selection
        self._resource_exists=resource_may_be_selected
        self._seal_key=host_seal_key
        with scoped._broker._lock,scoped._broker._connect() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS v10_signed_wit_selected_plan (
                    tenant_id TEXT NOT NULL,
                    installation_id TEXT NOT NULL,
                    plugin_id TEXT NOT NULL,
                    artifact_sha256 TEXT NOT NULL,
                    generation INTEGER NOT NULL,
                    manifest_sha256 TEXT NOT NULL,
                    signed_review_digest TEXT NOT NULL,
                    admin_principal TEXT NOT NULL,
                    selected_json TEXT NOT NULL,
                    revision INTEGER NOT NULL,
                    selected_at INTEGER NOT NULL,
                    row_mac TEXT NOT NULL,
                    PRIMARY KEY(tenant_id,installation_id)
                );
                CREATE TABLE IF NOT EXISTS v10_signed_wit_selected_plan_audit (
                    id INTEGER PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    installation_id TEXT NOT NULL,
                    revision INTEGER NOT NULL,
                    signed_review_digest TEXT NOT NULL,
                    admin_principal TEXT NOT NULL,
                    event TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    row_mac TEXT NOT NULL,
                    audit_mac TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_v10_signed_wit_selected_audit
                  ON v10_signed_wit_selected_plan_audit
                  (tenant_id,installation_id,revision);
                """
            )

    @staticmethod
    def _canonical(fields:Mapping)->bytes:
        try:
            return json.dumps(
                fields,sort_keys=True,separators=(",",":"),
                ensure_ascii=True,allow_nan=False,
            ).encode("ascii")
        except (TypeError,ValueError) as exc:
            raise CoreHostWitInventoryDenied(
                "malformed host-selected WIT inventory content"
            ) from exc

    def _mac(self,domain:bytes,fields:Mapping)->str:
        return hmac.new(
            self._seal_key,domain+self._canonical(fields),
            hashlib.sha256,
        ).hexdigest()

    @staticmethod
    def _row_fields(row:sqlite3.Row)->dict:
        return {
            k:row[k] for k in (
                "tenant_id","installation_id","plugin_id",
                "artifact_sha256","generation","manifest_sha256",
                "signed_review_digest","admin_principal","selected_json",
                "revision","selected_at",
            )
        }

    def _validate_row(self,db:sqlite3.Connection,row:sqlite3.Row)->tuple[str,...]:
        raw=self._row_fields(row)
        if (
            type(row["row_mac"]) is not str
            or not hmac.compare_digest(
                self._mac(_SEAL,raw),row["row_mac"],
            )
            or type(row["revision"]) is not int
            or row["revision"]<1
        ):
            raise CoreHostWitInventoryDenied(
                "HMAC host-selected WIT plan damaged or changed"
            )
        try:
            resources=json.loads(row["selected_json"])
        except (ValueError,TypeError) as exc:
            raise CoreHostWitInventoryDenied(
                "host-selected resource JSON damaged"
            ) from exc
        if (
            not isinstance(resources,list)
            or not 1<=len(resources)<=16
            or any(type(r) is not str for r in resources)
            or self._canonical(resources).decode()!=row["selected_json"]
        ):
            raise CoreHostWitInventoryDenied(
                "host-selected resource list is noncanonical"
            )
        last=db.execute(
            "SELECT tenant_id,installation_id,revision,"
            "signed_review_digest,admin_principal,event,created_at,"
            "row_mac,audit_mac FROM v10_signed_wit_selected_plan_audit "
            "WHERE tenant_id=? AND installation_id=? "
            "ORDER BY revision DESC LIMIT 1",
            (row["tenant_id"],row["installation_id"]),
        ).fetchone()
        if (
            last is None
            or last["revision"]!=row["revision"]
            or last["signed_review_digest"]!=row["signed_review_digest"]
            or last["admin_principal"]!=row["admin_principal"]
            or last["row_mac"]!=row["row_mac"]
            or last["event"] not in ("selected","reselected")
        ):
            raise CoreHostWitInventoryDenied(
                "host-selected WIT audit and current record disagree"
            )
        audit_fields={
            k:last[k] for k in (
                "tenant_id","installation_id","revision",
                "signed_review_digest","admin_principal",
                "event","created_at","row_mac",
            )
        }
        if (
            type(last["audit_mac"]) is not str
            or not hmac.compare_digest(
                self._mac(_AUDIT_SEAL,audit_fields),
                last["audit_mac"],
            )
        ):
            raise CoreHostWitInventoryDenied(
                "host-selected WIT audit entry authentication failed"
            )
        return tuple(resources)

    def _signed_plan(
        self,*,caller:TrustedCaller,verified:VerifiedSignedWasm,
        selected:HostSelectedWitResourcePlan,
    )->SignedWitPermissionReview:
        if (
            not isinstance(caller,TrustedCaller)
            or not isinstance(verified,VerifiedSignedWasm)
            or not isinstance(selected,HostSelectedWitResourcePlan)
            or type(selected.generation) is not int
            or not 1<=selected.generation<=_MAX_GENERATION
            or type(selected.selected_resources) is not tuple
            or selected.previous is not None
            or selected.previous_resources is not None
        ):
            raise CoreHostWitInventoryDenied(
                "original host-only signed WIT inventory binding required"
            )
        for import_def,resource in zip(
            verified.wit_contract.imports,selected.selected_resources,
        ):
            try:
                allowed=self._resource_exists(
                    caller.tenant_id,import_def.required_capability,
                    resource,
                )
            except Exception as exc:
                raise CoreHostWitInventoryDenied(
                    "trusted Core resource inventory lookup unavailable"
                ) from exc
            if allowed is not True:
                raise CoreHostWitInventoryDenied(
                    "resource not in original Core selected resource inventory"
                )
        return self._reviewer.preview_by_host(
            caller=caller,tenant_id=caller.tenant_id,
            verified=verified,generation=selected.generation,
            selected_resources=selected.selected_resources,
            host_authenticated=True,host_is_administrator=True,
        )

    def host_preview_by_host(
        self,*,caller:TrustedCaller,session_id:str,
        verified:VerifiedSignedWasm,
    )->SignedWitPermissionReview:
        """Read-only exact selected WIT resources for a real host admin."""
        with self._flow._authenticated(caller,session_id):
            chosen=self._select(caller,verified)
            plan=self._signed_plan(
                caller=caller,verified=verified,selected=chosen,
            )
        return plan

    def commit_by_host(
        self,*,caller:TrustedCaller,session_id:str,
        verified:VerifiedSignedWasm,
        displayed_review_digest:str,
        user_confirmed:bool,
    )->CoreHostWitSelectedReceipt:
        """Exact separately confirmed host selection; no user grants.

        Changing/replacing a selection first atomically tombstones all
        scoped grants for that same installed incarnation. A previous
        owner-consent flow cannot restore rights after this transaction.
        """
        if (
            user_confirmed is not True
            or type(displayed_review_digest) is not str
            or len(displayed_review_digest)!=64
        ):
            raise CoreHostWitInventoryDenied(
                "explicit exact resource selection confirmation required"
            )
        # The admin and source inventory checks are intentionally separate
        # from a publisher signing review; merely reviewing WIT imports
        # never installs, selects or grants user resources.
        plan=self.host_preview_by_host(
            caller=caller,session_id=session_id,verified=verified,
        )
        if not hmac.compare_digest(
            plan.review_digest,displayed_review_digest,
        ):
            raise CoreHostWitInventoryDenied(
                "host resource scope or original signed WIT review changed"
            )
        identity=ScopedInstallation.from_host(
            plan.tenant_id,verified.artifact,plan.generation,
        )
        # Lock order: publisher trust -> broker; signed policy checks must
        # not happen while a different SQLite Core transaction is open.
        with self._reviewer._verifier.trust._lock:
            self._reviewer.assert_current_by_host(plan)
            with self._scoped._broker._lock,self._scoped._broker._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                self._active_admin_under_fence(
                    db,caller=caller,session_id=session_id,
                )
                try:
                    _assert_active(db,identity)
                except PluginPermissionDenied as exc:
                    raise CoreHostWitInventoryDenied(
                        "selected signed WIT installation not currently active"
                    ) from exc
                existing=db.execute(
                    "SELECT * FROM v10_signed_wit_selected_plan "
                    "WHERE tenant_id=? AND installation_id=?",
                    (identity.tenant_id,identity.installation_id),
                ).fetchone()
                if existing is not None:
                    self._validate_row(db,existing)
                    if (
                        existing["generation"]==identity.generation
                        and existing["artifact_sha256"]==identity.artifact_sha256
                        and existing["signed_review_digest"]==plan.review_digest
                    ):
                        return CoreHostWitSelectedReceipt(
                            identity.tenant_id,identity.installation_id,
                            identity.generation,existing["revision"],
                            plan.review_digest,len(plan.requirements),
                        )
                    revision=existing["revision"]+1
                    # Revoke BOTH old admin-level and owner-consent-backed
                    # grants before switching selection, under the exact
                    # same Broker SQLite BEGIN IMMEDIATE write fence.
                    from .plugin_scoped_permissions_v10 import (
                        revoke_installation_scoped_grants,
                    )
                    revoke_installation_scoped_grants(
                        db,tenant_id=identity.tenant_id,
                        installation_id=identity.installation_id,
                        plugin_id=existing["plugin_id"],
                        artifact_sha256=existing["artifact_sha256"],
                        actor=caller.principal_id,
                    )
                    event="reselected"
                else:
                    revision=1
                    event="selected"
                resources=tuple(
                    next(
                        req.resource_id for req in plan.requirements
                        if req.slot==slot.slot
                        and req.capability==slot.required_capability
                    ) for slot in verified.wit_contract.imports
                )
                # Non-user-controlled canonical package selector and
                # selected resource IDs are sealed with a separate host key.
                now=int(time.time())
                fields={
                    "tenant_id":identity.tenant_id,
                    "installation_id":identity.installation_id,
                    "plugin_id":identity.plugin_id,
                    "artifact_sha256":identity.artifact_sha256,
                    "generation":identity.generation,
                    "manifest_sha256":plan.manifest_sha256,
                    "signed_review_digest":plan.review_digest,
                    "admin_principal":caller.principal_id,
                    "selected_json":self._canonical(resources).decode(),
                    "revision":revision,
                    "selected_at":now,
                }
                seal=self._mac(_SEAL,fields)
                db.execute(
                    "INSERT INTO v10_signed_wit_selected_plan "
                    "(tenant_id,installation_id,plugin_id,artifact_sha256,"
                    "generation,manifest_sha256,signed_review_digest,"
                    "admin_principal,selected_json,revision,selected_at,row_mac)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?)"
                    " ON CONFLICT(tenant_id,installation_id) DO UPDATE SET "
                    "plugin_id=excluded.plugin_id,"
                    "artifact_sha256=excluded.artifact_sha256,"
                    "generation=excluded.generation,"
                    "manifest_sha256=excluded.manifest_sha256,"
                    "signed_review_digest=excluded.signed_review_digest,"
                    "admin_principal=excluded.admin_principal,"
                    "selected_json=excluded.selected_json,"
                    "revision=excluded.revision,"
                    "selected_at=excluded.selected_at,"
                    "row_mac=excluded.row_mac",
                    tuple(fields.values())+(seal,),
                )
                audit={
                    "tenant_id":identity.tenant_id,
                    "installation_id":identity.installation_id,
                    "revision":revision,
                    "signed_review_digest":plan.review_digest,
                    "admin_principal":caller.principal_id,
                    "event":event,
                    "created_at":now,
                    "row_mac":seal,
                }
                db.execute(
                    "INSERT INTO v10_signed_wit_selected_plan_audit "
                    "(tenant_id,installation_id,revision,"
                    "signed_review_digest,admin_principal,event,"
                    "created_at,row_mac,audit_mac)"
                    " VALUES(?,?,?,?,?,?,?,?,?)",
                    tuple(audit.values())+(self._mac(_AUDIT_SEAL,audit),),
                )
        return CoreHostWitSelectedReceipt(
            identity.tenant_id,identity.installation_id,
            identity.generation,revision,plan.review_digest,
            len(plan.requirements),
        )

    def _active_admin_under_fence(
        self,db:sqlite3.Connection,*,caller:TrustedCaller,
        session_id:str,
    )->None:
        if (
            not isinstance(caller,TrustedCaller)
            or (caller.tenant_id,caller.principal_id)
                not in self._flow._admins
            or type(session_id) is not str
            or not 32<=len(session_id)<=64
        ):
            raise CoreHostWitInventoryDenied(
                "original host administrator and Core session required"
            )
        session=db.execute(
            "SELECT principal_id,tenant_id,revoked_at,expires_at "
            "FROM v10_core_sessions WHERE session_id=?",
            (session_id,),
        ).fetchone()
        if (
            session is None
            or session["principal_id"]!=caller.principal_id
            or session["tenant_id"]!=caller.tenant_id
            or session["revoked_at"] is not None
            or session["expires_at"]<=int(time.time())
        ):
            raise CoreHostWitInventoryDenied(
                "admin Core login expired before resource selection commit"
            )

    def assert_current_under_broker_fence(
        self,db:sqlite3.Connection,plan:SignedWitPermissionReview,
    )->None:
        """Owner consent calls this WITH original broker BEGIN IMMEDIATE."""
        if (
            not isinstance(db,sqlite3.Connection)
            or db.in_transaction is not True
            or not isinstance(plan,SignedWitPermissionReview)
        ):
            raise CoreHostWitInventoryDenied(
                "exact current host-selected WIT plan and transaction required"
            )
        row=db.execute(
            "SELECT * FROM v10_signed_wit_selected_plan "
            "WHERE tenant_id=? AND installation_id=?",
            (plan.tenant_id,plan.installation_id),
        ).fetchone()
        if row is None:
            raise CoreHostWitInventoryDenied(
                "no original admin-approved selected-resource inventory"
            )
        resources=self._validate_row(db,row)
        if (
            row["generation"]!=plan.generation
            or row["plugin_id"]!=plan.plugin_id
            or row["artifact_sha256"]!=plan.artifact_sha256
            or row["manifest_sha256"]!=plan.manifest_sha256
            or row["signed_review_digest"]!=plan.review_digest
            or (plan.tenant_id,row["admin_principal"]) not in self._flow._admins
            or not isinstance(plan._verified,VerifiedSignedWasm)
            or len(plan._verified.wit_contract.imports)!=len(resources)
        ):
            raise CoreHostWitInventoryDenied(
                "signed plugin selection changed since owner consent preview"
            )
        for slot,resource in zip(
            plan._verified.wit_contract.imports,resources,
        ):
            original=[
                req.resource_id for req in plan.requirements
                if req.slot==slot.slot
                and req.capability==slot.required_capability
            ]
            if original!=[resource]:
                raise CoreHostWitInventoryDenied(
                    "original signed selected resource scope changed"
                )
        identity=ScopedInstallation.from_host(
            plan.tenant_id,plan._verified.artifact,plan.generation,
        )
        try:
            _assert_active(db,identity)
        except PluginPermissionDenied as exc:
            raise CoreHostWitInventoryDenied(
                "host-selected signed WIT generation no longer active"
            ) from exc

    def assert_live_resources_by_host(
        self,plan:SignedWitPermissionReview,
    )->None:
        """Check the original host resource catalogs BEFORE broker locking.

        The contact domain DB may acquire the broker grant fence for
        mutations: never invert domain->broker ordering by looking up
        contacts while holding the broker BEGIN IMMEDIATE transaction.
        The real Core domain independently rechecks resource existence
        for each effect, so this is not a cross-DB snapshot guarantee.
        """
        if (
            not isinstance(plan,SignedWitPermissionReview)
            or not isinstance(plan._verified,VerifiedSignedWasm)
            or plan.manifest_sha256!=plan._verified.wit_contract.digest
        ):
            raise CoreHostWitInventoryDenied(
                "original reviewed host resource inventory required"
            )
        for import_def in plan._verified.wit_contract.imports:
            matching=[
                item.resource_id for item in plan.requirements
                if item.slot==import_def.slot
                and item.capability==import_def.required_capability
            ]
            if len(matching)!=1:
                raise CoreHostWitInventoryDenied(
                    "signed WIT requirement and host selected resource mismatch"
                )
            try:
                allowed=self._resource_exists(
                    plan.tenant_id,import_def.required_capability,matching[0],
                )
            except Exception as exc:
                raise CoreHostWitInventoryDenied(
                    "Core resource catalog unavailable during signed selection check"
                ) from exc
            if allowed is not True:
                raise CoreHostWitInventoryDenied(
                    "previously selected signed WIT resource no longer exists in Core"
                )

    def assert_current_by_host(
        self,plan:SignedWitPermissionReview,
    )->None:
        self._reviewer.assert_current_by_host(plan)
        self.assert_live_resources_by_host(plan)
        with self._scoped._broker._lock,self._scoped._broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self.assert_current_under_broker_fence(db,plan)

    def plans_for_tenant_by_host(
        self,tenant_id:str,
    )->tuple[SignedWitPermissionReview,...]:
        """Fresh Core-owned, current reviewed signed plans for owner UI.

        Without a previously authenticated caller, never return this raw
        result directly to HTTP, MCP or plugin code. The WSGI owner page
        independently checks the caller's original resource-owner ACL
        BEFORE displaying any individual selected resource IDs.
        """
        if (
            type(tenant_id) is not str
            or not TENANT_RE.fullmatch(tenant_id)
        ):
            raise CoreHostWitInventoryDenied(
                "host must identify original tenant to list approved WIT"
            )
        candidates=self._verified_inventory()
        if (
            type(candidates) is not tuple
            or len(candidates)>_MAX_PLANS
            or any(not isinstance(x,VerifiedSignedWasm) for x in candidates)
        ):
            raise CoreHostWitInventoryDenied(
                "original signed host WIT package inventory unavailable"
            )
        indexed={
            (v.artifact.installation_id,v.artifact.artifact_sha256):v
            for v in candidates
        }
        if len(indexed)!=len(candidates):
            raise CoreHostWitInventoryDenied(
                "ambiguous original host verified WIT inventory"
            )
        with self._scoped._broker._lock,self._scoped._broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            rows=db.execute(
                "SELECT * FROM v10_signed_wit_selected_plan "
                "WHERE tenant_id=? ORDER BY installation_id LIMIT 129",
                (tenant_id,),
            ).fetchall()
            if len(rows)>_MAX_PLANS:
                raise CoreHostWitInventoryDenied(
                    "too many host-approved signed WIT installations"
                )
            snapshots=[]
            for row in rows:
                resources=self._validate_row(db,row)
                installed=db.execute(
                    "SELECT enabled,generation,plugin_id,artifact_sha256 "
                    "FROM v10_plugin_installations WHERE tenant_id=? "
                    "AND installation_id=?",
                    (tenant_id,row["installation_id"]),
                ).fetchone()
                if (
                    installed is None or installed["enabled"]!=1
                    or installed["generation"]!=row["generation"]
                    or installed["plugin_id"]!=row["plugin_id"]
                    or installed["artifact_sha256"]!=row["artifact_sha256"]
                ):
                    # Disabled / upgraded plugins should not appear as
                    # new consent requests; historical revocation is
                    # still available through original owner grant rows.
                    continue
                verified=indexed.get((
                    row["installation_id"],row["artifact_sha256"],
                ))
                if verified is None:
                    raise CoreHostWitInventoryDenied(
                        "selected signed WIT package no longer in trusted host inventory"
                    )
                if (
                    (tenant_id,row["admin_principal"]) not in self._flow._admins
                ):
                    raise CoreHostWitInventoryDenied(
                        "original WIT resource selection administrator no longer trusted"
                    )
                snapshots.append((
                    TrustedCaller(row["admin_principal"],tenant_id),
                    verified,resources,row["signed_review_digest"],
                    row["generation"],
                ))
        # Only after releasing the Core broker transaction: the reviewer
        # reopens the independent reviewed-policy SQLite ledger.
        result=[]
        for caller,verified,resources,digest,generation in snapshots:
            plan=self._reviewer.preview_by_host(
                caller=caller,tenant_id=tenant_id,
                verified=verified,generation=generation,
                selected_resources=resources,
                host_authenticated=True,host_is_administrator=True,
            )
            if not hmac.compare_digest(
                plan.review_digest,digest,
            ):
                raise CoreHostWitInventoryDenied(
                    "host selected resource or provider endpoint changed"
                )
            self.assert_current_by_host(plan)
            result.append(plan)
        return tuple(result)

    def plans_for_owner_by_host(
        self,owner:TrustedCaller,
    )->tuple[SignedWitPermissionReview,...]:
        """Host-only source for authenticated owner UI, not an ACL grant.

        Owner pages must STILL independently check actual owner resource
        privileges before displaying selected IDs. Only the authenticated
        Core gateway may supply the actor to this method.
        """
        if (
            not isinstance(owner,TrustedCaller)
            or not owner.principal_id
            or owner.principal_id.startswith("plugin:")
        ):
            raise CoreHostWitInventoryDenied(
                "authenticated host owner identity required for signed resources"
            )
        return self.plans_for_tenant_by_host(owner.tenant_id)

    def audit_status_by_host(self,tenant_id:str)->dict:
        with self._scoped._broker._lock,self._scoped._broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            rows=db.execute(
                "SELECT * FROM v10_signed_wit_selected_plan "
                "WHERE tenant_id=?",
                (tenant_id,),
            ).fetchall()
            for row in rows:
                self._validate_row(db,row)
            history=db.execute(
                "SELECT COUNT(*) FROM v10_signed_wit_selected_plan_audit "
                "WHERE tenant_id=?",
                (tenant_id,),
            ).fetchone()[0]
            return {
                "tenant_id":tenant_id,
                "selected_installations":len(rows),
                "selection_events":int(history),
            }


__all__=[
    "CoreSignedWitHostResourceInventory",
    "CoreHostWitInventoryDenied",
    "CoreHostWitSelectedReceipt",
]
