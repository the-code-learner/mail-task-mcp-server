"""Original v9-upgraded signed Core: one private native event WAL across reattach.

Host-only, nondeployable v10 acceptance. Binds the four already-audited
native->generic event, owner-consent and one-use handoff primitives into a
single private Core state boundary OUTSIDE the strictly eight-DB original
DATA+CODE derivative and both immutable original v9 archive mounts.

A new host must explicitly prove the already-verified original first-party
Core, provide the SAME four independent trusted HMAC keys and the exact
active reviewed extension registry/dispatcher. Reopen is read/audit-only:
no WIT IPC, no MQTT/SMTP/IMAP/network, no automatic consent, no retry.
An in_doubt claim is immutable and unavailable for a second invocation.

This is not a trusted external anti-rollback head or a production recovery
controller. Actual unclean original Core generation restarts still require
separate verified operator procedure and a signed outside-host witness.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
from typing import Any

from postmaster.plugin_core_transactional_event_outbox_v10 import (
    CoreGenericTransactionalEventOutboxV10,
)
from postmaster.plugin_core_event_handoff_v10 import (
    CoreGenericEventHandoffV10,
)
from postmaster.plugin_extension_surfaces_v10 import SurfaceRegistry
from postmaster.plugin_wit_extension_dispatch_v10 import (
    CoreWitExtensionDispatcher,
)
from v10_original_three_domain_signed_core_runtime import (
    OriginalV10ThreeDomainCore,
)
from v10_original_native_event_outbox_materializer import (
    NativeCoreSourceEventMaterializer,
)
from v10_original_native_owner_event_subscriptions import (
    OriginalOwnerNativeEventSubscriptionLedger,
)

_NAME="v10-core-native-events-private"
_SCHEMA="postmaster.v10.preproduction.original-actual-core-persistent-events.v1"


class OriginalNativeEventPersistentCoreDenied(PermissionError):
    """Fixed refusal, never shows original owner/tenant/resource or keys."""


def _deny()->None:
    raise OriginalNativeEventPersistentCoreDenied(
        "original signed Core native event persistence refused"
    )


def _owner_dir(path:Path,*,strict_root:bool=True)->tuple[int,int]:
    try:
        info=path.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid!=os.geteuid()
            or stat.S_IMODE(info.st_mode)!=0o700
            or (info.st_nlink!=2 if strict_root else info.st_nlink<2)
            or path.is_symlink()
        ):
            _deny()
        return info.st_dev,info.st_ino
    except BaseException:
        _deny()


@dataclass(frozen=True)
class OriginalNativeEventPersistentCore:
    """One trusted original Core object, one private WAL, four signed layers."""

    host:OriginalV10ThreeDomainCore
    root:Path
    root_identity:tuple[int,int]
    dispatcher:CoreWitExtensionDispatcher
    surfaces:SurfaceRegistry
    outbox:CoreGenericTransactionalEventOutboxV10
    materializer:NativeCoreSourceEventMaterializer
    subscriptions:OriginalOwnerNativeEventSubscriptionLedger
    handoff:CoreGenericEventHandoffV10
    owner_pid:int

    def snapshot_sha256_by_host(self)->str:
        """One consistent FULL WAL snapshot of FOUR independently HMAC-audited chains.

        Only after signed Core TLS/SDK requests have been fully drained may
        this digest be signed into the ORIGINAL independently witnessed
        generation HEAD. This digest NEVER authorizes a guest or a retry.
        An externally trusted expected original host-head SHA is still
        necessary to prevent synchronized rollback of BOTH head and WAL.
        """
        try:
            before=self.audit_by_host()
            names=(
                ("generic","v10_extension_meta","mode_mac"),
                ("native","v10_native_source_links_meta","meta_mac"),
                ("consent","v10_owner_event_subscription_meta","meta_mac"),
                ("attempts","v10_event_handoff_meta","mode_mac"),
            )
            with self.outbox._connect(readonly=True) as db:
                db.execute("BEGIN")
                if (
                    db.execute("PRAGMA query_only").fetchone()[0]!=1
                    or db.execute("PRAGMA journal_mode").fetchone()[0].lower()!="wal"
                    or db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok"
                ):
                    _deny()
                # Validate all four HMAC chains INSIDE the same snapshot.
                self.outbox._meta(db)
                self.materializer._audit_locked(db)
                self.subscriptions._locked_audit(db)
                self.handoff._audit_locked(db)
                entries=[]
                for name,table,mac_column in names:
                    row=db.execute(
                        "SELECT origin,count,tail_mac,"+mac_column+
                        " FROM "+table+" WHERE id=1"
                    ).fetchone()
                    if row is None:
                        _deny()
                    origin,count,tail,mac=tuple(row)
                    if (
                        type(origin) is not str
                        or re.fullmatch(r"[a-f0-9]{64}",origin) is None
                        or type(count) is not int or count<0
                        or type(tail) is not str
                        or re.fullmatch(r"[a-f0-9]{64}",tail) is None
                        or type(mac) is not str
                        or re.fullmatch(r"[a-f0-9]{64}",mac) is None
                    ):
                        _deny()
                    entries.append([name,origin,count,tail,mac])
            after=self.audit_by_host()
            if before!=after:
                _deny()
            raw=json.dumps(
                [
                    "postmaster.v10.preproduction.signed-original-native-sidecar-snapshot.v1",
                    self.root_identity,list(entries),
                ],sort_keys=True,ensure_ascii=True,
                separators=(",",":"),allow_nan=False,
            ).encode("ascii")
            return hashlib.sha256(raw).hexdigest()
        except BaseException:
            _deny()

    def audit_by_host(self)->dict[str,Any]:
        try:
            if (
                os.getpid()!=self.owner_pid
                or self.host.owner_pid!=self.owner_pid
                or _owner_dir(self.root)!=self.root_identity
                or self.root!=self.outbox.path.parent
                or self.materializer.host is not self.host
                or self.materializer.outbox is not self.outbox
                or self.subscriptions.materializer is not self.materializer
                or self.subscriptions.dispatcher is not self.dispatcher
                or self.handoff.source is not self.outbox
                or self.dispatcher._surfaces is not self.surfaces
                or self.outbox._surfaces is not self.surfaces
                or self.dispatcher._authority is not
                   self.host.access_bridge._authority
                or getattr(
                    self.handoff._owner_subscription_arm_guard,"__self__",None,
                ) is not self.subscriptions
                or getattr(
                    self.handoff._owner_subscription_arm_guard,"__func__",None,
                ) is not (
                    OriginalOwnerNativeEventSubscriptionLedger
                    .assert_live_under_generic_arm_transaction_by_host
                )
            ):
                _deny()
            self.host.recheck_by_host()
            source=self.outbox.audit_all()
            link=self.materializer.audit_by_host()
            consent=self.subscriptions.audit_by_host()
            attempts=self.handoff.audit_all()
            if (
                source["event_count"]<0
                or link["source_to_generic_link_HMAC_chain_verified"] is not True
                or consent["original_native_source_independently_verified"] is not True
                or attempts["source_event_hmac_chain_verified"] is not True
                or attempts["handoff_transition_hmac_chain_verified"] is not True
                or attempts["attempts_replayable_after_crash"]!=0
            ):
                _deny()
            return {
                "kind":_SCHEMA,
                "core_migrated_original_source_verified":True,
                "private_extension_state_under_original_signed_host":True,
                "separate_from_exact_eight_original_v9_copy_databases":True,
                "generic_sqlite_FULL_WAL_event_count":source["event_count"],
                "source_link_hmac_verified":True,
                "owner_subscription_hmac_verified":True,
                "handoff_transition_hmac_verified":True,
                "attempt_prepared_count":attempts["prepared"],
                "attempt_in_doubt_no_auto_replay_count":attempts["in_doubt"],
                "attempt_accepted_count":attempts["accepted"],
                "attempt_review_count":attempts["operator_review"],
                "guest_started_by_recovery":False,
                "auto_rearm_or_dispatch_allowed":False,
                "smtp_imap_network_enabled":False,
                "original_external_rollback_witness_integrated":False,
                "production_ready":False,
            }
        except BaseException:
            _deny()


def attach_original_native_event_persistent_core_by_host(
    *,host:OriginalV10ThreeDomainCore,
    dispatcher:CoreWitExtensionDispatcher,
    surfaces:SurfaceRegistry,
    trusted_host_keys:tuple[bytes,bytes,bytes,bytes],
    initialize_new_private_state:bool=False,
    explicit_development_opt_in:bool=False,
)->OriginalNativeEventPersistentCore:
    """Create OR reattach the SAME trusted original host's persistent WAL.

    Directory is derived from the genuine original host's trusted
    SystemSettings db_path; no caller-supplied path, tenant, resource or
    event ID. The Core's original exact-eight derivative remains intact.
    Both paths independently audit the original source and ALL four WAL
    HMAC chains, requiring the independently furnished stable host keys.
    """
    try:
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or explicit_development_opt_in is not True
            or not isinstance(host,OriginalV10ThreeDomainCore)
            or host.owner_pid!=os.getpid()
            or not isinstance(dispatcher,CoreWitExtensionDispatcher)
            or dispatcher._authority is not host.access_bridge._authority
            or dispatcher._scoped._broker is not
               host.access_bridge._authority._broker
            or not isinstance(surfaces,SurfaceRegistry)
            or dispatcher._surfaces is not surfaces
            or type(trusted_host_keys) is not tuple
            or len(trusted_host_keys)!=4
            or any(
                type(k) is not bytes or len(k)!=32
                for k in trusted_host_keys
            )
            or any(
                hmac.compare_digest(a,b)
                for i,a in enumerate(trusted_host_keys)
                for b in trusted_host_keys[i+1:]
            )
            or type(initialize_new_private_state) is not bool
        ):
            _deny()
        host.recheck_by_host()
        settings_path=Path(host.files.settings.db_path)
        parent=settings_path.parent
        root=parent/_NAME
        actual_original_clone_db=Path(host.files.store.db_path)
        source=host.source._mount
        if (
            not settings_path.is_absolute()
            or settings_path.is_symlink()
            or not parent.is_absolute()
            or parent==Path("/")
            or parent.is_symlink()
            or parent.is_relative_to(source._stage)
            or parent.is_relative_to(source._backup)
            or root.is_relative_to(source._stage)
            or root.is_relative_to(source._backup)
            or root.is_relative_to(actual_original_clone_db.parent)
            or actual_original_clone_db.is_relative_to(root)
        ):
            _deny()
        _owner_dir(parent,strict_root=False)
        if initialize_new_private_state:
            # NEVER create a generic event DB when reopening an existing
            # generation. A missing, stale or partial state must fail
            # closed instead of being silently reinitialized.
            os.mkdir(root,mode=0o700)
        identity=_owner_dir(root)
        outbox=CoreGenericTransactionalEventOutboxV10(
            root=root,host_hmac_key=trusted_host_keys[0],
            surfaces=surfaces,explicit_development_opt_in=True,
            initialize_new_database=initialize_new_private_state,
        )
        materializer=NativeCoreSourceEventMaterializer(
            host=host,outbox=outbox,
            independent_host_hmac_key=trusted_host_keys[1],
            explicit_development_opt_in=True,
            initialize_mode=initialize_new_private_state,
        )
        subscriptions=OriginalOwnerNativeEventSubscriptionLedger(
            materializer=materializer,dispatcher=dispatcher,
            independent_host_hmac_key=trusted_host_keys[2],
            explicit_development_opt_in=True,
            initialize_mode=initialize_new_private_state,
        )
        handoff=CoreGenericEventHandoffV10(
            source=outbox,host_hmac_key=trusted_host_keys[3],
            original_installation_active=lambda caller,entry,generation:
                host.access_bridge._authority.is_active_installation(
                    entry.identity,tenant_id=caller.tenant_id,
                    generation=generation,
                ),
            owner_scoped_event_access=lambda caller,entry,point:
                caller.tenant_id==entry.tenant_id
                and entry in surfaces.discover(caller,point.name)
                and host.access_bridge._authority.is_active_installation(
                    entry.identity,tenant_id=caller.tenant_id,
                    generation=dispatcher._generation,
                )
                and point.phase=="after_commit"
                and point.kind=="event"
                and surfaces.surface(caller,point.name)==point,
            owner_subscription_arm_guard=(
                subscriptions.assert_live_under_generic_arm_transaction_by_host
            ),
            explicit_development_opt_in=True,
            initialize_mode=initialize_new_private_state,
        )
        state=OriginalNativeEventPersistentCore(
            host=host,root=root,root_identity=identity,
            dispatcher=dispatcher,surfaces=surfaces,
            outbox=outbox,materializer=materializer,
            subscriptions=subscriptions,handoff=handoff,
            owner_pid=os.getpid(),
        )
        state.audit_by_host()
        # The ORIGINAL independent host HEAD from a previously CLEAN
        # Core generation must cryptographically pin this sidecar WAL.
        # Otherwise a valid-but-old whole extension DB could be rolled
        # back while reusing the same four trusted HMAC keys. Never fall
        # back to a "latest" local extension state at restart.
        recovered=host.files.recovered_clean_generation
        if recovered is not None:
            guard=getattr(recovered,"host_head_guard",None)
            expected=getattr(
                guard,"expected_native_extension_snapshot_sha256",None,
            )
            if (
                guard is None
                or (not initialize_new_private_state and (
                    type(expected) is not str
                    or state.snapshot_sha256_by_host()!=expected
                ))
                or (initialize_new_private_state and expected is not None)
            ):
                _deny()
        return state
    except BaseException:
        _deny()


__all__=(
    "OriginalNativeEventPersistentCoreDenied",
    "OriginalNativeEventPersistentCore",
    "attach_original_native_event_persistent_core_by_host",
)
