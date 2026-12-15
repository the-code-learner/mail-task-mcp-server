"""First-party-only runtime wiring from an owner-private, signed profile.

No factory names, plugin import paths, provider settings, user-controlled
SQL paths or external JWKS fetching. The activation adapter reads material
before approval, and constructs the original typed Core objects only AFTER
its durable one-use consumption. First boot only, no automatic recovery.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
from types import MappingProxyType
from typing import Any

from postmaster.plugin_access_jwt_v10 import (
    CloudflareAccessVerifier, CoreAccessSessionBridge,
)
from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
from postmaster.plugin_permissions_v10 import PermissionBroker
from postmaster.plugin_scoped_permissions_v10 import ScopedPermissionBroker
from postmaster.plugin_core_service_registry_v10 import CoreInvocationServiceRegistry
from postmaster.plugin_core_wit_import_catalog_v10 import CoreWitImportCatalog
from postmaster.plugin_core_egress_policy_v10 import CoreEgressPolicyPlanner
from postmaster.plugin_signed_wasm_package_v10 import (
    CorePublisherTrustStore, CoreSignedWasmPackageVerifier,
)
from postmaster.plugin_core_sqlite_reviewed_wit_v10 import CoreSqliteReviewedWitPolicy
from postmaster.plugin_wit_permission_review_v10 import CoreSignedWitPermissionReviewer
from postmaster.plugin_signed_wit_admin_flow_v10 import CoreSignedWitAdminReviewFlow
from postmaster.plugin_signed_wit_owner_grant_flow_v10 import CoreSignedWitOwnerGrantFlow
from postmaster.plugin_signed_wit_access_gateway_v10 import CoreSignedWitAccessGateway
from postmaster.plugin_extension_surfaces_v10 import SurfaceDenied
from postmaster.plugin_tool_catalog_v10 import TENANT_RE
from postmaster.system_settings_v10 import SystemSettingsV10, CORE_SETTINGS, _normalize
from v10_offline_handoff_cli import _private_bytes, _json_unique, _require_owner_context

_SCHEMA="postmaster.v10.preproduction.first-party-runtime-profile.v1"
_FIELDS=frozenset(("schema","public_host","issuer","audience","jwks","subjects","settings"))
_KEY_NAMES=("wit-policy","owner-review","admin-csrf","owner-csrf","settings-csrf","upload-csrf",
            "profile-state")
_SETTING_NAMES=frozenset(("FILE_STORE_MAX_BYTES","FILE_STORE_MAX_TOTAL_BYTES",
                          "FILE_STORE_MAX_FILES","FILE_STORE_TEXT_MAX_CHARS"))
_WIRING_KEYS=frozenset(("settings","access_bridge","original_signed_gateway_factory",
                        "public_host","approved_plugin_catalog_by_host"))


class V10FirstPartyRuntimeProfileDenied(PermissionError):
    """Fixed diagnostic for private bootstrap failures."""


def _deny()->None:
    raise V10FirstPartyRuntimeProfileDenied("v10 private first-party runtime profile refused")


def _sha(data:bytes)->str:
    return hashlib.sha256(data).hexdigest()


def _canonical(obj:Any)->bytes:
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def _identity(path:Path)->tuple[int,int]:
    if (
        not isinstance(path,Path) or not path.is_absolute()
        or path.resolve(strict=True)!=path
    ):
        _deny()
    st=path.lstat()
    if (
        not stat.S_ISDIR(st.st_mode) or st.st_uid!=65532
        or stat.S_IMODE(st.st_mode)!=0o700
    ):
        _deny()
    return st.st_dev,st.st_ino


def _disjoint(a:Path,b:Path)->bool:
    return a!=b and a not in b.parents and b not in a.parents


class FirstPartyRuntimeProfile:
    """Private, immutable host-local data; never a guest/MCP object."""

    def __init__(self,*,raw:bytes,data:dict,keys:dict[str,bytes],
                 state_root:Path,state_identity:tuple[int,int],
                 key_identity:tuple[int,int],verifier:CloudflareAccessVerifier):
        self.public_host=data["public_host"]
        self._data=data
        self._keys=MappingProxyType(keys)
        self._state=state_root
        self._identity=state_identity
        self._verifier=verifier
        self._owner=os.getpid()
        self._constructed=False
        self.claim={
            "first_party_runtime_profile_sha256":_sha(raw),
            "first_party_runtime_key_set_sha256":_sha(_canonical(
                {name:_sha(keys[name]) for name in _KEY_NAMES}
            )),
            "first_party_runtime_state_device":state_identity[0],
            "first_party_runtime_state_inode":state_identity[1],
            "first_party_runtime_keys_device":key_identity[0],
            "first_party_runtime_keys_inode":key_identity[1],
            "first_party_runtime_extensions_enabled":False,
        }

    def construct_wiring_by_host(self,*,consumed_claim_sha256:str,recovery_lease=None)->dict[str,Any]:
        """Only called by the owner activation adapter after consumption."""
        try:
            if (
                self._constructed or os.getpid()!=self._owner
                or type(consumed_claim_sha256) is not str
                or re.fullmatch(r"[a-f0-9]{64}",consumed_claim_sha256) is None
                or _identity(self._state)!=self._identity
                or (recovery_lease is None and tuple(self._state.iterdir()))
            ):
                _deny()
            self._constructed=True
            # Reserve this new private root before opening any database.
            # Do not unlink on a partial bootstrap or constructor failure.
            if recovery_lease is not None:
                from v10_owner_file_clean_profile_state import FreshProfileRecoveryLease
                if type(recovery_lease) is not FreshProfileRecoveryLease:
                    _deny()
                recovery_lease.spend_profile_constructor(self,consumed_claim_sha256)
            fd=os.open(self._state,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
            marker=-1
            old_umask=os.umask(0o077)
            try:
                st=os.fstat(fd)
                if (st.st_dev,st.st_ino)!=self._identity or (recovery_lease is None and os.listdir(fd)):
                    _deny()
                if recovery_lease is None:
                    marker=os.open("first-party-bootstrap.consumed",
                        os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,
                        0o600,dir_fd=fd)
                    raw=consumed_claim_sha256.encode("ascii")
                    if os.write(marker,raw)!=len(raw):
                        _deny()
                    os.fsync(marker)
                    os.fsync(fd)
                elif _private_bytes(str(self._state/"first-party-bootstrap.consumed"),limit=64,exact=64)!=consumed_claim_sha256.encode("ascii"):
                    _deny()
                if _identity(self._state)!=self._identity:
                    _deny()
                # Real original Core settings and authorization graph.
                # No imported v9 ACL, unknown user or implicit administrator.
                env=dict(self._data["settings"])
                env.update({
                    "CONTEXT_SEMANTIC_ENABLED":"false",
                    "CONTEXT_MODEL_AUTO_PREPARE":"false",
                    "CONTEXT_MODEL_AUTO_DOWNLOAD":"false",
                    "CONTEXT_MODEL_SOURCE_FALLBACK":"false",
                    "CONTEXT_AUTO_INDEX_ON_SEARCH":"false",
                    "ENABLE_SEND":"false","ALLOW_AUTOMATIC_EMAIL_JOBS":"false",
                })
                settings=SystemSettingsV10(str(self._state/"settings.db"),environment=env)
                broker=PermissionBroker(self._state/"authority.db")
                authority=CoreAuthorityLedger(broker)
                scoped=ScopedPermissionBroker(broker)
                services=CoreInvocationServiceRegistry(authority=authority,scoped=scoped)
                catalog=CoreWitImportCatalog(authority=authority,services=services)
                egress=CoreEgressPolicyPlanner(authority=authority,scoped=scoped)
                verifier=CoreSignedWasmPackageVerifier(trust=CorePublisherTrustStore())
                policy=CoreSqliteReviewedWitPolicy(
                    db_path=self._state/"reviewed-wit.db",host_key=self._keys["wit-policy"],
                    service_build_fingerprints={},verifier=verifier,catalog=catalog,
                    explicit_extensions_disabled=True,
                )
                subjects=MappingProxyType({
                    subject:row["tenant"] for subject,row in self._data["subjects"].items()
                })
                admins=frozenset(
                    (row["tenant"],"cf_"+_sha(
                        (self._data["issuer"]+"\0"+subject).encode("utf-8")
                    )[:48])
                    for subject,row in self._data["subjects"].items() if row["admin"]
                )
                bridge=CoreAccessSessionBridge(
                    verifier=self._verifier,authority=authority,
                    tenant_for_subject=lambda verified:subjects.get(verified.provider_subject),
                )
                admin=CoreSignedWitAdminReviewFlow(
                    authority=authority,policy=policy,allowed_admin_principals=admins,
                )
                reviewer=CoreSignedWitPermissionReviewer(
                    verifier=verifier,catalog=catalog,egress=egress,reviewed_policy=policy,
                )
                owner=CoreSignedWitOwnerGrantFlow(
                    authority=authority,scoped=scoped,reviewer=reviewer,
                    review_key=self._keys["owner-review"],
                )
                def refuse_resource_selection(*_):
                    raise SurfaceDenied("first-party-only Core has no plugin resource selection")
                def gateway_for_store(store):
                    if os.getpid()!=self._owner or _identity(self._state)!=self._identity:
                        _deny()
                    return CoreSignedWitAccessGateway(
                        bridge=bridge,admin_flow=admin,reviewed_policy=policy,owner_flow=owner,
                        verified_inventory=lambda:(),trusted_signed_plans=lambda _:(),
                        permission_reviewer=reviewer,
                        trusted_resource_selection=refuse_resource_selection,
                        allowed_origin="https://"+self.public_host,
                        admin_csrf_host_key=self._keys["admin-csrf"],
                        owner_csrf_host_key=self._keys["owner-csrf"],
                        system_settings=settings,settings_csrf_host_key=self._keys["settings-csrf"],
                        file_store_status=store.status,file_store_upload=store,
                        file_upload_csrf_host_key=self._keys["upload-csrf"],
                        explicit_development_opt_in=True,
                    )
                if _identity(self._state)!=self._identity:
                    _deny()
                return {"settings":settings,"access_bridge":bridge,
                        "original_signed_gateway_factory":gateway_for_store,
                        "public_host":self.public_host}
            finally:
                os.umask(old_umask)
                if marker>=0:
                    os.close(marker)
                os.close(fd)
        except BaseException:
            _deny()


def load_first_party_runtime_profile_by_host(
    *,profile_file:Path,key_root:Path,state_root:Path,
    excluded_roots:tuple[Path,...],
    upgrade_workspace:Path|None=None,upgrade_job_id:str|None=None,
    upgrade_protected_roots:tuple[Path,...]=(),
)->FirstPartyRuntimeProfile:
    """Read/validate only. No SQL, file creation, network or identity adoption."""
    try:
        _require_owner_context()
        state_identity=_identity(state_root)
        key_identity=_identity(key_root)
        # Original upgrade FileStore requires Settings under the private
        # derivative workspace, but never inside original stage/backup or
        # its sealed DB/blob copies. Fresh keeps the external state root.
        state_exclusions=excluded_roots
        if upgrade_workspace is not None:
            if (
                not isinstance(upgrade_workspace,Path)
                or upgrade_workspace.resolve(strict=True)!=upgrade_workspace
                or type(upgrade_job_id) is not str
                or re.fullmatch(r"[a-zA-Z0-9_-]{1,128}",upgrade_job_id) is None
                or state_root!=upgrade_workspace/(
                    "v10-first-party-profile-state-"+upgrade_job_id
                )
                or upgrade_workspace not in excluded_roots
                or not upgrade_protected_roots
                or any(not isinstance(p,Path) or not _disjoint(state_root,p)
                       for p in upgrade_protected_roots)
            ):
                _deny()
            state_exclusions=tuple(p for p in excluded_roots if p!=upgrade_workspace)
        elif upgrade_job_id is not None or upgrade_protected_roots:
            _deny()
        if (
            not isinstance(profile_file,Path)
            or not profile_file.is_absolute()
            or profile_file.resolve(strict=True)!=profile_file
            or not _disjoint(state_root,key_root)
            or not _disjoint(profile_file,state_root)
            or not _disjoint(profile_file,key_root)
            or any(not _disjoint(state_root,p) for p in state_exclusions)
            or any(not _disjoint(key_root,p) for p in excluded_roots)
            or any(not _disjoint(profile_file,excluded) for excluded in excluded_roots)
            or set(p.name for p in key_root.iterdir())!={n+".key" for n in _KEY_NAMES}
        ):
            _deny()
        raw=_private_bytes(str(profile_file),limit=32768)
        data=_json_unique(raw)
        if (
            type(data) is not dict or set(data)!=_FIELDS
            or _canonical(data)!=raw or data["schema"]!=_SCHEMA
            or type(data["public_host"]) is not str
            or not 1<=len(data["public_host"])<=253
            or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",label)
                   for label in data["public_host"].split("."))
            or type(data["subjects"]) is not dict
            or not 1<=len(data["subjects"])<=128
            or type(data["settings"]) is not dict
            or set(data["settings"])-_SETTING_NAMES
        ):
            _deny()
        for subject,row in data["subjects"].items():
            if (
                not re.fullmatch(r"[A-Za-z0-9_.:@-]{1,256}",subject)
                or type(row) is not dict or set(row)!={"tenant","admin"}
                or type(row["tenant"]) is not str or not TENANT_RE.fullmatch(row["tenant"])
                or type(row["admin"]) is not bool
            ):
                _deny()
        if not any(row["admin"] for row in data["subjects"].values()):
            _deny()
        for key,value in data["settings"].items():
            if type(value) is not str or _normalize(CORE_SETTINGS[key],value)!=value:
                _deny()
        verifier=CloudflareAccessVerifier(
            issuer=data["issuer"],audience=data["audience"],jwks=data["jwks"],
        )
        keys={name:_private_bytes(str(key_root/(name+".key")),limit=32,exact=32)
              for name in _KEY_NAMES}
        if (
            len(set(keys.values()))!=len(keys)
            or _identity(state_root)!=state_identity or _identity(key_root)!=key_identity
            or _private_bytes(str(profile_file),limit=32768)!=raw
        ):
            _deny()
        return FirstPartyRuntimeProfile(
            raw=raw,data=data,keys=keys,state_root=state_root,state_identity=state_identity,
            key_identity=key_identity,verifier=verifier,
        )
    except BaseException:
        _deny()
