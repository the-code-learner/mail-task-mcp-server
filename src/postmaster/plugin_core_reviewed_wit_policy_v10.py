"""Host-reviewed signed WIT contract policy; NEVER a guest-grant registry.

This v10 development Core object supplies an explicit second trust decision
separate from Ed25519 publisher signature and the Android-style per-resource
user permission broker. The publisher may request a WIT interface; only a
trusted Core administrator can REVIEW that exact signed capability contract,
per tenant/publisher key/plugin. Review does not create ANY permission.

The policy registry never receives WASM/IPC/HTTP calls from a plugin. Its
immutable grant snapshots are revalidated on EVERY signed WIT callback by
CoreWitImportCatalog, including after a worker process has already started.
"""
from __future__ import annotations

from dataclasses import dataclass,field
import secrets
import threading

from .plugin_core_wit_import_catalog_v10 import (
    CoreWitImportCatalog,WitImportManifest,
)
from .plugin_extension_surfaces_v10 import SurfaceDenied
from .plugin_signed_wasm_package_v10 import (
    CoreSignedWasmPackageVerifier,VerifiedSignedWasm,
)
from .plugin_tool_catalog_v10 import TENANT_RE,TrustedCaller


@dataclass(frozen=True,repr=False)
class ReviewedSignedWitContract:
    tenant_id:str
    plugin_id:str
    publisher_id:str
    publisher_key_id:str
    manifest_sha256:str
    abi:str
    contract_version:int
    slot_maxima:tuple[int,...]
    review_id:str=field(repr=False)
    reviewer_id:str=field(repr=False)
    _publisher_root:object=field(repr=False,compare=False)
    _service_bindings:tuple[tuple[str,str,object],...]=field(
        repr=False,compare=False,default=(),
    )

    def metadata_by_host(self)->dict:
        """Trusted host audit metadata, no grant or API credentials."""
        return {
            "tenant_id":self.tenant_id,
            "plugin_id":self.plugin_id,
            "publisher_id":self.publisher_id,
            "manifest_sha256":self.manifest_sha256,
            "contract_version":self.contract_version,
            "slot_count":len(self.slot_maxima),
            "slot_maxima":list(self.slot_maxima),
            "permissions_granted":False,
            "requires_separate_user_approval":True,
        }


class CoreReviewedSignedWitPolicy:
    """Bounded Core host review of exact signed WIT v2 contracts, per tenant.

    This is in-memory security metadata for an opt-in development runner.
    Host persistence/recovery, distributed synchronization and real WebGUI
    authentication require separate security review before production.
    """

    _MAX_SCOPES=256

    def __init__(
        self,*,verifier:CoreSignedWasmPackageVerifier,
        catalog:CoreWitImportCatalog,
    )->None:
        if (
            not isinstance(verifier,CoreSignedWasmPackageVerifier)
            or not isinstance(catalog,CoreWitImportCatalog)
        ):
            raise TypeError("paired Core signed verifier and WIT service catalog required")
        self._verifier=verifier
        self._catalog=catalog
        self._lock=threading.RLock()
        self._approved:dict[tuple[str,str,str,str,str],ReviewedSignedWitContract]={}

    @staticmethod
    def _key(tenant_id:str,verified:VerifiedSignedWasm)->tuple[str,str,str,str,str]:
        return (
            tenant_id,verified.artifact.plugin_id,
            verified.manifest.publisher_id,
            verified.manifest.publisher_key_id,
            verified.wit_contract.digest,
        )

    def review_by_host(
        self,*,caller:TrustedCaller,tenant_id:str,
        verified:VerifiedSignedWasm,host_authenticated:bool,
        host_is_administrator:bool,user_confirmed:bool,
    )->ReviewedSignedWitContract:
        if (
            not isinstance(caller,TrustedCaller)
            or type(tenant_id) is not str
            or not TENANT_RE.fullmatch(tenant_id)
            or caller.tenant_id!=tenant_id
            or type(caller.principal_id) is not str
            or not caller.principal_id
            or caller.principal_id.startswith("plugin:")
            or host_authenticated is not True
            or host_is_administrator is not True
            or user_confirmed is not True
            or not isinstance(verified,VerifiedSignedWasm)
            or verified.artifact.plugin_id!="com.postmaster.multi-service"
        ):
            raise SurfaceDenied("trusted Core administrator signed WIT review required")
        manifest=verified.wit_contract
        if (
            not isinstance(manifest,WitImportManifest)
            or manifest.contract_version!=2
            or not 3<=len(manifest.imports)<=8
            or tuple(e.slot for e in manifest.imports)!=tuple(range(len(manifest.imports)))
            or any(
                type(e.min_value) is not int or e.min_value!=0
                or type(e.max_value) is not int or not 0<=e.max_value<=7
                or e.max_calls!=1
                for e in manifest.imports
            )
        ):
            raise SurfaceDenied("only 3-8 explicitly bounded scalar WIT v2 contracts reviewable")
        # Signature AND CURRENT publisher trust verified before service
        # checks and before editing the review table. Signed capabilities
        # must all match the Core's exact already-registered service schema.
        self._verifier.assert_verified_current(verified)
        self._catalog._check_services(manifest)
        # Replacing a service implementation while keeping the same scalar
        # signature MUST invalidate the old host review; otherwise a plugin
        # would inherit an unreviewed new data reader with unchanged names.
        services=self._catalog._services
        with services._lock:
            bindings=tuple((
                item.service,item.operation,
                services._services.get((item.service,item.operation)),
            ) for item in manifest.imports)
            if any(binding is None for _,_,binding in bindings):
                raise SurfaceDenied("reviewed Core service implementation unavailable")
        key=self._key(tenant_id,verified)
        with self._lock:
            if key in self._approved:
                raise SurfaceDenied("signed WIT contract already reviewed; retire explicitly")
            if len(self._approved)>=self._MAX_SCOPES:
                raise SurfaceDenied("Core reviewed WIT policy table capacity reached")
            approved=ReviewedSignedWitContract(
                tenant_id=tenant_id,
                plugin_id=verified.artifact.plugin_id,
                publisher_id=verified.manifest.publisher_id,
                publisher_key_id=verified.manifest.publisher_key_id,
                manifest_sha256=manifest.digest,
                abi=manifest.abi,
                contract_version=manifest.contract_version,
                slot_maxima=tuple(e.max_value for e in manifest.imports),
                review_id=secrets.token_hex(16),
                reviewer_id=caller.principal_id,
                _publisher_root=verified._root,
                _service_bindings=bindings,
            )
            self._approved[key]=approved
        return approved

    def match_signed_package_by_host(
        self,*,tenant_id:str,verified:VerifiedSignedWasm,
    )->ReviewedSignedWitContract:
        if (
            not isinstance(verified,VerifiedSignedWasm)
            or type(tenant_id) is not str
            or not TENANT_RE.fullmatch(tenant_id)
        ):
            raise SurfaceDenied("trusted tenant-scoped signed WIT package required")
        key=self._key(tenant_id,verified)
        with self._lock:
            approved=self._approved.get(key)
        if approved is None:
            raise SurfaceDenied("signed WIT contract has no explicit Core host review")
        self.assert_current_by_host(
            approved,tenant_id=tenant_id,verified=verified,
        )
        return approved

    def assert_current_by_host(
        self,review:ReviewedSignedWitContract,*,
        tenant_id:str,verified:VerifiedSignedWasm,
    )->None:
        if (
            not isinstance(review,ReviewedSignedWitContract)
            or not isinstance(verified,VerifiedSignedWasm)
            or type(tenant_id) is not str
            or tenant_id!=review.tenant_id
            or self._key(tenant_id,verified)!=(
                review.tenant_id,review.plugin_id,
                review.publisher_id,review.publisher_key_id,
                review.manifest_sha256,
            )
            or verified._root is not review._publisher_root
            or verified.wit_contract.abi!=review.abi
            or verified.wit_contract.contract_version!=review.contract_version
            or tuple(e.max_value for e in verified.wit_contract.imports)!=review.slot_maxima
        ):
            raise SurfaceDenied("signed WIT publisher/tenant/slot review mismatch")
        with self._lock:
            if self._approved.get(self._key(tenant_id,verified)) is not review:
                raise SurfaceDenied("Core signed WIT contract review revoked or replaced")
        self._verifier.assert_verified_current(verified)
        self._catalog._check_services(verified.wit_contract)
        services=self._catalog._services
        with services._lock:
            if any(
                services._services.get((service,operation)) is not original
                for service,operation,original in review._service_bindings
            ):
                raise SurfaceDenied(
                    "Core service implementation replaced after signed WIT review"
                )

    def retire_by_host(
        self,review:ReviewedSignedWitContract,*,
        caller:TrustedCaller,host_authenticated:bool,
        host_is_administrator:bool,user_confirmed:bool,
    )->bool:
        if (
            not isinstance(review,ReviewedSignedWitContract)
            or not isinstance(caller,TrustedCaller)
            or caller.tenant_id!=review.tenant_id
            or caller.principal_id=="" or caller.principal_id.startswith("plugin:")
            or host_authenticated is not True
            or host_is_administrator is not True
            or user_confirmed is not True
        ):
            raise SurfaceDenied("explicit authenticated Core signed WIT review revocation required")
        key=(
            review.tenant_id,review.plugin_id,
            review.publisher_id,review.publisher_key_id,
            review.manifest_sha256,
        )
        with self._lock:
            if self._approved.get(key) is not review:
                return False
            del self._approved[key]
        return True

    def reviewed_count_by_host(self)->int:
        with self._lock:
            return len(self._approved)


__all__=["CoreReviewedSignedWitPolicy","ReviewedSignedWitContract"]
