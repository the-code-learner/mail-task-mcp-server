"""Opt-in progressive MCP tool catalog backed by reviewed signed WIT.

One signed, Core-approved plugin export is catalogued as metadata. The MCP
agent sees ONLY the three stable search/describe/invoke host entrypoints
from ToolCatalog; it never receives 3–8 WASM imports as separate MCP tools.

This adapter does not generate grants, log in actors, create provider URLs,
install WASM or alter the active Postmaster MCP server. All effect authority
stays with the actual Core-reviewed WIT service invocation and the original
session/selected-resource/independent network broker checks.
"""
from __future__ import annotations

from dataclasses import dataclass,field
import threading
from typing import Any,Callable

from .plugin_core_reviewed_wit_dispatch_v10 import (
    CoreReviewedSignedWitServiceAdapter,
)
from .plugin_core_wit_import_catalog_v10 import (
    CoreWitImportCatalog,PinnedWitImportContract,WIT_ABI,
)
from .plugin_extension_surfaces_v10 import SurfaceRegistry,SurfaceDenied
from .plugin_tool_catalog_v10 import (
    CatalogDenied,CatalogError,ToolCatalog,ToolDeclaration,ToolEntry,
    TrustedCaller,VerifiedArtifact,attach_to_mcp,
)


_EXPORT="reviewed_read"
_SURFACE="contacts.service.lookup"


@dataclass(frozen=True,repr=False)
class _BoundReviewedWitTool:
    tenant_id:str
    identity:VerifiedArtifact
    generation:int
    snapshot:PinnedWitImportContract=field(repr=False)
    adapter:CoreReviewedSignedWitServiceAdapter=field(repr=False)


class CoreReviewedWitProgressiveTools:
    """One discoverable signed host-reviewed tool per installed plugin.

    The host must inject separate authenticated discovery and invocation
    ACL callbacks. The *actual* selected-resource user permissions and
    original HTTP grants remain enforced in the Core dispatch adapter.
    """

    def __init__(
        self,*,wit_catalog:CoreWitImportCatalog,
        surfaces:SurfaceRegistry,
        may_discover:Callable[[TrustedCaller,VerifiedArtifact],bool],
        may_invoke:Callable[[TrustedCaller,VerifiedArtifact],bool],
    )->None:
        if (
            not isinstance(wit_catalog,CoreWitImportCatalog)
            or not isinstance(surfaces,SurfaceRegistry)
            or not surfaces.multi_tenant
            or not callable(may_discover)
            or not callable(may_invoke)
        ):
            raise TypeError("paired Core signed catalog, surface and host ACL required")
        self._wit=wit_catalog
        self._surfaces=surfaces
        self._may_discover=may_discover
        self._may_invoke=may_invoke
        self._lock=threading.RLock()
        self._bound:dict[tuple[str,str],_BoundReviewedWitTool]={}
        self.catalog=ToolCatalog(
            can_discover=self._can_discover,
            can_invoke=self._can_invoke,
            execute=self._execute,
            multi_tenant=True,
        )

    def bind_signed_by_host(
        self,*,tenant_id:str,identity:VerifiedArtifact,
        generation:int,adapter:CoreReviewedSignedWitServiceAdapter,
        authorized_actor:str,user_confirmed:bool,
        title:str="Reviewed contact status",
        purpose:str="Read approved contact signals and a typed provider status",
    )->str:
        if (
            not isinstance(identity,VerifiedArtifact)
            or type(tenant_id) is not str
            or type(generation) is not int or generation<1
            or not isinstance(adapter,CoreReviewedSignedWitServiceAdapter)
            or adapter.catalog is not self._wit
            or adapter._surfaces is not self._surfaces
            or adapter._generation!=generation
            or type(authorized_actor) is not str
            or not authorized_actor
            or authorized_actor.startswith("plugin:")
            or user_confirmed is not True
        ):
            raise CatalogDenied("trusted Core signed WIT tool binding required")
        snap=self._wit.current_for_host(
            tenant_id=tenant_id,artifact=identity,
            generation=generation,abi=WIT_ABI,
        )
        with self._wit._lock:
            original=self._wit._reviewed_origins.get(
                (tenant_id,identity.installation_id),
            )
        if (
            original is None
            or original[0] is not adapter.policy
            or snap.manifest.contract_version!=2
            or not 3<=len(snap.manifest.imports)<=8
        ):
            raise CatalogDenied("signed WIT tool has no live original Core host review")
        self._wit.assert_current(snap)
        required={decl.required_capability for decl in snap.manifest.imports}
        if "provider.read_scalar" in required:
            required.add("network.http.request")
        key=(tenant_id,identity.installation_id)
        bound=_BoundReviewedWitTool(
            tenant_id,identity,generation,snap,adapter,
        )
        declaration=ToolDeclaration(
            export_name=_EXPORT,title=title,purpose=purpose,
            category="contacts",
            risk=("external" if "provider.read_scalar" in required else "read"),
            required_capabilities=tuple(sorted(required)),
            input_schema={
                "type":"object",
                "title":"Reviewed WIT "+snap.digest[:12],
                "description":"Signed WIT schema "+snap.digest,
                "properties":{
                    "contact_id":{
                        "type":"string","minLength":1,"maxLength":80,
                        "description":"Selected contact ID; Core checks original grants",
                    },
                },
                "required":["contact_id"],
                "additionalProperties":False,
            },
        )
        with self._lock:
            if key in self._bound:
                raise CatalogDenied("signed WIT tool already published by trusted host")
            self._bound[key]=bound
            try:
                self.catalog.register(
                    identity,(declaration,),tenant_id=tenant_id,
                )
            except Exception:
                del self._bound[key]
                raise
        return identity.installation_id+":"+_EXPORT

    def _visible(
        self,caller:TrustedCaller,entry:ToolEntry,*,invoking:bool,
    )->bool:
        if (
            not isinstance(caller,TrustedCaller)
            or not isinstance(entry,ToolEntry)
            or entry.export_name!=_EXPORT
            or entry.tenant_id!=caller.tenant_id
            or not caller.principal_id
            or caller.principal_id.startswith("plugin:")
        ):
            return False
        key=(caller.tenant_id,entry.identity.installation_id)
        with self._lock:
            original=self._bound.get(key)
        if (
            original is None
            or original.tenant_id!=caller.tenant_id
            or original.identity!=entry.identity
            or not self.catalog.current(entry)
        ):
            return False
        try:
            self._wit.assert_current(original.snapshot)
            matches=self._surfaces.discover(caller,_SURFACE)
            if not any(
                point.identity==entry.identity
                and point.tenant_id==caller.tenant_id
                for point in matches
            ):
                return False
            if self._may_discover(caller,entry.identity) is not True:
                return False
            if invoking and self._may_invoke(caller,entry.identity) is not True:
                return False
        except (SurfaceDenied,CatalogDenied,ValueError,TypeError):
            return False
        return True

    def _can_discover(self,caller:TrustedCaller,entry:ToolEntry)->bool:
        return self._visible(caller,entry,invoking=False)

    def _can_invoke(self,caller:TrustedCaller,entry:ToolEntry)->bool:
        return self._visible(caller,entry,invoking=True)

    async def _execute(
        self,caller:TrustedCaller,entry:ToolEntry,args:dict,
        current:Callable[[],bool],
    )->dict:
        if not current() or not self._can_invoke(caller,entry):
            raise CatalogDenied("signed WIT tool was retired or invocation denied")
        key=(caller.tenant_id,entry.identity.installation_id)
        with self._lock:
            original=self._bound.get(key)
        if original is None:
            raise CatalogDenied("signed WIT binding unavailable")
        self._wit.assert_current(original.snapshot)
        matches=self._surfaces.discover(caller,_SURFACE)
        surface=next((
            x for x in matches if x.identity==entry.identity
            and x.tenant_id==caller.tenant_id
        ),None)
        if surface is None:
            raise CatalogDenied("Core service contribution no longer available")
        if type(args.get("contact_id")) is not str or set(args)!={"contact_id"}:
            raise CatalogError("selected contact input required")
        result=await original.adapter.evaluate(
            caller,surface,contact_id=args["contact_id"],
        )
        if (
            not current()
            or not self._can_invoke(caller,entry)
            or result.signed_wit_sha256!=original.snapshot.digest
            or result.tenant_id!=caller.tenant_id
            or result.contact_id!=args["contact_id"]
            or result.slot_count!=len(original.snapshot.manifest.imports)
        ):
            raise CatalogDenied("signed WIT policy/tool changed before MCP result")
        self._wit.assert_current(original.snapshot)
        return {
            "contact_id":result.contact_id,
            "score":result.proposed_scalar,
            "contact_revision":result.contact_revision,
            "signed_contract_sha256":result.signed_wit_sha256,
            "plugin_generation":original.generation,
            "note":"Core grants were checked at WIT execution and finalization",
        }

    def retire_by_host(
        self,*,tenant_id:str,identity:VerifiedArtifact,
        authorized_actor:str,user_confirmed:bool,
    )->bool:
        if (
            type(tenant_id) is not str
            or not isinstance(identity,VerifiedArtifact)
            or type(authorized_actor) is not str
            or not authorized_actor or authorized_actor.startswith("plugin:")
            or user_confirmed is not True
        ):
            raise CatalogDenied("explicit trusted Core signed WIT retirement required")
        key=(tenant_id,identity.installation_id)
        with self._lock:
            original=self._bound.get(key)
            if original is None or original.identity!=identity:
                return False
            self.catalog.retire(identity,tenant_id=tenant_id)
            del self._bound[key]
        return True

    def bind_to_mcp_by_host(
        self,mcp:Any,*,trusted_caller_provider:Callable[[],TrustedCaller],
    )->None:
        """Register exactly THREE stable host tools, never one per WIT slot.

        Production will require a verified actor/session provider; a
        user-supplied caller JSON must never be treated as authenticated.
        """
        if not callable(trusted_caller_provider):
            raise CatalogDenied("authenticated Core principal callback required")
        attach_to_mcp(mcp,self.catalog,trusted_caller_provider)


__all__=["CoreReviewedWitProgressiveTools"]
