"""Core-owned, tenant-exact selected resource resolver for WIT v10.

A real host resource LOOKUP, not an untrusted callback accepting any string:
- contacts are checked by a parameterized tenant+ID EXISTS query against the
  existing *development CRM Core-owned* ContactStore SQLite
- typed provider resources resolve from the ORIGINAL Core EgressPolicyPlanner
  host-only tenant-scoped approved HTTPS GET registry
- any other operation, wildcard, URL, unknown ID, malformed tenant or DB
  exception is denied; no email/contact data, network requests or credentials

This is the actual concrete v10 DEVELOPMENT CRM vertical slice. It is not
the deployed v9 contact directory. A production resource resolver must use
the real Core contact/file/provider catalogs under the same capability
protocol; merely accepting a syntactically valid resource ID is unsafe.

This check runs BEFORE original PermissionBroker BEGIN IMMEDIATE because the
contact store's lock order is contact-domain -> broker; rechecking contact
SQLite with a broker write fence already held could deadlock against a Core
domain mutation. Runtime WIT service independently enforces entity existence
and original Core session/ACL/grant immediately before reading.
"""
from __future__ import annotations

import sqlite3

from .plugin_core_egress_policy_v10 import (
    CoreEgressPolicyPlanner,CoreHttpsDestination,
)
from .plugin_crm_wit_adapter_v10 import ContactStore,CONTACT_RE
from .plugin_permissions_v10 import PermissionBroker,RESOURCE_ID
from .plugin_tool_catalog_v10 import TENANT_RE


_CONTACT_READ_CAPS=frozenset({
    "contacts.list_full",
    "contacts.priority_view",
    "contacts.list_masked",
})


class CoreWitHostResourceResolver:
    """Trusted Core-only tenant and service-bound scalar WIT resolver.

    No guest/tool/HTTP field can inject an arbitrary catalog or SQL query.
    Construct this with host-owned services from the SAME original broker
    and pass its bound `may_select_by_host` to the signed resource inventory.
    The immutable service bindings are intentionally private.
    """

    def __init__(
        self,*,contacts:ContactStore,
        egress:CoreEgressPolicyPlanner,
        broker:PermissionBroker,
    )->None:
        if (
            not isinstance(contacts,ContactStore)
            or not isinstance(egress,CoreEgressPolicyPlanner)
            or not isinstance(broker,PermissionBroker)
            or contacts._fence._broker is not broker
            or egress._broker is not broker
        ):
            raise TypeError(
                "same original Core contact, approved HTTPS and scoped permission broker required"
            )
        self._contacts=contacts
        self._egress=egress
        self._broker=broker

    def may_select_by_host(
        self,tenant_id:str,capability:str,resource_id:str,
    )->bool:
        """Only report YES/NO about an existing host-owned selected resource.

        This does not grant, disclose or return a contact, destination URL,
        auth mode, bearer credential or user-specific access token.
        """
        if (
            type(tenant_id) is not str
            or not TENANT_RE.fullmatch(tenant_id)
            or type(capability) is not str
            or type(resource_id) is not str
            or not RESOURCE_ID.fullmatch(resource_id)
        ):
            return False
        if capability in _CONTACT_READ_CAPS:
            if CONTACT_RE.fullmatch(resource_id) is None:
                return False
            try:
                # The actual original Core dev contact store owns this
                # SQLite table. Tenant is always a separate equality
                # predicate, never a caller-controlled table name/SQL.
                with self._contacts._lock,self._contacts._db() as db:
                    row=db.execute(
                        "SELECT 1 FROM crm_fixture_contacts "
                        "WHERE tenant_id=? AND contact_id=? LIMIT 1",
                        (tenant_id,resource_id),
                    ).fetchone()
                return row is not None
            except sqlite3.Error:
                return False
        if capability=="provider.read_scalar":
            # The original approved destination policy is in Core, NOT
            # the signed guest manifest or an HTTP URL form field.
            with self._egress._lock:
                endpoint=self._egress._destinations.get(
                    (tenant_id,resource_id),
                )
                return (
                    isinstance(endpoint,CoreHttpsDestination)
                    and endpoint.resource_id==resource_id
                    and endpoint.method=="GET"
                    and endpoint.origin.startswith("https://")
                )
        # Never turn arbitrary Core services into grantable WIT imports.
        # network.http.request is a DERIVED independent requirement of
        # provider.read_scalar; the signed reviewer checks its GET policy
        # separately and the PermissionBroker requires its own owner grant.
        return False


__all__=["CoreWitHostResourceResolver"]
