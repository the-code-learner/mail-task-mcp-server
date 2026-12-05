"""Postmaster v10 Plugin API v1 manifest parser, for inspection ONLY.

This loader validates metadata without importing or executing a ZIP. It is not
a ZIP installer, dynamic MCP tool registrar, process launcher or sandbox.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Mapping

from .plugin_permissions_v10 import (
    API_VERSION, CAPABILITY, PLUGIN_ID, RESOURCE_ID,
    SERVICE_OPERATIONS, InvalidPluginPermission,
)

SEMVER = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-(?:beta|rc)\.[1-9]\d*)?$")
MCP_NAME = re.compile(r"^[a-z][a-z0-9_]{2,100}$")
ROUTE = re.compile(r"^/dashboard/plugins/[a-z][a-z0-9.-]{2,120}(?:/[a-z0-9_/-]*)?$")


@dataclass(frozen=True)
class RequestedCapability:
    service: str
    operation: str
    required: bool
    purpose: str


@dataclass(frozen=True)
class PluginManifest:
    plugin_id: str
    name: str
    version: str
    api_version: int
    requested_permissions: tuple[RequestedCapability, ...]
    tools: tuple[str, ...]
    sidebar_routes: tuple[str, ...]


def parse_manifest(document: Mapping[str, Any]) -> PluginManifest:
    """Parse metadata and reject unknown keys/capabilities; NEVER grant them."""
    if not isinstance(document, Mapping):
        raise InvalidPluginPermission("manifest must be an object")
    allowed = {"id", "name", "version", "plugin_api", "permissions", "mcp_tools", "webgui"}
    if set(document) - allowed:
        raise InvalidPluginPermission("unknown manifest fields")
    plugin_id = document.get("id")
    name = document.get("name")
    version = document.get("version")
    if not isinstance(plugin_id, str) or not PLUGIN_ID.fullmatch(plugin_id):
        raise InvalidPluginPermission("invalid plugin id")
    if not isinstance(name, str) or not (1 <= len(name) <= 120):
        raise InvalidPluginPermission("invalid plugin name")
    if not isinstance(version, str) or not SEMVER.fullmatch(version):
        raise InvalidPluginPermission("invalid semantic version")
    if type(document.get("plugin_api")) is not int or document["plugin_api"] != API_VERSION:
        raise InvalidPluginPermission("incompatible plugin API")

    caps = document.get("permissions", [])
    if not isinstance(caps, list) or len(caps) > 100:
        raise InvalidPluginPermission("invalid permission declarations")
    requested = []
    seen = set()
    for entry in caps:
        if not isinstance(entry, Mapping) or set(entry) != {
            "service", "operation", "required", "purpose",
        }:
            raise InvalidPluginPermission("invalid permission descriptor")
        service, operation = entry["service"], entry["operation"]
        required, purpose = entry["required"], entry["purpose"]
        if not isinstance(service, str) or not isinstance(operation, str):
            raise InvalidPluginPermission("invalid capability strings")
        if service not in SERVICE_OPERATIONS or operation not in SERVICE_OPERATIONS[service]:
            raise InvalidPluginPermission("unknown permission capability")
        if type(required) is not bool or not isinstance(purpose, str) or not 1 <= len(purpose) <= 240:
            raise InvalidPluginPermission("missing permission purpose")
        pair = (service, operation)
        if pair in seen:
            raise InvalidPluginPermission("duplicate requested capability")
        seen.add(pair)
        requested.append(RequestedCapability(service, operation, required, purpose))

    tools = document.get("mcp_tools", [])
    if not isinstance(tools, list) or len(tools) > 64:
        raise InvalidPluginPermission("invalid MCP tool descriptors")
    names = []
    for tool in tools:
        if not isinstance(tool, Mapping) or set(tool) != {"name", "description"}:
            raise InvalidPluginPermission("invalid MCP tool declaration")
        value = tool["name"]
        desc = tool["description"]
        if (not isinstance(value, str) or not MCP_NAME.fullmatch(value)
                or not value.startswith(plugin_id.replace(".", "_") + "__")):
            raise InvalidPluginPermission("MCP tool must use plugin-owned name prefix")
        if not isinstance(desc, str) or not 1 <= len(desc) <= 512:
            raise InvalidPluginPermission("invalid MCP tool description")
        names.append(value)
    if len(set(names)) != len(names):
        raise InvalidPluginPermission("duplicate MCP tool")

    routes = document.get("webgui", [])
    if not isinstance(routes, list) or len(routes) > 16:
        raise InvalidPluginPermission("invalid WebGUI sidebar descriptors")
    sidebar = []
    for entry in routes:
        if not isinstance(entry, Mapping) or set(entry) != {"route", "label"}:
            raise InvalidPluginPermission("invalid WebGUI tab declaration")
        route = entry["route"]
        label = entry["label"]
        if (not isinstance(route, str) or not ROUTE.fullmatch(route)
                or not route.startswith("/dashboard/plugins/" + plugin_id + "/")):
            raise InvalidPluginPermission("WebGUI route must be plugin-namespaced")
        if not isinstance(label, str) or not 1 <= len(label) <= 80:
            raise InvalidPluginPermission("invalid sidebar label")
        sidebar.append(route)
    if len(set(sidebar)) != len(sidebar):
        raise InvalidPluginPermission("duplicate WebGUI route")

    return PluginManifest(
        plugin_id, name, version, API_VERSION,
        tuple(requested), tuple(names), tuple(sidebar),
    )


def requested_permission_delta(
    previous: PluginManifest, next_version: PluginManifest,
) -> dict[str, list[str]]:
    """Preview v1 capability changes; never approve or activate an update."""
    if previous.plugin_id != next_version.plugin_id:
        raise InvalidPluginPermission("plugin identity changed across update")
    old = {(p.service, p.operation): p for p in previous.requested_permissions}
    new = {(p.service, p.operation): p for p in next_version.requested_permissions}
    added = sorted(".".join(k) for k in new.keys() - old.keys())
    removed = sorted(".".join(k) for k in old.keys() - new.keys())
    # Even if the service+operation stays identical, changed rationale or
    # requiredness gets reviewed as modified (not silently assumed safe).
    changed = sorted(".".join(k) for k in old.keys() & new.keys() if old[k] != new[k])
    retained = sorted(".".join(k) for k in old.keys() & new.keys() if old[k] == new[k])
    return {"added_requires_approval": added,
            "changed_requires_review": changed,
            "removed_revoke": removed,
            "unchanged": retained}


__all__ = [
    "PluginManifest", "RequestedCapability",
    "parse_manifest", "requested_permission_delta",
]
