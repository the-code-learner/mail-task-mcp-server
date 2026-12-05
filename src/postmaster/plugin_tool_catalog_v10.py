"""Postmaster v10 progressive MCP tool catalog — host-only foundation.

This module stores metadata and never imports or executes guest/plugin code.
NO user-facing registration happens merely by importing this module. The host
must provide independent, authenticated discovery/call policy and a trusted
dispatch implementation. Integrating a real Runner requires generation and
permission rechecks at the point of effect (including after awaits).

No permission grant may be created by an invocation or by a plugin manifest.
No production v9 MCP tools are changed by this module.
"""
from __future__ import annotations

import hashlib
import hmac
import inspect
import json
import re
import secrets
import threading
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Sequence

PLUGIN_RE = re.compile(r"[a-z][a-z0-9]*(?:[.-][a-z][a-z0-9]*){1,30}\Z")
INSTALL_RE = re.compile(r"inst_[A-Za-z0-9_-]{8,64}\Z")
EXPORT_RE = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
DIGEST_RE = re.compile(r"[a-f0-9]{64}\Z")
TOOL_ID_RE = re.compile(r"inst_[A-Za-z0-9_-]{8,64}:[a-z][a-z0-9_]{0,63}\Z")
TENANT_RE = re.compile(r"[A-Za-z][A-Za-z0-9_.:@-]{0,127}\Z")

MAX_SCHEMA_BYTES = 16384
MAX_ARGS_BYTES = 65536
MAX_NESTING = 12
MAX_SEARCH_RESULTS = 25
MAX_TEXT = 300
TYPES = frozenset({"object", "array", "string", "integer", "number", "boolean", "null"})
SCHEMA_KEYS = frozenset({
    "type", "properties", "required", "additionalProperties", "items",
    "enum", "description", "title", "minimum", "maximum",
    "minLength", "maxLength", "minItems", "maxItems",
})
RISK = frozenset({"read", "write", "send", "destructive", "external"})


class CatalogError(ValueError):
    """Invalid or inconsistent metadata or stale catalog snapshot."""


class CatalogDenied(PermissionError):
    """Discovery/invocation refused. Do not expose private tool metadata."""


@dataclass(frozen=True)
class TrustedCaller:
    """Host-authenticated request context; never construct from guest payloads."""
    principal_id: str
    tenant_id: str


@dataclass(frozen=True)
class VerifiedArtifact:
    """Host-attested plugin identity; ONLY a trusted installer may create this."""
    plugin_id: str
    installation_id: str
    artifact_sha256: str

    def __post_init__(self) -> None:
        if not PLUGIN_RE.fullmatch(self.plugin_id):
            raise CatalogError("invalid plugin id")
        if not INSTALL_RE.fullmatch(self.installation_id):
            raise CatalogError("invalid installation id")
        if not DIGEST_RE.fullmatch(self.artifact_sha256):
            raise CatalogError("invalid artifact SHA256")


@dataclass(frozen=True)
class ToolDeclaration:
    export_name: str
    title: str
    purpose: str  # must be host-reviewed before entering agent-visible catalog
    input_schema: Mapping[str, Any]
    category: str = "general"
    risk: str = "read"
    required_capabilities: tuple[str, ...] = ()


@dataclass(frozen=True)
class ToolEntry:
    identity: VerifiedArtifact
    export_name: str
    name: str
    tool_id: str
    title: str
    purpose: str
    category: str
    risk: str
    required_capabilities: tuple[str, ...]
    schema_json: str
    schema_digest: str
    generation: int
    tenant_id: str | None = None  # Core-owned registration scope; never a guest field

    def schema(self) -> dict[str, Any]:
        return json.loads(self.schema_json)


def _json(value: Any, maximum: int) -> str:
    try:
        payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                             allow_nan=False)
    except (TypeError, ValueError, RecursionError) as exc:
        raise CatalogError("metadata must be bounded JSON") from exc
    if len(payload.encode("utf-8")) > maximum:
        raise CatalogError("JSON payload too large")
    return payload


def _schema_check(node: Any, depth: int = 0) -> None:
    if depth > MAX_NESTING or not isinstance(node, dict):
        raise CatalogError("invalid schema nesting")
    if set(node) - SCHEMA_KEYS:
        raise CatalogError("unsupported schema keyword")
    typ = node.get("type")
    if not isinstance(typ, str) or typ not in TYPES:
        raise CatalogError("one explicit JSON schema type required")
    if "title" in node and (not isinstance(node["title"], str) or len(node["title"]) > MAX_TEXT):
        raise CatalogError("invalid schema title")
    if "description" in node and (
        not isinstance(node["description"], str) or len(node["description"]) > MAX_TEXT
    ):
        raise CatalogError("invalid schema description")
    if typ == "object":
        props = node.get("properties", {})
        if not isinstance(props, dict) or len(props) > 40:
            raise CatalogError("invalid object properties")
        if node.get("additionalProperties") is not False:
            raise CatalogError("object must reject unknown properties")
        required = node.get("required", [])
        if (not isinstance(required, list) or len(required) != len(set(map(str, required)))
            or not all(isinstance(x, str) and x in props for x in required)):
            raise CatalogError("invalid required properties")
        for key, child in props.items():
            if not isinstance(key, str) or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]{0,63}", key):
                raise CatalogError("invalid property name")
            _schema_check(child, depth + 1)
        if "items" in node:
            raise CatalogError("object cannot have items")
    elif typ == "array":
        if not isinstance(node.get("items"), dict):
            raise CatalogError("array must specify item schema")
        _schema_check(node["items"], depth + 1)
        if "properties" in node or "required" in node or "additionalProperties" in node:
            raise CatalogError("array cannot have object keywords")
    elif any(x in node for x in ("properties", "required", "additionalProperties", "items")):
        raise CatalogError("unexpected schema shape")
    for name in ("minimum", "maximum", "minLength", "maxLength", "minItems", "maxItems"):
        if name in node:
            val = node[name]
            if isinstance(val, bool) or not isinstance(val, (int, float)) or val < 0:
                raise CatalogError("invalid schema bound")
            if name in ("minLength", "maxLength", "minItems", "maxItems") and not isinstance(val, int):
                raise CatalogError("length bound must be integer")
            if name in ("minimum", "maximum") and typ not in ("integer", "number"):
                raise CatalogError("numeric bound on non-numeric type")
            if name in ("minLength", "maxLength") and typ != "string":
                raise CatalogError("string bound on non-string")
            if name in ("minItems", "maxItems") and typ != "array":
                raise CatalogError("array bound on non-array")
    if "enum" in node:
        values = node["enum"]
        if not isinstance(values, list) or not 1 <= len(values) <= 64:
            raise CatalogError("invalid enumeration")
        for value in values:
            _assert_type(value, typ)


def _assert_type(value: Any, typ: str) -> None:
    valid = {
        "object": isinstance(value, dict),
        "array": isinstance(value, list),
        "string": isinstance(value, str),
        "integer": isinstance(value, int) and not isinstance(value, bool),
        "number": isinstance(value, (int, float)) and not isinstance(value, bool),
        "boolean": isinstance(value, bool),
        "null": value is None,
    }[typ]
    if not valid:
        raise CatalogError("tool argument type mismatch")


def _validate_value(value: Any, schema: Mapping[str, Any], depth: int = 0) -> None:
    if depth > MAX_NESTING:
        raise CatalogError("tool argument nesting too deep")
    typ = schema["type"]
    _assert_type(value, typ)
    if "enum" in schema and value not in schema["enum"]:
        raise CatalogError("tool argument not in enum")
    if typ == "object":
        props = schema.get("properties", {})
        if set(value) - set(props):
            raise CatalogError("unexpected tool argument")
        if any(key not in value for key in schema.get("required", [])):
            raise CatalogError("missing required tool argument")
        for key, item in value.items():
            _validate_value(item, props[key], depth + 1)
    elif typ == "array":
        if len(value) < schema.get("minItems", 0) or len(value) > schema.get("maxItems", 1024):
            raise CatalogError("tool argument array length invalid")
        for item in value:
            _validate_value(item, schema["items"], depth + 1)
    elif typ == "string":
        if len(value) < schema.get("minLength", 0) or len(value) > schema.get("maxLength", 32768):
            raise CatalogError("tool argument string length invalid")
    elif typ in ("integer", "number"):
        if value < schema.get("minimum", float("-inf")) or value > schema.get("maximum", float("inf")):
            raise CatalogError("tool argument outside numeric range")


def _safe_text(value: str, length: int) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= length:
        raise CatalogError("invalid catalog text")
    if any(ord(x) < 32 or ord(x) == 127 for x in value):
        raise CatalogError("control characters in catalog text")
    return value


class ToolCatalog:
    """Atomic host-maintained plugin metadata with explicit policy callbacks.

    This registry is NOT itself a capability broker. The integration must
    delegate each grant to Core's authenticated Permission Broker, and must
    re-check the entry generation and permission immediately before any side
    effect in the actual Runner dispatch.
    """

    def __init__(
        self,
        *,
        can_discover: Callable[[TrustedCaller, ToolEntry], bool],
        can_invoke: Callable[[TrustedCaller, ToolEntry], bool],
        execute: Callable[[TrustedCaller, ToolEntry, dict[str, Any], Callable[[], bool]], Any],
        multi_tenant: bool = False,
    ) -> None:
        if type(multi_tenant) is not bool:
            raise CatalogError("multi_tenant must be explicit boolean")
        self._multi_tenant = multi_tenant
        self._lock = threading.RLock()
        self._by_id: dict[tuple[str | None, str], ToolEntry] = {}
        self._revision = 0
        self._tenant_revision: dict[str, int] = {}
        self._cursor_secret = secrets.token_bytes(32)
        self._can_discover = can_discover
        self._can_invoke = can_invoke
        self._execute = execute

    @property
    def revision(self) -> int:
        """Host diagnostic revision across all tenants; never an agent cursor."""
        with self._lock:
            return self._revision

    @property
    def multi_tenant(self) -> bool:
        return self._multi_tenant

    @staticmethod
    def _tenant_is_valid(value: object) -> bool:
        return isinstance(value, str) and TENANT_RE.fullmatch(value) is not None

    def _require_tenant(self, tenant_id: str | None) -> str | None:
        # Legacy metadata tests remain unchanged; strict mode refuses missing
        # Core-owned tenant before any metadata is staged or observed.
        if self._multi_tenant:
            if not self._tenant_is_valid(tenant_id):
                raise CatalogError("trusted installation tenant required")
            return tenant_id
        if tenant_id is not None:
            raise CatalogError("legacy catalog cannot accept tenant scoped entries")
        return None

    def _key(self, tenant_id: str | None, tool_id: str) -> tuple[str | None, str]:
        return (tenant_id, tool_id)

    def _cursor_tag(
        self, caller: TrustedCaller, query: str, category: str | None,
        plugin_id: str | None, limit: int, revision: int, offset: int,
    ) -> str:
        # An agent must not reuse a cursor for a different tenant, principal,
        # search, category or page size; no global catalog count is revealed.
        body = _json({
            "tenant": caller.tenant_id, "principal": caller.principal_id,
            "query": query, "category": category, "plugin": plugin_id,
            "limit": limit, "revision": revision, "offset": offset,
        }, 4096)
        return hmac.new(
            self._cursor_secret, body.encode("utf-8"), hashlib.sha256,
        ).hexdigest()[:24]

    def register(
        self, identity: VerifiedArtifact, declarations: Sequence[ToolDeclaration],
        *, tenant_id: str | None = None,
    ) -> int:
        """Host-only atomic installation/update; no plugin-provided grants."""
        if not isinstance(identity, VerifiedArtifact):
            raise CatalogError("verified host identity required")
        tenant_id = self._require_tenant(tenant_id)
        if not 1 <= len(declarations) <= 100:
            raise CatalogError("invalid plugin tool count")
        staged: dict[str, ToolEntry] = {}
        for d in declarations:
            if not isinstance(d, ToolDeclaration) or not EXPORT_RE.fullmatch(d.export_name):
                raise CatalogError("invalid export declaration")
            name = "pm_" + re.sub(r"[.-]", "_", identity.plugin_id) + "__" + d.export_name
            tool_id = identity.installation_id + ":" + d.export_name
            _safe_text(d.title, 80)
            _safe_text(d.purpose, MAX_TEXT)
            _safe_text(d.category, 40)
            if d.risk not in RISK:
                raise CatalogError("invalid tool risk")
            if not isinstance(d.required_capabilities, tuple) or len(d.required_capabilities) > 20:
                raise CatalogError("invalid requested capabilities")
            if any(not isinstance(x, str) or not re.fullmatch(r"[a-z][a-z0-9_.]{1,90}", x)
                   for x in d.required_capabilities):
                raise CatalogError("invalid capability name")
            schema_json = _json(d.input_schema, MAX_SCHEMA_BYTES)
            schema = json.loads(schema_json)
            _schema_check(schema)
            if schema["type"] != "object":
                raise CatalogError("tool input must be an object")
            schema_digest = hashlib.sha256(_json(
                {"schema": schema, "risk": d.risk,
                 "capabilities": d.required_capabilities, "tool": name}, MAX_SCHEMA_BYTES + 2048
            ).encode("utf-8")).hexdigest()
            if tool_id in staged:
                raise CatalogError("duplicate export name")
            staged[tool_id] = ToolEntry(
                identity, d.export_name, name, tool_id, d.title, d.purpose,
                d.category, d.risk, d.required_capabilities, schema_json,
                schema_digest, 0, tenant_id,
            )
        with self._lock:
            same_install = [
                e for e in self._by_id.values()
                if e.tenant_id == tenant_id
                and e.identity.installation_id == identity.installation_id
            ]
            if any(e.identity.plugin_id != identity.plugin_id for e in same_install):
                raise CatalogError("installation ID already belongs to another plugin")
            peers = [
                e for e in self._by_id.values()
                if not (
                    e.tenant_id == tenant_id
                    and e.identity.installation_id == identity.installation_id
                )
            ]
            # One plugin ID per tenant, but another tenant may run identical
            # code or use an identical external MCP tool_id/name safely.
            local_peers = [e for e in peers if e.tenant_id == tenant_id]
            existing_names = {x.name for x in local_peers}
            if len({x.name for x in staged.values()}) != len(staged):
                raise CatalogError("duplicate normalized tool name")
            if any(entry.name in existing_names for entry in staged.values()):
                raise CatalogError("tool name collision within tenant")
            if any(x.identity.plugin_id == identity.plugin_id for x in local_peers):
                raise CatalogError("plugin already installed in this tenant")
            if self._multi_tenant:
                generation = self._tenant_revision.get(tenant_id, 0) + 1
            else:
                generation = self._revision + 1
            keep = {self._key(e.tenant_id, e.tool_id): e for e in peers}
            for entry in staged.values():
                keep[self._key(tenant_id, entry.tool_id)] = ToolEntry(
                    entry.identity, entry.export_name, entry.name, entry.tool_id,
                    entry.title, entry.purpose, entry.category, entry.risk,
                    entry.required_capabilities, entry.schema_json, entry.schema_digest,
                    generation, tenant_id,
                )
            self._by_id = keep
            self._revision += 1
            if self._multi_tenant:
                self._tenant_revision[tenant_id] = generation
            return generation

    def retire(
        self, identity: VerifiedArtifact, *, tenant_id: str | None = None,
    ) -> bool:
        """Retire only the exact tenant+installation+artifact incarnation."""
        if not isinstance(identity, VerifiedArtifact):
            raise CatalogError("verified host identity required")
        tenant_id = self._require_tenant(tenant_id)
        with self._lock:
            current = [
                e for e in self._by_id.values()
                if e.tenant_id == tenant_id
                and e.identity.installation_id == identity.installation_id
            ]
            if not current or any(e.identity != identity for e in current):
                return False
            self._by_id = {
                key: entry for key, entry in self._by_id.items()
                if not (
                    entry.tenant_id == tenant_id
                    and entry.identity.installation_id == identity.installation_id
                )
            }
            self._revision += 1
            if self._multi_tenant:
                self._tenant_revision[tenant_id] = (
                    self._tenant_revision.get(tenant_id, 0) + 1
                )
            return True

    def current(self, entry: ToolEntry) -> bool:
        if not isinstance(entry, ToolEntry):
            return False
        with self._lock:
            return self._by_id.get(self._key(entry.tenant_id, entry.tool_id)) == entry

    def _lookup(self, caller: TrustedCaller, tool_id: str) -> ToolEntry:
        if (not isinstance(caller, TrustedCaller) or not isinstance(tool_id, str)
            or not TOOL_ID_RE.fullmatch(tool_id)):
            raise CatalogDenied("tool unavailable")
        if self._multi_tenant and not self._tenant_is_valid(caller.tenant_id):
            raise CatalogDenied("tool unavailable")
        with self._lock:
            entry = self._by_id.get(self._key(
                caller.tenant_id if self._multi_tenant else None, tool_id,
            ))
        if entry is None or not self._can_discover(caller, entry):
            raise CatalogDenied("tool unavailable")
        return entry

    def search(
        self, caller: TrustedCaller, query: str = "", *, category: str | None = None,
        plugin_id: str | None = None, limit: int = 8, cursor: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(caller, TrustedCaller):
            raise CatalogDenied("host authentication required")
        if not isinstance(query, str) or len(query) > 200 or not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= MAX_SEARCH_RESULTS:
            raise CatalogError("invalid catalog search")
        if category is not None and (not isinstance(category, str) or len(category) > 40):
            raise CatalogError("invalid category filter")
        if plugin_id is not None and (not isinstance(plugin_id, str) or not PLUGIN_RE.fullmatch(plugin_id)):
            raise CatalogError("invalid plugin filter")
        if self._multi_tenant and not self._tenant_is_valid(caller.tenant_id):
            raise CatalogDenied("host tenant authentication required")
        with self._lock:
            revision = (
                self._tenant_revision.get(caller.tenant_id, 0)
                if self._multi_tenant else self._revision
            )
            entries = tuple(
                e for e in self._by_id.values()
                if not self._multi_tenant or e.tenant_id == caller.tenant_id
            )
        offset = 0
        if cursor is not None:
            pattern = (
                r"([0-9]{1,15}):([0-9]{1,9}):([a-f0-9]{24})"
                if self._multi_tenant else r"([0-9]{1,15}):([0-9]{1,9})"
            )
            match = re.fullmatch(pattern, cursor) if isinstance(cursor, str) else None
            if match is None or int(match.group(1)) != revision:
                raise CatalogError("stale or invalid catalog cursor")
            offset = int(match.group(2))
            if self._multi_tenant and not hmac.compare_digest(
                match.group(3), self._cursor_tag(
                    caller, query, category, plugin_id, limit, revision, offset,
                ),
            ):
                raise CatalogError("catalog cursor is not valid for this Core caller")
        terms = query.lower().split()
        def scored(e: ToolEntry) -> tuple[int, str]:
            hay = (e.name + " " + e.title + " " + e.purpose + " " + e.category).lower()
            score = sum(6 if term in e.name else 3 if term in e.title.lower()
                        else 1 for term in terms)
            return (-score, e.name)
        eligible = [
            e for e in entries
            if (category is None or e.category == category)
            and (plugin_id is None or e.identity.plugin_id == plugin_id)
            and all(term in (e.name + " " + e.title + " " + e.purpose + " " + e.category).lower()
                    for term in terms)
            and self._can_discover(caller, e)
        ]
        eligible.sort(key=scored)
        results = eligible[offset:offset + limit]
        return {
            "revision": revision,
            "results": [{
                "tool_id": e.tool_id, "name": e.name, "title": e.title,
                "purpose": e.purpose, "category": e.category, "risk": e.risk,
                "plugin_id": e.identity.plugin_id, "schema_digest": e.schema_digest,
            } for e in results],
            "next_cursor": (
                f"{revision}:{offset + limit}:"
                f"{self._cursor_tag(caller, query, category, plugin_id, limit, revision, offset + limit)}"
                if self._multi_tenant else f"{revision}:{offset + limit}"
            ) if offset + limit < len(eligible) else None,
        }

    def describe(self, caller: TrustedCaller, tool_id: str) -> dict[str, Any]:
        e = self._lookup(caller, tool_id)
        return {
            "tool_id": e.tool_id, "name": e.name, "title": e.title,
            "purpose": e.purpose, "plugin_id": e.identity.plugin_id,
            "category": e.category, "risk": e.risk,
            "required_capabilities": list(e.required_capabilities),
            "input_schema": e.schema(), "schema_digest": e.schema_digest,
            "note": "Catalog visibility is not approval to execute this tool.",
        }

    async def invoke(
        self, caller: TrustedCaller, tool_id: str, arguments: Mapping[str, Any],
        expected_schema_digest: str,
    ) -> Any:
        e = self._lookup(caller, tool_id)
        if (not isinstance(expected_schema_digest, str)
            or not DIGEST_RE.fullmatch(expected_schema_digest)
            or expected_schema_digest != e.schema_digest):
            raise CatalogError("tool schema changed; describe the tool again")
        if not self._can_invoke(caller, e):
            raise CatalogDenied("tool invocation denied or awaiting approval")
        if not isinstance(arguments, Mapping):
            raise CatalogError("tool arguments must be a JSON object")
        clean_args = json.loads(_json(dict(arguments), MAX_ARGS_BYTES))
        _validate_value(clean_args, e.schema())
        if not self.current(e):
            raise CatalogDenied("tool was retired or updated")
        # A real executor MUST revalidate generation AND broker grant at the
        # instant of side effect, including after an async I/O wait.
        result = self._execute(caller, e, clean_args, lambda: self.current(e))
        if inspect.isawaitable(result):
            result = await result
        return result


def attach_to_mcp(mcp: Any, catalog: ToolCatalog,
                  trusted_caller_provider: Callable[[], TrustedCaller]) -> None:
    """Host-only opt-in adapter. Never register until MCP auth plumbing exists.

    The provider must derive TrustedCaller from a verified request identity,
    not caller-supplied JSON. Does not expose plugin schemas as direct MCP tools;
    those remain discoverable with the three persistent host entry points.
    """
    if not callable(trusted_caller_provider):
        raise CatalogError("authenticated caller provider required")

    def postmaster_tool_search(
        query: str = "", category: str | None = None,
        plugin_id: str | None = None, limit: int = 8, cursor: str | None = None,
    ) -> dict[str, Any]:
        """Search the authorized Postmaster Core + plugin tool catalog by purpose."""
        return catalog.search(trusted_caller_provider(), query, category=category,
                              plugin_id=plugin_id, limit=limit, cursor=cursor)

    def postmaster_tool_describe(tool_id: str) -> dict[str, Any]:
        """Describe the exact schema, risks and permission requirements of a tool."""
        return catalog.describe(trusted_caller_provider(), tool_id)

    async def postmaster_tool_invoke(
        tool_id: str, arguments: dict[str, Any],
        expected_schema_digest: str,
    ) -> Any:
        """Invoke a catalog tool through independent caller and plugin authorization."""
        return await catalog.invoke(trusted_caller_provider(), tool_id, arguments,
                                    expected_schema_digest)

    for func in (postmaster_tool_search, postmaster_tool_describe, postmaster_tool_invoke):
        mcp.add_tool(func, name=func.__name__)


__all__ = [
    "CatalogError", "CatalogDenied", "TrustedCaller", "VerifiedArtifact",
    "ToolDeclaration", "ToolEntry", "ToolCatalog", "attach_to_mcp",
]
