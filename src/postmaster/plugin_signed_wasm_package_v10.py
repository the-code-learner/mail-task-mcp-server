"""Core-only Ed25519-signed external WASM package verifier (v10 development).

A signed bundle has four ZIP_STORED members and no others:
  plugin.json              canonical UTF-8 metadata signed with Ed25519
  wit.json                 canonical versioned WIT import contract
  component.wasm           exact WASM Component Model binary
  signature.ed25519        raw 64-byte Ed25519 signature

The signing key belongs to a publisher explicitly trusted by the local Core
host for exact plugin IDs. A publisher signature establishes provenance, NOT
a user's approval, a plugin grant, access to Core data, nor that WASM is safe.
The host must separately authorize installation and every WIT import.
No private signing keys, auto-trust, remote key lookup, plugin-controlled
trust mutations, ambient filesystem access or production runtime hooks.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import io
import json
import re
import stat
import threading
import zipfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .plugin_core_wit_import_catalog_v10 import (
    WIT_ABI, WitImportDefinition, WitImportManifest,
)
from .plugin_extension_surfaces_v10 import SurfaceDenied
from .plugin_tool_catalog_v10 import VerifiedArtifact, PLUGIN_RE

_SIGN_DOMAIN = b"postmaster.v10.wasm-package.ed25519\x00"
_MEMBERS = frozenset({
    "plugin.json", "wit.json", "component.wasm", "signature.ed25519",
})
_MAX_ZIP_BYTES = 8 * 1024 * 1024
_MAX_COMPONENT_BYTES = 4 * 1024 * 1024
_MAX_METADATA_BYTES = 8192
_ID = re.compile(r"[a-z][a-z0-9]*(?:\.[a-z][a-z0-9_]*){1,15}\Z")
_VERSION = re.compile(
    r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\Z"
)
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_MANIFEST_KEYS = frozenset({
    "format_version", "plugin_id", "plugin_version", "publisher_id",
    "publisher_key_id", "component_sha256", "component_size",
    "wit_abi", "wit_manifest_sha256", "requested_capabilities",
})
_WIT_KEYS = frozenset({"abi", "contract_version", "imports"})
_IMPORT_KEYS = frozenset({
    "slot", "service", "operation", "required_capability",
    "min_value", "max_value", "max_calls",
})


class SignedWasmPackageDenied(SurfaceDenied):
    """Reject untrusted package input; do not expose data or raw WIT code."""


def _canonical(value: object) -> bytes:
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise SignedWasmPackageDenied("noncanonical signed package metadata") from exc


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise SignedWasmPackageDenied("duplicate signed metadata key")
        result[key] = value
    return result


def _exact_json(data: bytes, keys: frozenset[str], maximum: int) -> dict:
    if (
        not isinstance(data, bytes)
        or not 1 <= len(data) <= maximum
        or data.startswith(b"\xef\xbb\xbf")
    ):
        raise SignedWasmPackageDenied("invalid metadata size or encoding")
    try:
        result = json.loads(
            data.decode("utf-8"), object_pairs_hook=_unique_pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(
                SignedWasmPackageDenied("invalid nonfinite JSON"),
            ),
        )
    except (UnicodeDecodeError, ValueError, TypeError) as exc:
        raise SignedWasmPackageDenied("invalid signed package JSON") from exc
    if not isinstance(result, dict) or result.keys() != keys:
        raise SignedWasmPackageDenied("unexpected signed metadata schema")
    if _canonical(result) != data:
        raise SignedWasmPackageDenied("noncanonical signed JSON representation")
    return result


def _wit_contract(data: bytes) -> WitImportManifest:
    doc = _exact_json(data, _WIT_KEYS, _MAX_METADATA_BYTES)
    if type(doc["imports"]) is not list:
        raise SignedWasmPackageDenied("WIT import declarations must be an array")
    descriptors = []
    for item in doc["imports"]:
        if not isinstance(item, dict) or item.keys() != _IMPORT_KEYS:
            raise SignedWasmPackageDenied("unrecognized WIT import entry")
        try:
            descriptors.append(WitImportDefinition(**item))
        except (ValueError, TypeError) as exc:
            raise SignedWasmPackageDenied("unsupported WIT import service") from exc
    try:
        contract = WitImportManifest(
            abi=doc["abi"],
            contract_version=doc["contract_version"],
            imports=tuple(descriptors),
        )
    except (ValueError, TypeError) as exc:
        raise SignedWasmPackageDenied("unsupported WIT ABI version or service contract") from exc
    if contract.abi != WIT_ABI:
        raise SignedWasmPackageDenied("unrecognized signed WIT import ABI")
    return contract


def canonical_wit_bytes(contract: WitImportManifest) -> bytes:
    """Host/helper canonical WIT document; no publisher signing performed."""
    if not isinstance(contract, WitImportManifest):
        raise SignedWasmPackageDenied("trusted WIT contract required")
    return _canonical({
        "abi": contract.abi,
        "contract_version": contract.contract_version,
        "imports": [
            {
                "slot": e.slot,
                "service": e.service,
                "operation": e.operation,
                "required_capability": e.required_capability,
                "min_value": e.min_value,
                "max_value": e.max_value,
                "max_calls": e.max_calls,
            } for e in contract.imports
        ],
    })


@dataclass(frozen=True)
class SignedWasmManifest:
    format_version: int
    plugin_id: str
    plugin_version: str
    publisher_id: str
    publisher_key_id: str
    component_sha256: str
    component_size: int
    wit_abi: str
    wit_manifest_sha256: str
    requested_capabilities: tuple[str, ...]

    @classmethod
    def from_signed_json(cls, data: bytes) -> "SignedWasmManifest":
        obj = _exact_json(data, _MANIFEST_KEYS, _MAX_METADATA_BYTES)
        requested = obj["requested_capabilities"]
        if type(requested) is not list:
            raise SignedWasmPackageDenied("invalid capability manifest list")
        if (
            type(obj["format_version"]) is not int
            or obj["format_version"] != 1
            or type(obj["plugin_id"]) is not str
            or not PLUGIN_RE.fullmatch(obj["plugin_id"])
            or type(obj["plugin_version"]) is not str
            or not _VERSION.fullmatch(obj["plugin_version"])
            or type(obj["publisher_id"]) is not str
            or not _ID.fullmatch(obj["publisher_id"])
            or type(obj["publisher_key_id"]) is not str
            or not _SHA.fullmatch(obj["publisher_key_id"])
            or type(obj["component_sha256"]) is not str
            or not _SHA.fullmatch(obj["component_sha256"])
            or type(obj["component_size"]) is not int
            or not 8 <= obj["component_size"] <= _MAX_COMPONENT_BYTES
            or obj["wit_abi"] != WIT_ABI
            or type(obj["wit_manifest_sha256"]) is not str
            or not _SHA.fullmatch(obj["wit_manifest_sha256"])
            or not 1 <= len(requested) <= 16
            or any(type(c) is not str or len(c) > 96 for c in requested)
            or requested != sorted(set(requested))
        ):
            raise SignedWasmPackageDenied("invalid signed WASM plugin manifest")
        return cls(
            format_version=1,
            plugin_id=obj["plugin_id"], plugin_version=obj["plugin_version"],
            publisher_id=obj["publisher_id"],
            publisher_key_id=obj["publisher_key_id"],
            component_sha256=obj["component_sha256"],
            component_size=obj["component_size"],
            wit_abi=obj["wit_abi"],
            wit_manifest_sha256=obj["wit_manifest_sha256"],
            requested_capabilities=tuple(requested),
        )


@dataclass(frozen=True)
class _PublisherTrust:
    publisher_id: str
    key_id: str
    public_key: bytes = field(repr=False)
    allowed_plugins: tuple[str, ...]
    revision: int


class CorePublisherTrustStore:
    """Local Core trust pins; never auto-import publisher keys from a bundle."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._trusted: dict[tuple[str, str], _PublisherTrust] = {}
        self._revision = 0

    def trust_by_host(
        self, *, publisher_id: str, public_key: bytes,
        allowed_plugins: tuple[str, ...],
        authorized_actor: str, user_confirmed: bool,
    ) -> str:
        if (
            user_confirmed is not True
            or type(authorized_actor) is not str or not authorized_actor
            or authorized_actor.startswith("plugin:")
            or type(publisher_id) is not str or not _ID.fullmatch(publisher_id)
            or type(public_key) is not bytes or len(public_key) != 32
            or type(allowed_plugins) is not tuple
            or not 1 <= len(allowed_plugins) <= 32
            or any(type(p) is not str or not PLUGIN_RE.fullmatch(p)
                   for p in allowed_plugins)
            or allowed_plugins != tuple(sorted(set(allowed_plugins)))
        ):
            raise SignedWasmPackageDenied("explicit trusted publisher and plugin allowlist required")
        try:
            Ed25519PublicKey.from_public_bytes(public_key)
        except (ValueError, TypeError) as exc:
            raise SignedWasmPackageDenied("invalid Ed25519 publisher key") from exc
        key_id = hashlib.sha256(public_key).hexdigest()
        with self._lock:
            key = (publisher_id, key_id)
            if key in self._trusted:
                raise SignedWasmPackageDenied("publisher key already trusted")
            self._revision += 1
            self._trusted[key] = _PublisherTrust(
                publisher_id, key_id, public_key, allowed_plugins, self._revision,
            )
        return key_id

    def revoke_by_host(
        self, *, publisher_id: str, key_id: str,
        authorized_actor: str, user_confirmed: bool,
    ) -> bool:
        if (
            user_confirmed is not True
            or type(authorized_actor) is not str or not authorized_actor
            or authorized_actor.startswith("plugin:")
        ):
            raise SignedWasmPackageDenied("trusted host approval required to revoke publisher")
        with self._lock:
            if self._trusted.pop((publisher_id, key_id), None) is None:
                return False
            self._revision += 1
            return True

    def _root(self, publisher: str, key_id: str, plugin: str) -> _PublisherTrust:
        with self._lock:
            root = self._trusted.get((publisher, key_id))
            if root is None or plugin not in root.allowed_plugins:
                raise SignedWasmPackageDenied("publisher not trusted for plugin")
            return root

    def assert_current(
        self, publisher: str, key_id: str, plugin: str,
        original: _PublisherTrust,
    ) -> None:
        if self._root(publisher, key_id, plugin) is not original:
            raise SignedWasmPackageDenied("publisher signing key revoked or replaced")


@dataclass(frozen=True, repr=False)
class VerifiedSignedWasm:
    """Result of full publisher signature AND SHA+WIT+allowlist verification."""

    artifact: VerifiedArtifact
    manifest: SignedWasmManifest
    wit_contract: WitImportManifest
    component_bytes: bytes = field(repr=False)
    _root: _PublisherTrust = field(repr=False)
    _bundle_hash: str = field(repr=False)

    @property
    def bundle_sha256(self) -> str:
        return self._bundle_hash


class CoreSignedWasmPackageVerifier:
    def __init__(self, *, trust: CorePublisherTrustStore) -> None:
        if not isinstance(trust, CorePublisherTrustStore):
            raise TypeError("Core publisher trust policy required")
        self.trust = trust

    def verify(
        self, package: bytes, *, installation_id: str,
    ) -> VerifiedSignedWasm:
        if (
            type(package) is not bytes
            or not 1 <= len(package) <= _MAX_ZIP_BYTES
        ):
            raise SignedWasmPackageDenied("unsupported signed WASM archive size")
        try:
            with zipfile.ZipFile(io.BytesIO(package), mode="r") as archive:
                files = archive.infolist()
                if len(files) != len(_MEMBERS) or {e.filename for e in files} != _MEMBERS:
                    raise SignedWasmPackageDenied("unknown, duplicate or unsafe bundle entries")
                for e in files:
                    mode = e.external_attr >> 16
                    if (
                        e.is_dir() or e.filename not in _MEMBERS
                        or e.flag_bits & 1
                        or e.compress_type != zipfile.ZIP_STORED
                        or e.file_size != e.compress_size
                        or stat.S_IFMT(mode) == stat.S_IFLNK
                        or e.file_size < 1
                    ):
                        raise SignedWasmPackageDenied("unsafe signed package entry")
                    size_limit = (
                        _MAX_COMPONENT_BYTES if e.filename == "component.wasm"
                        else _MAX_METADATA_BYTES
                    )
                    if e.filename == "signature.ed25519":
                        size_limit = 64
                    if e.file_size > size_limit:
                        raise SignedWasmPackageDenied("oversized signed package entry")
                manifest_data = archive.read("plugin.json")
                contract_data = archive.read("wit.json")
                component = archive.read("component.wasm")
                signature = archive.read("signature.ed25519")
        except (zipfile.BadZipFile, EOFError, OSError, RuntimeError) as exc:
            raise SignedWasmPackageDenied("invalid or corrupt signed WASM archive") from exc

        manifest = SignedWasmManifest.from_signed_json(manifest_data)
        contract = _wit_contract(contract_data)
        # Ensure canonical signed WIT metadata and one-to-one declaration.
        if (
            len(signature) != 64
            or contract_data != canonical_wit_bytes(contract)
            or hashlib.sha256(contract_data).hexdigest() != contract.digest
            or contract.digest != manifest.wit_manifest_sha256
            or manifest.wit_abi != contract.abi
            or tuple(sorted(e.required_capability for e in contract.imports))
                != manifest.requested_capabilities
            or hashlib.sha256(component).hexdigest() != manifest.component_sha256
            or len(component) != manifest.component_size
            or not component.startswith(b"\x00asm\x0d\x00\x01\x00")
        ):
            raise SignedWasmPackageDenied("component, WIT or declared capability digest mismatch")

        root = self.trust._root(
            manifest.publisher_id, manifest.publisher_key_id, manifest.plugin_id,
        )
        try:
            Ed25519PublicKey.from_public_bytes(root.public_key).verify(
                signature, _SIGN_DOMAIN + manifest_data,
            )
        except (InvalidSignature, ValueError) as exc:
            raise SignedWasmPackageDenied("untrusted or invalid Ed25519 publisher signature") from exc
        self.trust.assert_current(
            manifest.publisher_id, manifest.publisher_key_id,
            manifest.plugin_id, root,
        )
        try:
            artifact = VerifiedArtifact(
                plugin_id=manifest.plugin_id,
                installation_id=installation_id,
                artifact_sha256=manifest.component_sha256,
            )
        except (ValueError, TypeError) as exc:
            raise SignedWasmPackageDenied("untrusted plugin installation identifier") from exc
        return VerifiedSignedWasm(
            artifact, manifest, contract, component, root,
            hashlib.sha256(package).hexdigest(),
        )

    def assert_verified_current(self, verified: VerifiedSignedWasm) -> None:
        if not isinstance(verified, VerifiedSignedWasm):
            raise SignedWasmPackageDenied("Core-verified signed WASM required")
        m = verified.manifest
        self.trust.assert_current(m.publisher_id, m.publisher_key_id, m.plugin_id, verified._root)
        if (
            verified.artifact.plugin_id != m.plugin_id
            or verified.artifact.artifact_sha256 != m.component_sha256
            or hashlib.sha256(verified.component_bytes).hexdigest() != m.component_sha256
            or len(verified.component_bytes) != m.component_size
            or verified.wit_contract.digest != m.wit_manifest_sha256
            or tuple(sorted(i.required_capability for i in verified.wit_contract.imports))
                != m.requested_capabilities
        ):
            raise SignedWasmPackageDenied("verified signed plugin bytes or contract changed")


__all__ = [
    "CorePublisherTrustStore", "CoreSignedWasmPackageVerifier",
    "VerifiedSignedWasm", "SignedWasmManifest",
    "SignedWasmPackageDenied", "canonical_wit_bytes", "_SIGN_DOMAIN",
]
