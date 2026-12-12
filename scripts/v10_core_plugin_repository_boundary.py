#!/usr/bin/env python3
"""Enforce Postmaster v10 Core/plugin repository ownership by source inspection.

This zero-dependency gate is intentionally independent from the v10 runtime.
The Core may define *generic* signed WIT/IPC APIs, scoped grants, ACL checks
and shared transport brokers. A provider-specific integration, pairing,
message decoder, encrypted provider media store, or credential workflow must
ship in an independently versioned plugin, not this Core repository.

The initial concrete migration example is the standalone WhatsApp plugin.
Historical branches are retained, but neither a v9.9 RC nor later v10
WhatsApp-specific Core drafts can become v10 Core implementation.
"""
from __future__ import annotations

import ast
from pathlib import Path
import re
from typing import Iterable

_REPO=Path(__file__).resolve().parents[1]
# Exact disallowed *provider integration* vocabulary, not the generic words
# "media", "binary", "egress", "webhook", "plugin", "permission", or "Meta"
# (the latter could mean generic metadata in ordinary Core Python).
_PROVIDER_PATH=re.compile(
    r"whatsapp|whatsmeow|baileys|yowsup|wa[_-]web|pywa",
    re.IGNORECASE,
)
_PROVIDER_SYMBOL=re.compile(
    r"whatsapp|whatsmeow|baileys|yowsup|wa[_-]web|pywa",
    re.IGNORECASE,
)
_PROVIDER_WIRE_CONSTANT=re.compile(
    r"(?:^|[^a-z0-9])(?:mmg\.whatsapp\.net|"
    r"[a-z0-9.-]+\.whatsapp\.net|"
    r"[a-z0-9.-]+\.fbcdn\.net|"
    r"graph\.facebook\.com|"
    r"postmaster\.whatsapp\.)",
    re.IGNORECASE,
)
_PLUGIN_IMPORT=re.compile(
    r"^(?:postmaster_plugin_[a-z0-9_]+|"
    r"postmaster_plugin\.[a-z0-9_.]+)(?:\.|$)",
    re.IGNORECASE,
)
_MAX_SOURCE_BYTES=2*1024*1024
_V10_ARTIFACT=re.compile(r"(?:^|[-_])v10(?:[-_.]|$)",re.IGNORECASE)


class CoreProviderBoundaryDenied(RuntimeError):
    """Provider-specific runtime source must be in its standalone plugin."""


def _reject(reason:str)->None:
    raise CoreProviderBoundaryDenied(
        "v10 Core plugin boundary violated: "+reason
    )


def inspect_core_source(*,relative_path:Path,content:str)->None:
    """Check a Core-owned Python file, not any third-party plugin package."""
    path=relative_path.as_posix()
    if not path.startswith("src/postmaster/") or not path.endswith(".py"):
        _reject("expected a first-party Python Core module")
    if _PROVIDER_PATH.search(path):
        _reject("provider-specific file under Core: "+path)
    if type(content) is not str or len(content.encode("utf-8"))>_MAX_SOURCE_BYTES:
        _reject("Core Python source exceeds audit budget: "+path)
    try:
        tree=ast.parse(content,filename=path)
    except SyntaxError:
        _reject("Core Python module cannot be inspected: "+path)

    for node in ast.walk(tree):
        if isinstance(node,ast.Import):
            modules=(alias.name for alias in node.names)
        elif isinstance(node,ast.ImportFrom):
            modules=(node.module or "",)
        else:
            modules=()
        for module in modules:
            if _PROVIDER_SYMBOL.search(module) or _PLUGIN_IMPORT.search(module):
                _reject("provider/plugin package imported by Core: "+path)

        if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
            if _PROVIDER_SYMBOL.search(node.name):
                _reject("provider-specific Core entry point: "+path)
        elif isinstance(node,ast.Name):
            # Vendor-named state/credentials should not exist in Core even
            # when a developer avoids an explicit provider import.
            if _PROVIDER_SYMBOL.search(node.id):
                _reject("provider-specific Core variable: "+path)
        elif isinstance(node,ast.Attribute):
            if _PROVIDER_SYMBOL.search(node.attr):
                _reject("provider-specific Core object method: "+path)
        elif isinstance(node,ast.Constant) and type(node.value) is str:
            # Protocol endpoint and namespace constants, not harmless
            # explanatory comments/docstrings about external plugins.
            if _PROVIDER_WIRE_CONSTANT.search(node.value):
                _reject("provider-specific Core protocol/URL constant: "+path)


def _paths(root:Path)->Iterable[Path]:
    source=root/"src"/"postmaster"
    if not source.is_dir() or source.is_symlink():
        _reject("first-party Core source root unavailable")
    yield from sorted(source.rglob("*.py"))


def audit_core_plugin_boundary(root:Path)->dict[str,object]:
    """Fail closed on any vendor-owned runtime in Core; no writes/network."""
    if not isinstance(root,Path) or not root.is_dir():
        _reject("Core checkout unavailable")
    source=root/"src"/"postmaster"
    # Check every source inode, including JavaScript assets, ABI resources
    # and empty provider package directories. A Python-only rglob would
    # miss a future vendor JS/TS helper or an empty plugin extraction tree.
    for entry in source.rglob("*"):
        if entry.is_symlink():
            _reject("core source symlink cannot be verified")
        if _PROVIDER_PATH.search(entry.relative_to(root).as_posix()):
            _reject("external provider runtime/resource must not be in Core")
    count=0
    for path in _paths(root):
        if path.is_symlink() or not path.is_file():
            _reject("symlink or missing first-party source path")
        inspect_core_source(
            relative_path=path.relative_to(root),
            content=path.read_text(encoding="utf-8"),
        )
        count+=1
    if count==0:
        _reject("empty Core source is not proof of isolation")
    # Other possible entrypoints are first-party CI, tests, and scripts:
    # these cannot contain even inert vendor-*named v10 feature artifacts,
    # because such files could be copied to the release image.
    for prefix in ("scripts","ci","tests",".github/workflows"):
        directory=root/prefix
        if not directory.is_dir():
            _reject("mandatory Core feature source directory missing")
        for path in directory.rglob("*"):
            if path.is_symlink():
                _reject("source/control symlink cannot be verified")
            if (
                path.is_file() and _PROVIDER_PATH.search(path.name)
                and _V10_ARTIFACT.search(path.name)
            ):
                _reject("provider-specific v10 Core feature path: "+path.relative_to(root).as_posix())
    return {
        "kind":"postmaster.v10.core-provider-neutral-boundary.v1",
        "core_python_modules_scanned":count,
        "provider_specific_modules_in_core":0,
        "provider_specific_v10_workflows_and_tests_in_core":0,
        "independent_plugin_loader_required":True,
        "permission_broker_owned_by_core":True,
        "guest_network_or_file_access_authorized":False,
        "production_ready":False,
    }


if __name__=="__main__":
    print(audit_core_plugin_boundary(_REPO))
