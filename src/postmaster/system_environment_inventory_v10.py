"""Static, read-only inventory of environment keys referenced by v10 source.

No code is imported, executed or eval'd. No environment VALUES are loaded or
displayed. Unknown source-declared names are treated as protected bootstrap
settings until a maintainer explicitly supplies typed Core metadata.
"""
from __future__ import annotations

import ast
from functools import lru_cache
from pathlib import Path
import re

_VALID_KEY = re.compile(r"[A-Z][A-Z0-9_]{1,127}\Z")


def _literal_string(expr: ast.AST) -> str | None:
    if isinstance(expr, ast.Constant) and type(expr.value) is str:
        value = expr.value
        return value if _VALID_KEY.fullmatch(value) else None
    return None


def _is_os_environ(
    node: ast.AST, os_aliases: frozenset[str],
    environ_aliases: frozenset[str],
) -> bool:
    return (
        isinstance(node, ast.Name) and node.id in environ_aliases
    ) or (
        isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id in os_aliases
        and node.attr == "environ"
    )


def environment_names_from_python(source: str) -> frozenset[str]:
    """Collect statically named Core environment keys, including os aliases.

    This is a conservative source inventory, NOT an environment value reader
    or a secure static analysis of all possible dynamically constructed keys.
    Imports are only inspected as AST; they are never executed. Every
    discovered unknown key remains protected bootstrap metadata until an
    independently reviewed typed Core SettingSpec exists.
    """
    tree = ast.parse(source)
    os_aliases: set[str] = {"os"}
    getenv_aliases: set[str] = set()
    environ_aliases: set[str] = set()
    # Collect ONLY syntactically explicit imports of the actual os module;
    # os.path, imported functions from arbitrary packages and getattr(...)
    # cannot authorize a setting.
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                if item.name == "os":
                    os_aliases.add(item.asname or "os")
        elif isinstance(node, ast.ImportFrom) and node.module == "os":
            for item in node.names:
                if item.name == "getenv":
                    getenv_aliases.add(item.asname or "getenv")
                elif item.name == "environ":
                    environ_aliases.add(item.asname or "environ")
    os_names = frozenset(os_aliases)
    environ_names = frozenset(environ_aliases)

    def is_os_attr(node: ast.AST, attr: str) -> bool:
        return (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id in os_names
            and node.attr == attr
        )

    found: set[str] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Subscript)
            and _is_os_environ(node.value, os_names, environ_names)
        ):
            name = _literal_string(node.slice)
            if name:
                found.add(name)
        elif isinstance(node, ast.Call) and node.args:
            target = node.func
            getter = (
                is_os_attr(target, "getenv")
                or (isinstance(target, ast.Name)
                    and target.id in getenv_aliases)
                or (
                    isinstance(target, ast.Attribute)
                    and _is_os_environ(
                        target.value, os_names, environ_names,
                    )
                    and target.attr in {
                        "get", "setdefault", "pop", "__getitem__",
                    }
                )
            )
            if getter:
                name = _literal_string(node.args[0])
                if name:
                    found.add(name)
    return frozenset(found)


@lru_cache(maxsize=8)
def discover_runtime_environment_names(root: str | Path) -> frozenset[str]:
    """Read trusted source statically at a bounded startup inventory step.

    Only Python files under the explicitly supplied installed Core package
    directory. No symlink traversal, untrusted plugin paths or live os.environ
    enumeration. Literal names may omit dynamically constructed references;
    those must be registered explicitly or stay inaccessible via this editor.
    """
    base = Path(root).resolve(strict=True)
    names: set[str] = set()
    for path in sorted(base.rglob("*.py")):
        if path.is_symlink() or not path.is_file():
            continue
        if not path.resolve().is_relative_to(base):
            continue
        try:
            content = path.read_text(encoding="utf-8")
            names.update(environment_names_from_python(content))
        except (OSError, UnicodeError, SyntaxError):
            # A malformed or unavailable module is not a trusted source of
            # settings. Normal Core imports/CI still detect broken modules.
            continue
    return frozenset(names)


__all__ = ["environment_names_from_python", "discover_runtime_environment_names"]
