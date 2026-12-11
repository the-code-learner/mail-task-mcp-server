"""Static first-party Core SQLite connection ownership admission.

Refuse new unowned sqlite3.connect() calls (ordinary Python SQLite
Connection.__exit__ commits/rolls back but does NOT close its FD).
Existing exceptions are exact-file legacy helpers whose *every*
self._connect() caller uses contextlib.closing; they stay separately
audited until changed in a dedicated compatible PR.

No imports of Postmaster runtime, no network, no source modification.
This CI guard is defense-in-depth, not a production host-wide writer
lock and not a substitute for kernel VFS read-only migration.
"""
from __future__ import annotations

import ast
from pathlib import Path
import stat


class SQLiteOwnershipAdmissionDenied(RuntimeError):
    pass


_DENIED="v10 first-party Core SQLite owned-connection admission denied"
_MAX_FILES=2048
_MAX_BYTES=3*1024*1024
_LEGACY_CLOSING=frozenset((
    "email_search_v984.py","tracking_policy_v984.py",
))


def _deny() -> None:
    raise SQLiteOwnershipAdmissionDenied(_DENIED)


def _imported_aliases(tree:ast.AST)->tuple[set[str],set[str],set[str]]:
    sqlite={"sqlite3"}
    connect=set()
    owned=set()
    for node in ast.walk(tree):
        if isinstance(node,ast.Import):
            for entry in node.names:
                if entry.name=="sqlite3":
                    sqlite.add(entry.asname or "sqlite3")
        elif isinstance(node,ast.ImportFrom):
            if node.module=="sqlite3" and node.level==0:
                for entry in node.names:
                    if entry.name=="connect":
                        connect.add(entry.asname or entry.name)
            elif node.module=="sqlite_owned_connection_v10" and node.level==1:
                for entry in node.names:
                    if entry.name=="OwnedSQLiteConnection":
                        owned.add(entry.asname or entry.name)
    return sqlite,connect,owned


def _is_sqlite_connect(node:ast.Call,sqlite:set[str],connect:set[str])->bool:
    fn=node.func
    return (
        isinstance(fn,ast.Attribute) and fn.attr=="connect"
        and isinstance(fn.value,ast.Name) and fn.value.id in sqlite
    ) or isinstance(fn,ast.Name) and fn.id in connect


def _owned_closing_class(tree:ast.AST,sqlite:set[str])->bool:
    """Legacy StructuredDataService safely defines its own close-in-finally."""
    for cls in ast.walk(tree):
        if not isinstance(cls,ast.ClassDef) or cls.name!="_ClosingConnection":
            continue
        if not any(
            isinstance(base,ast.Attribute) and base.attr=="Connection"
            and isinstance(base.value,ast.Name) and base.value.id in sqlite
            for base in cls.bases
        ):
            continue
        for method in cls.body:
            if not isinstance(method,(ast.FunctionDef,ast.AsyncFunctionDef)) or method.name!="__exit__":
                continue
            for part in ast.walk(method):
                if not isinstance(part,ast.Try):
                    continue
                if any(
                    isinstance(call,ast.Call)
                    and isinstance(call.func,ast.Attribute)
                    and call.func.attr=="close"
                    and isinstance(call.func.value,ast.Name)
                    and call.func.value.id=="self"
                    for stmt in part.finalbody for call in ast.walk(stmt)
                ):
                    return True
    return False


def _raw_legacy_connect_calls_closed(tree:ast.AST)->bool:
    """Every use of the raw legacy helper must occur inside closing(...).

    Avoid falsely treating "with self._connect() as conn" as closed.
    Only source-local closing(self._connect()) is recognized.
    """
    refs=[]
    closed=set()
    for n in ast.walk(tree):
        if (
            isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute)
            and n.func.attr=="_connect" and isinstance(n.func.value,ast.Name)
            and n.func.value.id=="self"
        ):
            refs.append(id(n))
        if not isinstance(n,(ast.With,ast.AsyncWith)):
            continue
        for item in n.items:
            outer=item.context_expr
            if (
                isinstance(outer,ast.Call)
                and isinstance(outer.func,ast.Name)
                and outer.func.id=="closing"
                and len(outer.args)==1 and not outer.keywords
            ):
                nested=outer.args[0]
                if (
                    isinstance(nested,ast.Call)
                    and isinstance(nested.func,ast.Attribute)
                    and nested.func.attr=="_connect"
                    and isinstance(nested.func.value,ast.Name)
                    and nested.func.value.id=="self"
                    and not nested.args and not nested.keywords
                ):
                    closed.add(id(nested))
    return bool(refs) and set(refs)==closed


def audit_source(relative:str,text:str)->int:
    """Return number of verified sqlite3.connect calls or fail closed."""
    if (
        not isinstance(relative,str) or not relative.endswith(".py")
        or "/" in relative or "\\" in relative or relative.startswith(".")
        or not isinstance(text,str) or len(text.encode("utf-8"))>_MAX_BYTES
    ):
        _deny()
    try:
        tree=ast.parse(text,filename=relative)
    except (SyntaxError,ValueError,TypeError):
        _deny()
    sqlite,connect,owned=_imported_aliases(tree)
    # A dynamic alias is not accepted as an ownership contract.
    owned_legacy=_owned_closing_class(tree,sqlite)
    good=0
    legacy=0
    for node in ast.walk(tree):
        if not isinstance(node,ast.Call) or not _is_sqlite_connect(node,sqlite,connect):
            continue
        good_factory=False
        for kw in node.keywords:
            if kw.arg=="factory" and isinstance(kw.value,ast.Name):
                if kw.value.id in owned:
                    good_factory=True
                elif (
                    kw.value.id=="_ClosingConnection"
                    and relative=="structured_data_v980.py"
                    and owned_legacy
                ):
                    good_factory=True
        if good_factory:
            good+=1
            continue
        # Exactly two existing legacy helper sources close every returned
        # handle through contextlib.closing() in all their query/writer paths.
        if (
            relative in _LEGACY_CLOSING
            and isinstance(node.parent_function,(ast.FunctionDef,ast.AsyncFunctionDef))
            and node.parent_function.name=="_connect"
        ):
            legacy+=1
            continue
        _deny()
    if legacy:
        imported_closing=any(
            isinstance(n,ast.ImportFrom)
            and n.module=="contextlib"
            and n.level==0
            and any(x.name=="closing" and x.asname is None for x in n.names)
            for n in tree.body
        )
        if legacy!=1 or not imported_closing or not _raw_legacy_connect_calls_closed(tree):
            _deny()
    return good+legacy


def audit_tree(root:Path)->dict[str,int]:
    if not isinstance(root,Path) or not root.is_absolute() or root.is_symlink() or not root.is_dir():
        _deny()
    paths=sorted(root.rglob("*.py"))
    if not paths or len(paths)>_MAX_FILES:
        _deny()
    total=0
    modules=0
    for path in paths:
        try:
            if path.parent!=root:
                # Any nested first-party SQLite connection needs an explicit
                # new audit rule, not an unrestricted path exception.
                if path.is_symlink():
                    _deny()
            info=path.lstat()
            if (
                not stat.S_ISREG(info.st_mode) or info.st_size>_MAX_BYTES
                or path.is_symlink()
            ):
                _deny()
            content=path.read_text("utf-8")
        except (OSError,UnicodeError):
            _deny()
        # parent_function is an analysis-only visitor annotation. This is
        # never executed, persisted, imported, or serialized.
        tree=ast.parse(content,filename=path.name)
        for node in ast.walk(tree):
            if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):
                for child in ast.walk(node):
                    if isinstance(child,ast.Call) and not hasattr(child,"parent_function"):
                        child.parent_function=node
        # Pass AST nodes through a source-independent minimal helper below.
        count=_audit_parsed(path.name,tree)
        if count:
            total+=count
            modules+=1
    if not total:
        _deny()
    return {"sqlite_connect_calls_verified":total,"modules_with_sqlite":modules,"python_modules_scanned":len(paths)}


def _audit_parsed(relative:str,tree:ast.AST)->int:
    sqlite,connect,owned=_imported_aliases(tree)
    owned_legacy=_owned_closing_class(tree,sqlite)
    passed=0
    legacy=0
    for node in ast.walk(tree):
        if not isinstance(node,ast.Call) or not _is_sqlite_connect(node,sqlite,connect):
            continue
        factory=next((kw.value for kw in node.keywords if kw.arg=="factory"),None)
        if isinstance(factory,ast.Name) and (
            factory.id in owned or
            (factory.id=="_ClosingConnection" and relative=="structured_data_v980.py" and owned_legacy)
        ):
            passed+=1
        elif (
            relative in _LEGACY_CLOSING and
            isinstance(getattr(node,"parent_function",None),(ast.FunctionDef,ast.AsyncFunctionDef)) and
            node.parent_function.name=="_connect"
        ):
            legacy+=1
        else:
            _deny()
    if legacy:
        imported_closing=any(
            isinstance(n,ast.ImportFrom) and n.module=="contextlib" and n.level==0
            and any(x.name=="closing" and x.asname is None for x in n.names)
            for n in tree.body
        )
        if legacy!=1 or not imported_closing or not _raw_legacy_connect_calls_closed(tree):
            _deny()
    return passed+legacy


if __name__=="__main__":
    import json
    print(json.dumps(audit_tree(Path(__file__).resolve().parents[1]/"src"/"postmaster"),sort_keys=True))
