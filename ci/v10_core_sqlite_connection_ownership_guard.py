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


def _witnessed_broker_connection_closes_in_finally(
    tree:ast.AST,sqlite:set[str],
)->bool:
    """The broker's custom __exit__ executes REMOTE CAS then closes raw FD.

    Its authorizer, explicit remote-witness compare-and-set and rollback
    MUST remain in the original subclass. Replacing it with a generic
    SQLite context manager could bypass the independent permission seal.
    Recognize this exact custom class ONLY if __exit__ calls the base
    sqlite3.Connection.close(self) inside a finally block.
    """
    for cls in ast.walk(tree):
        if not isinstance(cls,ast.ClassDef) or cls.name!="_WitnessedConnection":
            continue
        if not any(
            isinstance(base,ast.Attribute) and base.attr=="Connection"
            and isinstance(base.value,ast.Name) and base.value.id in sqlite
            for base in cls.bases
        ):
            continue
        for method in cls.body:
            if not isinstance(method,ast.FunctionDef) or method.name!="__exit__":
                continue
            for section in ast.walk(method):
                if not isinstance(section,ast.Try):
                    continue
                for statement in section.finalbody:
                    for call in ast.walk(statement):
                        if not isinstance(call,ast.Call):
                            continue
                        fn=call.func
                        if (
                            isinstance(fn,ast.Attribute) and fn.attr=="close"
                            and isinstance(fn.value,ast.Attribute)
                            and fn.value.attr=="Connection"
                            and isinstance(fn.value.value,ast.Name)
                            and fn.value.value.id in sqlite
                            and len(call.args)==1 and isinstance(call.args[0],ast.Name)
                            and call.args[0].id=="self"
                            and not call.keywords
                        ):
                            return True
    return False


def _has_contextlib_closing_import(tree:ast.AST)->bool:
    return any(
        isinstance(node,ast.ImportFrom)
        and node.module=="contextlib" and node.level==0
        and any(entry.name=="closing" and entry.asname is None for entry in node.names)
        for node in tree.body
    )


def _direct_sqlite_calls_owned_by_closing(
    tree:ast.AST,sqlite:set[str],connect:set[str],
)->set[int]:
    """Accept ONLY direct sqlite3.connect() wrapped by a real with closing().

    Forensic original-source read-only validators use exact
    `with closing(sqlite3.connect(uri, uri=True)) as db`. Standard
    SQLite context manager alone is not sufficient. Neither a loose
    `closing(sqlite3.connect(...))` expression nor an aliased/absent
    contextlib import proves lifecycle ownership.
    """
    if not _has_contextlib_closing_import(tree):
        return set()
    owned=set()
    for node in ast.walk(tree):
        if not isinstance(node,(ast.With,ast.AsyncWith)):
            continue
        for item in node.items:
            context=item.context_expr
            if not (
                isinstance(context,ast.Call)
                and isinstance(context.func,ast.Name)
                and context.func.id=="closing"
                and len(context.args)==1 and not context.keywords
            ):
                continue
            nested=context.args[0]
            if isinstance(nested,ast.Call) and _is_sqlite_connect(nested,sqlite,connect):
                owned.add(id(nested))
    return owned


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


def _annotate_connect_enclosing_functions(tree:ast.AST)->None:
    for node in ast.walk(tree):
        if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):
            for child in ast.walk(node):
                if isinstance(child,ast.Call) and not hasattr(child,"parent_function"):
                    child.parent_function=node


def audit_source(relative:str,text:str)->int:
    """Audit an individual module in isolation for unit tests."""
    if (
        not isinstance(relative,str) or not relative.endswith(".py")
        or relative.startswith("/") or ".." in Path(relative).parts
        or not isinstance(text,str) or len(text.encode("utf-8"))>_MAX_BYTES
    ):
        _deny()
    try:
        tree=ast.parse(text,filename=relative)
    except (SyntaxError,ValueError,TypeError):
        _deny()
    _annotate_connect_enclosing_functions(tree)
    return _audit_parsed(relative,tree)


def audit_tree(root:Path)->dict[str,int]:
    if not isinstance(root,Path) or not root.is_absolute() or root.is_symlink() or not root.is_dir():
        _deny()
    paths=sorted(root.rglob("*.py"))
    if not paths or len(paths)>_MAX_FILES:
        _deny()
    total=0
    modules=0
    offending=[]
    for path in paths:
        try:
            info=path.lstat()
            if (
                not stat.S_ISREG(info.st_mode) or info.st_size>_MAX_BYTES
                or path.is_symlink()
            ):
                _deny()
            content=path.read_text("utf-8")
        except (OSError,UnicodeError):
            _deny()
        # Source-relative paths keep the legacy closing exception exact:
        # a nested spoofed "email_search_v984.py" can never inherit it.
        try:
            count=audit_source(path.relative_to(root).as_posix(),content)
        except SQLiteOwnershipAdmissionDenied:
            # Report all offending first-party filenames in a single CI
            # scan. Never print DB names, addresses, tokens or file contents.
            # Continue auditing every Python module; NO offending entry
            # may be ignored or bypassed during migration admission.
            offending.append(path.relative_to(root).as_posix())
            continue
        if count:
            total+=count
            modules+=1
    if offending:
        raise SQLiteOwnershipAdmissionDenied(
            f"{_DENIED}: " + ", ".join(offending[:64])
            + (f" (and {len(offending)-64} more)" if len(offending)>64 else "")
        )
    if not total:
        _deny()
    return {"sqlite_connect_calls_verified":total,"modules_with_sqlite":modules,"python_modules_scanned":len(paths)}


def _audit_parsed(relative:str,tree:ast.AST)->int:
    sqlite,connect,owned=_imported_aliases(tree)
    owned_legacy=_owned_closing_class(tree,sqlite)
    trusted_broker_close=(
        relative=="plugin_core_broker_witness_v10.py"
        and _witnessed_broker_connection_closes_in_finally(tree,sqlite)
    )
    directly_closed=_direct_sqlite_calls_owned_by_closing(tree,sqlite,connect)
    passed=0
    legacy=0
    for node in ast.walk(tree):
        if not isinstance(node,ast.Call) or not _is_sqlite_connect(node,sqlite,connect):
            continue
        factory=next((kw.value for kw in node.keywords if kw.arg=="factory"),None)
        if isinstance(factory,ast.Name) and (
            factory.id in owned or
            (factory.id=="_ClosingConnection" and relative=="structured_data_v980.py" and owned_legacy) or
            (factory.id=="_WitnessedConnection" and trusted_broker_close)
        ):
            passed+=1
        elif id(node) in directly_closed:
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
        if legacy!=1 or not _has_contextlib_closing_import(tree) or not _raw_legacy_connect_calls_closed(tree):
            _deny()
    return passed+legacy


if __name__=="__main__":
    import json
    print(json.dumps(audit_tree(Path(__file__).resolve().parents[1]/"src"/"postmaster"),sort_keys=True))
