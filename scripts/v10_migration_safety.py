#!/usr/bin/env python3
"""Read-only inventory and operator-gated offline backup of Postmaster v9 volumes.

v10 migration foundation. Never invokes Docker, Portainer, network or application
writes. Backup MUST be executed only after all v9 writers have stopped.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import sys
import time

DB_SUFFIXES = {".db", ".sqlite", ".sqlite3"}
SIDECAR_SUFFIXES = ("-wal", "-shm", "-journal")
SENSITIVE_SUFFIXES = (".key", ".pem", ".p12", ".pfx")


class MigrationSafetyError(RuntimeError):
    pass


def _inside(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _fingerprint(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as src:
        while part := src.read(1024 * 1024):
            digest.update(part)
            size += len(part)
    return digest.hexdigest(), size


def _owned_sqlite_sidecar(path: Path) -> bool:
    """Only SQLite-created transient journals of an actual source DB.

    A stray *-wal or *-shm file without a real sibling database is NOT
    disposable business data: reject it as an orphan, never silently omit it.
    """
    for suffix in SIDECAR_SUFFIXES:
        if path.name.lower().endswith(suffix):
            owner=path.with_name(path.name[:-len(suffix)])
            return (
                owner.suffix.lower() in DB_SUFFIXES
                and owner.is_file()
                and not owner.is_symlink()
            )
    return False


def _walk(root: Path) -> list[Path]:
    if not root.is_dir() or root.is_symlink():
        raise MigrationSafetyError("source root missing or symbolic link")
    paths: list[Path] = []
    for folder, dirs, filenames in os.walk(
        root, followlinks=False,
        onerror=lambda exc: (_ for _ in ()).throw(
            MigrationSafetyError("cannot scan complete offline source volume")
        ),
    ):
        for d in list(dirs):
            p = Path(folder) / d
            if p.is_symlink():
                # Legacy v9 bootstrap uses an internal "current" symlink.
                # Preserve it but never traverse it or allow external targets.
                dirs.remove(d)
                paths.append(p)
        for filename in filenames:
            p = Path(folder) / filename
            journal=_owned_sqlite_sidecar(p)
            # Even 'mode=ro' SQLite verification may checkpoint the last
            # committed WAL and unlink its ephemeral -wal/-shm file.
            # Disappearance is permitted ONLY for a journal of an existing
            # recognised database. A vanished ordinary original file is a
            # strong concurrent-writer/corrupt-snapshot signal.
            try:
                meta=p.lstat()
            except FileNotFoundError as exc:
                if journal:
                    continue
                raise MigrationSafetyError(
                    "original persistent state disappeared during inventory"
                ) from exc
            mode=meta.st_mode
            if not (stat.S_ISREG(mode) or stat.S_ISLNK(mode)):
                raise MigrationSafetyError("refusing special source files")
            if journal and stat.S_ISLNK(mode):
                raise MigrationSafetyError("SQLite journal symlink is unsafe")
            if stat.S_ISREG(mode) and meta.st_nlink > 1:
                raise MigrationSafetyError("hardlinked legacy state needs explicit migration")
            paths.append(p)
    return sorted(paths)


def _directory_inventory(roots: dict[str, Path]) -> list[dict]:
    """Record all real directories (including EMPTY) and permission bits.

    Existing v9 users may have empty project/skill folders. A file-only
    manifest loses them silently; version-2 snapshots MUST preserve them.
    Symlinked directories remain represented as files by _walk().
    """
    result = []
    for scope, root in roots.items():
        for folder, dirs, _ in os.walk(
            root, followlinks=False,
            onerror=lambda exc: (_ for _ in ()).throw(
                MigrationSafetyError("cannot enumerate complete directory structure")
            ),
        ):
            for name in dirs:
                path = Path(folder) / name
                if path.is_symlink():
                    continue
                metadata = path.lstat()
                if not stat.S_ISDIR(metadata.st_mode):
                    raise MigrationSafetyError("unexpected source directory type")
                result.append({
                    "scope": scope, "path": path.relative_to(root).as_posix(),
                    "mode": stat.S_IMODE(metadata.st_mode),
                })
    return sorted(result, key=lambda x: (x["scope"], x["path"]))


def _xattr_inventory(roots: dict[str, Path]) -> list[dict]:
    """Opaque SHA-256 of Linux user.* metadata for files, dirs and roots.

    Non-user xattrs include ACLs, Linux file capabilities and trusted
    security labels. Silently dropping them could change access rights
    and security boundaries: refuse the backup until an explicit adapter
    supports them. Never log attribute values or names.
    """
    observed=[]
    for scope,root in roots.items():
        entries=[root]+_walk(root)
        for folder,dirs,_ in os.walk(
            root,followlinks=False,
            onerror=lambda exc: (_ for _ in ()).throw(
                MigrationSafetyError("cannot scan all xattr-bearing directories")
            ),
        ):
            entries.extend(
                Path(folder)/name for name in dirs
                if not (Path(folder)/name).is_symlink()
            )
        for path in entries:
            if _owned_sqlite_sidecar(path):
                # Journals are not copied as separate app files. Do not
                # dereference their ephemeral inode or produce fluctuating
                # xattr manifest entries. If a journal has persistent user
                # metadata or security attributes, a specific adapter is
                # required rather than silently discarding it.
                try:
                    journal_attrs=os.listxattr(path,follow_symlinks=False)
                except FileNotFoundError:
                    journal_attrs=()
                except OSError as exc:
                    raise MigrationSafetyError(
                        "original SQLite journal metadata inaccessible"
                    ) from exc
                if journal_attrs:
                    raise MigrationSafetyError(
                        "SQLite journal extended metadata needs explicit migration"
                    )
                continue
            try:
                names=sorted(os.listxattr(path,follow_symlinks=False))
                if not names:
                    continue
                digest=hashlib.sha256()
                for name in names:
                    if not name.startswith("user."):
                        raise MigrationSafetyError(
                            "ACL, capability or security xattr needs explicit migration"
                        )
                    value=os.getxattr(path,name,follow_symlinks=False)
                    encoded=name.encode("utf-8")
                    digest.update(len(encoded).to_bytes(4,"big"))
                    digest.update(encoded)
                    digest.update(len(value).to_bytes(8,"big"))
                    digest.update(value)
                observed.append({
                    "scope":scope,
                    "path":path.relative_to(root).as_posix(),
                    "count":len(names),
                    "sha256":digest.hexdigest(),
                })
            except OSError as exc:
                raise MigrationSafetyError(
                    "cannot verify all original extended filesystem attributes"
                ) from exc
    return sorted(observed,key=lambda r:(r["scope"],r["path"]))


def _copy_user_xattrs(source: Path, destination: Path) -> None:
    try:
        for name in os.listxattr(source,follow_symlinks=False):
            if not name.startswith("user."):
                raise MigrationSafetyError(
                    "unsafe ACL/capability cannot be silently copied"
                )
            value=os.getxattr(source,name,follow_symlinks=False)
            os.setxattr(destination,name,value,follow_symlinks=False)
    except OSError as exc:
        raise MigrationSafetyError(
            "original extended filesystem attributes cannot be preserved"
        ) from exc


def _paths(roots: dict[str, Path], target: Path | None = None) -> None:
    resolved = {key: p.resolve(strict=True) for key, p in roots.items()}
    for key, root in resolved.items():
        if not root.is_dir() or roots[key].is_symlink():
            raise MigrationSafetyError("invalid source root: " + key)
        for other, value in resolved.items():
            if key != other and (_inside(root, value) or _inside(value, root)):
                raise MigrationSafetyError("source roots must be disjoint")
        if target is not None and (_inside(target, root) or _inside(root, target)):
            raise MigrationSafetyError("backup destination overlaps source root")


def _logical_db(path: Path) -> bool:
    return path.suffix.lower() in DB_SUFFIXES


def _sqlite_details(path: Path) -> dict:
    uri = "file:" + str(path.resolve()).replace("?", "%3F").replace("#", "%23") + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=3)
    try:
        # Never output user rows or source SQL.
        user_version = int(conn.execute("PRAGMA user_version").fetchone()[0])
        tables = int(conn.execute(
            "SELECT count(*) FROM sqlite_master WHERE type='table'"
        ).fetchone()[0])
        check = str(conn.execute("PRAGMA quick_check").fetchone()[0])
        if check != "ok":
            raise MigrationSafetyError("SQLite integrity check failed")
        return {"sqlite_user_version": user_version, "table_count": tables, "integrity": "ok"}
    finally:
        conn.close()


def _logical_sql_digest(path: Path) -> str:
    """Full logical SQLite dump from a read-only WAL-aware snapshot.

    Compare the *rows* across pre/post offline inventory; SQLite may
    checkpoint or add/remove its own WAL/SHM sidecars during read-only
    verification even if Postmaster has no writers. Raw DB page hashes
    are not stable under such internal maintenance. Read-only mode
    honors committed WAL transactions; immutable=1 would silently skip
    uncheckpointed WAL and is therefore forbidden for SOURCE databases.
    """
    uri = "file:" + str(path.resolve()).replace("?", "%3F").replace("#", "%23") + "?mode=ro"
    con = sqlite3.connect(uri, uri=True, timeout=5)
    digest = hashlib.sha256()
    try:
        con.execute("BEGIN")
        try:
            if con.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise MigrationSafetyError("legacy SQLite source integrity failed")
            for statement in con.iterdump():
                digest.update(statement.encode("utf-8"))
                digest.update(b"\x00")
        finally:
            con.rollback()
    finally:
        con.close()
    return digest.hexdigest()


def _logical_source_invariant(before: list[dict], after: list[dict]) -> None:
    def canonical(records):
        found = {}
        dbpaths = {
            (r["scope"],r["path"])
            for r in records if r["kind"]=="sqlite"
        }
        for item in records:
            scope,relative,kind=item["scope"],item["path"],item["kind"]
            if kind=="sqlite_sidecar":
                if not any(
                    (scope,relative[:-len(suffix)]) in dbpaths
                    for suffix in SIDECAR_SUFFIXES
                    if relative.lower().endswith(suffix)
                ):
                    raise MigrationSafetyError(
                        "orphaned unaccounted SQLite journal/sidecar file"
                    )
                # Only a self-consistent DB logical backup can preserve
                # WAL state. Sidecars are not independent user files.
                continue
            key=(scope,relative)
            if key in found:
                raise MigrationSafetyError("duplicate legacy source file identity")
            if kind=="sqlite":
                # Source pages and physical DB size are not semantic state;
                # every table+row, original schema and file mode ARE.
                found[key] = {k:v for k,v in item.items()
                              if k not in ("sha256","bytes")}
            else:
                found[key]=item
        return found
    if canonical(before)!=canonical(after):
        raise MigrationSafetyError(
            "legacy logical records or non-DB files changed during offline backup"
        )


def inventory(roots: dict[str, Path]) -> tuple[list[dict], dict]:
    _paths(roots)
    records: list[dict] = []
    counts = {"files": 0, "bytes": 0, "sqlite_databases": 0,
              "key_files": 0, "sqlite_sidecars": 0, "runtime_control_files": 0}
    for scope, root in roots.items():
        for path in _walk(root):
            relative = path.relative_to(root).as_posix()
            kind = "symlink" if path.is_symlink() else "file"
            lower = path.name.lower()
            if kind == "file" and lower.endswith(SIDECAR_SUFFIXES):
                if not _owned_sqlite_sidecar(path):
                    raise MigrationSafetyError(
                        "orphaned or unrecognized SQLite journal cannot be discarded"
                    )
                kind = "sqlite_sidecar"
                counts["sqlite_sidecars"] += 1
            elif kind == "file" and _logical_db(path):
                kind = "sqlite"
                counts["sqlite_databases"] += 1
            if lower.endswith(SENSITIVE_SUFFIXES):
                counts["key_files"] += 1
            if "runtime-control" in lower:
                counts["runtime_control_files"] += 1
            if kind == "sqlite_sidecar":
                # Physical journal data/byte hashes can change or disappear
                # under a harmless SQLite read-only connection close.
                # The corresponding DB is independently read using SQLite
                # WAL-aware transactions, full SQL row digests and its
                # official backup API. Never open the sidecar separately.
                digest=hashlib.sha256(b"sqlite-transient-journal-v3").hexdigest()
                size=0
            elif kind == "symlink":
                # Never store absolute symlink targets from the source volume:
                # they could point at a live root after migration.
                resolved_target = path.resolve(strict=True)
                if not _inside(resolved_target, root.resolve()):
                    raise MigrationSafetyError("refusing symlink outside source root")
                target_relative = resolved_target.relative_to(root.resolve()).as_posix()
                digest = hashlib.sha256(target_relative.encode("utf-8")).hexdigest()
                size = 0
            else:
                digest, size = _fingerprint(path)
            item = {"scope": scope, "path": relative, "kind": kind,
                    "bytes": size, "sha256": digest}
            if kind not in {"symlink","sqlite_sidecar"}:
                # SQLite logical backup creates a NEW file. Its mode must
                # be explicitly copied or private legacy DBs become 0644.
                item["mode"] = stat.S_IMODE(path.stat().st_mode)
            if kind == "symlink":
                item["link_target"] = target_relative
            if kind == "sqlite":
                item.update(_sqlite_details(path))
                item["logical_sha256"]=_logical_sql_digest(path)
            records.append(item)
            counts["files"] += 1
            counts["bytes"] += size
    return records, counts


def _backup_sqlite(source: Path, destination: Path) -> None:
    uri = "file:" + str(source.resolve()).replace("?", "%3F").replace("#", "%23") + "?mode=ro"
    src = sqlite3.connect(uri, uri=True, timeout=5)
    try:
        dst = sqlite3.connect(str(destination))
        try:
            src.backup(dst)
            check = str(dst.execute("PRAGMA quick_check").fetchone()[0])
            if check != "ok":
                raise MigrationSafetyError("SQLite snapshot integrity failed")
            # A real v9 store uses WAL journal mode. Its logical SQLite
            # backup can inherit the WAL header and create transient
            # -wal/-shm sidecars on subsequent read-only verification.
            # Normalize only the SEPARATE offline destination, never the
            # original database, so a frozen snapshot is stable without
            # requiring any mutation of a live v9 volume.
            dst.commit()
            journal = dst.execute("PRAGMA journal_mode=DELETE").fetchone()
            if not journal or str(journal[0]).lower() != "delete":
                raise MigrationSafetyError(
                    "offline SQLite snapshot could not switch to stable journal mode"
                )
        finally:
            dst.close()
    finally:
        src.close()
    # SQLite's backup API copies pages, not POSIX owner permission bits.
    # Preserve the source database's exact mode before verification.
    os.chmod(destination, stat.S_IMODE(source.stat().st_mode))


def create_offline_backup(roots: dict[str, Path], destination: Path,
                          *, stopped_confirmed: bool = False) -> dict:
    if not stopped_confirmed:
        raise MigrationSafetyError("stop ALL Postmaster writers before backup; explicit confirmation required")
    dest = destination.resolve()
    _paths(roots, dest)
    if dest.exists():
        raise MigrationSafetyError("backup target must not exist: never overwrite an older backup")
    # Inventory source before copying, including WAL/SHM evidence. This should
    # run only with the application stopped. SQLite itself handles WAL state
    # through its read-only backup API; don't copy live sidecars separately.
    source, counts = inventory(roots)
    source_dirs = _directory_inventory(roots)
    source_xattrs = _xattr_inventory(roots)
    dest.mkdir(mode=0o700, parents=True)
    os.chmod(dest, 0o700)
    try:
        # Preserve empty scopes as well as empty subdirectories.
        for scope in roots:
            (dest / scope).mkdir(mode=0o700)
        for record in source:
            if record["kind"] == "sqlite_sidecar":
                continue
            original = roots[record["scope"]] / record["path"]
            target = dest / record["scope"] / record["path"]
            target.parent.mkdir(parents=True, exist_ok=True)
            if record["kind"] == "sqlite":
                _backup_sqlite(original, target)
            elif record["kind"] == "symlink":
                backed_up_link_target = dest / record["scope"] / record["link_target"]
                target.symlink_to(os.path.relpath(backed_up_link_target, target.parent))
            else:
                shutil.copy2(original, target, follow_symlinks=False)
                # Detect source mutation and corrupted copies. This also fails
                # if a supposed offline backup was attempted with live writers.
                source_hash, _ = _fingerprint(original)
                copied_hash, _ = _fingerprint(target)
                if source_hash != record["sha256"] or copied_hash != source_hash:
                    raise MigrationSafetyError("source changed or backup copy mismatch")
            _copy_user_xattrs(original,target)
        # Reconstruct missing/empty folders and restore exact modes AFTER
        # files have been copied, so restrictive source modes never block
        # the safety copy itself.
        for item in source_dirs:
            (dest / item["scope"] / item["path"]).mkdir(
                parents=True, exist_ok=True,
            )
        for item in sorted(
            source_dirs, key=lambda x: x["path"].count("/"), reverse=True,
        ):
            os.chmod(dest / item["scope"] / item["path"], item["mode"])
            _copy_user_xattrs(
                roots[item["scope"]]/item["path"],
                dest/item["scope"]/item["path"],
            )
        for scope in roots:
            _copy_user_xattrs(roots[scope],dest/scope)
        backed_up, backup_counts = inventory({
            scope: dest / scope for scope in roots
        })
        backup_dirs = _directory_inventory({
            scope: dest / scope for scope in roots
        })
        backup_xattrs = _xattr_inventory({
            scope: dest / scope for scope in roots
        })
        if source_xattrs != backup_xattrs:
            raise MigrationSafetyError("original extended metadata was lost")
        if source_dirs != backup_dirs:
            raise MigrationSafetyError("empty directory structure or modes changed")
        # A manual --stopped-confirmed flag is not an OS writer lock. Re-read
        # EVERY original file/SQLite/WAL/hash and folder AFTER the snapshot;
        # if a stray writer raced us, do NOT issue a success manifest.
        after_source, after_counts = inventory(roots)
        after_dirs = _directory_inventory(roots)
        after_xattrs = _xattr_inventory(roots)
        _logical_source_invariant(source,after_source)
        if after_xattrs != source_xattrs:
            raise MigrationSafetyError(
                "legacy source extended attributes changed during snapshot"
            )
        if after_dirs != source_dirs:
            raise MigrationSafetyError(
                "legacy source files or directories changed during offline backup"
            )
        expected = {(r["scope"], r["path"]) for r in source if r["kind"] != "sqlite_sidecar"}
        actual = {(r["scope"], r["path"]) for r in backed_up}
        if expected != actual:
            raise MigrationSafetyError("backup file inventory mismatch")
        metadata = {
            "format_version": 3,
            # The explicit source roots prove an existing-but-empty code
            # volume was inventoried, not silently omitted. File-only
            # manifests cannot represent such valid legacy installations.
            "source_scopes": sorted(roots),
            "created_at_utc_epoch": int(time.time()),
            "source_counts": counts,
            "source_directories": source_dirs,
            "backup_directories": backup_dirs,
            "source_user_xattrs": source_xattrs,
            "backup_user_xattrs": backup_xattrs,
            "backup_counts": backup_counts,
            "source_manifest": source,
            "backup_manifest": backed_up,
            "sqlite_note": "SQLite online backup snapshots are logical copies; hashes can differ from raw source DB and WAL sidecars are not copied",
            "operator_confirmed_writers_stopped": True,
        }
        manifest = dest / "postmaster-v9-backup-manifest.json"
        with manifest.open("x", encoding="utf-8") as handle:
            json.dump(metadata, handle, sort_keys=True, indent=2)
            handle.write("\n")
        os.chmod(manifest, 0o600)
        return {"ok": True, "backup_files": backup_counts["files"],
                "backup_databases": backup_counts["sqlite_databases"],
                "backup_bytes": backup_counts["bytes"],
                "manifest_saved": True,
                "note": "Backup contains sensitive credentials and data. Protect its directory."}
    except Exception:
        # Never silently remove a potentially useful partial backup.
        raise MigrationSafetyError("backup aborted; target is PARTIAL and must not be used for migration") from None


def verify_backup(destination: Path) -> dict:
    """Verify an offline snapshot without exposing filenames or source records."""
    root = destination.resolve(strict=True)
    metadata_path = root / "postmaster-v9-backup-manifest.json"
    if metadata_path.is_symlink() or not metadata_path.is_file():
        raise MigrationSafetyError("missing or unsafe backup manifest")
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    if metadata.get("format_version") != 3:
        # Earlier snapshots cannot prove SQLite WAL-aware before/after
        # logical content parity and full directory preservation.
        raise MigrationSafetyError("complete version-3 backup required")
    manifest = metadata.get("backup_manifest")
    if not isinstance(manifest, list):
        raise MigrationSafetyError("invalid backup manifest")
    if metadata.get("source_scopes") != ["code", "data"]:
        raise MigrationSafetyError("complete v9 data/code volume scopes not recorded")
    scopes = set(metadata["source_scopes"])
    if any(
        not isinstance(item, dict) or item.get("scope") not in scopes
        for item in manifest
    ):
        raise MigrationSafetyError("unexpected backup file scope")
    # Inventory performs independent hashes + SQLite consistency checks.
    current, counts = inventory({scope: root / scope for scope in scopes})
    dirs = _directory_inventory({scope: root / scope for scope in scopes})
    attributes = _xattr_inventory({scope: root / scope for scope in scopes})
    source_attrs=metadata.get("source_user_xattrs")
    copied_attrs=metadata.get("backup_user_xattrs")
    if (not isinstance(source_attrs,list) or not isinstance(copied_attrs,list)
        or attributes!=source_attrs or attributes!=copied_attrs):
        raise MigrationSafetyError("backup extended user metadata absent or changed")
    original_dirs = metadata.get("source_directories")
    if (
        not isinstance(original_dirs, list)
        or dirs != metadata.get("backup_directories")
        or dirs != original_dirs
    ):
        raise MigrationSafetyError("backup empty directories or permissions were modified")
    original = {(r["scope"], r["path"]): r for r in manifest}
    observed = {(r["scope"], r["path"]): r for r in current}
    if len(original) != len(manifest) or original != observed:
        raise MigrationSafetyError("backup verification failed")
    if metadata.get("backup_counts") != counts:
        raise MigrationSafetyError("backup count mismatch")
    # Compare byte-for-byte non-DB source files. SQLite snapshots can have
    # different file digests due to WAL/format internals, but are valid
    # separately through quick_check plus retained table counts.
    source = {
        (r["scope"], r["path"]): r
        for r in metadata.get("source_manifest", [])
        if r.get("kind") != "sqlite_sidecar"
    }
    if source.keys() != original.keys():
        raise MigrationSafetyError("original source files missing")
    for key, entry in original.items():
        prev = source[key]
        if entry.get("mode") != prev.get("mode"):
            raise MigrationSafetyError("original POSIX file permission bits lost")
        if entry["kind"] != "sqlite" and entry["sha256"] != prev["sha256"]:
            raise MigrationSafetyError("non-DB backup mismatch")
        if entry["kind"] == "sqlite":
            if (entry["table_count"] != prev["table_count"]
                or not entry.get("logical_sha256")
                or entry["logical_sha256"] != prev.get("logical_sha256")):
                raise MigrationSafetyError(
                    "SQLite logical rows/schema changed during offline snapshot"
                )
    return {"ok": True, "verified_files": counts["files"],
            "verified_databases": counts["sqlite_databases"],
            "verified_bytes": counts["bytes"],
            "warning": "File and SQLite snapshot validation does not replace full application-level restore testing"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-root", type=Path, default=Path("/data"))
    parser.add_argument("--code-root", type=Path, default=Path("/opt/postmaster"))
    parser.add_argument("--inventory", action="store_true", help="read-only summary (no paths, keys or contents printed)")
    parser.add_argument("--verify-backup", type=Path, help="verify a previously created offline backup")
    parser.add_argument("--offline-backup", type=Path, help="new target outside all source volumes")
    parser.add_argument("--stopped-confirmed", action="store_true", help="operator certifies all Postmaster writers are stopped")
    args = parser.parse_args(argv)
    roots = {"data": args.data_root, "code": args.code_root}
    if sum(bool(x) for x in (args.inventory, args.offline_backup, args.verify_backup)) != 1:
        parser.error("select exactly one of --inventory, --offline-backup, or --verify-backup")
    try:
        if args.inventory:
            _, counts = inventory(roots)
            result = {"ok": True, "inventory_counts": counts,
                      "warning": "Source path identities, keys and file contents omitted from output"}
        elif args.verify_backup:
            result = verify_backup(args.verify_backup)
        else:
            result = create_offline_backup(
                roots, args.offline_backup, stopped_confirmed=args.stopped_confirmed
            )
        print(json.dumps(result, sort_keys=True))
        return 0
    except (MigrationSafetyError, OSError, sqlite3.Error, ValueError, KeyError, TypeError) as exc:
        # No raw file paths or values in CLI errors.
        print(json.dumps({"ok": False, "error_type": type(exc).__name__,
                          "message": "Inventory/backup refused; check operator prerequisites and logs safely"}))
        return 2


if __name__ == "__main__":
    sys.exit(main())
