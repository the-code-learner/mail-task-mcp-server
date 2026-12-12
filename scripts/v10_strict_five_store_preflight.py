#!/usr/bin/env python3
"""STRICT host-only v9 v3-backup-pinned fifth KnowledgeStore migration gate.

Run only on separately frozen WAL-consistent complete V3 backup and staged
copy. The original source SHA-256 MUST derive from the immutable, externally
pinned V3 manifest. A target may not self-certify its own source origin.

Composes the previous FOUR-store encrypted-mail/Files/Scheduler/Tracking
verifier, then exact fifth legacy KnowledgeStore+KnowledgeScopeStore
schema/rows/FTS5/scopes/embedding vectors. No secrets, SMTP, Portainer,
network or running v9 volumes are opened; not a production cutover permit.
"""
from __future__ import annotations

from pathlib import Path
from typing import Mapping

from postmaster.core_v10_live_knowledge_readiness import (
    CoreV10KnowledgeReadinessDenied,
    prove_frozen_knowledge_migration_v10,
)
from v10_cutover_audit import V10DataAuditDenied
from v10_strict_four_store_preflight import (
    audit_strict_four_store_v10_backup,
    V10StrictFourStoreDenied,
    _pinned_backup_records,
    _require_record,
    _resolve,
)


class V10StrictFiveStoreDenied(V10DataAuditDenied):
    """Missing or altered original memories/skills/FTS/scopes/vector proof."""


def audit_strict_five_store_v10_backup(
    *,backup:Path,stage:Path,expected_manifest_sha256:str,
    old_environment:Mapping[str,bytes],
    candidate_environment:Mapping[str,bytes],
    max_rows:int=75000,max_db_bytes:int=512*1024*1024,
) -> dict[str,object]:
    """Full v3 externally pinned original-to-stage preservation of 5 stores.

    Old v7/v8, code-volume knowledge DBs or missing v9.6+ scope/FTS
    schema REQUIRE a dedicated migration adapter: no fabricated blank
    knowledge state or bypass through a zero-item result is possible.
    """
    if (
        not isinstance(backup,Path) or not backup.is_absolute()
        or not isinstance(stage,Path) or not stage.is_absolute()
        or type(max_rows) is not int or not 1<=max_rows<=500000
        or type(max_db_bytes) is not int or not 1<=max_db_bytes<=2**40
    ):
        raise V10StrictFiveStoreDenied(
            "complete host-pinned original backup and fifth-store budgets required"
        )
    # Previous four-store proof is mandatory, including original encrypted
    # credentials and HMAC keys. No knowledge-only shortcut.
    try:
        existing=audit_strict_four_store_v10_backup(
            backup=backup,stage=stage,
            expected_manifest_sha256=expected_manifest_sha256,
            old_environment=old_environment,
            candidate_environment=candidate_environment,
            max_rows=max_rows,max_db_bytes=max_db_bytes,
        )
    except V10StrictFourStoreDenied as exc:
        raise V10StrictFiveStoreDenied(
            "original encrypted four-store prerequisite missing"
        ) from exc
    if not existing["strict_four_store_source_pinned"] or existing["live_cutover_authorized"]:
        raise V10StrictFiveStoreDenied("previous four-store source proof incomplete")
    # Source SHA comes exclusively from independently pinned original v3
    # source manifest, never sha256(candidate_db).
    try:
        index=_pinned_backup_records(
            backup=backup,manifest_sha256=expected_manifest_sha256,
        )
        original,staged,relative=_resolve(
            key="CONTEXT_DB_PATH",old=old_environment,
            new=candidate_environment,backup=backup,stage=stage,
        )
        expected_sha=_require_record(
            index=index,relative=relative,kind="sqlite",
        )
    except V10StrictFourStoreDenied as exc:
        raise V10StrictFiveStoreDenied(
            "original knowledge source missing or requires a legacy adapter"
        ) from exc
    try:
        knowledge=prove_frozen_knowledge_migration_v10(
            original=original,staged=staged,
            expected_original_database_sha256=expected_sha,
            max_rows=max_rows,max_db_bytes=max_db_bytes,
        )
    except CoreV10KnowledgeReadinessDenied as exc:
        raise V10StrictFiveStoreDenied(
            "source-pinned original memories, skills, embeddings or scopes lost"
        ) from exc
    if knowledge.production_migration_authorized:
        raise V10StrictFiveStoreDenied("knowledge proof cannot authorize real upgrade")
    return {
        **existing,
        "strict_five_store_source_pinned":True,
        "knowledge_original_items":knowledge.original_items,
        "knowledge_original_scoped_links":knowledge.original_scoped_links,
        "knowledge_original_embedded_chunks":knowledge.original_embedded_chunks,
        "knowledge_original_tables_compared":knowledge.compared_original_tables,
        "knowledge_original_rows_compared":knowledge.compared_original_rows,
        "strict_complete_backup_manifest_verified":True,
        "requires_all_other_store_and_secret_mount_compatibility":True,
        "requires_signed_runtime_and_full_v9_rollback":True,
        "live_cutover_authorized":False,
    }


__all__=[
    "V10StrictFiveStoreDenied",
    "audit_strict_five_store_v10_backup",
]
