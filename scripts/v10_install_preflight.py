#!/usr/bin/env python3
"""Single fail-closed read-only v10 installation readiness audit.

Both origins (fresh and prior-version migration) use a shared entrypoint so
the future deployment controller cannot accidentally skip one of the source,
OS UID, data, environment or no-downgrade checks. This is candidate TEST
admission only; there is NO live cutover approval or Docker/Portainer action.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from v10_cutover_audit import (
    V10DataAuditDenied, audit_upgrade, audit_fresh,
)
from v10_external_config_audit import (
    V10ExternalConfigDenied, audit_fresh_environment,
    compare_legacy_environment, read_private_env_values,
)
from v10_state_transition import V10StageDenied
from v10_state_path_audit import audit_upgrade_state_paths, audit_fresh_state_paths
from v10_configured_storage_audit import audit_configured_application_stores
from v10_v9_restore_rehearsal import verify_v9_restore_rehearsal
from v10_scheduled_mail_cutover_audit import audit_legacy_scheduled_mail_handoff
from v10_strict_four_store_preflight import audit_strict_four_store_v10_backup
from v10_strict_five_store_preflight import audit_strict_five_store_v10_backup
from v10_strict_eight_store_preflight import audit_strict_eight_store_v10_backup
from v10_strict_nine_service_preflight import audit_strict_nine_service_v10_backup
from v10_original_db_secret_inventory_gate import audit_strict_original_db_secret_inventory_v10


def preflight_fresh(
    *, staged: Path, candidate_environment: Path,
    runtime_uid: int,
) -> dict:
    """Only explicit fresh-mode stages accepted; no phantom old data."""
    data = audit_fresh(staged, runtime_uid=runtime_uid)
    candidate_values=read_private_env_values(candidate_environment)
    configuration = audit_fresh_environment(candidate_values)
    state_paths = audit_fresh_state_paths(candidate_values)
    if data["install_mode"] != "fresh" or configuration["mode"] != "fresh":
        raise V10StageDenied("fresh installation origin mismatch")
    return {
        "ok":True,"installation_origin":"fresh",
        "stage_integrity":True,
        "runtime_owner_access":data["nonroot_runtime_posix_owner_access_verified"],
        "external_configuration_format_validated":configuration["ok"],
        "persistent_path_policy_verified":state_paths["ok"],
        "candidate_test_only":True,
        "must_run_real_v10_runtime_test":True,
        "live_cutover_authorized":False,
    }


def preflight_upgrade(
    *, staged: Path, original_backup: Path,
    pinned_manifest_sha256: str, old_environment: Path,
    candidate_environment: Path, runtime_uid: int,
    rollback_rehearsal: Path | None = None,
    strict_four_store: bool = False,
    strict_five_store: bool = False,
    strict_eight_store: bool = False,
    strict_nine_service: bool = False,
    strict_original_db_secret_inventory: bool = False,
) -> dict:
    """One read-only acceptance gate for volume state AND external settings."""
    if (type(strict_four_store) is not bool
        or type(strict_five_store) is not bool
        or type(strict_eight_store) is not bool
        or type(strict_nine_service) is not bool
        or type(strict_original_db_secret_inventory) is not bool):
        raise V10DataAuditDenied("strict source-parity options must be explicit bools")
    data = audit_upgrade(
        original_backup,staged,
        expected_manifest_sha256=pinned_manifest_sha256,
        runtime_uid=runtime_uid,
    )
    old_values=read_private_env_values(old_environment)
    candidate_values=read_private_env_values(candidate_environment)
    settings = compare_legacy_environment(old_values,candidate_values)
    state_paths = audit_upgrade_state_paths(
        old_values,candidate_values,original_backup,staged,
    )
    application_stores = audit_configured_application_stores(
        old_values,candidate_values,staged/"data",
    )
    mail_handoff = audit_legacy_scheduled_mail_handoff(
        old_values,candidate_values,staged/"data",
    )
    rollback = (
        verify_v9_restore_rehearsal(
            original_backup,rollback_rehearsal,
            expected_manifest_sha256=pinned_manifest_sha256,
        )
        if rollback_rehearsal is not None else None
    )
    if (
        data["install_mode"]!="upgrade" or settings["mode"]!="upgrade"
        or not data["sqlite_full_content_matches"]
        or not data["nonroot_runtime_posix_owner_access_verified"]
        or not settings["original_stack_config_values_match"]
        # A previous-version schema may be fully backed up, but is NOT
        # yet compatible with the new task registry. A green combined
        # check must never silently discard the migration adapter step.
        or mail_handoff["legacy_scheduler_schema_needs_adapter"]
        # An absent declared v9 file/model/database/key path may be an
        # optional setting, but its intentional absence is not PROVEN.
        # Require explicit operator reconciliation before acceptance.
        or state_paths["absent_paths"]>0
        # Due autonomous mail is preserved, but whether it was transmitted
        # before the shutdown is an operator-level SMTP fact, not a byte
        # level invariant; never allow unattended cutover.
        or mail_handoff["past_due_scheduled_mail_count"]>0
    ):
        raise V10DataAuditDenied("v10 upgrade required evidence incomplete")
    # This stricter opt-in only accepts complete v9.8-era source schemas.
    # Older source versions must implement dedicated original-data adapters,
    # never silently pass with an empty replacement store. No deployment.
    strict_report = (
        audit_strict_original_db_secret_inventory_v10(
            backup=original_backup,stage=staged,
            expected_manifest_sha256=pinned_manifest_sha256,
            old_environment=old_values,
            candidate_environment=candidate_values,
        )
        if strict_original_db_secret_inventory
        else (
        audit_strict_nine_service_v10_backup(
            backup=original_backup,stage=staged,
            expected_manifest_sha256=pinned_manifest_sha256,
            old_environment=old_values,
            candidate_environment=candidate_values,
        )
        if strict_nine_service
        else (
            audit_strict_eight_store_v10_backup(
                backup=original_backup,stage=staged,
                expected_manifest_sha256=pinned_manifest_sha256,
                old_environment=old_values,
                candidate_environment=candidate_values,
            )
            if strict_eight_store
            else (
                audit_strict_five_store_v10_backup(
                    backup=original_backup,stage=staged,
                    expected_manifest_sha256=pinned_manifest_sha256,
                    old_environment=old_values,
                    candidate_environment=candidate_values,
                )
                if strict_five_store
                else (
                    audit_strict_four_store_v10_backup(
                        backup=original_backup,stage=staged,
                        expected_manifest_sha256=pinned_manifest_sha256,
                        old_environment=old_values,
                        candidate_environment=candidate_values,
                    )
                    if strict_four_store else None
                )
            )
        )
        )
    )
    return {
        "ok":True,"installation_origin":"prior-version-upgrade",
        "staged_data_and_legacy_code_verified":True,
        "strict_four_store_source_pinned":bool(strict_report),
        "strict_five_store_source_pinned":bool(
            strict_report and strict_report.get("strict_five_store_source_pinned")
        ),
        "strict_eight_store_source_pinned":bool(
            strict_report and strict_report.get("strict_eight_store_source_pinned")
        ),
        "strict_nine_service_source_pinned":bool(
            strict_report and strict_report.get("strict_nine_service_source_pinned")
        ),
        # Directly require original scheduled-job / SMTP attempt /
        # recipient suppression reconciliation whenever the fully pinned
        # original ReliabilityStore service is opted into the strict upgrade.
        "strict_original_smtp_replay_fence_source_pinned":bool(
            strict_report
            and strict_report.get("strict_original_smtp_replay_fence_source_pinned")
        ),
        "original_pending_smtp_replay_safe_jobs":(
            strict_report["original_pending_smtp_replay_safe_jobs"]
            if strict_nine_service or strict_original_db_secret_inventory else 0
        ),
        "original_pending_smtp_replay_safe_recipient_bindings":(
            strict_report["original_pending_smtp_replay_safe_recipient_bindings"]
            if strict_nine_service or strict_original_db_secret_inventory else 0
        ),
        "requires_strict_smtp_replay_reconciliation_or_legacy_adapter":
            not bool(strict_nine_service or strict_original_db_secret_inventory),
        "strict_original_db_secret_inventory_source_pinned":bool(
            strict_report
            and strict_report.get("strict_original_db_secret_inventory_source_pinned")
        ),
        "original_sqlite_databases_classified":(
            strict_report["original_sqlite_databases_classified"]
            if strict_original_db_secret_inventory else 0
        ),
        "original_secret_containers_classified":(
            strict_report["original_secret_containers_classified"]
            if strict_original_db_secret_inventory else 0
        ),
        "original_persistent_files_inventory_checked":(
            strict_report["original_persistent_files_inventory_checked"]
            if strict_original_db_secret_inventory else 0
        ),
        "requires_strict_original_db_secret_inventory_or_plugin_adapter":
            not bool(strict_original_db_secret_inventory),
        "strict_nine_service_active_suppressions":(
            strict_report["original_active_suppressed_recipients"]
            if strict_nine_service or strict_original_db_secret_inventory else 0
        ),
        "strict_nine_service_suppression_history_events":(
            strict_report["original_unsubscribe_and_suppression_history_events"]
            if strict_nine_service or strict_original_db_secret_inventory else 0
        ),
        "strict_nine_service_already_sent_smtp_attempts":(
            strict_report["original_already_sent_smtp_attempts"]
            if strict_nine_service or strict_original_db_secret_inventory else 0
        ),
        "strict_nine_service_original_reliability_sha256":(
            strict_report["original_reliability_semantic_sha256"]
            if strict_nine_service or strict_original_db_secret_inventory else None
        ),
        "requires_strict_nine_service_or_versioned_legacy_adapter":
            not bool(strict_nine_service or strict_original_db_secret_inventory),
        "strict_eight_store_mailbox_messages":(
            strict_report["mailbox_original_messages"]
            if strict_eight_store or strict_nine_service or strict_original_db_secret_inventory else 0
        ),
        "strict_eight_store_saved_contacts":(
            strict_report["contacts_original_saved"]
            if strict_eight_store or strict_nine_service or strict_original_db_secret_inventory else 0
        ),
        "strict_eight_store_ignored_contacts":(
            strict_report["contacts_original_ignored"]
            if strict_eight_store or strict_nine_service or strict_original_db_secret_inventory else 0
        ),
        "strict_eight_store_consumed_tracking_approvals":(
            strict_report["tracking_original_consumed_approvals"]
            if strict_eight_store or strict_nine_service or strict_original_db_secret_inventory else 0
        ),
        "strict_eight_store_unsubscribe_key_preserved":
            bool(strict_eight_store or strict_nine_service or strict_original_db_secret_inventory),
        "requires_strict_eight_store_or_versioned_legacy_adapter":
            not bool(strict_eight_store or strict_nine_service or strict_original_db_secret_inventory),
        "strict_five_store_knowledge_items_verified":(
            strict_report["knowledge_original_items"]
            if strict_five_store or strict_eight_store or strict_nine_service or strict_original_db_secret_inventory else 0
        ),
        "strict_five_store_knowledge_scope_links_verified":(
            strict_report["knowledge_original_scoped_links"]
            if strict_five_store or strict_eight_store or strict_nine_service or strict_original_db_secret_inventory else 0
        ),
        "strict_five_store_embedded_chunks_verified":(
            strict_report["knowledge_original_embedded_chunks"]
            if strict_five_store or strict_eight_store or strict_nine_service or strict_original_db_secret_inventory else 0
        ),
        "requires_strict_five_store_or_versioned_legacy_adapter":
            not bool(strict_five_store or strict_eight_store or strict_nine_service or strict_original_db_secret_inventory),
        "strict_four_store_account_rows_verified":(
            strict_report["original_mail_accounts"] if strict_report else 0
        ),
        "strict_four_store_original_rows_compared":(
            strict_report["original_rows_compared"] if strict_report else 0
        ),
        "requires_strict_four_store_or_versioned_legacy_adapter":
            not bool(strict_report),
        "sqlite_original_content_verified":data["sqlite_full_content_matches"],
        "sqlite_databases":data["sqlite_databases"],
        "decrypted_account_tokens":data["encrypted_account_tokens_verified"],
        "referenced_stored_files_verified":data["stored_files_verified"],
        "runtime_owner_access":data["nonroot_runtime_posix_owner_access_verified"],
        "external_application_environment_values_preserved":settings[
            "original_stack_config_values_match"
        ],
        "configured_persistent_paths_verified":state_paths["paths_verified"],
        "configured_legacy_state_paths_absent":state_paths["absent_paths"],
        "configured_account_password_tokens_verified":application_stores[
            "configured_account_password_tokens_verified"
        ],
        "configured_stored_file_references_verified":application_stores[
            "configured_stored_file_references_verified"
        ],
        "configured_analytics_key_verified":application_stores[
            "configured_analytics_key_verified"
        ],
        "preserved_pending_scheduled_mail_count":mail_handoff[
            "pending_scheduled_mail_count"
        ],
        "past_due_mail_jobs_require_operator_review":mail_handoff[
            "past_due_scheduled_mail_count"
        ],
        "legacy_scheduler_schema_needs_adapter":mail_handoff[
            "legacy_scheduler_schema_needs_adapter"
        ],
        "requires_external_secret_mount_audit":True,
        "requires_real_v10_runtime_test":True,
        "requires_scheduler_send_idempotency_test":True,
        # A cross-ledger source+stage audit is only the first step. Even
        # after it passes, NO provider or rollback worker may send until a
        # source-bound v10 durable pretransport journal has been attached
        # and a genuine owner-authenticated in-doubt reconciliation is proven.
        "requires_durable_original_smtp_journal_before_mail_egress":True,
        "requires_original_smtp_operator_reconciliation_on_v9_rollback":True,
        # A passing offline source preflight MUST NOT start the prior v9
        # autonomous mail thread after restoring a pre-v10 scheduler DB:
        # it may still call "scheduled" an SMTP send already accepted or
        # left in_doubt by the v10 durable handoff journal.
        "v9_autonomous_scheduler_restart_authorized":False,
        "requires_source_bound_durable_mail_rollback_quarantine":True,
        "durable_smtp_journal_bound_to_real_migrated_runtime":False,
        "requires_portainer_cutover_and_rollback_proof":True,
        "offline_v9_rollback_rehearsal_verified":bool(
            rollback and rollback["offline_recovery_files_verified"]
        ),
        "candidate_test_only":True,
        # No CLI flag can change this. Activation belongs to a separately
        # reviewed image/controller and explicit original owner approval.
        "live_cutover_authorized":False,
    }


def main(argv: list[str] | None = None) -> int:
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--fresh",action="store_true")
    mode.add_argument("--upgrade",action="store_true")
    parser.add_argument("--staged",required=True,type=Path)
    parser.add_argument("--candidate-env",required=True,type=Path)
    parser.add_argument("--runtime-uid",required=True,type=int)
    parser.add_argument("--original-backup",type=Path)
    parser.add_argument("--backup-manifest-sha256")
    parser.add_argument("--old-private-env",type=Path)
    parser.add_argument(
        "--strict-four-store",action="store_true",
        help="opt-in original four-store and two-key parity pinned by v3 backup manifest",
    )
    parser.add_argument(
        "--strict-five-store",action="store_true",
        help="opt-in all prior four stores plus original knowledge/scope/FTS/embedding full backup manifest parity",
    )
    parser.add_argument(
        "--strict-eight-store",action="store_true",
        help="opt-in all prior five plus original mailbox cache, contacts, tracking approval and unsubscribe key preservation",
    )
    parser.add_argument(
        "--strict-nine-service",action="store_true",
        help="opt-in all eight stores plus original shared-analytics ReliabilityStore suppression/SMTP ledger semantics",
    )
    parser.add_argument(
        "--strict-original-db-secret-inventory",action="store_true",
        help="opt-in all original nine services plus complete two-volume database/recognizable-secret file inventory sentinel; unknown plugins demand adapter",
    )
    parser.add_argument(
        "--offline-rollback-rehearsal",type=Path,
        help="optional already-prepared isolated rollback clone (read-only verify)",
    )
    args=parser.parse_args(argv)
    try:
        if args.fresh:
            if (
                args.original_backup is not None
                or args.backup_manifest_sha256 is not None
                or args.old_private_env is not None
                or args.offline_rollback_rehearsal is not None
                or args.strict_four_store
                or args.strict_five_store
                or args.strict_eight_store
                or args.strict_nine_service
                or args.strict_original_db_secret_inventory
            ):
                raise V10StageDenied("fresh setup cannot silently load v9 state")
            report=preflight_fresh(
                staged=args.staged,candidate_environment=args.candidate_env,
                runtime_uid=args.runtime_uid,
            )
        else:
            if (
                args.original_backup is None
                or args.backup_manifest_sha256 is None
                or args.old_private_env is None
            ):
                raise V10StageDenied("complete old state and private stack config required")
            report=preflight_upgrade(
                staged=args.staged,original_backup=args.original_backup,
                pinned_manifest_sha256=args.backup_manifest_sha256,
                old_environment=args.old_private_env,
                candidate_environment=args.candidate_env,
                runtime_uid=args.runtime_uid,
                rollback_rehearsal=args.offline_rollback_rehearsal,
                strict_four_store=args.strict_four_store,
                strict_five_store=args.strict_five_store,
                strict_eight_store=args.strict_eight_store,
                strict_nine_service=args.strict_nine_service,
                strict_original_db_secret_inventory=args.strict_original_db_secret_inventory,
            )
        print(json.dumps(report,sort_keys=True))
        return 0
    except (V10StageDenied,V10ExternalConfigDenied,OSError,ValueError,TypeError) as exc:
        # Never disclose paths, account IDs, SQL rows, emails or credentials.
        print(json.dumps({
            "ok":False,"error_type":type(exc).__name__,
            "message":"v10 origin or data-preservation preflight denied",
            "live_cutover_authorized":False,
        },sort_keys=True))
        return 2


if __name__=="__main__":
    sys.exit(main())
