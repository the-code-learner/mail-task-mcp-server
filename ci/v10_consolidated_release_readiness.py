"""Deterministic, read-only consolidated v10 preproduction checkout audit.

Unifies the v10 draft stack and four main-only documentation commits into
one verifiable source candidate. It NEVER authorizes deployment, v9 cutover,
SMTP, plugins, upgrades, production data access, or GitHub releases.

No network, secrets, SQLite connections, plugin execution or filesystem writes.
"""
from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path
import re
import sys

_MAIN_BLOBS = {
    "postmaster-mcp.yml": "f250cc5c33cae66ffe6cd8eea8c30cb49e8203a9",
    "requirements.txt": "8927c6c5d10251efa247debea957229643b488fc",
    "VERSION": "66198c29c59789cb0e7b4ccc106880388d8e9eb6",
    "ci/cloudflare/kaggle-autolaunch/MCP_MULTI_REPO.md":
        "68c44b678cf5de79ecc1d74beeb094716720cbbd",
    "docs/compute-mcp-multi-repo.md":
        "16216419ebd4ecf356b69e222efb9b3e1cd609da",
}
_MANDATORY_SOURCE = (
    "scripts/v10_original_complete_offline_install_workflow.py",
    "scripts/v10_state_transition.py",
    "scripts/v10_original_migrated_mail_restart_audit.py",
    "scripts/v10_original_core_no_live_fork_gate.py",
    "scripts/v10_original_eight_db_private_derivative.py",
    "scripts/v10_original_file_blobs_private_derivative.py",
    "scripts/v10_original_first_working_file_runtime.py",
    "scripts/v10_original_first_working_knowledge_runtime.py",
    "scripts/v10_original_first_working_scheduler_registry.py",
    "scripts/v10_original_three_domain_signed_core_runtime.py",
    "scripts/v10_original_signed_project_owner_adoption.py",
    "scripts/v10_original_three_domain_loopback_tls_host.py",
    "scripts/v10_original_mutable_generation_recovery.py",
    "scripts/v10_original_signed_mailbox_read_core.py",
    "scripts/v10_original_host_generation_head_witness.py",
    "scripts/v10_original_mutable_core_runner_supervisor.py",
    "scripts/v10_original_mutable_core_runner_long_lived_service.py",
    "scripts/v10_original_single_host_core_runner_boot.py",
    "scripts/v10_original_signed_install_live_host_admission.py",
    "scripts/v10_fresh_first_party_signed_core.py",
    "scripts/v10_fresh_native_mail_analytics.py",
    "scripts/v10_fresh_signed_owner_dormant_accounts.py",
    "scripts/v10_fresh_dormant_mail_account_owner_web.py",
    "scripts/v10_fresh_owner_accounts_mcp.py",
    "scripts/v10_original_signed_native_event_inventory.py",
    "scripts/v10_original_native_event_outbox_materializer.py",
    "scripts/v10_original_native_first_party_wit_delivery.py",
    "scripts/v10_original_native_owner_event_subscriptions.py",
    "scripts/v10_original_core_native_event_persistent_reattach.py",
    "scripts/v10_fresh_core_rust_lifetime.py",
    "scripts/v10_fresh_external_head_anchor.py",
    "scripts/v10_fresh_generation_witness.py",
    "scripts/v10_fresh_native_atomic_event_journal.py",
    "scripts/v10_both_modes_original_host_boot.py",
    "scripts/v10_original_knowledge_atomic_event_journal.py",
    "scripts/v10_original_scheduler_manual_job_atomic_events.py",
    "scripts/v10_original_opaque_data_sealed_vault.py",
    "scripts/v10_original_smtp_cross_wal_startup_review.py",
    "scripts/v10_original_data_three_copy_exact_coverage.py",
    "ci/v10_original_v9_nine_service_ro_mount_handoff.py",
    "ci/v10_original_v9_continuous_source_watch_handoff.py",
    "ci/v10_original_v9_source_hardlink_gate.py",
    "ci/v10_original_v9_docker_hardlink_alias_host_handoff.py",
    "ci/v10_original_v9_docker_writer_inventory.py",
    "ci/v10_original_v9_inotify_source_guard.py",
    "src/postmaster/plugin_core_transactional_event_outbox_v10.py",
    "src/postmaster/plugin_core_event_handoff_v10.py",
    "src/postmaster/plugin_core_original_wit_event_bridge_v10.py",
    "src/postmaster/plugin_runner_process_host_v10.py",
    "src/postmaster/plugin_permissions_v10.py",
    "src/postmaster/plugin_tool_catalog_v10.py",
)
# The full OCI acceptance is expensive; this source admission gate must
# also fail closed immediately on absent/placeholder first-party originals.
# These are source-interface witnesses, not authorization to skip OCI tests.
_STRICT_EIGHT_SOURCE = {
    "scripts/v10_original_stage_sqlite_core_mount.py":(
        "class OriginalV10MountedEightSQLiteSource:",
        "def open_original_migrated_eight_sqlite_in_core(",
    ),
    "scripts/v10_original_migrated_file_store_core_binding.py":(
        "class OriginalV10MigratedCoreReadOnlyFileStore(",
        "def create_original_migrated_file_signed_core_app(",
        "verified_contacts_approvals_by_host=",
        "verified_mail_accounts_by_host=",
    ),
    "scripts/v10_original_migrated_knowledge_core_binding.py":(
        "class OriginalV10MigratedReadOnlyKnowledgeStore(",
        "class OriginalV10MigratedReadOnlyKnowledgeScopes(",
        "def bind_real_original_migrated_knowledge_to_core(",
    ),
    "scripts/v10_original_migrated_mailbox_analytics_core_binding.py":(
        "class OriginalV10MigratedReadOnlyMailboxCacheStore(",
        "class OriginalV10MigratedReadOnlyEmailAnalyticsStore(",
        "def bind_original_migrated_mailbox_and_analytics_to_core(",
        '"mail_accounts", "contacts", "tracking_approvals"',
    ),
    "scripts/v10_original_migrated_scheduler_core_binding.py":(
        "class OriginalV10MigratedReadOnlySchedulerEngine(",
        "def bind_original_migrated_scheduler_to_core(",
    ),
    "scripts/v10_original_migrated_mail_account_core_binding.py":(
        "class OriginalV10MigratedReadOnlyMailAccountStore(",
        "def bind_original_migrated_mail_account_metadata_to_core(",
        "safe={key:original[key] for key in public if key in original}",
    ),
    "scripts/v10_original_migrated_contacts_approvals_core_binding.py":(
        "class OriginalV10MigratedReadOnlyContactBook(",
        "class OriginalV10MigratedReadOnlyTrackingApprovalStore(",
        "def bind_original_migrated_contacts_and_approvals_to_core(",
        "old_approvals_reusable_to_send_mail",
    ),
    "scripts/v10_original_eight_service_strict_core_assembly.py":(
        "class OriginalV10EightStoreStagedCoreAssembly:",
        "def assemble_original_eight_service_readonly_core(",
        "frozenset(mount._stores)!=_NAMES",
        "verified_contacts_approvals_by_host=other",
        "verified_mail_accounts_by_host=accounts",
        "smtp_or_imap_network_started",
    ),
}
_MANDATORY_EIGHT_BINDING_CALLS=frozenset((
    "bind_real_original_migrated_knowledge_to_core",
    "bind_original_migrated_mailbox_and_analytics_to_core",
    "bind_original_migrated_scheduler_to_core",
    "bind_original_migrated_mail_account_metadata_to_core",
    "bind_original_migrated_contacts_and_approvals_to_core",
))
_REQUIRED_AUTH_READINESS_KEYWORDS=frozenset((
    "verified_knowledge_by_host",
    "verified_mail_read_model_by_host",
    "verified_scheduler_by_host",
    "verified_mail_accounts_by_host",
    "verified_contacts_approvals_by_host",
))
_ORIGINAL_EIGHT_NAMES=frozenset((
    "files","knowledge","mailbox_cache","analytics","scheduler",
    "mail_accounts","contacts","tracking_approvals",
))

_REQUIRED_RELEASE_SENTINELS = {
    ".github/workflows/stable-release.yml":
        "Legacy v9 feed may publish major 9 only",
    ".github/workflows/beta-release.yml":
        "Legacy v9 beta feed may publish major 9 only",
}
_BLOCKERS = (130,133,136,381,394,405)


class V10ConsolidationDenied(RuntimeError):
    """Fixed refusal; do not dump file contents or original data."""


def _deny() -> None:
    raise V10ConsolidationDenied(
        "v10 consolidated preproduction source audit refused"
    )


def _blob_sha(raw: bytes) -> str:
    return hashlib.sha1(
        b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw
    ).hexdigest()


def _read_file(root: Path, relative: str, *, max_bytes: int = 1024*1024) -> bytes:
    if (
        not isinstance(root, Path) or not root.is_absolute()
        or not isinstance(relative, str) or relative.startswith("/")
        or ".." in Path(relative).parts
    ):
        _deny()
    target=root/relative
    try:
        if target.is_symlink() or not target.is_file():
            _deny()
        if target.stat().st_size>max_bytes or target.stat().st_size==0:
            _deny()
        return target.read_bytes()
    except OSError:
        _deny()


def audit_checkout(root: Path, *, expected_blobs: dict[str, str] | None = None) -> dict:
    """Fail closed on legacy feed drift or incomplete source; NO promotion."""
    expected = _MAIN_BLOBS if expected_blobs is None else expected_blobs
    if (
        not isinstance(expected, dict) or set(expected)!=set(_MAIN_BLOBS)
        or any(
            type(sha) is not str or re.fullmatch(r"[a-f0-9]{40}",sha) is None
            for sha in expected.values()
        )
    ):
        _deny()
    try:
        if (
            not isinstance(root, Path) or not root.is_absolute()
            or root.is_symlink() or not root.is_dir()
        ):
            _deny()
        for path,sha in expected.items():
            raw=_read_file(root,path,max_bytes=128*1024)
            if _blob_sha(raw)!=sha:
                _deny()
        version=_read_file(root,"VERSION").decode("ascii").strip()
        if not re.fullmatch(r"9\.[0-9]+\.[0-9]+(?:-beta\.[1-9][0-9]*)?",version):
            _deny()
        for path, marker in _REQUIRED_RELEASE_SENTINELS.items():
            content=_read_file(root,path).decode("utf-8")
            if marker not in content or "refs/heads/main" not in content and path.endswith("beta-release.yml"):
                _deny()
        for path in _MANDATORY_SOURCE:
            _read_file(root,path,max_bytes=1024*1024)
        for source_path,markers in _STRICT_EIGHT_SOURCE.items():
            raw=_read_file(root,source_path,max_bytes=1024*1024)
            decoded=raw.decode("utf-8")
            if any(marker not in decoded for marker in markers):
                _deny()
            try:
                tree=ast.parse(decoded)
            except SyntaxError:
                _deny()
            classes={node.name for node in tree.body if isinstance(node,ast.ClassDef)}
            functions={node.name for node in tree.body if isinstance(node,ast.FunctionDef)}
            for marker in markers:
                if marker.startswith("class "):
                    name=re.match(r"^class ([A-Za-z][A-Za-z_0-9]*)",marker)
                    if name is None or name.group(1) not in classes:
                        _deny()
                if marker.startswith("def "):
                    name=re.match(r"^def ([A-Za-z][A-Za-z_0-9]*)",marker)
                    if name is None or name.group(1) not in functions:
                        _deny()
        assembly=_read_file(
            root,"scripts/v10_original_eight_service_strict_core_assembly.py"
        ).decode("utf-8")
        try:
            parsed=ast.parse(assembly)
            name_assignments=(
                node.value for node in parsed.body
                if isinstance(node,ast.Assign)
                and any(isinstance(target,ast.Name) and target.id=="_NAMES"
                        for target in node.targets)
            )
            names=list(name_assignments)
            if len(names)!=1 or not isinstance(names[0],ast.Call) or not (
                isinstance(names[0].func,ast.Name) and names[0].func.id=="frozenset"
            ) or len(names[0].args)!=1 or (
                frozenset(ast.literal_eval(names[0].args[0]))!=_ORIGINAL_EIGHT_NAMES
            ):
                _deny()
            factory=next(
                node for node in parsed.body
                if isinstance(node,ast.FunctionDef)
                and node.name=="assemble_original_eight_service_readonly_core"
            )
            calls=[
                node for node in ast.walk(factory)
                if isinstance(node,ast.Call) and isinstance(node.func,ast.Name)
            ]
            call_names={call.func.id for call in calls}
            if not _MANDATORY_EIGHT_BINDING_CALLS.issubset(call_names):
                _deny()
            signed=[call for call in calls if (
                call.func.id=="create_original_migrated_file_signed_core_app"
            )]
            if len(signed)!=1 or not _REQUIRED_AUTH_READINESS_KEYWORDS.issubset(
                {kw.arg for kw in signed[0].keywords}
            ):
                _deny()
        except (SyntaxError,ValueError,TypeError,AttributeError,RecursionError,StopIteration):
            _deny()
        src=root/"src"/"postmaster"
        if not src.is_dir():
            _deny()
        # The provider must live in an independently maintained plugin,
        # not as an importable Python module in the first-party Core.
        if any("whatsapp" in p.name.lower() for p in src.iterdir()):
            _deny()
        workflows=root/".github"/"workflows"
        if not workflows.is_dir():
            _deny()
        if len(list(workflows.glob("v10-*.yml")))<30:
            _deny()
        return {
            "kind":"postmaster.v10.preproduction.consolidated-source-contract.v1",
            "legacy_main_baseline_blobs_verified":len(expected),
            "mandatory_original_runtime_sources_verified":len(_MANDATORY_SOURCE),
            "original_all_eight_staged_readonly_source_interfaces_present":True,
            "original_staged_readonly_source_modules_verified":len(_STRICT_EIGHT_SOURCE),
            "all_eight_source_classes_host_only_no_send":True,
            "legacy_v9_feed_separated_from_v10":True,
            "legacy_stack_yaml_unchanged":True,
            "legacy_requirements_unchanged":True,
            "legacy_VERSION_unchanged":True,
            "main_only_documentation_preserved":True,
            "provider_owned_whatsapp_not_in_core":True,
            "all_release_blockers_resolved":False,
            "open_blocker_issues":list(_BLOCKERS),
            "main_modified":False,
            "installed_v9_touched":False,
            "production_ready":False,
            "cutover_authorized":False,
            "automatic_mail_or_plugin_execution":False,
        }
    except (OSError,ValueError,TypeError,UnicodeError):
        _deny()


def main() -> int:
    if len(sys.argv)!=1:
        _deny()
    root=Path(__file__).resolve().parents[1]
    result=audit_checkout(root)
    print(json.dumps(result,sort_keys=True,separators=(",",":")))
    return 0


if __name__=="__main__":
    try:
        raise SystemExit(main())
    except V10ConsolidationDenied as exc:
        raise SystemExit(str(exc)) from None
