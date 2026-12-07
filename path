"""v10 Core-only startup origin gate for fresh and migrated installs.

This is the first opt-in integration of the real v7/v8/v9 migration
preflight with the independently developed v10 Core + signed Runner lineage.
It validates frozen state from the actual source tree, in a separate
fail-closed subprocess, prior to any broker/plugin lifecycle construction.

This is NOT a production boot authority. The trust boundary is intentionally
one-way: a successful candidate preflight authorizes only further offline
tests; it does not switch releases, start any worker, accept community ZIPs,
create grants, or enable arbitrary signed WASM. Such activation requires
actual deployed OCI/Portainer and kernel proof in issue #136.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
from typing import Final

_SHA: Final = re.compile(r"[0-9a-f]{64}\Z")
_MAX_REPORT: Final = 32768


class CoreV10OriginDenied(PermissionError):
    """The original or new installation cannot be admitted for even staging."""


@dataclass(frozen=True)
class CoreV10CandidateEvidence:
    """Non-transferable, redacted, candidate-only in-memory assessment.

    This is not a bearer token, install authority or proof of a live
    snapshot after arbitrary future filesystem writes.
    """
    installation_origin: str
    staged_root: Path
    runtime_uid: int
    original_manifest_sha256: str | None
    original_v9_restore_verified: bool
    preserved_email_jobs: int
    confirmed_no_live_activation: bool = True
    arbitrary_plugin_execution_authorized: bool = False

    def summary(self) -> dict:
        return {
            "ok": True,
            "installation_origin": self.installation_origin,
            "stage_only": True,
            "external_deployment_authorized": False,
            "original_v9_restore_verified": self.original_v9_restore_verified,
            "preserved_email_jobs": self.preserved_email_jobs,
            "arbitrary_plugin_execution_authorized": False,
            "needs_actual_v10_oci_and_kernel_acceptance": True,
        }


class CoreV10OriginGate:
    """Trusted Core-only verification, without ever booting v9 constructors.

    The source is from the same **packaged application tree** as this
    module. Do not select a validator script from a plugin-controlled
    directory. Subprocess avoids Python import-path manipulation from
    the old v9 environment and isolates the migration CLI's imports.
    """

    def __init__(self, *, source_root: Path | None = None,
                 timeout_seconds: int = 120) -> None:
        if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 3600:
            raise TypeError("bounded Core candidate verification timeout required")
        root = (source_root or Path(__file__).resolve().parents[2])
        if not isinstance(root, Path) or root.is_symlink() or not root.is_dir():
            raise CoreV10OriginDenied("trusted v10 application source unavailable")
        root = root.resolve(strict=True)
        script = root / "scripts" / "v10_install_preflight.py"
        if script.is_symlink() or not script.is_file():
            raise CoreV10OriginDenied("signed application migration validator missing")
        self._validator = script
        self._timeout = timeout_seconds
        # The result cannot be forged by constructing an equivalent
        # dataclass. Only THIS Core-owned gate instance admits its latest
        # successfully validated snapshot. Failed re-admission invalidates
        # the previous evidence, including for any read-only service.
        self._lock = threading.RLock()
        self._last: CoreV10CandidateEvidence | None = None

    @staticmethod
    def _checked_file(path: Path) -> Path:
        if not isinstance(path, Path) or not path.is_absolute():
            raise CoreV10OriginDenied("absolute original private configuration required")
        if path.is_symlink() or not path.is_file():
            raise CoreV10OriginDenied("untrusted private configuration file")
        return path.resolve(strict=True)

    @staticmethod
    def _checked_stage(path: Path) -> Path:
        if not isinstance(path, Path) or not path.is_absolute():
            raise CoreV10OriginDenied("absolute new v10 stage required")
        # No symlink in any path component (including parent directories).
        node = path
        while True:
            if node.is_symlink():
                raise CoreV10OriginDenied("Core stage path has a symbolic link")
            if node == node.parent:
                break
            node = node.parent
        if not path.is_dir() or not (path / "data").is_dir():
            raise CoreV10OriginDenied("unverified new v10 data root")
        return path.resolve(strict=True)

    def _assess(self, args: list[str], *, origin: str,
                staged: Path, runtime_uid: int,
                pinned_sha: str | None) -> CoreV10CandidateEvidence:
        if type(runtime_uid) is not int or runtime_uid <= 0:
            raise CoreV10OriginDenied("a real nonroot v10 runtime UID is required")
        try:
            # Never inherit old v9 Portainer secrets, PYTHONPATH, model
            # credentials, proxy tokens, plugin path or a user home.
            proc = subprocess.run(
                [
                    sys.executable, "-I", "-c",
                    # Python isolated mode deliberately drops scriptdir
                    # from sys.path. Restore ONLY this trusted, installed
                    # v10 scripts directory, not cwd/PYTHONPATH/plugin code.
                    "import sys;"
                    "sys.path.insert(0,sys.argv[1]);"
                    "from v10_install_preflight import main;"
                    "raise SystemExit(main(sys.argv[2:]))",
                    str(self._validator.parent), *args,
                ],
                cwd=str(self._validator.parent.parent),
                env={
                    "PATH": os.defpath,
                    "PYTHONNOUSERSITE": "1",
                    "PYTHONDONTWRITEBYTECODE": "1",
                    "LC_ALL": "C.UTF-8",
                },
                text=True, encoding="utf-8", errors="replace",
                capture_output=True, timeout=self._timeout, check=False,
            )
            if (
                proc.returncode != 0
                or len(proc.stdout) > _MAX_REPORT
                or len(proc.stderr) > _MAX_REPORT
            ):
                raise CoreV10OriginDenied("separate v10 migration audit denied")
            report = json.loads(proc.stdout)
        except (OSError, ValueError, UnicodeError, subprocess.TimeoutExpired) as exc:
            raise CoreV10OriginDenied("v10 migration auditor unavailable") from exc
        if not isinstance(report, dict) or set(report) - {
            "ok", "installation_origin", "stage_integrity",
            "runtime_owner_access", "external_configuration_format_validated",
            "persistent_path_policy_verified", "candidate_test_only",
            "must_run_real_v10_runtime_test", "live_cutover_authorized",
            "staged_data_and_legacy_code_verified", "sqlite_original_content_verified",
            "sqlite_databases", "decrypted_account_tokens",
            "referenced_stored_files_verified",
            "external_application_environment_values_preserved",
            "configured_persistent_paths_verified",
            "configured_legacy_state_paths_absent",
            "configured_account_password_tokens_verified",
            "configured_stored_file_references_verified",
            "configured_analytics_key_verified",
            "preserved_pending_scheduled_mail_count",
            "past_due_mail_jobs_require_operator_review",
            "legacy_scheduler_schema_needs_adapter",
            "requires_external_secret_mount_audit",
            "requires_real_v10_runtime_test",
            "requires_scheduler_send_idempotency_test",
            "requires_portainer_cutover_and_rollback_proof",
            "offline_v9_rollback_rehearsal_verified",
        }:
            raise CoreV10OriginDenied("unexpected migration auditor output")
        if (
            report.get("ok") is not True
            or report.get("installation_origin") != origin
            or report.get("candidate_test_only") is not True
            or report.get("live_cutover_authorized") is not False
            or report.get("runtime_owner_access") is not True
        ):
            raise CoreV10OriginDenied("v10 origin/owner admission not verified")
        if origin == "prior-version-upgrade":
            if (
                report.get("offline_v9_rollback_rehearsal_verified") is not True
                or report.get("staged_data_and_legacy_code_verified") is not True
                or report.get("sqlite_original_content_verified") is not True
                or report.get("external_application_environment_values_preserved") is not True
                # The original path auditor returns a COUNT of explicit
                # owner-configured paths, not a boolean. Requiring "is True"
                # incorrectly rejects real upgraded stores with >1 path.
                or type(report.get("configured_persistent_paths_verified")) is not int
                or report["configured_persistent_paths_verified"] < 0
                or type(report.get("configured_legacy_state_paths_absent")) is not int
                or report["configured_legacy_state_paths_absent"] != 0
                or report.get("legacy_scheduler_schema_needs_adapter") is not False
                or report.get("past_due_mail_jobs_require_operator_review") != 0
                or report.get("requires_real_v10_runtime_test") is not True
            ):
                raise CoreV10OriginDenied("incomplete original data or rollback evidence")
            jobs = report.get("preserved_pending_scheduled_mail_count")
            if type(jobs) is not int or jobs < 0:
                raise CoreV10OriginDenied("invalid retained scheduled mail job count")
        else:
            if (
                report.get("stage_integrity") is not True
                or report.get("external_configuration_format_validated") is not True
                or report.get("persistent_path_policy_verified") is not True
                or report.get("must_run_real_v10_runtime_test") is not True
            ):
                raise CoreV10OriginDenied("new-install origin not independently verified")
            jobs = 0
        receipt = CoreV10CandidateEvidence(
            installation_origin=origin, staged_root=staged,
            runtime_uid=runtime_uid, original_manifest_sha256=pinned_sha,
            original_v9_restore_verified=(origin == "prior-version-upgrade"),
            preserved_email_jobs=jobs,
        )
        with self._lock:
            self._last = receipt
        return receipt

    def assess_fresh_by_host(
        self, *, staged: Path, candidate_environment: Path,
        runtime_uid: int,
    ) -> CoreV10CandidateEvidence:
        with self._lock:
            self._last = None
            root = self._checked_stage(staged)
            env = self._checked_file(candidate_environment)
            return self._assess([
                "--fresh", "--staged", str(root),
                "--candidate-env", str(env),
                "--runtime-uid", str(runtime_uid),
            ], origin="fresh", staged=root, runtime_uid=runtime_uid,
                pinned_sha=None)

    def assess_upgrade_by_host(
        self, *, staged: Path, original_backup: Path,
        pinned_manifest_sha256: str, original_environment: Path,
        candidate_environment: Path, rollback_rehearsal: Path,
        runtime_uid: int,
    ) -> CoreV10CandidateEvidence:
        with self._lock:
            self._last = None
            if (type(pinned_manifest_sha256) is not str
                    or not _SHA.fullmatch(pinned_manifest_sha256)):
                raise CoreV10OriginDenied("original snapshot pin missing or malformed")
            root=self._checked_stage(staged)
            old=self._checked_file(original_environment)
            new=self._checked_file(candidate_environment)
            backup=self._checked_stage(original_backup)
            # A full independently prepared original v9 rollback is mandatory.
            rollback=self._checked_stage(rollback_rehearsal)
            if len({root,backup,rollback})!=3:
                raise CoreV10OriginDenied("original snapshot, v10 and rollback must differ")
            return self._assess([
                "--upgrade", "--staged", str(root),
                "--original-backup", str(backup),
                "--backup-manifest-sha256", pinned_manifest_sha256,
                "--old-private-env", str(old),
                "--candidate-env", str(new),
                "--offline-rollback-rehearsal", str(rollback),
                "--runtime-uid", str(runtime_uid),
            ], origin="prior-version-upgrade", staged=root,
                runtime_uid=runtime_uid, pinned_sha=pinned_manifest_sha256)

    def assert_current_candidate_by_host(
        self,evidence: CoreV10CandidateEvidence,
    )->None:
        """Gate-owned identity check. Never a plugin-facing bearer token."""
        with self._lock:
            if (
                not isinstance(evidence,CoreV10CandidateEvidence)
                or evidence is not self._last
                or evidence.confirmed_no_live_activation is not True
                or evidence.arbitrary_plugin_execution_authorized is not False
            ):
                raise CoreV10OriginDenied(
                    "candidate not admitted by the current trusted v10 Core gate"
                )

    @staticmethod
    def assert_arbitrary_plugin_execution_allowed(
        evidence: CoreV10CandidateEvidence,
    ) -> None:
        # Even a successful v10 candidate migration cannot prove Linux
        # Landlock/seccomp/cgroup isolation on the deployed Portainer host.
        # The real host must supply a separate attested strict Runner gate
        # and a signed install policy; this method deliberately has NO
        # implicit success route.
        raise CoreV10OriginDenied(
            "untrusted plugin execution requires independent real kernel proof"
        )


__all__ = [
    "CoreV10OriginGate", "CoreV10OriginDenied", "CoreV10CandidateEvidence",
]
