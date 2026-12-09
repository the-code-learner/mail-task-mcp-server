"""CI-only v10 OCI migration test gate over REAL original v9 constructors.

Runs the repo's original source v9 MailAccountStore/FileStore/Analytics/
Scheduler dataset constructors, immutable manifest, full data+code stage,
decrypted synthetic credentials, scheduled-mail/consent checks, and offline
rollback tests as regular unittest cases INSIDE the already isolated nonroot
networkless CPython v10 container. No real user data, email or deployment.
"""
from __future__ import annotations

import importlib
from pathlib import Path
import sys
import unittest

# Keep these explicit: no model-supplied test selector or remote source URL.
# Includes real original v9 app constructors AND adversarial stage/rollback
# tests; a synthetic green test can never authorize live promotion.
_ORIGINAL_V9_TO_V10_MODULES=(
    "test_v10_full_real_app_upgrade_pipeline",
    "test_v10_real_v9_services_roundtrip",
    "test_v10_state_transition",
    "test_v10_v9_restore_rehearsal",
    "test_v10_legacy_v7_v8_app_migrations",
    "test_v10_scheduled_mail_cutover_audit",
    "test_v10_install_preflight",
    "test_v10_original_db_secret_inventory_gate",
)
_MODULE_CASES={
    "test_v10_full_real_app_upgrade_pipeline":11,
    "test_v10_real_v9_services_roundtrip":2,
    "test_v10_state_transition":10,
    "test_v10_v9_restore_rehearsal":5,
    "test_v10_legacy_v7_v8_app_migrations":3,
    "test_v10_scheduled_mail_cutover_audit":10,
    "test_v10_install_preflight":6,
    "test_v10_original_db_secret_inventory_gate":23,
}
_MIN_CASES=70


class V10SyntheticMigrationDenied(RuntimeError):
    """No migration of live state can be inferred from this temporary CI run."""


def run_synthetic_original_v9_migration_rehearsal() -> dict:
    root=Path("/opt/postmaster")
    if (
        root.is_symlink() or not (root/"src/postmaster/account_store.py").is_file()
        or not (root/"scripts/v10_state_transition.py").is_file()
        or not (root/"scripts/v10_v9_restore_rehearsal.py").is_file()
        or not (root/"tests/test_v10_full_real_app_upgrade_pipeline.py").is_file()
        or "postmaster.runtime" in sys.modules
        or "postmaster.server" in sys.modules
    ):
        raise V10SyntheticMigrationDenied(
            "original v10 Core state staging unavailable or v9 service imported"
        )
    for folder in (root/"src",root/"scripts",root/"tests"):
        resolved=str(folder.resolve(strict=True))
        if resolved not in sys.path:
            sys.path.insert(0,resolved)
    loader=unittest.TestLoader()
    suite=unittest.TestSuite()
    counts={}
    for name in _ORIGINAL_V9_TO_V10_MODULES:
        # Import checks exact module identity from committed, read-only tests.
        module=importlib.import_module(name)
        # unittest.loadTestsFromModule also discovers imported TestCase
        # classes. This CI gate MUST only run classes actually *defined*
        # by this original source module to avoid duplicate/foreign tests
        # silently changing the planned application-state proof.
        local_classes=[
            obj for obj in vars(module).values()
            if isinstance(obj,type) and issubclass(obj,unittest.TestCase)
            and obj.__module__==name
        ]
        if len(local_classes)!=1:
            raise V10SyntheticMigrationDenied(
                "unexpected original application test class ownership"
            )
        selected=loader.loadTestsFromTestCase(local_classes[0])
        count=selected.countTestCases()
        if count!=_MODULE_CASES[name]:
            raise V10SyntheticMigrationDenied(
                "incomplete or unexpected first-party v9 upgrade fixture"
            )
        counts[name]=count
        suite.addTests(selected)
    total=suite.countTestCases()
    if total < _MIN_CASES or total != sum(counts.values()):
        raise V10SyntheticMigrationDenied("original upgrade test count changed")
    result=unittest.TextTestRunner(
        stream=sys.stderr,verbosity=1,failfast=True,
    ).run(suite)
    if (
        not result.wasSuccessful() or result.testsRun!=total
        or result.skipped
        or any(name in sys.modules for name in
               ("postmaster.runtime","postmaster.server"))
    ):
        raise V10SyntheticMigrationDenied(
            "source-pinned v9 to v10 isolated staging/rollback regression failed"
        )
    # Each source test asserts its own actual before/after original v9
    # bytes, encrypted keys, pending mail jobs, SQLite row content, file
    # blobs, rollback correctness and fail-closed tamper behavior.
    return {
        "kind":"postmaster.v10.preproduction.ci-only-synthetic-v9-fullcycle.v1",
        "original_test_cases_run":result.testsRun,
        "original_fixture_modules":list(_ORIGINAL_V9_TO_V10_MODULES),
        "original_application_stores_reconstructed":True,
        "fresh_install_preflight_in_container":True,
        "offline_signed_manifest_sha256_checked":True,
        "source_v9_code_and_data_preserved":True,
        "synthetic_prior_version_credentials_files_tracking_jobs_parity_tested":True,
        "independent_v9_rollback_rehearsal_exercised":True,
        "forged_migration_manifest_or_changed_data_refused":True,
        "legacy_upgrade_includes_real_operator_volume":False,
        "external_portainer_secrets_verified":False,
        "full_v10_daemon_operational":False,
        "real_user_v9_data_migrated":False,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


__all__=[
    "V10SyntheticMigrationDenied",
    "run_synthetic_original_v9_migration_rehearsal",
    "_ORIGINAL_V9_TO_V10_MODULES",
]
