"""Original native Core publisher/revoke anti-rollback witness E2E.

Every test uses a real nonroot v10 Core + private SQLite, independently
generated Ed25519 publisher key, real signed archive, and external 0600
one-time head. A restored previous fully valid Core + public publisher DB
must never be reported current against a later independently retained pin.
No plugin or SMTP execution, live original v9 state, or docker deployment.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests")]

from postmaster.plugin_signed_package_journal_v10 import CoreSignedPackageJournal
from postmaster.plugin_signed_wasm_package_v10 import CoreSignedWasmPackageVerifier
from postmaster.plugin_durable_publisher_trust_v10 import DurablePublisherTrustStore
from test_v10_native_signed_package_staging import NativeV10DurableSignedStagingTests
from test_v10_signed_external_wasm_installer import PUBLISHER,INSTALL
from v10_publisher_external_rollback_head import (
    export_publisher_head,verify_publisher_head,OriginalPublisherHeadDenied,
)
from v10_native_core_private_recovery import (
    create_private_snapshot,verify_private_snapshot,
    restore_private_core_copy,NativeV10PrivateBackupDenied,
)


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "real original nonroot Core needed to test private owner witness")
class OriginalV10PublisherIndependentHeadTests(unittest.TestCase):
    def setUp(self):
        fixture=NativeV10DurableSignedStagingTests(
            "test_real_native_core_stages_exact_signed_zip_but_never_installs_or_spawns"
        )
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fx=fixture
        self.external=self.fx.root/"independent-owner-retained-publisher-heads"
        self.external.mkdir(mode=0o700)
        self.h1=self.external/"original-publisher-head-0001.json"
        self.h2=self.external/"original-publisher-head-0002.json"

    def stage(self):
        receipt=self.fx.stage()
        self.assertTrue(receipt["durable_signed_candidate_staged"])
        self.assertFalse(receipt["plugin_execution_admitted"])

    def head(self,destination:Path):
        result=export_publisher_head(
            source_core=self.fx.db.parent,destination=destination,
            stopped_confirmed=True,authorized_operator=self.fx.caller.principal_id,
            operator_confirmed=True,
        )
        self.assertTrue(result["ok"])
        self.assertFalse(result["signed_plugin_execution_admitted"])
        self.assertFalse(result["smtp_send_possible"])
        self.assertTrue(result["sha_must_be_retained_separately_from_witness_and_core"])
        self.assertEqual(destination.stat().st_mode & 0o777,0o600)
        digest=result["external_head_sha256"]
        self.assertEqual(hashlib.sha256(destination.read_bytes()).hexdigest(),digest)
        return digest

    def verify(self,head:Path,sha:str,source:Path|None=None):
        return verify_publisher_head(
            source_core=source or self.fx.db.parent,
            head_file=head,pinned_sha256=sha,
        )

    def snapshot(self,name:str,head:Path,sha:str):
        target=self.fx.root/name
        pin=create_private_snapshot(
            source_core=self.fx.db.parent,destination=target,
            stopped_confirmed=True,publisher_head_file=head,
            publisher_head_sha256=sha,
        )["manifest_sha256"]
        return target,pin

    def revoke(self):
        self.assertTrue(self.fx.trust.revoke_by_host(
            publisher_id=PUBLISHER,key_id=self.fx.key_id,
            authorized_actor=self.fx.caller.principal_id,user_confirmed=True,
        ))

    def test_owner_externally_pinned_head_detects_complete_valid_old_core_rollback(self):
        self.stage()
        sha1=self.head(self.h1)
        self.assertTrue(self.verify(self.h1,sha1)["checkpoint_equals_current_head"])
        old,pin_old=self.snapshot("original-v10-before-revoke",self.h1,sha1)
        self.assertTrue(verify_private_snapshot(
            old,pinned_manifest_sha256=pin_old,publisher_head_file=self.h1,
            publisher_head_sha256=sha1,
        )["external_publisher_rollback_head_verified"])
        self.revoke()
        self.fx.abandon()
        sha2=self.head(self.h2)
        self.assertEqual(self.verify(self.h2,sha2)["trust_audit_pinned_events"],2)
        self.assertEqual(self.verify(self.h2,sha2)["package_audit_pinned_events"],2)
        self.assertTrue(self.verify(self.h1,sha1)["original_trust_and_package_history_preserved"])
        self.assertFalse(self.verify(self.h1,sha1)["checkpoint_equals_current_head"])
        # Older copy was valid *at the time* and remains internally
        # Ed25519-consistent. A previously valid old pin still verifies.
        self.assertTrue(verify_private_snapshot(
            old,pinned_manifest_sha256=pin_old,
        )["ok"])
        self.assertTrue(verify_private_snapshot(
            old,pinned_manifest_sha256=pin_old,
            publisher_head_file=self.h1,publisher_head_sha256=sha1,
        )["ok"])
        # But the later owner-independent witness makes the complete
        # trust + signed package rollback impossible to accept.
        with self.assertRaises(NativeV10PrivateBackupDenied):
            verify_private_snapshot(
                old,pinned_manifest_sha256=pin_old,
                publisher_head_file=self.h2,publisher_head_sha256=sha2,
            )
        blocked=self.fx.root/"blocked-stale-fully-valid-core-restore"
        with self.assertRaises(NativeV10PrivateBackupDenied):
            restore_private_core_copy(
                snapshot=old,pinned_manifest_sha256=pin_old,
                destination=blocked,
                publisher_head_file=self.h2,publisher_head_sha256=sha2,
            )
        self.assertFalse(blocked.exists())
        current,pin_current=self.snapshot("original-v10-after-revoke",self.h2,sha2)
        self.assertTrue(verify_private_snapshot(
            current,pinned_manifest_sha256=pin_current,
            publisher_head_file=self.h2,publisher_head_sha256=sha2,
        )["ok"])
        restored=self.fx.root/"new-copy-private-core-revoked-publisher"
        result=restore_private_core_copy(
            snapshot=current,pinned_manifest_sha256=pin_current,
            destination=restored,
            publisher_head_file=self.h2,publisher_head_sha256=sha2,
        )
        self.assertTrue(result["external_publisher_rollback_head_verified"])
        self.assertTrue(self.verify(self.h2,sha2,source=restored)["ok"])
        self.assertTrue(self.verify(self.h1,sha1,source=restored)["ok"])
        with sqlite3.connect(restored/"publisher-trust.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_publisher_trust"
            ).fetchone()[0],0)
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_publisher_historical_keys"
            ).fetchone()[0],1)
        self.assertFalse(self.fx.core.status()["untrusted_plugin_execution_enabled"])
        self.assertEqual(self.fx.db.stat().st_mode & 0o777,0o600)

    def test_independently_pinned_genesis_and_future_additive_signed_stages(self):
        # Original signed journal is created by a trusted host but empty.
        CoreSignedPackageJournal(
            authority=self.fx.core.authority,verifier=self.fx.verifier,
        )
        sha0=self.head(self.h1)
        seen=self.verify(self.h1,sha0)
        self.assertEqual(seen["package_audit_pinned_events"],0)
        self.stage()
        seen=self.verify(self.h1,sha0)
        self.assertFalse(seen["checkpoint_equals_current_head"])
        self.assertTrue(seen["original_trust_and_package_history_preserved"])
        sha1=self.head(self.h2)
        self.assertTrue(self.verify(self.h2,sha1)["checkpoint_equals_current_head"])
        self.assertEqual(self.verify(self.h2,sha1)["package_audit_pinned_events"],1)

    def test_old_trust_event_actor_changed_with_same_count_denied_even_if_valid_key(self):
        self.stage()
        sha=self.head(self.h1)
        with sqlite3.connect(self.fx.trust_file) as db:
            db.execute(
                "UPDATE v10_publisher_trust_audit "
                "SET actor='forged-other-owner' WHERE event='trust'"
            )
        # The Ed25519 signature and the public key still verify, but the
        # original trust actor/approval proof does not match external pin.
        with self.assertRaises(OriginalPublisherHeadDenied):
            self.verify(self.h1,sha)
        with self.assertRaises(NativeV10PrivateBackupDenied):
            create_private_snapshot(
                source_core=self.fx.db.parent,
                destination=self.fx.root/"blocked-rewritten-original-actor",
                stopped_confirmed=True,publisher_head_file=self.h1,
                publisher_head_sha256=sha,
            )

    def test_package_audit_actor_or_event_changed_with_same_count_denied(self):
        self.stage()
        sha=self.head(self.h1)
        with sqlite3.connect(self.fx.db) as db:
            db.execute(
                "UPDATE v10_signed_package_audit "
                "SET actor='forged-host-actor' WHERE installation_id=?",
                (INSTALL,),
            )
        with self.assertRaises(OriginalPublisherHeadDenied):
            self.verify(self.h1,sha)

    def test_bad_sha_public_witness_tamper_no_overwrite_symlink_acl_or_inside_core(self):
        self.stage()
        sha=self.head(self.h1)
        with self.assertRaises(OriginalPublisherHeadDenied):
            self.head(self.h1)
        with self.assertRaises(OriginalPublisherHeadDenied):
            self.verify(self.h1,"f"*64)
        forged=self.external/"altered-head.json"
        doc=json.loads(self.h1.read_text())
        doc["heads"]["trust_audit"]["count"]=0
        forged.write_text(
            json.dumps(doc,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n",
            encoding="utf-8",
        )
        forged.chmod(0o600)
        with self.assertRaises(OriginalPublisherHeadDenied):
            self.verify(forged,sha)
        original=self.h1.read_bytes()
        self.h1.write_bytes(original+b"\n")
        with self.assertRaises(OriginalPublisherHeadDenied):
            self.verify(self.h1,sha)
        self.h1.write_bytes(original)
        self.h1.chmod(0o644)
        with self.assertRaises(OriginalPublisherHeadDenied):
            self.verify(self.h1,sha)
        self.h1.chmod(0o600)
        link=self.external/"point-to-original-head.json"
        link.symlink_to(self.h1)
        with self.assertRaises(OriginalPublisherHeadDenied):
            self.verify(link,sha)
        inside=self.fx.db.parent/"not-independent-head.json"
        with self.assertRaises(OriginalPublisherHeadDenied):
            export_publisher_head(
                source_core=self.fx.db.parent,destination=inside,
                stopped_confirmed=True,
                authorized_operator=self.fx.caller.principal_id,
                operator_confirmed=True,
            )
        self.assertTrue(self.verify(self.h1,sha)["ok"])

    def test_operator_confirmations_and_partial_pin_are_failclosed(self):
        self.stage()
        for args in (
            {"stopped_confirmed":False},
            {"operator_confirmed":False},
            {"authorized_operator":"plugin:forged"},
        ):
            with self.subTest(case=args):
                opts=dict(
                    source_core=self.fx.db.parent,destination=self.h1,
                    stopped_confirmed=True,authorized_operator=self.fx.caller.principal_id,
                    operator_confirmed=True,
                )
                opts.update(args)
                with self.assertRaises(OriginalPublisherHeadDenied):
                    export_publisher_head(**opts)
                self.assertFalse(self.h1.exists())
        sha=self.head(self.h1)
        for kwargs in (
            {"publisher_head_file":self.h1},
            {"publisher_head_sha256":sha},
            {"publisher_head_file":self.h1,"publisher_head_sha256":"a"*64},
        ):
            with self.subTest(kwargs=list(kwargs)):
                with self.assertRaises(NativeV10PrivateBackupDenied):
                    create_private_snapshot(
                        source_core=self.fx.db.parent,
                        destination=self.fx.root/"not-authorized-core-snapshot",
                        stopped_confirmed=True,
                        **kwargs,
                    )

    def test_cli_exports_and_checks_original_external_head_no_mcp_or_smtp(self):
        from v10_publisher_external_rollback_head import main
        self.stage()
        with patch("builtins.print") as printer:
            self.assertEqual(main([
                "--export-head","--source-core",str(self.fx.db.parent),
                "--head-file",str(self.h1),"--stopped-confirmed",
                "--authorized-operator",self.fx.caller.principal_id,
                "--operator-confirmed",
            ]),0)
        recorded=json.loads(printer.call_args[0][0])
        self.assertTrue(recorded["ok"])
        self.assertFalse(recorded["signed_plugin_execution_admitted"])
        pin=recorded["external_head_sha256"]
        with patch("builtins.print") as check:
            self.assertEqual(main([
                "--verify-head","--source-core",str(self.fx.db.parent),
                "--head-file",str(self.h1),"--pinned-head-sha256",pin,
            ]),0)
        self.assertTrue(json.loads(check.call_args[0][0])["ok"])
        self.assertFalse(self.fx.core.status()["untrusted_plugin_execution_enabled"])


if __name__=="__main__":
    unittest.main()
