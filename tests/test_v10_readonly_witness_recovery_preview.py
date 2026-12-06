"""Read-only incident preview against a genuine mutual-TLS Core witness.

No changes to actual grants, Core broker state, remote CAS, SQLite snapshot
or the live Postmaster v9 stack. A matching candidate is NOT a restore grant.
"""
from __future__ import annotations

from pathlib import Path
import shutil
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from postmaster.plugin_core_broker_witness_v10 import (
    BrokerSnapshotState, BrokerWitnessDenied,
)
from postmaster.plugin_core_witness_recovery_preview_v10 import (
    BrokerRecoveryInspection, BrokerCandidatePreview,
    CoreWitnessRecoveryPreview,
)
from postmaster.plugin_permissions_v10 import PluginIdentity, PermissionRequest
from test_v10_remote_mtls_broker_witness import RealMutualTLSRemoteWitnessTests


class OriginalCoreRecoveryPreviewTests(unittest.TestCase):
    def setUp(self):
        suite = RealMutualTLSRemoteWitnessTests(
            "test_tls13_two_way_cert_auth_no_ledger_cross_access_or_redirect",
        )
        suite.setUp()
        self.remote = suite
        self.addCleanup(suite.doCleanups)
        self.broker=suite._broker(bootstrap=True)
        self.preview=CoreWitnessRecoveryPreview(broker=self.broker)
        self.identity=PluginIdentity("example.crm", "a"*64)
        self.request=PermissionRequest("contacts","list_full","contact_1")

    def snapshot(self):
        candidate = self.remote.directory / "offline-signed-candidate.sqlite"
        shutil.copyfile(self.broker._path, candidate)
        candidate.chmod(0o600)
        return candidate

    def grant(self):
        return self.broker.grant_by_host(
            self.identity, self.request, scope="selected",
            visibility="full", allowed_resources=("contact_1",),
            authorized_actor="alice", user_confirmed=True,
        )

    def test_locked_live_inspection_and_exact_offline_candidate_no_CAS(self):
        before=self.remote.client.read_by_host()
        live=self.preview.inspect_locked_broker_by_host()
        self.assertIsInstance(live, BrokerRecoveryInspection)
        self.assertEqual(live.status,"consistent_at_inspection")
        self.assertTrue(live.local_guard_valid)
        self.assertEqual((live.local_sequence,live.remote_sequence),
                         (before.sequence,before.sequence))
        candidate=self.snapshot()
        result=self.preview.preview_offline_candidate_by_host(
            candidate_path=candidate,
        )
        self.assertIsInstance(result,BrokerCandidatePreview)
        self.assertEqual(result.status,"candidate_matches_at_inspection")
        self.assertEqual(result.candidate_sequence,before.sequence)
        self.assertEqual(result.remote_sequence,before.sequence)
        self.assertEqual(self.remote.client.read_by_host(),before)
        # Explicitly not an executable permission token or recovery API.
        self.assertFalse(hasattr(self.preview,"restore_by_host"))
        self.assertFalse(hasattr(self.preview,"reconcile_by_host"))
        self.assertFalse(hasattr(self.preview,"grant_by_host"))
        self.assertNotIn("contact_1",repr(result))

    def test_remote_ahead_diagnosis_and_older_backup_rejected_after_revoke(self):
        ident=self.grant()
        old=self.snapshot()
        self.broker.revoke_by_host(
            ident,authorized_actor="alice",user_confirmed=True,
        )
        remote=self.remote.client.read_by_host()
        backup=self.preview.preview_offline_candidate_by_host(
            candidate_path=old,
        )
        self.assertEqual(backup.status,"candidate_stale_or_divergent")
        self.assertLess(backup.candidate_sequence,remote.sequence)
        shutil.copyfile(old,self.broker._path)
        live=self.preview.inspect_locked_broker_by_host()
        self.assertEqual(live.status,"remote_ahead")
        self.assertEqual(live.remote_sequence,remote.sequence)
        with self.assertRaises(BrokerWitnessDenied):
            self.broker.authorize(self.identity,self.request)
        self.assertEqual(self.remote.client.read_by_host(),remote)

    def test_local_schema_tamper_detected_before_matching_remote(self):
        expected=self.remote.client.read_by_host()
        with sqlite3.connect(self.broker._path) as raw:
            raw.execute("CREATE TABLE illicit_core_state(flag INTEGER)")
        report=self.preview.inspect_locked_broker_by_host()
        self.assertEqual(report.status,"local_guard_invalid")
        self.assertIs(report.local_guard_valid,False)
        candidate=self.snapshot()
        self.assertEqual(
            self.preview.preview_offline_candidate_by_host(
                candidate_path=candidate,
            ).status,
            "candidate_invalid",
        )
        self.assertEqual(self.remote.client.read_by_host(),expected)

    def test_remote_outage_returns_redacted_fail_closed_diagnosis(self):
        candidate=self.snapshot()
        self.remote._stop_server()
        live=self.preview.inspect_locked_broker_by_host()
        self.assertEqual(live.status,"remote_unavailable")
        self.assertIsNone(live.remote_sequence)
        self.assertEqual(
            self.preview.preview_offline_candidate_by_host(
                candidate_path=candidate,
            ).status,
            "remote_unavailable",
        )

    def test_offline_candidate_symlink_permissions_WAL_and_live_broker_denied(self):
        good=self.snapshot()
        self.assertEqual(
            self.preview.preview_offline_candidate_by_host(
                candidate_path=self.broker._path,
            ).status,
            "candidate_unavailable",
        )
        link=self.remote.directory / "symlink-to-snapshot.sqlite"
        link.symlink_to(good)
        self.assertEqual(
            self.preview.preview_offline_candidate_by_host(
                candidate_path=link,
            ).status,
            "candidate_unavailable",
        )
        good.chmod(0o644)
        self.assertEqual(
            self.preview.preview_offline_candidate_by_host(
                candidate_path=good,
            ).status,
            "candidate_unavailable",
        )
        good.chmod(0o600)
        sidecar=good.with_name(good.name+"-wal")
        sidecar.touch()
        self.assertEqual(
            self.preview.preview_offline_candidate_by_host(
                candidate_path=good,
            ).status,
            "candidate_unavailable",
        )
        sidecar.unlink()
        self.assertEqual(
            self.preview.preview_offline_candidate_by_host(
                candidate_path=good,
            ).status,
            "candidate_matches_at_inspection",
        )

    def test_candidate_remote_changes_between_authenticated_reads_is_inconclusive(self):
        candidate=self.snapshot()
        first=self.remote.client.read_by_host()
        later=BrokerSnapshotState(first.sequence+1,"e"*64)
        with patch.object(self.remote.client,"read_by_host",
                          side_effect=[first,later]):
            report=self.preview.preview_offline_candidate_by_host(
                candidate_path=candidate,
            )
        self.assertEqual(report.status,"remote_changed_during_preview")
        self.assertEqual(report.candidate_sequence,first.sequence)
        self.assertEqual(report.remote_sequence,later.sequence)
        self.assertEqual(self.remote.client.read_by_host(),first)

    def test_remote_same_sequence_but_different_digest_is_diagnostic_only(self):
        existing=self.remote.client.read_by_host()
        other=BrokerSnapshotState(existing.sequence,"f"*64)
        with patch.object(self.remote.client,"read_by_host",
                          return_value=other):
            report=self.preview.inspect_locked_broker_by_host()
        self.assertEqual(report.status,"divergent_same_sequence")
        self.assertEqual(report.local_sequence,report.remote_sequence)
        self.assertTrue(report.local_guard_valid)
        self.assertEqual(self.remote.client.read_by_host(),existing)

    def test_missing_oversize_or_non_immutable_candidate_is_not_trusted(self):
        missing=self.remote.directory/"missing-incident.sqlite"
        self.assertEqual(
            self.preview.preview_offline_candidate_by_host(
                candidate_path=missing,
            ).status,"candidate_unavailable",
        )
        large=self.remote.directory/"oversized-incident.sqlite"
        with large.open("wb") as stream:
            stream.truncate(64*1024*1024+1)
        large.chmod(0o600)
        self.assertEqual(
            self.preview.preview_offline_candidate_by_host(
                candidate_path=large,
            ).status,"candidate_unavailable",
        )
        self.assertEqual(
            self.preview.preview_offline_candidate_by_host(
                candidate_path=Path("/nonexistent/unsafe-candidate.sqlite"),
            ).status,"candidate_unavailable",
        )


if __name__=="__main__":
    unittest.main()
