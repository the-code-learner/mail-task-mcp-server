"""Real native Core: persisted approved plugin rows stay inert after reboot.

The actual original v10 Core state, not a mock plugin registry, is started
for fresh installation. Ed25519/kernels are NOT reattested automatically.
No old v9 data, live SMTP, Portainer or Docker service is used.
"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"scripts"))

from postmaster.v10_core_standalone import NativeV10Core,NativeV10CoreSettings
from postmaster.plugin_tool_catalog_v10 import (
    VerifiedArtifact,TrustedCaller,
)
from postmaster.v10_core_signed_plugin_recovery import (
    NativeV10SignedPluginRecoveryDenied,
)
from v10_state_transition import prepare_fresh


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "real original Core plugin ledger requires nonroot host")
class NativeV10SignedPluginRestartRecoveryTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix="v10-signed-recovery-")
        self.addCleanup(temp.cleanup)
        root=Path(temp.name)
        self.stage=root/"fresh"
        prepare_fresh(self.stage)
        self.env=root/"private.env"
        self.env.write_text("TZ=Europe/Rome\nENABLE_SEND=false\n",encoding="utf-8")
        self.env.chmod(0o600)
        self.security=root/"core-security"
        self.security.mkdir(mode=0o700)
        self.db=self.security/"broker.sqlite"
        self.caller=TrustedCaller("original-owner","original-project")
        self.settings=NativeV10CoreSettings(
            mode="fresh",
            staged=self.stage,candidate_environment=self.env,
            broker_db=self.db,runtime_uid=os.geteuid(),
            tenant_id=self.caller.tenant_id,
            principal_id=self.caller.principal_id,
        )
        self.artifact=VerifiedArtifact(
            "com.postmaster.files","inst_example123","a"*64,
        )

    def core(self):
        return NativeV10Core(settings=self.settings)

    def approved(self,core,artifact=None,tenant=None):
        core.authority.activate_installation_by_host(
            artifact or self.artifact,
            tenant_id=tenant or self.caller.tenant_id,
            generation=1,
            authorized_actor=self.caller.principal_id,
            user_confirmed=True,
        )

    def rows(self):
        with sqlite3.connect(self.db) as db:
            return (
                db.execute(
                    "SELECT installation_id,tenant_id,plugin_id,artifact_sha256,"
                    "generation,revision,enabled FROM v10_plugin_installations"
                    " ORDER BY installation_id",
                ).fetchall(),
                db.execute(
                    "SELECT installation_id,tenant_id,plugin_id,artifact_sha256,"
                    "generation,revision,event,authorized_actor"
                    " FROM v10_plugin_lifecycle_audit ORDER BY id",
                ).fetchall(),
            )

    def test_fresh_core_has_empty_quarantine_and_no_worker(self):
        core=self.core()
        status=core.status()
        self.assertEqual(status["signed_plugin_installation_count"],0)
        self.assertEqual(status["signed_plugin_unattested_installations"],0)
        self.assertEqual(status["signed_plugin_running_kernel_workers"],0)
        self.assertTrue(status["signed_plugin_recovery_is_read_only"])
        self.assertTrue(status["signed_plugin_lifecycle_internal_consistency_checked"])
        self.assertFalse(status["signed_plugin_auto_restart_enabled"])
        self.assertFalse(status["signed_plugin_live_package_signature_revalidated"])
        self.assertFalse(status["signed_plugin_external_kernel_attestation_complete"])
        self.assertFalse(status["untrusted_plugin_execution_enabled"])
        self.assertEqual(self.rows(),([],[]))

    def test_real_approved_old_installation_survives_reboot_but_no_runner_replayed(self):
        core=self.core()
        self.approved(core)
        before=self.rows()
        self.assertEqual(len(before[0]),1)
        self.assertEqual(len(before[1]),1)
        self.assertEqual(core.status()["signed_plugin_unattested_installations"],1)
        # The real native Core MUST still run its separate trusted,
        # isolated-mode origin/migration auditor on EVERY boot. Refuse
        # *any other* Popen, including an old signed Rust Runner restart.
        # A global Popen=raise patch would incorrectly block that required
        # security preflight and produce a meaningless false red.
        actual_popen=subprocess.Popen
        preflight_invocations=[]
        def checked_origin_auditor_only(argv,*args,**kwargs):
            if (
                type(argv) is not list
                or len(argv)<5
                or argv[:3]!=[sys.executable,"-I","-c"]
                or "from v10_install_preflight import main" not in argv[3]
            ):
                raise AssertionError("unapproved signed Runner subprocess reboot")
            preflight_invocations.append(1)
            return actual_popen(argv,*args,**kwargs)
        with patch("subprocess.Popen",side_effect=checked_origin_auditor_only):
            again=self.core()
            status=again.status()
        self.assertEqual(preflight_invocations,[1])
        self.assertEqual(status["signed_plugin_installation_count"],1)
        self.assertEqual(status["signed_plugin_unattested_installations"],1)
        self.assertEqual(status["signed_plugin_running_kernel_workers"],0)
        self.assertFalse(status["signed_plugin_auto_restart_enabled"])
        self.assertFalse(status["mail_send_enabled"])
        self.assertFalse(status["live_cutover_authorized"])
        self.assertFalse(status["untrusted_plugin_execution_enabled"])
        self.assertEqual(again.catalog.search(self.caller)["results"],[])
        self.assertEqual(self.rows(),before)

        result=asyncio.run(again.build_mcp().call_tool(
            "postmaster_core_status",{},
        ))
        self.assertFalse(result.is_error)
        values=result.structured_content or json.loads(next(
            item.text for item in result.content
            if getattr(item,"type","")=="text"
        ))
        self.assertEqual(values["signed_plugin_unattested_installations"],1)
        self.assertFalse(values["signed_plugin_auto_restart_enabled"])
        self.assertEqual(self.rows(),before)

    def test_disable_and_reboot_preserves_entire_history_without_auto_grants(self):
        core=self.core()
        self.approved(core)
        core.authority.disable_installation_by_host(
            self.artifact,tenant_id=self.caller.tenant_id,
            authorized_actor=self.caller.principal_id,
            user_confirmed=True,
            expected_generation=1,
        )
        expected=self.rows()
        self.assertEqual(len(expected[1]),2)
        again=self.core()
        status=again.status()
        self.assertEqual(status["signed_plugin_installation_count"],1)
        self.assertEqual(status["signed_plugin_disabled_records_preserved"],1)
        self.assertEqual(status["signed_plugin_unattested_installations"],0)
        self.assertEqual(status["signed_plugin_running_kernel_workers"],0)
        self.assertEqual(self.rows(),expected)

    def test_same_database_other_tenant_stays_invisible(self):
        core=self.core()
        other=VerifiedArtifact(
            "com.postmaster.another","inst_secondary","b"*64,
        )
        self.approved(core,other,"another-project")
        state=core.status()
        self.assertEqual(state["signed_plugin_installation_count"],0)
        self.assertEqual(state["signed_plugin_unattested_installations"],0)
        reboot=self.core()
        self.assertEqual(reboot.status()["signed_plugin_installation_count"],0)
        self.assertEqual(len(self.rows()[0]),1)

    def test_history_row_omission_denied_without_erasing_original_state(self):
        core=self.core()
        self.approved(core)
        with sqlite3.connect(self.db) as db:
            db.execute("DELETE FROM v10_plugin_lifecycle_audit")
        before=self.rows()
        self.assertEqual(before[1],[])
        with self.assertRaises(NativeV10SignedPluginRecoveryDenied):
            self.core()
        self.assertEqual(self.rows(),before)

    def test_mismatch_disabled_flag_and_lifecycle_event_fails_closed(self):
        core=self.core()
        self.approved(core)
        with sqlite3.connect(self.db) as db:
            db.execute(
                "UPDATE v10_plugin_installations SET enabled=0"
                " WHERE installation_id=?",(self.artifact.installation_id,),
            )
        before=self.rows()
        with self.assertRaises(NativeV10SignedPluginRecoveryDenied):
            core.status()
        with self.assertRaises(NativeV10SignedPluginRecoveryDenied):
            self.core()
        self.assertEqual(self.rows(),before)


if __name__=="__main__":
    unittest.main()
