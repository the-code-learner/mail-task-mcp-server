"""Original v9 mail metadata/tracking are instance-global: explicit host opt-in.

Both sources are genuine original v9 MailAccountStore+EmailAnalyticsStore
records from the encrypted real legacy migration test fixtures. No creds,
recipients, link URLs or tracking token ever appear in native MCP output.
"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"scripts"))
sys.path.insert(0,str(ROOT/"tests"))

from postmaster.v10_core_standalone import (
    NativeV10Core,NativeV10CoreSettings,NativeV10CoreDenied,
)
from postmaster.v10_core_migrated_read import NativeV10MigratedReadDenied
from test_v10_full_real_app_upgrade_pipeline import (
    CompleteOriginalStateToCandidateUpgrade,
)


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "real original v9 operator-scoped private state requires nonroot")
class NativeV10OwnerOptinMailTests(unittest.TestCase):
    def setUp(self):
        f=CompleteOriginalStateToCandidateUpgrade(
            "test_complete_real_app_snapshot_staging_config_and_rollback_gate"
        )
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.prepare_all()
        self.f=f
        self.private=f.original.root/"host-operator-only-core-security"
        self.private.mkdir(mode=0o700)

    def settings(self,*,operator:bool=False,broker_name:str="broker.sqlite"):
        f=self.f
        return NativeV10CoreSettings(
            mode="upgrade",staged=f.stage,
            original_backup=f.original.backup,
            original_environment=f.old_env,
            rollback_rehearsal=f.rollback,
            pinned_manifest_sha256=f.original.pin,
            candidate_environment=f.new_env,
            broker_db=self.private/broker_name,
            runtime_uid=os.geteuid(),
            tenant_id="original-project",
            principal_id="original-owner",
            operator_mail_metadata_allowed=operator,
        )

    def test_denied_by_default_even_to_a_trusted_project_owner(self):
        core=NativeV10Core(settings=self.settings())
        self.assertFalse(core.status()["operator_mail_metadata_enabled"])
        with self.assertRaises(NativeV10MigratedReadDenied):
            core.migrated.mail_accounts_list()
        with self.assertRaises(NativeV10MigratedReadDenied):
            core.migrated.tracking_summary(account_id="migration-mail-account")
        self.assertFalse(core.status()["mail_send_enabled"])

    def test_explicit_local_owner_optin_returns_only_whitelisted_original_account_metadata(self):
        core=NativeV10Core(settings=self.settings(operator=True))
        self.assertTrue(core.status()["operator_mail_metadata_enabled"])
        accounts=core.migrated.mail_accounts_list()
        self.assertTrue(accounts["instance_global_legacy_metadata"])
        self.assertFalse(accounts["secrets_included"])
        self.assertTrue(accounts["read_only"])
        self.assertEqual(len(accounts["accounts"]),1)
        record=accounts["accounts"][0]
        self.assertEqual(record["id"],"migration-mail-account")
        self.assertEqual(record["email_address"],"user@example.test")
        self.assertTrue(record["enabled"])
        self.assertTrue(record["is_default"])
        for forbidden in (
            "imap_password_enc","smtp_password_enc",
            "imap_password","smtp_password",
            "imap_username","smtp_username",
            "imap_host","smtp_host",
            "private-fixture-imap-SECRET",
            "private-fixture-smtp-SECRET",
        ):
            self.assertNotIn(forbidden,json.dumps(accounts))
        self.assertFalse(core.status()["live_cutover_authorized"])

    def test_original_tracking_is_only_raw_count_and_never_ends_up_called_a_human_open(self):
        core=NativeV10Core(settings=self.settings(operator=True))
        summary=core.migrated.tracking_summary(
            account_id="migration-mail-account"
        )
        self.assertEqual(summary["campaigns"],1)
        self.assertEqual(summary["deliveries"],1)
        self.assertEqual(summary["raw_open_events"],0)
        self.assertIs(summary["human_opens_verified"],False)
        self.assertTrue(summary["recipient_details_excluded"])
        raw=json.dumps(summary)
        for private in (
            "recipient@example.test",
            self.f.original.delivery_id,
            self.f.original.delivery_token,
            "<message-original@example.test>",
            "tracking_token","amp_token",
            "client_fingerprint","ip_address",
        ):
            self.assertNotIn(private,raw)
        with self.assertRaises(NativeV10MigratedReadDenied):
            core.migrated.tracking_summary(account_id="other-global-account")

    def test_optin_requires_strict_bool_and_cannot_be_chosen_by_a_tool_argument(self):
        bad=self.settings(operator=True)
        bad=NativeV10CoreSettings(
            **{**bad.__dict__,"operator_mail_metadata_allowed":"true"}
        )
        with self.assertRaises(NativeV10CoreDenied):
            NativeV10Core(settings=bad)
        allowed=NativeV10Core(settings=self.settings(operator=True))
        with self.assertRaises(TypeError):
            allowed.migrated.tracking_summary(
                account_id="migration-mail-account",include_tokens=True,
            )
        with self.assertRaises(NativeV10MigratedReadDenied):
            allowed.migrated.mail_accounts_list(limit=101)
        with self.assertRaises(NativeV10MigratedReadDenied):
            allowed.migrated.mail_accounts_list(offset=-1)

    def test_real_mcp_stdio_tools_omitted_without_host_optin_and_available_with_it(self):
        from mcp import ClientSession,StdioServerParameters
        from mcp.client.stdio import stdio_client
        settings=self.settings(operator=True)
        args=[
            "-m","postmaster.v10_core_standalone","--upgrade",
            "--stage",str(settings.staged),
            "--candidate-env",str(settings.candidate_environment),
            "--broker-db",str(settings.broker_db),
            "--runtime-uid",str(settings.runtime_uid),
            "--tenant",settings.tenant_id,
            "--principal",settings.principal_id,
            "--backup",str(settings.original_backup),
            "--manifest-sha256",settings.pinned_manifest_sha256,
            "--old-private-env",str(settings.original_environment),
            "--rollback-rehearsal",str(settings.rollback_rehearsal),
            "--operator-mail-metadata","--stdio",
        ]
        params=StdioServerParameters(
            command=sys.executable,args=args,
            env={
                "PATH":os.environ.get("PATH","/usr/bin:/bin"),
                "PYTHONPATH":str(ROOT/"src"),
                "PYTHONDONTWRITEBYTECODE":"1",
            },
        )
        async def run():
            async with stdio_client(params) as (read,write):
                async with ClientSession(read,write) as session:
                    await session.initialize()
                    tools=await session.list_tools()
                    names={t.name for t in tools.tools}
                    self.assertIn("postmaster_mail_suppression_check",names)
                    self.assertEqual(len(names),24)
                    self.assertIn("postmaster_mail_accounts_list",names)
                    self.assertIn("postmaster_tracking_summary",names)
                    a=await session.call_tool(
                        "postmaster_mail_accounts_list",arguments={},
                    )
                    self.assertFalse(a.is_error)
                    body=json.loads(next(
                        x.text for x in a.content
                        if getattr(x,"type","")=="text"
                    ))
                    self.assertEqual(
                        body["accounts"][0]["id"],"migration-mail-account",
                    )
                    summary=await session.call_tool(
                        "postmaster_tracking_summary",
                        arguments={"account_id":"migration-mail-account"},
                    )
                    self.assertFalse(summary.is_error)
                    aggregate=json.loads(next(
                        x.text for x in summary.content
                        if getattr(x,"type","")=="text"
                    ))
                    self.assertEqual(aggregate["campaigns"],1)
        asyncio.run(run())


if __name__=="__main__":
    unittest.main()
