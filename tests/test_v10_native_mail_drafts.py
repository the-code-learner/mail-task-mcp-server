"""Native OSS v10 encrypted mail drafts against actual upgraded v9 accounts.

No SMTP, IMAP, live Portainer or original-state writes: only a NEW
owner-private Core SQLite file and a separately generated 0600 Fernet key.
"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"scripts"))
sys.path.insert(0,str(ROOT/"tests"))

from postmaster.v10_core_standalone import (
    NativeV10Core,NativeV10CoreSettings,
)
from postmaster.v10_core_mail_drafts import (
    NativeV10MailDraftDenied,
)
from test_v10_full_real_app_upgrade_pipeline import (
    CompleteOriginalStateToCandidateUpgrade,
)
from v10_migration_safety import verify_backup


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "real original v9 encrypted mail draft migration must use nonroot")
class NativeV10EncryptedMailDraftTests(unittest.TestCase):
    def setUp(self):
        f=CompleteOriginalStateToCandidateUpgrade(
            "test_complete_real_app_snapshot_staging_config_and_rollback_gate"
        )
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.prepare_all()
        self.f=f
        self.private=f.original.root/"native-v10-encrypted-mail"
        self.private.mkdir(mode=0o700)
        self.db=self.private/"broker.sqlite"

    def core(self,*,operator=True,actor="original-owner",tenant="original-project"):
        f=self.f
        return NativeV10Core(settings=NativeV10CoreSettings(
            mode="upgrade",staged=f.stage,
            original_backup=f.original.backup,
            original_environment=f.old_env,
            rollback_rehearsal=f.rollback,
            pinned_manifest_sha256=f.original.pin,
            candidate_environment=f.new_env,
            broker_db=self.db,runtime_uid=os.geteuid(),
            tenant_id=tenant,principal_id=actor,
            operator_mail_metadata_allowed=operator,
        ))

    @staticmethod
    def draft(**kwargs):
        data=dict(
            account_id="migration-mail-account",
            to=["reader@example.test"],
            cc=["cc@example.test"],
            bcc=["hidden@example.test"],
            subject="Original Postmaster v10 offline draft",
            text_body="Private native v10 draft text: UNIQUE-FIXTURE-CONTENT",
            html_body="<p>Native draft HTML but never rendered or sent</p>",
            idempotency_key="native-retryable-draft-key-0001",
        )
        data.update(kwargs)
        return data

    def test_create_encrypts_private_content_persists_with_0600_key_and_no_send(self):
        core=self.core()
        self.assertTrue(core.status()["native_encrypted_drafts_enabled"])
        self.assertFalse(core.status()["mail_send_enabled"])
        created=core.mail_drafts.create(**self.draft())
        self.assertTrue(created["draft_id"].startswith("dft_"))
        self.assertEqual(created["revision"],1)
        self.assertFalse(created["smtp_send_authorized"])
        self.assertFalse(created["smtp_send_possible"])
        stored=core.mail_drafts.get(draft_id=created["draft_id"])
        self.assertEqual(
            stored["message"]["text_body"],
            "Private native v10 draft text: UNIQUE-FIXTURE-CONTENT",
        )
        self.assertEqual(stored["message"]["bcc"],["hidden@example.test"])
        self.assertEqual(stat.S_IMODE(self.db.stat().st_mode)&0o077,0)
        key=self.private/"v10-mail-drafts-fernet.key"
        self.assertTrue(key.is_file())
        self.assertEqual(stat.S_IMODE(key.stat().st_mode)&0o077,0)
        raw=self.db.read_bytes()
        for private in (
            b"UNIQUE-FIXTURE-CONTENT",
            b"hidden@example.test",
            b"Native draft HTML",
            b"reader@example.test",
        ):
            self.assertNotIn(private,raw)
        # Reboot must use original exact same key, NO silent new key.
        key_bytes=key.read_bytes()
        again=self.core()
        self.assertEqual(key.read_bytes(),key_bytes)
        self.assertEqual(
            again.mail_drafts.get(draft_id=created["draft_id"])["message"],
            {k:v for k,v in self.draft().items() if k!="idempotency_key"},
        )
        self.assertTrue(verify_backup(self.f.original.backup)["ok"])
        self.assertEqual(core.migrated.mail_accounts_list()["accounts"][0]["id"],
                         "migration-mail-account")

    def test_duplicate_retry_returns_same_draft_in_same_actor_project(self):
        core=self.core()
        once=core.mail_drafts.create(**self.draft())
        repeat=core.mail_drafts.create(**self.draft())
        self.assertEqual(repeat["draft_id"],once["draft_id"])
        self.assertEqual(repeat["revision"],1)
        self.assertEqual(len(core.mail_drafts.list()["drafts"]),1)
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_mail_drafts"
            ).fetchone()[0],1)

    def test_same_idempotency_key_with_other_message_denied(self):
        core=self.core()
        core.mail_drafts.create(**self.draft())
        with self.assertRaises(NativeV10MailDraftDenied):
            core.mail_drafts.create(**self.draft(subject="Changed same idempotency key"))
        self.assertEqual(len(core.mail_drafts.list()["drafts"]),1)

    def test_revise_requires_exact_revision_and_never_grants_delivery(self):
        core=self.core()
        created=core.mail_drafts.create(**self.draft())
        id=created["draft_id"]
        changed=core.mail_drafts.revise(
            draft_id=id,expected_revision=1,
            **{k:v for k,v in self.draft(
                subject="Updated after user review",text_body="Changed private draft",
            ).items() if k!="idempotency_key"},
        )
        self.assertEqual(changed["revision"],2)
        self.assertFalse(changed["smtp_send_possible"])
        with self.assertRaises(NativeV10MailDraftDenied):
            core.mail_drafts.revise(
                draft_id=id,expected_revision=1,
                **{k:v for k,v in self.draft(
                    subject="Stale operation",
                ).items() if k!="idempotency_key"},
            )
        self.assertEqual(
            core.mail_drafts.get(draft_id=id)["message"]["subject"],
            "Updated after user review",
        )
        after=self.core()
        self.assertEqual(after.mail_drafts.get(draft_id=id)["revision"],2)

    def test_discard_erases_encrypted_original_body_and_tombstones_key(self):
        core=self.core()
        created=core.mail_drafts.create(**self.draft())
        id=created["draft_id"]
        result=core.mail_drafts.discard(draft_id=id,expected_revision=1)
        self.assertEqual(result["state"],"discarded")
        self.assertEqual(core.mail_drafts.list()["drafts"],[])
        with self.assertRaises(NativeV10MailDraftDenied):
            core.mail_drafts.get(draft_id=id)
        with self.assertRaises(NativeV10MailDraftDenied):
            core.mail_drafts.create(**self.draft())
        with self.assertRaises(NativeV10MailDraftDenied):
            core.mail_drafts.discard(draft_id=id,expected_revision=1)
        with sqlite3.connect(self.db) as db:
            row=db.execute(
                "SELECT payload_ciphertext FROM v10_core_mail_drafts WHERE id=?",
                (id,),
            ).fetchone()
        self.assertIsNotNone(row)
        self.assertNotIn(b"UNIQUE-FIXTURE-CONTENT",row[0])

    def test_other_project_and_actor_cannot_see_own_draft_or_reuse_access(self):
        original=self.core()
        created=original.mail_drafts.create(**self.draft())
        for wrong in (
            self.core(actor="different-owner"),
            self.core(tenant="different-project"),
        ):
            self.assertEqual(wrong.mail_drafts.list()["drafts"],[])
            with self.assertRaises(NativeV10MailDraftDenied):
                wrong.mail_drafts.get(draft_id=created["draft_id"])
            with self.assertRaises(NativeV10MailDraftDenied):
                wrong.mail_drafts.discard(
                    draft_id=created["draft_id"],expected_revision=1,
                )
        other=self.core(actor="different-owner")
        second=other.mail_drafts.create(**self.draft())
        self.assertNotEqual(second["draft_id"],created["draft_id"])
        self.assertEqual(len(original.mail_drafts.list()["drafts"]),1)

    def test_original_global_account_optin_disabled_has_no_draft_tool_or_object(self):
        core=self.core(operator=False)
        self.assertIsNone(core.mail_drafts)
        self.assertFalse(core.status()["native_encrypted_drafts_enabled"])
        self.assertFalse((self.private/"v10-mail-drafts-fernet.key").exists())

    def test_invalid_sender_recipient_header_or_message_rejected_before_any_insert(self):
        core=self.core()
        errors=[
            self.draft(account_id="nonexisting-account"),
            self.draft(to=["bad\r\nBcc: sneaky@example.test"]),
            self.draft(to=["not-an-email"]),
            self.draft(to=[]),
            self.draft(subject="Good\r\nBcc:bad"),
            self.draft(subject=""),
            self.draft(text_body="",html_body=""),
            self.draft(idempotency_key="short"),
            self.draft(bcc=["reader@example.test"]),
            self.draft(to=["reader@example.test"]*51),
            self.draft(text_body="x"*200001),
        ]
        for data in errors:
            with self.subTest(data=list(data),idx=len(errors)):
                with self.assertRaises((NativeV10MailDraftDenied,PermissionError)):
                    core.mail_drafts.create(**data)
        self.assertEqual(core.mail_drafts.list()["drafts"],[])

    def test_unavailable_original_key_blocks_restart_no_silent_rekey_or_loss(self):
        core=self.core()
        created=core.mail_drafts.create(**self.draft())
        key=self.private/"v10-mail-drafts-fernet.key"
        key.unlink()
        with self.assertRaises(NativeV10MailDraftDenied):
            self.core()
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_mail_drafts"
            ).fetchone()[0],1)
        self.assertFalse(key.exists())
        self.assertIsNotNone(created["draft_id"])

    def test_corrupted_ciphertext_and_dangerous_key_permissions_fail_closed(self):
        core=self.core()
        created=core.mail_drafts.create(**self.draft())
        with sqlite3.connect(self.db) as db:
            db.execute(
                "UPDATE v10_core_mail_drafts SET payload_ciphertext=? WHERE id=?",
                (b"tampered-ciphertext",created["draft_id"]),
            )
        with self.assertRaises(NativeV10MailDraftDenied):
            core.mail_drafts.get(draft_id=created["draft_id"])
        key=self.private/"v10-mail-drafts-fernet.key"
        key.chmod(0o644)
        with self.assertRaises(NativeV10MailDraftDenied):
            self.core()
        key.chmod(0o600)

    def test_real_mcp_sdk_operator_draft_create_get_revise_discard_never_send(self):
        from mcp import ClientSession,StdioServerParameters
        from mcp.client.stdio import stdio_client
        settings=self.core().settings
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
        def decode(result):
            self.assertFalse(result.is_error)
            return json.loads(next(
                x.text for x in result.content
                if getattr(x,"type","")=="text"
            ))
        async def run():
            async with stdio_client(params) as (read,write):
                async with ClientSession(read,write) as session:
                    await session.initialize()
                    tools=await session.list_tools()
                    names={t.name for t in tools.tools}
                    self.assertIn("postmaster_mail_suppression_check",names)
                    self.assertEqual(len(names),24)
                    for name in (
                        "postmaster_mail_draft_create",
                        "postmaster_mail_draft_list",
                        "postmaster_mail_draft_get",
                        "postmaster_mail_draft_preview_mime",
                        "postmaster_mail_draft_revise",
                        "postmaster_mail_draft_discard",
                    ):
                        self.assertIn(name,names)
                    created=decode(await session.call_tool(
                        "postmaster_mail_draft_create",
                        arguments=self.draft(),
                    ))
                    draft_id=created["draft_id"]
                    self.assertFalse(created["smtp_send_possible"])
                    existing=decode(await session.call_tool(
                        "postmaster_mail_draft_get",
                        arguments={"draft_id":draft_id},
                    ))
                    self.assertEqual(
                        existing["message"]["text_body"],
                        "Private native v10 draft text: UNIQUE-FIXTURE-CONTENT",
                    )
                    mime=decode(await session.call_tool(
                        "postmaster_mail_draft_preview_mime",
                        arguments={"draft_id":draft_id},
                    ))
                    self.assertFalse(mime["smtp_send_possible"])
                    self.assertFalse(mime["smtp_send_authorized"])
                    self.assertEqual(mime["bcc_recipient_count"],1)
                    self.assertEqual(len(mime["mime_sha256"]),64)
                    self.assertNotIn("Bcc:",mime["mime_text_excerpt"])
                    self.assertNotIn("hidden@example.test",mime["mime_text_excerpt"])
                    listed=decode(await session.call_tool(
                        "postmaster_mail_draft_list",arguments={},
                    ))
                    self.assertEqual(len(listed["drafts"]),1)
                    update=decode(await session.call_tool(
                        "postmaster_mail_draft_revise",
                        arguments={
                            "draft_id":draft_id,"expected_revision":1,
                            **{k:v for k,v in self.draft(
                                text_body="Native revised over real SDK",
                            ).items() if k!="idempotency_key"},
                        },
                    ))
                    self.assertEqual(update["revision"],2)
                    tombstone=decode(await session.call_tool(
                        "postmaster_mail_draft_discard",
                        arguments={"draft_id":draft_id,"expected_revision":2},
                    ))
                    self.assertEqual(tombstone["state"],"discarded")
                    again=await session.call_tool(
                        "postmaster_mail_draft_get",
                        arguments={"draft_id":draft_id},
                    )
                    self.assertTrue(again.is_error)
        asyncio.run(run())
        self.assertTrue(self.db.is_file())


if __name__=="__main__":
    unittest.main()
