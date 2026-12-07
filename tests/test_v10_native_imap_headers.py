"""IMAP native v10: real old v9 Fernet credentials, fake TLS EXAMINE PEEK.

The fixture uses the ACTUAL original v9 MailAccountStore encrypted
credential and fully pinned data+code migration, not synthetic plain
environment values. NO real IMAP/SMTP endpoint or network is contacted.
"""
from __future__ import annotations

import os
from pathlib import Path
import socket
import sqlite3
import sys
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"scripts"))
sys.path.insert(0,str(ROOT/"tests"))

from postmaster.v10_core_standalone import (
    NativeV10Core,NativeV10CoreSettings,NativeV10CoreDenied,
)
from postmaster.v10_core_imap_headers import (
    NativeV10ImapHeaderRead,NativeV10ImapHeaderDenied,
    _pinned_imap_connection,
)
from test_v10_full_real_app_upgrade_pipeline import (
    CompleteOriginalStateToCandidateUpgrade,
)
from v10_migration_safety import verify_backup


class FakeOriginalIMAP:
    """Only login, readonly EXAMINE, PEEK FETCH and logout are allowed."""
    def __init__(self,expect_password="private-fixture-imap-SECRET"):
        self.calls=[]
        self.expect_password=expect_password

    def login(self,username,password):
        self.calls.append(("login",username))
        if username!="user@example.test" or password!=self.expect_password:
            raise AssertionError("actual v9 Fernet IMAP credentials not restored")
        return "OK",[b"logged in"]

    def select(self,mailbox,readonly=False):
        self.calls.append(("select",mailbox,readonly))
        if not readonly or mailbox!="INBOX":
            raise AssertionError("client attempted IMAP write-capable SELECT")
        return "OK",[b"2"]

    def fetch(self,sequence,query):
        self.calls.append(("fetch",sequence,query))
        if (
            sequence!="1:2"
            or query!="(UID BODY.PEEK[HEADER.FIELDS (FROM DATE SUBJECT MESSAGE-ID)])"
        ):
            raise AssertionError("unapproved body/seen/network IMAP command")
        h1=(
            b"From: Sender <alice@example.test>\r\n"
            b"Subject: Weekly message https://tracking.example.test/pixel?id=abc\r\n"
            b"Date: Mon, 07 Dec 2026 10:00:00 +0000\r\n"
            b"Message-ID: <mail-1@example.test>\r\n\r\n"
        )
        h2=(
            b"From: Bob <bob@example.test>\r\n"
            b"Subject: =?utf-8?b?Q2FmZsOoIGFnZ2lvcm5hbWVudG8=?=\r\n"
            b"Date: Mon, 07 Dec 2026 10:01:00 +0000\r\n"
            b"Message-ID: <mail-2@example.test>\r\n\r\n"
        )
        return "OK",[
            (b'1 (UID 100 BODY[HEADER.FIELDS (FROM DATE SUBJECT MESSAGE-ID)]',h1),
            (b'2 (UID 101 BODY[HEADER.FIELDS (FROM DATE SUBJECT MESSAGE-ID)]',h2),
            b")",
        ]

    def logout(self):
        self.calls.append(("logout",))
        return "BYE",[b"closed"]


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "IMAP original Fernet and private v10 runtime require nonroot")
class NativeV10IMAPHeaderBridgeTests(unittest.TestCase):
    def setUp(self):
        f=CompleteOriginalStateToCandidateUpgrade(
            "test_complete_real_app_snapshot_staging_config_and_rollback_gate"
        )
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.prepare_all()
        self.f=f
        self.private=f.original.root/"imap-header-only-native-core"
        self.private.mkdir(mode=0o700)

    def core(self,*,host=None,operator=True):
        f=self.f
        return NativeV10Core(settings=NativeV10CoreSettings(
            mode="upgrade",staged=f.stage,candidate_environment=f.new_env,
            original_backup=f.original.backup,original_environment=f.old_env,
            rollback_rehearsal=f.rollback,pinned_manifest_sha256=f.original.pin,
            broker_db=self.private/"broker.sqlite",
            runtime_uid=os.geteuid(),principal_id="original-owner",
            tenant_id="original-project",
            operator_mail_metadata_allowed=operator,
            operator_imap_exact_host=host,
        ))

    def fake_reader(self,*,host="imap.example.test"):
        core=self.core()
        fake=FakeOriginalIMAP()
        reader=NativeV10ImapHeaderRead(
            reader=core.migrated,caller=core._caller,
            operator_exact_host=host,
            transport_factory=lambda given_host,given_port: (
                fake if (given_host,given_port)==("imap.example.test",993)
                else (_ for _ in ()).throw(
                    AssertionError("unapproved original TLS endpoint")
                )
            ),
        )
        return core,reader,fake

    def test_real_v9_account_credential_readonly_examine_peek_no_tracking_links(self):
        core,reader,fake=self.fake_reader()
        result=reader.recent_headers(
            account_id="migration-mail-account",limit=10,
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["total_exists"],2)
        self.assertEqual([x["uid"] for x in result["headers"]],["100","101"])
        self.assertEqual(result["mailbox"],"INBOX")
        self.assertTrue(result["read_only_examine"])
        self.assertTrue(result["body_peek_headers_only"])
        self.assertTrue(result["no_message_body_or_remote_content_fetched"])
        self.assertTrue(result["no_email_marked_seen_by_this_client"])
        self.assertFalse(result["smtp_send_possible"])
        self.assertIn("[remote-link-hidden]",result["headers"][0]["subject"])
        self.assertNotIn("https://",str(result))
        self.assertEqual([x[0] for x in fake.calls],
                         ["login","select","fetch","logout"])
        self.assertEqual(fake.calls[1],("select","INBOX",True))
        self.assertTrue(verify_backup(self.f.original.backup)["ok"])
        # The original v9 credential is NEVER emitted by any tool reply.
        self.assertNotIn("private-fixture-imap-SECRET",str(result))
        self.assertNotIn("private-fixture-smtp-SECRET",str(result))

    def test_default_native_core_does_not_load_or_connect_imap(self):
        with patch("socket.socket",side_effect=AssertionError(
            "no socket in default native Core startup"
        )):
            core=self.core()
            self.assertIsNone(core.imap_headers)
            self.assertFalse(core.status()["explicit_imap_header_read_enabled"])
            self.assertFalse(core.status()["imap_mail_body_download_enabled"])
        with self.assertRaises(NativeV10CoreDenied):
            self.core(host="imap.example.test",operator=False)

    def test_imap_host_must_match_exact_original_admin_allowed_hostname(self):
        core=self.core()
        with self.assertRaises(NativeV10ImapHeaderDenied):
            NativeV10ImapHeaderRead(
                reader=core.migrated,caller=core._caller,
                operator_exact_host="other.example.test",
                transport_factory=lambda h,p: (_ for _ in ()).throw(
                    AssertionError("must not connect wrong original host")
                ),
            ).recent_headers(account_id="migration-mail-account")
        for host in ("127.0.0.1","LOCALHOST","imap.example.test:993",
                     "imap.example.test/../../", "http://imap.example.test"):
            with self.subTest(host=host):
                with self.assertRaises((NativeV10ImapHeaderDenied,
                                        NativeV10CoreDenied)):
                    self.core(host=host) if host=="LOCALHOST" else NativeV10ImapHeaderRead(
                        reader=core.migrated,caller=core._caller,
                        operator_exact_host=host,
                    )

    def test_invalid_original_frozen_key_denies_no_rekey_and_no_smtp(self):
        core,reader,fake=self.fake_reader()
        key=self.f.stage/"data"/"mail_accounts.key"
        original=key.read_bytes()
        key.write_bytes(b"bad")
        with self.assertRaises(NativeV10ImapHeaderDenied):
            reader.recent_headers(account_id="migration-mail-account")
        self.assertEqual(fake.calls,[])
        key.write_bytes(original)

    def test_unrecognized_disabled_account_or_unsupported_tls_never_connect(self):
        core,reader,fake=self.fake_reader()
        with self.assertRaises(NativeV10ImapHeaderDenied):
            reader.recent_headers(account_id="other-global-account")
        self.assertEqual(fake.calls,[])
        with sqlite3.connect(self.f.stage/"data"/"mail_accounts.db") as db:
            db.execute("UPDATE mail_accounts SET imap_security='plain'")
        with self.assertRaises(NativeV10ImapHeaderDenied):
            reader.recent_headers(account_id="migration-mail-account")
        self.assertEqual(fake.calls,[])

    def test_external_dns_non_public_or_mixed_private_ips_denied(self):
        fake_result=[
            (socket.AF_INET,socket.SOCK_STREAM,socket.IPPROTO_TCP,
             "",("127.0.0.1",993)),
        ]
        with patch("socket.getaddrinfo",return_value=fake_result),patch(
            "socket.create_connection",side_effect=AssertionError("egress denied"),
        ):
            with self.assertRaises(NativeV10ImapHeaderDenied):
                _pinned_imap_connection("imap.example.test",993)
        mixed=[
            (socket.AF_INET,socket.SOCK_STREAM,socket.IPPROTO_TCP,
             "",("9.9.9.9",993)),
            (socket.AF_INET,socket.SOCK_STREAM,socket.IPPROTO_TCP,
             "",("10.0.0.2",993)),
        ]
        with patch("socket.getaddrinfo",return_value=mixed),patch(
            "socket.create_connection",side_effect=AssertionError("rebinding denied"),
        ):
            with self.assertRaises(NativeV10ImapHeaderDenied):
                _pinned_imap_connection("imap.example.test",993)

    def test_no_arbitrary_mailbox_header_count_or_invalid_account_id(self):
        core,reader,fake=self.fake_reader()
        for limit in (0,21,True,-1,"5"):
            with self.subTest(limit=limit):
                with self.assertRaises(NativeV10ImapHeaderDenied):
                    reader.recent_headers(
                        account_id="migration-mail-account",limit=limit,
                    )
        for account in ("../../mail_accounts.db","bad\r\nLOGOUT",""):
            with self.assertRaises(NativeV10ImapHeaderDenied):
                reader.recent_headers(account_id=account)
        self.assertEqual(fake.calls,[])

    def test_header_bytes_are_bounded_and_no_body_or_fetch_all(self):
        core,reader,fake=self.fake_reader()
        fake.fetch=lambda sequence,query: (
            "OK",[(b"1 (UID 55",b"From: X\r\nSubject: "+b"Z"*32769)]
        )
        with self.assertRaises(NativeV10ImapHeaderDenied):
            reader.recent_headers(account_id="migration-mail-account")
        self.assertIn(("logout",),fake.calls)


if __name__=="__main__":
    unittest.main()
