"""True original nine-service signed v9→v10 cached mailbox fourth Core tool.

Offline, nonroot, network-disabled, original 8 SQLite + SHA256 FileStore
copies. The actual first-party v9 MailboxCacheStore on PRIVATE candidate
seeds a disposable cached UID; only an independently HMAC-signed original
account→Access JWT binding may read it through the ORIGINAL FastMCP app.
No SMTP/IMAP sync, credentials or provider network are allowed.
"""
from __future__ import annotations

import asyncio
import os
from pathlib import Path
import tempfile
import unittest

import httpx

from postmaster.mailbox_cache_v963 import MailboxCacheStore
from test_v10_actual_original_three_domain_signed_core_runtime import (
    RealOriginalThreeDomainSignedCoreIntegrationTests,
)
from test_v10_core_mcp_asgi_real_sdk import ORIGIN
from v10_original_signed_mailbox_read_core import (
    OriginalV10MailboxCoreDenied,
    approve_original_v10_mailbox_accounts_by_host,
)


class RealOriginalSignedMailboxCoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        RealOriginalThreeDomainSignedCoreIntegrationTests.setUpClass()

    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("mandatory source-staged original mail cache needs networkless nonroot CI")
        fixture=RealOriginalThreeDomainSignedCoreIntegrationTests(
            "test_one_host_assembles_all_three_real_original_writable_domains"
        )
        self.fixture=fixture
        original_open=fixture.open_core
        self.host_key=os.urandom(32)
        self.account=None
        self.manifest=None

        # The host approval is one-shot and MUST exist BEFORE creating
        # any source-migrated writable Core/FileStore constructors.
        def approved_open(**changes):
            if self.manifest is None:
                source=fixture.original.file_store
                root=source._mount._stage.parents[1]/"candidate-mailbox-account-adoption"
                # Pick the REAL immutable v9 account ID, not an arbitrary
                # test principal or a newly invented cache-only account.
                record=source._mount._stores["mail_accounts"].connection.execute(
                    "SELECT id FROM mail_accounts ORDER BY id LIMIT 1"
                ).fetchone()
                fixture.assertIsNotNone(record)
                self.account=record[0]
                with fixture.assertRaises(OriginalV10MailboxCoreDenied):
                    approve_original_v10_mailbox_accounts_by_host(
                        source=source,root=root,host_key=self.host_key,
                        bindings=[{
                            "signed_principal":fixture.sdk.fixture.admin_principal,
                            "signed_tenant":"tenant-a",
                            "account_id":"nonexistent-original-v9-account-999",
                        }],
                        explicit_development_opt_in=True,
                    )
                fixture.assertFalse(root.exists())
                self.multi=self._testMethodName=="test_hmac_account_binding_corruption_revokes_ALL_signed_core_domains"
                bindings=[{
                    "signed_principal":fixture.sdk.fixture.admin_principal,
                    "signed_tenant":"tenant-a","account_id":self.account,
                }]
                if self.multi:
                    other=source._mount._stores["mail_accounts"].connection.execute(
                        "SELECT id FROM mail_accounts WHERE id!=? ORDER BY id LIMIT 1",(self.account,)
                    ).fetchone()
                    fixture.assertIsNotNone(other)
                    bindings.append({**bindings[0],"account_id":other[0]})
                    with fixture.assertRaises(OriginalV10MailboxCoreDenied):
                        approve_original_v10_mailbox_accounts_by_host(
                            source=source,root=root,host_key=self.host_key,bindings=bindings,
                            explicit_development_opt_in=True)
                    fixture.assertFalse(root.exists())
                self.manifest=approve_original_v10_mailbox_accounts_by_host(
                    source=source,root=root,host_key=self.host_key,bindings=bindings,
                    explicit_development_opt_in=True,multi_account_by_host=self.multi,
                )
                fixture.addCleanup(self.manifest.close)
            changes.setdefault("approved_mailbox_accounts_by_host",self.manifest)
            if self.multi:changes["approved_native_catalog_by_host"]=True
            return original_open(**changes)

        fixture.open_core=approved_open
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.assertIsNotNone(fixture.runtime.mailbox)
        self.assertEqual(fixture.runtime.mailbox_approval,self.manifest)
        self.assertTrue(fixture.runtime.recheck_by_host()[
            "original_readonly_cached_mailbox_core_enabled"
        ])
        self.assertFalse(fixture.runtime.recheck_by_host()[
            "original_live_IMAP_or_mail_send_enabled"
        ])
        # Seed candidate-only mailbox bytes through the canonical original
        # first-party CacheStore, never through an IMAP worker/network or
        # source v9 fixture. Core itself uses a read-only subclass.
        native=MailboxCacheStore(fixture.runtime.mailbox.reader.db_path)
        native.replace_mailboxes(
            self.account,[{"name":"INBOX","role":"received","flags":[]},
                          {"name":"Fixture Archive A","role":"archive","flags":[]}],
            synced_at="2030-01-01T00:00:00+00:00",
        )
        native.upsert_header(
            account_id=self.account,mailbox="INBOX",uid="203",
            uidvalidity=101,
            row={
                "message_id":"<original-migrated-203@example.invalid>",
                "date":"2030-01-01T00:00:00+00:00",
                "from":"Private Sender <private@example.invalid>",
                "to":"Private Recipient <recipient@example.invalid>",
                "subject":"Source-migrated private mailbox subject",
            },
            flags=[],size_bytes=128,header_bytes=b"test-original-cache-private-203",
        )
        # A second ORIGINAL v9 account is intentionally populated in the
        # SAME private CacheStore to catch cross-account query/filter leaks.
        other=fixture.original.file_store._mount._stores["mail_accounts"].connection.execute(
            "SELECT id FROM mail_accounts WHERE id!=? ORDER BY id LIMIT 1",
            (self.account,),
        ).fetchone()
        self.assertIsNotNone(other)
        self.other_account=other[0]
        self.assertNotEqual(self.other_account,self.account)
        native.replace_mailboxes(
            self.other_account,[{"name":"INBOX","role":"received","flags":[]},
                                {"name":"Fixture Archivio B","role":"archive","flags":[]}],
            synced_at="2030-01-01T00:00:00+00:00",
        )
        native.upsert_header(
            account_id=self.other_account,mailbox="INBOX",uid="204",
            uidvalidity=202,
            row={
                "message_id":"<foreign-original-account-204@example.invalid>",
                "date":"2030-01-02T00:00:00+00:00",
                "from":"Other Sender <other@example.invalid>",
                "to":"Other Recipient <other2@example.invalid>",
                "subject":"MUST-NOT-LEAK-OTHER-ORIGINAL-MAIL-ACCOUNT",
            },
            flags=[],size_bytes=128,header_bytes=b"foreign-synthetic-source-cache",
        )
        # The same IMAP UID is meaningful only inside its account/mailbox.
        native.upsert_header(
            account_id=self.other_account,mailbox="INBOX",uid="203",
            uidvalidity=202,
            row={
                "message_id":"<other-same-uid-203@example.invalid>",
                "date":"2030-01-03T00:00:00+00:00",
                "from":"Other Sender <other@example.invalid>",
                "to":"Other Recipient <other2@example.invalid>",
                "subject":"OTHER-ACCOUNT-SAME-UID-203",
            },
            flags=[],size_bytes=128,header_bytes=b"other-account-same-uid-203",
        )
        # Provider folder names may differ for the same logical role.
        # These fixture-only archive names cannot collide with original rows.
        for account,folder,day in (
            (self.account,"Fixture Archive A",4),
            (self.other_account,"Fixture Archivio B",5),
        ):
            native.upsert_header(
                account_id=account,mailbox=folder,uid="301",uidvalidity=301,
                row={"message_id":f"<archive-{day}@example.invalid>",
                     "date":f"2030-01-0{day}T00:00:00+00:00",
                     "subject":"Fixture shared logical archive"},
                flags=[],size_bytes=128,header_bytes=b"fixture-logical-archive",
            )
        native.store_body(
            self.account,"INBOX","203",
            b"From: Private Sender <private@example.invalid>\r\n"
            b"To: Private Recipient <recipient@example.invalid>\r\n"
            b"Subject: Source-migrated private mailbox subject\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"First-party private original mail body, no IMAP egress.\r\n"
            b"<script>fixture-unsafe-mail</script><img src=https://example.invalid/pixel>",
            truncated=False,
        )

    @staticmethod
    async def rpc(client,name,args,headers,ident):
        return await client.post("/mcp",headers=headers,json={
            "jsonrpc":"2.0","id":ident,"method":"tools/call",
            "params":{"name":name,"arguments":args},
        })

    def run_http(self,fun):
        fixture=self.fixture
        async def run():
            async with fixture.runtime.original_app.router.lifespan_context(
                fixture.runtime.original_app
            ):
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=fixture.runtime.app),
                    base_url=ORIGIN,trust_env=False,
                    timeout=httpx.Timeout(30.0),
                ) as client:
                    await fun(client)
        asyncio.run(run())

    def test_signed_original_mailbox_folders_messages_and_body_only_approved_account(self):
        fixture=self.fixture
        with self.assertRaises(OriginalV10MailboxCoreDenied):
            # A second host approval must not silently overwrite the
            # original signed account mapping.
            approve_original_v10_mailbox_accounts_by_host(
                source=fixture.original.file_store,
                root=self.manifest.path.parent,host_key=self.host_key,
                bindings=[{
                    "signed_principal":"someone-else",
                    "signed_tenant":"tenant-a",
                    "account_id":self.account,
                }],
                explicit_development_opt_in=True,
            )
        async def run(client):
            headers=fixture.headers
            folder=await self.rpc(client,"v10_core_mailbox",{
                "action":"folders",
            },headers,601)
            self.assertEqual(folder.status_code,200,folder.text[:200])
            self.assertIn("INBOX",folder.text)
            listing=await self.rpc(client,"v10_core_mailbox",{
                "action":"messages","mailbox":"INBOX",
            },headers,602)
            self.assertEqual(listing.status_code,200,listing.text[:200])
            self.assertIn("Source-migrated private mailbox subject",listing.text)
            self.assertNotIn("First-party private original mail body",listing.text)
            self.assertNotIn("MUST-NOT-LEAK-OTHER-ORIGINAL-MAIL-ACCOUNT",listing.text)
            detail=await self.rpc(client,"v10_core_mailbox",{
                "action":"message","mailbox":"INBOX","uid":"203",
            },headers,603)
            self.assertEqual(detail.status_code,200,detail.text[:200])
            self.assertIn("First-party private original mail body",detail.text)
            self.assertNotIn("body_html",detail.text)
            guessed=await self.rpc(client,"v10_core_mailbox",{
                "action":"message","mailbox":"INBOX","uid":"204",
            },headers,6031)
            self.assertEqual(guessed.status_code,200,guessed.text[:200])
            self.assertNotIn("MUST-NOT-LEAK-OTHER-ORIGINAL-MAIL-ACCOUNT",guessed.text)
            forged={**headers,"Cf-Access-Jwt-Assertion":
                     fixture.sdk.fixture.sign(subject="unapproved-other-owner")}
            other=await self.rpc(client,"v10_core_mailbox",{
                "action":"messages","mailbox":"INBOX",
            },forged,604)
            self.assertNotIn("Source-migrated private mailbox subject",other.text)
            explicit=await self.rpc(client,"v10_core_mailbox",{
                "action":"messages","mailbox":"INBOX","account_id":self.account,
            },headers,605)
            self.assertEqual(explicit.status_code,200,explicit.text[:200])
            self.assertIn("Source-migrated private mailbox subject",explicit.text)
            denied=await self.rpc(client,"v10_core_mailbox",{
                "action":"messages","mailbox":"INBOX","account_id":self.other_account,
            },headers,6051)
            # The original direct ingress refuses forged account selectors
            # before SDK decoding; progressive nested calls still use the
            # native operation error contract and repeat the same ACL.
            self.assertEqual(denied.status_code,403,denied.text[:200])
            self.assertNotIn("MUST-NOT-LEAK-OTHER-ORIGINAL-MAIL-ACCOUNT",denied.text)
            for unauthorized in ("nonexistent-fixture-account",{"id":self.account},123):
                refused=await self.rpc(client,"v10_core_mailbox",{
                    "action":"messages","mailbox":"INBOX","account_id":unauthorized,
                },headers,6053)
                self.assertEqual(refused.status_code,403,refused.text[:200])
                self.assertNotIn("Source-migrated private mailbox subject",refused.text)
            aggregate=await self.rpc(client,"v10_core_mailbox",{
                "action":"aggregate","folder_role":"received",
            },headers,6052)
            self.assertEqual(aggregate.status_code,200)
            self.assertIn("Source-migrated private mailbox subject",aggregate.text)
            self.assertNotIn("MUST-NOT-LEAK-OTHER-ORIGINAL-MAIL-ACCOUNT",aggregate.text)
            self.assertNotIn("OTHER-ACCOUNT-SAME-UID-203",aggregate.text)
            self.assertNotIn("First-party private original mail body",aggregate.text)
            for name,args in (
                ("v10_core_files",{"action":"list"}),
                ("v10_core_knowledge",{"action":"list"}),
                ("v10_core_projects_tasks",{"action":"projects"}),
            ):
                okay=await self.rpc(client,name,args,headers,606)
                self.assertEqual(okay.status_code,200,okay.text[:200])
        self.run_http(run)
        with self.assertRaises(OriginalV10MailboxCoreDenied):
            fixture.runtime.mailbox.reader._connect(read_only=False)
        fixture.untouched()

    def test_hmac_account_binding_corruption_revokes_ALL_signed_core_domains(self):
        fixture=self.fixture
        async def run(client):
            import json
            def decode(response):
                self.assertEqual(response.status_code,200,response.text[:200])
                r=response.json()["result"]
                self.assertFalse(r.get("isError"),str(r)[:200])
                return r.get("structuredContent") or json.loads(next(
                    c["text"] for c in r["content"] if c["type"]=="text"))
            url="/workspace/v10?section=mail&tab=inbox"
            no_auth=await client.get(url)
            self.assertEqual(no_auth.status_code,403)
            page=await client.get(url,headers=fixture.headers)
            self.assertEqual(page.status_code,200,page.text[:200])
            self.assertIn("All accounts",page.text)
            self.assertIn("Source-migrated private mailbox subject",page.text)
            self.assertIn("OTHER-ACCOUNT-SAME-UID-203",page.text)
            self.assertNotIn("First-party private original mail body",page.text)
            self.assertIn("no-store",page.headers["cache-control"])
            from urllib.parse import urlencode
            filtered=await client.get(url+"&"+urlencode({"account":self.account}),headers=fixture.headers)
            self.assertEqual(filtered.status_code,200,filtered.text[:200])
            self.assertIn("Source-migrated private mailbox subject",filtered.text)
            self.assertNotIn("OTHER-ACCOUNT-SAME-UID-203",filtered.text)
            forged=await client.get(url+"&account=unapproved-account",headers=fixture.headers)
            self.assertEqual(forged.status_code,403)
            self.assertNotIn("Source-migrated private mailbox subject",forged.text)
            # Same UID in two accounts, explicit selection and escaped
            # plain text body in the browser. No network or active content.
            detail_url=url+"&"+urlencode({"message_account":self.account,"mailbox":"INBOX","uid":"203"})
            message=await client.get(detail_url,headers=fixture.headers)
            self.assertEqual(message.status_code,200,message.text[:200])
            self.assertIn("First-party private original mail body",message.text)
            self.assertIn("&lt;script&gt;fixture-unsafe-mail&lt;/script&gt;",message.text)
            self.assertNotIn("<script>fixture-unsafe-mail",message.text)
            self.assertNotIn("<img src=https://example.invalid/pixel>",message.text)
            self.assertIn("Back to messages",message.text)
            self.assertIn("script-src 'none'",message.headers["content-security-policy"])
            other_detail=url+"&"+urlencode({"message_account":self.other_account,"mailbox":"INBOX","uid":"203"})
            other=await client.get(other_detail,headers=fixture.headers)
            self.assertEqual(other.status_code,200,other.text[:200])
            self.assertIn("OTHER-ACCOUNT-SAME-UID-203",other.text)
            self.assertNotIn("First-party private original mail body",other.text)
            for invalid,status in (
                (url+"&message_account=unapproved-account&mailbox=INBOX&uid=203",403),
                (url+"&message_account=unapproved-account",400),
                (detail_url+"&uid=204",400),
                (detail_url+"&"+urlencode({"account":self.other_account}),403),
            ):
                denied=await client.get(invalid,headers=fixture.headers)
                self.assertEqual(denied.status_code,status,denied.text[:200])
                self.assertNotIn("First-party private original mail body",denied.text)
            head=await client.head(detail_url,headers=fixture.headers)
            self.assertEqual(head.status_code,200)
            self.assertEqual(head.content,b"")
            catalog=decode(await self.rpc(client,"postmaster_catalog",{},fixture.headers,610))
            ops={op["operation_id"]:op for op in catalog["operations"]}
            async def call(op,arguments):
                return await self.rpc(client,"postmaster_execute",{
                    "operation_id":op,"arguments":arguments,
                    "expected_schema_digest":ops[op]["schema_digest"],
                },fixture.headers,611)
            accounts=decode(await call("mail.accounts",{}))
            self.assertEqual({a["account_id"] for a in accounts["accounts"]},
                             {self.account,self.other_account})
            ambiguous=await call("mail.messages",{"mailbox":"INBOX"})
            self.assertTrue(ambiguous.json()["result"].get("isError"))
            initial=decode(await call("mail.messages",{"mailbox":"INBOX","account_id":self.account}))
            self.assertEqual(initial["account_id"],self.account)
            self.assertIn("Source-migrated private mailbox subject",str(initial))
            self.assertNotIn("MUST-NOT-LEAK-OTHER-ORIGINAL-MAIL-ACCOUNT",str(initial))
            second=decode(await call("mail.messages",{"mailbox":"INBOX","account_id":self.other_account}))
            self.assertEqual(second["account_id"],self.other_account)
            self.assertIn("MUST-NOT-LEAK-OTHER-ORIGINAL-MAIL-ACCOUNT",str(second))
            self.assertNotIn("Source-migrated private mailbox subject",str(second))
            first_detail=decode(await call("mail.message",{
                "mailbox":"INBOX","uid":"203","account_id":self.account}))
            second_detail=decode(await call("mail.message",{
                "mailbox":"INBOX","uid":"203","account_id":self.other_account}))
            self.assertIn("First-party private original mail body",str(first_detail))
            self.assertNotIn("First-party private original mail body",str(second_detail))
            self.assertIn("OTHER-ACCOUNT-SAME-UID-203",str(second_detail))
            denied=await call("mail.message",{"mailbox":"INBOX","uid":"203","account_id":"unapproved-account"})
            self.assertTrue(denied.json()["result"].get("isError"))
            all_mail=decode(await call("mail.aggregate",{"folder_role":"received"}))
            # The frozen v9 source may contain other cached rows. Check
            # our known fixtures in their global date order, not a guessed
            # total of the entire original database.
            fixtures=[(r["account_id"],r["uid"]) for r in all_mail["messages"]
                      if r["subject"] in {"Source-migrated private mailbox subject",
                         "MUST-NOT-LEAK-OTHER-ORIGINAL-MAIL-ACCOUNT","OTHER-ACCOUNT-SAME-UID-203"}]
            self.assertEqual(fixtures,[(self.other_account,"203"),
                                      (self.other_account,"204"),(self.account,"203")])
            archive=decode(await call("mail.aggregate",{
                "folder_role":"archive","subject":"Fixture shared logical archive"}))
            self.assertEqual(archive["total"],2)
            self.assertEqual([(r["account_id"],r["mailbox"],r["uid"]) for r in archive["messages"]],
                             [(self.other_account,"Fixture Archivio B","301"),
                              (self.account,"Fixture Archive A","301")])
            self.assertNotIn("First-party private original mail body",str(all_mail))
            filtered=decode(await call("mail.aggregate",{
                "folder_role":"received","account_id":self.account,
                "subject":"Source-migrated private mailbox subject"}))
            self.assertEqual(filtered["total"],1)
            self.assertEqual(filtered["messages"][0]["account_id"],self.account)
            search=decode(await call("mail.aggregate",{"folder_role":"received","subject":"SAME-UID"}))
            self.assertEqual(search["total"],1)
            self.assertEqual(search["messages"][0]["account_id"],self.other_account)
            empty=decode(await call("mail.aggregate",{"folder_role":"drafts"}))
            self.assertEqual(empty["total"],0)
            for bad in ({"folder_role":"received","account_id":"unapproved-account"},
                        {"folder_role":"received","account_mailboxes":[[self.other_account,"INBOX"]]},
                        {"folder_role":"received","mailbox":"INBOX"}):
                result=await call("mail.aggregate",bad)
                self.assertTrue(result.json()["result"].get("isError"),result.text[:200])
            # A signed host-account mapping that disappears or changes
            # invalidates the entire original ASGI/MCP Core immediately.
            self.manifest.path.write_bytes(
                self.manifest.path.read_bytes()+b"tamper"
            )
            for target in (url,detail_url):
                blocked=await client.get(target,headers=fixture.headers)
                self.assertEqual(blocked.status_code,503)
                self.assertNotIn("Source-migrated private mailbox subject",blocked.text)
            for name,args in (
                ("v10_core_mailbox",{"action":"folders"}),
                ("v10_core_files",{"action":"list"}),
                ("v10_core_knowledge",{"action":"list"}),
                ("v10_core_projects_tasks",{"action":"projects"}),
            ):
                denied=await self.rpc(client,name,args,fixture.headers,612)
                self.assertEqual(denied.status_code,503,denied.text[:200])
        self.run_http(run)
        fixture.untouched()


if __name__=="__main__":
    unittest.main()
