"""Original nine-service source-backed KnowledgeStore after-commit event proof.

True private original-v9→v10 KnowledgeStore+FTS5+revisions, same sqlite3
connection and WAL transaction. The new host HMAC event is stored in the
original knowledge_audit details_json, adding ZERO database tables/files.
Real signed Access JWT/ASGI/FastMCP binds historical owner+group scope,
never an untrusted guest claim. No plugin dispatch, SMTP or networking.
"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import ssl
import tempfile
import unittest

import httpx

from test_v10_actual_original_three_domain_signed_core_runtime import (
    RealOriginalThreeDomainSignedCoreIntegrationTests,
)
from test_v10_core_mcp_asgi_real_sdk import HOST
from v10_container_real_loopback_tls_core import _make_ephemeral_tls
from v10_original_knowledge_atomic_event_journal import (
    OriginalV10KnowledgeEventDenied,
    OriginalV10KnowledgeAtomicEventJournal,
)
from v10_original_first_working_knowledge_runtime import (
    OriginalV10WorkingKnowledgeDenied,
)
from v10_original_mutable_generation_recovery import (
    load_original_clean_mutable_generation_by_host,
)
from v10_original_three_domain_loopback_tls_host import (
    OriginalV10MutableCoreLoopbackTLS,
)
from v10_original_three_domain_signed_core_runtime import (
    OriginalV10ThreeDomainCoreDenied,
)


class RealOriginalKnowledgeAtomicEventJournalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        RealOriginalThreeDomainSignedCoreIntegrationTests.setUpClass()

    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("mandatory real original nine-service nonroot offline WAL events")
        fixture=RealOriginalThreeDomainSignedCoreIntegrationTests(
            "test_one_host_assembles_all_three_real_original_writable_domains"
        )
        self.fixture=fixture
        self.key=os.urandom(32)
        original_open=fixture.open_core

        def signed_open(**changes):
            changes.setdefault("approved_original_knowledge_event_host_key",self.key)
            return original_open(**changes)

        fixture.open_core=signed_open
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.assertIsNotNone(fixture.runtime.knowledge.event_journal)
        status=fixture.runtime.recheck_by_host()
        self.assertTrue(status[
            "original_knowledge_same_SQLite_signed_after_commit_events"
        ])
        self.assertEqual(
            fixture.runtime.knowledge.event_journal.audit_all()[
                "original_first_party_atomic_signed_event_count"
            ],0,
        )
        self.assertFalse(status["legacy_smtp_and_automatic_worker_allowed"])

    @staticmethod
    async def rpc(client,name,args,headers,ident):
        return await client.post("/mcp",headers=headers,json={
            "jsonrpc":"2.0","id":ident,"method":"tools/call",
            "params":{"name":name,"arguments":args},
        })

    def status(self):
        return self.fixture.runtime.knowledge.event_journal.audit_all()

    def test_real_signed_MCP_original_Knowledge_create_update_delete_same_WAL_as_three_HMAC_events(self):
        f=self.fixture
        owner=f.sdk.fixture.admin_principal
        async def run(client):
            create=await self.rpc(client,"v10_core_knowledge",{
                "action":"create","kind":"memory",
                "title":"PRIVATE Knowledge atomic v10 event title",
                "content":"MUST-NOT-BE-IN-EXTENSION-HMAC-PAYLOAD-BODY"+"😀"*3200,
            },f.headers,1601)
            self.assertEqual(create.status_code,200,create.text[:220])
            records=f.runtime.knowledge.knowledge.list_items(
                owner_id=owner,project_id="tenant-a",include_global=False,
            )
            created=next(x for x in records if
                         x["title"]=="PRIVATE Knowledge atomic v10 event title")
            self.assertEqual(self.status()["original_first_party_atomic_signed_event_count"],1)
            update=await self.rpc(client,"v10_core_knowledge",{
                "action":"update","item_id":created["id"],
                "expected_revision":1,
                "content":"MUST-NOT-BE-IN-EXTENSION-HMAC-UPDATED-BODY",
            },f.headers,1602)
            self.assertEqual(update.status_code,200,update.text[:220])
            self.assertEqual(self.status()["original_first_party_atomic_signed_event_count"],2)
            delete=await self.rpc(client,"v10_core_knowledge",{
                "action":"delete","item_id":created["id"],
                "expected_revision":2,
            },f.headers,1603)
            self.assertEqual(delete.status_code,200,delete.text[:220])
            self.assertEqual(self.status()["original_first_party_atomic_signed_event_count"],3)
            self.assertFalse(self.status()["actual_plugin_delivery_or_retry_allowed"])
            with f.runtime.knowledge.knowledge._conn(read_only=True) as db:
                rows=db.execute(
                    "SELECT details_json,action,item_id FROM knowledge_audit "
                    "WHERE actor='signed-core-mcp' ORDER BY id"
                ).fetchall()
                self.assertEqual(len(rows),3)
                for seq,row in enumerate(rows,1):
                    payload=json.loads(row["details_json"])
                    envelope=payload["_v10_signed_source_event"]
                    self.assertEqual(envelope["seq"],seq)
                    self.assertEqual(envelope["schema"],
                                     "postmaster.v10.original-private-knowledge-atomic-event-journal.v1")
                    self.assertNotIn("title",envelope)
                    self.assertNotIn("content",envelope)
                    self.assertNotIn("MUST-NOT",json.dumps(envelope))
            self.assertTrue(f.runtime.recheck_by_host()[
                "original_knowledge_same_SQLite_signed_after_commit_events"
            ])
        f.run_http(run)
        f.untouched()

    def test_direct_unauthenticated_Knowledge_write_ROLLS_BACK_and_tamper_revokes_other_core_domains(self):
        f=self.fixture
        old=self.status()
        store=f.runtime.knowledge.knowledge
        with self.assertRaises(OriginalV10WorkingKnowledgeDenied):
            store.create_item(
                kind="memory",owner_id=f.sdk.fixture.admin_principal,
                project_id="tenant-a",
                title="MUST-NOT-APPEAR-DIRECT-HOST-BYPASS",
                content="This user-data write has no verified JWT context",
                actor="signed-core-mcp",
            )
        self.assertFalse(any(
            r["title"]=="MUST-NOT-APPEAR-DIRECT-HOST-BYPASS"
            for r in store.list_items(
                owner_id=f.sdk.fixture.admin_principal,
                project_id="tenant-a",include_global=False,
            )
        ))
        self.assertEqual(self.status()["original_first_party_atomic_signed_event_count"],0)
        async def run(client):
            made=await self.rpc(client,"v10_core_knowledge",{
                "action":"create","kind":"skill",
                "title":"Verified before HMAC tampering",
                "content":"HMAC integrity without synthetic contact DB",
            },f.headers,1611)
            self.assertEqual(made.status_code,200,made.text[:250])
            self.assertEqual(self.status()["original_first_party_atomic_signed_event_count"],1)
            # A syntactically valid SQL edit that changes the native
            # Knowledge row but NOT its signed audit HMAC MUST still be
            # caught at Core admission, not merely when sealing blobs.
            with store._conn() as db:
                db.execute(
                    "UPDATE knowledge_items SET content=? WHERE title=?",
                    ("TAMPERED-CANONICAL-KNOWLEDGE-ROW",
                     "Verified before HMAC tampering"),
                )
            with self.assertRaises(OriginalV10KnowledgeEventDenied):
                self.status()
            with store._conn() as db:
                db.execute(
                    "UPDATE knowledge_items SET content=? WHERE title=?",
                    ("HMAC integrity without synthetic contact DB",
                     "Verified before HMAC tampering"),
                )
            self.assertEqual(self.status()[
                "original_first_party_atomic_signed_event_count"
            ],1)
            with store._conn() as db:
                db.execute(
                    "UPDATE knowledge_audit SET details_json='{}' "
                    "WHERE action='create' AND actor='signed-core-mcp'"
                )
            with self.assertRaises(OriginalV10KnowledgeEventDenied):
                self.status()
            for name,args in (
                ("v10_core_files",{"action":"list"}),
                ("v10_core_projects_tasks",{"action":"projects"}),
                ("v10_core_knowledge",{"action":"list"}),
            ):
                denied=await self.rpc(client,name,args,f.headers,1612)
                self.assertEqual(denied.status_code,503,denied.text[:220])
        f.run_http(run)
        f.untouched()

    def test_host_key_original_source_clean_HMAC_seal_new_Core_reboot_preserves_real_signed_event(self):
        f=self.fixture
        workspace=f.original.stage.signed.base.workspace
        gen={
            "source":f.original.file_store,
            "root_db":workspace/"candidate-derived-v10-sqlite",
            "root_blobs":workspace/"candidate-derived-v10-blobs",
            "journal":workspace/"candidate-mutable-generation-journal",
            "candidate":f.original.stage.candidate,
            "host_key":os.urandom(32),
            "explicit_development_opt_in":True,
        }
        temp=tempfile.TemporaryDirectory(
            dir="/tmp",prefix="v10-real-knowledge-event-TLS-",
        )
        self.addCleanup(temp.cleanup)
        ca,cert,key=_make_ephemeral_tls(Path(temp.name))
        host=OriginalV10MutableCoreLoopbackTLS(
            core=f.runtime,tls_cert_file=cert,tls_key_file=key,
            generation_seal_host_parameters={
                k:v for k,v in gen.items()
                if k not in ("source","explicit_development_opt_in")
            },
            explicit_development_opt_in=True,
        )
        async def run():
            await host.start()
            verify=ssl.create_default_context(cafile=str(ca))
            try:
                async with httpx.AsyncClient(
                    verify=verify,trust_env=False,
                    base_url=f"https://127.0.0.1:{host.bound_port}",
                    timeout=httpx.Timeout(30.0),http2=False,
                ) as client:
                    made=await self.rpc(client,"v10_core_knowledge",{
                        "action":"create","kind":"memory",
                        "title":"Real original source atomic event survives NEW Core",
                        "content":"private-generation-remember-original-Knowledge-event",
                    },{**f.headers,"Host":HOST},1621)
                    self.assertEqual(made.status_code,200,made.text[:250])
                    self.assertEqual(self.status()[
                        "original_first_party_atomic_signed_event_count"
                    ],1)
            finally:
                await host.stop()
        asyncio.run(run())
        sealed=host.clean_generation_receipt
        self.assertIsNotNone(sealed)
        self.assertEqual(sealed["generation"],1)
        self.assertFalse(f.runtime.files.lease.active)
        f.untouched()
        # Reopen the original clean generation FIRST. A failed trial
        # Core constructor may alter its private SQL WAL before returning,
        # so a signed clean generation cannot be reused after a failed
        # attempt without new independent rollback proof.
        recovered=load_original_clean_mutable_generation_by_host(
            **gen,expected_sha256=sealed["sha256"],
        )
        resumed=f.open_core(recovered_clean_generation_by_host=recovered)
        self.addCleanup(resumed.close)
        self.assertTrue(recovered.spent)
        with self.assertRaises(OriginalV10KnowledgeEventDenied):
            OriginalV10KnowledgeAtomicEventJournal(
                store=resumed.knowledge.knowledge,
                source_knowledge_sha256=
                    f.original.file_store._mount._stores["knowledge"].physical_sha256,
                host_event_key=os.urandom(32),
                initialize_new_journal=False,
                explicit_development_opt_in=True,
            )
        self.assertEqual(resumed.knowledge.event_journal.audit_all()[
            "original_first_party_atomic_signed_event_count"
        ],1)
        self.assertEqual(resumed.recheck_by_host()[
            "original_knowledge_same_SQLite_signed_after_commit_events"
        ],True)
        rows=resumed.knowledge.knowledge.list_items(
            owner_id=f.sdk.fixture.admin_principal,
            project_id="tenant-a",include_global=False,
        )
        self.assertTrue(any(x["title"]==
            "Real original source atomic event survives NEW Core" for x in rows))
        f.untouched()


if __name__=="__main__":
    unittest.main()
