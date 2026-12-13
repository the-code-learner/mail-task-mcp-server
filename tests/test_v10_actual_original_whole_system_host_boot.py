"""Whole-system acceptance on ONE source-derived original v9 Core+Rust host.

No Portainer, no customer DATA, no provider connection, no plugin execution.
Exercises signed TLS/MCP, three native data domains, native HMAC events,
progressive metadata, independently signed clean HEAD and real reboot.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import ssl
import unittest

import httpx

from postmaster.plugin_tool_catalog_v10 import (
    ToolCatalog, ToolDeclaration, VerifiedArtifact,
)
from test_v10_actual_original_single_host_core_runner_boot import (
    RealOriginalSingleHostCompositeCoreRunnerBootTests,
)
from test_v10_core_mcp_asgi_real_sdk import HOST


class RealOriginalWholeSystemOneHostAcceptanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        RealOriginalSingleHostCompositeCoreRunnerBootTests.setUpClass()

    def setUp(self):
        if (
            os.name != "posix" or os.geteuid() != 65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY") != "1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY") != "1"
        ):
            self.fail("real original nine-service nonroot offline OCI is mandatory")
        self.base = RealOriginalSingleHostCompositeCoreRunnerBootTests(
            "test_exact_host_only_original_first_boot_then_two_real_HTTPS_Rust_service_generations_and_safe_v9"
        )
        self.addCleanup(self.base.doCleanups)
        self.knowledge_key = os.urandom(32)
        self.scheduler_key = os.urandom(32)
        self.catalog_exec_count = 0
        self.catalog = None
        self.artifact = VerifiedArtifact(
            "com.postmaster.reviewed-demo", "inst_reviewed12345",
            hashlib.sha256(b"metadata-only-synthetic-no-WASM-installed").hexdigest(),
        )
        original_build = self.base.build

        def integrated_build(**changes):
            # This wrapper is invoked by the ORIGINAL fixture before it
            # constructs any writable first-party Core SQLite objects.
            f = self.base.fixture
            if self.catalog is None:
                def never_execute(*_args):
                    self.catalog_exec_count += 1
                    raise AssertionError("metadata must not invoke a guest")
                self.catalog = ToolCatalog(
                    can_discover=lambda caller, entry: (
                        caller.tenant_id == "tenant-a"
                        and caller.principal_id == f.sdk.fixture.admin_principal
                        and entry.identity == self.artifact
                        and entry.tenant_id == "tenant-a"
                    ),
                    can_invoke=lambda *_: False,
                    execute=never_execute,
                    multi_tenant=True,
                )
                self.catalog.register(
                    self.artifact, [ToolDeclaration(
                        export_name="list_tasks",
                        title="Reviewed test task catalog",
                        purpose="List reviewed demonstration tasks; no guest execution",
                        category="tasks", risk="read",
                        input_schema={
                            "type": "object",
                            "properties": {"cursor": {"type": "string", "maxLength": 80}},
                            "required": [], "additionalProperties": False,
                        },
                        required_capabilities=("tasks.list",),
                    )], tenant_id="tenant-a",
                )
            parameters = {
                "approved_original_knowledge_event_host_key": self.knowledge_key,
                "approved_original_scheduler_event_host_key": self.scheduler_key,
                "approved_plugin_catalog_by_host": self.catalog,
            }
            parameters.update(changes)
            return original_build(**parameters)

        self.base.build = integrated_build
        self.base.setUp()
        self.first = self.base.first
        self.f = self.base.fixture
        self.assertIs(self.first.core.catalog, self.catalog)
        self.assertIsNotNone(self.first.core.knowledge.event_journal)
        self.assertIsNotNone(self.first.core.projects.event_journal)
        self.assertFalse(self.first.core.recheck_by_host()[
            "legacy_smtp_and_automatic_worker_allowed"
        ])

    def test_one_source_full_host_live_mcp_events_catalog_clean_head_and_real_restart(self):
        first, f, base = self.first, self.f, self.base
        owner = f.sdk.fixture.admin_principal
        first.core.projects.scheduler.create_owner(
            owner, "Original source whole-system owner",
        )
        file_ref = first.core.files.store.save_bytes(
            owner_id=owner, project_id="tenant-a",
            filename="whole-original-system-runtime-proof.txt",
            data=b"one v9 source to signed Core, real Rust, events and catalog",
        )
        headers = {**f.headers, "Host": HOST}

        async def live_one():
            service = asyncio.create_task(first.serve())
            port = await asyncio.wait_for(first.wait_until_ready(), timeout=30)
            tls = ssl.create_default_context(cafile=str(base.ca))
            async with httpx.AsyncClient(
                verify=tls, trust_env=False,
                base_url=f"https://127.0.0.1:{port}",
                timeout=httpx.Timeout(30.0), http2=False,
            ) as client:
                listed = await client.post("/mcp", headers=headers, json={
                    "jsonrpc": "2.0", "id": 3100, "method": "tools/list",
                })
                self.assertEqual(listed.status_code, 200, listed.text[:250])
                tools = {t["name"] for t in listed.json()["result"]["tools"]}
                self.assertEqual(tools, {
                    "v10_core_files", "v10_core_knowledge",
                    "v10_core_projects_tasks", "v10_core_plugins_search",
                    "v10_core_plugins_describe",
                })
                project = await base.rpc(client, "v10_core_projects_tasks", {
                    "action": "create_project", "name": "Whole-system group",
                }, headers, 3101)
                self.assertEqual(project.status_code, 200, project.text[:250])
                reminder = await base.rpc(client, "v10_core_projects_tasks", {
                    "action": "create_reminder",
                    "title": "Whole-system safe manual reminder",
                    "when_utc": "2035-01-01T10:00:00+00:00",
                }, headers, 3102)
                self.assertEqual(reminder.status_code, 200, reminder.text[:250])
                knowledge = await base.rpc(client, "v10_core_knowledge", {
                    "action": "create", "kind": "memory",
                    "title": "Whole-system original Knowledge event",
                    "content": "One real signed Core and Rust host source proof",
                }, headers, 3103)
                self.assertEqual(knowledge.status_code, 200, knowledge.text[:250])
                found = await base.rpc(client, "v10_core_plugins_search", {
                    "query": "tasks", "limit": 8,
                }, headers, 3104)
                self.assertEqual(found.status_code, 200, found.text[:250])
                self.assertIn("Reviewed test task catalog", found.text)
                self.assertIn(self.artifact.installation_id + ":list_tasks", found.text)
                detail = await base.rpc(client, "v10_core_plugins_describe", {
                    "tool_id": self.artifact.installation_id + ":list_tasks",
                }, headers, 3105)
                self.assertEqual(detail.status_code, 200, detail.text[:250])
                self.assertIn("tasks.list", detail.text)
                self.assertNotIn(self.artifact.artifact_sha256, detail.text)
                forged = await base.rpc(client, "v10_core_plugins_search", {
                    "query": "tasks", "owner_id": "forged",
                }, headers, 3106)
                self.assertEqual(forged.status_code, 403, forged.text[:200])
                invoke = await base.rpc(client, "v10_core_plugin_invoke", {
                    "tool_id": self.artifact.installation_id + ":list_tasks",
                    "arguments": {},
                }, headers, 3107)
                self.assertEqual(invoke.status_code, 403, invoke.text[:200])
                files = await base.rpc(client, "v10_core_files", {
                    "action": "list",
                }, headers, 3108)
                self.assertEqual(files.status_code, 200, files.text[:250])
                self.assertIn(file_ref["id"], files.text)
                self.assertEqual(
                    first.core.knowledge.event_journal.audit_all()[
                        "original_first_party_atomic_signed_event_count"
                    ], 1,
                )
                self.assertEqual(
                    first.core.projects.event_journal.audit_all()[
                        "actual_signed_manual_only_job_events"
                    ], 1,
                )
                self.assertEqual(self.catalog_exec_count, 0)
                first.request_shutdown_by_host("operator")
            return await asyncio.wait_for(service, timeout=22)

        receipt_one = asyncio.run(live_one())
        self.assertEqual(receipt_one["clean_signed_original_generation"], 1)
        self.assertTrue(receipt_one["original_full_host_composite_boot_and_clean_stop"])
        head_one = receipt_one["trusted_independent_host_generation_head_sha256"]
        self.assertIsNotNone(head_one)
        self.assertIsNone(first.supervisor.runner_pid)
        f.untouched()

        proof = base.load(1, head_one)
        second = base.build(
            previous_head=head_one,
            recovered_clean_generation_by_host=proof,
        )
        self.addCleanup(second.core.close)
        self.assertTrue(proof.spent)
        self.assertIs(second.core.catalog, self.catalog)
        self.assertEqual(
            second.core.files.store.read_text(file_ref["id"])["text"],
            "one v9 source to signed Core, real Rust, events and catalog",
        )
        self.assertEqual(
            second.core.knowledge.event_journal.audit_all()[
                "original_first_party_atomic_signed_event_count"
            ], 1,
        )
        self.assertEqual(
            second.core.projects.event_journal.audit_all()[
                "actual_signed_manual_only_job_events"
            ], 1,
        )

        async def live_two():
            service = asyncio.create_task(second.serve())
            port = await asyncio.wait_for(second.wait_until_ready(), timeout=30)
            tls = ssl.create_default_context(cafile=str(base.ca))
            async with httpx.AsyncClient(
                verify=tls, trust_env=False,
                base_url=f"https://127.0.0.1:{port}",
                timeout=httpx.Timeout(30.0), http2=False,
            ) as client:
                knowledge = await base.rpc(client, "v10_core_knowledge", {
                    "action": "search", "query": "whole-system original Knowledge",
                }, headers, 3201)
                self.assertEqual(knowledge.status_code, 200, knowledge.text[:250])
                self.assertIn("Whole-system original Knowledge event", knowledge.text)
                jobs = await base.rpc(client, "v10_core_projects_tasks", {
                    "action": "jobs",
                }, headers, 3202)
                self.assertEqual(jobs.status_code, 200, jobs.text[:250])
                self.assertIn("Whole-system safe manual reminder", jobs.text)
                found = await base.rpc(client, "v10_core_plugins_search", {
                    "query": "tasks",
                }, headers, 3203)
                self.assertEqual(found.status_code, 200, found.text[:250])
                self.assertIn("Reviewed test task catalog", found.text)
                self.assertEqual(self.catalog_exec_count, 0)
                second.request_shutdown_by_host("operator")
            return await asyncio.wait_for(service, timeout=22)

        receipt_two = asyncio.run(live_two())
        self.assertEqual(receipt_two["clean_signed_original_generation"], 2)
        head_two = receipt_two["trusted_independent_host_generation_head_sha256"]
        self.assertNotEqual(head_one, head_two)
        self.assertIsNotNone(base.load(2, head_two))
        self.assertEqual(self.catalog_exec_count, 0)
        f.untouched()


if __name__ == "__main__":
    unittest.main()
