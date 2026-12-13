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
from unittest.mock import patch

import httpx

from postmaster.plugin_tool_catalog_v10 import (
    ToolCatalog, ToolDeclaration, VerifiedArtifact,
)
from postmaster.mailbox_cache_v963 import MailboxCacheStore
from v10_original_signed_mailbox_read_core import (
    approve_original_v10_mailbox_accounts_by_host,
    load_original_v10_mailbox_accounts_by_host,
)
from v10_original_signed_install_live_host_admission import (
    OriginalV10SignedInstalledHostDenied,
    admit_original_v10_signed_installed_host_by_host,
    assemble_original_v10_signed_installed_live_host_by_host,
)
from v10_both_modes_original_host_boot import (
    assemble_original_v10_both_modes_core_runner_by_host,
)
from test_v10_actual_original_single_host_core_runner_boot import (
    RealOriginalSingleHostCompositeCoreRunnerBootTests,
)
import test_v10_actual_original_single_host_core_runner_boot as base_boot_module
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
        self.mailbox_approval = None
        self.mailbox_account = None
        self.foreign_mailbox_account = None
        self.mailbox_approval_key = os.urandom(32)
        self.gated_first = None
        self.gated_second = None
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
            if self.mailbox_approval is None:
                # The ORIGINAL v9 AccountStore, never an MCP agent, selects
                # which account the signed host binds to this JWT tenant.
                source = f.original.file_store
                accounts = source._mount._stores[
                    "mail_accounts"
                ].connection.execute(
                    "SELECT id FROM mail_accounts ORDER BY id LIMIT 2"
                ).fetchall()
                self.assertEqual(len(accounts), 2)
                self.mailbox_account = accounts[0][0]
                self.foreign_mailbox_account = accounts[1][0]
                self.mailbox_approval = approve_original_v10_mailbox_accounts_by_host(
                    source=source,
                    root=source._mount._stage.parents[1] /
                         "candidate-mailbox-account-adoption",
                    host_key=self.mailbox_approval_key,
                    bindings=[{
                        "signed_principal": f.sdk.fixture.admin_principal,
                        "signed_tenant": "tenant-a",
                        "account_id": self.mailbox_account,
                    }],
                    explicit_development_opt_in=True,
                )
                self.addCleanup(self.mailbox_approval.close)
            if self.mailbox_approval.closed:
                # The ORIGINAL Core intentionally closes and revokes its
                # pinned mailbox-account descriptor on clean shutdown.
                # A restart must REOPEN and revalidate the SAME HMAC-signed
                # host approval with a NEW descriptor, not reuse the closed
                # object (which would incorrectly block generation two).
                self.mailbox_approval = load_original_v10_mailbox_accounts_by_host(
                    source=f.original.file_store,
                    root=f.original.file_store._mount._stage.parents[1] /
                         "candidate-mailbox-account-adoption",
                    host_key=self.mailbox_approval_key,
                    explicit_development_opt_in=True,
                )
                self.addCleanup(self.mailbox_approval.close)
            parameters = {
                "approved_mailbox_accounts_by_host": self.mailbox_approval,
                "approved_original_knowledge_event_host_key": self.knowledge_key,
                "approved_original_scheduler_event_host_key": self.scheduler_key,
                "approved_plugin_catalog_by_host": self.catalog,
            }
            parameters.update(changes)
            # A separately spawned signed TLS monotonic authority may be
            # attached by the TRUSTED HOST before any writable source-Core
            # constructor. No fixture or MCP call chooses the stream.
            remote_factory=getattr(
                self,"external_remote_factory_for_original",None,
            )
            if remote_factory is not None:
                self.assertTrue(callable(remote_factory))
                self.assertIsNotNone(
                    getattr(self,"external_anchor_for_original",None),
                )
                parameters["remote_monotonic_head_client_by_host"]=(
                    remote_factory(
                        f.original.stage.signed.base.workspace,
                    )
                )
            # Optional ORIGINAL outside-host HMAC HEAD acceptance: the
            # install-mode router acquires the Linux flock BEFORE any
            # writable Core constructor, in BOTH clean generations.
            external=getattr(self,"external_anchor_for_original",None)
            if external is not None:
                self.assertEqual(
                    set(external),{
                        "external_anchor_root","external_anchor_host_key",
                    },
                )
                parameters.update(external)
            preview = f.original.stage.signed.inputs("upgrade")
            offline = f.original.stage.original

            def signed_factory(**args):
                gate = assemble_original_v10_both_modes_core_runner_by_host(
                    mode="upgrade",
                    upgrade_host_parameters=args,
                    preview_parameters=preview,
                    offline_install_parameters=offline,
                    expected_source_commit="a" * 40,
                    explicit_development_opt_in=True,
                )
                if self.gated_first is None:
                    self.gated_first = gate
                else:
                    self.gated_second = gate
                return gate.host

            if self.gated_first is None:
                # A forged-but-shaped release is refused before ANY
                # FileStore/Knowledge/Scheduler working SQL constructors.
                def wrong_source_factory(**args):
                    return assemble_original_v10_signed_installed_live_host_by_host(
                        original_host_parameters=args,
                        preview_parameters=preview,
                        offline_install_parameters=offline,
                        expected_source_commit="b" * 40,
                        explicit_development_opt_in=True,
                    )
                with patch.object(
                    base_boot_module,
                    "assemble_original_v10_complete_one_host_core_runner_by_host",
                    wrong_source_factory,
                ):
                    with self.assertRaises(OriginalV10SignedInstalledHostDenied):
                        original_build(**parameters)
            with patch.object(
                base_boot_module,
                "assemble_original_v10_complete_one_host_core_runner_by_host",
                signed_factory,
            ):
                return original_build(**parameters)

        self.base.build = integrated_build
        self.base.setUp()
        self.first = self.base.first
        self.f = self.base.fixture
        self.signed = self.f.original.stage.signed
        self.preview = self.signed.inputs("upgrade")
        self.install = self.f.original.stage.original
        # The exact independently signed OCI/source/Compose/v9 restore MUST
        # be reverified against THIS source-mounted Core+Rust host before
        # the very first loopback TLS/MCP request, not just independently.
        with self.assertRaises(OriginalV10SignedInstalledHostDenied):
            admit_original_v10_signed_installed_host_by_host(
                host=self.first, preview_parameters=self.preview,
                offline_install_parameters=self.install,
                expected_source_commit="b" * 40,
                explicit_development_opt_in=True,
            )
        with self.assertRaises(OriginalV10SignedInstalledHostDenied):
            admit_original_v10_signed_installed_host_by_host(
                host=self.first, preview_parameters=self.preview,
                offline_install_parameters={
                    **self.install, "job_id": "unrelated-signed-install",
                },
                expected_source_commit="a" * 40,
                explicit_development_opt_in=True,
            )
        self.assertIs(self.gated_first.host, self.first)
        self.assertTrue(self.gated_first.preflight_by_host()[
            "host_release_manifest_and_installation_bound"
        ])
        self.assertIs(self.first.core.catalog, self.catalog)
        self.assertIs(self.first.core.mailbox_approval, self.mailbox_approval)
        self.assertIsNotNone(self.first.core.mailbox)
        self.assertFalse(self.first.core.recheck_by_host()[
            "original_live_IMAP_or_mail_send_enabled"
        ])
        # Seed ONLY the derived private mailbox cache with first-party
        # originals. No IMAP connection, live v9 data, or foreign grants.
        cache = MailboxCacheStore(self.first.core.mailbox.reader.db_path)
        for account, uid, subject in (
            (self.mailbox_account, "203", "Whole-system approved mailbox"),
            (self.foreign_mailbox_account, "204", "MUST-NOT-LEAK-FOREIGN-MAIL"),
        ):
            cache.replace_mailboxes(
                account, [{"name": "INBOX", "role": "received", "flags": []}],
                synced_at="2030-01-01T00:00:00+00:00",
            )
            cache.upsert_header(
                account_id=account, mailbox="INBOX", uid=uid,
                uidvalidity=101,
                row={
                    "message_id": f"<system-source-{uid}@example.invalid>",
                    "date": "2030-01-01T00:00:00+00:00",
                    "from": "Synthetic Sender <sender@example.invalid>",
                    "to": "Synthetic Recipient <receiver@example.invalid>",
                    "subject": subject,
                },
                flags=[], size_bytes=128,
                header_bytes=b"original-full-system-synthetic-private-cache",
            )
        cache.store_body(
            self.mailbox_account, "INBOX", "203",
            b"From: Synthetic Sender <sender@example.invalid>\r\n"
            b"To: Synthetic Recipient <receiver@example.invalid>\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Source-derived read-only mailbox in one Core+Rust host.",
            truncated=False,
        )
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
            service = asyncio.create_task(self.gated_first.serve())
            port = await asyncio.wait_for(
                self.gated_first.wait_until_ready(), timeout=30,
            )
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
                    "v10_core_plugins_describe", "v10_core_mailbox",
                    "v10_core_events",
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
                owned_knowledge_events = await base.rpc(
                    client,"v10_core_events",{"domain":"knowledge"},
                    headers,3112,
                )
                self.assertEqual(
                    owned_knowledge_events.status_code,200,
                    owned_knowledge_events.text[:240],
                )
                self.assertIn("knowledge.create",owned_knowledge_events.text)
                self.assertNotIn(
                    "One real signed Core and Rust host source proof",
                    owned_knowledge_events.text,
                )
                owned_scheduler_events = await base.rpc(
                    client,"v10_core_events",{"domain":"scheduler"},
                    headers,3113,
                )
                self.assertEqual(
                    owned_scheduler_events.status_code,200,
                    owned_scheduler_events.text[:240],
                )
                self.assertIn(
                    "scheduler.reminder.created",owned_scheduler_events.text,
                )
                self.assertNotIn(
                    "Whole-system safe manual reminder",
                    owned_scheduler_events.text,
                )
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
                folder = await base.rpc(client, "v10_core_mailbox", {
                    "action": "folders",
                }, headers, 3109)
                self.assertEqual(folder.status_code, 200, folder.text[:250])
                self.assertIn("INBOX", folder.text)
                messages = await base.rpc(client, "v10_core_mailbox", {
                    "action": "messages", "mailbox": "INBOX",
                }, headers, 3110)
                self.assertEqual(messages.status_code, 200, messages.text[:250])
                self.assertIn("Whole-system approved mailbox", messages.text)
                self.assertNotIn("MUST-NOT-LEAK-FOREIGN-MAIL", messages.text)
                message = await base.rpc(client, "v10_core_mailbox", {
                    "action": "message", "mailbox": "INBOX", "uid": "203",
                }, headers, 3111)
                self.assertEqual(message.status_code, 200, message.text[:250])
                self.assertIn("Source-derived read-only mailbox", message.text)
                forged_mailbox = await base.rpc(client, "v10_core_mailbox", {
                    "action": "messages", "mailbox": "INBOX",
                    "account_id": self.foreign_mailbox_account,
                }, headers, 3112)
                self.assertEqual(
                    forged_mailbox.status_code, 403, forged_mailbox.text[:250],
                )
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
                self.gated_first.request_shutdown_by_host("operator")
            return await asyncio.wait_for(service, timeout=22)

        receipt_one = asyncio.run(live_one())
        self.assertEqual(receipt_one["clean_signed_original_generation"], 1)
        self.assertTrue(receipt_one[
            "signed_original_OFFLINE_install_and_archive_reverified_after_stop"
        ])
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
        self.assertIs(second.core.mailbox_approval, self.mailbox_approval)
        self.assertIsNotNone(second.core.mailbox)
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

        # A separately verified signed installation is mandatory on the
        # NEXT host generation too: last run's HMAC preview cannot be reused
        # as a naked boolean bypass.
        gated_second = self.gated_second
        self.assertIsNotNone(gated_second)
        self.assertIs(gated_second.host, second)
        self.assertTrue(gated_second.preflight_by_host()[
            "host_release_manifest_and_installation_bound"
        ])
        async def live_two():
            service = asyncio.create_task(gated_second.serve())
            port = await asyncio.wait_for(
                gated_second.wait_until_ready(), timeout=30,
            )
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
                message = await base.rpc(client, "v10_core_mailbox", {
                    "action": "messages", "mailbox": "INBOX",
                }, headers, 3204)
                self.assertEqual(message.status_code, 200, message.text[:250])
                self.assertIn("Whole-system approved mailbox", message.text)
                self.assertNotIn("MUST-NOT-LEAK-FOREIGN-MAIL", message.text)
                self.assertEqual(self.catalog_exec_count, 0)
                gated_second.request_shutdown_by_host("operator")
            return await asyncio.wait_for(service, timeout=22)

        receipt_two = asyncio.run(live_two())
        self.assertEqual(receipt_two["clean_signed_original_generation"], 2)
        self.assertTrue(receipt_two[
            "signed_original_OFFLINE_install_and_archive_reverified_after_stop"
        ])
        head_two = receipt_two["trusted_independent_host_generation_head_sha256"]
        self.assertNotEqual(head_one, head_two)
        self.assertIsNotNone(base.load(2, head_two))
        self.assertEqual(self.catalog_exec_count, 0)
        f.untouched()


if __name__ == "__main__":
    unittest.main()
