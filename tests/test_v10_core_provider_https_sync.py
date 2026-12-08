"""Real original-v9 Core account + actual broker-granted host HTTPS adapter read.

Only DNS/TLS/HTTP peers are mocked; Core authority, actor session,
signed installation, selected HTTP permissions, exact Bearer credentials,
quotas, local Fernet/HMAC suppressions and detached original backups are REAL.
No socket, SMTP, provider API, WIT plugin invocation or installed v9 write.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import time
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests")]

from postmaster.plugin_authority_ledger_v10 import AuthorityDenied
from postmaster.plugin_core_egress_credentials_v10 import CoreBearerCredentialVault
from postmaster.plugin_core_egress_policy_v10 import (
    CoreHttpsDestination,CoreEgressPolicyPlanner,EgressDenied,
)
from postmaster.plugin_core_egress_quota_v10 import (
    CoreEgressQuotaGate,CoreEgressQuotaPolicy,
)
from postmaster.plugin_core_pinned_https_v10 import CorePinnedHttpsTransport
from postmaster.plugin_permissions_v10 import PermissionRequest
from postmaster.plugin_scoped_permissions_v10 import (
    ScopedPermissionBroker,ScopedInstallation,
)
from postmaster.plugin_tool_catalog_v10 import VerifiedArtifact
from postmaster.v10_core_provider_https_sync import (
    NativeV10ProviderHttpsPagePlan,
    NativeV10ProviderHttpsSuppressionBridge,
    NativeV10ProviderHttpsSyncDenied,
)
from postmaster.v10_core_suppression_registry import NativeV10SuppressionDenied
from postmaster.v10_core_https_source_journal import (
    NativeV10HttpsSourceJournal,NativeV10HttpsSourceJournalDenied,
)
from postmaster.v10_core_https_source_witness import (
    NativeV10HttpsSourceHeadDenied,
    export_by_host as export_https_source_head,
    verify_by_host as verify_https_source_head,
)
from postmaster.v10_core_mail_send_review import NativeV10MailReviewDenied
from test_v10_native_host_optout_import import NativeV10HostOptOutCLIImportTests
from test_v10_core_pinned_https import FakeConnection,FakeResponse,dns
from v10_migration_safety import verify_backup
from v10_native_core_private_recovery import (
    create_private_snapshot,restore_private_core_copy,
)

DEST=("provider_page_a","provider_page_b")
CAP="network.http.request"


def page(*,idx:int,events:list[dict],**updates)->dict:
    result={
        "format":1,
        "actor_id":"original-owner",
        "project_id":"original-project",
        "account_id":"migration-mail-account",
        "provider_id":"synthetic-provider",
        "feed_id":"synthetic-adapter-read-001",
        "page_index":idx,
        "cursor_before":"" if idx==0 else "cursor001",
        "cursor_after":"cursor001" if idx==0 else "cursor002",
        "has_more":idx==0,
        "complete":idx==1,
        "events":events,
    }
    result.update(updates)
    return result


def event(kind,address,source_id,when="2026-11-01T10:00:00Z"):
    return {
        "event_id":source_id,
        "recipient":address,
        "kind":kind,
        "event_at":when,
    }


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "real original-v9 source and private provider tokens require nonroot")
class NativeV10CoreHttpsProviderCursorTests(unittest.TestCase):
    def setUp(self):
        old=NativeV10HostOptOutCLIImportTests(
            "test_exact_duplicate_replay_and_new_provenance_saved_losslessly"
        )
        old.setUp()
        self.addCleanup(old.doCleanups)
        self.old=old
        self.core=old.core()
        self.actor=self.core._caller
        self.artifact=VerifiedArtifact(
            "com.postmaster.providerread",
            "inst_providerread1","c"*64,
        )
        self.generation=3
        self.core.authority.activate_installation_by_host(
            self.artifact,
            tenant_id="original-project",generation=self.generation,
            authorized_actor="original-owner",user_confirmed=True,
        )
        self.session=self.core.authority.start_session_by_host(
            self.actor,authenticated_actor="original-owner",
            verified_login=True,ttl_seconds=3600,
        )
        self.planner=CoreEgressPolicyPlanner(
            authority=self.core.authority,scoped=self.core.scoped,
        )
        for name,path in zip(DEST,("/v1/approved/page001","/v1/approved/page002")):
            self.planner.register_by_host(
                CoreHttpsDestination(
                    name,"https://api.syntheticprovider.com",path,
                    method="GET",auth_mode="bearer",
                ),
                tenant_id="original-project",
                authorized_actor="original-owner",user_confirmed=True,
            )
        self.vault=CoreBearerCredentialVault(authority=self.core.authority)
        self.quota=CoreEgressQuotaGate(policy=CoreEgressQuotaPolicy(
            max_attempts=30,window_seconds=60,max_inflight=1,
        ))
        self.transport=CorePinnedHttpsTransport(
            timeout_seconds=2,max_response_bytes=32768,
            total_deadline_seconds=3,
        )
        self.bridge=NativeV10ProviderHttpsSuppressionBridge(
            registry=self.core.suppression_registry,
            planner=self.planner,transport=self.transport,
            quota_gate=self.quota,credential_vault=self.vault,
            caller=self.actor,artifact=self.artifact,
            runner_generation=self.generation,host_session_id=self.session,
        )
        self.plan=NativeV10ProviderHttpsPagePlan(
            original_account_id="migration-mail-account",
            provider_id="synthetic-provider",
            feed_id="synthetic-adapter-read-001",
            destinations=DEST,cursor_before="",
            expected_final_cursor="cursor002",
        )
        self.bodies=[
            page(idx=0,events=[
                event("unsubscribe","to@safe.example","provider-deny-event-00001"),
                event("spam_complaint","copy@safe.example","provider-deny-event-00002"),
            ]),
            page(idx=1,events=[
                event("hard_bounce","hidden@safe.example","provider-deny-event-00003"),
            ]),
        ]
        self.responses=[]
        FakeConnection.events=[]
        FakeConnection.on_connect=None
        self.connection=mock.patch(
            "postmaster.plugin_core_pinned_https_v10._PinnedHttpsConnection",
            FakeConnection,
        )
        self.connection.start()
        self.addCleanup(self.connection.stop)
        self.dns=mock.patch(
            "postmaster.plugin_core_pinned_https_v10.resolve_records_in_subprocess",
            return_value=[dns("8.8.8.8")],
        )
        self.lookup=self.dns.start()
        self.addCleanup(self.dns.stop)
        def response(connection):
            connection.events.append(("response",))
            if not self.responses:
                raise RuntimeError("no synthetic approved HTTPS response")
            return self.responses.pop(0)
        self.response_patch=mock.patch.object(
            FakeConnection,"getresponse",response,
        )
        self.response_patch.start()
        self.addCleanup(self.response_patch.stop)

    def serve(self,body=None):
        items=self.bodies if body is None else body
        self.responses=[
            FakeResponse(
                headers=[("Content-Type","application/json")],
                data=json.dumps(item).encode("utf-8"),
            ) if isinstance(item,dict) else item
            for item in items
        ]

    def grant(self,ids=DEST):
        for name in ids:
            self.core.authority.set_actor_access_by_host(
                self.actor,resource_id=name,capability=CAP,
                allowed=True,authorized_actor="original-owner",
                user_confirmed=True,
            )
        return self.core.scoped.grant_by_host(
            ScopedInstallation.from_host(
                "original-project",self.artifact,self.generation,
            ),
            PermissionRequest("network.http","request"),
            scope="selected",visibility="none",
            allowed_resources=ids,
            authorized_actor="original-owner",
            approver=self.actor,user_confirmed=True,
        )

    def bind(self,ids=DEST):
        for name in ids:
            self.vault.bind_by_host(
                tenant_id="original-project",artifact=self.artifact,
                generation=self.generation,destination_id=name,
                bearer_token="A"*36,
                expires_at=int(time.time())+3600,
                authorized_actor="original-owner",user_confirmed=True,
            )

    def stage(self,plan=None,**kwargs):
        return self.bridge.stage_by_host(
            plan=plan or self.plan,
            authorized_operator="original-owner",
            operator_confirmed=True,**kwargs,
        )

    def commit(self,staged,generation=0,**host_kwargs):
        # Fixture explicitly creates the independently pinned ZERO-source
        # witness required by the real production admission contract.
        # Subsequent original sources never acquire a fabricated pin.
        if (
            "external_head_file" not in host_kwargs
            and self.bridge._source_journal.verify_by_host()["sources_verified"]==0
        ):
            if not hasattr(self,"_genesis_source_pin"):
                self._genesis_source_pin=self.save_independent_source_head(
                    "genesis-original-zero-source.json"
                )
            host_kwargs=self.current_external_head(*self._genesis_source_pin)
        return self.bridge.commit_by_host(
            staged,expected_suppression_generation=generation,
            authorized_operator="original-owner",
            operator_confirmed=True,
            **host_kwargs,
        )

    def save_independent_source_head(self,name="https-head-v1.json"):
        folder=self.old.f.original.root/"outside-core-source-head"
        folder.mkdir(mode=0o700,exist_ok=True)
        os.chmod(folder,0o700)
        path=folder/name
        receipt=export_https_source_head(
            self.bridge._source_journal,destination=path,
            expected_uid=os.geteuid(),
            authorized_operator="original-owner",operator_confirmed=True,
        )
        return path,receipt["external_head_sha256"]

    def current_external_head(self,path,sha):
        return {
            "external_head_file":path,
            "external_head_sha256":sha,
            "external_head_uid":os.geteuid(),
        }

    def assert_no_evidence(self):
        with sqlite3.connect(self.old.private/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_local_optouts"
            ).fetchone()[0],0)

    def assert_private(self,output):
        for hidden in (
            "to@safe.example","copy@safe.example",
            "hidden@safe.example","provider-deny-event",
            "cursor001","cursor002","synthetic-provider",
            "Bearer "+"A"*36,
        ):
            self.assertNotIn(hidden,output)

    def test_complete_real_core_tls_bearer_broker_pages_atomic_to_cc_bcc(self):
        self.grant()
        self.bind()
        draft=self.old.draft(self.core)
        before=self.core.mail_send_review.prepare(
            draft_id=draft,expected_draft_revision=1,
            idempotency_key="native-https-provider-stage-before-original-review",
        )
        self.assertFalse(before["approved_to_send"])
        self.serve()
        staged=self.stage()
        self.assertEqual(staged.page_count,2)
        self.assertEqual(staged.negative_evidence_count,3)
        self.assertEqual(len([v for v in FakeConnection.events if v[0]=="send"]),2)
        self.assertEqual(self.lookup.call_count,2)
        self.assertEqual(self.quota.status_by_host().in_flight,0)
        self.assertEqual(self.planner.pending_count_by_host(),0)
        self.assert_private(repr(staged))
        self.assert_private(repr(staged.redacted_host_preview()))
        self.assertFalse(staged.redacted_host_preview()[
            "external_provider_optouts_reconciled"
        ])
        self.assert_no_evidence()
        result=self.commit(staged)
        self.assertEqual(result["added_evidence_count"],3)
        self.assertEqual(result["added_block_count"],3)
        self.assertEqual(result["suppression_generation"],1)
        self.assertFalse(result["authoritative_optout_ingestion_complete"])
        self.assertFalse(result["smtp_send_possible"])
        self.assert_private(repr(result))
        with self.assertRaises(NativeV10ProviderHttpsSyncDenied):
            self.commit(staged,generation=1)
        original=self.old.core()
        self.assertFalse(original.status()["mail_send_enabled"])
        check=original.suppression_registry.check_draft(draft_id=draft)
        self.assertEqual(check["locally_blocked_recipient_count"],3)
        self.assertFalse(check["local_suppression_clear"])
        self.assertTrue(check["all_roles_checked_including_bcc"])
        self.assertFalse(original.mail_send_review.list()[
            "requests"
        ][0]["local_suppression_snapshot_still_current"])
        with self.assertRaises(NativeV10MailReviewDenied):
            original.mail_send_review.prepare(
                draft_id=draft,expected_draft_revision=1,
                idempotency_key="native-https-provider-stage-before-original-review",
            )
        with original.broker._lock,original.broker._connect() as db:
            rows=original.suppression_registry._validated_row(
                original.suppression_registry._get_in_tx(
                    db,account_id="migration-mail-account",
                ),
            )["items"]
        self.assertEqual(len(rows),3)
        self.assertEqual({x["source_kind"] for x in rows},{
            "provider_unsubscribe","provider_spam_complaint",
            "provider_hard_bounce",
        })
        private_bytes=(self.old.private/"authority.sqlite").read_bytes()
        for secret in (b"to@safe.example",b"provider-deny-event-00001"):
            self.assertNotIn(secret,private_bytes)
        self.assertTrue(verify_backup(self.old.f.original.backup)["ok"])

    def test_no_network_before_all_selected_original_destination_grants(self):
        self.bind()
        self.serve()
        with self.assertRaises(EgressDenied):
            self.stage()
        self.lookup.assert_not_called()
        self.assertEqual(FakeConnection.events,[])
        self.assert_no_evidence()
        self.grant(("provider_page_a",))
        with self.assertRaises(EgressDenied):
            self.stage()
        self.lookup.assert_not_called()
        self.assert_no_evidence()

    def test_all_or_nothing_partial_network_read_wrong_page_cursor_and_duplicates(self):
        self.grant()
        self.bind()
        broken=[
            [self.bodies[0],page(idx=1,events=self.bodies[1]["events"],
                                 cursor_before="wrong-cursor")],
            [self.bodies[0],page(idx=1,events=self.bodies[1]["events"],
                                 cursor_after="unexpected-upper-cursor")],
            [self.bodies[0],page(idx=1,events=self.bodies[1]["events"],
                                 complete=False)],
            [self.bodies[0],page(idx=1,events=self.bodies[1]["events"],
                                 has_more=True)],
            [self.bodies[0],page(idx=1,events=self.bodies[1]["events"],
                                 account_id="another-original-sender")],
            [self.bodies[0],page(idx=1,events=self.bodies[1]["events"],
                                 provider_id="other-provider")],
            [self.bodies[0],page(idx=1,events=self.bodies[1]["events"],
                                 events_source_trusted=True)],
            [self.bodies[0],page(idx=1,events=[
                self.bodies[0]["events"][0],
            ])],
            [self.bodies[0],page(idx=1,events=[
                event("resubscribe","hidden@safe.example","deny-not-allowed-001"),
            ])],
            [self.bodies[0],page(idx=1,events=[
                event("hard_bounce","evil@example.test\r\nBcc: other@example.test",
                      "control-char-injection-0001"),
            ])],
            [self.bodies[0],page(idx=1,events=[])],
            [self.bodies[0]], # a partial HTTP read must not enter Core
        ]
        for pages in broken:
            with self.subTest(pages=repr(pages)[-120:]):
                self.serve(pages)
                with self.assertRaises((NativeV10ProviderHttpsSyncDenied,
                                        EgressDenied)):
                    self.stage()
                self.assert_no_evidence()
                self.assertEqual(self.planner.pending_count_by_host(),0)
        self.assertEqual(self.bridge._staged,{})
        self.assertFalse(self.old.core().status()["mail_send_enabled"])

    def test_unsigned_source_can_never_claim_complete_live_provider_history(self):
        self.grant()
        self.bind()
        self.serve()
        staged=self.stage()
        self.assertFalse(staged.redacted_host_preview()[
            "authoritative_optout_ingestion_complete"
        ])
        output=self.commit(staged)
        self.assertTrue(output[
            "adapter_tls_and_bearer_do_not_verify_saas_log_completeness"
        ])
        self.assertFalse(output["external_provider_optouts_reconciled"])
        self.assertFalse(output["recipient_authorization_complete"])
        self.assertFalse(output["approved_to_send"])
        self.assertFalse(output["smtp_send_possible"])

    def test_revocation_after_read_denies_original_source_commit(self):
        self.grant()
        self.bind()
        self.serve()
        stage=self.stage()
        # The original actor session is revoked between staging and
        # final atomic native registry append, so no previously
        # fetched remote response can become a stale permission grant.
        self.core.authority.revoke_session_by_host(
            self.session,authorized_actor="original-owner",
            user_confirmed=True,
        )
        with self.assertRaises(EgressDenied):
            self.commit(stage)
        self.assert_no_evidence()
        with self.assertRaises(NativeV10ProviderHttpsSyncDenied):
            self.commit(stage)
        self.assertEqual(self.bridge._staged,{})
        self.assertFalse(self.old.core().status()["mail_send_enabled"])

    def test_revoke_after_host_precheck_but_before_sql_begin_is_fenced_inside_transaction(self):
        self.grant()
        self.bind()
        self.serve()
        staged=self.stage()
        original=self.core.suppression_registry.append_provider_export_by_host
        def interleaved_revocation(*args,**kwargs):
            # Simulate another local trusted host revoking the ORIGINAL
            # actor session immediately after the bridge's outer grant
            # checks but before its private opt-out BEGIN IMMEDIATE.
            self.core.authority.revoke_session_by_host(
                self.session,authorized_actor="original-owner",
                user_confirmed=True,
            )
            return original(*args,**kwargs)
        with mock.patch.object(
            self.core.suppression_registry,
            "append_provider_export_by_host",
            side_effect=interleaved_revocation,
        ):
            with self.assertRaises(AuthorityDenied):
                self.commit(staged)
        self.assert_no_evidence()
        self.assertFalse(self.old.core().status()["mail_send_enabled"])

    def test_credentials_cannot_rotate_between_stage_and_commit(self):
        self.grant()
        self.bind()
        self.serve()
        stage=self.stage()
        current=self.vault._slots
        item=next(iter(current))
        revision=current[item].revision
        self.vault.rotate_by_host(
            tenant_id="original-project",artifact=self.artifact,
            generation=self.generation,destination_id=item[-1],
            expected_revision=revision,bearer_token="B"*36,
            expires_at=int(time.time())+3600,
            authorized_actor="original-owner",user_confirmed=True,
        )
        with self.assertRaises(EgressDenied):
            self.commit(stage)
        self.assert_no_evidence()

    def test_missing_bearer_denies_before_any_new_recipient_proof(self):
        self.grant()
        self.bind(("provider_page_a",))
        self.serve()
        with self.assertRaises(EgressDenied):
            self.stage()
        self.assert_no_evidence()
        self.assertEqual(self.bridge._staged,{})
        self.assertEqual(self.planner.pending_count_by_host(),0)

    def test_original_account_and_same_origin_checked_before_dns(self):
        self.grant()
        self.bind()
        self.serve()
        wrong=NativeV10ProviderHttpsPagePlan(
            original_account_id="fabricated-third-party-account",
            provider_id="synthetic-provider",
            feed_id="synthetic-adapter-read-001",
            destinations=DEST,
            cursor_before="",expected_final_cursor="cursor002",
        )
        with self.assertRaises(Exception):
            self.stage(wrong)
        self.lookup.assert_not_called()
        self.assert_no_evidence()
        # A second host is a separate approved authority boundary;
        # mixing its pages would let a provider inject foreign events.
        self.planner.retire_by_host(
            tenant_id="original-project",
            destination_id="provider_page_b",
            authorized_actor="original-owner",user_confirmed=True,
        )
        self.planner.register_by_host(
            CoreHttpsDestination(
                "provider_page_b","https://api.otherprovider.com",
                "/v1/approved/page002",auth_mode="bearer",
            ),
            tenant_id="original-project",
            authorized_actor="original-owner",user_confirmed=True,
        )
        with self.assertRaises(NativeV10ProviderHttpsSyncDenied):
            self.stage()
        self.lookup.assert_not_called()
        self.assert_no_evidence()

    def test_local_manual_proof_retained_and_private_native_recovery(self):
        self.grant()
        self.bind()
        original=self.core.suppression_registry.append_by_host(
            account_id="migration-mail-account",
            blocked_emails=["hidden@safe.example"],
            source_kind="manual_do_not_contact",
            evidence_ref="separate-original-manual-evidence-2026",
            expected_generation=0,
            authorized_operator="original-owner",operator_confirmed=True,
        )
        self.assertEqual(original["suppression_generation"],1)
        self.serve()
        staged=self.stage()
        receipt=self.commit(staged,generation=1)
        self.assertEqual(receipt["suppression_generation"],2)
        self.assertEqual(receipt["added_evidence_count"],3)
        self.assertEqual(receipt["added_block_count"],2)
        snapshot=self.old.f.original.root/"https-provider-native-backup"
        restored=self.old.f.original.root/"https-provider-native-restored"
        pin=create_private_snapshot(
            source_core=self.old.private,destination=snapshot,
            stopped_confirmed=True,
        )["manifest_sha256"]
        self.assertTrue(restore_private_core_copy(
            snapshot=snapshot,pinned_manifest_sha256=pin,
            destination=restored,
        )["ok"])
        core=self.old.core(private=restored)
        with core.broker._lock,core.broker._connect() as db:
            evidence=core.suppression_registry._validated_row(
                core.suppression_registry._get_in_tx(
                    db,account_id="migration-mail-account",
                ),
            )["items"]
        self.assertEqual(len(evidence),4)
        self.assertIn("manual_do_not_contact",
                      {x["source_kind"] for x in evidence})
        self.assertFalse(core.status()["mail_send_enabled"])
        self.assertTrue(verify_backup(self.old.f.original.backup)["ok"])


    def test_mutated_staged_evidence_denied_before_any_sql_write(self):
        self.grant()
        self.bind()
        self.serve()
        staged=self.stage()
        staged._evidence[0]["address"]="attacker@safe.example"
        with self.assertRaises(NativeV10ProviderHttpsSyncDenied):
            self.commit(staged)
        self.assert_no_evidence()
        self.assertEqual(self.bridge._staged,{})
        self.assertEqual(self.bridge._stage_seals,{})

    def test_replaced_staged_authority_or_count_denied_without_write(self):
        self.grant()
        self.bind()
        for field,replacement in (
            ("negative_evidence_count",999),
            ("_credential_revisions",(0,0)),
        ):
            self.serve()
            staged=self.stage()
            object.__setattr__(staged,field,replacement)
            with self.assertRaises(NativeV10ProviderHttpsSyncDenied):
                self.commit(staged)
            self.assert_no_evidence()
            self.assertEqual(self.bridge._stage_seals,{})


    def test_entire_source_pages_encrypted_hmac_recoverable_with_original_proofs(self):
        self.grant()
        self.bind()
        self.serve()
        staged=self.stage()
        receipt=self.commit(staged)
        self.assertTrue(receipt[
            "encrypted_original_https_source_pages_committed_atomically"
        ])
        self.assertTrue(receipt["external_source_head_pinned"])
        self.assertEqual(self.bridge._source_journal.verify_by_host()[
            "sources_verified"
        ],1)
        with sqlite3.connect(self.old.private/"authority.sqlite") as db:
            db.row_factory=sqlite3.Row
            row=db.execute(
                "SELECT * FROM v10_core_https_adapter_sources"
            ).fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row["source_sha256"],staged.source_sha256)
            original=self.bridge._source_journal._drafts._cipher.decrypt(
                row["entries_ciphertext"]
            )
            decoded=json.loads(original)
            self.assertEqual(len(decoded["pages"]),2)
            self.assertEqual(len(decoded["pages"][0]["events"]),2)
            self.assertEqual(len(decoded["pages"][1]["events"]),1)
        self.assert_private(repr(self.bridge._source_journal.verify_by_host()))
        raw=(self.old.private/"authority.sqlite").read_bytes()
        self.assertNotIn(b"provider-deny-event-00001",raw)
        self.assertNotIn(b"to@safe.example",raw)
        rebooted=self.old.core()
        self.assertTrue(rebooted.status()[
            "original_https_source_journal_verified_at_boot"
        ])
        self.assertFalse(rebooted.status()[
            "original_https_source_external_head_verified_at_boot"
        ])
        reopened=rebooted.https_source_journal
        self.assertEqual(reopened.verify_by_host()["sources_verified"],1)

    def test_source_journal_error_rolls_back_independent_recipient_cas(self):
        self.grant()
        self.bind()
        self.serve()
        staged=self.stage()
        with mock.patch.object(
            self.bridge._source_journal,"append_in_tx",
            side_effect=NativeV10HttpsSourceJournalDenied(
                "synthetic closed-disk original source write"
            ),
        ):
            with self.assertRaises(NativeV10HttpsSourceJournalDenied):
                self.commit(staged)
        self.assert_no_evidence()
        with sqlite3.connect(self.old.private/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_https_adapter_sources"
            ).fetchone()[0],0)

    def test_mutated_encrypted_source_invalidates_reopen_and_future_reads(self):
        self.grant()
        self.bind()
        self.serve()
        self.commit(self.stage())
        with sqlite3.connect(self.old.private/"authority.sqlite") as db:
            db.execute(
                "UPDATE v10_core_https_adapter_sources SET entries_ciphertext=?",
                (b"tampered-ciphertext",),
            )
        with self.assertRaises(NativeV10HttpsSourceJournalDenied):
            self.bridge._source_journal.verify_by_host()
        # A fresh native Core start must now FAIL CLOSED without any
        # separate manual journal construction or invoked HTTPS bridge.
        with self.assertRaises(NativeV10HttpsSourceJournalDenied):
            self.old.core()

    def test_repeated_full_https_source_does_not_duplicate_journal_or_proofs(self):
        self.grant()
        self.bind()
        self.serve()
        self.commit(self.stage())
        self.serve()
        second=self.stage()
        with self.assertRaises(NativeV10HttpsSourceJournalDenied):
            self.commit(second,generation=1)
        with sqlite3.connect(self.old.private/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_https_adapter_sources"
            ).fetchone()[0],1)
        self.assertEqual(self.bridge._source_journal.verify_by_host()[
            "sources_verified"
        ],1)

    def test_modified_staged_raw_page_denied_before_any_recipient_write(self):
        self.grant()
        self.bind()
        self.serve()
        staged=self.stage()
        staged._original_pages["pages"][0]["events"][0]["recipient"]="fraud@safe.example"
        with self.assertRaises(NativeV10ProviderHttpsSyncDenied):
            self.commit(staged)
        self.assert_no_evidence()
        with sqlite3.connect(self.old.private/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_https_adapter_sources"
            ).fetchone()[0],0)
    def test_second_complete_page_source_keeps_cursor_and_all_prior_proofs(self):
        self.grant()
        self.bind()
        self.serve()
        first=self.commit(self.stage())
        self.assertEqual(first["suppression_generation"],1)
        second_plan=NativeV10ProviderHttpsPagePlan(
            original_account_id="migration-mail-account",
            provider_id="synthetic-provider",feed_id="synthetic-adapter-read-001",
            destinations=("provider_page_a",),
            cursor_before="cursor002",expected_final_cursor="cursor003",
        )
        self.serve([page(idx=0,
            events=[event("unsubscribe","followup@safe.example",
                          "provider-deny-event-00004")],
            cursor_before="cursor002",cursor_after="cursor003",
            has_more=False,complete=True)])
        path,pin=self.save_independent_source_head()
        second_stage=self.stage(second_plan)
        second=self.commit(
            second_stage,generation=1,
            **self.current_external_head(path,pin),
        )
        self.assertEqual(second["added_evidence_count"],1)
        self.assertEqual(second["suppression_generation"],2)
        self.assertEqual(self.bridge._source_journal.verify_by_host()[
            "sources_verified"
        ],2)
        with sqlite3.connect(self.old.private/"authority.sqlite") as db:
            rows=db.execute(
                "SELECT sequence,previous_receipt_hmac,receipt_hmac "
                "FROM v10_core_https_adapter_sources ORDER BY sequence"
            ).fetchall()
        self.assertEqual([x[0] for x in rows],[1,2])
        self.assertEqual(rows[1][1],rows[0][2])
        core=self.old.core()
        with core.broker._lock,core.broker._connect() as db:
            local=core.suppression_registry._get_in_tx(
                db,account_id="migration-mail-account"
            )
            proofs=core.suppression_registry._validated_row(local)["items"]
        self.assertEqual(len(proofs),4)

    def test_removed_independent_recipient_table_rejects_complete_source_recovery(self):
        self.grant()
        self.bind()
        self.serve()
        self.commit(self.stage())
        with sqlite3.connect(self.old.private/"authority.sqlite") as db:
            db.execute("DELETE FROM v10_core_local_optouts")
        with self.assertRaises(NativeV10HttpsSourceJournalDenied):
            self.bridge._source_journal.verify_by_host()

    def test_original_private_snapshot_retains_https_page_chain_and_denials(self):
        self.grant()
        self.bind()
        self.serve()
        self.commit(self.stage())
        snapshot=self.old.f.original.root/"https-journal-native-backup"
        restore=self.old.f.original.root/"https-journal-native-restore"
        pinned=create_private_snapshot(
            source_core=self.old.private,destination=snapshot,
            stopped_confirmed=True,
        )["manifest_sha256"]
        self.assertTrue(restore_private_core_copy(
            snapshot=snapshot,pinned_manifest_sha256=pinned,
            destination=restore,
        )["ok"])
        recovered=self.old.core(private=restore)
        journal=NativeV10HttpsSourceJournal(
            registry=recovered.suppression_registry
        )
        self.assertEqual(journal.verify_by_host()["sources_verified"],1)
        self.assertTrue(verify_backup(self.old.f.original.backup)["ok"])


    def test_external_sha_pinned_source_head_detects_complete_valid_tail_rollback(self):
        self.grant()
        self.bind()
        self.serve()
        self.commit(self.stage())
        path,pin=self.save_independent_source_head("first-immutable-head.json")
        self.assertTrue(verify_https_source_head(
            self.bridge._source_journal,file=path,
            expected_uid=os.geteuid(),pinned_sha256=pin
        )["external_sha_pin_verified"])
        self.assert_private(repr(path.name))
        next_plan=NativeV10ProviderHttpsPagePlan(
            original_account_id="migration-mail-account",
            provider_id="synthetic-provider",feed_id="synthetic-adapter-read-001",
            destinations=("provider_page_a",),
            cursor_before="cursor002",expected_final_cursor="cursor003",
        )
        self.serve([page(idx=0,
            events=[event("hard_bounce","head-fenced@safe.example",
                          "provider-deny-event-00005")],
            cursor_before="cursor002",cursor_after="cursor003",
            has_more=False,complete=True)])
        self.assertTrue(self.commit(
            self.stage(next_plan),generation=1,
            **self.current_external_head(path,pin),
        )["external_source_head_pinned"])
        path2,pin2=self.save_independent_source_head("second-immutable-head.json")
        self.assertTrue(verify_https_source_head(
            self.bridge._source_journal,file=path2,
            expected_uid=os.geteuid(),pinned_sha256=pin2
        )["checkpoint_equals_current_head"])
        # Replay older internally valid sources, with all original Core HMAC
        # material still intact. Only the INDEPENDENT newer SHA pin finds it.
        with sqlite3.connect(self.old.private/"authority.sqlite") as db:
            db.execute("DELETE FROM v10_core_https_adapter_sources WHERE sequence=2")
        self.assertEqual(self.bridge._source_journal.verify_by_host()[
            "sources_verified"
        ],1)
        with self.assertRaises(NativeV10HttpsSourceHeadDenied):
            verify_https_source_head(
                self.bridge._source_journal,file=path2,
                expected_uid=os.geteuid(),pinned_sha256=pin2,
            )

    def test_external_https_source_head_sha_mismatch_denies_without_writes(self):
        self.grant()
        self.bind()
        self.serve()
        self.commit(self.stage())
        path,pin=self.save_independent_source_head("independent-sha.json")
        with self.assertRaises(NativeV10HttpsSourceHeadDenied):
            verify_https_source_head(
                self.bridge._source_journal,file=path,
                expected_uid=os.geteuid(),pinned_sha256="0"*64,
            )
        self.assertEqual(self.bridge._source_journal.verify_by_host()[
            "sources_verified"
        ],1)

    def test_second_source_denied_when_no_independent_pin(self):
        self.grant()
        self.bind()
        self.serve()
        self.commit(self.stage())
        second_plan=NativeV10ProviderHttpsPagePlan(
            original_account_id="migration-mail-account",
            provider_id="synthetic-provider",feed_id="synthetic-adapter-read-001",
            destinations=("provider_page_a",),
            cursor_before="cursor002",expected_final_cursor="cursor003",
        )
        self.serve([page(idx=0,
            events=[event("unsubscribe","no-pin@safe.example",
                          "provider-deny-event-00006")],
            cursor_before="cursor002",cursor_after="cursor003",
            has_more=False,complete=True)])
        with self.assertRaises(NativeV10HttpsSourceJournalDenied):
            self.commit(self.stage(second_plan),generation=1)
        self.assertEqual(self.bridge._source_journal.verify_by_host()[
            "sources_verified"
        ],1)
        with self.core.broker._lock,self.core.broker._connect() as db:
            row=self.core.suppression_registry._get_in_tx(
                db,account_id="migration-mail-account"
            )
            self.assertEqual(len(self.core.suppression_registry._validated_row(
                row
            )["items"]),3)
    def test_https_source_audit_is_project_scoped_even_if_other_rows_exist(self):
        self.grant()
        self.bind()
        self.serve()
        self.commit(self.stage())
        # A foreign project has a distinct Core authority boundary. Its
        # records must neither be reported nor allowed to make this
        # original project's source ledger inaccessible.
        with sqlite3.connect(self.old.private/"authority.sqlite") as db:
            db.execute(
                "INSERT INTO v10_core_https_adapter_sources ("
                "owner_id,tenant_id,account_id,provider_id,feed_id,sequence,"
                "source_sha256,previous_receipt_hmac,entries_ciphertext,"
                "entries_hmac,receipt_hmac,created_unix) "
                "SELECT ?,?,account_id,provider_id,feed_id,sequence,"
                "source_sha256,previous_receipt_hmac,entries_ciphertext,"
                "entries_hmac,receipt_hmac,created_unix "
                "FROM v10_core_https_adapter_sources WHERE sequence=1",
                ("separate-actor","separate-project"),
            )
        self.assertEqual(self.bridge._source_journal.verify_by_host()[
            "sources_verified"
        ],1)
        path,pin=self.save_independent_source_head("scoped-head.json")
        self.assertEqual(verify_https_source_head(
            self.bridge._source_journal,file=path,
            expected_uid=os.geteuid(),pinned_sha256=pin
        )["current_heads"],1)

    def test_external_zero_source_genesis_is_mandatory_even_on_first_sync(self):
        self.grant()
        self.bind()
        self.serve()
        staged=self.stage()
        # A true first acquisition cannot simply trust local 'empty':
        # a fully rolled-back older installation would look identical.
        with self.assertRaises(NativeV10HttpsSourceJournalDenied):
            self.bridge.commit_by_host(
                staged,expected_suppression_generation=0,
                authorized_operator="original-owner",operator_confirmed=True,
            )
        self.assert_no_evidence()
        self.assertEqual(self.bridge._source_journal.verify_by_host()[
            "sources_verified"
        ],0)
        genesis,genesis_sha=self.save_independent_source_head(
            "explicit-empty-genesis.json"
        )
        self.assertEqual(verify_https_source_head(
            self.bridge._source_journal,file=genesis,
            expected_uid=os.geteuid(),pinned_sha256=genesis_sha
        )["current_heads"],0)
        self.serve()
        allowed=self.commit(
            self.stage(),**self.current_external_head(genesis,genesis_sha),
        )
        self.assertEqual(allowed["added_evidence_count"],3)
        self.assertTrue(allowed["external_source_head_pinned"])
        self.assertEqual(self.bridge._source_journal.verify_by_host()[
            "sources_verified"
        ],1)


if __name__=="__main__":
    unittest.main()
