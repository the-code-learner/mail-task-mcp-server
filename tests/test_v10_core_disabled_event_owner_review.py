"""15 real Core session+SQLite WAL owner quarantine after plugin removal tests.

No fake JWT header is accepted. Original owner identity comes from actual
CoreAuthorityLedger v10_core_sessions; the HMAC event/attempt chain is
validated before irreversible review; no guest, provider or replay runs.
"""
from __future__ import annotations

from dataclasses import replace
import hashlib
import os
from pathlib import Path
import signal
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
from postmaster.plugin_core_disabled_event_owner_review_v10 import (
    CoreOriginalOwnerEventReviewDenied,
    OriginalCoreDisabledEventOwnerReviewV10,
)
from postmaster.plugin_core_event_handoff_v10 import (
    CoreGenericEventHandoffV10,CoreV10EventHandoffDenied,
)
from postmaster.plugin_core_transactional_event_outbox_v10 import (
    CoreGenericTransactionalEventOutboxV10,CoreV10EventOutboxDenied,
)
from postmaster.plugin_extension_surfaces_v10 import (
    SurfaceRegistry,Surface,Contribution,
)
from postmaster.plugin_permissions_v10 import PermissionBroker
from postmaster.plugin_tool_catalog_v10 import TrustedCaller,VerifiedArtifact

_EVENT="crm.event"
_DIGEST="a"*64
_PAYLOAD=hashlib.sha256(b"original Core event fixture, no real data").hexdigest()


class CoreOriginalOwnerQuarantineAfterPluginDisableTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(prefix="v10-owner-generic-event-review-")
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        os.chmod(self.root,0o700)
        self.env=patch.dict(os.environ,{"POSTMASTER_V10_DEV_ONLY":"1"})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.caller=TrustedCaller("alice","tenant-a")
        self.artifact=VerifiedArtifact(
            "example.crm","inst_12345678","a"*64,
        )
        self.broker=PermissionBroker(self.root/"permissions.sqlite")
        self.authority=CoreAuthorityLedger(self.broker)
        self.authority.activate_installation_by_host(
            self.artifact,tenant_id="tenant-a",generation=1,
            authorized_actor="alice",user_confirmed=True,
        )
        self.session=self.authority.start_session_by_host(
            self.caller,ttl_seconds=3600,
            authenticated_actor="alice",verified_login=True,
        )
        self.registry=SurfaceRegistry(
            [Surface(
                _EVENT,"event",1,"after_commit",_DIGEST,
                "contacts.events.read",
            )],
            can_publish=lambda art,point:art==self.artifact,
            can_view=lambda caller,point:isinstance(caller,TrustedCaller)
                and caller.tenant_id=="tenant-a",
            installation_active=lambda entry:self.authority.is_active_installation(
                entry.identity,tenant_id=entry.tenant_id,generation=1,
            ),
            multi_tenant=True,
            can_publish_tenant=lambda tenant,art,point:tenant=="tenant-a",
        )
        self.registry.install(
            self.artifact,[Contribution("on_event",_EVENT,1)],
            tenant_id="tenant-a",
        )
        self.entry=self.registry.discover(self.caller,_EVENT)[0]
        self.data_root=self.root/"domain"
        self.data_root.mkdir(mode=0o700)
        self.source=CoreGenericTransactionalEventOutboxV10(
            root=self.data_root,host_hmac_key=b"A"*32,
            surfaces=self.registry,explicit_development_opt_in=True,
            initialize_new_database=True,
        )
        self.event=self.commit_source("op_owneroriginal12345")
        self.handoff=CoreGenericEventHandoffV10(
            source=self.source,host_hmac_key=b"B"*32,
            original_installation_active=lambda caller,entry,generation:
                self.authority.is_active_installation(
                    entry.identity,tenant_id=caller.tenant_id,
                    generation=generation,
                ),
            owner_scoped_event_access=lambda caller,entry,point:
                caller==self.caller and point.name==_EVENT,
            explicit_development_opt_in=True,initialize_mode=True,
        )
        prepared=self.handoff.prepare_once_by_host(
            caller=self.caller,contribution=self.entry,generation=1,
            event_id=self.event,explicit_owner_approval=True,
        )
        self.claim=prepared.claim_hash
        self.handoff.arm_before_any_guest_ipc_by_host(
            caller=self.caller,contribution=self.entry,generation=1,
            event_id=self.event,claim_hash=self.claim,
            explicit_core_dispatch=True,
        )
        self.review=OriginalCoreDisabledEventOwnerReviewV10(
            handoff=self.handoff,authority=self.authority,
            independent_owner_review_key=b"C"*32,
            explicit_development_opt_in=True,
        )

    def commit_source(self,operation):
        with self.source._connect() as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            receipt=self.source.append_under_domain_transaction(
                db=db,core_caller=self.caller,operation_id=operation,
                event_name=_EVENT,
                resource_handle="res_contact12345678",
                payload_sha256=_PAYLOAD,
            )
        return receipt.event_id

    def disable(self):
        self.authority.disable_installation_by_host(
            self.artifact,tenant_id="tenant-a",
            authorized_actor="alice",user_confirmed=True,
        )
        self.assertFalse(self.authority.is_active_installation(
            self.artifact,tenant_id="tenant-a",generation=1,
        ))

    def issue(self,**changes):
        settings={
            "caller":self.caller,"host_session_id":self.session,
            "event_id":self.event,"claim_hash":self.claim,
            "explicit_owner_review_click":True,
        }
        settings.update(changes)
        return self.review.issue_short_lived_review_intent_by_host(**settings)

    def commit(self,intent,**changes):
        settings={
            "caller":self.caller,"host_session_id":self.session,
            "intent":intent,"explicit_second_owner_confirmation":True,
        }
        settings.update(changes)
        return self.review.quarantine_original_ambiguous_after_disable_by_host(
            **settings,
        )

    def status(self):
        return self.handoff.audit_all()

    def test_owner_can_permanently_quarantine_in_doubt_after_plugin_removed(self):
        self.disable()
        intent=self.issue()
        receipt=self.commit(intent)
        self.assertEqual(receipt.terminal_state,"operator_review")
        self.assertFalse(receipt.plugin_installed_or_reactivated)
        self.assertFalse(receipt.auto_replay_allowed)
        self.assertFalse(receipt.production_ready)
        report=self.status()
        self.assertEqual(report["operator_review"],1)
        self.assertEqual(report["in_doubt"],0)
        self.assertEqual(report["attempts_replayable_after_crash"],0)
        self.assertFalse(self.authority.is_active_installation(
            self.artifact,tenant_id="tenant-a",generation=1,
        ))
        self.assertEqual(self.source.audit_all()["event_count"],1)

    def test_active_plugin_may_be_quarantined_without_invocation_or_ack(self):
        self.assertEqual(self.commit(self.issue()).terminal_state,"operator_review")
        self.assertEqual(self.status()["operator_review"],1)
        self.assertEqual(self.status()["accepted"],0)

    def test_missing_first_owner_action_denied_without_new_journal_row(self):
        self.disable()
        with self.assertRaises(CoreOriginalOwnerEventReviewDenied):
            self.issue(explicit_owner_review_click=False)
        self.assertEqual(self.status()["in_doubt"],1)

    def test_missing_second_explicit_owner_confirmation_denied(self):
        self.disable()
        with self.assertRaises(CoreOriginalOwnerEventReviewDenied):
            self.commit(self.issue(),explicit_second_owner_confirmation=False)
        self.assertEqual(self.status()["in_doubt"],1)

    def test_forged_or_unbound_original_Core_session_denied(self):
        self.disable()
        with self.assertRaises(CoreOriginalOwnerEventReviewDenied):
            self.issue(host_session_id="a"*32)
        with self.assertRaises(CoreOriginalOwnerEventReviewDenied):
            self.commit(self.issue(),host_session_id="b"*32)
        self.assertEqual(self.status()["in_doubt"],1)

    def test_session_revocation_between_two_clicks_blocks_approval(self):
        intent=self.issue()
        self.authority.revoke_session_by_host(
            self.session,authorized_actor="alice",user_confirmed=True,
        )
        with self.assertRaises(CoreOriginalOwnerEventReviewDenied):
            self.commit(intent)
        self.assertEqual(self.status()["in_doubt"],1)

    def test_foreign_tenant_cannot_view_original_claim_even_with_own_login(self):
        foreign=TrustedCaller("mallory","tenant-b")
        session=self.authority.start_session_by_host(
            foreign,ttl_seconds=3600,
            authenticated_actor="mallory",verified_login=True,
        )
        with self.assertRaises(CoreOriginalOwnerEventReviewDenied):
            self.issue(caller=foreign,host_session_id=session)
        self.assertEqual(self.status()["in_doubt"],1)

    def test_other_authenticated_actor_same_tenant_not_original_source_owner(self):
        other=TrustedCaller("bob","tenant-a")
        session=self.authority.start_session_by_host(
            other,ttl_seconds=3600,
            authenticated_actor="bob",verified_login=True,
        )
        with self.assertRaises(CoreOriginalOwnerEventReviewDenied):
            self.issue(caller=other,host_session_id=session)
        self.assertEqual(self.status()["in_doubt"],1)

    def test_tampered_signed_review_intent_nonce_or_mac_denied(self):
        intent=self.issue()
        for change in (
            {"nonce":"f"*32},
            {"review_mac":"f"*64},
            {"claim_hash":"a"*64},
            {"source_event_id":"evt_"+"b"*32},
            {"tenant_id":"tenant-b"},
        ):
            with self.subTest(change=change):
                with self.assertRaises(CoreOriginalOwnerEventReviewDenied):
                    self.commit(replace(intent,**change))
        self.assertEqual(self.status()["in_doubt"],1)

    def test_expired_review_intent_never_quarantines(self):
        intent=self.issue(validity_seconds=1)
        with patch("postmaster.plugin_core_disabled_event_owner_review_v10.time.time",
                   return_value=intent.expires_epoch+2):
            with self.assertRaises(CoreOriginalOwnerEventReviewDenied):
                self.commit(intent)
        self.assertEqual(self.status()["in_doubt"],1)

    def test_replaying_review_intent_after_terminal_quarantine_refused(self):
        intent=self.issue()
        self.commit(intent)
        with self.assertRaises(CoreOriginalOwnerEventReviewDenied):
            self.commit(intent)
        self.assertEqual(self.status()["operator_review"],1)

    def test_accepted_attempt_cannot_be_turned_into_operator_review(self):
        self.handoff.acknowledge_only_after_verified_result_by_host(
            caller=self.caller,contribution=self.entry,generation=1,
            event_id=self.event,claim_hash=self.claim,
            evidence_sha256="f"*64,verified_host_outcome=True,
        )
        with self.assertRaises(CoreOriginalOwnerEventReviewDenied):
            self.issue()
        self.assertEqual(self.status()["accepted"],1)

    def test_prepared_but_never_armed_attempt_cannot_be_reviewed_as_effect(self):
        extra_event=self.commit_source("op_originalsecond1111111")
        prepared=self.handoff.prepare_once_by_host(
            caller=self.caller,contribution=self.entry,generation=1,
            event_id=extra_event,explicit_owner_approval=True,
        )
        with self.assertRaises(CoreOriginalOwnerEventReviewDenied):
            self.issue(event_id=extra_event,claim_hash=prepared.claim_hash)
        self.assertEqual(self.status()["prepared"],1)
        self.assertEqual(self.status()["in_doubt"],1)

    def test_hmac_source_tamper_is_refused_before_owner_intent_issued(self):
        with sqlite3.connect(str(self.source.path)) as db:
            db.execute(
                "UPDATE v10_extension_events SET payload_sha256=? "
                "WHERE event_id=?",
                ("e"*64,self.event),
            )
        with self.assertRaises(CoreV10EventOutboxDenied):
            self.issue()

    def test_real_sigkill_immediately_after_terminal_commit_never_rearms_guest(self):
        if not hasattr(os,"fork"):
            raise AssertionError("real Linux fork required")
        self.disable()
        intent=self.issue()
        child=os.fork()
        if child==0:
            try:
                self.commit(intent)
                os.kill(os.getpid(),signal.SIGKILL)
            except BaseException:
                os._exit(88)
            os._exit(89)
        got,status=os.waitpid(child,0)
        self.assertEqual(got,child)
        self.assertTrue(os.WIFSIGNALED(status))
        self.assertEqual(os.WTERMSIG(status),signal.SIGKILL)
        self.assertEqual(self.status()["operator_review"],1)
        with self.assertRaises(CoreOriginalOwnerEventReviewDenied):
            self.commit(intent)
        self.assertFalse(self.authority.is_active_installation(
            self.artifact,tenant_id="tenant-a",generation=1,
        ))


if __name__=="__main__":
    unittest.main()
