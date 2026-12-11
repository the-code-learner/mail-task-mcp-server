"""12 source-backed generic event handoff crash/no-replay and ACL tests.

All states live in one real nonroot private SQLite WAL. No actual provider,
WIT IPC, network, guest, user machine, Portainer or production keys.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import signal
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from postmaster.plugin_tool_catalog_v10 import (
    TrustedCaller,VerifiedArtifact,
)
from postmaster.plugin_extension_surfaces_v10 import (
    SurfaceRegistry,Surface,Contribution,canonical_schema_digest,
)
from postmaster.plugin_core_transactional_event_outbox_v10 import (
    CoreGenericTransactionalEventOutboxV10,
)
from postmaster.plugin_core_event_handoff_v10 import (
    CoreGenericEventHandoffV10,CoreV10EventHandoffDenied,
)

_DIGEST=canonical_schema_digest({"type":"object","additionalProperties":False})
_PAYLOAD=hashlib.sha256(b"opaque original synthetic event").hexdigest()
_EVENT="contacts.record_updated"
_ACTOR=TrustedCaller("host-alice","tenant-a")
_ARTIFACT=VerifiedArtifact("example.crm","inst_12345678","a"*64)
_EXPECTED="f"*64


class CoreGenericNoReplayEventHandoffTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix="v10-event-handoff-")
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name).resolve()
        os.chmod(self.root,0o700)
        self.env=patch.dict(os.environ,{"POSTMASTER_V10_DEV_ONLY":"1"})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.owner=True
        self.active=True
        self.source_key=b"A"*32
        self.handoff_key=b"B"*32
        self.caller=_ACTOR
        self.artifact=_ARTIFACT
        self.surfaces=SurfaceRegistry(
            [Surface(_EVENT,"event",1,"after_commit",_DIGEST,"contacts.events.read")],
            can_publish=lambda artifact,point:True,
            can_view=lambda caller,point:isinstance(caller,TrustedCaller)
                and caller.tenant_id=="tenant-a",
            installation_active=lambda entry:self.active,
            multi_tenant=True,
            can_publish_tenant=lambda tenant,artifact,point:tenant=="tenant-a",
        )
        self.surfaces.install(
            self.artifact,[Contribution("on_change",_EVENT,1)],
            tenant_id="tenant-a",
        )
        self.entry=self.surfaces.discover(self.caller,_EVENT)[0]
        self.source=CoreGenericTransactionalEventOutboxV10(
            root=self.root,host_hmac_key=self.source_key,
            surfaces=self.surfaces,explicit_development_opt_in=True,
            initialize_new_database=True,
        )
        self.event=self.commit_source_event()
        self.handoff=CoreGenericEventHandoffV10(
            source=self.source,host_hmac_key=self.handoff_key,
            original_installation_active=lambda caller,entry,gen:
                self.active and gen==1 and entry.identity==self.artifact,
            owner_scoped_event_access=lambda caller,entry,point:
                self.owner and caller.principal_id=="host-alice",
            explicit_development_opt_in=True,initialize_mode=True,
        )

    def commit_source_event(self):
        with self.source._connect() as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            receipt=self.source.append_under_domain_transaction(
                db=db,core_caller=self.caller,
                operation_id="op_original11111111",event_name=_EVENT,
                resource_handle="res_contact12345678",payload_sha256=_PAYLOAD,
            )
        return receipt.event_id

    def prepare(self,**changes):
        settings={
            "caller":self.caller,"contribution":self.entry,
            "generation":1,"event_id":self.event,
            "explicit_owner_approval":True,
        }
        settings.update(changes)
        return self.handoff.prepare_once_by_host(**settings)

    def arm(self,claim,**changes):
        settings={
            "caller":self.caller,"contribution":self.entry,
            "generation":1,"event_id":self.event,
            "claim_hash":claim,"explicit_core_dispatch":True,
        }
        settings.update(changes)
        return self.handoff.arm_before_any_guest_ipc_by_host(**settings)

    def ack(self,claim,**changes):
        settings={
            "caller":self.caller,"contribution":self.entry,
            "generation":1,"event_id":self.event,
            "claim_hash":claim,"evidence_sha256":_EXPECTED,
            "verified_host_outcome":True,
        }
        settings.update(changes)
        return self.handoff.acknowledge_only_after_verified_result_by_host(**settings)

    def review(self,claim,**changes):
        settings={
            "caller":self.caller,"contribution":self.entry,
            "generation":1,"event_id":self.event,
            "claim_hash":claim,"manual_evidence_sha256":_EXPECTED,
            "explicit_owner_review":True,
        }
        settings.update(changes)
        return self.handoff.quarantine_uncertain_by_host(**settings)

    def sigkill(self,callback):
        if not hasattr(os,"fork"):
            raise AssertionError("Linux fork required for crash test")
        child=os.fork()
        if child==0:
            try:
                callback()
            except BaseException:
                os._exit(88)
            os._exit(89)
        got,status=os.waitpid(child,0)
        if got!=child or not os.WIFSIGNALED(status):
            raise AssertionError("child did not experience real OS signal")
        self.assertEqual(os.WTERMSIG(status),signal.SIGKILL)

    def test_prepare_is_only_persisted_metadata_and_no_attempt_or_guest_call(self):
        receipt=self.prepare()
        self.assertEqual(receipt.status,"prepared")
        self.assertEqual(receipt.attempt_count,0)
        self.assertFalse(receipt.plugin_executed)
        report=self.handoff.audit_all()
        self.assertEqual(report["prepared"],1)
        self.assertEqual(report["in_doubt"],0)
        self.assertEqual(report["attempts_replayable_after_crash"],0)
        self.assertTrue(report["source_event_hmac_chain_verified"])
        self.assertTrue(report["handoff_transition_hmac_chain_verified"])

    def test_real_original_wal_in_doubt_committed_before_any_guest_io(self):
        ticket=self.prepare()
        armed=self.arm(ticket.claim_hash)
        self.assertEqual(armed.status,"in_doubt")
        self.assertEqual(armed.attempt_count,1)
        self.assertFalse(armed.auto_retry_or_dispatch_authorized)
        report=self.handoff.audit_all()
        self.assertEqual(report["in_doubt"],1)
        self.assertEqual(report["prepared"],0)
        self.assertFalse(report["guest_wit_ipc_or_network_started"])
        with self.assertRaises(CoreV10EventHandoffDenied):
            self.arm(ticket.claim_hash)

    def test_real_sigkill_immediately_after_durable_arm_never_auto_replays(self):
        ticket=self.prepare()
        self.sigkill(lambda:(
            self.arm(ticket.claim_hash),
            os.kill(os.getpid(),signal.SIGKILL),
        ))
        reopened=CoreGenericEventHandoffV10(
            source=self.source,host_hmac_key=self.handoff_key,
            original_installation_active=lambda c,e,g:True,
            owner_scoped_event_access=lambda c,e,s:True,
            explicit_development_opt_in=True,initialize_mode=False,
        )
        self.assertEqual(reopened.audit_all()["in_doubt"],1)
        with self.assertRaises(CoreV10EventHandoffDenied):
            reopened.arm_before_any_guest_ipc_by_host(
                caller=self.caller,contribution=self.entry,
                generation=1,event_id=self.event,
                claim_hash=ticket.claim_hash,explicit_core_dispatch=True,
            )
        self.assertEqual(self.source.audit_all()["event_count"],1)

    def test_real_sigkill_after_preparing_unspent_event_does_not_auto_dispatch(self):
        self.sigkill(lambda:(
            self.prepare(),
            os.kill(os.getpid(),signal.SIGKILL),
        ))
        self.assertEqual(self.handoff.audit_all()["prepared"],1)
        with self.assertRaises(CoreV10EventHandoffDenied):
            self.prepare()
        self.assertEqual(self.handoff.audit_all()["in_doubt"],0)

    def test_fake_external_acceptance_requires_explicit_verified_host_outcome(self):
        ticket=self.prepare()
        self.arm(ticket.claim_hash)
        with self.assertRaises(CoreV10EventHandoffDenied):
            self.ack(ticket.claim_hash,verified_host_outcome=False)
        self.assertEqual(self.handoff.audit_all()["in_doubt"],1)
        accepted=self.ack(ticket.claim_hash)
        self.assertEqual(accepted.status,"accepted")
        self.assertEqual(self.handoff.audit_all()["accepted"],1)
        with self.assertRaises(CoreV10EventHandoffDenied):
            self.arm(ticket.claim_hash)
        with self.assertRaises(CoreV10EventHandoffDenied):
            self.ack(ticket.claim_hash)

    def test_manual_uncertain_review_is_terminal_and_cannot_rearm_or_ack(self):
        ticket=self.prepare()
        self.arm(ticket.claim_hash)
        with self.assertRaises(CoreV10EventHandoffDenied):
            self.review(ticket.claim_hash,explicit_owner_review=False)
        receipt=self.review(ticket.claim_hash)
        self.assertEqual(receipt.status,"operator_review")
        self.assertEqual(self.handoff.audit_all()["operator_review"],1)
        for action in (self.arm,self.ack,self.review):
            with self.assertRaises(CoreV10EventHandoffDenied):
                action(ticket.claim_hash)

    def test_owner_revocation_after_prepare_refuses_original_send_arm(self):
        ticket=self.prepare()
        self.owner=False
        with self.assertRaises(CoreV10EventHandoffDenied):
            self.arm(ticket.claim_hash)
        self.assertEqual(self.handoff.audit_all()["prepared"],1)
        self.assertEqual(self.handoff.audit_all()["in_doubt"],0)

    def test_install_disable_and_wrong_generation_refuse_replay(self):
        ticket=self.prepare()
        with self.assertRaises(CoreV10EventHandoffDenied):
            self.arm(ticket.claim_hash,generation=2)
        self.active=False
        with self.assertRaises(CoreV10EventHandoffDenied):
            self.arm(ticket.claim_hash)
        self.assertEqual(self.handoff.audit_all()["in_doubt"],0)

    def test_plugin_principal_wrong_tenant_or_wrong_source_ref_denied(self):
        for changes in (
            {"caller":TrustedCaller("plugin:forged","tenant-a")},
            {"caller":TrustedCaller("host-alice","tenant-b")},
            {"event_id":"evt_"+"b"*32},
            {"explicit_owner_approval":False},
        ):
            with self.subTest(changes=changes):
                with self.assertRaises(CoreV10EventHandoffDenied):
                    self.prepare(**changes)
        self.assertEqual(self.handoff.audit_all()["prepared"],0)

    def test_valid_plugin_upgrade_cannot_retry_source_event_with_new_artifact(self):
        self.prepare()
        # Upgrade replaces the same installation, changing its artifact
        # digest and SurfaceRegistry generation; the original event must
        # not become a fresh delivery on that replacement.
        other=VerifiedArtifact("example.crm","inst_12345678","b"*64)
        self.surfaces.install(
            other,[Contribution("on_change",_EVENT,1)],tenant_id="tenant-a",
        )
        fresh=self.surfaces.discover(self.caller,_EVENT)[0]
        self.artifact=other
        self.entry=fresh
        with self.assertRaises(CoreV10EventHandoffDenied):
            self.prepare()
        self.assertEqual(self.handoff.audit_all()["distinct_target_count"],1)

    def test_tampered_first_transition_is_detected_before_any_restart_dispatch(self):
        self.prepare()
        with sqlite3.connect(str(self.source.path)) as db:
            db.execute(
                "UPDATE v10_event_handoff_transitions"
                " SET state='accepted' WHERE seq=1"
            )
        with self.assertRaises(CoreV10EventHandoffDenied):
            self.handoff.audit_all()

    def test_wrong_host_hmac_key_refused_even_when_no_handoff_has_been_made(self):
        with self.assertRaises(CoreV10EventHandoffDenied):
            CoreGenericEventHandoffV10(
                source=self.source,host_hmac_key=b"Z"*32,
                original_installation_active=lambda *a:True,
                owner_scoped_event_access=lambda *a:True,
                explicit_development_opt_in=True,initialize_mode=False,
            )
        self.assertEqual(self.handoff.audit_all()["distinct_target_count"],0)


if __name__=="__main__":
    unittest.main()
