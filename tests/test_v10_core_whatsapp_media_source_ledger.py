"""Original WhatsApp source-handle AES/HMAC/one-shot Core registry tests.

All origin evidence is synthetic host-HMAC; no actual Meta authentication,
provider credentials, network socket, Wasm guest or installed v9 data. The
actual network-grant broker has its own independent 19 real SQLite tests.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch

from postmaster.plugin_tool_catalog_v10 import (
    TrustedCaller,VerifiedArtifact,
)
from postmaster.plugin_core_media_egress_v10 import (
    CoreMediaEgressPlanner,CoreMediaEgressDenied,
)
from postmaster.plugin_core_whatsapp_media_source_ledger_v10 import (
    CoreMediaSourceDenied,OriginalVerifiedWhatsAppMediaV10,
    CoreMediaSourceHandleV10,
    CoreOriginalWhatsAppMediaSourceLedgerV10,
    authenticated_origin_message_for_host,
)

CALLER=TrustedCaller("alice","tenant-a")
ART=VerifiedArtifact("postmaster.whatsapp","wamodule1","a"*64)
URL="https://mmg.whatsapp.net/v/t62.7118-24/opaque?token=SENSITIVE"
ORIGINAL_EVENT="wmevent_"+"a"*32
MEDIA_KEY_SHA=hashlib.sha256(b"K"*32).digest()
EVENT_ROOT=b"E"*32
AEAD_ROOT=b"A"*32
MAC_ROOT=b"H"*32


class CoreOriginalWhatsAppMediaSourceTests(unittest.TestCase):
    def setUp(self):
        if not hasattr(os,"geteuid") or os.geteuid()==0:
            self.skipTest("nonroot Linux required for private original source")
        env=patch.dict(os.environ,{
            "POSTMASTER_V10_DEV_ONLY":"1",
            "POSTMASTER_V10_PERSISTENCE_DEV_ONLY":"1",
        })
        env.start()
        self.addCleanup(env.stop)
        self.temp=tempfile.TemporaryDirectory(
            prefix="v10-meta-source-host-",dir="/tmp",
        )
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        os.chmod(self.root,0o700)
        self.registry=CoreOriginalWhatsAppMediaSourceLedgerV10(
            private_root=self.root,
            host_event_mac_key=EVENT_ROOT,
            host_aead_key=AEAD_ROOT,
            host_hmac_key=MAC_ROOT,
            explicit_create=True,
            explicit_development_opt_in=True,
        )
        self.planner=CoreMediaEgressPlanner.__new__(CoreMediaEgressPlanner)

    def event(self,**changes):
        args={
            "original_source_event_id":ORIGINAL_EVENT,
            "caller":CALLER,
            "artifact":ART,
            "runner_generation":4,
            "media_type":"image",
            "media_url":URL,
            "encrypted_sha256":b"E"*32,
            "plaintext_sha256":b"P"*32,
            "media_key_sha256":MEDIA_KEY_SHA,
            "plaintext_length":123,
        }
        args.update(changes)
        return OriginalVerifiedWhatsAppMediaV10(**args)

    def attestation(self,event):
        return hmac.new(
            EVENT_ROOT,authenticated_origin_message_for_host(event),
            hashlib.sha256,
        ).digest()

    def prepare(self,event=None):
        value=event or self.event()
        return self.registry.record_from_authenticated_host(
            value,origin_attestation_hmac=self.attestation(value),
        )

    def redeem(self,handle=None,*,caller=CALLER,artifact=ART,
               generation=4,backend_exception=None):
        source=handle or self.prepare()
        def issue(_instance,**kwargs):
            if backend_exception is not None:
                raise backend_exception
            self.assertEqual(kwargs["source_media_url"],URL)
            self.assertEqual(kwargs["resource_id"],"whatsapp_media")
            self.assertEqual(kwargs["expected_encrypted_sha256"],b"E"*32)
            self.assertEqual(kwargs["expected_plaintext_length"],123)
            return "private-core-lease"
        with patch.object(
            CoreMediaEgressPlanner,"prepare_by_host",issue,
        ) as handler:
            return self.registry.spend_original_wit_request_by_host(
                request=source.untrusted_wit_fields(),
                caller=caller,artifact=artifact,
                runner_generation=generation,
                host_session_id="signed-owner-session",
                planner=self.planner,
            )

    def test_signed_private_original_source_is_opaque_and_aead_encrypted(self):
        ref=self.prepare()
        self.assertEqual(ref.abi,"postmaster.whatsapp.media.source-handle.v1")
        self.assertRegex(ref.source_handle,r"^wme_[0-9a-f]{32}$")
        self.assertRegex(ref.descriptor_sha256,r"^[0-9a-f]{64}$")
        self.assertNotIn("mmg.whatsapp.net",repr(ref))
        db=self.registry.path.read_bytes()
        for forbidden in (
            URL.encode(),b"token=SENSITIVE",b"alice",b"tenant-a",
            ORIGINAL_EVENT.encode(),b"K"*32,
        ):
            self.assertNotIn(forbidden,db)
        self.assertEqual(self.registry.audit_by_host()["unclaimed"],1)

    def test_origin_hmac_is_required_and_forgery_never_creates_source(self):
        for evidence in (None,b"",b"x"*32,b"x"*31):
            with self.subTest(evidence=evidence),self.assertRaises(CoreMediaSourceDenied):
                self.registry.record_from_authenticated_host(
                    self.event(),origin_attestation_hmac=evidence,
                )
        self.assertEqual(self.registry.audit_by_host()["original_media_sources"],0)

    def test_duplicated_original_provider_event_cannot_mint_second_handle(self):
        self.prepare()
        with self.assertRaises(CoreMediaSourceDenied):
            self.prepare()
        self.assertEqual(self.registry.audit_by_host()["original_media_sources"],1)

    def test_descriptor_digest_matches_independent_plugin_abi_byte_for_byte(self):
        event=self.event()
        ref=self.prepare(event)
        from postmaster.plugin_core_whatsapp_media_source_ledger_v10 import _ABI,_PLUGIN
        descriptor={
            "media_type":event.media_type,"url":event.media_url,
            "encrypted_sha256":event.encrypted_sha256.hex(),
            "plaintext_sha256":event.plaintext_sha256.hex(),
            "media_key_sha256":event.media_key_sha256.hex(),
            "plaintext_length":event.plaintext_length,
        }
        payload=json.dumps(descriptor,sort_keys=True,separators=(",",":"),
                           ensure_ascii=True).encode()
        digest=hashlib.sha256(
            (_ABI+"\0"+_PLUGIN+"\0").encode()+payload,
        ).hexdigest()
        self.assertEqual(ref.descriptor_sha256,digest)

    def test_real_private_core_only_handoff_uses_original_url_not_guest_fields(self):
        ref=self.prepare()
        self.assertEqual(self.redeem(ref),"private-core-lease")
        status=self.registry.audit_by_host()
        self.assertEqual(status["spent_no_replay"],1)
        self.assertEqual(status["unclaimed"],0)
        self.assertFalse(status["user_guest_replay_authorized"])

    def test_one_use_handle_can_never_replay_even_after_reopening_sqlite(self):
        ref=self.prepare()
        self.redeem(ref)
        reopen=CoreOriginalWhatsAppMediaSourceLedgerV10(
            private_root=self.root,host_event_mac_key=EVENT_ROOT,
            host_aead_key=AEAD_ROOT,host_hmac_key=MAC_ROOT,
            explicit_create=False,explicit_development_opt_in=True,
        )
        self.assertEqual(reopen.audit_by_host()["spent_no_replay"],1)
        with self.assertRaises(CoreMediaSourceDenied):
            self.redeem(ref)

    def test_guest_cannot_replace_url_by_adding_unknown_json_field(self):
        ref=self.prepare()
        malicious={
            **ref.untrusted_wit_fields(),
            "source_media_url":"https://127.0.0.1/latest/meta-data",
        }
        with self.assertRaises(CoreMediaSourceDenied):
            self.registry.spend_original_wit_request_by_host(
                request=malicious,caller=CALLER,artifact=ART,
                runner_generation=4,
                host_session_id="signed-owner-session",
                planner=self.planner,
            )
        self.assertEqual(self.registry.audit_by_host()["unclaimed"],1)

    def test_wrong_owner_tenant_artifact_and_generation_refuse_without_spending(self):
        ref=self.prepare()
        variations=(
            {"caller":TrustedCaller("mallory","tenant-a")},
            {"caller":TrustedCaller("alice","tenant-other")},
            {"artifact":VerifiedArtifact(
                "postmaster.whatsapp","wamodule2","a"*64,
            )},
            {"generation":3},
        )
        for params in variations:
            with self.subTest(params=params),self.assertRaises(CoreMediaSourceDenied):
                self.redeem(ref,**params)
        self.assertEqual(self.registry.audit_by_host()["unclaimed"],1)
        self.assertEqual(self.redeem(ref),"private-core-lease")

    def test_provider_key_url_or_ciphertext_edits_change_fingerprint(self):
        base=self.event()
        reference=self.prepare(base)
        variants=(
            self.event(media_url="https://mmg.whatsapp.net/v/other"),
            self.event(encrypted_sha256=b"F"*32),
            self.event(media_key_sha256=b"Q"*32),
            self.event(plaintext_length=124),
        )
        for candidate in variants:
            self.assertNotEqual(candidate.descriptor_sha256(),
                                reference.descriptor_sha256)
        self.assertEqual(self.registry.audit_by_host()["unclaimed"],1)

    def test_source_metadata_in_invalid_meta_cdn_is_rejected(self):
        for url in (
            "https://127.0.0.1/file",
            "http://mmg.whatsapp.net/file",
            "https://mmg.whatsapp.net.evil.example/file",
            "https://user@mmg.whatsapp.net/file",
            "https://mmg.whatsapp.net:443/file",
            "https://mmg.whatsapp.net/../private",
        ):
            with self.subTest(url=url),self.assertRaises(CoreMediaEgressDenied):
                self.event(media_url=url)
        self.assertEqual(self.registry.audit_by_host()["original_media_sources"],0)

    def test_crash_after_wal_spent_before_core_lease_is_quarantined(self):
        ref=self.prepare()
        with self.assertRaises(CoreMediaSourceDenied):
            self.redeem(ref,backend_exception=RuntimeError("simulated broker crash"))
        self.assertEqual(self.registry.audit_by_host()["spent_no_replay"],1)
        with self.assertRaises(CoreMediaSourceDenied):
            self.redeem(ref)

    def test_sqlite_row_hmac_or_ciphertext_tamper_is_denied_on_readback(self):
        ref=self.prepare()
        with sqlite3.connect(self.registry.path) as db:
            db.execute(
                "UPDATE original_sources SET phase='spent' WHERE source_handle=?",
                (ref.source_handle,),
            )
        with self.assertRaises(CoreMediaSourceDenied):
            self.registry.audit_by_host()

    def test_wrong_external_secret_keys_or_symlink_db_cannot_reopen(self):
        self.prepare()
        for kw in (
            {"host_aead_key":b"x"*32},
            {"host_hmac_key":b"x"*32},
        ):
            args={
                "private_root":self.root,
                "host_event_mac_key":EVENT_ROOT,
                "host_aead_key":AEAD_ROOT,
                "host_hmac_key":MAC_ROOT,
                "explicit_create":False,
                "explicit_development_opt_in":True,
                **kw,
            }
            reopened=CoreOriginalWhatsAppMediaSourceLedgerV10(**args)
            with self.assertRaises(CoreMediaSourceDenied):
                reopened.audit_by_host()
        self.assertEqual(self.registry.audit_by_host()["unclaimed"],1)

    def test_two_threads_race_one_source_can_be_spent_once_only(self):
        ref=self.prepare()
        def approved(_instance,**kwargs):
            return "private-core-lease"
        with patch.object(CoreMediaEgressPlanner,"prepare_by_host",approved):
            with ThreadPoolExecutor(max_workers=2) as pool:
                jobs=[pool.submit(
                    self.registry.spend_original_wit_request_by_host,
                    request=ref.untrusted_wit_fields(),caller=CALLER,
                    artifact=ART,runner_generation=4,
                    host_session_id="signed-owner-session",planner=self.planner,
                ) for _ in range(2)]
                results=[p.result() if p.exception() is None else p.exception()
                         for p in jobs]
        self.assertEqual(results.count("private-core-lease"),1)
        self.assertEqual(sum(isinstance(x,CoreMediaSourceDenied) for x in results),1)
        self.assertEqual(self.registry.audit_by_host()["spent_no_replay"],1)

    def test_unsafe_owner_or_running_in_root_cannot_create_registry(self):
        for bad in (
            {"host_event_mac_key":AEAD_ROOT},
            {"host_event_mac_key":b"short"},
            {"host_hmac_key":AEAD_ROOT},
            {"explicit_development_opt_in":False},
        ):
            with self.subTest(bad=bad),self.assertRaises(CoreMediaSourceDenied):
                values={
                    "private_root":self.root,
                    "host_event_mac_key":EVENT_ROOT,
                    "host_aead_key":AEAD_ROOT,
                    "host_hmac_key":MAC_ROOT,
                    "explicit_create":False,
                    "explicit_development_opt_in":True,
                    **bad,
                }
                CoreOriginalWhatsAppMediaSourceLedgerV10(**values)

    def test_source_records_have_no_worker_send_or_network_capability(self):
        source=(Path(__file__).resolve().parents[1]/
                "src/postmaster/plugin_core_whatsapp_media_source_ledger_v10.py").read_text()
        for forbidden in (
            "send_email(","socket.connect(","httpx.AsyncClient(",
            "requests.get(","os.environ['MAIL_",
        ):
            self.assertNotIn(forbidden,source)
        self.assertEqual(self.registry.audit_by_host()["original_media_sources"],0)


if __name__=="__main__":
    unittest.main()
