"""Real native v10 Core + original durable publisher verification, no plugins.

Original host actor & project group are bound to the Core's real private
security broker. Publisher signing keys are freshly generated only in CI;
the verified package is never an auto-installation or a grant.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"scripts"))
sys.path.insert(0,str(ROOT/"tests"))

from postmaster.v10_core_standalone import (
    NativeV10Core,NativeV10CoreSettings,
)
from postmaster.v10_core_signed_candidate_review import (
    NativeV10SignedCandidateDenied,
)
from postmaster.plugin_durable_publisher_trust_v10 import DurablePublisherTrustStore
from postmaster.plugin_signed_wasm_package_v10 import CoreSignedWasmPackageVerifier
from postmaster.plugin_tool_catalog_v10 import TrustedCaller,VerifiedArtifact
from test_v10_signed_external_wasm_installer import (
    signed_bundle,PLUGIN,PUBLISHER,INSTALL,
)
from v10_state_transition import prepare_fresh


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "real original Core and private durable publisher trust must be nonroot")
class NativeV10SignedCandidateHostReviewTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix="v10-signed-review-")
        self.addCleanup(temp.cleanup)
        root=Path(temp.name)
        stage=root/"fresh"
        prepare_fresh(stage)
        env=root/"original-private.env"
        env.write_text("TZ=Europe/Rome\nENABLE_SEND=false\n",encoding="utf-8")
        env.chmod(0o600)
        security=root/"original-v10-core-security"
        security.mkdir(mode=0o700)
        self.db=security/"broker.sqlite"
        self.caller=TrustedCaller("original-owner","original-project")
        settings=NativeV10CoreSettings(
            mode="fresh",staged=stage,candidate_environment=env,
            broker_db=self.db,runtime_uid=os.geteuid(),
            tenant_id=self.caller.tenant_id,
            principal_id=self.caller.principal_id,
        )
        self.core=NativeV10Core(settings=settings)
        trustdir=root/"separate-private-publisher-roots"
        trustdir.mkdir(mode=0o700)
        self.trust=DurablePublisherTrustStore(trustdir/"public-trust.sqlite")
        self.private=Ed25519PrivateKey.generate()
        pub=self.private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.key_id=self.trust.trust_by_host(
            publisher_id=PUBLISHER,public_key=pub,
            allowed_plugins=(PLUGIN,),
            authorized_actor=self.caller.principal_id,user_confirmed=True,
        )
        self.verifier=CoreSignedWasmPackageVerifier(trust=self.trust)
        # Exact Component Model magic is checked by signature verifier,
        # not compiled/JITed by the production Core inspection interface.
        self.component=b"\x00asm\x0d\x00\x01\x00"
        self.package=signed_bundle(self.private,self.component)
        self.pin=hashlib.sha256(self.package).hexdigest()

    def inspect(self,**changes):
        kwargs=dict(
            package=self.package,installation_id=INSTALL,
            expected_package_sha256=self.pin,
            verifier=self.verifier,
            actor=self.caller,
            host_authenticated=True,
            host_is_administrator=True,
            user_confirmed=True,
        )
        kwargs.update(changes)
        return self.core.inspect_signed_candidate_by_host(**kwargs)

    def state(self):
        with sqlite3.connect(self.db) as db:
            return tuple(db.execute(
                "SELECT COUNT(*) FROM "+table,
            ).fetchone()[0] for table in (
                "v10_plugin_installations","v10_plugin_lifecycle_audit",
                "plugin_grants",
            ))

    def test_real_native_core_verifies_durable_ed25519_and_wit_without_execution(self):
        before=self.state()
        self.assertEqual(before,(0,0,0))
        with patch("subprocess.Popen",side_effect=AssertionError("Runner spawned")):
            result=self.inspect()
        self.assertTrue(result["publisher_signature_verified"])
        self.assertTrue(result["publisher_trust_durable_and_current"])
        self.assertEqual(result["plugin_id"],PLUGIN)
        self.assertEqual(result["publisher_id"],PUBLISHER)
        self.assertEqual(result["publisher_key_id"],self.key_id)
        self.assertEqual(result["component_sha256"],hashlib.sha256(self.component).hexdigest())
        self.assertEqual(result["signed_package_sha256"],self.pin)
        self.assertEqual(result["requested_capabilities"],[
            "contacts.list_full","contacts.priority_view",
        ])
        self.assertEqual(result["wit_import_slot_count"],2)
        for field in (
            "typed_wasmtime_guest_compiled",
            "owner_resource_permissions_granted",
            "reviewed_core_service_bindings_approved",
            "rust_runner_started","per_plugin_kernel_isolation_attested",
            "plugin_execution_admitted","smtp_send_enabled",
        ):
            self.assertFalse(result[field],field)
        self.assertEqual(self.state(),before)
        status=self.core.status()
        self.assertTrue(status["host_only_signed_candidate_inspection_available"])
        self.assertFalse(status["untrusted_plugin_execution_enabled"])
        names={tool.name for tool in asyncio.run(self.core.build_mcp().list_tools())}
        self.assertFalse(any("signed_candidate" in name for name in names))
        self.assertFalse(any("plugin_install" in name for name in names))

    def test_untrusted_or_revoked_publisher_cannot_satisfy_original_core_preview(self):
        # A non-durable volatile trust store is not a suitable native
        # Core source of authority across process restarts.
        from postmaster.plugin_signed_wasm_package_v10 import CorePublisherTrustStore
        ephemeral=CorePublisherTrustStore()
        with self.assertRaises(NativeV10SignedCandidateDenied):
            self.inspect(verifier=CoreSignedWasmPackageVerifier(trust=ephemeral))
        self.trust.revoke_by_host(
            publisher_id=PUBLISHER,key_id=self.key_id,
            authorized_actor=self.caller.principal_id,user_confirmed=True,
        )
        with self.assertRaises(NativeV10SignedCandidateDenied):
            self.inspect()
        self.assertEqual(self.state(),(0,0,0))

    def test_tampering_or_wrong_exact_host_pin_is_denied(self):
        with self.assertRaises(NativeV10SignedCandidateDenied):
            self.inspect(expected_package_sha256="b"*64)
        tampered=signed_bundle(
            self.private,self.component,tamper=self.component+b"tampered",
        )
        with self.assertRaises(NativeV10SignedCandidateDenied):
            self.inspect(package=tampered,
                         expected_package_sha256=hashlib.sha256(tampered).hexdigest())
        self.assertEqual(self.state(),(0,0,0))

    def test_original_host_actor_admin_confirmation_is_not_guest_claim(self):
        for field,bad in (
            ("actor",TrustedCaller("another-admin","original-project")),
            ("actor",TrustedCaller("original-owner","other-project")),
            ("host_authenticated",False),("host_authenticated",1),
            ("host_is_administrator",False),("host_is_administrator",1),
            ("user_confirmed",False),("user_confirmed",1),
            ("expected_package_sha256","A"*64),
            ("expected_package_sha256",True),
            ("package",bytearray(self.package)),
        ):
            with self.subTest(field=field,bad=type(bad).__name__):
                with self.assertRaises(NativeV10SignedCandidateDenied):
                    self.inspect(**{field:bad})
        self.assertEqual(self.state(),(0,0,0))

    def test_existing_enabled_installation_cannot_be_upgraded_by_preview(self):
        art=VerifiedArtifact(
            PLUGIN,INSTALL,hashlib.sha256(self.component).hexdigest(),
        )
        self.core.authority.activate_installation_by_host(
            art,tenant_id=self.caller.tenant_id,generation=1,
            authorized_actor=self.caller.principal_id,user_confirmed=True,
        )
        before=self.state()
        self.assertEqual(before[:2],(1,1))
        with self.assertRaises(NativeV10SignedCandidateDenied):
            self.inspect()
        self.assertEqual(self.state(),before)


if __name__=="__main__":
    unittest.main()
