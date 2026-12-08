"""Independent offline original Ed25519 source proof, no live plugin runtime.

The recovered private Core SQLite can be fully internally self-consistent
yet contain a forged original ZIP. This test makes signature/contract proof
independent from its stored SHA and original Core local audit fields.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import sys
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"scripts"))
sys.path.insert(0,str(ROOT/"tests"))

from postmaster.plugin_permissions_v10 import SERVICE_OPERATIONS
from test_v10_signed_external_wasm_installer import (
    signed_bundle,PLUGIN,PUBLISHER,INSTALL,
)
from v10_signed_archive_offline_proof import (
    verify_signed_archive_offline,OfflineSignedArchiveDenied,_CAPABILITIES,
)


class OriginalSignedZipOfflineProofTests(unittest.TestCase):
    def setUp(self):
        self.private=Ed25519PrivateKey.generate()
        self.pub=self.private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.component=b"\x00asm\x0d\x00\x01\x00"
        self.package=signed_bundle(self.private,self.component)
        self.pubid=hashlib.sha256(self.pub).hexdigest()

    def verify(self,pack=None,**overrides):
        package=self.package if pack is None else pack
        args=dict(
            archive=package,installation_id=INSTALL,
            plugin_id=PLUGIN,plugin_version="1.0.0",
            publisher_id=PUBLISHER,publisher_key_id=self.pubid,
            artifact_sha256=hashlib.sha256(self.component).hexdigest(),
            package_sha256=hashlib.sha256(package).hexdigest(),
            public_key=self.pub,
        )
        args.update(overrides)
        verify_signed_archive_offline(**args)

    def test_exact_independent_original_signed_archive_wit_and_ed25519(self):
        self.verify()
        self.assertEqual(len(self.component),8)

    def test_broker_service_capability_schema_matches_independent_offline_verifier(self):
        # If the original PermissionBroker adds a new capability, offline
        # Core backup may not silently treat an unknown WIT request as safe.
        self.assertEqual(_CAPABILITIES,SERVICE_OPERATIONS)

    def test_bad_original_pub_or_signature_rejected_with_rehashed_internal_sha(self):
        altered=signed_bundle(
            self.private,self.component,other_signature=b"X"*64,
        )
        with self.assertRaises(OfflineSignedArchiveDenied):
            self.verify(pack=altered)
        other=Ed25519PrivateKey.generate().public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        with self.assertRaises(OfflineSignedArchiveDenied):
            self.verify(public_key=other)
        with self.assertRaises(OfflineSignedArchiveDenied):
            self.verify(publisher_key_id="a"*64)
        with self.assertRaises(OfflineSignedArchiveDenied):
            self.verify(package_sha256="b"*64)

    def test_original_component_tampering_denied_even_when_zip_sha_recomputed(self):
        altered=signed_bundle(
            self.private,self.component,tamper=self.component+b"x",
        )
        with self.assertRaises(OfflineSignedArchiveDenied):
            self.verify(pack=altered)

    def test_valid_original_signature_never_approves_invalid_wit_or_capability(self):
        changes=[
            {"requested_capabilities":["contacts.list_full"]},
            {"requested_capabilities":["contacts.list_full","mail.messages.send"]},
            {"requested_capabilities":["contacts.priority_view","contacts.list_full"]},
        ]
        for change in changes:
            with self.subTest(change=change):
                with self.assertRaises(OfflineSignedArchiveDenied):
                    self.verify(pack=signed_bundle(
                        self.private,self.component,manifest_changes=change,
                    ))
        for change in (
            {"imports":[]},{"contract_version":3},
            {"abi":"attacker:untrusted/wit@1.0"},
        ):
            with self.subTest(wit=change):
                with self.assertRaises(OfflineSignedArchiveDenied):
                    self.verify(pack=signed_bundle(
                        self.private,self.component,wit_changes=change,
                    ))

    def test_forbidden_zip_members_or_compression_denied(self):
        import zipfile
        for changes in (
            {"extra_members":{"evil.py":b"print(0)"}},
            {"compression":zipfile.ZIP_DEFLATED},
        ):
            with self.subTest(changes=changes):
                with self.assertRaises(OfflineSignedArchiveDenied):
                    self.verify(pack=signed_bundle(
                        self.private,self.component,**changes,
                    ))

    def test_signed_original_archive_context_cannot_migrate_undocumented_installation(self):
        for case in (
            {"installation_id":"inst_untrusted"},
            {"installation_id":"../v9-data"},
            {"plugin_id":"evil.invalid"},
            {"plugin_version":"2.0.0"},
            {"publisher_id":"org.evil"},
            {"artifact_sha256":"a"*64},
        ):
            with self.subTest(case=case):
                with self.assertRaises(OfflineSignedArchiveDenied):
                    self.verify(**case)


if __name__=="__main__":
    unittest.main()
