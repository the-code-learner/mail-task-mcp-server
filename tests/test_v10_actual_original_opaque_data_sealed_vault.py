"""True original nine-service v9→v10 encrypted inert remaining DATA proof.

Tests use independently signed original v9 DATA+CODE, all eight physically
pinned SQLite, source first-party StoredFile blobs, original credential keys,
untouched rollback and offline networkless nonroot CI. NO provider send.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import unittest

from test_v10_actual_original_file_blobs_private_derivative import (
    RealOriginalStoredFilePrivateDerivativeTests,
)
from v10_original_eight_db_private_derivative import _locked_root
from v10_original_opaque_data_sealed_vault import (
    OriginalV10OpaqueDataVaultDenied,
    derive_original_v9_opaque_data_vault,
    verify_original_v9_opaque_data_vault,
)


class RealOriginalOpaqueDataSealedVaultTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("mandatory nonroot real original v9 opaque data vault")
        parent=RealOriginalStoredFilePrivateDerivativeTests(
            "test_real_original_storedfile_blob_bytes_independently_copied"
        )
        parent.setUp()
        self.addCleanup(parent.doCleanups)
        parent.derive()
        self.parent=parent
        self.root=parent.stage.signed.base.workspace/"candidate-derived-v10-opaque"
        self.root.mkdir(mode=0o700)
        self.name=parent.stage.candidate
        self.key=os.urandom(32)
        self.original_snapshot={
            n:hashlib.sha256(item.path.read_bytes()).digest()
            for n,item in parent.stage.mount._stores.items()
        }

    def inputs(self,**changes):
        args={
            "blob_derivative_parameters":self.parent.inputs(),
            "root":self.root,
            "candidate_name":self.name,
            "host_key":self.key,
            "explicit_development_opt_in":True,
        }
        args.update(changes)
        return args

    def derive(self,**changes):
        return derive_original_v9_opaque_data_vault(**self.inputs(**changes))

    def verify(self,**changes):
        return verify_original_v9_opaque_data_vault(**self.inputs(**changes))

    def unchanged(self):
        self.parent.unchanged()
        self.assertEqual(self.original_snapshot,{
            n:hashlib.sha256(item.path.read_bytes()).digest()
            for n,item in self.parent.stage.mount._stores.items()
        })

    def first_opaque_record(self):
        doc=json.loads((self.root/self.name/"manifest.json").read_text())
        files=doc["payload"]["files"]
        self.assertTrue(files)
        name=next(iter(files))
        return name,files[name]

    def sealed_path(self,name):
        return self.root/self.name/"sealed"/(
            hashlib.sha256(name.encode("utf-8")).hexdigest()+".sealed"
        )

    def test_real_v9_remaining_secret_data_encrypted_and_all_bytes_readback(self):
        proof=self.derive()
        self.assertTrue(proof["residual_original_secret_bytes_encrypted_at_rest"])
        self.assertTrue(proof["authenticated_aes256gcm_chunk_readback_verified"])
        self.assertTrue(proof["bound_to_original_private_eight_sqlite_and_file_blobs"])
        self.assertTrue(proof["original_directory_and_user_xattr_evidence_preserved"])
        self.assertGreaterEqual(proof["source_pinned_original_remaining_data_files"],2)
        self.assertFalse(proof["original_credentials_loaded_or_decrypted_for_use"])
        self.assertFalse(proof["original_v9_legacy_plugin_data_auto_executed"])
        self.assertFalse(proof["live_cutover_authorized"])
        self.assertEqual(proof,self.verify())
        doc=json.loads((self.root/self.name/"manifest.json").read_text())
        self.assertEqual(
            len(doc["payload"]["files"]),
            proof["source_pinned_original_remaining_data_files"],
        )
        self.assertNotIn(str(self.root),str(proof))
        for name,record in doc["payload"]["files"].items():
            sealed=self.sealed_path(name)
            raw=(self.parent.stage.mount._stage/"data"/name).read_bytes()
            self.assertTrue(sealed.is_file())
            self.assertEqual(record["sha256"],hashlib.sha256(raw).hexdigest())
            self.assertNotEqual(sealed.read_bytes(),raw)
            self.assertTrue(sealed.read_bytes().startswith(b"PMV10OD1"))
            self.assertEqual(sealed.stat().st_mode&0o777,0o600)
        self.unchanged()

    def test_wrong_host_key_and_key_domain_reuse_fail_closed(self):
        with self.assertRaises(OriginalV10OpaqueDataVaultDenied):
            self.derive(explicit_development_opt_in=False)
        with self.assertRaises(OriginalV10OpaqueDataVaultDenied):
            self.derive(host_key=self.parent.blob_key)
        with self.assertRaises(OriginalV10OpaqueDataVaultDenied):
            self.derive(host_key=self.parent.stage.key)
        self.assertEqual(list(self.root.iterdir()),[])
        self.derive()
        with self.assertRaises(OriginalV10OpaqueDataVaultDenied):
            self.verify(host_key=os.urandom(32))
        self.unchanged()

    def test_ciphertext_tamper_detected_original_data_preserved(self):
        self.derive()
        name,_=self.first_opaque_record()
        target=self.sealed_path(name)
        with target.open("ab") as output:
            output.write(b"v10-only-tamper")
            output.flush()
            os.fsync(output.fileno())
        with self.assertRaises(OriginalV10OpaqueDataVaultDenied):
            self.verify()
        self.unchanged()

    def test_manifest_mac_or_source_origin_substitution_denied(self):
        self.derive()
        manifest=self.root/self.name/"manifest.json"
        raw=manifest.read_bytes()
        manifest.write_bytes(raw.replace(
            b'"production_ready":false',b'"production_ready":true'
        ))
        with self.assertRaises(OriginalV10OpaqueDataVaultDenied):
            self.verify()
        self.unchanged()

    def test_original_frozen_key_inode_swap_refused_even_when_bytes_match(self):
        self.derive()
        name,_=self.first_opaque_record()
        source=self.parent.stage.mount._stage/"data"/name
        old=source.with_name(source.name+".before-test-inode")
        source.rename(old)
        source.write_bytes(old.read_bytes())
        source.chmod(old.stat().st_mode&0o777)
        with self.assertRaises(OriginalV10OpaqueDataVaultDenied):
            self.verify()
        self.parent.stage.signed.base.assert_original_untouched()

    def test_abandoned_partial_kept_quarantined_no_auto_resume(self):
        partial=self.root/(self.name+".partial-sigkill")
        partial.mkdir(mode=0o700)
        (partial/"incomplete").write_bytes(b"partial v10 only")
        with self.assertRaises(OriginalV10OpaqueDataVaultDenied):
            self.derive()
        self.assertTrue((partial/"incomplete").is_file())
        self.assertFalse((self.root/self.name).exists())
        self.unchanged()

    def test_second_publisher_cannot_overwrite_sealed_credentials(self):
        self.derive()
        snapshot=(self.root/self.name/"manifest.json").read_bytes()
        with self.assertRaises(OriginalV10OpaqueDataVaultDenied):
            self.derive()
        self.assertEqual(snapshot,(self.root/self.name/"manifest.json").read_bytes())
        self.unchanged()

    def test_linux_directory_lock_rejects_concurrent_sealed_vault(self):
        with _locked_root(self.root,exclusive=True):
            with self.assertRaises(OriginalV10OpaqueDataVaultDenied):
                self.derive()
        self.assertEqual(list(self.root.iterdir()),[])
        self.assertTrue(self.derive()[
            "authenticated_aes256gcm_chunk_readback_verified"
        ])
        self.unchanged()

    def test_unknown_extra_encrypted_payload_refused(self):
        self.derive()
        extra=self.root/self.name/"sealed"/("0"*64+".sealed")
        extra.write_bytes(b"unexpected-encrypted-payload")
        extra.chmod(0o600)
        with self.assertRaises(OriginalV10OpaqueDataVaultDenied):
            self.verify()
        self.unchanged()


if __name__=="__main__":
    unittest.main()
