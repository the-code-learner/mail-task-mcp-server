"""Actual owner-only trust-file → independently signed remote Core HEAD.

The operator process is a genuine separate Python executable started over
real TLS by the prior #496 operator acceptance fixture. Tested as UID65532,
network confined to localhost; no live v9, mail, Core production or Docker.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import secrets
import unittest

import test_v10_operator_remote_head_service as operator_fixture_module
from v10_remote_monotonic_head_client import V10RemoteHeadClientDenied
from v10_original_external_head_anchor import (
    OriginalOutsideHostHead,V10OutsideOriginalHeadDenied,
)
from v10_fresh_external_head_anchor import (
    FreshOutsideHostHead,V10OutsideFreshHeadDenied,
)
from v10_remote_head_trust_bootstrap import (
    build_original_v10_operator_trusted_remote_client_by_host as load,
    audit_original_v10_host_external_head_before_mutation as audit,
    V10OperatorRemoteHeadTrustDenied,
)


class RealOperatorTrustBootstrapTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("real operator UID65532 isolated trust bootstrap mandatory")
        svc=operator_fixture_module.RealOperatorRemoteHeadServiceCLITests(
            "test_operator_executable_starts_signed_TLS_CAS_persists_and_gracefully_stops"
        )
        self.addCleanup(svc.doCleanups)
        svc.setUp()
        svc.start()
        self.svc=svc
        self.f=svc.fixture
        self._host_key=b"Z"*32

    def params(self,*,mode="upgrade",root=None,token=None,trust=None,
               ca=None,endpoint=None):
        f=self.f
        path=(f.install_root if mode=="upgrade" else
              f.fresh_root/"first-source-free-core")
        return {
            "mode":mode,
            "verified_private_core_root":path if root is None else root,
            "endpoint_https_url":(
                f"https://localhost:{f.port}"
                if endpoint is None else endpoint
            ),
            "operator_token_file":self.svc.token if token is None else token,
            "pinned_public_key_file":self.svc.pinned if trust is None else trust,
            "pinned_tls_ca_file":f.ca if ca is None else ca,
            "explicit_development_opt_in":True,
        }

    def original(self,remote):
        f=self.f
        return OriginalOutsideHostHead(
            anchor_root=f.anchor,private_core_root=f.install_root,
            expected_source_commit="a"*40,
            expected_archive_sha256="b"*64,
            host_key=self._host_key,
            remote_monotonic_client_by_host=remote,
        )

    def fresh(self,remote):
        f=self.f
        target=f.fresh_root/"first-source-free-core"
        return FreshOutsideHostHead(
            anchor_root=f.fresh_anchor,private_core_root=target,
            expected_source_commit="a"*40,
            expected_archive_sha256="b"*64,
            host_key=b"F"*32,
            remote_monotonic_client_by_host=remote,
        )

    def test_operator_real_file_trust_fresh_and_upgrade_separate_streams(self):
        upgrade=load(**self.params())
        fresh=load(**self.params(mode="fresh"))
        self.assertNotEqual(upgrade._stream,fresh._stream)
        original=self.original(upgrade)
        first=audit(
            client=upgrade,original_or_fresh_outside_head=original,
            expected_private_root=self.f.install_root,mode="upgrade",
        )
        self.assertEqual(first["trusted_external_generation"],0)
        self.assertFalse(first["first_party_mutable_Core_SQLite_started"])
        prior=original.publish(
            generation=1,head_sha256="a"*64,
            expected_previous_head_sha256=None,
        )
        self.assertTrue(prior["independent_signed_remote_monotonic_HEAD_committed"])
        original.close()
        fresh_head=self.fresh(fresh)
        genesis=audit(
            client=fresh,original_or_fresh_outside_head=fresh_head,
            expected_private_root=self.f.fresh_root/"first-source-free-core",
            mode="fresh",
        )
        self.assertEqual(genesis["trusted_external_generation"],0)
        fresh_head.publish(
            generation=1,head_sha256="b"*64,
            expected_previous_head_sha256=None,
        )
        fresh_head.close()
        # The real fresh first-party Core creates this root under its
        # signed factory; the isolated trust protocol test must reflect
        # that persistent source-free state before testing its restart.
        (self.f.fresh_root/"first-source-free-core").mkdir(mode=0o700)
        self.assertEqual(load(**self.params()).read()[:2],(1,"a"*64))
        self.assertEqual(
            load(**self.params(mode="fresh")).read()[:2],(1,"b"*64),
        )

    def test_fresh_restart_exact_remote_signed_HEAD_and_no_phantom_new_state(self):
        target=self.f.fresh_root/"first-source-free-core"
        first=load(**self.params(mode="fresh"))
        outside=self.fresh(first)
        outside.publish(
            generation=1,head_sha256="e"*64,
            expected_previous_head_sha256=None,
        )
        outside.close()
        # A local generation was genuinely created by the original Core
        # while remote HEAD signed generation 1; simulate its private
        # root existence, NOT its SQL rows or first-party dispatcher.
        target.mkdir(mode=0o700)
        recovered=load(**self.params(mode="fresh"))
        second=self.fresh(recovered)
        verdict=audit(
            client=recovered,original_or_fresh_outside_head=second,
            expected_private_root=target,mode="fresh",
        )
        self.assertEqual(verdict["trusted_external_generation"],1)
        self.assertEqual(verdict["trusted_external_head_sha256"],"e"*64)
        second.publish(
            generation=2,head_sha256="f"*64,
            expected_previous_head_sha256="e"*64,
        )
        second.close()
        self.assertEqual(
            load(**self.params(mode="fresh")).read()[:2],(2,"f"*64),
        )
        # A restored/deleted whole fresh private Core root can never be
        # treated as a brand-new zero-generation source-free install.
        target.rmdir()
        with self.assertRaises(V10OperatorRemoteHeadTrustDenied):
            load(**self.params(mode="fresh"))

    def test_fresh_preexisting_private_state_with_remote_genesis_denied(self):
        target=self.f.fresh_root/"first-source-free-core"
        target.mkdir(mode=0o700)
        with self.assertRaises(V10OperatorRemoteHeadTrustDenied):
            load(**self.params(mode="fresh"))
        self.assertEqual(self.f.client("fresh",root=target).read()[:2],(0,None))

    def test_server_restart_keeps_same_operator_file_signer_and_signed_HEAD(self):
        client=load(**self.params())
        journal=self.original(client)
        journal.publish(
            generation=1,head_sha256="c"*64,
            expected_previous_head_sha256=None,
        )
        journal.close()
        self.svc._close()
        self.svc.start()
        newer=load(**self.params())
        root=self.original(newer)
        receipt=audit(
            client=newer,original_or_fresh_outside_head=root,
            expected_private_root=self.f.install_root,mode="upgrade",
        )
        self.assertEqual(receipt["trusted_external_generation"],1)
        self.assertEqual(receipt["trusted_external_head_sha256"],"c"*64)
        root.close()

    def test_foreign_token_wrong_public_wrong_CA_and_http_denied(self):
        secret=self.f._write_private("operator-wrong-bearer",b"f"*64)
        with self.assertRaises(V10RemoteHeadClientDenied):
            load(**self.params(token=secret)).read()
        bad_key=self.f._write_private("operator-foreign-signer",secrets.token_bytes(32))
        with self.assertRaises(V10RemoteHeadClientDenied):
            load(**self.params(trust=bad_key)).read()
        bogus=self.f._write_private("operator-foreign-CA",b"invalid-CA")
        with self.assertRaises(V10OperatorRemoteHeadTrustDenied):
            load(**self.params(ca=bogus))
        with self.assertRaises(V10OperatorRemoteHeadTrustDenied):
            load(**self.params(endpoint=f"http://localhost:{self.f.port}"))
        self.assertEqual(load(**self.params()).read()[:2],(0,None))

    def test_private_secret_mode_hardlink_symlink_alias_fail_before_TLS(self):
        os.chmod(self.svc.token,0o644)
        with self.assertRaises(V10OperatorRemoteHeadTrustDenied):
            load(**self.params())
        os.chmod(self.svc.token,0o600)
        duplicate=self.f.root/"hardlinked-operator-token"
        os.link(self.svc.token,duplicate)
        with self.assertRaises(V10OperatorRemoteHeadTrustDenied):
            load(**self.params())
        duplicate.unlink()
        alias=self.f.root/"token-symlink"
        alias.symlink_to(self.svc.token)
        with self.assertRaises(V10OperatorRemoteHeadTrustDenied):
            load(**self.params(token=alias))
        # Never accept a credential path inside the protected source.
        outside=self.f.install_root/"not-an-operator-key"
        outside.write_bytes(self.f.ca.read_bytes())
        outside.chmod(0o600)
        with self.assertRaises(V10OperatorRemoteHeadTrustDenied):
            load(**self.params(ca=outside))
        self.assertEqual(load(**self.params()).read()[:2],(0,None))

    def test_wrong_mode_root_or_no_host_approval_denied(self):
        with self.assertRaises(V10OperatorRemoteHeadTrustDenied):
            load(**{**self.params(),"explicit_development_opt_in":False})
        with self.assertRaises(V10OperatorRemoteHeadTrustDenied):
            load(**self.params(
                mode="upgrade",
                root=self.f.fresh_root/"unverified-absent-upgrade",
            ))
        with self.assertRaises(V10OperatorRemoteHeadTrustDenied):
            load(**self.params(mode="fresh",root=self.f.install_root))
        client=load(**self.params())
        journal=self.original(client)
        with self.assertRaises(V10OperatorRemoteHeadTrustDenied):
            audit(
                client=client,original_or_fresh_outside_head=journal,
                expected_private_root=self.f.install_root,mode="fresh",
            )
        journal.close()

    def test_remote_newer_generation_denies_HMAC_valid_local_snapshot(self):
        initial=load(**self.params())
        journal=self.original(initial)
        journal.publish(
            generation=1,head_sha256="1"*64,
            expected_previous_head_sha256=None,
        )
        journal.close()
        # A local disk snapshot can be rolled back, but the independent
        # signer remains at generation two.
        self.f.client().publish(
            generation=2,head_sha256="2"*64,
            expected_previous_head_sha256="1"*64,
        )
        with self.assertRaises(V10OutsideOriginalHeadDenied):
            self.original(load(**self.params()))

    def test_remote_service_loss_blocks_bound_boot_no_automatic_fallback(self):
        client=load(**self.params())
        local=self.original(client)
        self.svc._close()
        with self.assertRaises(V10OperatorRemoteHeadTrustDenied):
            audit(
                client=client,original_or_fresh_outside_head=local,
                expected_private_root=self.f.install_root,mode="upgrade",
            )
        local.close()
        self.assertEqual(list(self.f.anchor.iterdir()),[])


if __name__=="__main__":
    unittest.main()
