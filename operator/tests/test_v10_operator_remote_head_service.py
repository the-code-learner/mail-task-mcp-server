"""Actual externally runnable operator-only TLS signer, no v9/Core state.

Runs a separately spawned Python service executable under UID65532,
Ed25519 identity pinned via a 0600 public trust file, token read only
from 0600 host file, TLS CA pinned; real SIGTERM clean stop and restart.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import unittest

from cryptography.hazmat.primitives import serialization
import test_v10_ci_remote_monotonic_head_authority as remote_fixture_module


class RealOperatorRemoteHeadServiceCLITests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("real nonroot separate authority executable required")
        self.fixture=remote_fixture_module.RemoteIndependentMonotonicHeadTests(
            "test_real_tls_ed25519_genesis_and_two_durable_single_writer_generations"
        )
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.fixture.stop()
        self._initial_remote_files=self._remote_files()
        f=self.fixture
        self.signer=f._write_private("operator-ed25519-private.raw",f.seed)
        public=f.public.public_bytes(
            serialization.Encoding.Raw,serialization.PublicFormat.Raw,
        )
        self.pinned=f._write_private("operator-externally-pinned-public.raw",public)
        self.token=f._write_private("operator-token.hex",(f.token+"\n").encode())
        self.entry=Path(__file__).resolve().parents[1]/"v10_remote_head_service.py"
        self.assertTrue(self.entry.is_file())
        self.process=None
        self.addCleanup(self._close)

    def _remote_files(self):
        # The fixture already created an empty, durable signed SQLite
        # service database during its deliberate isolated test setup.
        # Denials must preserve those exact pre-existing bytes, not
        # pretend the remote authority has no files at all.
        return {
            p.name:hashlib.sha256(p.read_bytes()).hexdigest()
            for p in self.fixture.remote_dir.iterdir() if p.is_file()
        }

    def args(self,*,optin=True,signer=None,token=None,pinned=None):
        f=self.fixture
        argv=[
            sys.executable,str(self.entry),
            "--private-authority-root",str(f.remote_dir),
            "--signer-private-key",str(self.signer if signer is None else signer),
            "--pinned-public-key",str(self.pinned if pinned is None else pinned),
            "--operator-token-file",str(self.token if token is None else token),
            "--tls-server-cert",str(f.cert),
            "--tls-private-key",str(f.key),
        ]
        if optin:
            argv.append("--explicit-development-opt-in")
        return argv

    def _close(self):
        if self.process is not None:
            if self.process.poll() is None:
                self.process.send_signal(signal.SIGTERM)
                try:self.process.communicate(timeout=6)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.communicate(timeout=3)
            self.process=None

    def start(self):
        self.assertIsNone(self.process)
        self.process=subprocess.Popen(
            self.args(),cwd=self.fixture.root,
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            text=True,env=os.environ.copy(),
            start_new_session=True,
        )
        assert self.process.stdout is not None
        ready,_,_=select.select([self.process.stdout],[],[],7)
        self.assertTrue(ready,"independent operator signer did not open TLS")
        raw=self.process.stdout.readline()
        self.assertTrue(raw and len(raw)<1024)
        row=json.loads(raw)
        self.assertEqual(
            row["kind"],
            "postmaster.v10.preproduction.independent-authority-host-only-cli.v1",
        )
        self.assertEqual(row["status"],"loopback_tls_ready")
        self.assertFalse(row["production_ready"])
        self.assertFalse(row["live_cutover_authorized"])
        self.assertNotEqual(row["independent_authority_process_pid"],os.getpid())
        self.assertEqual(self.process.poll(),None)
        self.fixture.port=row["loopback_port"]
        return row

    def deny(self,argv:list[str]):
        done=subprocess.run(
            argv,cwd=self.fixture.root,
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            text=True,env=os.environ.copy(),timeout=8,
        )
        self.assertEqual(done.returncode,71)
        self.assertEqual(done.stdout,"")
        self.assertEqual(
            done.stderr.strip(),
            "independent v10 operator authority service refused",
        )

    def test_operator_executable_starts_signed_TLS_CAS_persists_and_gracefully_stops(self):
        self.start()
        self.assertEqual(self.fixture.client().read()[:2],(0,None))
        self.fixture.client().publish(
            generation=1,head_sha256="a"*64,
            expected_previous_head_sha256=None,
        )
        self.assertEqual(self.fixture.client().read()[:2],(1,"a"*64))
        self._close()
        self.start()
        self.assertEqual(self.fixture.client().read()[:2],(1,"a"*64))
        self.fixture.client().publish(
            generation=2,head_sha256="b"*64,
            expected_previous_head_sha256="a"*64,
        )
        self._close()
        self.assertFalse(self.fixture.remote_dir.is_symlink())
        self.assertTrue((self.fixture.remote_dir/"monotonic-heads.sqlite3").is_file())

    def test_no_operator_optin_no_service_no_mutable_source_effect(self):
        self.deny(self.args(optin=False))
        self.assertEqual(self._remote_files(),self._initial_remote_files)

    def test_wrong_signer_identity_and_insecure_token_files_fail_closed(self):
        alt=self.fixture._write_private("wrong-public",b"z"*32)
        self.deny(self.args(pinned=alt))
        os.chmod(self.token,0o644)
        self.deny(self.args())
        self.assertEqual(self._remote_files(),self._initial_remote_files)

    def test_real_private_trust_file_required_and_foreign_key_denied(self):
        import secrets
        other=self.fixture._write_private("wrong-ed25519-key.raw",
                                          secrets.token_bytes(32))
        self.deny(self.args(signer=other))
        self.assertEqual(self._remote_files(),self._initial_remote_files)


if __name__=="__main__":
    unittest.main()
