"""Actual writer SIGKILL and independent exec, no transport or real user data."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import test_v10_portainer_packaged_service_plan as plan_tests
from test_v10_portainer_packaged_service_plan import public
from v10_portainer_isolated_stack_rehearsal import _FILES,_write_once
from v10_portainer_packaged_service_plan import canonical
from v10_portainer_active_custody_readback import _SCHEMA
from v10_active_portainer_custody_keeper import retain_checkpoint_via_exec,verify_checkpoint_via_exec
from unittest.mock import patch

_CLI=Path(__file__).resolve().parents[1]/"operator/v10_portainer_active_custody_readback.py"
_RUN="123"


def _durable(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(fd,"wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    d=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        os.fsync(d)
    finally:
        os.close(d)


class IndependentActiveCustodyRecoveryTests(unittest.TestCase):
    def test_four_actual_writer_sigkill_boundaries_and_new_exec(self):
        for count in range(1,5):
            with self.subTest(count=count), tempfile.TemporaryDirectory(
                    prefix="v10-ci-actual-core-container-"+_RUN+"-",dir="/tmp") as parent, tempfile.TemporaryDirectory(
                    prefix="v10-ci-active-portainer-custody-"+_RUN+"-",dir="/tmp") as vault:
                root=Path(parent)/"external-controller"
                root.mkdir(mode=0o700)
                journal=root/"v10-stack-fresh-serve-test"
                journal.mkdir(mode=0o700)
                helper=plan_tests.ActivePackagedServicePlanTests()
                signer,owner,publisher=(Ed25519PrivateKey.generate() for _ in range(3))
                compose=helper.compose()
                claim={"schema":"postmaster.v10.preproduction.packaged-service-stack-approval.v1",
                       "decision":"APPROVE_ONE_ISOLATED_CORE_STACK_CREATE_AND_OWN_DELETE_ONLY",
                       "job":journal.name,"name":"postmaster-v10-ci-abc",
                       "active_compose_sha256":hashlib.sha256(compose).hexdigest(),
                       "old_stack_id":1,"endpoint_id":2,
                       "old_stack_metadata_sha256":"a"*64,"old_stack_compose_sha256":"b"*64,
                       "production_ready":False,"live_cutover_authorized":False}
                approval=helper.approval(signer,claim)
                controller_pub=public(signer)
                key=os.urandom(32)
                intent=dict(v9_metadata_sha256="a"*64,v9_compose_sha256="b"*64,
                    candidate_sha256=claim["active_compose_sha256"],v9_stack_id=1,
                    endpoint_id=2,candidate_stack_name=claim["name"],
                    operator_approval_sha256=hashlib.sha256(approval).hexdigest())
                bodies=[intent,{"stack_id":3},{"stack_id":3},
                        {"stack_id":3,"v9_metadata_sha256":"a"*64,"v9_compose_sha256":"b"*64}]
                reader,writer=os.pipe()
                pid=os.fork()
                if pid==0:
                    try:
                        os.close(reader)
                        for name,raw in (("active-compose.yml",compose),
                            ("controller-approval.json",approval),("controller.pub",controller_pub)):
                            _durable(journal/name,raw)
                        mac="0"*64
                        for name,body in zip(_FILES[:count],bodies[:count]):
                            mac=_write_once(journal,name,body,key,mac)
                        os.write(writer,mac.encode("ascii"))
                        signal.pause()
                    except BaseException:
                        os._exit(91)
                    os._exit(92)
                os.close(writer)
                try:
                    self.assertTrue(select.select([reader],[],[],10)[0])
                    retained=os.read(reader,64).decode("ascii")
                    self.assertEqual(len(retained),64)
                    checkpoint={"schema":_SCHEMA,"run":_RUN,"journal":str(journal),
                        "expected_claim":claim,"controller_public_sha":hashlib.sha256(controller_pub).hexdigest(),
                        "owner_public_hex":public(owner).hex(),"publisher_public_hex":public(publisher).hex(),
                        "journal_key_hex":key.hex(),"retained_count":count,"retained_mac":retained}
                    raw=canonical(checkpoint)
                    custody=Path(vault)/"retained-checkpoint.json"
                    _durable(custody,raw)
                    pin=hashlib.sha256(raw).hexdigest()
                finally:
                    os.close(reader)
                    os.kill(pid,signal.SIGKILL)
                    _,status=os.waitpid(pid,0)
                self.assertTrue(os.WIFSIGNALED(status))
                self.assertEqual(os.WTERMSIG(status),signal.SIGKILL)
                env={**os.environ,"GITHUB_ACTIONS":"true","GITHUB_RUN_ID":_RUN,
                     "PYTHONDONTWRITEBYTECODE":"1"}
                def run(pin_arg=pin):
                    return subprocess.run([sys.executable,str(_CLI),"--custody-file",str(custody),
                        "--expected-custody-sha256",pin_arg,"--explicit-offline-preproduction-only"],
                        env=env,capture_output=True,timeout=15,check=False)
                def witness():
                    return {str(p):(p.read_bytes(),p.stat().st_ino,p.stat().st_mtime_ns,
                                    p.stat().st_ctime_ns) for p in [custody,*journal.iterdir()]}
                before=witness()
                result=run()
                self.assertEqual(result.returncode,0,result.stderr.decode())
                import json
                receipt=json.loads(result.stdout)
                self.assertEqual(receipt["record_count"],count)
                self.assertTrue(receipt["independent_custody_pin_verified"])
                self.assertFalse(receipt["automatic_create_or_delete_authorized"])
                self.assertFalse(receipt["current_remote_state_verified"])
                self.assertEqual(witness(),before)
                self.assertNotIn(key.hex().encode(),result.stdout+result.stderr)
                wrong=run("0"*64)
                self.assertNotEqual(wrong.returncode,0)
                self.assertEqual(wrong.stdout,b"")
                self.assertNotIn(key.hex().encode(),wrong.stderr)
                # A physically valid earlier prefix must not pass a later
                # independently retained pin, even after genuine writer death.
                (journal/_FILES[count-1]).unlink()
                stale=run()
                self.assertNotEqual(stale.returncode,0)
                self.assertEqual(stale.stdout,b"")

    def test_separate_keeper_and_reader_real_processes_on_complete_signed_journal(self):
        # Use the same signed plan fixture and real write-once journal format,
        # without requiring Docker for the independent custody process gate.
        with tempfile.TemporaryDirectory(prefix="v10-ci-actual-core-container-"+_RUN+"-",dir="/tmp") as parent, tempfile.TemporaryDirectory(
                prefix="v10-ci-active-portainer-pins-"+_RUN+"-",dir="/tmp") as pins, patch.dict(
                os.environ,{"GITHUB_ACTIONS":"true","GITHUB_RUN_ID":_RUN}):
            root=Path(parent)/"external-controller"
            root.mkdir(mode=0o700)
            journal=root/"v10-stack-fresh-serve-keeper"
            journal.mkdir(mode=0o700)
            helper=plan_tests.ActivePackagedServicePlanTests()
            signer,owner,publisher=(Ed25519PrivateKey.generate() for _ in range(3))
            compose=helper.compose()
            claim={"schema":"postmaster.v10.preproduction.packaged-service-stack-approval.v1",
                   "decision":"APPROVE_ONE_ISOLATED_CORE_STACK_CREATE_AND_OWN_DELETE_ONLY",
                   "job":journal.name,"name":"postmaster-v10-ci-abc",
                   "active_compose_sha256":hashlib.sha256(compose).hexdigest(),
                   "old_stack_id":1,"endpoint_id":2,
                   "old_stack_metadata_sha256":"a"*64,"old_stack_compose_sha256":"b"*64,
                   "production_ready":False,"live_cutover_authorized":False}
            approval=helper.approval(signer,claim)
            for name,data in (("active-compose.yml",compose),("controller-approval.json",approval),
                              ("controller.pub",public(signer))):
                _durable(journal/name,data)
            key=os.urandom(32)
            intent=dict(v9_metadata_sha256="a"*64,v9_compose_sha256="b"*64,
                candidate_sha256=claim["active_compose_sha256"],v9_stack_id=1,
                endpoint_id=2,candidate_stack_name=claim["name"],
                operator_approval_sha256=hashlib.sha256(approval).hexdigest())
            bodies=[intent,{"stack_id":3},{"stack_id":3},
                    {"stack_id":3,"v9_metadata_sha256":"a"*64,"v9_compose_sha256":"b"*64}]
            receipts=[]
            mac="0"*64
            for i,(name,body) in enumerate(zip(_FILES,bodies)):
                mac=_write_once(journal,name,body,key,mac)
                checkpoint={"schema":_SCHEMA,"run":_RUN,"journal":str(journal),
                    "expected_claim":claim,"controller_public_sha":hashlib.sha256(public(signer)).hexdigest(),
                    "owner_public_hex":public(owner).hex(),"publisher_public_hex":public(publisher).hex(),
                    "journal_key_hex":key.hex(),"retained_count":i+1,"retained_mac":mac}
                receipt=retain_checkpoint_via_exec(checkpoint=checkpoint,pin_root=Path(pins))
                receipts.append(receipt)
                self.assertEqual(verify_checkpoint_via_exec(receipt)["record_count"],i+1)
            from v10_active_portainer_custody_keeper import finish_successful_custody
            self.assertEqual(len(list(Path(pins).iterdir())),4)
            for receipt in receipts:
                self.assertEqual(verify_checkpoint_via_exec(receipt)["record_count"],4)
            finish_successful_custody(pin_root=Path(pins),receipts=receipts)
            self.assertFalse(Path(pins).exists())
            self.assertTrue(all(not Path(x["custody_file"]).exists() for x in receipts))

