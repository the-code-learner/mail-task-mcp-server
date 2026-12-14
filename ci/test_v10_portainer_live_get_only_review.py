"""32 HMAC crash + Portainer and original Core Docker GET-only cases.

No sockets/mock-network privilege is required for these tests; the
separate real CE workflow sends actual pinned X509 GETs to disposable
Portainer. The only test secrets are throwaway synthetic byte strings.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from v10_portainer_isolated_stack_rehearsal import _write_once
from v10_portainer_original_live_get_only_review import (
    V10OriginalPortainerLiveReadOnlyDenied,
    review_original_v10_portainer_live_crash_status_get_only,
)

class _ReadOnlyCEFixture:
    def __init__(self,test,*,visible=True,duplicates=False,foreign_endpoint=False,
                 drift=False,wrong_yaml=False,renamed=False,auto_create=False,
                 wrong_docker_image=False,missing_docker_candidate=False,
                 orphan_docker_candidate=False,stopped_old=False,
                 changed_docker_inventory=False,unsafe_docker_host=False,
                 candidate_exited=False,candidate_exit_code=0,
                 candidate_restarting=False,candidate_oom=False):
        self.test=test
        self.visible=visible
        self.duplicates=duplicates
        self.foreign_endpoint=foreign_endpoint
        self.drift=drift
        self.wrong_yaml=wrong_yaml
        self.renamed=renamed
        self.endpoint=7
        self.wrong_docker_image=wrong_docker_image
        self.missing_docker_candidate=missing_docker_candidate
        self.orphan_docker_candidate=orphan_docker_candidate
        self.stopped_old=stopped_old
        self.changed_docker_inventory=changed_docker_inventory
        self.unsafe_docker_host=unsafe_docker_host
        self.candidate_exited=candidate_exited
        self.candidate_exit_code=candidate_exit_code
        self.candidate_restarting=candidate_restarting
        self.candidate_oom=candidate_oom
        self.docker_lists=0
        self._create_attempted=auto_create
        self._delete_attempted=False
        self.calls=[]
    def original(self,id,name):
        self.calls.append(("original",id,name))
        self.test.assertEqual(id,41)
        self.test.assertEqual(name,"postmaster-v9-ci-source")
        if self.drift:
            return ("f"*64,self.test.original_compose_sha)
        return (self.test.original_meta_sha,self.test.original_compose_sha)
    def request(self,method,path,body=None,statuses=(200,)):
        self.calls.append((method,path))
        self.test.assertEqual(method,"GET")
        self.test.assertIsNone(body)
        self.test.assertEqual(statuses,(200,))
        engine="/api/endpoints/7/docker/containers"
        old_id="b"*64
        new_id="a"*64
        old_image="sha256:"+"b"*64
        new_image=(
            "sha256:"+"c"*64 if self.wrong_docker_image else
            self.test.candidate_image_id
        )
        old_project="postmaster-v9-ci-source"
        new_project="postmaster-v10-ci-aabbcc1234"
        if path==engine+"/json?all=1":
            self.docker_lists+=1
            old_state="exited" if self.stopped_old else "running"
            rows=[{
                "Id":old_id,"ImageID":old_image,"State":old_state,
                "Labels":{"com.docker.compose.project":old_project},
            }]
            if (
                (self.visible and not self.missing_docker_candidate)
                or self.orphan_docker_candidate
            ):
                rows.append({
                    "Id":new_id,"ImageID":new_image,
                    "State":"exited" if self.candidate_exited else "running",
                    "Labels":{"com.docker.compose.project":new_project},
                })
            if self.changed_docker_inventory and self.docker_lists>=2:
                rows[0]["Id"]="d"*64
            return 200,rows
        if path in (engine+"/"+old_id+"/json",engine+"/"+new_id+"/json"):
            old=path==engine+"/"+old_id+"/json"
            return 200,{
                "Id":old_id if old else new_id,
                "Image":old_image if old else new_image,
                "Config":{"Labels":{"com.docker.compose.project":
                          old_project if old else new_project}},
                "State":{"Status":(
                    "exited" if (old and self.stopped_old)
                    or (not old and self.candidate_exited) else "running"
                ),
                    "Running":not ((old and self.stopped_old)
                                  or (not old and self.candidate_exited)),
                    "ExitCode":self.candidate_exit_code if not old else 0,
                    "Restarting":bool(not old and self.candidate_restarting),
                    "OOMKilled":bool(not old and self.candidate_oom),
                },
                "RestartCount":0,
                "HostConfig":{
                    "NetworkMode":"none","ReadonlyRootfs":True,
                    "Privileged":bool(self.unsafe_docker_host and not old),
                    "RestartPolicy":{"Name":"no"},
                    "Binds":None,"PortBindings":None,
                },
                "Mounts":[],
            }
        if path=="/api/stacks":
            rows=[
                {"Id":41,"Name":"postmaster-v9-ci-source","EndpointId":7},
            ]
            if self.visible:
                candidate={
                    "Id":58,
                    "Name":("postmaster-v10-ci-forged"
                            if self.renamed else "postmaster-v10-ci-aabbcc1234"),
                    "EndpointId":(12 if self.foreign_endpoint else 7),
                }
                rows.append(candidate)
                if self.duplicates:rows.append(dict(candidate))
            return (200,rows)
        if path=="/api/stacks/58":
            return (200,{
                "Id":58,"Name":"postmaster-v10-ci-aabbcc1234",
                "EndpointId":7,"Type":2,
            })
        if path=="/api/stacks/58/file":
            body=(b"evil changed candidate compose" if self.wrong_yaml
                  else self.test.candidate_yaml)
            return (200,{"StackFileContent":body.decode()})
        raise AssertionError("unapproved Portainer path")


class OriginalOneUseRealCELiveGetOnlyReviewTests(unittest.TestCase):
    def setUp(self):
        if os.name!="posix" or os.geteuid()==0:
            self.fail("real nonroot private Linux journal required")
        d=tempfile.TemporaryDirectory(
            prefix="postmaster-v10-portainer-ci-manual-review-",dir="/tmp",
        )
        self.addCleanup(d.cleanup)
        self.root=Path(d.name)
        self.root.chmod(0o700)
        self.journal=self.root/"one-use-portainer"
        self.journal.mkdir(mode=0o700)
        self.key=bytes(range(32))
        self.original_meta_sha=hashlib.sha256(b"synthetic old v9 Env and REST metadata").hexdigest()
        self.original_compose_sha=hashlib.sha256(b"synthetic original Portainer v9 Compose").hexdigest()
        self.candidate_yaml=b"services:\n  new-v10:\n    image: inert-original-test\n"
        self.candidate_sha=hashlib.sha256(self.candidate_yaml).hexdigest()
        self.candidate_image_id="sha256:"+"a"*64
        self.operator_sha=hashlib.sha256(b"synthetic independently pinned signer digest").hexdigest()
        self.ca=b"-----BEGIN CERTIFICATE-----\nCI-PUBLIC-TEST-ONLY\n-----END CERTIFICATE-----\n"
        secret_dir=tempfile.TemporaryDirectory(
            prefix="postmaster-v10-ce-owner-readonly-",dir="/tmp",
        )
        self.addCleanup(secret_dir.cleanup)
        self.secrets=Path(secret_dir.name)
        self.secrets.chmod(0o700)
        self.ca_path=self.secrets/"ca.pem"
        self.key_path=self.secrets/"apikey.txt"
        for path,blob in ((self.ca_path,self.ca),(self.key_path,b"ptr_"+b"A"*40)):
            path.write_bytes(blob)
            path.chmod(0o600)
        self.expected={
            "exclusive_journal_root":self.root,
            "journal_hmac_key":self.key,
            "expected_original_v9_stack_id":41,
            "expected_original_v9_stack_name":"postmaster-v9-ci-source",
            "expected_endpoint_id":7,
            "independently_pinned_v9_metadata_sha256":self.original_meta_sha,
            "independently_pinned_v9_compose_sha256":self.original_compose_sha,
            "independently_pinned_signed_candidate_yaml_sha256":self.candidate_sha,
            "independently_pinned_operator_approval_sha256":self.operator_sha,
            "independently_pinned_new_candidate_name":"postmaster-v10-ci-aabbcc1234",
            "independently_pinned_private_tls_CA_sha256":hashlib.sha256(self.ca).hexdigest(),
            "independently_pinned_candidate_docker_image_id":self.candidate_image_id,
            "owner_private_tls_CA":self.ca_path,
            "owner_private_api_key_file":self.key_path,
            "localhost_portainer_port":9443,
            "explicit_offline_preproduction_only":True,
        }

    def sign(self,count,*,new_id=58):
        records=[
            {"v9_metadata_sha256":self.original_meta_sha,
             "v9_compose_sha256":self.original_compose_sha,
             "candidate_sha256":self.candidate_sha,
             "operator_approval_sha256":self.operator_sha,
             "v9_stack_id":41,"endpoint_id":7,
             "candidate_stack_name":"postmaster-v10-ci-aabbcc1234"},
            {"stack_id":new_id},
            {"stack_id":new_id},
            {"stack_id":new_id,
             "v9_metadata_sha256":self.original_meta_sha,
             "v9_compose_sha256":self.original_compose_sha},
        ]
        names=("intent.v1.json","created.v1.json",
               "rollback-intent.v1.json","completed.v1.json")
        prev="0"*64
        for name,record in zip(names[:count],records[:count]):
            prev=_write_once(self.journal,name,record,self.key,prev)

    def audit(self,*,fixture=None,changes=None,env=None):
        instance=fixture or _ReadOnlyCEFixture(self)
        original_env={
            "GITHUB_ACTIONS":"true","RUNNER_OS":"Linux",
            "POSTMASTER_V10_DEV_ONLY":"1",
            "POSTMASTER_V10_PERSISTENCE_DEV_ONLY":"1",
            "POSTMASTER_V10_OPERATOR_CI_ONLY":"1",
            "POSTMASTER_V10_PORTAINER_CE_REAL_CI":"1",
            "GITHUB_TOKEN":"",
        }
        if env:original_env.update(env)
        args=dict(self.expected)
        if changes:args.update(changes)
        with patch.dict(os.environ,original_env),patch(
            "v10_portainer_original_live_get_only_review._LocalPortainer",
            return_value=instance,
        ):
            result=review_original_v10_portainer_live_crash_status_get_only(**args)
        return result,instance

    def denied(self,*,fixture=None,changes=None,env=None):
        with self.assertRaises(V10OriginalPortainerLiveReadOnlyDenied):
            self.audit(fixture=fixture,changes=changes,env=env)

    def test_INTENT_only_POST_may_have_happened_remote_candidate_visible_manual(self):
        self.sign(1)
        result,connection=self.audit()
        self.assertTrue(result["current_candidate_stack_visible_by_exact_name_and_id"])
        self.assertFalse(result["durably_journaled_candidate_id_known"])
        self.assertTrue(result["operator_manual_review_required"])
        self.assertFalse(result["resume_create_or_delete_automatically_authorized"])
        self.assertEqual(result["previous_process_journal_stage"],
                         "create_outcome_unknown_manual_only")
        self.assertTrue(all(call[0] in ("GET","original") for call in connection.calls))

    def test_CREATED_prior_HMAC_id_matches_current_exact_yaml_but_never_health(self):
        self.sign(2)
        result,_=self.audit()
        self.assertTrue(result["durably_journaled_candidate_id_known"])
        self.assertTrue(result["current_candidate_signed_compose_verified_if_visible"])
        self.assertFalse(result["current_candidate_docker_container_absence_verified"])
        self.assertTrue(result["current_original_v9_docker_container_running_verified"])
        self.assertTrue(result["current_docker_engine_proxy_GET_only_two_snapshots_verified"])
        self.assertTrue(result["current_candidate_docker_image_SHA_verified_if_visible"])
        self.assertTrue(result["current_candidate_docker_state_not_a_Core_health_certificate"])
        self.assertFalse(result["production_ready"])

    def test_DELETE_intent_does_not_authorize_another_delete(self):
        self.sign(3)
        result,_=self.audit()
        self.assertTrue(result["previous_process_delete_may_have_happened"])
        self.assertFalse(result["new_portainer_mutating_request_executed_by_this_observer"])
        self.assertEqual(result["review_classification"],
                         "candidate_visible_signed_yaml_manual_review_only")

    def test_COMPLETED_journal_candidate_missing_still_manual_and_no_docker_claim(self):
        self.sign(4)
        result,_=self.audit(fixture=_ReadOnlyCEFixture(self,visible=False))
        self.assertFalse(result["current_candidate_stack_visible_by_exact_name_and_id"])
        self.assertTrue(result["current_candidate_not_listed_is_not_proof_of_no_external_effects"])
        self.assertFalse(result["current_candidate_docker_container_absence_verified"])
        self.assertTrue(result["operator_manual_review_required"])

    def test_INTENT_only_missing_candidate_is_NOT_permission_to_replay_POST(self):
        self.sign(1)
        result,_=self.audit(fixture=_ReadOnlyCEFixture(self,visible=False))
        self.assertFalse(result["current_candidate_stack_visible_by_exact_name_and_id"])
        self.assertFalse(result["resume_create_or_delete_automatically_authorized"])

    def test_current_original_v9_metadata_compose_drift_refused(self):
        self.sign(2)
        self.denied(fixture=_ReadOnlyCEFixture(self,drift=True))

    def test_candidate_changed_yaml_refused_even_on_correct_name(self):
        self.sign(2)
        self.denied(fixture=_ReadOnlyCEFixture(self,wrong_yaml=True))

    def test_candidate_endpoint_or_name_mismatch_refused(self):
        self.sign(2)
        self.denied(fixture=_ReadOnlyCEFixture(self,foreign_endpoint=True))
        self.denied(fixture=_ReadOnlyCEFixture(self,renamed=True))

    def test_candidate_duplicate_list_rows_refused(self):
        self.sign(1)
        self.denied(fixture=_ReadOnlyCEFixture(self,duplicates=True))

    def test_hmac_tamper_refused_before_any_portainer_contact(self):
        self.sign(2)
        target=self.journal/"intent.v1.json"
        target.write_bytes(target.read_bytes().replace(
            b"postmaster-v10-ci-aabbcc1234",b"postmaster-v10-ci-changedxxx"
        ))
        instance=_ReadOnlyCEFixture(self)
        self.denied(fixture=instance)
        self.assertEqual(instance.calls,[])

    def test_foreign_source_or_independent_approval_sha_refused_before_GET(self):
        self.sign(1)
        self.denied(changes={
            "independently_pinned_operator_approval_sha256":"a"*64,
        })
        self.denied(changes={
            "independently_pinned_signed_candidate_yaml_sha256":"b"*64,
        })

    def test_foreign_or_tampered_tls_cert_pin_refused_before_GET(self):
        self.sign(1)
        instance=_ReadOnlyCEFixture(self)
        self.denied(fixture=instance,changes={
            "independently_pinned_private_tls_CA_sha256":"c"*64,
        })
        self.assertEqual(instance.calls,[])

    def test_unsafe_owner_private_api_key_mode_refused(self):
        self.sign(1)
        self.key_path.chmod(0o644)
        self.denied()

    def test_GHA_local_explicit_operator_context_required(self):
        self.sign(1)
        self.denied(env={"GITHUB_ACTIONS":"false"})
        self.denied(env={"POSTMASTER_V10_PORTAINER_CE_REAL_CI":"0"})

    def test_no_production_portainer_or_mail_token_allowed_from_environment(self):
        self.sign(1)
        self.denied(env={"PORTAINER_API_TOKEN":"real-secret"})
        self.denied(env={"SMTP_HOST":"smtp.company.invalid"})

    def test_remote_transport_untrusted_mutation_attempt_is_refused(self):
        self.sign(2)
        instance=_ReadOnlyCEFixture(self,auto_create=True)
        self.denied(fixture=instance)

    def test_unmatched_HMAC_journal_candidate_id_refused_before_unsafe_assumption(self):
        self.sign(2,new_id=59)
        self.denied()


    def test_strict_real_engine_GET_proxy_observed_twice_without_mutation(self):
        self.sign(2)
        result,connection=self.audit()
        self.assertTrue(result["current_docker_engine_proxy_GET_only_two_snapshots_verified"])
        self.assertEqual(connection.docker_lists,2)
        self.assertEqual(sum(call[0]=="GET" and "/docker/" in call[1]
                             for call in connection.calls),6)
        self.assertFalse(result["production_ready"])
        self.assertFalse(result["resume_create_or_delete_automatically_authorized"])

    def test_docker_candidate_wrong_image_digest_is_denied(self):
        self.sign(2)
        self.denied(fixture=_ReadOnlyCEFixture(self,wrong_docker_image=True))

    def test_portainer_stack_present_but_docker_candidate_missing_is_denied(self):
        self.sign(2)
        self.denied(fixture=_ReadOnlyCEFixture(self,missing_docker_candidate=True))

    def test_deleted_portainer_stack_with_orphan_docker_container_is_denied(self):
        self.sign(4)
        self.denied(fixture=_ReadOnlyCEFixture(
            self,visible=False,orphan_docker_candidate=True,
        ))

    def test_stopped_old_v9_container_is_denied_despite_stack_metadata(self):
        self.sign(2)
        self.denied(fixture=_ReadOnlyCEFixture(self,stopped_old=True))

    def test_engine_list_mutated_between_two_snapshots_is_denied(self):
        self.sign(2)
        self.denied(fixture=_ReadOnlyCEFixture(self,changed_docker_inventory=True))

    def test_docker_candidate_privileged_is_denied(self):
        self.sign(2)
        self.denied(fixture=_ReadOnlyCEFixture(self,unsafe_docker_host=True))

    def test_unpinned_engine_image_fails_before_network(self):
        self.sign(2)
        fixture=_ReadOnlyCEFixture(self)
        self.denied(fixture=fixture,changes={
            "independently_pinned_candidate_docker_image_id":"sha256:"+"x"*64,
        })
        self.assertEqual(fixture.calls,[])


    def test_original_core_smoke_exit_zero_readback_through_two_engine_GETs(self):
        self.sign(2)
        fixture=_ReadOnlyCEFixture(self,candidate_exited=True,candidate_exit_code=0)
        result,connection=self.audit(fixture=fixture,changes={
            "independently_pinned_candidate_terminal_exit_code":0,
        })
        self.assertTrue(result["original_candidate_terminal_exit_0_or_71_verified_if_visible"])
        self.assertTrue(result["original_candidate_terminal_exit_code_health_not_claimed"])
        self.assertFalse(result["production_ready"])
        self.assertEqual(connection.docker_lists,2)

    def test_original_core_denial_exit_71_readback_remains_manual_only(self):
        self.sign(3)
        fixture=_ReadOnlyCEFixture(self,candidate_exited=True,candidate_exit_code=71)
        result,_=self.audit(fixture=fixture,changes={
            "independently_pinned_candidate_terminal_exit_code":71,
        })
        self.assertTrue(result["original_candidate_terminal_exit_0_or_71_verified_if_visible"])
        self.assertTrue(result["operator_manual_review_required"])
        self.assertFalse(result["live_cutover_authorized"])
        self.assertFalse(result["resume_create_or_delete_automatically_authorized"])

    def test_pinned_smoke_exit_zero_must_refuse_actual_failure_71(self):
        self.sign(2)
        self.denied(
            fixture=_ReadOnlyCEFixture(self,candidate_exited=True,candidate_exit_code=71),
            changes={"independently_pinned_candidate_terminal_exit_code":0},
        )

    def test_pinned_core_refusal_71_must_refuse_actual_zero(self):
        self.sign(2)
        self.denied(
            fixture=_ReadOnlyCEFixture(self,candidate_exited=True,candidate_exit_code=0),
            changes={"independently_pinned_candidate_terminal_exit_code":71},
        )

    def test_running_candidate_cannot_pass_pinned_terminal_outcome(self):
        self.sign(1)
        self.denied(
            fixture=_ReadOnlyCEFixture(self,candidate_exited=False),
            changes={"independently_pinned_candidate_terminal_exit_code":0},
        )

    def test_restarting_or_oom_killed_original_core_is_not_proof_of_terminal_refusal(self):
        self.sign(2)
        for override in ({"candidate_restarting":True},{"candidate_oom":True}):
            with self.subTest(override=override):
                self.denied(
                    fixture=_ReadOnlyCEFixture(
                        self,candidate_exited=True,candidate_exit_code=71,
                        **override,
                    ),
                    changes={"independently_pinned_candidate_terminal_exit_code":71},
                )

    def test_invalid_expected_exit_type_refused_before_any_portainer_contact(self):
        self.sign(1)
        for bad in (True,False,0.0,71.0,1,-1,137,"71"):
            with self.subTest(bad=repr(bad)):
                fixture=_ReadOnlyCEFixture(self)
                self.denied(fixture=fixture,changes={
                    "independently_pinned_candidate_terminal_exit_code":bad,
                })
                self.assertEqual(fixture.calls,[])

if __name__=="__main__":
    unittest.main()
