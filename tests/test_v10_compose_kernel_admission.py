"""Fail-closed Docker Compose/HostConfig admission independent of live Docker.

The CI workflow additionally inspects the actual local Docker kernel
HostConfig and executes the original signed Rust/Wasmtime test image.
"""
from __future__ import annotations

import copy
from pathlib import Path
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
from v10_compose_runner_kernel_proof import (
    _one_compose_service,_physical_container,ComposeKernelDenied,
    IMAGE,SERVICE,MEMORY,CPU,PIDS,_EXPECTED_ENTRY,
)


def valid_service()->dict:
    return {
        "image":IMAGE,
        "build":{"context":str(ROOT),"dockerfile":"docker/Dockerfile.v10.core-runner-parent.dev"},
        "init":True,"user":"10001:10001","privileged":False,
        "read_only":True,"network_mode":"none","cgroup":"private",
        "cap_drop":["ALL"],"security_opt":["no-new-privileges:true"],
        "pids_limit":PIDS,"cpus":1.5,"mem_limit":MEMORY,
        "tmpfs":[
            "/tmp:rw,noexec,nosuid,nodev,size=67108864,mode=0700,uid=10001,gid=10001",
        ],
        "restart":"no",
    }


def valid_kernel()->dict:
    return {
        "Config":{
            "User":"10001:10001","Entrypoint":_EXPECTED_ENTRY,
            "ExposedPorts":None,
            "Env":["PATH=/usr/bin","POSTMASTER_V10_TEST_SIGNED_RUNNER_LANDLOCK=1",
                   "POSTMASTER_V10_TEST_COMPOSE_STRICT_DENY=1"],
            "Labels":{
                "com.docker.compose.project":"pmv10kernel-test",
                "com.docker.compose.service":SERVICE,
            },
        },
        "HostConfig":{
            "Init":True,"Privileged":False,"ReadonlyRootfs":True,
            "NetworkMode":"none","CgroupnsMode":"private",
            "PidsLimit":PIDS,"Memory":MEMORY,"NanoCpus":CPU,
            "CapDrop":["ALL"],"SecurityOpt":["no-new-privileges:true"],
            "Binds":None,"Mounts":None,"Devices":None,
            "PublishAllPorts":False,"PortBindings":None,
            "Tmpfs":{
                "/tmp":"rw,noexec,nosuid,nodev,size=67108864,mode=0700,uid=10001,gid=10001",
            },
        },
    }


class ComposeKernelAdmissionTests(unittest.TestCase):
    def test_exact_reviewed_source_and_docker_container_policy_accepted(self):
        self.assertEqual(
            _one_compose_service({"services":{SERVICE:valid_service()}},repo_root=ROOT),
            valid_service(),
        )
        self.assertIsNone(_physical_container(valid_kernel(),project="pmv10kernel-test"))

    def test_compose_default_false_normalization_still_requires_kernel_false(self):
        # Docker Compose can omit explicit privileged:false from its
        # normalized config. This is safe ONLY if original audited YAML
        # says false and physical Docker HostConfig proves false.
        service=valid_service()
        del service["privileged"]
        self.assertIsNotNone(_one_compose_service(
            {"services":{SERVICE:service}},repo_root=ROOT,
        ))
        kernel=valid_kernel()
        kernel["HostConfig"]["Privileged"]=True
        with self.assertRaises(ComposeKernelDenied):
            _physical_container(kernel,project="pmv10kernel-test")

    def test_compose_policy_must_fail_for_every_privilege_downgrade(self):
        for key,bad in (
            ("init",False),("init",None),
            ("user","0:0"),("user","10002:10002"),
            ("privileged",True),("privileged",0),("privileged","false"),
            ("read_only",False),
            ("network_mode","host"),("network_mode","bridge"),
            ("cgroup","host"),("cgroup",None),
            ("cap_drop",[]),("cap_drop",["NET_ADMIN"]),
            ("security_opt",[]),("security_opt",["seccomp:unconfined"]),
            ("pids_limit",0),("pids_limit",10000),
            ("cpus",0),("cpus",128),
            ("tmpfs",[]),("tmpfs",["/tmp:rw,size=1g"]),
            ("image","postmaster-v9-runtime:latest"),
            ("restart","always"),
        ):
            with self.subTest(field=key,bad=bad):
                options=valid_service()
                options[key]=bad
                with self.assertRaises((ComposeKernelDenied,ValueError)):
                    _one_compose_service({"services":{SERVICE:options}},repo_root=ROOT)

    def test_extra_services_volumes_host_secrets_are_denied(self):
        cases=[
            {"services":{}},
            {"services":{SERVICE:valid_service(),"mail":{}}},
            {"services":{SERVICE:valid_service()},"volumes":{"original_v9_data":{}}},
            {"services":{SERVICE:valid_service()},"secrets":{"old_password":{}}},
        ]
        for doc in cases:
            with self.subTest(keys=tuple(doc)):
                with self.assertRaises(ComposeKernelDenied):
                    _one_compose_service(doc,repo_root=ROOT)
        for key,bad in (
            ("volumes",["/data:/data"]),
            ("ports",["443:443"]),
            ("environment",{"SMTP_PASSWORD":"synthetic-but-not-allowed"}),
            ("env_file",[".env"]),
            ("devices",["/dev/kmsg:/dev/kmsg"]),
            ("secrets",["password"]),
            ("cap_add",["SYS_ADMIN"]),
            ("networks",["default"]),
        ):
            with self.subTest(field=key):
                service=valid_service()
                service[key]=bad
                with self.assertRaises(ComposeKernelDenied):
                    _one_compose_service({"services":{SERVICE:service}},repo_root=ROOT)

    def test_kernel_host_config_remains_authority_even_if_compose_config_looks_safe(self):
        for key,bad in (
            ("Init",False),("Privileged",True),
            ("ReadonlyRootfs",False),
            ("NetworkMode","bridge"),("CgroupnsMode","host"),
            ("PidsLimit",0),("Memory",0),("NanoCpus",0),
            ("CapDrop",[]),("SecurityOpt",[]),
            ("Binds",["/var/run/docker.sock:/var/run/docker.sock"]),
            ("Mounts",[{"Target":"/data"}]),
            ("Devices",[{"PathOnHost":"/dev/kmsg"}]),
            ("PortBindings",{"8080/tcp":[]}),
            ("Tmpfs",{"/tmp":"rw"}),
        ):
            with self.subTest(field=key,bad=bad):
                container=valid_kernel()
                container["HostConfig"][key]=bad
                with self.assertRaises(ComposeKernelDenied):
                    _physical_container(container,project="pmv10kernel-test")
        for key,bad in (
            ("User","0:0"),
            ("Entrypoint",["/bin/sh"]),
            ("ExposedPorts",{"25/tcp":{}}),
            ("Env",["POSTMASTER_MASTER_KEY=private"]),
        ):
            with self.subTest(field=key):
                container=valid_kernel()
                container["Config"][key]=bad
                with self.assertRaises(ComposeKernelDenied):
                    _physical_container(container,project="pmv10kernel-test")

    def test_compose_kernel_requires_actual_strict_denial_and_landlock_optin(self):
        for required in (
            "POSTMASTER_V10_TEST_SIGNED_RUNNER_LANDLOCK=1",
            "POSTMASTER_V10_TEST_COMPOSE_STRICT_DENY=1",
        ):
            with self.subTest(required=required):
                doc=valid_kernel()
                doc["Config"]["Env"].remove(required)
                with self.assertRaises(ComposeKernelDenied):
                    _physical_container(doc,project="pmv10kernel-test")

    def test_other_project_or_service_cannot_substitute_container_identity(self):
        for name,value in (
            ("com.docker.compose.project","postmaster"),
            ("com.docker.compose.service","postmaster-v9"),
        ):
            container=valid_kernel()
            container["Config"]["Labels"][name]=value
            with self.subTest(label=name):
                with self.assertRaises(ComposeKernelDenied):
                    _physical_container(container,project="pmv10kernel-test")


if __name__=="__main__":
    unittest.main()
