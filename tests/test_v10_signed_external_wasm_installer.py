"""Ed25519-signed external WASM plugin package and real Wasmtime loader tests.

All publisher private keys are freshly generated INSIDE the CI test process;
none is committed to this repository. Signed bundles are assembled in memory.
Real tests launch a Rust Runner with only the verified WASM bytes transferred
over a bounded stdin pipe; no production Postmaster services are activated.
"""
from __future__ import annotations

import asyncio
from dataclasses import replace
import hashlib
import io
import json
import os
import secrets
from pathlib import Path
import socket
import stat
import subprocess
import tempfile
import unittest
import warnings
import zipfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
from postmaster.plugin_core_service_registry_v10 import CoreInvocationServiceRegistry
from postmaster.plugin_core_wit_import_catalog_v10 import (
    CoreWitImportCatalog, contact_fixture_manifest, WIT_ABI,
)
from postmaster.plugin_crm_wit_adapter_v10 import ContactStore
from postmaster.plugin_extension_surfaces_v10 import (
    Contribution, Surface, SurfaceDenied, SurfaceRegistry,
)
from postmaster.plugin_multi_wit_service_dispatch_v10 import MultiServiceProposal
from postmaster.plugin_permissions_v10 import PermissionBroker, PermissionRequest, PluginPermissionDenied
from postmaster.plugin_runner_multiservice_ipc_v10 import RunnerMultiServiceClient
from postmaster.plugin_scoped_permissions_v10 import (
    ScopedPermissionBroker, ScopedInstallation,
)
from postmaster.plugin_signed_wasm_package_v10 import (
    CorePublisherTrustStore, CoreSignedWasmPackageVerifier,
    SignedWasmPackageDenied, canonical_wit_bytes, _SIGN_DOMAIN,
)
from postmaster.plugin_signed_wasm_installer_v10 import (
    CoreSignedExternalRunnerLauncher, CoreSignedWasmInstaller,
)
from postmaster.plugin_tool_catalog_v10 import VerifiedArtifact, TrustedCaller
from postmaster.plugin_versioned_wit_service_dispatch_v10 import (
    CoreVersionedMultiWitServiceAdapter,
)

RUNNER_BIN = os.environ.get("POSTMASTER_V10_RUNNER_BIN", "")
REAL_RUNNER = (
    bool(RUNNER_BIN) and os.name == "posix"
    and hasattr(socket, "SO_PEERCRED") and hasattr(os, "getuid")
    and os.getuid() != 0
)
A = TrustedCaller("alice", "tenant-a")
PLUGIN = "com.postmaster.multi-service"
INSTALL = "inst_signed_external"
PUBLISHER = "org.example.publisher"


def canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def signed_bundle(
    private: Ed25519PrivateKey, component: bytes, *,
    manifest_changes=None, wit_changes=None,
    other_signature=None, tamper=None,
    extra_members=None, compression=zipfile.ZIP_STORED,
) -> bytes:
    contract = contact_fixture_manifest()
    wit_doc = json.loads(canonical_wit_bytes(contract))
    if wit_changes:
        wit_doc.update(wit_changes)
    wit_raw = canonical(wit_doc)
    key = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    manifest = {
        "format_version": 1,
        "plugin_id": PLUGIN,
        "plugin_version": "1.0.0",
        "publisher_id": PUBLISHER,
        "publisher_key_id": hashlib.sha256(key).hexdigest(),
        "component_sha256": hashlib.sha256(component).hexdigest(),
        "component_size": len(component),
        "wit_abi": WIT_ABI,
        "wit_manifest_sha256": hashlib.sha256(wit_raw).hexdigest(),
        "requested_capabilities": [
            "contacts.list_full", "contacts.priority_view",
        ],
    }
    if manifest_changes:
        manifest.update(manifest_changes)
    payload = canonical(manifest)
    signature = (
        private.sign(_SIGN_DOMAIN + payload)
        if other_signature is None else other_signature
    )
    contents = {
        "plugin.json": payload,
        "wit.json": wit_raw,
        "component.wasm": tamper if tamper is not None else component,
        "signature.ed25519": signature,
    }
    if extra_members:
        contents.update(extra_members)
    out = io.BytesIO()
    with zipfile.ZipFile(out, mode="w") as archive:
        for name, data in contents.items():
            archive.writestr(name, data, compress_type=compression)
    return out.getvalue()


class PublisherFixture:
    def configure(self):
        self.private = Ed25519PrivateKey.generate()
        self.pub = self.private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.trust = CorePublisherTrustStore()
        self.key_id = self.trust.trust_by_host(
            publisher_id=PUBLISHER,
            public_key=self.pub,
            allowed_plugins=(PLUGIN,),
            authorized_actor="alice",
            user_confirmed=True,
        )
        self.verifier = CoreSignedWasmPackageVerifier(trust=self.trust)


class SignedPackageVerificationTests(PublisherFixture, unittest.TestCase):
    def setUp(self):
        self.configure()
        # Correct Component Model file signature, though no WIT exports.
        # Full Rust import/export ABI verification is tested separately.
        self.component = b"\x00asm\x0d\x00\x01\x00"
        self.package = signed_bundle(self.private, self.component)

    def verify(self, bundle=None):
        return self.verifier.verify(
            self.package if bundle is None else bundle,
            installation_id=INSTALL,
        )

    def test_signed_ed25519_package_and_canonical_wit_are_verified(self):
        verified = self.verify()
        self.assertEqual(verified.artifact.plugin_id, PLUGIN)
        self.assertEqual(verified.artifact.installation_id, INSTALL)
        self.assertEqual(
            verified.artifact.artifact_sha256,
            hashlib.sha256(self.component).hexdigest(),
        )
        self.assertEqual(verified.manifest.publisher_key_id, self.key_id)
        self.assertEqual(verified.manifest.wit_manifest_sha256, verified.wit_contract.digest)
        self.assertEqual(verified.manifest.requested_capabilities,
                         ("contacts.list_full", "contacts.priority_view"))
        self.assertEqual(verified.bundle_sha256,
                         hashlib.sha256(self.package).hexdigest())
        self.verifier.assert_verified_current(verified)

    def test_signature_is_domain_separated_and_cannot_be_substituted(self):
        alternative = self.private.sign(b"unrelated-protocol\x00" + canonical({
            "something":"else",
        }))
        with self.assertRaises(SignedWasmPackageDenied):
            self.verify(signed_bundle(
                self.private, self.component, other_signature=alternative,
            ))
        another = Ed25519PrivateKey.generate()
        with self.assertRaises(SignedWasmPackageDenied):
            self.verify(signed_bundle(
                another, self.component,
                manifest_changes={"publisher_key_id": self.key_id},
            ))

    def test_unsigned_or_truncated_signature_denied(self):
        for sig in (b"", b"not-a-signature", b"\0"*64):
            with self.subTest(signature=len(sig)):
                with self.assertRaises(SignedWasmPackageDenied):
                    self.verify(signed_bundle(
                        self.private, self.component, other_signature=sig,
                    ))

    def test_corrupted_component_sha_is_denied_even_with_valid_manifest_signature(self):
        changed = self.component + b"\0"
        with self.assertRaises(SignedWasmPackageDenied):
            self.verify(signed_bundle(
                self.private, self.component, tamper=changed,
            ))
        with self.assertRaises(SignedWasmPackageDenied):
            self.verify(signed_bundle(
                self.private, self.component,
                manifest_changes={"component_sha256":"a"*64},
            ))
        with self.assertRaises(SignedWasmPackageDenied):
            self.verify(signed_bundle(
                self.private, self.component,
                manifest_changes={"component_size":2048},
            ))

    def test_modified_signed_permissions_or_wit_contract_denied(self):
        samples = [
            {"requested_capabilities":["contacts.list_full"]},
            {"requested_capabilities":["contacts.list_full", "mail.messages.send"]},
            {"requested_capabilities":["contacts.priority_view", "contacts.list_full"]},
            {"wit_manifest_sha256":"b"*64},
            {"wit_abi":WIT_ABI.replace("0.1.0","0.2.0")},
        ]
        for change in samples:
            with self.subTest(change=change):
                with self.assertRaises(SignedWasmPackageDenied):
                    self.verify(signed_bundle(
                        self.private, self.component, manifest_changes=change,
                    ))
        with self.assertRaises(SignedWasmPackageDenied):
            self.verify(signed_bundle(
                self.private, self.component,
                wit_changes={"contract_version":2},
            ))

    def test_unknown_publisher_id_or_key_id_denied(self):
        for change in (
            {"publisher_id":"org.other.vendor"},
            {"publisher_key_id":"0"*64},
            {"plugin_id":"com.attacker.plugin"},
        ):
            with self.subTest(change=change):
                with self.assertRaises(SignedWasmPackageDenied):
                    self.verify(signed_bundle(
                        self.private, self.component, manifest_changes=change,
                    ))

    def test_untrusted_key_even_with_valid_signature_cannot_install(self):
        outsider = Ed25519PrivateKey.generate()
        with self.assertRaises(SignedWasmPackageDenied):
            self.verify(signed_bundle(outsider, self.component))

    def test_signing_key_revoke_invalidates_previously_verified_bundle(self):
        verified = self.verify()
        with self.assertRaises(SignedWasmPackageDenied):
            self.trust.revoke_by_host(
                publisher_id=PUBLISHER, key_id=self.key_id,
                authorized_actor="plugin:attacker", user_confirmed=True,
            )
        self.assertTrue(self.trust.revoke_by_host(
            publisher_id=PUBLISHER, key_id=self.key_id,
            authorized_actor="alice", user_confirmed=True,
        ))
        with self.assertRaises(SignedWasmPackageDenied):
            self.verifier.assert_verified_current(verified)
        with self.assertRaises(SignedWasmPackageDenied):
            self.verify()
        # Revocation must not be bypassed by re-trusting the exact same key:
        # old verification is bound to the *original* Core trust revision.
        self.trust.trust_by_host(
            publisher_id=PUBLISHER, public_key=self.pub,
            allowed_plugins=(PLUGIN,), authorized_actor="alice",
            user_confirmed=True,
        )
        with self.assertRaises(SignedWasmPackageDenied):
            self.verifier.assert_verified_current(verified)
        self.assertEqual(self.verify().artifact, verified.artifact)

    def test_explicit_plugin_publisher_allowlist_is_enforced(self):
        trust = CorePublisherTrustStore()
        trust.trust_by_host(
            publisher_id=PUBLISHER, public_key=self.pub,
            allowed_plugins=("com.other.plugin",),
            authorized_actor="alice", user_confirmed=True,
        )
        with self.assertRaises(SignedWasmPackageDenied):
            CoreSignedWasmPackageVerifier(trust=trust).verify(
                self.package, installation_id=INSTALL,
            )

    def test_invalid_installer_identity_or_unapproved_trust_mutations_denied(self):
        with self.assertRaises(SignedWasmPackageDenied):
            self.verify(self.package) if False else self.verifier.verify(
                self.package, installation_id="../../shadow",
            )
        with self.assertRaises(SignedWasmPackageDenied):
            self.trust.trust_by_host(
                publisher_id="org.example.another", public_key=self.pub,
                allowed_plugins=(PLUGIN,),
                authorized_actor="alice", user_confirmed=False,
            )
        with self.assertRaises(SignedWasmPackageDenied):
            self.trust.trust_by_host(
                publisher_id="org.example.another", public_key=self.pub,
                allowed_plugins=("*",),
                authorized_actor="alice", user_confirmed=True,
            )
        with self.assertRaises(SignedWasmPackageDenied):
            self.trust.trust_by_host(
                publisher_id="org.example.another", public_key=self.pub,
                allowed_plugins=(PLUGIN,),
                authorized_actor="plugin:attacker", user_confirmed=True,
            )

    def test_rejects_unknown_file_directory_traversal_and_duplicate_entries(self):
        for filename in ("other.txt", "../secrets", "/tmp/file", "plugin.wasm"):
            with self.subTest(extra=filename):
                with self.assertRaises(SignedWasmPackageDenied):
                    self.verify(signed_bundle(
                        self.private, self.component, extra_members={filename:b"x"},
                    ))
        stream=io.BytesIO()
        with zipfile.ZipFile(stream,mode="w") as z:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                for name in ("plugin.json","wit.json","component.wasm",
                             "signature.ed25519","plugin.json"):
                    z.writestr(name,b"duplicate",compress_type=zipfile.ZIP_STORED)
        with self.assertRaises(SignedWasmPackageDenied):
            self.verify(stream.getvalue())

    def test_rejects_compressed_and_symlink_archive_entries(self):
        with self.assertRaises(SignedWasmPackageDenied):
            self.verify(signed_bundle(
                self.private, self.component, compression=zipfile.ZIP_DEFLATED,
            ))
        stream=io.BytesIO()
        package=signed_bundle(self.private,self.component)
        with zipfile.ZipFile(io.BytesIO(package)) as src:
            with zipfile.ZipFile(stream,mode="w") as dest:
                for filename in ("plugin.json","wit.json","component.wasm","signature.ed25519"):
                    content=src.read(filename)
                    info=zipfile.ZipInfo(filename)
                    info.create_system=3
                    info.external_attr=(
                        ((stat.S_IFLNK | 0o777) if filename=="component.wasm"
                         else (stat.S_IFREG | 0o600)) <<16
                    )
                    dest.writestr(info,content,compress_type=zipfile.ZIP_STORED)
        with self.assertRaises(SignedWasmPackageDenied):
            self.verify(stream.getvalue())

    def test_refuses_zip_bomb_sizes_invalid_wasm_magic_and_malformed_archive(self):
        with self.assertRaises(SignedWasmPackageDenied):
            self.verify(b"not-a-zip")
        with self.assertRaises(SignedWasmPackageDenied):
            self.verify(self.package + b"x"*(8*1024*1024))
        with self.assertRaises(SignedWasmPackageDenied):
            self.verify(signed_bundle(
                self.private, b"not-wasm-component",
            ))

    def test_rejects_canonical_json_unknown_keys_and_duplicate_json_fields(self):
        with self.assertRaises(SignedWasmPackageDenied):
            self.verify(signed_bundle(
                self.private, self.component,
                manifest_changes={"new_undocumented_capability":True},
            ))
        with self.assertRaises(SignedWasmPackageDenied):
            self.verify(signed_bundle(
                self.private, self.component,
                manifest_changes={"plugin_version":"v1"},
            ))
        # Format-valid signature over NON-canonical JSON is rejected too.
        with zipfile.ZipFile(io.BytesIO(self.package)) as z:
            original = {name:z.read(name) for name in z.namelist()}
        manifest=json.loads(original["plugin.json"])
        padded=json.dumps(manifest,indent=2).encode("utf-8")
        original["plugin.json"]=padded
        original["signature.ed25519"]=self.private.sign(_SIGN_DOMAIN+padded)
        out=io.BytesIO()
        with zipfile.ZipFile(out,"w") as z:
            for name,data in original.items():
                z.writestr(name,data,compress_type=zipfile.ZIP_STORED)
        with self.assertRaises(SignedWasmPackageDenied):
            self.verify(out.getvalue())

    def test_bundle_requires_explicit_installer_no_key_embedded(self):
        verified=self.verify()
        self.assertNotIn(self.pub,verified.component_bytes)
        self.assertNotIn(b"PRIVATE KEY",self.package)
        self.assertEqual(verified.wit_contract,contact_fixture_manifest())


@unittest.skipUnless(
    REAL_RUNNER, "nonroot Linux with compiled Rust Wasmtime Runner required",
)
class RealSignedWasmInstallerTests(PublisherFixture, unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.configure()
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder=Path(temp.name)
        self.component=subprocess.run(
            [RUNNER_BIN,"--emit-multi-service-component"],
            check=True,capture_output=True,timeout=10,
            env=dict(os.environ,POSTMASTER_V10_DEV_ONLY="1"),
        ).stdout
        self.assertTrue(self.component.startswith(b"\x00asm\x0d\x00\x01\x00"))
        self.package=signed_bundle(self.private,self.component)
        self.broker=PermissionBroker(self.folder/"broker.sqlite")
        self.scoped=ScopedPermissionBroker(self.broker)
        self.authority=CoreAuthorityLedger(self.broker)
        self.contacts=ContactStore(
            self.folder/"contacts.sqlite",
            broker=self.broker, authority_required=True,
        )
        self.contacts.seed_by_host(
            contact_id="contact_1",tenant_id="tenant-a",
            engagement_level=4,priority=2,
        )
        self.artifact=VerifiedArtifact(
            PLUGIN,INSTALL,hashlib.sha256(self.component).hexdigest(),
        )
        self.runner_path=self.folder/"ext.sock"
        self.registry=SurfaceRegistry(
            [Surface("contacts.service.lookup","service",1,"request",
                     "a"*64,"contacts.list_full")],
            can_publish=lambda art,point: True,
            can_publish_tenant=lambda tenant,art,point:
                tenant=="tenant-a" and art==self.artifact,
            can_view=lambda caller,point: caller==A,
            installation_active=lambda entry:
                self.authority.is_active_installation(
                    entry.identity,tenant_id=entry.tenant_id,generation=1,
                ),
            multi_tenant=True,
        )
        self.session=None
        self.services=CoreInvocationServiceRegistry(
            authority=self.authority,scoped=self.scoped,
        )
        # Host-only adapter registers the exactly expected two Core
        # service handlers before the package installer checks the manifest.
        self.adapter=CoreVersionedMultiWitServiceAdapter(
            contacts=self.contacts,
            authority=self.authority,scoped=self.scoped,
            registry=self.registry,
            runner=RunnerMultiServiceClient(
                self.runner_path,expected_runner_uid=os.getuid(),
            ),
            services=self.services,runner_generation=1,
            host_session_for=lambda caller: self.session,
            actor_may_read=lambda caller,resource,slot:
                caller==A and resource=="contact_1" and slot in (0,1),
            actor_may_dispatch=lambda caller,entry,surface,resource:
                caller==A and resource=="contact_1",
        )
        # Host-only CI opt-in to the actual Linux Landlock boundary.
        # This is NOT a guest or manifest permission nor production
        # default. The OCI harness deliberately uses the same launcher
        # that enforces the original Core-parent PID and SO_PEERCRED.
        landlock_test=os.environ.get("POSTMASTER_V10_TEST_SIGNED_RUNNER_LANDLOCK")
        if landlock_test not in (None,"1"):
            raise ValueError("invalid test-only signed Runner Landlock marker")
        self.launcher=CoreSignedExternalRunnerLauncher(
            runner_binary=Path(RUNNER_BIN),private_socket_dir=self.folder,
            require_landlock=landlock_test=="1",
        )
        self.installer=CoreSignedWasmInstaller(
            verifier=self.verifier,launcher=self.launcher,
            authority=self.authority,catalog=self.adapter.catalog,
        )
        self.installed=None

    async def asyncTearDown(self):
        if self.installed is not None:
            self.installed.runner.stop()

    def install(self, package=None, *,approved=True,connections=1):
        installation=self.installer.install_by_host(
            package=self.package if package is None else package,
            tenant_id="tenant-a",installation_id=INSTALL,
            actor="alice",user_confirmed=approved,
            connections=connections,
        )
        self.installed=installation
        self.adapter._runner=installation.runner.client()
        self.registry.install(
            self.artifact,
            [Contribution("on_service","contacts.service.lookup",1)],
            tenant_id="tenant-a",
        )
        self.session=self.authority.start_session_by_host(
            A,authenticated_actor="alice",verified_login=True,
            ttl_seconds=3600,
        )
        for operation in ("list_full","priority_view"):
            self.authority.set_actor_access_by_host(
                A,resource_id="contact_1",capability=f"contacts.{operation}",
                allowed=True,authorized_actor="alice",user_confirmed=True,
            )
        return installation

    def approve(self,operation):
        return self.scoped.grant_by_host(
            ScopedInstallation.from_host("tenant-a",self.artifact,1),
            PermissionRequest("contacts",operation),
            scope="selected",visibility="full",
            allowed_resources=("contact_1",),
            authorized_actor="alice",approver=A,user_confirmed=True,
        )

    async def evaluate(self):
        entry=self.registry.discover(A,"contacts.service.lookup")[0]
        return await self.adapter.evaluate(A,entry,contact_id="contact_1")

    async def test_signed_child_is_original_core_pid_and_kernel_filter_actual(self):
        installed=self.install(connections=2)
        pid=installed.runner.process.pid
        self.assertGreater(pid,1)
        self.assertIsNone(installed.runner.process.poll())
        status=Path(f"/proc/{pid}/status").read_text()
        parsed={}
        for line in status.splitlines():
            key,sep,val=line.partition(":")
            if sep and key in ("PPid","Uid","NoNewPrivs","Seccomp"):
                self.assertNotIn(key,parsed)
                parsed[key]=val.strip()
        self.assertEqual(int(parsed["PPid"]),os.getpid())
        self.assertEqual([int(x) for x in parsed["Uid"].split()],
                         [os.getuid()]*4)
        self.assertEqual(parsed["NoNewPrivs"],"1")
        self.assertEqual(parsed["Seccomp"],"2")
        self.assertTrue(installed.runner.path.exists())
        self.assertTrue(self.launcher._require_landlock
                        if os.environ.get(
                            "POSTMASTER_V10_TEST_SIGNED_RUNNER_LANDLOCK"
                        )=="1" else not self.launcher._require_landlock)
        self.approve("list_full")
        self.approve("priority_view")
        self.assertEqual((await self.evaluate()).proposed_scalar,134)

    async def test_same_uid_sibling_process_cannot_impersonate_original_core(self):
        import sys
        installed=self.install(connections=4)
        # Another same-UID process can know the exact socket name and
        # even reuse a correctly formed request. SO_PEERCRED pins the
        # original parent PID, not just UID or any JSON identity.
        request={
            "v":1,"op":"signed_wasm_loaded",
            "plugin_id":installed.artifact.plugin_id,
            "installation_id":installed.artifact.installation_id,
            "artifact_sha256":installed.artifact.artifact_sha256,
            "generation":installed.generation,
        }
        sibling_code = """
import socket,sys
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
s.settimeout(3)
s.connect(sys.argv[1])
s.sendall(sys.argv[2].encode('ascii')+bytes((10,)))
try:
    data=s.recv(512)
except (ConnectionResetError,BrokenPipeError,TimeoutError):
    data=b''
if b'"ok":true' in data.replace(b' ',b''):
    sys.exit(91)
sys.exit(0)
"""
        attack=subprocess.run(
            [sys.executable,"-c",sibling_code,
             str(installed.runner.path),
             json.dumps(request,sort_keys=True,separators=(",",":"))],
            capture_output=True,timeout=10,
            env={"PYTHONDONTWRITEBYTECODE":"1","LANG":"C.UTF-8"},
        )
        self.assertEqual(attack.returncode,0,
                         attack.stderr.decode(errors="replace")[-200:])
        # An unauthorized sibling must not poison the authorized Core
        # session, uninstall any plugin or disable real service policy.
        self.approve("list_full")
        self.approve("priority_view")
        self.assertEqual((await self.evaluate()).proposed_scalar,134)

    async def test_real_unsigned_or_tampered_component_never_activates_or_loads(self):
        altered=signed_bundle(
            self.private,self.component,tamper=self.component+b"x",
        )
        with self.assertRaises(SignedWasmPackageDenied):
            self.install(altered)
        self.assertFalse(self.authority.is_active_installation(
            self.artifact,tenant_id="tenant-a",generation=1,
        ))
        self.assertEqual(self.adapter.catalog.pinned_count_by_host(),0)
        self.assertEqual(self.services._leases,{})

    async def test_real_wrong_wit_binary_even_with_valid_signature_denied_before_activation(self):
        # A correctly signed EMPTY Component Model is still incompatible
        # with the declared scalar-services WIT imports and evaluate export.
        signed_minimal=signed_bundle(
            self.private,b"\x00asm\x0d\x00\x01\x00",
        )
        with self.assertRaises(SignedWasmPackageDenied):
            self.install(signed_minimal)
        self.assertFalse(self.authority.is_active_installation(
            self.artifact,tenant_id="tenant-a",generation=1,
        ))
        self.assertEqual(self.adapter.catalog.pinned_count_by_host(),0)

    async def test_real_signed_external_wasm_compiles_before_core_install_no_grants(self):
        installed=self.install()
        self.assertEqual(installed.artifact,self.artifact)
        self.assertEqual(installed.generation,1)
        self.assertEqual(installed.publisher_id,PUBLISHER)
        self.assertEqual(installed.contract.manifest,contact_fixture_manifest())
        self.assertEqual(installed.contract.digest,contact_fixture_manifest().digest)
        self.assertTrue(self.authority.is_active_installation(
            self.artifact,tenant_id="tenant-a",generation=1,
        ))
        self.assertEqual(self.adapter.catalog.pinned_count_by_host(),1)
        for operation in ("list_full","priority_view"):
            with self.assertRaises(PluginPermissionDenied):
                self.scoped.authorize(
                    ScopedInstallation.from_host("tenant-a",self.artifact,1),
                    PermissionRequest("contacts",operation,"contact_1"),
                )
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.contacts.outbox_for(A),[])
        self.assertEqual(self.services._leases,{})

    async def test_real_signed_external_component_two_granted_wit_imports(self):
        self.install()
        self.approve("list_full")
        self.approve("priority_view")
        result=await self.evaluate()
        self.assertIsInstance(result,MultiServiceProposal)
        self.assertEqual(
            (result.tenant_id,result.contact_id,result.contact_revision,result.proposed_scalar),
            ("tenant-a","contact_1",1,134),
        )
        self.assertEqual(self.contacts.read_for(A,"contact_1")["priority"],2)
        self.assertEqual(self.contacts.outbox_for(A),[])
        self.assertEqual(self.services._leases,{})

    async def test_signed_external_guest_requires_second_grant(self):
        self.install()
        self.approve("list_full")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.services._leases,{})

    async def test_revoking_signed_publisher_before_guest_import_denies(self):
        self.install()
        self.approve("list_full")
        self.approve("priority_view")
        self.assertTrue(self.trust.revoke_by_host(
            publisher_id=PUBLISHER,key_id=self.key_id,
            authorized_actor="alice",user_confirmed=True,
        ))
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        with self.assertRaises(SurfaceDenied):
            self.adapter.catalog.assert_current(self.installed.contract)
        self.assertEqual(self.services._leases,{})

    async def test_revoking_publisher_during_first_real_wit_callback_fails_closed(self):
        self.install()
        self.approve("list_full")
        self.approve("priority_view")
        original=self.adapter._read_field
        def revoke(ctx,slot):
            value=original(ctx,slot)
            if slot==0:
                self.trust.revoke_by_host(
                    publisher_id=PUBLISHER,key_id=self.key_id,
                    authorized_actor="alice",user_confirmed=True,
                )
            return value
        self.adapter._read_field=revoke
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.services._leases,{})
        self.assertEqual(self.contacts.outbox_for(A),[])

    async def test_disabled_plugin_cannot_be_resurrected_by_signed_manifest_alone(self):
        self.install()
        self.authority.disable_installation_by_host(
            self.artifact,tenant_id="tenant-a",
            authorized_actor="alice",user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            self.adapter.catalog.assert_current(self.installed.contract)
        with self.assertRaises(SignedWasmPackageDenied):
            self.install()
        self.assertEqual(self.services._leases,{})

    async def test_unapproved_installation_cannot_open_runner_socket(self):
        with self.assertRaises(SignedWasmPackageDenied):
            self.install(approved=False)
        self.assertEqual(self.adapter.catalog.pinned_count_by_host(),0)
        self.assertEqual(self.services._leases,{})

    async def test_original_core_binds_live_lease_to_exact_signed_wit_and_process_once(self):
        installation=self.install(connections=2)
        session=installation.runner
        self.assertEqual(session.original_core_pid,os.getpid())
        self.assertFalse(session.strict_isolation)
        self.assertFalse(session._revoked.is_set())
        self.assertIs(session._authorization_catalog,self.adapter.catalog)
        self.assertIs(session._authorization_contract,installation.contract)
        current=session.client()
        self.assertIsNotNone(current._trusted_core_preflight)
        self.assertEqual(current.expected_runner_pid,session.process.pid)
        # Rebinding even the SAME verified artifact is not a permission
        # refresh or a way to silently resurrect a stale process lease.
        with self.assertRaises(SignedWasmPackageDenied):
            session.bind_original_core_authority_by_host(
                catalog=self.adapter.catalog,contract=installation.contract,
                verifier=self.verifier,
                verified=self.verifier.verify(
                    self.package,installation_id=INSTALL,
                ),
            )

    async def test_stale_ipc_client_after_original_core_stop_fails_before_connect(self):
        installation=self.install(connections=2)
        old_client=installation.runner.client()
        self.approve("list_full")
        self.approve("priority_view")
        installation.runner.stop()
        self.assertTrue(installation.runner._revoked.is_set())
        self.assertFalse(installation.runner.path.exists())
        with self.assertRaises(SurfaceDenied):
            old_client.invoke_versioned(
                self.artifact,runner_generation=installation.generation,
                invocation_id=secrets.token_hex(16),
                abi=installation.contract.manifest.abi,
                manifest_sha256=installation.contract.digest,
                read_slot=lambda slot: self.fail(
                    "stopped original Core leaked WIT callback",
                ),
            )
        with self.assertRaises(SurfaceDenied):
            installation.runner.client()
        with self.assertRaises(SurfaceDenied):
            installation.runner.flex_client()
        # Host retries cleanup remain safely idempotent.
        installation.runner.stop()

    async def test_stale_client_rejects_original_pub_revocation_and_retrust(self):
        installation=self.install(connections=2)
        old=installation.runner.client()
        self.approve("list_full")
        self.approve("priority_view")
        self.assertTrue(self.trust.revoke_by_host(
            publisher_id=PUBLISHER,key_id=self.key_id,
            authorized_actor="alice",user_confirmed=True,
        ))
        with self.assertRaises(SurfaceDenied):
            old.invoke_versioned(
                self.artifact,runner_generation=installation.generation,
                invocation_id=secrets.token_hex(16),
                abi=installation.contract.manifest.abi,
                manifest_sha256=installation.contract.digest,
                read_slot=lambda slot: self.fail(
                    "revoked original publisher leaked WIT service",
                ),
            )
        with self.assertRaises(SurfaceDenied):
            installation.runner.client()

    async def test_retired_original_wit_contract_denies_existing_client(self):
        installation=self.install(connections=2)
        old=installation.runner.client()
        self.assertTrue(self.adapter.catalog.retire_by_host(
            tenant_id=installation.tenant_id,artifact=installation.artifact,
            generation=installation.generation,
        ))
        with self.assertRaises(SurfaceDenied):
            old.invoke_versioned(
                self.artifact,runner_generation=installation.generation,
                invocation_id=secrets.token_hex(16),
                abi=installation.contract.manifest.abi,
                manifest_sha256=installation.contract.digest,
                read_slot=lambda slot: self.fail(
                    "retired exact original WIT contract leaked data",
                ),
            )

    async def test_signed_dev_runner_rejects_direct_production_start(self):
        env=dict(os.environ)
        env.pop("POSTMASTER_V10_DEV_ONLY",None)
        proc=subprocess.run(
            [RUNNER_BIN,
             "--external-component-ipc-smoke",
             str(self.folder/"bad.sock"),str(os.getuid()),"2",
             PLUGIN,INSTALL,self.artifact.artifact_sha256],
            input=self.component,capture_output=True,timeout=8,env=env,
        )
        self.assertNotEqual(proc.returncode,0)
        self.assertFalse((self.folder/"bad.sock").exists())



@unittest.skipUnless(
    REAL_RUNNER and os.environ.get("POSTMASTER_V10_TEST_COMPOSE_STRICT_DENY")=="1",
    "only the explicit synthetic nonroot Docker Compose no-cgroup-delegation test",
)
class StrictComposeNoDelegationBeforeBytesTests(
    PublisherFixture, unittest.IsolatedAsyncioTestCase,
):
    """Signed original Core must NEVER launch worker if per-plugin cgroup absent.

    Container-wide CPU/memory/PIDs is NOT a per-plugin cgroup admission.
    An ordinary Docker Compose project with private cgroup NS usually has
    /sys/fs/cgroup owned by root and inaccessible to UID10001; the absence
    must fail closed *before Popen* (and thus before signed guest byte input).
    The only real packaged image used here is the original signed fixture.
    """

    async def asyncSetUp(self):
        await RealSignedWasmInstallerTests.asyncSetUp(self)

    async def asyncTearDown(self):
        await RealSignedWasmInstallerTests.asyncTearDown(self)

    def strict_launcher(self,root):
        from postmaster.plugin_linux_cgroup_v10 import (
            CoreLinuxCgroupV2Admission,CoreCgroupBudget,
        )
        return CoreSignedExternalRunnerLauncher(
            runner_binary=Path(RUNNER_BIN),
            private_socket_dir=self.folder,
            cgroup_admission=CoreLinuxCgroupV2Admission(
                delegated_root=root,
                budget=CoreCgroupBudget(
                    memory_max_bytes=128*1024*1024,
                    pids_max=8,cpu_quota_us=50000,cpu_period_us=100000,
                ),
            ),
            require_network_namespace=True,
            require_landlock=True,
            require_strict_isolation=True,
        )

    def strict_install(self,root):
        launcher=self.strict_launcher(root)
        signed=CoreSignedWasmInstaller(
            verifier=self.verifier,launcher=launcher,
            authority=self.authority,catalog=self.adapter.catalog,
        )
        package=self.verifier.verify(self.package,installation_id=INSTALL)
        self.verifier.assert_verified_current(package)
        return signed

    def assert_rejected_before_runner_spawn(self,signed):
        from unittest.mock import patch
        # The fixture already created a genuine Ed25519 package and WIT
        # signed WASM component. Only the *launcher* subprocess is blocked.
        # If a changed launcher attempts Popen, the test fails immediately.
        with patch(
            "postmaster.plugin_signed_wasm_installer_v10.subprocess.Popen",
            side_effect=AssertionError("strict Runner spawned before cgroup"),
        ) as forbidden:
            with self.assertRaises(SignedWasmPackageDenied):
                signed.install_by_host(
                    package=self.package,tenant_id="tenant-a",
                    installation_id=INSTALL,actor="alice",
                    user_confirmed=True,connections=2,
                )
            forbidden.assert_not_called()
        with self.broker._lock,self.broker._connect() as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_plugin_installations",
            ).fetchone()[0],0)
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_plugin_lifecycle_audit",
            ).fetchone()[0],0)
        self.assertFalse(any(self.folder.glob("signed-*.sock")))

    async def test_real_compose_private_cgroup_without_delegation_fails_before_bytes(self):
        root=Path("/sys/fs/cgroup")
        self.assertTrue(root.is_dir())
        self.assertNotEqual(
            root.stat().st_uid,os.getuid(),
            "this test profile must NOT delegate root cgroup to the Core",
        )
        self.assert_rejected_before_runner_spawn(self.strict_install(root))

    async def test_owned_tmpfs_directory_cannot_spoof_linux_cgroup_v2(self):
        fake=self.folder/"fake-delegated-cgroup"
        fake.mkdir(mode=0o700)
        self.assertEqual(fake.stat().st_uid,os.getuid())
        self.assert_rejected_before_runner_spawn(self.strict_install(fake))

    async def test_strict_host_policy_cannot_drop_namespace_or_landlock(self):
        from postmaster.plugin_linux_cgroup_v10 import CoreLinuxCgroupV2Admission
        admission=CoreLinuxCgroupV2Admission(
            delegated_root=Path("/sys/fs/cgroup"),
        )
        for namespace,landlock in ((False,True),(True,False),(False,False)):
            with self.subTest(network_namespace=namespace,landlock=landlock):
                with self.assertRaises(SignedWasmPackageDenied):
                    CoreSignedExternalRunnerLauncher(
                        runner_binary=Path(RUNNER_BIN),
                        private_socket_dir=self.folder,
                        cgroup_admission=admission,
                        require_network_namespace=namespace,
                        require_landlock=landlock,
                        require_strict_isolation=True,
                    )

if __name__=="__main__":
    unittest.main()
