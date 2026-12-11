"""v10 Core must remain provider-agnostic: WhatsApp only external plugin.

This gate tests only source ownership, not that any arbitrary ZIP is safe
to execute or that the Core runtime is production ready.
"""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from v10_core_plugin_repository_boundary import (
    CoreProviderBoundaryDenied,
    audit_core_plugin_boundary,
    inspect_core_source,
)

_GENERIC_SOURCE="""from dataclasses import dataclass
@dataclass(frozen=True)
class CoreMediaLease:
    tenant_id: str
    permission: str
    destination: str
def check_scoped_broker_permission(identity, lease):
    return identity is not None and lease.permission == 'https.media.read'
"""


class CorePluginRepositoryBoundaryTests(unittest.TestCase):
    def test_generic_core_media_broker_and_signed_permissions_are_allowed(self):
        for name in (
            "src/postmaster/plugin_core_media_egress_v10.py",
            "src/postmaster/plugin_core_egress_policy_v10.py",
            "src/postmaster/plugin_scoped_permissions_v10.py",
            "src/postmaster/plugin_dynamic_catalog_v10.py",
        ):
            with self.subTest(path=name):
                inspect_core_source(relative_path=Path(name),
                                    content=_GENERIC_SOURCE)

    def test_legacy_whatsapp_tree_cannot_be_merged_into_core_v10(self):
        for name in (
            "src/postmaster/whatsapp_v990/media.py",
            "src/postmaster/whatsapp_runtime_v990.py",
            "src/postmaster/webgui_whatsapp_v990.py",
            "src/postmaster/plugin_core_whatsapp_media_source_ledger_v10.py",
        ):
            with self.subTest(path=name):
                with self.assertRaises(CoreProviderBoundaryDenied):
                    inspect_core_source(relative_path=Path(name),
                                        content=_GENERIC_SOURCE)

    def test_core_cannot_import_whatsapp_or_other_external_provider_plugin(self):
        for code in (
            "import whatsapp\n",
            "from postmaster_plugin_whatsapp.media_intent import MediaProviderDescriptor\n",
            "import postmaster_plugin_calendar\n",
            "from whatsapp_v990.crypto import decrypt\n",
            "import whatsmeow\n",
            "from some.whatsapp_media import download\n",
        ):
            with self.subTest(code=code):
                with self.assertRaises(CoreProviderBoundaryDenied):
                    inspect_core_source(
                        relative_path=Path("src/postmaster/plugin_core_egress_v10.py"),
                        content=code,
                    )

    def test_provider_specific_core_symbols_and_methods_cannot_be_smuggled(self):
        for code in (
            "class WhatsAppSourceLedger: pass\n",
            "def request_whatsapp_media(): pass\n",
            "whatsapp_pairing_secret = 'xyz'\n",
            "def wrapper(x):\n    return x.whatsapp_send()\n",
        ):
            with self.subTest(code=code):
                with self.assertRaises(CoreProviderBoundaryDenied):
                    inspect_core_source(
                        relative_path=Path("src/postmaster/plugin_core_egress_v10.py"),
                        content=code,
                    )

    def test_provider_cdn_and_wit_constants_cannot_live_in_core(self):
        for literal in (
            "https://mmg.whatsapp.net/path",
            "https://cdn.fbcdn.net/blob",
            "postmaster.whatsapp.media.source-handle.v1",
            "https://graph.facebook.com/api",
        ):
            with self.subTest(value=literal):
                with self.assertRaises(CoreProviderBoundaryDenied):
                    inspect_core_source(
                        relative_path=Path("src/postmaster/plugin_core_media_egress_v10.py"),
                        content="BROKER_VENDOR_URL="+repr(literal)+"\n",
                    )

    def test_generic_dynamic_hostnames_and_no_vendor_exceptions_are_allowed(self):
        inspect_core_source(
            relative_path=Path("src/postmaster/plugin_core_media_egress_v10.py"),
            content="ALLOWED_PER_TENANT='dynamic, signed and scope checked'\n"+_GENERIC_SOURCE,
        )

    def _minimal_root(self,base:Path)->Path:
        for directory in ("src/postmaster","scripts","ci","tests",".github/workflows"):
            (base/directory).mkdir(parents=True,exist_ok=True)
        (base/"src/postmaster/core_v10_permissions.py").write_text(
            _GENERIC_SOURCE,encoding="utf-8"
        )
        return base

    def test_full_source_gate_accepts_provider_neutral_core(self):
        with tempfile.TemporaryDirectory() as folder:
            root=self._minimal_root(Path(folder))
            outcome=audit_core_plugin_boundary(root)
            self.assertEqual(outcome["provider_specific_modules_in_core"],0)
            self.assertEqual(outcome["core_python_modules_scanned"],1)
            self.assertTrue(outcome["independent_plugin_loader_required"])
            self.assertFalse(outcome["guest_network_or_file_access_authorized"])

    def test_full_source_gate_rejects_v10_workflow_or_test_vendor_artifacts(self):
        for relative in (
            ".github/workflows/v10-whatsapp-source-ledger-ci.yml",
            "tests/test_v10_core_whatsapp_media_source_ledger.py",
            "scripts/v10_whatsapp_runtime.py",
            "ci/v10_whatsapp_probe.py",
        ):
            with self.subTest(path=relative):
                with tempfile.TemporaryDirectory() as folder:
                    root=self._minimal_root(Path(folder))
                    (root/relative).write_text("placeholder",encoding="utf-8")
                    with self.assertRaises(CoreProviderBoundaryDenied):
                        audit_core_plugin_boundary(root)

    def test_non_python_vendor_resource_in_core_is_denied(self):
        for relative in (
            "src/postmaster/plugin_whatsapp.js",
            "src/postmaster/whatsapp_v990/legacy.wasm",
            "src/postmaster/plugin_whatsapp/assets/player.ts",
            "src/postmaster/webgui_whatsapp_v990.svg",
        ):
            with self.subTest(path=relative):
                with tempfile.TemporaryDirectory() as folder:
                    root=self._minimal_root(Path(folder))
                    path=root/relative
                    path.parent.mkdir(parents=True,exist_ok=True)
                    path.write_text("vendor runtime or asset",encoding="utf-8")
                    with self.assertRaises(CoreProviderBoundaryDenied):
                        audit_core_plugin_boundary(root)

    def test_nonleading_v10_provider_artifact_names_are_also_denied(self):
        for relative in (
            "tests/test_whatsapp_v10_media.py",
            "scripts/whatsapp_v10_runtime.py",
            "ci/whatsapp_v10_probe.py",
            ".github/workflows/whatsapp-v10-media-ci.yml",
        ):
            with self.subTest(path=relative):
                with tempfile.TemporaryDirectory() as folder:
                    root=self._minimal_root(Path(folder))
                    path=root/relative
                    path.write_text("vendor feature",encoding="utf-8")
                    with self.assertRaises(CoreProviderBoundaryDenied):
                        audit_core_plugin_boundary(root)

    def test_full_source_gate_rejects_provider_module_and_symlink(self):
        with tempfile.TemporaryDirectory() as folder:
            root=self._minimal_root(Path(folder))
            (root/"src/postmaster/whatsapp_v990").mkdir()
            (root/"src/postmaster/whatsapp_v990/media.py").write_text(
                "pass\n",encoding="utf-8"
            )
            with self.assertRaises(CoreProviderBoundaryDenied):
                audit_core_plugin_boundary(root)
        with tempfile.TemporaryDirectory() as folder:
            root=self._minimal_root(Path(folder))
            (root/"scripts/v10_core_bad.py").symlink_to(
                root/"src/postmaster/core_v10_permissions.py"
            )
            with self.assertRaises(CoreProviderBoundaryDenied):
                audit_core_plugin_boundary(root)

    def test_full_source_gate_requires_nonempty_legitimate_core(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            for directory in ("src/postmaster","scripts","ci","tests",".github/workflows"):
                (root/directory).mkdir(parents=True,exist_ok=True)
            with self.assertRaises(CoreProviderBoundaryDenied):
                audit_core_plugin_boundary(root)

    def test_source_gate_itself_uses_no_network_provider_runtime_or_mcp_session(self):
        source=(
            Path(__file__).resolve().parents[1]/
            "scripts/v10_core_plugin_repository_boundary.py"
        ).read_text(encoding="utf-8")
        for marker in (
            "ast.parse(",
            "audit_core_plugin_boundary(",
            "_PROVIDER_PATH.search(",
            "_PROVIDER_SYMBOL.search(",
            "_PLUGIN_IMPORT.search(",
            "_PROVIDER_WIRE_CONSTANT.search(",
        ):
            self.assertIn(marker,source)
        self.assertNotIn("import requests",source)
        self.assertNotIn("import httpx",source)
        self.assertNotIn("from postmaster.",source)


if __name__=="__main__":
    unittest.main()
