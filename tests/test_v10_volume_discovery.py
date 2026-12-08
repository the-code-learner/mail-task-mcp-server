"""Read-only, secret-free Docker mounts discovery tests."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from v10_discover_volumes import (
    VolumeDiscoveryError, discover, compare_v9_v10_mounts, main,
)


def mounts():
    return [
        {"Type": "volume", "Name": "postmaster_stack_mcp_data",
         "Source": "/var/lib/docker/volumes/postmaster_stack_mcp_data/_data",
         "Destination": "/data", "RW": True},
        {"Type": "volume", "Name": "postmaster_stack_mcp_code",
         "Destination": "/opt/postmaster", "RW": True},
        {"Type": "volume", "Name": "postmaster_stack_mcp_venv",
         "Destination": "/opt/venv", "RW": True},
    ]


class VolumeDiscoveryTests(unittest.TestCase):
    def test_discovers_actual_names_not_compose_logical_names(self):
        found = discover(mounts())
        self.assertTrue(found["ok"])
        self.assertFalse(found["migration_allowed"])
        self.assertEqual(found["volumes"]["mcp_data"]["actual_volume_name"],
                         "postmaster_stack_mcp_data")
        self.assertEqual(found["volumes"]["mcp_code"]["actual_volume_name"],
                         "postmaster_stack_mcp_code")
        self.assertNotIn("/var/lib", json.dumps(found))

    def test_rejects_missing_essential_persistent_root(self):
        found = discover([m for m in mounts() if m["Destination"] != "/data"])
        self.assertFalse(found["ok"])
        self.assertFalse(found["volumes"]["mcp_data"]["found"])

    def test_bind_mount_source_never_disclosed(self):
        values = mounts()
        values[0] = {"Type": "bind", "Source": "/home/private/secret",
                     "Destination": "/data"}
        found = discover(values)
        self.assertFalse(found["ok"])
        self.assertNotIn("/home/private/secret", json.dumps(found))

    def test_duplicate_mount_destination_rejected(self):
        with self.assertRaises(VolumeDiscoveryError):
            discover(mounts() + [mounts()[0]])

    def test_hidden_custom_volume_secret_bind_and_nested_mount_are_blockers(self):
        for mount in (
            {"Type":"volume","Name":"special_mails","Destination":"/custom-mail"},
            {"Type":"volume","Name":"sub_files","Destination":"/data/files"},
            {"Type":"bind","Source":"/private/external/passwords",
             "Destination":"/run/secrets/mail"},
            {"Type":"tmpfs","Destination":"/data/hidden-config"},
        ):
            with self.subTest(mount_type=mount["Type"]):
                report=discover(mounts()+[mount])
                self.assertFalse(report["ok"])
                self.assertEqual(report["unreviewed_additional_mount_count"],1)
                self.assertNotIn("/private/external/passwords",json.dumps(report))
                self.assertNotIn("/run/secrets/mail",json.dumps(report))
        report=discover(mounts()+[
            {"Type":"volume","Name":"hidden",
             "Destination":"/data/files"}
        ])
        self.assertEqual(report["nested_state_mount_count"],1)

    def test_standard_docker_etc_hosts_mount_is_not_hidden_application_state(self):
        report=discover(mounts()+[
            {"Type":"bind","Destination":"/etc/hosts","Source":"/var/lib/docker/containers/private"},
            {"Type":"bind","Destination":"/etc/resolv.conf"},
        ])
        self.assertTrue(report["ok"])
        self.assertEqual(report["unreviewed_additional_mount_count"],0)

    def test_refuses_alias_reuse_for_data_and_code(self):
        original=mounts()
        original[1]["Name"]=original[0]["Name"]
        report=discover(original)
        self.assertFalse(report["ok"])
        self.assertTrue(report["ambiguous_reused_volume_identity"])

    def test_v10_cannot_reuse_old_data_or_code_volume_even_if_paths_differ(self):
        new_mounts=[{"Type":"volume","Name":"completely_fresh_v10_data",
                     "Destination":"/data","RW":True}]
        report=compare_v9_v10_mounts(mounts(),new_mounts)
        self.assertTrue(report["separate_new_v10_data_volume_proven"])
        self.assertFalse(report["live_cutover_authorized"])
        for bad in (
            [{"Type":"volume","Name":"postmaster_stack_mcp_data","Destination":"/data","RW":True}],
            [{"Type":"volume","Name":"postmaster_stack_mcp_code","Destination":"/data","RW":True}],
            [{"Type":"bind","Source":"/private/root","Destination":"/data"}],
            new_mounts+[{"Type":"volume","Name":"unexpected_plugin_data",
                         "Destination":"/data/plugins"}],
        ):
            with self.subTest(bad=bad), self.assertRaises(VolumeDiscoveryError):
                compare_v9_v10_mounts(mounts(),bad)

    def test_v10_comparison_fails_on_unreviewed_original_extra_mount(self):
        old=mounts()+[
            {"Type":"volume","Name":"forgotten_state","Destination":"/plugins"}
        ]
        candidate=[{"Type":"volume","Name":"new-volume","Destination":"/data","RW":True}]
        with self.assertRaises(VolumeDiscoveryError):
            compare_v9_v10_mounts(old,candidate)

    def test_original_mounts_require_real_boolean_read_only_state(self):
        for invalid in ("true","false",1,0,None,{},[]):
            with self.subTest(value=invalid):
                values=mounts()
                values[0]["RW"]=invalid
                report=discover(values)
                self.assertFalse(report["ok"])
                self.assertFalse(report["volumes"]["mcp_data"]["found"])
        values=mounts()
        values[0]["RW"]=False
        report=discover(values)
        self.assertTrue(report["ok"])
        self.assertTrue(report["volumes"]["mcp_data"]["read_only"])
        self.assertFalse(report["migration_allowed"])

    def test_candidate_cannot_be_readonly_unnamed_or_ambiguous_volume(self):
        for wrong in (
            {"Type":"volume","Name":"brand_new_core_v10","Destination":"/data","RW":False},
            {"Type":"volume","Name":"brand_new_core_v10","Destination":"/data"},
            {"Type":"volume","Name":"brand_new_core_v10","Destination":"/data","RW":"true"},
            {"Type":"volume","Name":"brand_new_core_v10","Destination":"/data","RW":1},
            {"Type":"volume","Name":"../../other_project","Destination":"/data","RW":True},
            {"Type":"volume","Name":"","Destination":"/data","RW":True},
            {"Type":"volume","Name":None,"Destination":"/data","RW":True},
        ):
            with self.subTest(wrong=wrong):
                with self.assertRaises(VolumeDiscoveryError):
                    compare_v9_v10_mounts(mounts(),[wrong])
        good=compare_v9_v10_mounts(mounts(),[
            {"Type":"volume","Name":"new_portainer_project_mcp_data",
             "Destination":"/data","RW":True},
        ])
        self.assertTrue(good["new_v10_data_volume_writable_mount_proven"])
        self.assertFalse(good["live_cutover_authorized"])

    def test_original_named_volume_identifier_must_not_be_a_path(self):
        original=mounts()
        original[0]["Name"]="/var/lib/docker/volumes/original/_data"
        report=discover(original)
        self.assertFalse(report["ok"])
        self.assertNotIn("/var/lib/docker",json.dumps(report))
        self.assertFalse(report["volumes"]["mcp_data"]["found"])

    def test_cli_prints_no_private_mount_source(self):
        from contextlib import redirect_stdout
        from io import StringIO
        with tempfile.TemporaryDirectory() as root:
            filename = Path(root) / "mounts.json"
            filename.write_text(json.dumps(mounts()), encoding="utf-8")
            output = StringIO()
            with redirect_stdout(output):
                rc = main(["--mounts-json", str(filename)])
            self.assertEqual(rc, 0)
            self.assertNotIn("/var/lib/docker/", output.getvalue())


if __name__ == "__main__":
    unittest.main()
