"""Read-only, secret-free Docker mounts discovery tests."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from v10_discover_volumes import VolumeDiscoveryError, discover, main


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
