"""Real Linux metadata-only volume identity mapping; synthetic paths."""
from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest

from v10_operator_volume_map_preview import (
    V10LegacyVolumeMapDenied,audit_original_v9_compose_volume_mapping,
)


class OriginalV9ComposeVolumeMapTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="v10-volume-identity-")
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve()
        self.project="original-v9-compose"
        self.original={k:self.project+"_"+k for k in (
            "mcp_data","mcp_code","mcp_venv"
        )}
        self.targets={
            "v10_data":"v10_new_explicit_data",
            "plugin_private":"v10_new_explicit_plugins",
        }
        self.records=[]
        for role,name in self.original.items():
            parent=self.root/"volumes"/name
            path=parent/"_data"
            path.mkdir(parents=True)
            self.records.append({
                "Name":name,"Driver":"local","Scope":"local",
                "Mountpoint":str(path),"Options":None,
                "Labels":{
                    "com.docker.compose.project":self.project,
                    "com.docker.compose.volume":role,
                    "com.docker.compose.version":"2.38.1",
                },
            })

    def audit(self):
        return audit_original_v9_compose_volume_mapping(
            project=self.project,original=self.original,
            planned_new=self.targets,inspected=self.records,
        )

    def deny(self):
        with self.assertRaises(V10LegacyVolumeMapDenied) as cm:
            self.audit()
        self.assertNotIn(str(self.root),str(cm.exception))

    def test_exact_three_original_volumes_and_new_names_are_separate(self):
        a,b=self.audit(),self.audit()
        self.assertEqual(a,b)
        self.assertEqual(a["legacy_docker_volume_count"],3)
        self.assertTrue(a["original_v9_compose_project_labels_verified"])
        self.assertEqual(len(a["original_volume_metadata_digest_sha256"]),64)
        for key in ("production_ready","live_cutover_authorized",
                    "source_bytes_or_encryption_keys_read",
                    "all_v9_writers_stopped_proved","v9_portainer_no_restart_fence_proved",
                    "new_v10_volume_nonexistence_proved"):
            self.assertFalse(a[key])

    def test_real_original_mount_metadata_is_never_mutated(self):
        paths=[Path(x["Mountpoint"]) for x in self.records]
        before=[(p.stat().st_dev,p.stat().st_ino,p.stat().st_mtime_ns,
                 p.stat().st_ctime_ns) for p in paths]
        self.audit()
        self.assertEqual(before,[
            (p.stat().st_dev,p.stat().st_ino,p.stat().st_mtime_ns,
             p.stat().st_ctime_ns) for p in paths
        ])

    def test_wrong_project_does_not_infer_a_project_from_volume_names(self):
        self.project="another-operator-project"
        self.deny()

    def test_missing_original_data_never_creates_an_empty_volume(self):
        self.records.pop(0)
        self.deny()

    def test_wrong_docker_driver_or_scope_denied(self):
        self.records[0]["Driver"]="nfs"
        self.deny()
        self.records[0]["Driver"]="local"
        self.records[0]["Scope"]="global"
        self.deny()

    def test_volume_driver_options_can_hide_external_bind_migration(self):
        self.records[0]["Options"]={"type":"none","device":"/untrusted","o":"bind"}
        self.deny()

    def test_forged_compose_volume_role_denied(self):
        self.records[0]["Labels"]["com.docker.compose.volume"]="mcp_code"
        self.deny()

    def test_unlabeled_or_foreign_portainer_volume_denied(self):
        self.records[0]["Labels"]=None
        self.deny()
        self.records[0]["Labels"]={"com.docker.compose.project":"other"}
        self.deny()

    def test_root_symlink_alias_denied(self):
        first=Path(self.records[0]["Mountpoint"])
        parent=first.parent
        alternate=self.root/"other"
        parent.rename(alternate)
        parent.symlink_to(alternate,target_is_directory=True)
        self.deny()

    def test_wrong_named_mountpoint_denied(self):
        self.records[0]["Mountpoint"]=self.records[1]["Mountpoint"]
        self.deny()

    def test_nonexistent_mountpoint_denied(self):
        self.records[0]["Mountpoint"]=str(self.root/"missing"/"_data")
        self.deny()

    def test_original_and_new_volume_name_overlap_denied(self):
        self.targets["v10_data"]=self.original["mcp_data"]
        self.deny()

    def test_new_data_and_plugin_volume_collision_denied(self):
        self.targets["plugin_private"]=self.targets["v10_data"]
        self.deny()

    def test_duplicate_inspect_record_denied(self):
        self.records[1]=dict(self.records[0])
        self.deny()

    def test_unknown_extra_volume_record_denied(self):
        self.records.append(dict(self.records[0],Name="unrelated"))
        self.deny()

    def test_relative_or_bad_explicit_volume_name_denied(self):
        self.original["mcp_data"]="../mcp_data"
        self.deny()
        self.original["mcp_data"]=""
        self.deny()

    def test_metadata_ignores_unknown_docker_labels_but_not_ownership(self):
        self.records[0]["Labels"]["an-extra-safe-label"]="opaque"
        self.assertTrue(self.audit()["original_v9_compose_project_labels_verified"])


if __name__=="__main__":
    unittest.main()
