"""Pure topology classifier and real directory/procfs observation."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import v10_host_storage_topology_preflight as s


class HostStorageTopologyTests(unittest.TestCase):
    def fixtures(self,extra="",source_opts="ro",super_opts="ro"):
        return s.parse_mountinfo((
            "1 0 8:1 / / rw - ext4 /dev/other rw\n"
            f"2 1 8:2 / /source {source_opts} - ext4 /dev/source {super_opts}\n"
            "3 1 8:3 / /backup rw - ext4 /dev/backup rw\n"
            "4 1 8:4 / /candidate rw - ext4 /dev/candidate rw\n"+extra
        ).encode())

    def classify(self,mounts,block=True,available=(100,100),namespace=True):
        source,data,code,backup,candidate=map(Path,("/source","/source/DATA","/source/CODE","/backup","/candidate"))
        return s.classify(source=source,data=data,code=code,backup=backup,candidate=candidate,
            identities={p:(os.makedev(8,n),i,0,0,0) for i,(p,n) in enumerate(
                zip((source,data,code,backup,candidate),(2,2,2,3,4)))},
            mounts=mounts,block_ro=block,same_pid1_namespace=namespace,
            minimum_backup_bytes=100,minimum_candidate_bytes=100,available=available)

    def test_synthetic_dedicated_topology_is_not_deployment_authority(self):
        r=self.classify(self.fixtures())
        self.assertTrue(r["visible_topology_checks_passed"])
        for k in ("production_ready","live_cutover_authorized","writer_quiescence_verified",
                  "physical_disk_independence_verified","backup_or_rollback_verified"):
            self.assertFalse(r[k])

    def test_bind_readonly_not_superblock_and_block_fence(self):
        r=self.classify(self.fixtures(super_opts="rw"),block=False)
        self.assertIn("SOURCE_NOT_WHOLE_FILESYSTEM_READONLY",r["blocking_observations"])
        self.assertIn("KERNEL_BLOCK_READONLY_NOT_CONFIRMED",r["blocking_observations"])

    def test_alias_nested_and_capacity_denied(self):
        r=self.classify(self.fixtures("5 1 8:2 / /alias rw - ext4 /dev/source ro\n"
            "6 2 8:9 / /source/nested rw - ext4 /dev/nested rw\n"),available=(99,1))
        self.assertEqual(set(r["blocking_observations"]),{"OTHER_VISIBLE_SOURCE_DEVICE_ALIASES_PRESENT",
            "NESTED_SOURCE_MOUNTS_PRESENT","BACKUP_FREE_SPACE_BELOW_OPERATOR_MINIMUM",
            "CANDIDATE_FREE_SPACE_BELOW_OPERATOR_MINIMUM"})

    def test_duplicate_mount_id_and_stacked_path_refused(self):
        with self.assertRaises(PermissionError):
            self.fixtures("2 1 8:2 / /alias rw - ext4 /dev/source ro\n")
        with self.assertRaises(PermissionError):
            self.classify(self.fixtures("5 1 8:2 / /source rw - ext4 /dev/source ro\n"))

    def test_mountinfo_escaped_space(self):
        rows=s.parse_mountinfo(b"2 1 8:2 / /source\\040space ro - ext4 /dev/source ro\n")
        self.assertEqual(rows[0].target,Path("/source space"))

    def test_namespace_handles_retained_but_never_storage_coordinates(self):
        rows=self.fixtures("5 1 0:4 net:[4026531992] /run/docker/netns/test rw - nsfs nsfs rw\n")
        self.assertEqual(rows[-1].root,Path("net:[4026531992]"))
        self.assertTrue(self.classify(rows)["visible_topology_checks_passed"])
        with self.assertRaises(PermissionError):
            s._cover(Path("/run/docker/netns/test"),"0:4",rows)
        nested=self.fixtures("5 2 0:4 net:[4026531992] /source/ns rw - nsfs nsfs rw\n")
        self.assertIn("NESTED_SOURCE_MOUNTS_PRESENT",self.classify(nested)["blocking_observations"])
        for bad in (
            "5 1 0:4 net:[4026531992] /other rw - ext4 /dev/x rw\n",
            "5 1 0:4 arbitrary /other rw - nsfs nsfs rw\n",
            "5 1 0:4 net:[4026531992] relative rw - nsfs nsfs rw\n",
        ):
            with self.assertRaises(s.MountinfoDenied) as cm:
                self.fixtures(bad)
            self.assertEqual(cm.exception.phase,"root-or-target")

    def test_real_procfs_shared_tmp_storage_is_blocked_without_file_reads(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name).resolve()
            source=root/"source"
            paths=(source,source/"DATA",source/"CODE",root/"backup",root/"candidate")
            for p in paths:
                p.mkdir()
            marker=paths[1]/"sentinel"
            marker.write_bytes(b"untouched")
            before=marker.stat()
            r=s.observe(**dict(zip(("source","data","code","backup","candidate"),paths)),
                minimum_backup_bytes=1,minimum_candidate_bytes=1,explicit_readonly_observation=True)
            self.assertFalse(r["visible_topology_checks_passed"])
            self.assertIn("DESTINATION_SHARES_SOURCE_DEVICE",r["blocking_observations"])
            self.assertFalse(r["storage_mutation_performed"])
            self.assertEqual(before.st_mtime_ns,marker.stat().st_mtime_ns)
            self.assertEqual(before.st_atime_ns,marker.stat().st_atime_ns)
            self.assertEqual(marker.read_bytes(),b"untouched")

    def test_unreadable_pid1_namespace_is_explicit_blocker_not_verified(self):
        real=os.stat
        def stat_with_pid1_denial(path,*args,**kwargs):
            if path=="/proc/1/ns/mnt":
                raise PermissionError("synthetic ptrace denial")
            return real(path,*args,**kwargs)
        with patch.object(s.os,"stat",side_effect=stat_with_pid1_denial):
            self.assertEqual(s._namespace()[2:],(None,None))
        r=self.classify(self.fixtures(),namespace=None)
        self.assertEqual(r["blocking_observations"],["MOUNT_NAMESPACE_PID1_UNVERIFIED"])
        self.assertFalse(r["visible_pid1_mount_namespace_readable"])
        self.assertFalse(r["same_mount_namespace_as_visible_pid1"])
        self.assertFalse(r["visible_topology_checks_passed"])
        self.assertFalse(r["live_cutover_authorized"])
        r=self.classify(self.fixtures(),namespace=False)
        self.assertEqual(r["blocking_observations"],["MOUNT_NAMESPACE_DIFFERS_FROM_PID1"])

    def test_real_overlap_symlink_and_missing_optin_denied(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name).resolve()
            source=root/"source"
            paths=(source,source/"DATA",source/"CODE",root/"backup",root/"candidate")
            for p in paths:
                p.mkdir()
            args=dict(zip(("source","data","code","backup","candidate"),paths))
            args.update(minimum_backup_bytes=1,minimum_candidate_bytes=1)
            with self.assertRaises(PermissionError):
                s.observe(**args)
            args["explicit_readonly_observation"]=True
            with self.assertRaises(PermissionError):
                s.observe(**{**args,"backup":paths[1]})
            alias=root/"alias"
            alias.symlink_to(paths[3],target_is_directory=True)
            with self.assertRaises(PermissionError):
                s.observe(**{**args,"backup":alias})
