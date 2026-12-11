"""No actual user mounts: adversarial synthetic Linux mountinfo contracts."""
import unittest

from v10_original_v9_mount_alias_admission import (
    OriginalSourceMountDenied,audit_original_source_mounts,
)

ROOTS=("/original-v9-data","/original-v9-code","/original-v9-env")
BASE=(
    "1 0 0:42 / / rw,relatime - overlay overlay rw\n"
    "2 1 8:1 /synthetic/data /original-v9-data ro,relatime - ext4 /dev/x ro\n"
    "3 1 8:1 /synthetic/code /original-v9-code ro,relatime - ext4 /dev/x ro\n"
    "4 1 8:1 /synthetic/env /original-v9-env ro,relatime - ext4 /dev/x ro\n"
)


class OriginalSourceMountAliasTests(unittest.TestCase):
    def assert_denied(self,mountinfo):
        with self.assertRaises(OriginalSourceMountDenied):
            audit_original_source_mounts(ROOTS,mountinfo=mountinfo)

    def test_exact_three_ro_mounts_admit(self):
        audit_original_source_mounts(ROOTS,mountinfo=BASE)

    def test_unrelated_writable_same_device_admits(self):
        mount=BASE+"5 1 8:1 /other /tmp/safe rw - ext4 /dev/x rw\n"
        audit_original_source_mounts(ROOTS,mountinfo=mount)

    def test_second_writable_bind_of_same_original_source_denies(self):
        self.assert_denied(
            BASE+"5 1 8:1 /synthetic/data /alias rw - ext4 /dev/x rw\n"
        )

    def test_writable_parent_of_original_underlying_root_denies(self):
        self.assert_denied(
            BASE+"5 1 8:1 /synthetic /alias rw - ext4 /dev/x rw\n"
        )

    def test_writable_child_of_original_underlying_root_denies(self):
        self.assert_denied(
            BASE+"5 1 8:1 /synthetic/code/sub /alias rw - ext4 /dev/x rw\n"
        )

    def test_nested_writable_overlay_denies_even_on_other_device(self):
        self.assert_denied(
            BASE+"5 2 0:51 / /original-v9-data/sub rw - tmpfs tmpfs rw\n"
        )

    def test_missing_dedicated_mount_denies(self):
        self.assert_denied(BASE.replace("/original-v9-code","/not-code"))

    def test_duplicate_mount_target_denies(self):
        self.assert_denied(
            BASE+"5 1 8:1 /synthetic/data /original-v9-data ro - ext4 /dev/x ro\n"
        )

    def test_rw_original_source_denies(self):
        self.assert_denied(BASE.replace(
            "/original-v9-data ro,relatime","/original-v9-data rw,relatime"
        ))

    def test_corrupt_mountinfo_denies(self):
        self.assert_denied(BASE+"not a mountinfo record\n")

    def test_octally_escaped_mount_root_alias_denies(self):
        self.assert_denied(
            BASE+"5 1 8:1 /synthetic/data\\040archive /alias rw - ext4 /dev/x rw\n"
                .replace("/synthetic/data\\040archive","/synthetic/data\\057archive")
        )


    def test_namespace_witness_is_repeatable(self):
        self.assertEqual(
            audit_original_source_mounts(ROOTS,mountinfo=BASE),
            audit_original_source_mounts(ROOTS,mountinfo=BASE),
        )

    def test_new_unrelated_mount_changes_namespace_witness(self):
        original=audit_original_source_mounts(ROOTS,mountinfo=BASE)
        changed=audit_original_source_mounts(
            ROOTS,
            mountinfo=BASE+"5 1 0:52 / /tmp/new-mount rw - tmpfs tmpfs rw\\n",
        )
        self.assertNotEqual(original,changed)

    def test_existing_ro_mount_remap_changes_namespace_witness(self):
        original=audit_original_source_mounts(ROOTS,mountinfo=BASE)
        changed=audit_original_source_mounts(
            ROOTS,mountinfo=BASE.replace(
                "/synthetic/code /original-v9-code",
                "/synthetic/other-code /original-v9-code",
            ),
        )
        self.assertNotEqual(original,changed)

    def test_oversized_mountinfo_is_denied(self):
        self.assert_denied(BASE+"x"*(8*1024*1024))



if __name__=="__main__":
    unittest.main()
