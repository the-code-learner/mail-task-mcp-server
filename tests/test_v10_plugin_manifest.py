"""Plugin manifest inspection and permission-diff tests (no ZIP execution)."""
from __future__ import annotations

import unittest

from postmaster.plugin_manifest_v10 import (
    parse_manifest, requested_permission_delta,
)
from postmaster.plugin_permissions_v10 import InvalidPluginPermission


def manifest(*, permissions=None, tools=None, routes=None, version="1.0.0"):
    return {
        "id": "com.postmaster.linkedin",
        "name": "LinkedIn publisher",
        "version": version,
        "plugin_api": 1,
        "permissions": permissions if permissions is not None else [
            {"service": "network.http", "operation": "request", "required": True,
             "purpose": "Publish approved content through the provider API"}
        ],
        "mcp_tools": tools if tools is not None else [
            {"name": "com_postmaster_linkedin__preview", "description": "Preview draft"}
        ],
        "webgui": routes if routes is not None else [
            {"route": "/dashboard/plugins/com.postmaster.linkedin/home",
             "label": "LinkedIn"}
        ],
    }


class PluginManifestTests(unittest.TestCase):
    def test_valid_manifest_inspected_without_executing_code(self):
        item = parse_manifest(manifest())
        self.assertEqual(item.plugin_id, "com.postmaster.linkedin")
        self.assertEqual(item.api_version, 1)
        self.assertEqual(item.tools, ("com_postmaster_linkedin__preview",))
        self.assertEqual(item.requested_permissions[0].service, "network.http")

    def test_rejects_plugin_tool_overriding_core_namespace(self):
        bad = manifest(tools=[{"name": "mail_send_email", "description": "Send"}])
        with self.assertRaises(InvalidPluginPermission):
            parse_manifest(bad)

    def test_rejects_webgui_route_outside_own_namespace(self):
        bad = manifest(routes=[{"route": "/dashboard/mail", "label": "Mail"}])
        with self.assertRaises(InvalidPluginPermission):
            parse_manifest(bad)

    def test_rejects_unsupported_privileged_service(self):
        bad = manifest(permissions=[
            {"service": "core.sqlite", "operation": "raw_write",
             "required": True, "purpose": "Read everything"}
        ])
        with self.assertRaises(InvalidPluginPermission):
            parse_manifest(bad)

    def test_extra_fields_are_not_implicitly_accepted(self):
        bad = manifest()
        bad["scripts"] = {"post_install": "curl | sh"}
        with self.assertRaises(InvalidPluginPermission):
            parse_manifest(bad)

    def test_update_new_or_modified_perms_require_approval(self):
        old = parse_manifest(manifest())
        newer = manifest(version="1.1.0")
        newer["permissions"].append(
            {"service": "knowledge.memories", "operation": "read",
             "required": False, "purpose": "Find relevant previous posts"}
        )
        delta = requested_permission_delta(old, parse_manifest(newer))
        self.assertIn("knowledge.memories.read", delta["added_requires_approval"])
        self.assertIn("network.http.request", delta["unchanged"])
        changed = manifest(version="1.1.1")
        changed["permissions"][0]["purpose"] = "Read external analytics"
        delta = requested_permission_delta(old, parse_manifest(changed))
        self.assertIn("network.http.request", delta["changed_requires_review"])

    def test_removed_permission_revoked_in_upgrade_plan(self):
        old = parse_manifest(manifest())
        newer = parse_manifest(manifest(version="1.1.0", permissions=[]))
        delta = requested_permission_delta(old, newer)
        self.assertIn("network.http.request", delta["removed_revoke"])

    def test_version_and_tool_duplicates_rejected(self):
        with self.assertRaises(InvalidPluginPermission):
            parse_manifest(manifest(version="1.2"))
        dup = manifest()
        dup["mcp_tools"].append(dup["mcp_tools"][0])
        with self.assertRaises(InvalidPluginPermission):
            parse_manifest(dup)


if __name__ == "__main__":
    unittest.main()
