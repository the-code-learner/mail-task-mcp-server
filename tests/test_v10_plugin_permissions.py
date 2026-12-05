"""Postmaster v10 permission-broker regression and isolation-contract tests."""
from __future__ import annotations

from pathlib import Path
import tempfile
import time
import unittest

from postmaster.plugin_permissions_v10 import (
    InvalidPluginPermission, PermissionBroker, PermissionRequest,
    PluginIdentity, PluginPermissionDenied,
)


def identity(plugin: str = "com.postmaster.alpha", byte: str = "a") -> PluginIdentity:
    return PluginIdentity(plugin, byte * 64)


class PermissionBrokerTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.broker = PermissionBroker(Path(temp.name) / "host_only_permissions.db")
        self.alpha = identity()
        self.beta = identity("com.postmaster.beta", "b")

    def allow(self, principal=None, req=None, **kw):
        return self.broker.grant_by_host(
            principal or self.alpha,
            req or PermissionRequest("knowledge.memories", "read", "memory-1"),
            scope=kw.pop("scope", "selected"),
            visibility=kw.pop("visibility", "full"),
            allowed_resources=kw.pop("allowed_resources", ("memory-1",)),
            authorized_actor="maintainer",
            user_confirmed=True,
            **kw
        )

    def test_denies_first_party_data_by_default(self):
        request = PermissionRequest("knowledge.memories", "read", "memory-1")
        with self.assertRaises(PluginPermissionDenied):
            self.broker.invoke(self.alpha, request, lambda _: "private memory")

    def test_explicit_selected_memory_only(self):
        request = PermissionRequest("knowledge.memories", "read", "memory-1")
        self.allow()
        data = self.broker.invoke(self.alpha, request,
                                  lambda decision: (decision.scope, decision.resource_id))
        self.assertEqual(data, ("selected", "memory-1"))
        with self.assertRaises(PluginPermissionDenied):
            self.broker.authorize(
                self.alpha, PermissionRequest("knowledge.memories", "read", "memory-2")
            )

    def test_read_grant_cannot_write_or_delete(self):
        self.allow()
        for op in ("edit", "delete", "create"):
            with self.assertRaises(PluginPermissionDenied):
                self.broker.authorize(
                    self.alpha, PermissionRequest("knowledge.memories", op, "memory-1")
                )

    def test_different_plugin_and_artifact_are_never_inherited(self):
        self.allow()
        req = PermissionRequest("knowledge.memories", "read", "memory-1")
        for principal in (self.beta, identity(byte="c")):
            with self.assertRaises(PluginPermissionDenied):
                self.broker.authorize(principal, req)

    def test_plugin_local_storage_requires_host_verified_ownership(self):
        req = PermissionRequest("plugin.storage", "write", "local-item")
        with self.assertRaises(PluginPermissionDenied):
            self.broker.authorize(self.alpha, req)
        result = self.broker.authorize(self.alpha, req, allowed_plugin_resource=True)
        self.assertEqual(result.scope, "plugin_only")
        self.assertEqual(result.plugin_id, self.alpha.plugin_id)

    def test_untrusted_plugin_cannot_grant_itself_permissions(self):
        req = PermissionRequest("files.shared", "read", "file-1")
        with self.assertRaises(PluginPermissionDenied):
            self.broker.grant_by_host(
                self.alpha, req, scope="selected", visibility="full",
                allowed_resources=("file-1",),
                authorized_actor="plugin:com.postmaster.alpha",
                user_confirmed=True,
            )
        with self.assertRaises(PluginPermissionDenied):
            self.broker.grant_by_host(
                self.alpha, req, scope="selected", visibility="full",
                allowed_resources=("file-1",),
                authorized_actor="maintainer",
                user_confirmed=False,
            )

    def test_revocation_immediately_blocks_subsequent_access(self):
        grant = self.allow()
        req = PermissionRequest("knowledge.memories", "read", "memory-1")
        self.broker.authorize(self.alpha, req)
        self.broker.revoke_by_host(grant, authorized_actor="maintainer",
                                   user_confirmed=True)
        with self.assertRaises(PluginPermissionDenied):
            self.broker.authorize(self.alpha, req)

    def test_expired_grant_denied(self):
        with self.assertRaises(InvalidPluginPermission):
            self.allow(expires_at=int(time.time()) - 1)

    def test_per_account_identity_alias_is_not_full_address_permission(self):
        alias = PermissionRequest("mail.identities", "aliases", "account-1")
        self.allow(req=alias, visibility="opaque_alias", scope="selected",
                   allowed_resources=("account-1",))
        self.assertEqual(self.broker.authorize(self.alpha, alias).visibility, "opaque_alias")
        for op in ("masked", "full"):
            with self.assertRaises(PluginPermissionDenied):
                self.broker.authorize(
                    self.alpha, PermissionRequest("mail.identities", op, "account-1")
                )

    def test_mislabelled_identity_permission_rejected(self):
        with self.assertRaises(InvalidPluginPermission):
            self.allow(req=PermissionRequest("mail.identities", "full", "account-1"),
                       visibility="masked", scope="selected",
                       allowed_resources=("account-1",))

    def test_network_allowlist_is_required_for_any_grant(self):
        req = PermissionRequest("network.http", "request", "api-linkedin-com")
        with self.assertRaises(InvalidPluginPermission):
            self.allow(req=req, scope="all_authorized", visibility="none",
                       allowed_resources=())
        self.allow(req=req, scope="selected", visibility="none",
                   allowed_resources=("api-linkedin-com",))
        self.assertEqual(self.broker.authorize(self.alpha, req).scope, "selected")
        with self.assertRaises(PluginPermissionDenied):
            self.broker.authorize(
                self.alpha, PermissionRequest("network.http", "request", "private-lan")
            )

    def test_external_network_is_separate_from_reading_files(self):
        self.allow(req=PermissionRequest("files.shared", "read", "file-1"),
                   allowed_resources=("file-1",))
        with self.assertRaises(PluginPermissionDenied):
            self.broker.authorize(
                self.alpha, PermissionRequest("network.http", "upload", "api-example-com")
            )

    def test_unknown_or_privileged_operations_cannot_be_requested(self):
        for req in (
            ("core.sqlite", "raw_write"),
            ("host.filesystem", "read"),
            ("security.grants", "write"),
            ("mail.credentials", "raw"),
            ("network.http", "socket"),
        ):
            with self.assertRaises(InvalidPluginPermission):
                PermissionRequest(*req)

    def test_selected_scope_does_not_allow_bulk_list(self):
        self.allow()
        with self.assertRaises(PluginPermissionDenied):
            self.broker.authorize(
                self.alpha, PermissionRequest("knowledge.memories", "read")
            )

    def test_all_authorized_still_requires_downstream_acl(self):
        req = PermissionRequest("knowledge.memories", "list_metadata")
        self.allow(req=req, scope="all_authorized", visibility="none",
                   allowed_resources=())
        decision = self.broker.authorize(self.alpha, req)
        self.assertEqual(decision.scope, "all_authorized")
        # Host handler is responsible for filtering each returned row.
        self.assertEqual(self.broker.invoke(self.alpha, req, lambda d: d.scope),
                         "all_authorized")

    def test_invalid_identity_and_pathlike_resource_rejected(self):
        with self.assertRaises(InvalidPluginPermission):
            identity("no_slash/../../outside")
        with self.assertRaises(InvalidPluginPermission):
            PermissionRequest("files.shared", "read", "../secrets")

    def test_audit_does_not_store_resource_content(self):
        grant = self.allow()
        with self.broker._connect() as db:
            events = list(db.execute("SELECT event, actor FROM plugin_permission_audit"))
        self.assertEqual(len(events), 1)
        self.assertEqual(tuple(events[0]), ("granted", "maintainer"))
        self.assertIsInstance(grant, int)


if __name__ == "__main__":
    unittest.main()
