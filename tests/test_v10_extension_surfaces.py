"""Security and compatibility tests for the metadata-only extension registry."""
import unittest

from postmaster.plugin_tool_catalog_v10 import VerifiedArtifact
from postmaster.plugin_extension_surfaces_v10 import (
    ActiveContribution, Contribution, Surface, SurfaceDenied, SurfaceError,
    SurfaceRegistry, canonical_schema_digest,
)

DIGEST = canonical_schema_digest({"type": "object", "additionalProperties": False})
SURFACES = [
    Surface("mail.received", "event", 1, "after_commit", DIGEST, "mail.events.read"),
    Surface("mail.before_send", "guard", 1, "before_commit", DIGEST, "mail.send.guard"),
    Surface("inbox.message_sidebar", "ui_slot", 1, "request", DIGEST, "ui.slots.publish"),
    Surface("crm.contact_lookup", "service", 1, "request", DIGEST, "crm.service.invoke"),
]


def ident(plugin="example.crm", installation="inst_12345678", digest="a" * 64):
    return VerifiedArtifact(plugin, installation, digest)


class SurfaceTests(unittest.TestCase):
    def registry(self, **kw):
        return SurfaceRegistry(
            SURFACES,
            can_publish=kw.get("publish", lambda identity, point: True),
            can_view=kw.get("view", lambda caller, point: caller == "tenant-a"),
        )

    def test_multi_plane_registration_order_and_snapshot(self):
        r = self.registry()
        declarations = [
            Contribution("on_receive", "mail.received", 1),
            Contribution("check_send", "mail.before_send", 1, 10),
            Contribution("sidebar", "inbox.message_sidebar", 1),
            Contribution("contacts", "crm.contact_lookup", 1),
        ]
        revision = r.install(ident(), declarations)
        self.assertEqual(revision, 1)
        for surface, export in [
            ("mail.received", "on_receive"),
            ("mail.before_send", "check_send"),
            ("inbox.message_sidebar", "sidebar"),
            ("crm.contact_lookup", "contacts"),
        ]:
            entries = r.discover("tenant-a", surface)
            self.assertEqual(entries[0].declaration.export_name, export)
            self.assertTrue(r.current(entries[0]))
        self.assertEqual(r.discover("tenant-a", "mail.received")[0].generation, revision)

    def test_no_leakage_across_tenants(self):
        r = self.registry()
        r.install(ident(), [Contribution("event", "mail.received", 1)])
        with self.assertRaises(SurfaceDenied):
            r.discover("tenant-b", "mail.received")
        with self.assertRaises(SurfaceDenied):
            r.surface("tenant-b", "mail.received")
        with self.assertRaises(SurfaceDenied):
            r.discover("tenant-a", "unknown.point")

    def test_atomic_authorization_denial_and_version_validation(self):
        r = self.registry(publish=lambda i, p: p.name != "mail.before_send")
        r.install(ident(), [Contribution("event", "mail.received", 1)])
        with self.assertRaises(SurfaceDenied):
            r.install(ident(), [
                Contribution("event", "mail.received", 1),
                Contribution("guard", "mail.before_send", 1),
            ])
        self.assertEqual(r.revision, 1)
        self.assertEqual(len(r.discover("tenant-a", "mail.received")), 1)
        with self.assertRaises(SurfaceError):
            r.install(ident(), [Contribution("bad", "mail.received", 2)])
        self.assertEqual(r.revision, 1)

    def test_exact_incarnation_revocation(self):
        r = self.registry()
        first = ident()
        latest = ident(digest="b" * 64)
        r.install(first, [Contribution("event", "mail.received", 1)])
        stale_entry = r.discover("tenant-a", "mail.received")[0]
        r.install(latest, [Contribution("event", "mail.received", 1)])
        self.assertFalse(r.current(stale_entry))
        self.assertFalse(r.retire(first))
        self.assertTrue(r.current(r.discover("tenant-a", "mail.received")[0]))
        self.assertTrue(r.retire(latest))
        self.assertFalse(r.discover("tenant-a", "mail.received"))

    def test_priority_and_isolation(self):
        r = self.registry()
        r.install(ident(), [Contribution("a", "mail.received", 1, -3)])
        r.install(ident("other.crm", "inst_87654321"), [Contribution("b", "mail.received", 1, 9)])
        self.assertEqual([x.declaration.export_name for x in r.discover("tenant-a", "mail.received")], ["b", "a"])
        with self.assertRaises(SurfaceError):
            r.install(ident("bad.crm", "inst_12345678"), [Contribution("x", "mail.received", 1)])
        with self.assertRaises(SurfaceError):
            r.install(ident("example.crm", "inst_23456789"), [Contribution("x", "mail.received", 1)])

    def test_empty_installation_rejected(self):
        r = self.registry()
        with self.assertRaises(SurfaceError):
            r.install(ident(), [])
        self.assertEqual(r.revision, 0)

    def test_fail_closed_surface_definitions(self):
        with self.assertRaises(SurfaceError):
            SurfaceRegistry([Surface("mail.guard", "guard", 1, "before_commit", DIGEST, "mail.send.guard", "skip_optional")], can_publish=lambda *a: True, can_view=lambda *a: True)
        with self.assertRaises(SurfaceError):
            SurfaceRegistry([Surface("mail.receive", "event", 1, "before_commit", DIGEST, "mail.events.read")], can_publish=lambda *a: True, can_view=lambda *a: True)
        with self.assertRaises(SurfaceError):
            self.registry().install(ident(), [Contribution("x", "mail.received", 1, True)])
        with self.assertRaises(SurfaceError):
            canonical_schema_digest({"payload": "x" * 20000})


if __name__ == "__main__":
    unittest.main()
