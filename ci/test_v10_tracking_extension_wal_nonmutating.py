"""Nine real SQLite tracking-extension read-only WAL safety regressions.

Solely synthetic DATA in networkless nonroot CI, no real tracking
recipients, SMTP, external URLs fetched, or user credentials.
"""
from __future__ import annotations

import gc
import hashlib
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from postmaster.email_analytics import EmailAnalyticsStore
from postmaster.link_tracking import LinkTrackingStore
from postmaster.generic_tracking_v982 import GenericTrackedLinkStore
from postmaster.tracking_geoip_v984 import generic_details
from postmaster.tracking_telemetry_v971 import _latest_open_event_id,_ensure_schema
from postmaster.open_origin_evidence_v98112 import _read_context


class TrackingExtensionWalReadOnlyTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(
            prefix="v10-tracking-extensions-wal-",
        )
        self.addCleanup(self.temp.cleanup)
        old=os.environ.get("PUBLIC_EMAIL_BASE_URL")
        os.environ["PUBLIC_EMAIL_BASE_URL"]="https://synthetic.example.test"
        def restore():
            if old is None:
                os.environ.pop("PUBLIC_EMAIL_BASE_URL",None)
            else:
                os.environ["PUBLIC_EMAIL_BASE_URL"]=old
        self.addCleanup(restore)
        self.root=Path(self.temp.name)
        self.db=self.root/"analytics.db"
        self.analytics=EmailAnalyticsStore(
            db_path=str(self.db),
            key_path=str(self.root/"analytics.key"),
        )
        self.link=LinkTrackingStore(self.analytics)
        self.generic=GenericTrackedLinkStore(self.analytics)

    def sha(self):
        return hashlib.sha256(self.db.read_bytes()).hexdigest()

    def db_fds(self):
        data=self.db.stat()
        count=0
        for fd in Path("/proc/self/fd").iterdir():
            try:
                info=fd.stat()
            except FileNotFoundError:
                continue
            count+=(info.st_dev,info.st_ino)==(data.st_dev,data.st_ino)
        return count

    def link_row(self):
        campaign=self.analytics.create_campaign(
            account_id="synthetic",sender="synthetic@example.test",
            subject="synthetic",track_opens=False,amp_used=False,
        )
        delivery=self.analytics.create_delivery(
            campaign_id=campaign["id"],account_id="synthetic",
            recipient="synthetic-recipient@example.test",recipient_role="to",
        )
        return self.link._insert_link(
            delivery=delivery,original_url="https://synthetic.example.test/external",
            position=1,anchor_text="Synthetic",
        )

    def generic_row(self):
        return self.generic.create(
            owner_id="synthetic-owner",project_id="synthetic-project",
            destination_url="https://example.test/allowed",
            label="Synthetic Test",
            idempotency_key="synthetic-idempotency",
        )

    def test_schema_constructors_close_original_handles(self):
        self.assertEqual(self.db_fds(),0)

    def test_link_token_lookup_is_readonly_and_preserves_fields(self):
        record=self.link_row()
        with patch.object(
            self.analytics,"_connect",wraps=self.analytics._connect,
        ) as opened:
            found=self.link.get_by_token(record["tracking_token"])
        self.assertEqual(found["id"],record["occurrence_id"])
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assertEqual(self.db_fds(),0)

    def test_link_status_readonly_and_no_descriptor_leak(self):
        with patch.object(self.analytics,"_connect",wraps=self.analytics._connect) as opened:
            status=self.link.status()
        self.assertTrue(status["link_tracking"])
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assertEqual(self.db_fds(),0)

    def test_generic_read_and_idempotent_replay_do_not_rewrite_source(self):
        created=self.generic_row()
        self.assertTrue(created["ok"])
        self.assertEqual(self.db_fds(),0)
        before=self.sha()
        with patch.object(self.analytics,"_connect",wraps=self.analytics._connect) as opened:
            repeated=self.generic_row()
            returned=self.generic.get(
                owner_id="synthetic-owner",
                project_id="synthetic-project",
                tracked_link_id=created["id"],
            )
            listing=self.generic.list_links(
                owner_id="synthetic-owner",
                project_id="synthetic-project",
            )
        self.assertTrue(repeated["idempotent_replay"])
        self.assertEqual(returned["id"],created["id"])
        self.assertEqual(listing["count"],1)
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assertEqual(self.sha(),before)
        self.assertEqual(self.db_fds(),0)

    def test_generic_event_listing_status_and_token_are_query_only(self):
        item=self.generic_row()
        token=item["tracked_url"].rsplit("/",1)[1]
        with patch.object(self.analytics,"_connect",wraps=self.analytics._connect) as opened:
            events=self.generic.list_events(
                owner_id="synthetic-owner",project_id="synthetic-project",
            )
            status=self.generic.status()
            found=self.generic.get_by_token(token)
        self.assertEqual(events["count"],0)
        self.assertTrue(status["enabled"])
        self.assertEqual(found["id"],item["id"])
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assertEqual(self.db_fds(),0)

    def test_source_reader_concurrent_wal_writer_no_main_page_drift(self):
        row=self.link_row()
        item=self.generic_row()
        writer=sqlite3.connect(self.db,timeout=5)
        try:
            writer.execute("PRAGMA wal_autocheckpoint=0")
            writer.execute("CREATE TABLE synthetic_uncheckpointed(x TEXT)")
            writer.execute("INSERT INTO synthetic_uncheckpointed VALUES('alive')")
            writer.commit()
            self.assertTrue((self.root/"analytics.db-wal").is_file())
            baseline=self.sha()
            self.link.get_by_token(row["tracking_token"])
            self.link.status()
            self.generic.get(
                owner_id="synthetic-owner",project_id="synthetic-project",
                tracked_link_id=item["id"],
            )
            self.generic.list_links(owner_id="synthetic-owner")
            self.generic.list_events(owner_id="synthetic-owner")
            self.generic.status()
            self.assertEqual(self.sha(),baseline)
            self.assertTrue((self.root/"analytics.db-wal").is_file())
        finally:
            writer.close()
        self.assertEqual(self.db_fds(),0)

    def test_geoip_generic_details_is_readonly(self):
        with patch.object(self.analytics,"_connect",wraps=self.analytics._connect) as opened:
            result=generic_details(self.analytics,[777777])
        self.assertEqual(result,{})
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assertEqual(self.db_fds(),0)

    def test_telemetry_open_event_lookup_is_readonly(self):
        _ensure_schema(self.analytics)
        with patch.object(self.analytics,"_connect",wraps=self.analytics._connect) as opened:
            result=_latest_open_event_id(
                self.analytics,delivery_id="synthetic-no-event",
                opened_at="2026-01-01T00:00:00+00:00",
            )
        self.assertIsNone(result)
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assertEqual(self.db_fds(),0)

    def test_open_origin_forensics_is_nonmutating_even_on_legacy_schema(self):
        with patch.object(self.analytics,"_connect",wraps=self.analytics._connect) as opened:
            result=_read_context(self.analytics)
        self.assertFalse(result["read_error"])
        self.assertEqual(result["rows"],[])
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assertEqual(self.db_fds(),0)


if __name__=="__main__":
    unittest.main()
