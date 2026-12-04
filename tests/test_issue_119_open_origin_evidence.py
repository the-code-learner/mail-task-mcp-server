from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from postmaster.email_analytics import EmailAnalyticsStore
from postmaster.open_origin_evidence_v98112 import (
    MODEL_VERSION, _index_context, classify_open_origin, classify_open_rows,
)


def sample(event_id=1, **overrides):
    row = {
        "id": event_id, "delivery_id": "d1", "recipient": "example1@example.test",
        "opened_at": "2026-12-01T10:01:01+00:00",
        "sent_at": "2026-12-01T10:00:00+00:00", "event_type": "pixel",
        "user_agent": "Mozilla/5.0 GoogleImageProxy",
        "client_source": "gmail_image_proxy", "source_ip": None,
        "geo_asn": None, "client_fingerprint": "fingerprint1",
    }
    row.update(overrides)
    return row


def infer(event, peers=None, clicks=None):
    rows = [event] + list(peers or [])
    index = _index_context({
        "rows": rows, "clicks": clicks or [], "history_total": len(rows),
        "history_truncated": False, "read_error": False,
    })
    return classify_open_origin(event, index)


class OpenOriginEvidenceRegression(unittest.TestCase):
    def test_google_proxy_10s_and_60s_are_the_same_fetch_origin(self):
        early = sample(opened_at="2026-12-01T10:00:10+00:00")
        late = sample(opened_at="2026-12-01T10:05:00+00:00")
        first, later = infer(early), infer(late)
        self.assertEqual(first["model_version"], MODEL_VERSION)
        self.assertEqual(first["origin_hypothesis"], "google_image_proxy")
        self.assertEqual(later["origin_hypothesis"], "google_image_proxy")
        self.assertEqual(first["human_engagement"], "not_established")
        self.assertEqual(later["human_engagement"], "possible")
        self.assertNotEqual(later["human_engagement"], "supported")
        self.assertIn("timing.after_minute_not_decisive", later["rule_ids"])

    def test_late_scanner_cannot_be_promoted_to_human(self):
        case = sample(user_agent="Proofpoint URLScan/1.0", client_source="scanner",
                      opened_at="2026-12-01T12:00:00+00:00")
        result = infer(case)
        self.assertEqual(result["origin_hypothesis"], "security_scanner_candidate")
        self.assertEqual(result["human_engagement"], "not_established")

    def test_apple_private_relay_asn_not_conflated_with_mpp(self):
        bare = sample(user_agent="Mozilla/5.0", client_source="direct_or_unknown",
                      source_ip="2001:db8::1", geo_asn=1234,
                      geo_organization="Fastly", geo_isp="Akamai")
        self.assertEqual(infer(bare)["origin_hypothesis"], "unknown")
        explicit = sample(user_agent="AppleMailPrivacyProxy", client_source="apple_mpp")
        self.assertEqual(infer(explicit)["origin_hypothesis"], "apple_mpp_candidate")
        self.assertEqual(infer(explicit)["human_engagement"], "not_established")

    def test_explicit_microsoft_image_proxy_not_generic_microsoft_name(self):
        explicit = sample(user_agent="OutlookImageProxy/1", client_source="outlook_image_proxy")
        self.assertEqual(infer(explicit)["origin_hypothesis"], "microsoft_or_enterprise_image_proxy")
        plain = sample(user_agent="Mozilla/5.0", client_source="direct", geo_organization="Microsoft")
        self.assertNotEqual(infer(plain)["origin_hypothesis"], "microsoft_or_enterprise_image_proxy")

    def test_cross_recipient_same_ipv6_burst_is_evidence_not_identity(self):
        a = sample(user_agent="Mozilla/5.0", client_source="unknown",
                   source_ip="2001:db8::7", opened_at="2026-12-01T10:00:04+00:00")
        b = sample(2, delivery_id="d2", recipient="example2@example.test",
                   user_agent="Mozilla/5.0", client_source="unknown",
                   source_ip="2001:db8::7", opened_at="2026-12-01T10:00:05+00:00")
        result = infer(b, [a])
        self.assertEqual(result["origin_hypothesis"], "automated_prefetch_candidate")
        self.assertIn("network.shared_ip_cross_recipient_30s", result["rule_ids"])
        self.assertEqual(result["human_engagement"], "not_established")
        self.assertEqual(result["grouped_evidence"]["shared_ip_cross_recipient_count"], 1)
        self.assertNotIn("2001:db8::7", str(result))
        self.assertNotIn("example2@example.test", str(result))

    def test_same_delivery_repeated_fetch_is_not_distinct_human_reads(self):
        a = sample(user_agent="Mozilla/5.0", client_source="unknown",
                   opened_at="2026-12-01T10:00:05+00:00")
        b = sample(2, user_agent="Mozilla/5.0", client_source="unknown",
                   opened_at="2026-12-01T10:00:06+00:00")
        result = infer(b, [a])
        self.assertEqual(result["origin_hypothesis"], "automated_prefetch_candidate")
        self.assertIn("sequence.same_fingerprint_rapid_repeat", result["rule_ids"])

    def test_click_correlation_does_not_prove_a_read(self):
        e = sample(client_source="direct_or_unknown",
                   user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/123.0.0.0 Safari/537.36",
                   source_ip="192.0.2.10")
        result = infer(e, clicks=[{"delivery_id": "d1", "observed_at": "2026-12-01T10:00:30+00:00"}])
        self.assertEqual(result["origin_hypothesis"], "direct_client_candidate")
        self.assertEqual(result["human_engagement"], "possible")
        self.assertNotEqual(result["human_engagement"], "supported")
        self.assertEqual(result["grouped_evidence"]["delivery_clicks_observed"], 1)

    def test_missing_data_downgrades_explicitly(self):
        e = sample(user_agent="", client_source="", source_ip=None, geo_asn=None,
                   sent_at=None, client_fingerprint="")
        result = infer(e)
        self.assertEqual(result["origin_hypothesis"], "unknown")
        self.assertEqual(result["confidence"], "low")
        self.assertIn("missing.source_ip_enrichment", result["rule_ids"])
        self.assertIn("missing.delivery_time", result["rule_ids"])
        self.assertFalse(result["data_quality"]["verified_human_label"])
        self.assertFalse(result["data_quality"]["http_headers"])

    def test_local_history_query_preserves_existing_event_rows(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            analytics = EmailAnalyticsStore(
                db_path=str(root / "analytics.sqlite"),
                key_path=str(root / "hmac.key"),
            )
            camp = analytics.create_campaign(
                account_id="test", sender="sender@example.test", subject="Test",
                track_opens=True, amp_used=False,
            )
            delivery = analytics.create_delivery(
                campaign_id=camp["id"], account_id="test",
                recipient="synthetic@example.test", recipient_role="to",
            )
            analytics.record_open(
                delivery["tracking_token"], user_agent="GoogleImageProxy",
            )
            with analytics._connect() as conn:
                count_before = conn.execute("SELECT COUNT(*) FROM tracking_opens").fetchone()[0]
                original = dict(conn.execute("SELECT * FROM tracking_opens").fetchone())
            decorated, report = classify_open_rows([original], analytics)
            self.assertEqual(len(decorated), 1)
            self.assertTrue(report["full_history_query_time"])
            self.assertTrue(report["history_complete"])
            self.assertFalse(report["raw_events_modified"])
            self.assertEqual(decorated[0]["open_origin_inference"]["origin_hypothesis"], "google_image_proxy")
            with analytics._connect() as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM tracking_opens").fetchone()[0], count_before)
                self.assertEqual(dict(conn.execute("SELECT * FROM tracking_opens").fetchone()), original)


if __name__ == "__main__":
    unittest.main()
