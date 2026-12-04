"""Regression: #119 classification must be reproducible at event time."""
from __future__ import annotations

import unittest

from postmaster.open_origin_evidence_v98112 import _index_context, classify_open_origin


def event(event_id, at, delivery="d1", recipient="a@example.test"):
    return {
        "id": event_id, "delivery_id": delivery, "recipient": recipient,
        "opened_at": at, "sent_at": "2026-12-01T10:00:00+00:00",
        "event_type": "pixel", "user_agent": "Mozilla/5.0",
        "client_source": "unknown", "client_fingerprint": "same-fp",
        "source_ip": "2001:db8::1", "geo_asn": 123,
    }


def classify(target, opens, clicks=()):
    index = _index_context({
        "rows": opens, "clicks": clicks, "history_total": len(opens),
        "history_truncated": False, "read_error": False,
    })
    return classify_open_origin(target, index)


class EventTimeCausality(unittest.TestCase):
    def test_future_open_and_future_click_cannot_change_past_classification(self):
        first = event(1, "2026-12-01T10:00:10+00:00")
        baseline = classify(first, [first])
        future = event(2, "2026-12-01T10:00:11+00:00", "d2", "b@example.test")
        with_future = classify(first, [first, future], [
            {"delivery_id": "d1", "observed_at": "2026-12-01T10:03:00+00:00"},
        ])
        self.assertEqual(baseline, with_future)
        self.assertEqual(with_future["grouped_evidence"]["delivery_clicks_observed"], 0)

    def test_prior_burst_is_available_to_later_event_only(self):
        first = event(1, "2026-12-01T10:00:10+00:00")
        second = event(2, "2026-12-01T10:00:11+00:00", "d2", "b@example.test")
        early = classify(first, [first, second])
        later = classify(second, [first, second])
        self.assertEqual(early["grouped_evidence"]["shared_ip_cross_recipient_count"], 0)
        self.assertEqual(later["grouped_evidence"]["shared_ip_cross_recipient_count"], 1)
        self.assertEqual(later["origin_hypothesis"], "automated_prefetch_candidate")

    def test_click_at_or_before_event_is_available(self):
        first = event(1, "2026-12-01T10:00:10+00:00")
        result = classify(first, [first], [
            {"delivery_id": "d1", "observed_at": "2026-12-01T10:00:09+00:00"},
            {"delivery_id": "d1", "observed_at": "2026-12-01T10:00:11+00:00"},
        ])
        self.assertEqual(result["grouped_evidence"]["delivery_clicks_observed"], 1)


if __name__ == "__main__":
    unittest.main()
