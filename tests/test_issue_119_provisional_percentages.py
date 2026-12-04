"""#119 provisional percentages: explicit and distinct from calibrated probability."""
from __future__ import annotations

import unittest

from postmaster.open_human_score_v98113 import (
    score_open_human_likelihood, HISTORICAL_COHORT,
)
from postmaster.open_origin_evidence_v98112 import (
    _index_context, classify_open_origin, revise_open_engagement,
)
from postmaster.open_human_calibration_activation_v98113 import (
    activate_calibrated_probability,
)


def score(origin, *, ip=True, delta=600):
    return score_open_human_likelihood(
        {"user_agent": "Mozilla/5.0 GoogleImageProxy" if origin == "google_image_proxy" else "Mozilla/5.0 Chrome/120"},
        {
            "origin_hypothesis": origin,
            "latency_seconds": delta,
            "data_quality": {
                "user_agent": True, "source_ip": ip, "delivery_time": True,
            },
            "grouped_evidence": {
                "shared_ip_cross_recipient_count": 0,
                "same_fingerprint_rapid_repeats": 0,
            },
        },
    )


class ProvisionalPercentageTests(unittest.TestCase):
    def test_numeric_percentage_for_google_proxy_direct_scanner(self):
        for origin in ("google_image_proxy", "direct_client_candidate",
                       "security_scanner_candidate", "apple_mpp_candidate"):
            result = score(origin)
            value = result["estimated_human_read_percent"]
            self.assertTrue(0 <= value <= 100)
            self.assertEqual(value, result["human_likelihood_score_percent"])
            self.assertEqual(result["estimate_confidence_interval"], False)
            self.assertIsNone(result["human_probability_percent"])
            self.assertFalse(result["probability_calibrated"])
            self.assertLessEqual(result["estimated_human_read_range_percent"][0], value)
            self.assertGreaterEqual(result["estimated_human_read_range_percent"][1], value)
        self.assertEqual(score("google_image_proxy")["estimated_read_path"], "via_google_proxy")

    def test_missing_data_widens_uncertainty(self):
        complete = score("direct_client_candidate", ip=True)
        sparse = score("direct_client_candidate", ip=False)
        self.assertLessEqual(sparse["estimated_human_read_range_percent"][0],
                             complete["estimated_human_read_range_percent"][0])

    def test_historical_counts_are_observations_not_labels(self):
        self.assertEqual(HISTORICAL_COHORT["pixel_requests"], 1445)
        self.assertEqual(HISTORICAL_COHORT["verified_human_pixel_origin_labels"], 0)

    def test_revision_is_separate_and_click_shifts_at_most_six_points(self):
        e = {
            "id": 1, "delivery_id": "d", "recipient": "a@example.test",
            "opened_at": "2026-12-01T10:00:10+00:00",
            "sent_at": "2026-12-01T10:00:00+00:00",
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
            "client_source": "direct", "source_ip": "192.0.2.1",
            "geo_asn": 123,
        }
        idx = _index_context({
            "rows": [e], "history_total": 1, "history_truncated": False,
            "read_error": False,
            "clicks": [{"delivery_id": "d", "observed_at": "2026-12-01T10:02:00+00:00"}],
        })
        initial = classify_open_origin(e, idx)
        estimate = score_open_human_likelihood(e, initial)
        initial["human_likelihood_estimate"] = estimate
        before = revise_open_engagement(e, idx, initial, as_of="2026-12-01T10:01:00+00:00")
        after = revise_open_engagement(e, idx, initial, as_of="2026-12-01T10:03:00+00:00")
        self.assertEqual(before["revision_estimate_delta_points"], 0)
        self.assertEqual(after["revision_estimate_delta_points"], 6)
        self.assertEqual(after["initial_estimated_human_read_percent"], estimate["estimated_human_read_percent"])
        self.assertEqual(initial["origin_hypothesis"], after["current_origin_hypothesis"])

    def test_invalid_calibration_does_not_remove_provisional_percent(self):
        provisional = score("google_image_proxy")
        output = activate_calibrated_probability(provisional, None,
                                                 "no_verified_calibration_configured")
        self.assertEqual(output["estimated_human_read_percent"],
                         provisional["estimated_human_read_percent"])
        self.assertIsNone(output["human_probability_percent"])
        self.assertFalse(output["probability_calibrated"])


if __name__ == "__main__":
    unittest.main()
