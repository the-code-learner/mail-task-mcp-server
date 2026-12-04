"""#119: numeric scoring must remain distinct from true calibrated probabilities."""
import unittest

from postmaster.open_human_score_v98113 import (
    fit_calibration_bins, score_open_human_likelihood,
)


def score(origin, *, delta=600, peers=0, bursts=0, ua="Mozilla/5.0"):
    inf = {
        "origin_hypothesis": origin,
        "latency_seconds": delta,
        "data_quality": {"user_agent": True, "source_ip": True},
        "grouped_evidence": {
            "shared_ip_cross_recipient_count": bursts,
            "same_fingerprint_rapid_repeats": peers,
        },
    }
    return score_open_human_likelihood({"user_agent": ua}, inf)


class HumanEvidenceScoreTests(unittest.TestCase):
    def test_scanner_vs_browser_score_is_directional_not_calibrated(self):
        machine = score("security_scanner_candidate")
        browser = score("direct_client_candidate", ua="Mozilla/5.0 Chrome/120.0")
        self.assertLess(machine["human_likelihood_score_percent"],
                        browser["human_likelihood_score_percent"])
        self.assertIsNone(machine["human_probability_percent"])
        self.assertFalse(browser["probability_calibrated"])

    def test_bursts_reduce_score(self):
        baseline = score("google_image_proxy")
        burst = score("google_image_proxy", bursts=3, peers=2)
        self.assertLess(burst["human_likelihood_score_percent"],
                        baseline["human_likelihood_score_percent"])

    def test_delayed_proxy_never_declared_verified_human(self):
        x = score("google_image_proxy", delta=3600)
        self.assertEqual(x["score_type"], "uncalibrated_heuristic_ranking_index")
        self.assertIsNone(x["human_probability_percent"])

    def test_calibration_rejects_nonrepresentative_or_insufficient_labels(self):
        x = fit_calibration_bins([(50.0, True)] * 50)
        self.assertFalse(x["calibrated"])
        self.assertEqual(x["negative"], 0)

    def test_calibration_does_not_fake_validation_on_sufficient_labels(self):
        x = fit_calibration_bins([(80.0, True)] * 60 + [(10.0, False)] * 60)
        self.assertFalse(x["calibrated"])
        self.assertIn("heldout", x["reason"])


if __name__ == "__main__":
    unittest.main()
