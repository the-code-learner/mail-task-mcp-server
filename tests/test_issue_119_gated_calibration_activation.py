"""#119: no unsupported human probabilities can reach live tracking results."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from postmaster.open_human_calibration_activation_v98113 import (
    validate_calibration_artifact, activate_calibrated_probability,
    load_calibration_artifact,
)
from postmaster.open_human_score_v98113 import SCORE_VERSION
from postmaster.open_human_calibration_v98113 import fit_controlled_calibration


def controls(count, offset):
    return [
        {"score": 90 if i % 2 == 0 else 10,
         "human_fetch": i % 2 == 0,
         "control_event_id": "control-" + str(i + offset),
         "label_provenance": "controlled_event_origin"}
        for i in range(count)
    ]


def verified_artifact():
    x = fit_controlled_calibration(controls(120, 0), controls(80, 120))
    assert x["calibrated"]
    return {
        **x,
        "score_version": SCORE_VERSION,
        "label_provenance": "controlled_event_origin",
        "holdout_independent": True,
        "provider_stratified_validation": True,
    }


class GatedActivationTests(unittest.TestCase):
    def test_controlled_example_validates(self):
        good = verified_artifact()
        self.assertEqual(validate_calibration_artifact(good), (True, "accepted"))
        est = {"human_likelihood_score_percent": 90,
               "human_probability_percent": None, "probability_calibrated": False}
        result = activate_calibrated_probability(est, good, "accepted")
        self.assertTrue(result["probability_calibrated"])
        self.assertGreater(result["human_probability_percent"], 80)

    def test_version_mismatch_and_no_verified_provider_validation_rejected(self):
        bad = verified_artifact()
        bad["score_version"] = "previous-version"
        self.assertFalse(validate_calibration_artifact(bad)[0])
        bad = verified_artifact()
        bad["provider_stratified_validation"] = False
        self.assertFalse(validate_calibration_artifact(bad)[0])

    def test_wrong_and_missing_file_never_activate_probability(self):
        x, reason = load_calibration_artifact(None if False else "")
        self.assertIsNone(x)
        self.assertEqual(reason, "no_verified_calibration_configured")
        with tempfile.TemporaryDirectory() as root:
            file = Path(root) / "model.json"
            file.write_text(json.dumps(verified_artifact()), encoding="utf-8")
            # Refuse to read arbitrary private data paths.
            x, reason = load_calibration_artifact(str(file))
            self.assertIsNone(x)
            self.assertEqual(reason, "calibration_path_outside_private_data_root")
        estimate = activate_calibrated_probability(
            {"human_likelihood_score_percent": 99}, None, "no_verified_calibration_configured")
        self.assertIsNone(estimate["human_probability_percent"])
        self.assertFalse(estimate["probability_calibrated"])

    def test_invalid_fitted_bins_are_not_accepted(self):
        bad = verified_artifact()
        bad["bins"][0]["rate"] = 1.5
        self.assertFalse(validate_calibration_artifact(bad)[0])

    def test_source_data_cannot_be_claimed_verified_by_reply_correlation(self):
        bad = verified_artifact()
        bad["label_provenance"] = "reply_correlated"
        accepted, reason = validate_calibration_artifact(bad)
        self.assertFalse(accepted)
        self.assertEqual(reason, "unverified_label_provenance")


if __name__ == "__main__":
    unittest.main()
