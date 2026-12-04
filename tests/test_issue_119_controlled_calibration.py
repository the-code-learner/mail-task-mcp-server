"""#119 calibrated probabilities require separate verified controlled labels."""
from __future__ import annotations
import unittest

from postmaster.open_human_calibration_v98113 import (
    fit_controlled_calibration, predict_calibrated_probability,
)


def cases(n, offset=0, provenance="controlled_event_origin"):
    out = []
    for i in range(n):
        human = i % 2 == 0
        out.append({
            "score": 90 if human else 10,
            "human_fetch": human,
            "label_provenance": provenance,
            "control_event_id": "control-" + str(offset + i),
        })
    return out


class ControlledCalibrationTests(unittest.TestCase):
    def test_heldout_calibration_with_independent_controls(self):
        fit = fit_controlled_calibration(cases(120), cases(80, 120))
        self.assertTrue(fit["calibrated"], fit)
        self.assertLess(fit["heldout_brier"], fit["heldout_baseline_brier"])
        self.assertLess(predict_calibrated_probability(10, fit), 20)
        self.assertGreater(predict_calibrated_probability(90, fit), 80)

    def test_production_reply_weak_label_rejected(self):
        x = fit_controlled_calibration(cases(120, provenance="reply_correlated"),
                                       cases(80, 120))
        self.assertFalse(x["calibrated"])
        self.assertEqual(x["reason"], "training.unverified_event_origin_label")

    def test_train_holdout_overlap_rejected(self):
        x = fit_controlled_calibration(cases(120), cases(80))
        self.assertFalse(x["calibrated"])
        self.assertEqual(x["reason"], "missing_duplicate_or_overlapping_control_ids")

    def test_absence_one_class_rejected(self):
        only_human = [dict(x, human_fetch=True) for x in cases(120)]
        x = fit_controlled_calibration(only_human, cases(80, 120))
        self.assertFalse(x["calibrated"])
        self.assertEqual(x["reason"], "training.insufficient_binary_class_coverage")

    def test_unaccepted_map_never_outputs_percentage(self):
        self.assertIsNone(predict_calibrated_probability(45, {"calibrated": False}))
        self.assertIsNone(predict_calibrated_probability(45, {"calibrated": True, "bins": []}))


if __name__ == "__main__":
    unittest.main()
