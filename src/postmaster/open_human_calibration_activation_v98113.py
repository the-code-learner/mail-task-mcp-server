"""Opt-in activation of a held-out verified pixel-origin calibration (#119).

No raw network histories or recipient data are sent outside Postmaster.
A heuristic 0-100 score is never presented as a probability when a verified
controlled calibration artifact is absent, invalid or mismatched.
"""
from __future__ import annotations

import json
import math
import os
from pathlib import Path
from typing import Any, Mapping

from .open_human_calibration_v98113 import predict_calibrated_probability
from .open_human_score_v98113 import SCORE_VERSION

CONFIG_KEY = "POSTMASTER_OPEN_HUMAN_CALIBRATION_FILE"
REQUIRED_KIND = "isotonic_pav_controlled_event_origin"


def validate_calibration_artifact(value: Mapping[str, Any]) -> tuple[bool, str]:
    """Fail closed on stale / unverified / unrepresentative metadata.

    A JSON file's claims must be externally audited against consented logs;
    metadata alone cannot establish that its labels are genuine.
    """
    if value.get("calibrated") is not True:
        return False, "artifact_not_calibrated"
    if value.get("calibration_kind") != REQUIRED_KIND:
        return False, "wrong_calibration_kind"
    if value.get("score_version") != SCORE_VERSION:
        return False, "score_version_mismatch"
    if value.get("label_provenance") != "controlled_event_origin":
        return False, "unverified_label_provenance"
    if value.get("holdout_independent") is not True or value.get("provider_stratified_validation") is not True:
        return False, "missing_independent_provider_validation"
    try:
        count = int(value["training_count"])
        holdout = int(value["validation_count"])
        train_pos = int(value["training_human_count"])
        val_pos = int(value["validation_human_count"])
        brier = float(value["heldout_brier"])
        baseline = float(value["heldout_baseline_brier"])
    except (ValueError, TypeError, KeyError):
        return False, "missing_validation_metrics"
    if count < 100 or holdout < 60 or min(train_pos, count-train_pos) < 30 or min(val_pos, holdout-val_pos) < 20:
        return False, "insufficient_verified_examples"
    if not all(map(math.isfinite, (brier, baseline))) or not (0 <= brier < baseline <= 1):
        return False, "failed_heldout_calibration"
    bins = value.get("bins")
    if not isinstance(bins, list) or not bins:
        return False, "invalid_bins"
    prior = -1.0
    prev_rate = -1.0
    for bin_row in bins:
        if not isinstance(bin_row, Mapping):
            return False, "invalid_bins"
        try:
            bound, rate, size = float(bin_row["max_score"]), float(bin_row["rate"]), int(bin_row["n"])
        except (ValueError, TypeError, KeyError):
            return False, "invalid_bins"
        if not all(map(math.isfinite, (bound, rate))) or not (prior < bound <= 100 and 0 <= rate <= 1 and rate >= prev_rate and size > 0):
            return False, "invalid_bins"
        prior, prev_rate = bound, rate
    if sum(int(b["n"]) for b in bins) != count:
        return False, "bin_count_mismatch"
    return True, "accepted"


def load_calibration_artifact(configured_path: str | None = None) -> tuple[dict[str, Any] | None, str]:
    path = configured_path if configured_path is not None else os.environ.get(CONFIG_KEY, "")
    if not path:
        return None, "no_verified_calibration_configured"
    try:
        file = Path(path)
        # Keep the artifact under Postmaster's persistent private data root.
        if not file.is_absolute() or file.resolve().parent != Path("/data").resolve():
            return None, "calibration_path_outside_private_data_root"
        if file.stat().st_size > 256_000:
            return None, "calibration_artifact_too_large"
        with file.open("r", encoding="utf-8") as handle:
            value = json.load(handle)
        if not isinstance(value, dict):
            return None, "invalid_calibration_artifact"
        ok, reason = validate_calibration_artifact(value)
        return (value if ok else None), reason
    except (OSError, ValueError, UnicodeError):
        return None, "calibration_file_unavailable_or_invalid"


def activate_calibrated_probability(
    estimate: Mapping[str, Any],
    artifact: Mapping[str, Any] | None,
    reason: str,
) -> dict[str, Any]:
    """Add an actual numeric probability only with a validated artifact."""
    result = dict(estimate)
    result["calibration_activation"] = reason
    result["human_probability_percent"] = None
    result["probability_calibrated"] = False
    if artifact is None:
        return result
    ok, validation_reason = validate_calibration_artifact(artifact)
    if not ok:
        result["calibration_activation"] = validation_reason
        return result
    score = estimate.get("human_likelihood_score_percent")
    probability = predict_calibrated_probability(score, artifact)
    if probability is not None:
        result["human_probability_percent"] = probability
        result["probability_calibrated"] = True
        result["calibration_activation"] = "active"
        result["calibration_reference"] = {
            "score_version": artifact["score_version"],
            "kind": artifact["calibration_kind"],
            "validation_count": artifact["validation_count"],
            "heldout_brier": artifact["heldout_brier"],
            "heldout_baseline_brier": artifact["heldout_baseline_brier"],
        }
    return result


__all__ = [
    "validate_calibration_artifact", "load_calibration_artifact",
    "activate_calibrated_probability",
]
