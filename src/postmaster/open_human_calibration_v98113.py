"""Optional supervised calibration for #119 on *verified event-origin* controls.

Never infer labels from received replies, tracked clicks, Google proxy UAs, or
absence of engagement. Calibration artifacts are never trained automatically on
production recipients.
"""
from __future__ import annotations

from bisect import bisect_left
from typing import Any, Mapping


def _check(cases: list[Mapping[str, Any]], min_total: int, min_class: int) -> str | None:
    if len(cases) < min_total:
        return "insufficient_total"
    p = sum(c.get("human_fetch") is True for c in cases)
    n = sum(c.get("human_fetch") is False for c in cases)
    if min(p, n) < min_class or p + n != len(cases):
        return "insufficient_binary_class_coverage"
    for c in cases:
        if c.get("label_provenance") != "controlled_event_origin":
            return "unverified_event_origin_label"
        x = c.get("score")
        if not isinstance(x, (int, float)) or not 0 <= x <= 100:
            return "invalid_score"
    return None


def _pav(cases: list[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Pool adjacent violators, grouping tied scores before monotonic fitting."""
    sorted_cases = sorted(cases, key=lambda x: x["score"])
    blocks: list[dict[str, Any]] = []
    for c in sorted_cases:
        s = float(c["score"])
        y = 1 if c["human_fetch"] is True else 0
        if blocks and blocks[-1]["max_score"] == s:
            blocks[-1]["n"] += 1
            blocks[-1]["human"] += y
        else:
            blocks.append({"max_score": s, "n": 1, "human": y})
    fitted: list[dict[str, Any]] = []
    for b in blocks:
        fitted.append(b)
        while len(fitted) >= 2:
            a, z = fitted[-2], fitted[-1]
            if a["human"] / a["n"] <= z["human"] / z["n"]:
                break
            fitted[-2:] = [{
                "max_score": z["max_score"],
                "n": a["n"] + z["n"],
                "human": a["human"] + z["human"],
            }]
    return [
        {"max_score": b["max_score"], "n": b["n"],
         "rate": round((b["human"] + 1) / (b["n"] + 2), 6)}
        for b in fitted
    ]


def _predict(bins: list[dict[str, Any]], score: float) -> float:
    bounds = [x["max_score"] for x in bins]
    i = min(bisect_left(bounds, score), len(bins) - 1)
    return float(bins[i]["rate"])


def fit_controlled_calibration(
    training: list[Mapping[str, Any]],
    validation: list[Mapping[str, Any]],
) -> dict[str, Any]:
    """Fit score->probability via isotonic PAV, accept only with held-out controls.

    Validation must have been collected independently. The caller must enforce
    no overlap and representative independent client/scanner scenario families.
    """
    for name, cases, total, each in (
        ("training", training, 100, 30),
        ("validation", validation, 60, 20),
    ):
        error = _check(cases, total, each)
        if error:
            return {"calibrated": False, "reason": name + "." + error}
    # Distinct controlled IDs prohibit train/validation event leakage.
    train_ids = {c.get("control_event_id") for c in training}
    val_ids = {c.get("control_event_id") for c in validation}
    if None in train_ids or None in val_ids or len(train_ids) != len(training) or len(val_ids) != len(validation) or train_ids & val_ids:
        return {"calibrated": False, "reason": "missing_duplicate_or_overlapping_control_ids"}
    bins = _pav(training)
    if not bins:
        return {"calibrated": False, "reason": "no_fitted_bins"}
    model_brier = sum((_predict(bins, float(c["score"])) - float(c["human_fetch"])) ** 2 for c in validation) / len(validation)
    prior = sum(c["human_fetch"] is True for c in training) / len(training)
    baseline_brier = sum((prior - float(c["human_fetch"])) ** 2 for c in validation) / len(validation)
    if model_brier >= baseline_brier:
        return {
            "calibrated": False, "reason": "fails_heldout_brier_improvement",
            "heldout_brier": round(model_brier, 6),
            "heldout_baseline_brier": round(baseline_brier, 6),
        }
    return {
        "calibrated": True, "calibration_kind": "isotonic_pav_controlled_event_origin",
        "training_count": len(training), "validation_count": len(validation),
        "training_human_count": sum(c["human_fetch"] is True for c in training),
        "validation_human_count": sum(c["human_fetch"] is True for c in validation),
        "heldout_brier": round(model_brier, 6),
        "heldout_baseline_brier": round(baseline_brier, 6),
        "bins": bins,
        "limitations": "Controlled validation only; real-world probability transport requires representative sampling and provider-stratified tests",
    }


def predict_calibrated_probability(score: float, calibration: Mapping[str, Any]) -> float | None:
    """Only trusted, accepted calibration maps can produce numeric probabilities."""
    if calibration.get("calibrated") is not True:
        return None
    if calibration.get("calibration_kind") != "isotonic_pav_controlled_event_origin":
        return None
    bins = calibration.get("bins")
    if not isinstance(bins, list) or not bins:
        return None
    if not isinstance(score, (int, float)) or not 0 <= score <= 100:
        return None
    return round(100 * _predict(bins, float(score)), 1)


__all__ = ["fit_controlled_calibration", "predict_calibrated_probability"]
