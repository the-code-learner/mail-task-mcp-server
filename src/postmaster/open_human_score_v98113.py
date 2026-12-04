"""Transparent provisional evidence score for email-open classification (#119).

Scores are ranking indices, NOT probability estimates. Never train on
later reply/click outcomes as labels for *who fetched the pixel*.
"""
from __future__ import annotations

from math import exp
from typing import Any, Mapping

SCORE_VERSION = "open-human-evidence-score-v1"
# These are explicit expert priors for initial triage, NOT fitted coefficients.
# All evidence must come from the causal event-time origin model.


def score_open_human_likelihood(
    event: Mapping[str, Any], inference: Mapping[str, Any]
) -> dict[str, Any]:
    """A bounded 0-100 *heuristic score*, never a calibrated probability."""
    origin = str(inference.get("origin_hypothesis") or "unknown")
    data = inference.get("data_quality") or {}
    groups = inference.get("grouped_evidence") or {}
    delta = inference.get("latency_seconds")
    ua = str(event.get("user_agent") or "").lower()
    parts: list[dict[str, Any]] = []

    def adjust(code: str, amount: float) -> None:
        parts.append({"rule_id": code, "weight": amount})

    # Baseline is deliberately neutral. It is not a measured prevalence.
    weights = {
        "google_image_proxy": -0.15,
        "apple_mpp_candidate": -1.2,
        "microsoft_or_enterprise_image_proxy": -0.65,
        "security_scanner_candidate": -3.0,
        "automated_prefetch_candidate": -2.0,
        "direct_client_candidate": 0.8,
        "unknown": 0.0,
    }
    adjust("origin." + origin, weights.get(origin, 0.0))
    if delta is not None:
        if delta <= 5:
            adjust("timing.first_five_seconds", -0.8)
        elif delta <= 60:
            adjust("timing.first_minute", -0.25)
        elif delta >= 300:
            adjust("timing.at_least_five_minutes_weak", 0.25)
    cross = int(groups.get("shared_ip_cross_recipient_count") or 0)
    if cross:
        adjust("network.cross_recipient_burst", -1.0 if cross == 1 else -1.55)
    if int(groups.get("same_fingerprint_rapid_repeats") or 0):
        adjust("sequence.rapid_same_fingerprint", -0.8)
    if int(groups.get("same_delivery_nearby_requests") or 0):
        adjust("sequence.repeat_render_weak", -0.15)
    if origin == "unknown" and "mozilla/5.0" in ua and any(
        name in ua for name in ("chrome/", "firefox/", "safari/", "edg/")
    ):
        adjust("client.browser_signature_weak", 0.45)
    if not data.get("user_agent"):
        adjust("quality.missing_ua", -0.15)
    if not data.get("source_ip"):
        adjust("quality.missing_ip", -0.15)
    # The origin model can record pre-event clicks; never treat those as proof.
    if int(groups.get("delivery_clicks_observed") or 0):
        adjust("correlation.prior_click_weak", 0.2)

    log_odds_index = sum(x["weight"] for x in parts)
    score = round(100.0 / (1.0 + exp(-max(-8.0, min(8.0, log_odds_index)))), 1)
    return {
        "score_version": SCORE_VERSION,
        "human_likelihood_score_percent": score,
        "score_type": "uncalibrated_heuristic_ranking_index",
        "human_probability_percent": None,
        "probability_calibrated": False,
        "label": (
            "automated_fetch_more_likely" if score <= 30
            else "human_fetch_more_plausible" if score >= 70
            else "indeterminate"
        ),
        "rule_contributions": parts,
        "limitations": [
            "No verified positive/negative pixel-origin ground-truth labels",
            "A later human reply is evidence about the delivery, not proof of human origin for this pixel request",
            "The score is not a statistical percentage chance of a human reading",
        ],
    }


def fit_calibration_bins(
    labelled_cases: list[tuple[float, bool]], *,
    minimum_total: int = 100, minimum_per_class: int = 30,
) -> dict[str, Any]:
    """Evaluate availability of independent *verified* labels.

    Do not fit from replies, inferred clicks or heuristic origin labels.
    Requires event-level independently verified human/automated test cases,
    including a held-out evaluation plan; fitting is intentionally blocked
    until sufficient provenance-backed labels and holdout are supplied.
    """
    positive = sum(bool(label) for _, label in labelled_cases)
    negative = len(labelled_cases) - positive
    if len(labelled_cases) < minimum_total or min(positive, negative) < minimum_per_class:
        return {
            "calibrated": False, "reason": "insufficient_verified_event_origin_labels",
            "total": len(labelled_cases), "positive": positive,
            "negative": negative, "minimum_total": minimum_total,
            "minimum_per_class": minimum_per_class,
        }
    return {
        "calibrated": False,
        "reason": "heldout_calibration_validation_not_implemented_do_not_publish_probability",
        "total": len(labelled_cases), "positive": positive, "negative": negative,
    }


__all__ = ["SCORE_VERSION", "score_open_human_likelihood", "fit_calibration_bins"]
