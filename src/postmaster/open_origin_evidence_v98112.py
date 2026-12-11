"""Read-only, evidence-weighted email-open hypotheses (issue #119).

Do not treat an HTTP pixel fetch as a verified human read. Distinguish:
  * observed event (immutable in tracking_opens);
  * probable fetch origin (proxy/scanner/client);
  * possible human engagement (uncalibrated without controlled labels).

Reads only the local authorized tracking SQLite store. It never fetches Apple,
Google or other third-party IP feeds and never mutates events or click counts.
An Apple *Private Relay* ASN/CIDR is not an Apple Mail MPP fingerprint.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Mapping

from .open_human_score_v98113 import score_open_human_likelihood
from .open_human_calibration_activation_v98113 import load_calibration_artifact, activate_calibrated_probability

MODEL_VERSION = "open-origin-evidence-v3-causal-query-time"
MAX_CONTEXT_ROWS = 10000


def _time(value: Any) -> float | None:
    if isinstance(value, datetime):
        stamp = value
    else:
        text = str(value or "").strip().replace("Z", "+00:00")
        if not text:
            return None
        try:
            stamp = datetime.fromisoformat(text)
        except (ValueError, TypeError):
            return None
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp.timestamp()


def _clean(value: Any) -> str:
    return str(value or "").strip()


def _read_context(analytics: Any) -> dict[str, Any]:
    """Bounded full-history scan; absence of telemetry is explicitly visible.

    Rows are processed only inside authenticated query paths. Source IPs and
    recipients are used internally for correlation but never returned by this
    function's *classification output*.
    """
    try:
        with analytics._connect(read_only=True) as conn:
            count = int(conn.execute("SELECT COUNT(*) FROM tracking_opens").fetchone()[0])
            sql = """
                SELECT o.id,o.delivery_id,o.recipient,o.opened_at,o.event_type,
                       o.user_agent,o.client_fingerprint,o.client_source,
                       o.metadata_confidence,o.country_code,d.sent_at,
                       s.source_ip,s.geo_asn,s.geo_organization,s.geo_isp,
                       s.geo_source,s.geo_confidence
                FROM tracking_opens o
                LEFT JOIN tracking_deliveries d ON d.id=o.delivery_id
                LEFT JOIN tracking_sensitive_telemetry s
                  ON s.event_kind='open' AND s.event_id=o.id
                ORDER BY o.id DESC LIMIT ?
            """
            try:
                rows = [dict(r) for r in conn.execute(sql, (MAX_CONTEXT_ROWS,))]
            except Exception:
                # Earlier installations can lack enriched telemetry. Keep
                # historical observations, but do not manufacture network data.
                rows = [dict(r) for r in conn.execute("""
                    SELECT o.id,o.delivery_id,o.recipient,o.opened_at,o.event_type,
                           o.user_agent,o.client_fingerprint,o.client_source,
                           o.metadata_confidence,o.country_code,d.sent_at
                    FROM tracking_opens o
                    LEFT JOIN tracking_deliveries d ON d.id=o.delivery_id
                    ORDER BY o.id DESC LIMIT ?
                """, (MAX_CONTEXT_ROWS,))]
            try:
                clicks = [dict(r) for r in conn.execute("""
                    SELECT delivery_id, observed_at, client_fingerprint
                    FROM tracking_clicks
                    ORDER BY id DESC LIMIT ?
                """, (MAX_CONTEXT_ROWS,))]
            except Exception:
                clicks = []
    except Exception:
        return {
            "rows": [], "clicks": [], "history_total": None,
            "history_truncated": True, "read_error": True,
        }
    return {
        "rows": rows, "clicks": clicks, "history_total": count,
        "history_truncated": count > len(rows),
        "read_error": False,
    }


def _index_context(context: Mapping[str, Any] | None) -> dict[str, Any]:
    source = context or {}
    by_id: dict[int, dict[str, Any]] = {}
    by_delivery: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)
    clicks_by_delivery: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for value in source.get("rows", []):
        if not isinstance(value, Mapping):
            continue
        row = dict(value)
        try:
            key = int(row.get("id"))
        except (TypeError, ValueError):
            continue
        by_id[key] = row
        delivery = _clean(row.get("delivery_id"))
        ip = _clean(row.get("source_ip"))
        if delivery:
            by_delivery[delivery].append(row)
        if ip:
            by_ip[ip].append(row)
    for click in source.get("clicks", []):
        if isinstance(click, Mapping):
            delivery = _clean(click.get("delivery_id"))
            if delivery:
                clicks_by_delivery[delivery].append(dict(click))
    return {
        "by_id": by_id, "by_delivery": by_delivery, "by_ip": by_ip,
        "clicks_by_delivery": clicks_by_delivery, "history_total": source.get("history_total"),
        "history_truncated": bool(source.get("history_truncated", True)),
        "read_error": bool(source.get("read_error", True)),
    }


def classify_open_origin(row: Mapping[str, Any], index: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Classify one request, never asserting who the email recipient was.

    Explicit proxy/client signatures outrank timing. A delayed Google fetch
    is still a Google fetch; timing alone cannot establish a human view.
    """
    idx = index or {}
    try:
        key = int(row.get("id") or row.get("event_id") or -1)
    except (TypeError, ValueError):
        key = -1
    authoritative = dict(idx.get("by_id", {}).get(key, {}))
    current = {**dict(row), **authoritative}
    ua = _clean(current.get("user_agent")).casefold()
    source = _clean(current.get("client_source")).casefold()
    event_type = _clean(current.get("event_type")).casefold()
    ip = _clean(current.get("source_ip"))
    asn = current.get("geo_asn")
    fingerprint = _clean(current.get("client_fingerprint"))
    delivery = _clean(current.get("delivery_id"))
    recipient = _clean(current.get("recipient")).casefold()
    observed = _time(current.get("opened_at") or current.get("observed_at"))
    sent = _time(current.get("sent_at") or current.get("delivery_sent_at"))
    delta = max(0.0, observed - sent) if observed is not None and sent is not None else None

    delivery_peers = idx.get("by_delivery", {}).get(delivery, []) if delivery else []
    ip_peers = idx.get("by_ip", {}).get(ip, []) if ip else []
    near_delivery = 0
    same_fingerprint_near = 0
    shared_ip_recipients: set[str] = set()
    for peer in delivery_peers:
        if int(peer.get("id") or -1) == key or observed is None:
            continue
        stamp = _time(peer.get("opened_at"))
        if stamp is None:
            continue
        if stamp <= observed and (stamp < observed or int(peer.get("id") or -1) < key) and observed - stamp <= 60:
            near_delivery += 1
        if stamp <= observed and (stamp < observed or int(peer.get("id") or -1) < key) and observed - stamp <= 2 and fingerprint and fingerprint == _clean(peer.get("client_fingerprint")):
            same_fingerprint_near += 1
    for peer in ip_peers:
        if int(peer.get("id") or -1) == key or observed is None:
            continue
        stamp = _time(peer.get("opened_at"))
        if stamp is None:
            continue
        other_recipient = _clean(peer.get("recipient")).casefold()
        if stamp <= observed and (stamp < observed or int(peer.get("id") or -1) < key) and observed - stamp <= 30 and other_recipient and other_recipient != recipient:
            shared_ip_recipients.add(other_recipient)
    observed_clicks = sum(1 for c in idx.get("clicks_by_delivery", {}).get(delivery, []) if observed is not None and (ct := _time(c.get("observed_at"))) is not None and ct <= observed)
    reasons: list[str] = []
    is_google = "googleimageproxy" in ua or "google_image_proxy" in source or "gmail_image_proxy" in source
    is_apple_mpp = any(k in (ua + " " + source) for k in (
        "applemailprivacy", "applemailproxy", "apple_mpp", "mailprivacyprotection"
    ))
    is_scanner = any(k in (ua + " " + source) for k in (
        "proofpoint", "mimecast", "barracuda", "safelinks", "defender for office",
        "urlscan", "headlesschrome", "python-requests", "crawler", "prefetch_bot",
    ))
    is_ms_proxy = any(k in (ua + " " + source) for k in (
        "microsoft image proxy", "outlookimageproxy", "office365imageproxy",
        "microsoft_email_proxy",
    ))
    browser_ua = ("mozilla/5.0" in ua and len(ua) >= 45 and any(
        name in ua for name in ("chrome/", "firefox/", "safari/", "edg/")
    ))

    if is_google:
        origin, confidence = "google_image_proxy", "high"
        reasons.append("ua.google_proxy_signature")
    elif is_scanner:
        origin, confidence = "security_scanner_candidate", "medium"
        reasons.append("ua.scanner_signature")
    elif is_apple_mpp:
        origin, confidence = "apple_mpp_candidate", "medium"
        reasons.append("ua.explicit_apple_mail_privacy_signature")
    elif is_ms_proxy:
        origin, confidence = "microsoft_or_enterprise_image_proxy", "medium"
        reasons.append("ua.explicit_microsoft_image_proxy_signature")
    else:
        origin, confidence = "unknown", "low"

    if delta is not None:
        if delta <= 5:
            reasons.append("timing.first_five_seconds")
        elif delta <= 60:
            reasons.append("timing.within_minute")
        else:
            reasons.append("timing.after_minute_not_decisive")
    if near_delivery:
        reasons.append("sequence.same_delivery_repeated_fetches")
    if same_fingerprint_near:
        reasons.append("sequence.same_fingerprint_rapid_repeat")
    if shared_ip_recipients:
        reasons.append("network.shared_ip_cross_recipient_30s")
    if observed_clicks:
        reasons.append("correlation.link_click_recorded_not_verified_human")
    if event_type == "amp_xhr":
        reasons.append("client.amp_fetch_not_verified_human")
    if not ua:
        reasons.append("missing.user_agent")
    if not ip:
        reasons.append("missing.source_ip_enrichment")
    if not asn:
        reasons.append("missing.asn_enrichment")
    if sent is None:
        reasons.append("missing.delivery_time")
    if idx.get("history_truncated", True) or idx.get("read_error", True):
        reasons.append("quality.history_incomplete")

    strong_sequence = bool(same_fingerprint_near or shared_ip_recipients)
    if origin == "unknown":
        if strong_sequence and (delta is None or delta <= 60):
            origin = "automated_prefetch_candidate"
            confidence = "medium" if ip and fingerprint else "low"
            reasons.append("inference.rapid_grouped_fetches")
        elif browser_ua and not strong_sequence:
            origin = "direct_client_candidate"
            confidence = "low"
            reasons.append("ua.browser_like_not_verified")
    # Google or other image proxy signatures describe the fetch origin, NOT the reader.
    if origin in {"security_scanner_candidate", "automated_prefetch_candidate"}:
        engagement = "not_established"
    elif origin == "direct_client_candidate":
        engagement = "possible"
    elif origin == "google_image_proxy" and delta is not None and delta > 60 and not strong_sequence:
        engagement = "possible"
    elif origin == "apple_mpp_candidate":
        engagement = "not_established"
    else:
        engagement = "not_established"
    # Clicks can support at most possible engagement, never prove it.
    if observed_clicks and origin not in {"security_scanner_candidate", "automated_prefetch_candidate", "apple_mpp_candidate"}:
        engagement = "possible"

    return {
        "model_version": MODEL_VERSION,
        "origin_hypothesis": origin,
        "human_engagement": engagement,
        "confidence": confidence,
        "confidence_scope": "fetch-origin hypothesis, not verified human reader",
        "rule_ids": list(dict.fromkeys(reasons)),
        "latency_seconds": delta,
        "grouped_evidence": {
            "same_delivery_nearby_requests": near_delivery,
            "same_fingerprint_rapid_repeats": same_fingerprint_near,
            "shared_ip_cross_recipient_count": len(shared_ip_recipients),
            "delivery_clicks_observed": observed_clicks,
        },
        "data_quality": {
            "user_agent": bool(ua),
            "source_ip": bool(ip),
            "asn": bool(asn),
            "delivery_time": sent is not None,
            "fingerprint": bool(fingerprint),
            "history_complete": not bool(idx.get("history_truncated", True)),
            "http_headers": False,  # not persisted in historical schema
            "verified_human_label": False,  # none exists in historical rows
        },
        "feature_cutoff": "event_timestamp_inclusive",
        "causal_feature_policy": "prior opens/clicks only; replies and subsequent events excluded",
        "calibration": "uncalibrated: retrospective replies are validation evidence, not event-time features",
        "network_attribution": "observed proxy/network, never assumed recipient device",
    }



def revise_open_engagement(row: Mapping[str, Any], index: Mapping[str, Any], initial: Mapping[str, Any] | None = None, *, as_of: Any = None) -> dict[str, Any]:
    """Retrospective delivery evidence, separate from immutable event-time inference.

    A later click is weak evidence of engagement, never proof about who fetched
    the earlier pixel. Scores are not given numeric probabilities before
    labelled calibration.
    """
    base = dict(initial) if initial is not None else classify_open_origin(row, index)
    try:
        authoritative = index.get("by_id", {}).get(int(row.get("id") or row.get("event_id")), {})
    except (ValueError, TypeError):
        authoritative = {}
    current = {**dict(row), **authoritative}
    opened = _time(current.get("opened_at") or current.get("observed_at"))
    delivery = _clean(current.get("delivery_id"))
    cutoff = _time(as_of) if as_of is not None else None
    first = str(base.get("human_engagement") or "not_established")
    later = [] if opened is None else [
        c for c in index.get("clicks_by_delivery", {}).get(delivery, [])
        if (ct := _time(c.get("observed_at"))) is not None
        and opened < ct <= opened + 86400
        and (cutoff is None or ct <= cutoff)
    ]
    n = len(later)
    machine = base.get("origin_hypothesis") in {
        "security_scanner_candidate", "automated_prefetch_candidate",
        "apple_mpp_candidate",
    }
    revised = "possible" if n and not machine else first
    initial_estimate = (base.get("human_likelihood_estimate") or {}).get("estimated_human_read_percent")
    # Later click evidence can at most shift a provisional estimate by
    # six percentage points. Neither origin nor initial score is rewritten.
    # This is deliberately weak because link scanners can also click.
    shift = 6.0 if n and not machine and isinstance(initial_estimate, (int, float)) else 0.0
    revised_estimate = round(min(100.0, initial_estimate + shift), 1) if isinstance(initial_estimate, (int, float)) else None
    return {
        "status": "unavailable" if opened is None else ("revised" if revised != first else ("new_evidence" if n else "unchanged")),
        "initial_human_engagement": first,
        "current_human_engagement": revised,
        "initial_origin_hypothesis": base.get("origin_hypothesis"),
        "current_origin_hypothesis": base.get("origin_hypothesis"),
        "revision_rule_ids": ["later.delivery_click_unverified"] if n else [],
        "post_event_click_count": n,
        "initial_estimated_human_read_percent": initial_estimate,
        "revised_estimated_human_read_percent": revised_estimate,
        "revision_estimate_delta_points": shift,
        "revision_estimate_type": "provisional_weak_click_evidence_not_calibrated",
        "observation_window_seconds": 86400,
        "observation_cutoff": "query_time" if cutoff is None else str(as_of),
        "human_probability": None,
        "probability_calibrated": False,
        "calibration_note": "Later clicks are weak delivery evidence, not proof of human pixel fetch",
    }

def classify_open_rows(rows: list[dict[str, Any]], analytics: Any) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Decorate copies of rows without altering persistent observations."""
    context = _read_context(analytics)
    index = _index_context(context)
    artifact, calibration_status = load_calibration_artifact()
    result = []
    for row in rows:
        item = dict(row)
        item["open_origin_inference"] = classify_open_origin(item, index)
        item["open_origin_inference"]["human_likelihood_estimate"] = activate_calibrated_probability(
            score_open_human_likelihood(item, item["open_origin_inference"]),
            artifact, calibration_status,
        )
        item["open_engagement_revision"] = revise_open_engagement(item, index, item["open_origin_inference"])
        result.append(item)
    return result, {
        "model_version": MODEL_VERSION,
        "history_total": context.get("history_total"),
        "history_complete": not context.get("history_truncated"),
        "network_enriched_count": sum(bool(r.get("source_ip")) for r in context.get("rows", [])),
        "full_history_query_time": True,
        "future_events_excluded_from_event_features": True,
        "retrospective_revision_separate": True,
        "retrospective_probabilities_calibrated": False,
        "human_likelihood_score_is_probability": False,
        "provisional_human_read_percentages_enabled": True,
        "provisional_percentage_is_calibrated_probability": False,
        "raw_events_modified": False,
        "ground_truth_calibrated": bool(artifact),
        "calibration_activation": calibration_status,
        "score_is_calibrated_probability": bool(artifact),
        "apple_relay_cidr_is_not_apple_mpp_proof": True,
        "external_network_calls": False,
    }


__all__ = ["MODEL_VERSION", "classify_open_origin", "classify_open_rows", "revise_open_engagement"]
