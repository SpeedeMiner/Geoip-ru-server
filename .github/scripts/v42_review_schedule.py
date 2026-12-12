#!/usr/bin/env python3
"""Audit and automated investigation of all 10 dated GeoIP v41/v42 registries."""
from __future__ import annotations

import argparse
import csv
import hashlib
import ipaddress
import json
import os
import re
import time
import urllib.parse
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from build_company_asn_prefix_classes_v41 import read_company_registry
from v41_global_guard import DEFAULT_GLOBAL_GUARD_PATH, load_global_guard_asns
from v41_static_overrides import read_overrides
from v41_reviewed_unreachable import (
    canonical_ip,
    digest_field,
    public_ip,
    require,
    text_field,
    url_field,
    validate_rf_observation,
    validate_scope_evidence,
)
from v42_asn_audit import BoundedHttpClient
from v42_asn_research import (
    RULES_VERSION,
    AuditBudgetExpired,
    IntervalSet,
    SourceUnavailableError,
    atomic_write,
    collect_asn_evidence,
    load_dat_coverage_sets,
    load_research_state,
    save_research_state,
)

from v42_state_sync import retention_failure_anchor
from v42_hold import load_fixed_input_evidence, recovery_claim, recovery_watermark
from v42_rf_evidence_inbox import review_inbox

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DEFAULT_SOON_DAYS = 14
AGED_EVIDENCE_DAYS = 90
DEFAULT_MAX_INVESTIGATIONS = 25
DEFAULT_MAX_EVIDENCE_AGE_DAYS = 14
MAX_FUTURE_CLOCK_SKEW_SECONDS = 300
REVIEW_RETRY_BACKOFF_DAYS = (1, 3, 7, 14)
MAX_HISTORY_ENTRIES = 20
REVIEW_RULES_VERSION = RULES_VERSION
REGIONAL_COUNTRIES = frozenset({"RU", "BY", "KZ"})
RETRYABLE_DECISIONS = frozenset({"EVIDENCE_INSUFFICIENT", "SOURCE_UNAVAILABLE"})

NON_EMPTY_MANDATORY_REGISTRIES = frozenset({
    "v41-legacy-retention.tsv",
    "v41-routing-fixtures.tsv",
    "v41-regional-admission-exclusions.tsv",
    "v41-reviewed-ipv6-admission-exclusions.tsv",
    "v42-verified-service-overlay.tsv",
})

REQUIRED_COLUMNS_BY_FILE: dict[str, tuple[str, ...]] = {
    "v41-legacy-retention.tsv": ("prefix", "previous_release", "review_on"),
    "v41-temporary-release-retention.tsv": ("prefix", "previous_release", "review_on"),
    "v41-static-overrides.tsv": ("cidr", "asn", "reason", "added_date", "review_after"),
    "v41-reviewed-corporate-byoip.tsv": ("prefix", "company", "evidence_url", "checked_on", "review_after"),
    "v41-reviewed-reachable-cdn.tsv": ("address", "provider", "provider_evidence", "ru_asn", "ru_measurement", "verified_on", "review_after"),
    "v41-reviewed-unreachable.tsv": ("cidr", "kind", "evidence", "verified_on", "review_after"),
    "v41-routing-fixtures.tsv": ("service", "address", "expected", "evidence_type", "evidence_url", "verified_date", "review_after"),
    "v41-regional-admission-exclusions.tsv": ("prefix", "delegated_country", "assignment_country", "origin_asn", "checked_on"),
    "v41-reviewed-ipv6-admission-exclusions.tsv": ("prefix", "origin_asn", "assignment_country", "basis", "checked_on", "rdap_url", "geofeed_url"),
    "v42-verified-service-overlay.tsv": ("asn", "service", "country", "reason", "reviewed_at", "source_evidence"),
}

# (filename, date_column, id_columns, advisory_only, note)
DATE_SPECS: tuple[tuple[str, str, tuple[str, ...], bool, str], ...] = (
    ("v41-legacy-retention.tsv", "review_on", ("prefix",), True, "Legacy v38/v39 retention; unused in V42_PIPELINE_MODE=v42"),
    ("v41-temporary-release-retention.tsv", "review_on", ("prefix",), False, "Temporary release retention"),
    ("v41-static-overrides.tsv", "review_after", ("cidr", "asn"), False, "Static DIRECT overrides"),
    ("v41-reviewed-corporate-byoip.tsv", "review_after", ("prefix", "company"), False, "Reviewed corporate BYOIP"),
    ("v41-reviewed-reachable-cdn.tsv", "review_after", ("address", "provider"), False, "Reviewed reachable CDN hosts"),
    ("v41-reviewed-unreachable.tsv", "review_after", ("cidr", "kind"), False, "Reviewed unreachable prefixes"),
    ("v41-routing-fixtures.tsv", "review_after", ("service", "address"), False, "Client routing fixtures"),
    ("v41-regional-admission-exclusions.tsv", "checked_on", ("prefix", "origin_asn"), True, "Regional admission exclusions (checked_on)"),
    ("v41-reviewed-ipv6-admission-exclusions.tsv", "checked_on", ("prefix", "origin_asn"), True, "Reviewed IPv6 admission exclusions (checked_on)"),
    ("v42-verified-service-overlay.tsv", "reviewed_at", ("asn", "service"), True, "Verified Service Overlay (reviewed_at)"),
)

REGISTRY_POLICIES: dict[str, dict[str, Any]] = {
    "v41-legacy-retention.tsv": {
        "kind": "legacy_retention",
        "evidence_required": ["prefix-overview", "rir-stats-country", "dat_coverage", "independent_direct_basis"],
        "confirmation_criteria": "Verify current origin, RIR country, and DAT coverage; never auto-restore historical retention",
        "renewal_condition": "Never renewed; completed historical reviews receive HISTORICAL_REVIEW_COMPLETED",
        "modification_condition": "New independent regional/corporate evidence triggers normal admission queue",
        "termination_condition": "HISTORICAL_REVIEW_COMPLETED recorded in persistent review state",
        "mandatory_checks": ["dat_coverage_check", "rir_country_check"],
        "recheck_interval_days": 365,
    },
    "v41-temporary-release-retention.tsv": {
        "kind": "temporary_retention",
        "evidence_required": ["prefix-overview", "rir-stats-country", "dat_coverage"],
        "confirmation_criteria": "Review-only; no independent v42 DIRECT admission from retention rows",
        "renewal_condition": "Never renew on failed checks or BGP/RIR metadata alone",
        "modification_condition": "Independent fresh DIRECT evidence -> normal admission or redundant-retention PR",
        "termination_condition": "48h maximum review grace; escalate unresolved cases, never auto-delete on expiry",
        "mandatory_checks": ["build", "publish-preflight", "routing_fixtures"],
        "recheck_interval_days": 30,
    },
    "v41-static-overrides.tsv": {
        "kind": "static_override",
        "evidence_required": ["ripe_whois_rdap", "rir_delegated", "bgp_announcements", "rpki", "corporate_membership", "dat_coverage", "global_guard"],
        "confirmation_criteria": "Ownership intact, not in global guard, and override still provides BGP-independent DIRECT guarantee",
        "renewal_condition": "RETAIN_AND_RENEW when non-regional RIR or BGP sensitivity makes override necessary",
        "modification_condition": "OWNERSHIP_CHANGED or prefix change triggers corrective PR",
        "termination_condition": "REDUNDANT_OVERRIDE confirmed by fixed-input comparison with/without override AND BGP-loss stability + CI",
        "mandatory_checks": ["build", "publish-preflight", "fixed_input_comparison"],
        "recheck_interval_days": 90,
    },
    "v41-reviewed-corporate-byoip.tsv": {
        "kind": "corporate_byoip",
        "evidence_required": ["prefix-whois", "prefix-overview", "corporate_registry"],
        "confirmation_criteria": "Corporate ownership and origin/route stability confirmed",
        "renewal_condition": "Confirmed BYOIP ownership by listed company",
        "modification_condition": "Origin/owner change -> PR update",
        "termination_condition": "Prefix transferred to third party -> PR removal",
        "mandatory_checks": ["build", "publish-preflight"],
        "recheck_interval_days": 90,
    },
    "v41-reviewed-reachable-cdn.tsv": {
        "kind": "reachable_cdn",
        "evidence_required": ["dns_resolution", "bgp_origin", "typed_endpoint_evidence", "release_binding"],
        "confirmation_criteria": "CDN host remains reachable from RF vantage point and correctly routed",
        "renewal_condition": "Confirmed reachable CDN routing from RF vantage point",
        "modification_condition": "Provider/IP change -> PR update",
        "termination_condition": "Retirement requires independent manual review; BGP absence is not proof",
        "mandatory_checks": ["build", "lint"],
        "recheck_interval_days": 60,
    },
    "v41-reviewed-unreachable.tsv": {
        "kind": "reviewed_unreachable",
        "evidence_required": ["prefix-overview", "typed_scope_evidence"],
        "confirmation_criteria": "Explicit IP-layer denial with exact scope and independent evidence",
        "renewal_condition": "Confirmed unreachable",
        "modification_condition": "Prefix becomes reachable -> PR review",
        "termination_condition": "Reclassified via PR",
        "mandatory_checks": ["build"],
        "recheck_interval_days": 90,
    },
    "v41-routing-fixtures.tsv": {
        "kind": "routing_fixtures",
        "evidence_required": ["dns_resolution", "dat_coverage", "routing_matrix"],
        "confirmation_criteria": "All golden routing fixture expectations hold",
        "renewal_condition": "Fixture passes routing matrix",
        "modification_condition": "Service IP change -> PR update",
        "termination_condition": "Service decommissioned -> PR removal",
        "mandatory_checks": ["build", "validate_v41_routing_matrix"],
        "recheck_interval_days": 60,
    },
    "v41-regional-admission-exclusions.tsv": {
        "kind": "regional_exclusions",
        "evidence_required": ["prefix-overview", "rir-stats-country"],
        "confirmation_criteria": "Exclusion reason remains valid",
        "renewal_condition": "Confirmed non-eligible/excluded",
        "modification_condition": "Re-admission evidence -> PR",
        "termination_condition": "Removed via PR",
        "mandatory_checks": ["build"],
        "recheck_interval_days": 90,
    },
    "v41-reviewed-ipv6-admission-exclusions.tsv": {
        "kind": "ipv6_exclusions",
        "evidence_required": ["prefix-overview", "rir-stats-country"],
        "confirmation_criteria": "IPv6 exclusion reason remains valid",
        "renewal_condition": "Confirmed excluded",
        "modification_condition": "Regional IPv6 evidence -> PR",
        "termination_condition": "Removed via PR",
        "mandatory_checks": ["build", "v41_unobserved_ipv6_guard"],
        "recheck_interval_days": 90,
    },
    "v42-verified-service-overlay.tsv": {
        "kind": "verified_service_overlay",
        "evidence_required": ["ripe_whois_rdap", "bgp_announcements", "global_guard", "dns_bgp_audit"],
        "confirmation_criteria": "Service ASN remains dedicated to verified RU service and clean of Global Guard",
        "renewal_condition": "Active service verification",
        "modification_condition": "Excluded prefixes or ownership changed -> PR",
        "termination_condition": "Service retired -> PR removal",
        "mandatory_checks": ["build", "publish-preflight"],
        "recheck_interval_days": 90,
    },
}


def _parse_iso_dt(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _is_timestamp_fresh(
    ts_raw: str | None,
    *,
    now: datetime,
    max_age_days: int = DEFAULT_MAX_EVIDENCE_AGE_DAYS,
) -> bool:
    dt = _parse_iso_dt(ts_raw)
    if dt is None:
        return False
    if dt > now + timedelta(seconds=MAX_FUTURE_CLOCK_SKEW_SECONDS):
        return False
    return (now - dt) <= timedelta(days=max_age_days)


def _compute_review_evidence_fingerprint(payload: dict[str, Any]) -> str:
    clean = {k: v for k, v in payload.items() if k not in {"history", "next_recheck_at", "attempts"}}
    encoded = json.dumps(clean, sort_keys=True, default=str, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _parse_asn(raw: str) -> int | None:
    text = (raw or "").strip().upper()
    if text.startswith("AS"):
        text = text[2:]
    if not text.isdigit():
        return None
    val = int(text)
    return val if 1 <= val <= 4294967295 else None


def load_review_state(path: Path | None) -> dict[str, Any]:
    default = {"schema": "v42-review-state-v1", "entries": {}}
    if path is None or not path.is_file():
        return default
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("entries"), dict):
            return default
        data.setdefault("schema", "v42-review-state-v1")
        return data
    except (OSError, ValueError):
        return default


def save_review_state(path: Path | None, state: dict[str, Any]) -> None:
    if path is None:
        return
    state["updated_at"] = datetime.now(timezone.utc).isoformat()
    atomic_write(path, json.dumps(state, indent=2, sort_keys=True, ensure_ascii=False) + "\n")


def _classify_review_date(target: date, as_of: date, soon_days: int, is_checked_stamp: bool) -> str:
    if is_checked_stamp:
        age = (as_of - target).days
        if age > AGED_EVIDENCE_DAYS:
            return "AGED"
        return "OK"
    if target <= as_of:
        return "OVERDUE"
    if target <= as_of + timedelta(days=soon_days):
        return "DUE_SOON"
    return "OK"


def _dat_prefix_coverage(prefix: str, dat_ru_set: IntervalSet | None) -> tuple[int, int]:
    if dat_ru_set is None:
        return 0, 0
    try:
        net = ipaddress.ip_network(prefix, strict=False)
    except ValueError:
        return 0, 0
    total = int(net.num_addresses)
    cov = dat_ru_set.overlap_ips(net.version, int(net.network_address), int(net.broadcast_address))
    return cov, total


def _record_entry_history(
    prev_state: dict[str, Any],
    inv: dict[str, Any],
    *,
    now: datetime,
) -> dict[str, Any]:
    entry = dict(inv)
    entry.setdefault("rules_version", REVIEW_RULES_VERSION)
    entry.setdefault("evidence_fingerprint", _compute_review_evidence_fingerprint(entry))
    attempts = int(prev_state.get("attempts") or 0) + 1
    entry["attempts"] = attempts

    if entry.get("decision") in RETRYABLE_DECISIONS or entry.get("status") == "REGIONAL_PROBE_REQUIRED":
        idx = min(max(attempts - 1, 0), len(REVIEW_RETRY_BACKOFF_DAYS) - 1)
        entry["next_recheck_at"] = (now + timedelta(days=REVIEW_RETRY_BACKOFF_DAYS[idx])).isoformat()
    else:
        entry["next_recheck_at"] = ""

    history = list(prev_state.get("history") or [])
    history.append({
        "checked_at": entry.get("checked_at") or now.isoformat(),
        "decision": entry.get("decision") or "",
        "status": entry.get("status") or "",
        "evidence_fingerprint": entry["evidence_fingerprint"],
        "note": entry.get("note") or "",
    })
    entry["history"] = history[-MAX_HISTORY_ENTRIES:]
    return entry


def route_legacy_new_evidence(
    prefix: str,
    new_evidence: dict[str, Any],
    research_state: dict[str, Any] | None,
    *,
    now: datetime | None = None,
) -> bool:
    """Route new independent evidence for a legacy prefix to normal ASN research queue."""
    if research_state is None:
        return False
    asn = _parse_asn(str(new_evidence.get("asn") or ""))
    if asn is None:
        return False
    current = (now or datetime.now(timezone.utc)).isoformat()
    cands = research_state.setdefault("candidates", {})
    key = str(asn)
    if key in cands:
        cand = cands[key]
        reasons = list(cand.get("discovery_reasons") or [])
        reason_tag = f"legacy_retention_new_evidence:{prefix}"
        if reason_tag not in reasons:
            reasons.append(reason_tag)
        cand["discovery_reasons"] = reasons
        if cand.get("lifecycle_status") not in {"ADMITTED", "PUBLISHED", "REJECTED_POLICY"}:
            cand["next_recheck_at"] = current
        return True
    cands[key] = {
        "asn": asn,
        "lifecycle_status": "NEW",
        "first_seen_at": current,
        "next_recheck_at": current,
        "discovery_reasons": [f"legacy_retention_new_evidence:{prefix}"],
        "source_evidence": str(new_evidence.get("source_evidence") or ""),
    }
    return True


def investigate_legacy_retention_entry(
    *,
    prefix: str,
    client: BoundedHttpClient | None,
    dat_ru_set: IntervalSet | None,
    now: datetime,
) -> dict[str, Any]:
    """Investigate a legacy v38/v39 retention prefix without auto-restoring it."""
    cov_ips, total_ips = _dat_prefix_coverage(prefix, dat_ru_set)
    if client is None:
        return {
            "decision": "EVIDENCE_INSUFFICIENT",
            "status": "SOURCE_UNAVAILABLE",
            "prefix": prefix,
            "dat_covered_ips": cov_ips,
            "total_ips": total_ips,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": "No HTTP client configured; keeping historical TSV untouched",
        }

    try:
        q = urllib.parse.urlencode({"resource": prefix})
        po = client.get_json(f"https://stat.ripe.net/data/prefix-overview/data.json?{q}").get("data") or {}
        rir = client.get_json(f"https://stat.ripe.net/data/rir-stats-country/data.json?{q}").get("data") or {}
    except AuditBudgetExpired:
        raise
    except SourceUnavailableError as exc:
        return {
            "decision": "EVIDENCE_INSUFFICIENT",
            "status": "SOURCE_UNAVAILABLE",
            "prefix": prefix,
            "dat_covered_ips": cov_ips,
            "total_ips": total_ips,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": f"Source unavailable ({exc}); keeping historical state",
        }

    origins = sorted({int(a["asn"]) for a in (po.get("asns") or []) if "asn" in a})
    locs = sorted({str(x.get("location") or "").upper() for x in (rir.get("located_resources") or []) if x.get("location")})
    announced = bool(po.get("announced", bool(origins)))
    has_regional_basis = any(c in REGIONAL_COUNTRIES for c in locs)

    return {
        "decision": "HISTORICAL_REVIEW_COMPLETED",
        "status": "HISTORICAL_REVIEW_COMPLETED",
        "prefix": prefix,
        "origins": origins,
        "rir_countries": locs,
        "announced": announced,
        "dat_covered_ips": cov_ips,
        "total_ips": total_ips,
        "independent_direct_basis": has_regional_basis,
        "checked_at": now.isoformat(),
        "rules_version": REVIEW_RULES_VERSION,
        "note": "Legacy retention unused in v42; historical TSV preserved untouched",
    }


def retention_review_window(review_on: date, *, now: datetime) -> dict[str, Any]:
    """Absolute UTC deadline, not a rolling timer or authorization to admit DIRECT.

    The date-only registry cannot prove a first failure or prior approved
    coverage. Use its immutable due date as the conservative grace anchor.
    """
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("retention review requires a timezone-aware clock")
    start = datetime.combine(review_on, datetime.min.time(), tzinfo=timezone.utc)
    deadline = start + timedelta(hours=48)
    state = "ACTIVE" if now < start else "DUE" if now < deadline else "EXPIRED"
    return {
        "retention_state": state,
        "hold_started_at": start.isoformat(),
        "hold_deadline": deadline.isoformat(),
        "hold_window_open": state == "DUE",
        "hold_authorized": False,
    }


def _hold_utc_instant(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)", raw
    ):
        return None
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except (ValueError, OverflowError):
        return None


def retention_failure_diagnostics(previous: dict[str, Any], *, now: datetime,
                                  confirmed_failure: bool = False,
                                  recovery: dict[str, Any] | None = None,
                                  scope: str | None = None) -> dict[str, Any]:
    """Report the failure clock separately from date-only review grace.

    This is not authorization to retain any route. The production evaluator
    independently verifies policy, exact scope, previous DAT and mandatory
    evidence. Preserve an anomalous anchor rather than silently restarting it.
    """
    if now.tzinfo is None or now.utcoffset() != timedelta(0):
        raise ValueError("HOLD failure clock requires explicit UTC")
    result: dict[str, Any] = {
        "effective_as_of": now.isoformat(),
        "hold_failure_state": "NO_FAILURE",
        "hold_age_hours": None,
        "hold_remaining_hours": None,
    }
    observed, anchor = retention_failure_anchor(previous)
    if scope is not None and "prefix" in previous and previous["prefix"] != scope:
        result.update(first_failed_at=None, hold_failure_state="INVALID_HOLD_STATE")
        return result
    if "checked_at" in previous:
        checked = _hold_utc_instant(previous["checked_at"])
        if checked is None or checked > now:
            result.update(first_failed_at=previous.get("first_failed_at"),
                          hold_failure_state="CLOCK_SKEW_FUTURE_TIMESTAMP" if checked is not None
                          else "INVALID_HOLD_STATE")
            if "hold_recovery" in previous:
                result["hold_recovery"] = previous["hold_recovery"]
            return result
    if "hold_recovery" in previous:
        result["hold_recovery"] = previous["hold_recovery"]
        try:
            if recovery_watermark(previous) > now or datetime.fromisoformat(
                previous["hold_recovery"]["confirmed_at"]
            ) > now:
                raise ValueError("future recovery")
        except (ValueError, TypeError, AttributeError, KeyError):
            result.update(first_failed_at=previous.get("first_failed_at"),
                          hold_failure_state="INVALID_HOLD_STATE")
            return result
    if recovery is not None and not confirmed_failure:
        # Revalidate at the transition boundary; a stale or unrelated claim
        # cannot remove the anchor. Never reset malformed/unknown history.
        candidate = {"prefix": scope, "checked_at": now.isoformat(), "hold_recovery": recovery}
        try:
            recovered = recovery_watermark(candidate)
            if (recovery["confirmed_at"] == now.isoformat()
                    and (not observed or (anchor is not None and recovered > datetime.fromisoformat(anchor)))
                    and ("hold_recovery" not in previous or recovered > recovery_watermark(previous))):
                result["hold_recovery"] = recovery
                return result
        except (ValueError, TypeError, AttributeError, KeyError):
            pass
    if not observed and "hold_recovery" not in previous and (
        previous.get("retention_state") == "HOLD"
        or previous.get("hold_failure_state") not in (None, "NO_FAILURE")
    ):
        observed = True
    if not observed and not confirmed_failure:
        return result
    raw = previous.get("first_failed_at") if observed else now.isoformat()
    result["first_failed_at"] = raw
    first = _hold_utc_instant(raw)
    if first is not None and first > now:
        result["hold_failure_state"] = "CLOCK_SKEW_FUTURE_TIMESTAMP"
        return result
    if first is None or (observed and anchor is None):
        result["hold_failure_state"] = "INVALID_HOLD_STATE"
        return result
    age = now - first
    result.update(
        hold_failure_state="FAILURE_WINDOW_OPEN" if age <= timedelta(hours=48) else "FAILURE_WINDOW_EXPIRED",
        hold_age_hours=age.total_seconds() / 3600,
        hold_remaining_hours=max(0.0, (timedelta(hours=48) - age).total_seconds() / 3600),
    )
    return result


def investigate_temporary_retention_entry(
    *,
    prefix: str,
    client: BoundedHttpClient | None,
    dat_ru_set: IntervalSet | None,
    global_guard_asns: frozenset[int],
    fixed_input_without_retention_covered: bool | None = None,
    now: datetime,
) -> dict[str, Any]:
    """Investigate temporary release retention entry."""
    cov_ips, total_ips = _dat_prefix_coverage(prefix, dat_ru_set)
    if client is None:
        return {
            "decision": "EVIDENCE_INSUFFICIENT",
            "status": "SOURCE_UNAVAILABLE",
            "prefix": prefix,
            "dat_covered_ips": cov_ips,
            "total_ips": total_ips,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": "No HTTP client configured; escalate review, no DIRECT authorization",
        }
    try:
        q = urllib.parse.urlencode({"resource": prefix})
        po = client.get_json(f"https://stat.ripe.net/data/prefix-overview/data.json?{q}").get("data") or {}
        rir = client.get_json(f"https://stat.ripe.net/data/rir-stats-country/data.json?{q}").get("data") or {}
    except AuditBudgetExpired:
        raise
    except SourceUnavailableError as exc:
        return {
            "decision": "EVIDENCE_INSUFFICIENT",
            "status": "SOURCE_UNAVAILABLE",
            "prefix": prefix,
            "dat_covered_ips": cov_ips,
            "total_ips": total_ips,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": f"Upstream unavailable ({exc}); escalate review, no DIRECT authorization",
        }

    origins = sorted({int(a["asn"]) for a in (po.get("asns") or []) if "asn" in a})
    locs = sorted({str(x.get("location") or "").upper() for x in (rir.get("located_resources") or []) if x.get("location")})
    announced = bool(po.get("announced", bool(origins)))
    guard_hit = [a for a in origins if a in global_guard_asns]
    if guard_hit:
        return {
            "decision": "REMOVE_STALE",
            "status": "GLOBAL_GUARD_CONFLICT",
            "prefix": prefix,
            "origins": origins,
            "rir_countries": locs,
            "dat_covered_ips": cov_ips,
            "total_ips": total_ips,
            "requires_fixed_input_comparison": True,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": f"Temporary retention originated by Global Guard ASN {guard_hit}",
        }
    if fixed_input_without_retention_covered is True:
        return {
            "decision": "REDUNDANT_RETENTION",
            "status": "REDUNDANT",
            "prefix": prefix,
            "origins": origins,
            "rir_countries": locs,
            "dat_covered_ips": cov_ips,
            "total_ips": total_ips,
            "requires_fixed_input_comparison": True,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": "Fixed-input comparison confirms coverage without temporary retention",
        }
    if not announced and not any(c in REGIONAL_COUNTRIES for c in locs):
        return {
            "decision": "REMOVE_STALE",
            "status": "UNANNOUNCED_NON_REGIONAL",
            "prefix": prefix,
            "origins": origins,
            "rir_countries": locs,
            "dat_covered_ips": cov_ips,
            "total_ips": total_ips,
            "requires_fixed_input_comparison": True,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": "Prefix unannounced and non-regional; candidate for safe removal",
        }
    return {
        "decision": "EVIDENCE_INSUFFICIENT",
        "status": "INDEPENDENT_DIRECT_REQUIRED",
        "prefix": prefix,
        "origins": origins,
        "rir_countries": locs,
        "announced": announced,
        "dat_covered_ips": cov_ips,
        "total_ips": total_ips,
        "checked_at": now.isoformat(),
        "rules_version": REVIEW_RULES_VERSION,
        "note": "Metadata alone cannot renew retention; require independent DIRECT evidence and normal gates",
    }


def investigate_static_override_entry(
    *,
    cidr: str,
    asn_str: str,
    client: BoundedHttpClient | None,
    dat_ru_set: IntervalSet | None,
    company_registry: dict[int, dict[str, str]],
    global_guard_asns: frozenset[int],
    fixed_input_without_override_covered: bool | None = None,
    bgp_loss_resilient: bool | None = None,
    now: datetime,
) -> dict[str, Any]:
    """Investigate a static override entry (e.g., Yandex Turkey AS212066)."""
    asn = int(asn_str.upper().lstrip("AS"))
    cov_ips, total_ips = _dat_prefix_coverage(cidr, dat_ru_set)
    in_company = asn in company_registry
    in_guard = asn in global_guard_asns

    if in_guard:
        return {
            "decision": "OWNERSHIP_CHANGED",
            "status": "GLOBAL_GUARD_CONFLICT",
            "cidr": cidr,
            "asn": asn,
            "dat_covered_ips": cov_ips,
            "total_ips": total_ips,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": f"AS{asn} is in Global Guard; requires immediate corrective review",
        }

    if client is None:
        return {
            "decision": "EVIDENCE_INSUFFICIENT",
            "status": "SOURCE_UNAVAILABLE",
            "cidr": cidr,
            "asn": asn,
            "dat_covered_ips": cov_ips,
            "total_ips": total_ips,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": "No HTTP client configured; preserving existing override",
        }

    try:
        ev = collect_asn_evidence(asn, client=client)
        q = urllib.parse.urlencode({"resource": cidr})
        po = client.get_json(f"https://stat.ripe.net/data/prefix-overview/data.json?{q}").get("data") or {}
        rpki_status = "unknown"
        try:
            rpki_q = urllib.parse.urlencode({"resource": f"AS{asn}", "prefix": cidr})
            rpki_data = client.get_json(f"https://stat.ripe.net/data/rpki-validation/data.json?{rpki_q}").get("data") or {}
            if rpki_data.get("status"):
                rpki_status = str(rpki_data["status"]).lower()
        except SourceUnavailableError:
            rpki_status = "unknown"
    except AuditBudgetExpired:
        raise
    except SourceUnavailableError as exc:
        return {
            "decision": "EVIDENCE_INSUFFICIENT",
            "status": "SOURCE_UNAVAILABLE",
            "cidr": cidr,
            "asn": asn,
            "dat_covered_ips": cov_ips,
            "total_ips": total_ips,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": f"Upstream source unavailable ({exc}); preserving existing override",
        }

    origins = sorted({int(a["asn"]) for a in (po.get("asns") or []) if "asn" in a})
    reg_country = ev.get("registration_country") or "UNKNOWN"
    holder = (ev.get("holder") or "").strip()
    org_name = (ev.get("org_name") or "").strip()
    independent_direct_basis = in_company or (reg_country in REGIONAL_COUNTRIES)
    steps = {
        "owner": org_name or holder or f"AS{asn}",
        "origin_asns": origins,
        "rir_country": reg_country,
        "rpki_status": rpki_status,
        "dat_covered_ips": cov_ips,
        "total_ips": total_ips,
        "independent_direct_basis": independent_direct_basis,
        "in_company_registry": in_company,
        "fixed_input_without_override_covered": fixed_input_without_override_covered,
        "bgp_loss_resilient": bgp_loss_resilient,
    }

    if origins and asn not in origins:
        return {
            "decision": "OWNERSHIP_CHANGED",
            "status": "ORIGIN_MISMATCH",
            "cidr": cidr,
            "asn": asn,
            "observed_origins": origins,
            "holder": holder,
            "registration_country": reg_country,
            "rpki_status": rpki_status,
            "dat_covered_ips": cov_ips,
            "total_ips": total_ips,
            "steps": steps,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": f"Prefix {cidr} originated by {origins} instead of AS{asn}",
        }

    # Foreign/non-regional RIR registration (e.g. AE for AS212066) means BGP-independent
    # static override remains protective even when AS212066 is in company_registry.
    if reg_country not in REGIONAL_COUNTRIES:
        return {
            "decision": "RETAIN_AND_RENEW",
            "status": "CONFIRMED",
            "cidr": cidr,
            "asn": asn,
            "in_company_registry": in_company,
            "holder": holder,
            "registration_country": reg_country,
            "observed_origins": origins,
            "rpki_status": rpki_status,
            "independent_direct_basis": independent_direct_basis,
            "dat_covered_ips": cov_ips,
            "total_ips": total_ips,
            "steps": steps,
            "checked_at": now.isoformat(),
            "recommended_next_review": (now.date() + timedelta(days=90)).isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": (
                f"AS{asn} has registration_country={reg_country}; static override remains necessary "
                "for BGP-independent DIRECT protection"
            ),
        }

    # Zero current DAT delta is NOT sufficient: require BOTH fixed-input coverage AND BGP-loss resilience.
    if in_company and fixed_input_without_override_covered is True and bgp_loss_resilient is True:
        return {
            "decision": "REDUNDANT_OVERRIDE",
            "status": "REDUNDANT",
            "cidr": cidr,
            "asn": asn,
            "in_company_registry": in_company,
            "holder": holder,
            "registration_country": reg_country,
            "rpki_status": rpki_status,
            "dat_covered_ips": cov_ips,
            "total_ips": total_ips,
            "requires_fixed_input_comparison": True,
            "bgp_loss_resilient": True,
            "steps": steps,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": "Fixed-input comparison and BGP-loss resilience confirm full coverage without override",
        }

    return {
        "decision": "RETAIN_AND_RENEW",
        "status": "CONFIRMED",
        "cidr": cidr,
        "asn": asn,
        "in_company_registry": in_company,
        "holder": holder,
        "registration_country": reg_country,
        "observed_origins": origins,
        "rpki_status": rpki_status,
        "independent_direct_basis": independent_direct_basis,
        "dat_covered_ips": cov_ips,
        "total_ips": total_ips,
        "steps": steps,
        "checked_at": now.isoformat(),
        "recommended_next_review": (now.date() + timedelta(days=90)).isoformat(),
        "rules_version": REVIEW_RULES_VERSION,
        "note": "Retaining override pending full fixed-input redundancy and BGP-loss resilience proof",
    }


def investigate_corporate_byoip_entry(
    *,
    prefix: str,
    company: str,
    client: BoundedHttpClient | None,
    dat_ru_set: IntervalSet | None,
    company_registry: dict[int, dict[str, str]],
    global_guard_asns: frozenset[int],
    now: datetime,
) -> dict[str, Any]:
    """Investigate corporate BYOIP prefix ownership and origin stability."""
    cov_ips, total_ips = _dat_prefix_coverage(prefix, dat_ru_set)
    if client is None:
        return {
            "decision": "EVIDENCE_INSUFFICIENT",
            "status": "SOURCE_UNAVAILABLE",
            "prefix": prefix,
            "company": company,
            "dat_covered_ips": cov_ips,
            "total_ips": total_ips,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": "No HTTP client configured; preserving BYOIP entry",
        }
    try:
        q = urllib.parse.urlencode({"resource": prefix})
        po = client.get_json(f"https://stat.ripe.net/data/prefix-overview/data.json?{q}").get("data") or {}
        pw = client.get_json(f"https://stat.ripe.net/data/whois/data.json?{q}").get("data") or {}
    except AuditBudgetExpired:
        raise
    except SourceUnavailableError as exc:
        return {
            "decision": "EVIDENCE_INSUFFICIENT",
            "status": "SOURCE_UNAVAILABLE",
            "prefix": prefix,
            "company": company,
            "dat_covered_ips": cov_ips,
            "total_ips": total_ips,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": f"Upstream unavailable ({exc}); preserving BYOIP entry",
        }

    origins = sorted({int(a["asn"]) for a in (po.get("asns") or []) if "asn" in a})
    guard_hit = [a for a in origins if a in global_guard_asns]
    if guard_hit:
        return {
            "decision": "REMOVE_STALE",
            "status": "GLOBAL_GUARD_CONFLICT",
            "prefix": prefix,
            "company": company,
            "origins": origins,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": f"BYOIP prefix originated by Global Guard ASN {guard_hit}",
        }

    whois_blob = " ".join(
        str(attr.get("value") or "")
        for rec in (pw.get("records") or [])
        for attr in rec
    ).lower()
    comp_low = company.strip().lower()
    company_groups = {
        (company_registry[a].get("group") or "").strip().lower()
        for a in origins
        if a in company_registry
    }
    owner_match = bool(comp_low and (comp_low in whois_blob or any(comp_low in g or g in comp_low for g in company_groups if g)))
    if not owner_match and origins and whois_blob:
        return {
            "decision": "OWNERSHIP_CHANGED",
            "status": "OWNERSHIP_CHANGED",
            "prefix": prefix,
            "company": company,
            "origins": origins,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": f"BYOIP prefix {prefix} no longer matches corporate owner {company}",
        }
    return {
        "decision": "RETAIN_AND_RENEW",
        "status": "CONFIRMED",
        "prefix": prefix,
        "company": company,
        "origins": origins,
        "dat_covered_ips": cov_ips,
        "total_ips": total_ips,
        "checked_at": now.isoformat(),
        "recommended_next_review": (now.date() + timedelta(days=90)).isoformat(),
        "rules_version": REVIEW_RULES_VERSION,
        "note": "Corporate BYOIP ownership and origin confirmed",
    }


def _review_bgp_state(resource, client):
    """Classify explicit RIPEstat observations, not absence or source failure."""
    if client is None:
        return "BGP_UNKNOWN", []
    try:
        q = urllib.parse.urlencode({"resource": resource})
        payload = client.get_json(f"https://stat.ripe.net/data/prefix-overview/data.json?{q}")
    except AuditBudgetExpired:
        raise
    except SourceUnavailableError:
        return "BGP_UNKNOWN", []
    if not isinstance(payload, dict) or payload.get("status", "ok") != "ok":
        return "BGP_UNKNOWN", []
    po = payload.get("data")
    if not isinstance(po, dict) or not isinstance(po.get("asns"), list):
        return "BGP_UNKNOWN", []
    if any(not isinstance(item, dict) or type(item.get("asn")) is not int
           or not 1 <= item["asn"] <= 4294967295 for item in po["asns"]):
        return "BGP_UNKNOWN", []
    origins = sorted({item["asn"] for item in po["asns"]})
    if po.get("announced") is True and origins:
        return "ANNOUNCED", origins
    if po.get("announced") is False and not origins:
        # Explicit unrouted observation from this source, NOT censorship or
        # evidence that every collector has observed a withdrawal.
        return "WITHDRAWN", []
    return "BGP_UNKNOWN", origins


def _regional_recheck(base, note, *, status="REGIONAL_PROBE_REQUIRED"):
    return {
        **base,
        "decision": "EVIDENCE_INSUFFICIENT",
        "status": status,
        "requires_regional_probe": True,
        "recommended_action": "SCHEDULE_REGIONAL_RECHECK",
        "note": note,
    }


def _validate_cdn_probe(address, provider, probe, snapshot, now):
    target = canonical_ip(address)
    require(public_ip(target), "CDN target must be public")
    validate_rf_observation(probe, target, now)
    require(text_field(provider) and text_field(probe.get("provider"))
            and probe["provider"].casefold() == provider.casefold(), "missing or changed provider")
    require(probe.get("schema") == "v42-cdn-review-v1" and probe.get("outcome") == "SERVICE_REACHABLE",
            "missing or contradictory CDN evidence type")
    require(url_field(probe.get("provider_evidence")) and probe["provider_evidence"] != probe["evidence_url"]
            and text_field(probe.get("provider_issuer"))
            and probe["provider_issuer"].casefold() != probe["issuer"].casefold()
            and digest_field(probe.get("provider_sha256")) and probe["provider_sha256"] != probe["sha256"]
            and canonical_ip(probe.get("provider_ip")) == target, "independent endpoint-bound provider evidence required")
    require(isinstance(snapshot, dict) and digest_field(snapshot.get("release_sha"), 40)
            and digest_field(snapshot.get("manifest_sha256"))
            and probe.get("release_sha") == snapshot["release_sha"]
            and probe.get("manifest_sha256") == snapshot["manifest_sha256"],
            "missing or stale trusted release binding")
    domain = probe.get("domain")
    require(text_field(domain) and len(domain) <= 253 and "." in domain
            and all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
                    for label in domain.split(".")), "invalid service domain")
    answers = probe.get("dns_answers")
    require(isinstance(answers, list) and bool(answers), "missing DNS answers")
    require(target in {canonical_ip(answer) for answer in answers}
            and probe.get("dns_matches_target") is True, "DNS is not bound to the exact endpoint")
    require("retired_confirmed" not in probe or type(probe["retired_confirmed"]) is bool,
            "invalid retirement flag")
    status = probe.get("http_status")
    require(probe["reachable"] is True and probe.get("retired_confirmed", False) is False
            and probe.get("tcp") == "TCP_OK" and probe.get("tls") == "TLS_OK"
            and probe.get("http") == "HTTP_OK" and type(status) is int and 200 <= status < 300,
            "no confirmed service reachability")


def investigate_reachable_cdn_entry(
    *,
    address: str,
    provider: str,
    client: BoundedHttpClient | None,
    regional_probe: dict[str, Any] | None = None,
    snapshot: dict[str, Any] | None = None,
    now: datetime,
) -> dict[str, Any]:
    """Renew only qualified exact RF service evidence; never infer retirement."""
    bgp_state, origins = _review_bgp_state(address, client)
    base = {
        "address": address,
        "provider": provider,
        "origins": origins,
        "bgp_state": bgp_state,
        "checked_at": now.isoformat(),
        "rules_version": REVIEW_RULES_VERSION,
    }
    if bgp_state != "ANNOUNCED":
        return _regional_recheck(base, "BGP observation is not confirmed announced; recheck, not retirement",
                                 status=bgp_state)
    try:
        _validate_cdn_probe(address, provider, regional_probe, snapshot, now)
    except (ValueError, TypeError, OverflowError) as exc:
        return _regional_recheck(base, f"CDN evidence insufficient: {exc}")
    return {
        **base,
        "decision": "RETAIN_AND_RENEW",
        "status": "CONFIRMED",
        "recommended_next_review": (now.date() + timedelta(days=60)).isoformat(),
        "typed_cdn_evidence": regional_probe,
        "note": "Exact RF endpoint and provider evidence confirmed against trusted release",
    }


def investigate_reviewed_unreachable_entry(
    *,
    cidr: str,
    kind: str,
    client: BoundedHttpClient | None,
    regional_probe: dict[str, Any] | None = None,
    now: datetime,
) -> dict[str, Any]:
    """BGP withdrawal is independent of IP-layer denial; incomplete proof never renews."""
    bgp_state, origins = _review_bgp_state(cidr, client)
    base = {
        "cidr": cidr,
        "kind": kind,
        "origins": origins,
        "bgp_state": bgp_state,
        "checked_at": now.isoformat(),
        "rules_version": REVIEW_RULES_VERSION,
    }
    if bgp_state != "ANNOUNCED":
        return _regional_recheck(base, "BGP observation is not confirmed announced; no IP-layer conclusion",
                                 status=bgp_state)
    try:
        validate_scope_evidence(cidr, kind, regional_probe, now=now)
    except (ValueError, TypeError, OverflowError) as exc:
        return _regional_recheck(base, f"IP-layer evidence insufficient: {exc}")
    return {
        **base,
        "decision": "RETAIN_AND_RENEW",
        "status": "IP_BLOCK_CONFIRMED",
        "recommended_next_review": (now.date() + timedelta(days=90)).isoformat(),
        "typed_scope_evidence": {**regional_probe, "reviewed_at": now.astimezone(timezone.utc).isoformat()},
        "note": "Exact scope and independent IP-layer evidence confirmed",
    }


def investigate_routing_fixture_entry(
    *,
    service: str,
    address: str,
    expected: str,
    client: BoundedHttpClient | None,
    dat_ru_set: IntervalSet | None,
    global_guard_asns: frozenset[int],
    now: datetime,
) -> dict[str, Any]:
    """Investigate golden routing fixture expectation against current DAT and BGP."""
    if dat_ru_set is None:
        return {
            "decision": "EVIDENCE_INSUFFICIENT",
            "status": "DAT_UNAVAILABLE",
            "service": service,
            "address": address,
            "expected": expected,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": "DAT coverage unavailable; cannot verify routing fixture",
        }
    try:
        net = ipaddress.ip_network(address, strict=False)
    except ValueError:
        return {
            "decision": "EVIDENCE_INSUFFICIENT",
            "status": "NON_IP_FIXTURE",
            "service": service,
            "address": address,
            "expected": expected,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": "Fixture address is not an IP/CIDR",
        }

    cov = dat_ru_set.overlap_ips(net.version, int(net.network_address), int(net.broadcast_address))
    is_covered = cov == int(net.num_addresses)
    origins: list[int] = []
    if client is not None:
        try:
            q = urllib.parse.urlencode({"resource": str(net)})
            po = client.get_json(f"https://stat.ripe.net/data/prefix-overview/data.json?{q}").get("data") or {}
            origins = sorted({int(a["asn"]) for a in (po.get("asns") or []) if "asn" in a})
        except AuditBudgetExpired:
            raise
        except SourceUnavailableError:
            pass

    exp_up = expected.strip().upper()
    guard_hit = [a for a in origins if a in global_guard_asns]
    if exp_up == "DIRECT" and not is_covered:
        return {
            "decision": "UPDATE_REQUIRED",
            "status": "FIXTURE_MISMATCH",
            "service": service,
            "address": address,
            "expected": exp_up,
            "covered": is_covered,
            "origins": origins,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": f"Expected DIRECT but {address} is not covered in DAT",
        }
    if exp_up == "PROXY" and is_covered:
        return {
            "decision": "UPDATE_REQUIRED",
            "status": "FIXTURE_MISMATCH",
            "service": service,
            "address": address,
            "expected": exp_up,
            "covered": is_covered,
            "origins": origins,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": f"Expected PROXY but {address} is covered in DAT",
        }
    if exp_up == "DIRECT" and guard_hit:
        return {
            "decision": "UPDATE_REQUIRED",
            "status": "GLOBAL_GUARD_CONFLICT",
            "service": service,
            "address": address,
            "expected": exp_up,
            "origins": origins,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": f"Fixture originated by Global Guard ASN {guard_hit}",
        }
    return {
        "decision": "RETAIN_AND_RENEW",
        "status": "CONFIRMED",
        "service": service,
        "address": address,
        "expected": exp_up,
        "covered": is_covered,
        "origins": origins,
        "checked_at": now.isoformat(),
        "recommended_next_review": (now.date() + timedelta(days=60)).isoformat(),
        "rules_version": REVIEW_RULES_VERSION,
        "note": "Routing fixture expectation matches DAT coverage",
    }


def investigate_regional_exclusion_entry(
    *,
    prefix: str,
    origin_asn: str,
    client: BoundedHttpClient | None,
    now: datetime,
) -> dict[str, Any]:
    """Investigate regional admission exclusion entry."""
    if client is None:
        return {
            "decision": "EVIDENCE_INSUFFICIENT",
            "status": "SOURCE_UNAVAILABLE",
            "prefix": prefix,
            "origin_asn": origin_asn,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": "No HTTP client configured; preserving regional exclusion",
        }
    try:
        q = urllib.parse.urlencode({"resource": prefix})
        po = client.get_json(f"https://stat.ripe.net/data/prefix-overview/data.json?{q}").get("data") or {}
        rir = client.get_json(f"https://stat.ripe.net/data/rir-stats-country/data.json?{q}").get("data") or {}
    except AuditBudgetExpired:
        raise
    except SourceUnavailableError as exc:
        return {
            "decision": "EVIDENCE_INSUFFICIENT",
            "status": "SOURCE_UNAVAILABLE",
            "prefix": prefix,
            "origin_asn": origin_asn,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": f"Upstream unavailable ({exc}); preserving regional exclusion",
        }

    origins = sorted({int(a["asn"]) for a in (po.get("asns") or []) if "asn" in a})
    locs = sorted({str(x.get("location") or "").upper() for x in (rir.get("located_resources") or []) if x.get("location")})
    if locs and all(c in REGIONAL_COUNTRIES for c in locs) and origins:
        return {
            "decision": "UPDATE_REQUIRED",
            "status": "EXCLUSION_OUTDATED",
            "prefix": prefix,
            "origins": origins,
            "rir_countries": locs,
            "requires_fixed_input_comparison": True,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": f"Prefix {prefix} now shows regional RIR countries {locs} with active BGP origin",
        }
    return {
        "decision": "RETAIN_AND_RENEW",
        "status": "CONFIRMED",
        "prefix": prefix,
        "origins": origins,
        "rir_countries": locs,
        "checked_at": now.isoformat(),
        "recommended_next_review": now.date().isoformat(),
        "rules_version": REVIEW_RULES_VERSION,
        "note": "Regional admission exclusion basis remains valid",
    }


def investigate_ipv6_exclusion_entry(
    *,
    prefix: str,
    origin_asn: str,
    client: BoundedHttpClient | None,
    now: datetime,
) -> dict[str, Any]:
    """Investigate IPv6 admission exclusion while preserving Unobserved IPv6 Guard."""
    if client is None:
        return {
            "decision": "EVIDENCE_INSUFFICIENT",
            "status": "SOURCE_UNAVAILABLE",
            "prefix": prefix,
            "origin_asn": origin_asn,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": "No HTTP client configured; preserving IPv6 exclusion",
        }
    try:
        q = urllib.parse.urlencode({"resource": prefix})
        po = client.get_json(f"https://stat.ripe.net/data/prefix-overview/data.json?{q}").get("data") or {}
        rir = client.get_json(f"https://stat.ripe.net/data/rir-stats-country/data.json?{q}").get("data") or {}
    except AuditBudgetExpired:
        raise
    except SourceUnavailableError as exc:
        return {
            "decision": "EVIDENCE_INSUFFICIENT",
            "status": "SOURCE_UNAVAILABLE",
            "prefix": prefix,
            "origin_asn": origin_asn,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": f"Upstream unavailable ({exc}); preserving IPv6 exclusion",
        }

    origins = sorted({int(a["asn"]) for a in (po.get("asns") or []) if "asn" in a})
    locs = sorted({str(x.get("location") or "").upper() for x in (rir.get("located_resources") or []) if x.get("location")})
    announced = bool(po.get("announced", bool(origins)))
    if announced and origins and locs and all(c in REGIONAL_COUNTRIES for c in locs):
        return {
            "decision": "UPDATE_REQUIRED",
            "status": "EXCLUSION_OUTDATED",
            "prefix": prefix,
            "origins": origins,
            "rir_countries": locs,
            "requires_fixed_input_comparison": True,
            "mandatory_checks": ["build", "v41_unobserved_ipv6_guard"],
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": f"Active BGP and regional evidence {locs} found for IPv6 prefix {prefix}",
        }
    return {
        "decision": "RETAIN_AND_RENEW",
        "status": "CONFIRMED",
        "prefix": prefix,
        "origins": origins,
        "rir_countries": locs,
        "announced": announced,
        "checked_at": now.isoformat(),
        "recommended_next_review": now.date().isoformat(),
        "rules_version": REVIEW_RULES_VERSION,
        "note": "IPv6 exclusion remains valid under Unobserved IPv6 Guard",
    }


def investigate_verified_service_overlay_entry(
    *,
    asn_str: str,
    service: str,
    excluded_prefixes: str,
    client: BoundedHttpClient | None,
    global_guard_asns: frozenset[int],
    now: datetime,
) -> dict[str, Any]:
    """Investigate Verified Service Overlay ASN for service purpose, origin, and exclusions."""
    asn = _parse_asn(asn_str)
    if asn is None:
        return {
            "decision": "EVIDENCE_INSUFFICIENT",
            "status": "INVALID_ASN",
            "asn": asn_str,
            "service": service,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": f"Invalid ASN {asn_str}",
        }
    if asn in global_guard_asns:
        return {
            "decision": "REMOVE_STALE",
            "status": "GLOBAL_GUARD_CONFLICT",
            "asn": asn,
            "service": service,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": f"Overlay AS{asn} is in Global Guard",
        }
    if client is None:
        return {
            "decision": "EVIDENCE_INSUFFICIENT",
            "status": "SOURCE_UNAVAILABLE",
            "asn": asn,
            "service": service,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": "No HTTP client configured; preserving overlay entry",
        }
    try:
        ev = collect_asn_evidence(asn, client=client)
    except AuditBudgetExpired:
        raise
    except SourceUnavailableError as exc:
        return {
            "decision": "EVIDENCE_INSUFFICIENT",
            "status": "SOURCE_UNAVAILABLE",
            "asn": asn,
            "service": service,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": f"Upstream unavailable ({exc}); preserving overlay entry",
        }

    if ev.get("mandatory_source_errors"):
        return {
            "decision": "EVIDENCE_INSUFFICIENT",
            "status": "SOURCE_UNAVAILABLE",
            "asn": asn,
            "service": service,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": "Mandatory source errors during overlay verification",
        }

    v4 = ev.get("ipv4_prefixes") or []
    v6 = ev.get("ipv6_prefixes") or []
    if not ev.get("announced") and not v4 and not v6:
        return {
            "decision": "EVIDENCE_INSUFFICIENT",
            "status": "INACTIVE",
            "asn": asn,
            "service": service,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": f"Overlay AS{asn} currently has no observed announcements",
        }

    pdb_type = (ev.get("peeringdb_type") or "").strip()
    if pdb_type in {"Cable/DSL/ISP", "NSP"} and (not excluded_prefixes or excluded_prefixes == "-"):
        return {
            "decision": "UPDATE_REQUIRED",
            "status": "EXCLUSIONS_REVIEW_NEEDED",
            "asn": asn,
            "service": service,
            "peeringdb_type": pdb_type,
            "checked_at": now.isoformat(),
            "rules_version": REVIEW_RULES_VERSION,
            "note": f"PeeringDB type {pdb_type} without excluded_prefixes requires overlay exclusion review",
        }

    return {
        "decision": "RETAIN_AND_RENEW",
        "status": "CONFIRMED",
        "asn": asn,
        "service": service,
        "holder": ev.get("holder") or "",
        "org_name": ev.get("org_name") or "",
        "registration_country": ev.get("registration_country") or "UNKNOWN",
        "announced_v4_count": len(v4),
        "announced_v6_count": len(v6),
        "checked_at": now.isoformat(),
        "recommended_next_review": now.date().isoformat(),
        "rules_version": REVIEW_RULES_VERSION,
        "note": f"Verified service overlay AS{asn} ({service}) active and clean",
    }


def _dispatch_investigator(
    filename: str,
    row: dict[str, str],
    *,
    client: BoundedHttpClient | None,
    dat_ru_set: IntervalSet | None,
    company_registry: dict[int, dict[str, str]],
    global_guard_asns: frozenset[int],
    regional_probe_evidence: dict[str, dict[str, Any]] | None,
    fixed_input_evidence: dict[str, dict[str, Any]] | None,
    now: datetime,
) -> dict[str, Any]:
    if filename == "v41-legacy-retention.tsv":
        return investigate_legacy_retention_entry(
            prefix=(row.get("prefix") or "").strip(),
            client=client,
            dat_ru_set=dat_ru_set,
            now=now,
        )
    if filename == "v41-temporary-release-retention.tsv":
        prefix = (row.get("prefix") or "").strip()
        fi = (fixed_input_evidence or {}).get(prefix) or {}
        recovery = recovery_claim(prefix, fi, now)
        result = investigate_temporary_retention_entry(
            prefix=prefix,
            client=client,
            dat_ru_set=dat_ru_set,
            global_guard_asns=global_guard_asns,
            fixed_input_without_retention_covered=recovery is not None,
            now=now,
        )
        if result.get("decision") == "REDUNDANT_RETENTION":
            result["hold_recovery_candidate"] = recovery
        elif fi.get("fixed_input_without_retention_covered") is True and recovery is None and result.get(
            "status"
        ) == "INDEPENDENT_DIRECT_REQUIRED":
            result.update(status="STALE_EVIDENCE", note="Fixed-input recovery evidence lacks a fresh exact PREFIX binding")
        return result
    if filename == "v41-static-overrides.tsv":
        cidr = (row.get("cidr") or "").strip()
        fi = (fixed_input_evidence or {}).get(cidr) or {}
        return investigate_static_override_entry(
            cidr=cidr,
            asn_str=(row.get("asn") or "").strip(),
            client=client,
            dat_ru_set=dat_ru_set,
            company_registry=company_registry,
            global_guard_asns=global_guard_asns,
            fixed_input_without_override_covered=fi.get("fixed_input_without_override_covered"),
            bgp_loss_resilient=fi.get("bgp_loss_resilient"),
            now=now,
        )
    if filename == "v41-reviewed-corporate-byoip.tsv":
        return investigate_corporate_byoip_entry(
            prefix=(row.get("prefix") or "").strip(),
            company=(row.get("company") or "").strip(),
            client=client,
            dat_ru_set=dat_ru_set,
            company_registry=company_registry,
            global_guard_asns=global_guard_asns,
            now=now,
        )
    if filename == "v41-reviewed-reachable-cdn.tsv":
        addr = (row.get("address") or "").strip()
        return investigate_reachable_cdn_entry(
            address=addr,
            provider=(row.get("provider") or "").strip(),
            client=client,
            regional_probe=(regional_probe_evidence or {}).get(addr),
            snapshot=(fixed_input_evidence or {}).get(addr),
            now=now,
        )
    if filename == "v41-reviewed-unreachable.tsv":
        cidr = (row.get("cidr") or "").strip()
        return investigate_reviewed_unreachable_entry(
            cidr=cidr,
            kind=(row.get("kind") or "").strip(),
            client=client,
            regional_probe=(regional_probe_evidence or {}).get(cidr),
            now=now,
        )
    if filename == "v41-routing-fixtures.tsv":
        return investigate_routing_fixture_entry(
            service=(row.get("service") or "").strip(),
            address=(row.get("address") or "").strip(),
            expected=(row.get("expected") or "").strip(),
            client=client,
            dat_ru_set=dat_ru_set,
            global_guard_asns=global_guard_asns,
            now=now,
        )
    if filename == "v41-regional-admission-exclusions.tsv":
        return investigate_regional_exclusion_entry(
            prefix=(row.get("prefix") or "").strip(),
            origin_asn=(row.get("origin_asn") or "").strip(),
            client=client,
            now=now,
        )
    if filename == "v41-reviewed-ipv6-admission-exclusions.tsv":
        return investigate_ipv6_exclusion_entry(
            prefix=(row.get("prefix") or "").strip(),
            origin_asn=(row.get("origin_asn") or "").strip(),
            client=client,
            now=now,
        )
    if filename == "v42-verified-service-overlay.tsv":
        return investigate_verified_service_overlay_entry(
            asn_str=(row.get("asn") or "").strip(),
            service=(row.get("service") or "").strip(),
            excluded_prefixes=(row.get("excluded_prefixes") or "-").strip(),
            client=client,
            global_guard_asns=global_guard_asns,
            now=now,
        )
    raise ValueError(f"Unsupported review registry: {filename}")


REGISTRY_INVESTIGATORS = {
    "v41-legacy-retention.tsv": investigate_legacy_retention_entry,
    "v41-temporary-release-retention.tsv": investigate_temporary_retention_entry,
    "v41-static-overrides.tsv": investigate_static_override_entry,
    "v41-reviewed-corporate-byoip.tsv": investigate_corporate_byoip_entry,
    "v41-reviewed-reachable-cdn.tsv": investigate_reachable_cdn_entry,
    "v41-reviewed-unreachable.tsv": investigate_reviewed_unreachable_entry,
    "v41-routing-fixtures.tsv": investigate_routing_fixture_entry,
    "v41-regional-admission-exclusions.tsv": investigate_regional_exclusion_entry,
    "v41-reviewed-ipv6-admission-exclusions.tsv": investigate_ipv6_exclusion_entry,
    "v42-verified-service-overlay.tsv": investigate_verified_service_overlay_entry,
}


def _build_proposed_action_item(
    *,
    filename: str,
    date_col: str,
    row: dict[str, str],
    entry_label: str,
    inv: dict[str, Any],
) -> dict[str, Any] | None:
    """Emit a structured corrective action candidate only when verified evidence supports it."""
    if filename == "v41-legacy-retention.tsv":
        return None
    decision = str(inv.get("decision") or "")
    if decision in {"", "EVIDENCE_INSUFFICIENT", "SOURCE_UNAVAILABLE", "HISTORICAL_REVIEW_COMPLETED"}:
        return None

    action_type = ""
    proposed_record = dict(row)
    if decision == "RETAIN_AND_RENEW":
        next_date = str(inv.get("recommended_next_review") or "")
        if not next_date:
            return None
        action_type = "RENEW_REVIEW_DATE"
        proposed_record[date_col] = next_date
        if filename == "v41-reviewed-unreachable.tsv":
            if inv.get("status") != "IP_BLOCK_CONFIRMED" or not inv.get("typed_scope_evidence"):
                return None
            proposed_record["evidence"] = json.dumps(inv["typed_scope_evidence"], sort_keys=True, separators=(",", ":"))
            proposed_record["verified_on"] = datetime.fromisoformat(inv["checked_at"]).astimezone(timezone.utc).date().isoformat()
        elif filename == "v41-reviewed-reachable-cdn.tsv":
            proof = inv.get("typed_cdn_evidence")
            if inv.get("status") != "CONFIRMED" or not proof:
                return None
            proposed_record.update(provider_evidence=proof["provider_evidence"],
                                   ru_measurement=proof["evidence_url"], ru_asn=f"AS{proof['ru_asn']}",
                                   verified_on=datetime.fromisoformat(inv["checked_at"]).astimezone(timezone.utc).date().isoformat())
    elif decision in {"REDUNDANT_OVERRIDE", "REDUNDANT_RETENTION", "REMOVE_STALE"}:
        action_type = "REMOVE_STALE_RULE"
        proposed_record = {}
    elif decision == "OWNERSHIP_CHANGED" and filename == "v41-static-overrides.tsv":
        action_type = "ADJUST_STATIC_OVERRIDE"
    elif decision == "UPDATE_REQUIRED" and filename == "v42-verified-service-overlay.tsv":
        action_type = "UPDATE_OVERLAY_EXCLUSIONS"
    elif decision == "UPDATE_REQUIRED":
        action_type = "UPDATE_VERIFIED_PREFIXES"
    elif decision == "OWNERSHIP_CHANGED":
        action_type = "UPDATE_VERIFIED_PREFIXES"
    else:
        return None

    asn = _parse_asn(str(inv.get("asn") or row.get("asn") or row.get("origin_asn") or ""))
    return {
        "action_type": action_type,
        "source": "review_schedule",
        "source_key": f"{filename}:{entry_label}",
        "subject_asn": asn,
        "target_file": filename,
        "original_record": dict(row),
        "proposed_record": proposed_record,
        "evidence_fingerprint": str(inv.get("evidence_fingerprint") or ""),
        "rules_version": str(inv.get("rules_version") or REVIEW_RULES_VERSION),
        "reason": str(inv.get("note") or decision),
        "requires_fixed_input_comparison": bool(
            inv.get("requires_fixed_input_comparison") or action_type == "REMOVE_STALE_RULE"
        ),
        "mandatory_checks": list(inv.get("mandatory_checks") or REGISTRY_POLICIES.get(filename, {}).get("mandatory_checks") or []),
        "mandatory_check_results": {
            "fixed_input_comparison": "PASS" if inv.get("decision") in {"REDUNDANT_OVERRIDE", "REDUNDANT_RETENTION"} else "NOT_REQUIRED",
            "bgp_loss_resilient": "PASS" if inv.get("bgp_loss_resilient") is True else "NOT_CONFIRMED",
        },
        "evidence_fetched_at": str(inv.get("checked_at") or ""),
    }


def audit_review_dates(
    data_dir: Path = DATA_DIR,
    *,
    as_of: date | None = None,
    soon_days: int = DEFAULT_SOON_DAYS,
    review_state_path: Path | None = None,
    research_state_path: Path | None = None,
    client: BoundedHttpClient | None = None,
    dat_path: Path | None = None,
    investigate_due: bool = True,
    max_investigations: int = DEFAULT_MAX_INVESTIGATIONS,
    budget_seconds: float | None = None,
    due_only: bool = False,
    force_recheck: bool = False,
    regional_probe_evidence: dict[str, dict[str, Any]] | None = None,
    fixed_input_evidence: dict[str, dict[str, Any]] | None = None,
    new_legacy_evidence: dict[str, dict[str, Any]] | None = None,
    effective_as_of: datetime | None = None,
) -> dict[str, Any]:
    """Inspect all 10 review-dated TSV registries and investigate due/overdue/aged entries."""
    if effective_as_of is not None:
        if as_of is not None or effective_as_of.tzinfo is None or effective_as_of.utcoffset() != timedelta(0):
            raise ValueError("effective_as_of must be an explicit UTC instant, without as_of")
        now_dt = effective_as_of
    else:
        # Resolve live time once at the entry boundary; legacy date-only callers
        # retain their deterministic midnight UTC reference.
        now_dt = datetime.now(timezone.utc) if as_of is None else datetime.combine(as_of, datetime.min.time(), tzinfo=timezone.utc)
    today = now_dt.date()
    deadline = (time.monotonic() + budget_seconds) if budget_seconds is not None else None

    review_state = load_review_state(review_state_path)
    state_entries: dict[str, Any] = review_state.setdefault("entries", {})
    research_state = load_research_state(research_state_path) if research_state_path is not None else None

    dat_ru_set: IntervalSet | None = None
    if dat_path is not None and dat_path.is_file():
        dat_ru_set = load_dat_coverage_sets(dat_path=dat_path)["ru"]

    company_registry: dict[int, dict[str, str]] = {}
    comp_tsv = data_dir / "geoip_RU_company_asns.tsv"
    if comp_tsv.is_file():
        company_registry = read_company_registry(comp_tsv)
    guard_path = data_dir / "v41-global-infrastructure-asns.tsv"
    global_guard_asns = load_global_guard_asns(guard_path if guard_path.is_file() else DEFAULT_GLOBAL_GUARD_PATH)

    items: list[dict[str, Any]] = []
    counts = {
        "OVERDUE": 0,
        "DUE_SOON": 0,
        "AGED": 0,
        "OK": 0,
        "HISTORICAL_COMPLETED": 0,
        "MISSING_FILE": 0,
        "CORRUPTED_FILE": 0,
        "INCOMPLETE_REGISTRY": 0,
        "DEFERRED_BUDGET": 0,
    }
    file_summaries: list[dict[str, Any]] = []
    investigations: list[dict[str, Any]] = []
    proposed_actions: list[dict[str, Any]] = []
    due_queue: list[dict[str, Any]] = []
    mandatory_incomplete = False
    advisory_incomplete = False

    for filename, date_col, id_cols, is_advisory, note in DATE_SPECS:
        path = data_dir / filename
        if not path.is_file():
            counts["MISSING_FILE"] += 1
            mandatory_incomplete = True
            file_summaries.append({"file": filename, "status": "MISSING_FILE", "rows": 0, "note": note})
            continue

        is_checked_stamp = date_col in {"checked_on", "reviewed_at"}
        row_count = 0
        file_counts = {"OVERDUE": 0, "DUE_SOON": 0, "AGED": 0, "OK": 0, "HISTORICAL_COMPLETED": 0}
        required_cols = REQUIRED_COLUMNS_BY_FILE.get(filename, (date_col,))
        corrupted_reason = ""
        parsed_rows: list[tuple[dict[str, str], date, str]] = []

        try:
            if filename == "v41-static-overrides.tsv":
                # The builder and the scheduler agree on the exact schema,
                # including the intentional zero-record state.
                read_overrides(path)
            with path.open(encoding="utf-8-sig", newline="") as stream:
                reader = csv.DictReader(stream, delimiter="\t")
                fieldnames = reader.fieldnames or []
                missing_cols = [c for c in required_cols if c not in fieldnames]
                if missing_cols:
                    corrupted_reason = f"missing_columns:{','.join(missing_cols)}"
                else:
                    for row in reader:
                        if not row or not any((v or "").strip() for v in row.values()):
                            continue
                        if None in row:
                            corrupted_reason = "extra_tsv_columns"
                            break
                        raw_date = (row.get(date_col) or "").strip()
                        if not raw_date:
                            corrupted_reason = f"empty_date:{date_col}"
                            break
                        parsed = date.fromisoformat(raw_date)
                        label = " | ".join((row.get(c) or "").strip() for c in id_cols if (row.get(c) or "").strip())
                        if not label:
                            corrupted_reason = "empty_row_identifier"
                            break
                        parsed_rows.append(({k: (v or "").strip() for k, v in row.items()}, parsed, label))
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            corrupted_reason = str(exc)

        if corrupted_reason:
            counts["CORRUPTED_FILE"] += 1
            mandatory_incomplete = True
            file_summaries.append({
                "file": filename,
                "status": "CORRUPTED_FILE",
                "rows": len(parsed_rows),
                "error": corrupted_reason,
                "note": note,
            })
            continue

        if not parsed_rows and filename in NON_EMPTY_MANDATORY_REGISTRIES:
            counts["INCOMPLETE_REGISTRY"] += 1
            mandatory_incomplete = True
            file_summaries.append({
                "file": filename,
                "status": "INCOMPLETE_REGISTRY",
                "rows": 0,
                "note": note,
            })
            continue

        for row, parsed, label in parsed_rows:
            row_count += 1
            entry_key = f"{filename}:{label}"
            prev_state = state_entries.get(entry_key) or {}

            if filename == "v41-legacy-retention.tsv" and prev_state.get("status") == "HISTORICAL_REVIEW_COMPLETED":
                prefix = (row.get("prefix") or "").strip()
                new_ev = (new_legacy_evidence or {}).get(prefix)
                if new_ev:
                    route_legacy_new_evidence(prefix, new_ev, research_state, now=now_dt)
                counts["HISTORICAL_COMPLETED"] += 1
                file_counts["HISTORICAL_COMPLETED"] += 1
                continue

            state = _classify_review_date(parsed, today, soon_days, is_checked_stamp)
            if state != "OK":
                due_queue.append({
                    "filename": filename,
                    "date_col": date_col,
                    "row": row,
                    "parsed": parsed,
                    "label": label,
                    "entry_key": entry_key,
                    "state": state,
                    "is_advisory": is_advisory,
                    "note": note,
                    "days_delta": (parsed - today).days,
                })
            else:
                counts["OK"] += 1
                file_counts["OK"] += 1

        file_summaries.append({
            "file": filename,
            "status": "PASS",
            "rows": row_count,
            "counts": file_counts,
            "policy": REGISTRY_POLICIES.get(filename, {}),
            "note": note,
        })

    def _queue_priority(item: dict[str, Any]) -> tuple[int, int, str, str]:
        st = item["state"]
        adv = item["is_advisory"]
        if not adv and st == "OVERDUE":
            tier = 0
        elif not adv and st == "DUE_SOON":
            tier = 1
        elif st == "OVERDUE":
            tier = 2
        elif st == "AGED":
            tier = 3
        else:
            tier = 4
        return (tier, int(item["days_delta"]), item["filename"], item["entry_key"])

    due_queue.sort(key=_queue_priority)
    file_summary_by_name = {fs["file"]: fs for fs in file_summaries}
    investigated_count = 0
    deferred_queue: list[dict[str, Any]] = []

    for q_item in due_queue:
        filename = q_item["filename"]
        date_col = q_item["date_col"]
        row = q_item["row"]
        parsed = q_item["parsed"]
        label = q_item["label"]
        entry_key = q_item["entry_key"]
        state = q_item["state"]
        is_advisory = q_item["is_advisory"]
        note = q_item["note"]
        prev_state = state_entries.get(entry_key) or {}
        fs = file_summary_by_name[filename]
        file_counts = fs["counts"]
        retention_window = (retention_review_window(parsed, now=now_dt)
                            if filename == "v41-temporary-release-retention.tsv" else {})
        if retention_window:
            retention_window.update(retention_failure_diagnostics(prev_state, now=now_dt))

        next_recheck_dt = _parse_iso_dt(prev_state.get("next_recheck_at"))
        skip_backoff = (not force_recheck) and state != "OVERDUE" and next_recheck_dt is not None and next_recheck_dt > now_dt
        budget_exhausted = (
            investigated_count >= max_investigations
            or (deadline is not None and time.monotonic() >= deadline)
        )

        if investigate_due and client is not None and not skip_backoff:
            if budget_exhausted:
                counts["DEFERRED_BUDGET"] += 1
                deferred_queue.append({"file": filename, "entry": label, "status": state, "reason": "investigation_budget_reached"})
                if not is_advisory:
                    mandatory_incomplete = True
                else:
                    advisory_incomplete = True
            else:
                try:
                    inv = _dispatch_investigator(
                        filename,
                        row,
                        client=client,
                        dat_ru_set=dat_ru_set,
                        company_registry=company_registry,
                        global_guard_asns=global_guard_asns,
                        regional_probe_evidence=regional_probe_evidence,
                        fixed_input_evidence=fixed_input_evidence,
                        now=now_dt,
                    )
                    investigated_count += 1
                except AuditBudgetExpired:
                    counts["DEFERRED_BUDGET"] += 1
                    deferred_queue.append({"file": filename, "entry": label, "status": state, "reason": "http_budget_expired"})
                    if not is_advisory:
                        mandatory_incomplete = True
                    else:
                        advisory_incomplete = True
                    inv = None

                if inv is not None:
                    if retention_window:
                        recovery = inv.pop("hold_recovery_candidate", None)
                        diagnostics = retention_failure_diagnostics(
                            prev_state, now=now_dt,
                            confirmed_failure=(inv.get("decision") in RETRYABLE_DECISIONS and
                                               inv.get("status") in {"SOURCE_UNAVAILABLE", "INDEPENDENT_DIRECT_REQUIRED"}),
                            recovery=recovery, scope=inv.get("prefix"),
                        )
                        retention_window.pop("first_failed_at", None)
                        retention_window.update(diagnostics)
                        if inv.get("decision") == "REDUNDANT_RETENTION" and (
                            diagnostics.get("hold_recovery") != recovery or "first_failed_at" in diagnostics
                        ):
                            inv.update(decision="EVIDENCE_INSUFFICIENT", status="NEEDS_RECHECK",
                                       note="Recovery evidence does not supersede the current failure epoch")
                        failure_state = retention_window["hold_failure_state"]
                        if (failure_state in {"INVALID_HOLD_STATE", "CLOCK_SKEW_FUTURE_TIMESTAMP"}
                                and inv.get("status") != "GLOBAL_GUARD_CONFLICT"):
                            inv = {**inv, "decision": "EVIDENCE_INSUFFICIENT", "status": failure_state,
                                   "note": "Invalid HOLD failure clock; manual review required, no automatic action"}
                    recorded = _record_entry_history(prev_state, inv, now=now_dt)
                    if retention_window:
                        recorded.update(retention_window)
                        if recorded.get("status") == "GLOBAL_GUARD_CONFLICT":
                            recorded.update(retention_state="REVOKED", hold_window_open=False)
                        elif recorded.get("decision") == "REDUNDANT_RETENTION":
                            recorded.update(retention_state="INDEPENDENT_DIRECT", hold_window_open=False)
                        if recorded.get("decision") in RETRYABLE_DECISIONS:
                            retry = _parse_iso_dt(recorded.get("next_recheck_at"))
                            expiry = datetime.fromisoformat(retention_window["hold_deadline"])
                            if retry is not None:
                                recorded["next_recheck_at"] = min(retry, expiry).isoformat()
                    if retention_window:
                        retention_window = {key: recorded[key] for key in retention_window}
                    state_entries[entry_key] = recorded
                    investigations.append({"file": filename, "entry": label, **recorded})
                    if filename == "v41-legacy-retention.tsv" and recorded.get("status") == "HISTORICAL_REVIEW_COMPLETED":
                        counts["HISTORICAL_COMPLETED"] += 1
                        file_counts["HISTORICAL_COMPLETED"] += 1
                        continue
                    if recorded.get("decision") in RETRYABLE_DECISIONS or recorded.get("status") == "REGIONAL_PROBE_REQUIRED":
                        if not is_advisory:
                            mandatory_incomplete = True
                        else:
                            advisory_incomplete = True
                    action_item = _build_proposed_action_item(
                        filename=filename,
                        date_col=date_col,
                        row=row,
                        entry_label=label,
                        inv=recorded,
                    )
                    if action_item is not None:
                        proposed_actions.append(action_item)
        elif not is_advisory and (not investigate_due or client is None):
            mandatory_incomplete = True

        counts[state] += 1
        file_counts[state] += 1
        items.append({
            "file": filename,
            "entry": label,
            "date_field": date_col,
            "date": parsed.isoformat(),
            "status": state,
            "advisory_only": is_advisory,
            "days_delta": q_item["days_delta"],
            "note": note,
            "last_investigation": state_entries.get(entry_key),
            **retention_window,
        })

    for fs in file_summaries:
        if fs["status"] in {"MISSING_FILE", "CORRUPTED_FILE", "INCOMPLETE_REGISTRY"}:
            continue
        fc = fs["counts"]
        adv = next(spec[3] for spec in DATE_SPECS if spec[0] == fs["file"])
        if fc["OVERDUE"] > 0:
            fs["status"] = "ADVISORY" if adv else "REVIEW_DUE"
        elif fc["DUE_SOON"] > 0 or fc["AGED"] > 0:
            fs["status"] = "ADVISORY"
        else:
            fs["status"] = "PASS"

    if review_state_path is not None:
        save_review_state(review_state_path, review_state)
    if research_state_path is not None and research_state is not None:
        save_research_state(research_state_path, research_state)

    op_path = data_dir / "v41-reviewed-operator-prefixes.tsv"
    op_count = 0
    if op_path.is_file():
        with op_path.open(encoding="utf-8-sig", newline="") as stream:
            op_count = sum(1 for row in csv.DictReader(stream, delimiter="\t") if row and row.get("prefix"))

    overall_status = "PASS"
    if counts["MISSING_FILE"] > 0 or counts["CORRUPTED_FILE"] > 0 or counts["INCOMPLETE_REGISTRY"] > 0:
        overall_status = "INCOMPLETE"
    elif any(not item["advisory_only"] and item["status"] == "OVERDUE" for item in items):
        overall_status = "REVIEW_DUE"
    elif mandatory_incomplete:
        overall_status = "INCOMPLETE"
    elif any(item["status"] in {"OVERDUE", "DUE_SOON", "AGED"} for item in items) or advisory_incomplete:
        overall_status = "ADVISORY"

    return {
        "schema": "v42-review-schedule-v3",
        "as_of": today.isoformat(),
        "effective_as_of": now_dt.isoformat(),
        "soon_days": soon_days,
        "due_only": due_only,
        "status": overall_status,
        "counts": counts,
        "reviewed_operator_prefixes": {"count": op_count, "cap": 121},
        "files": file_summaries,
        "actionable_items": items,
        "investigations": investigations,
        "deferred_queue": deferred_queue,
        "proposed_maintenance_actions": proposed_actions,
    }


def format_markdown(report: dict[str, Any]) -> str:
    c = report["counts"]
    lines = [
        f"## Review Schedule Audit (`{report['as_of']}`)",
        "",
        f"- **Status**: `{report['status']}`",
        (
            f"- **Counts**: OVERDUE={c['OVERDUE']}, DUE_SOON={c['DUE_SOON']}, "
            f"AGED={c['AGED']}, OK={c['OK']}, HISTORICAL_COMPLETED={c.get('HISTORICAL_COMPLETED', 0)}, "
            f"MISSING_FILE={c.get('MISSING_FILE', 0)}, CORRUPTED_FILE={c.get('CORRUPTED_FILE', 0)}, "
            f"INCOMPLETE_REGISTRY={c.get('INCOMPLETE_REGISTRY', 0)}, DEFERRED_BUDGET={c.get('DEFERRED_BUDGET', 0)}"
        ),
        f"- **Reviewed operator prefixes**: `{report['reviewed_operator_prefixes']['count']}/{report['reviewed_operator_prefixes']['cap']}`",
        "",
    ]
    inbox = report.get("rf_evidence_inbox")
    if inbox is not None:
        lines.extend([f"- **RF evidence inbox (review only)**: `{inbox['status']}`", ""])
        for item in inbox["recommendations"]:
            lines.append(f"- RF endpoint `{item['ip']}:{item['port']}`: `{item['status']}`"
                         f" ({item.get('outcome', 'insufficient quorum')})")
        lines.append("")
    invs = report.get("investigations") or []
    if invs:
        lines.extend(["### Automated Review Investigations", "", "| File | Entry | Decision | Note |", "| --- | --- | --- | --- |"])
        for inv in invs:
            lines.append(f"| `{inv['file']}` | `{inv['entry']}` | `{inv['decision']}` | {inv.get('note', '')} |")
        lines.append("")

    items = report.get("actionable_items") or []
    if not items:
        lines.append("No overdue or upcoming review dates.")
        return "\n".join(lines) + "\n"

    lines.extend([
        "| File | Entry | Field | Date | Status | Advisory |",
        "| --- | --- | --- | --- | --- | --- |",
    ])
    for item in items:
        lines.append(
            f"| `{item['file']}` | `{item['entry']}` | `{item['date_field']}` | `{item['date']}` | `{item['status']}` | `{item['advisory_only']}` |"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=DATA_DIR)
    reference = parser.add_mutually_exclusive_group()
    reference.add_argument("--as-of", type=date.fromisoformat, default=None)
    reference.add_argument("--effective-as-of", type=datetime.fromisoformat, default=None)
    parser.add_argument("--soon-days", type=int, default=DEFAULT_SOON_DAYS)
    parser.add_argument("--review-state", type=Path, default=None)
    parser.add_argument("--research-state", type=Path, default=None)
    parser.add_argument("--dat", type=Path, default=None)
    parser.add_argument("--fixed-input-evidence", type=Path, default=None)
    parser.add_argument("--fixed-input-evidence-sha256", default=None,
                        help="Independent trusted pin of the fixed-input recovery envelope")
    parser.add_argument("--fixed-input-without-retention-dat", type=Path, default=None)
    parser.add_argument("--cache-dir", type=Path, default=None)
    parser.add_argument("--max-investigations", type=int, default=DEFAULT_MAX_INVESTIGATIONS)
    parser.add_argument("--budget-seconds", type=float, default=600.0)
    parser.add_argument("--due-only", action="store_true")
    parser.add_argument("--no-investigate", action="store_true")
    parser.add_argument("--json-out", type=Path, default=None)
    parser.add_argument("--md-out", type=Path, default=None)
    parser.add_argument("--actions-out", type=Path, default=None)
    parser.add_argument("--rf-release-sha", default=None)
    parser.add_argument("--rf-manifest-sha256", default=None)
    args = parser.parse_args(argv)

    evidence = {}
    evidence_status = "NOT_SUPPLIED"
    if any(value is not None for value in (
        args.fixed_input_evidence, args.fixed_input_evidence_sha256, args.fixed_input_without_retention_dat,
    )):
        evidence_status = "REJECTED"
        if all(value is not None for value in (
            args.fixed_input_evidence, args.fixed_input_evidence_sha256, args.fixed_input_without_retention_dat,
        )):
            try:
                evidence = load_fixed_input_evidence(
                    args.fixed_input_evidence, args.fixed_input_evidence_sha256,
                    args.fixed_input_without_retention_dat,
                )
                evidence_status = "PIN_AND_COVERAGE_VERIFIED"
            except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, OverflowError):
                # Continue ordinary review without any recovery claim.
                pass

    client = None if args.no_investigate else BoundedHttpClient(
        cache_dir=args.cache_dir,
        timeout=8.0,
        max_retries=1,
        deadline=(time.monotonic() + args.budget_seconds) if args.budget_seconds else None,
    )
    report = audit_review_dates(
        args.data_dir,
        as_of=args.as_of,
        effective_as_of=args.effective_as_of,
        soon_days=args.soon_days,
        review_state_path=args.review_state,
        research_state_path=args.research_state,
        client=client,
        dat_path=args.dat,
        investigate_due=not args.no_investigate,
        max_investigations=args.max_investigations,
        budget_seconds=args.budget_seconds,
        due_only=args.due_only,
        fixed_input_evidence=evidence,
    )
    report["fixed_input_evidence_status"] = evidence_status
    # Deliberately separate from proposed_maintenance_actions and persistent review state:
    # the maintenance planner must never convert imported RF observations into registry edits.
    report["rf_evidence_inbox"] = review_inbox(
        os.environ.get("V42_RF_EVIDENCE_INBOX"),
        os.environ.get("V42_RF_EVIDENCE_KEYS"),
        os.environ.get("V42_APPROVED_PROBE_TARGETS"),
        {"release_sha": args.rf_release_sha, "manifest_sha256": args.rf_manifest_sha256},
        validate_cdn=_validate_cdn_probe,
    )
    md = format_markdown(report)
    if args.json_out:
        atomic_write(args.json_out, json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    if args.md_out:
        atomic_write(args.md_out, md)
    if args.actions_out:
        atomic_write(args.actions_out, json.dumps(report.get("proposed_maintenance_actions") or [], indent=2, ensure_ascii=False) + "\n")
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
