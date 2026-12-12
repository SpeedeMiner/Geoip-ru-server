#!/usr/bin/env python3
"""Deterministic GeoIP v42 ASN admission generator and safety gate validator."""
from __future__ import annotations

import argparse
import difflib
import hashlib
import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from build_company_asn_prefix_classes_v41 import read_company_registry, read_policy
from v41_global_guard import DEFAULT_GLOBAL_GUARD_PATH, load_global_guard_asns, validate_not_global_guard_asn
from v42_asn_research import RULES_VERSION, IntervalSet, atomic_write, load_research_state, save_research_state
from v42_source_independence import asn_independence
from v42_service_overlay import DEFAULT_PATH as OVERLAY_DEFAULT_PATH, read_overlay_registry

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DEFAULT_STATE_PATH = DATA_DIR / "v42-asn-research-state.json"
DEFAULT_COMPANY_TXT_PATH = REPO_ROOT / "geoip_RU_company_asns.txt"

ALLOWED_ADMISSION_CLASSES = frozenset({"CORE_CORPORATE", "SHARED_INFRA", "LOCAL_CLOUD"})
REGIONAL_COUNTRIES = frozenset({"RU", "BY", "KZ"})

DEFAULT_MAX_BATCH_ASNS = 25
DEFAULT_MAX_ASN_IPV4_IPS = 1_000_000
DEFAULT_MAX_BATCH_IPV4_IPS = 2_000_000
DEFAULT_MAX_ASN_PROTECTED_V4_IPS = DEFAULT_MAX_ASN_IPV4_IPS
DEFAULT_MAX_BATCH_PROTECTED_V4_IPS = DEFAULT_MAX_BATCH_IPV4_IPS
DEFAULT_MAX_BATCH_IPV6_PREFIXES = 100
DEFAULT_MIN_IPV6_PREFIXLEN = 29
DEFAULT_MAX_ASN_IPV6_SLASH48_UNITS = 65_536
DEFAULT_MAX_BATCH_IPV6_SLASH48_UNITS = 262_144
DEFAULT_MAX_EVIDENCE_AGE_DAYS = 14
MAX_FUTURE_CLOCK_SKEW_SECONDS = 300

ADMISSION_LIFECYCLE_STATUSES = frozenset({
    "AUTO_APPROVED",
    "ADMISSION_PLANNED",
    "VALIDATION_PENDING",
    "VALIDATION_FAILED",
    "PR_CREATED",
    "PR_PENDING",
    "CI_PENDING",
    "CI_FAILED",
    "MERGE_PENDING",
    "BLOCKED_AUTHORIZATION",
    "ADMITTED",
    "PUBLICATION_PENDING",
    "PUBLISHED",
    "RECHECK_PENDING",
})

REQUIRED_PR_CHECKS = ("build", "lint", "evidence", "publish-preflight")
MANAGED_ADMISSION_BRANCH = "auto/v42-asn-admission"
ACTIVE_PR_STATUSES = frozenset({
    "ADMISSION_PLANNED",
    "VALIDATION_PENDING",
    "PR_CREATED",
    "PR_PENDING",
    "CI_PENDING",
    "MERGE_PENDING",
})
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")


def _parse_iso_dt(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _sanitize_tsv_field(val: str) -> str:
    return " ".join(val.replace("\t", " ").replace("\r", " ").replace("\n", " ").split())


def _canonical_evidence_url(asn: int, entry: dict[str, Any]) -> str:
    sources = ((entry.get("decision_record") or {}).get("sources")) or []
    if "rdap:ripe-autnum" in sources:
        return f"https://rdap.db.ripe.net/autnum/{asn}"
    return f"https://stat.ripe.net/AS{asn}"


def _policy_note_for_class(rec_class: str) -> str:
    if rec_class == "CORE_CORPORATE":
        return "Dedicated corporate/first-party origin"
    if rec_class == "LOCAL_CLOUD":
        return "Shared hosting, CDN, cloud, access or transit infrastructure; retain exact and subnet blocks; LOCAL_CLOUD"
    return "Shared hosting, CDN, cloud, access or transit infrastructure; retain exact and subnet blocks"


def _policy_class_for_tsv(rec_class: str) -> str:
    if rec_class == "CORE_CORPORATE":
        return "CORE_CORPORATE"
    return "SHARED_INFRA"


def _compute_prefix_volumes(v4_prefixes: list[str], v6_prefixes: list[str]) -> dict[str, Any]:
    """Compute merged IPv4/IPv6 address-space volume and IPv6 prefix-width bounds."""
    v4_nets: list[ipaddress._BaseNetwork] = []
    v6_nets: list[ipaddress._BaseNetwork] = []
    for raw in v4_prefixes or []:
        try:
            net = ipaddress.ip_network(str(raw).strip(), strict=False)
            if net.version == 4:
                v4_nets.append(net)
        except ValueError:
            continue
    for raw in v6_prefixes or []:
        try:
            net = ipaddress.ip_network(str(raw).strip(), strict=False)
            if net.version == 6:
                v6_nets.append(net)
        except ValueError:
            continue

    v4_set = IntervalSet(v4_nets)
    v6_set = IntervalSet(v6_nets)
    slash48_size = 1 << 80
    v6_units = sum(
        (end - start + 1 + slash48_size - 1) // slash48_size
        for start, end in zip(v6_set._starts[6], v6_set._ends[6])
    )
    return {
        "announced_v4_ips": v4_set.total_ips(4),
        "announced_v6_ips": v6_set.total_ips(6),
        "v6_prefix_count": len(set(v6_nets)),
        "v6_min_prefixlen": min((n.prefixlen for n in v6_nets), default=None),
        "v6_slash48_units": v6_units,
    }


def admission_independence(entry: dict[str, Any]) -> dict[str, Any]:
    decision = entry.get("decision_record") or {}
    return asn_independence(
        decision.get("sources"), entry.get("asn"), decision.get("fetched_at"),
        decision.get("country_signals"), decision.get("ownership_signals"),
        prefixes=(*(entry.get("active_ipv4_prefixes") or []),
                  *(entry.get("active_ipv6_prefixes") or [])),
    )


def independence_failure(entry: dict[str, Any]) -> str | None:
    summary = admission_independence(entry)
    regional, owner = summary["regional"], summary["ownership"]
    if "CONFLICT" in (regional["status"], owner["status"]):
        return "conflicting_evidence_lineages"
    if summary["effective_independent_count"] < 2:
        return "insufficient_independent_families"
    if (regional["status"] != "CORROBORATED"
            or regional["values"] != [entry.get("regional_affiliation")]):
        return "insufficient_independent_regional_evidence"
    org = entry.get("organization")
    if (not isinstance(org, str) or owner["status"] != "CORROBORATED"
            or owner["values"] != [" ".join(org.casefold().split())]):
        return "insufficient_independent_ownership_evidence"
    return None


def validate_candidate_for_admission(
    entry: dict[str, Any],
    *,
    company_registry: dict[int, dict[str, str]],
    overlay_registry: dict[int, dict[str, str]],
    global_guard_asns: frozenset[int],
    now: datetime,
    max_asn_ipv4_ips: int = DEFAULT_MAX_ASN_IPV4_IPS,
    max_asn_protected_v4_ips: int = DEFAULT_MAX_ASN_PROTECTED_V4_IPS,
    min_ipv6_prefixlen: int = DEFAULT_MIN_IPV6_PREFIXLEN,
    max_asn_ipv6_slash48_units: int = DEFAULT_MAX_ASN_IPV6_SLASH48_UNITS,
    max_evidence_age_days: int = DEFAULT_MAX_EVIDENCE_AGE_DAYS,
) -> tuple[bool, str]:
    """Check whether a candidate satisfies all deterministic v42 admission gates."""
    asn = int(entry.get("asn") or 0)
    if asn <= 0 or asn > 4294967295:
        return False, "invalid_asn"
    if asn in company_registry or asn in overlay_registry:
        return False, "already_in_registry"
    try:
        validate_not_global_guard_asn(asn, context="auto-admission", guard_asns=global_guard_asns)
    except ValueError:
        return False, "global_guard_forbidden"

    if entry.get("lifecycle_status") != "AUTO_APPROVED":
        return False, f"lifecycle_{entry.get('lifecycle_status')}"

    rec_class = entry.get("recommended_class")
    if rec_class not in ALLOWED_ADMISSION_CLASSES:
        return False, f"unsupported_class_{rec_class}"

    if entry.get("evidence_status") != "SUFFICIENT":
        return False, f"evidence_{entry.get('evidence_status')}"
    if entry.get("ownership_confidence") != "HIGH":
        return False, f"ownership_conf_{entry.get('ownership_confidence')}"
    if entry.get("regional_confidence") != "HIGH":
        return False, f"regional_conf_{entry.get('regional_confidence')}"
    if entry.get("regional_affiliation") not in REGIONAL_COUNTRIES:
        return False, f"regional_aff_{entry.get('regional_affiliation')}"
    if entry.get("announcement_status") != "ACTIVE":
        return False, f"announcement_{entry.get('announcement_status')}"
    if rec_class in {"CORE_CORPORATE", "LOCAL_CLOUD"} and entry.get("false_direct_risk") != "LOW":
        return False, f"false_risk_{entry.get('false_direct_risk')}"

    decision = entry.get("decision_record") or {}
    if decision.get("rules_version") != RULES_VERSION:
        return False, f"rules_version_mismatch_{decision.get('rules_version')}"
    if decision.get("conflicts"):
        return False, "unresolved_conflicts"
    if decision.get("mandatory_source_errors"):
        return False, "mandatory_source_errors_present"
    if failure := independence_failure(entry):
        return False, failure

    fetched_at = _parse_iso_dt(decision.get("fetched_at") or entry.get("last_researched_at"))
    if fetched_at is None:
        return False, "stale_or_missing_evidence_timestamp"
    if fetched_at > now + timedelta(seconds=MAX_FUTURE_CLOCK_SKEW_SECONDS):
        return False, "future_evidence_timestamp"
    if (now - fetched_at) > timedelta(days=max_evidence_age_days):
        return False, "stale_or_missing_evidence_timestamp"

    cov = entry.get("coverage")
    if (
        not isinstance(cov, dict)
        or cov.get("uncovered_v4_ips") is None
        or cov.get("uncovered_v6_ips") is None
        or cov.get("coverage_missing")
    ):
        return False, "missing_or_incomplete_coverage_data"

    uncov_v4 = int(cov.get("uncovered_v4_ips") or 0)
    if uncov_v4 > max_asn_ipv4_ips:
        return False, f"exceeds_single_asn_ipv4_budget_{uncov_v4}"

    vols = _compute_prefix_volumes(
        entry.get("active_ipv4_prefixes") or [],
        entry.get("active_ipv6_prefixes") or [],
    )
    protected_v4 = max(int(cov.get("announced_v4_ips") or 0), vols["announced_v4_ips"])
    if rec_class in {"CORE_CORPORATE", "LOCAL_CLOUD"} and protected_v4 > max_asn_protected_v4_ips:
        return False, f"exceeds_single_asn_protected_ipv4_budget_{protected_v4}"

    if vols["v6_min_prefixlen"] is not None and vols["v6_min_prefixlen"] < min_ipv6_prefixlen:
        return False, f"ipv6_prefix_too_broad_/{vols['v6_min_prefixlen']}"
    if vols["v6_slash48_units"] > max_asn_ipv6_slash48_units:
        return False, f"exceeds_single_asn_ipv6_volume_{vols['v6_slash48_units']}"

    return True, "ok"


def compute_evidence_fingerprint(selected_entries: list[dict[str, Any]]) -> str:
    """Compute canonical SHA-256 fingerprint of selected candidates and their evidence."""
    payload = []
    for entry in sorted(selected_entries, key=lambda e: int(e.get("asn") or 0)):
        dec = entry.get("decision_record") or {}
        payload.append({
            "asn": int(entry.get("asn") or 0),
            "recommended_class": str(entry.get("recommended_class") or ""),
            "proposed_group": str(entry.get("proposed_group") or ""),
            "organization": str(entry.get("organization") or ""),
            "rules_version": str(dec.get("rules_version") or ""),
            "fetched_at": str(dec.get("fetched_at") or entry.get("last_researched_at") or ""),
            "sources": sorted(str(s) for s in (dec.get("sources") or [])),
            "country_signals": sorted((dec.get("country_signals") or []),
                                      key=lambda row: json.dumps(row, sort_keys=True)),
            "ownership_signals": sorted((dec.get("ownership_signals") or []),
                                        key=lambda row: json.dumps(row, sort_keys=True)),
            "active_ipv4_prefixes": sorted(str(p) for p in (entry.get("active_ipv4_prefixes") or [])),
            "active_ipv6_prefixes": sorted(str(p) for p in (entry.get("active_ipv6_prefixes") or [])),
        })
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _is_entry_evidence_fresh(
    entry: dict[str, Any],
    *,
    now: datetime,
    max_evidence_age_days: int = DEFAULT_MAX_EVIDENCE_AGE_DAYS,
) -> bool:
    dec = entry.get("decision_record") or {}
    if dec.get("rules_version") != RULES_VERSION:
        return False
    if dec.get("conflicts"):
        return False
    if dec.get("mandatory_source_errors"):
        return False
    if independence_failure(entry):
        return False
    fetched_at = _parse_iso_dt(dec.get("fetched_at") or entry.get("last_researched_at"))
    if fetched_at is None:
        return False
    if fetched_at > now + timedelta(seconds=MAX_FUTURE_CLOCK_SKEW_SECONDS):
        return False
    return (now - fetched_at) <= timedelta(days=max_evidence_age_days)


def plan_admission_batch(
    state: dict[str, Any],
    *,
    data_dir: Path = DATA_DIR,
    company_txt_path: Path = DEFAULT_COMPANY_TXT_PATH,
    max_batch_asns: int = DEFAULT_MAX_BATCH_ASNS,
    max_asn_ipv4_ips: int = DEFAULT_MAX_ASN_IPV4_IPS,
    max_batch_ipv4_ips: int = DEFAULT_MAX_BATCH_IPV4_IPS,
    max_asn_protected_v4_ips: int = DEFAULT_MAX_ASN_PROTECTED_V4_IPS,
    max_batch_protected_v4_ips: int = DEFAULT_MAX_BATCH_PROTECTED_V4_IPS,
    max_batch_ipv6_prefixes: int = DEFAULT_MAX_BATCH_IPV6_PREFIXES,
    min_ipv6_prefixlen: int = DEFAULT_MIN_IPV6_PREFIXLEN,
    max_asn_ipv6_slash48_units: int = DEFAULT_MAX_ASN_IPV6_SLASH48_UNITS,
    max_batch_ipv6_slash48_units: int = DEFAULT_MAX_BATCH_IPV6_SLASH48_UNITS,
    max_evidence_age_days: int = DEFAULT_MAX_EVIDENCE_AGE_DAYS,
    base_sha: str = "",
    allow_extended_batch: bool = False,
    branch: str = MANAGED_ADMISSION_BRANCH,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Select a bounded, deterministic batch of validated ASNs and compute registry diffs."""
    current = now or datetime.now(timezone.utc)
    tsv_path = data_dir / "geoip_RU_company_asns.tsv"
    policy_path = data_dir / "geoip_RU_company_asn_policy.tsv"
    guard_path = data_dir / "v41-global-infrastructure-asns.tsv"
    if not guard_path.is_file():
        guard_path = DEFAULT_GLOBAL_GUARD_PATH

    company_registry = read_company_registry(tsv_path, global_guard_path=guard_path)
    read_policy(policy_path, company_registry, global_guard_path=guard_path)
    overlay_registry = read_overlay_registry(OVERLAY_DEFAULT_PATH, global_guard_path=guard_path)
    global_guard_asns = load_global_guard_asns(guard_path)

    if max_batch_asns > DEFAULT_MAX_BATCH_ASNS and not allow_extended_batch:
        raise ValueError(f"max_batch_asns ({max_batch_asns}) exceeds hard limit {DEFAULT_MAX_BATCH_ASNS}")
    selected: list[dict[str, Any]] = []
    deferred: list[dict[str, Any]] = []
    evidence_diagnostics = {}
    batch_v4_ips = 0
    batch_protected_v4_ips = 0
    batch_v6_prefixes = 0
    batch_v6_slash48_units = 0

    for key in sorted((state.get("candidates") or {}).keys(), key=lambda x: int(x) if x.isdigit() else 0):
        entry = state["candidates"][key]
        if entry.get("lifecycle_status") != "AUTO_APPROVED":
            continue
        asn = int(entry["asn"])
        evidence_diagnostics[str(asn)] = admission_independence(entry)
        ok, reason = validate_candidate_for_admission(
            entry,
            company_registry=company_registry,
            overlay_registry=overlay_registry,
            global_guard_asns=global_guard_asns,
            now=current,
            max_asn_ipv4_ips=max_asn_ipv4_ips,
            max_asn_protected_v4_ips=max_asn_protected_v4_ips,
            min_ipv6_prefixlen=min_ipv6_prefixlen,
            max_asn_ipv6_slash48_units=max_asn_ipv6_slash48_units,
            max_evidence_age_days=max_evidence_age_days,
        )
        if not ok:
            deferred.append({"asn": asn, "reason": reason})
            continue

        cov = entry.get("coverage") or {}
        uncov_v4 = int(cov.get("uncovered_v4_ips") or 0)
        v6_count = len(entry.get("active_ipv6_prefixes") or [])
        vols = _compute_prefix_volumes(
            entry.get("active_ipv4_prefixes") or [],
            entry.get("active_ipv6_prefixes") or [],
        )
        protected_v4 = max(int(cov.get("announced_v4_ips") or 0), vols["announced_v4_ips"]) if entry.get("recommended_class") in {"CORE_CORPORATE", "LOCAL_CLOUD"} else 0
        v6_units = vols["v6_slash48_units"]

        if len(selected) >= max_batch_asns:
            deferred.append({"asn": asn, "reason": "batch_asn_cap_reached"})
            continue
        if batch_v4_ips + uncov_v4 > max_batch_ipv4_ips:
            deferred.append({"asn": asn, "reason": "batch_ipv4_cap_reached"})
            continue
        if protected_v4 and batch_protected_v4_ips + protected_v4 > max_batch_protected_v4_ips:
            deferred.append({"asn": asn, "reason": "batch_protected_ipv4_cap_reached"})
            continue
        if batch_v6_prefixes + v6_count > max_batch_ipv6_prefixes:
            deferred.append({"asn": asn, "reason": "batch_ipv6_cap_reached"})
            continue
        if batch_v6_slash48_units + v6_units > max_batch_ipv6_slash48_units:
            deferred.append({"asn": asn, "reason": "batch_ipv6_volume_cap_reached"})
            continue

        batch_v4_ips += uncov_v4
        batch_protected_v4_ips += protected_v4
        batch_v6_prefixes += v6_count
        batch_v6_slash48_units += v6_units
        selected.append(entry)

    orig_tsv = tsv_path.read_text(encoding="utf-8")
    orig_txt = company_txt_path.read_text(encoding="utf-8")
    orig_pol = policy_path.read_text(encoding="utf-8")

    new_tsv_lines: list[str] = []
    new_pol_lines: list[str] = []
    for entry in selected:
        asn = int(entry["asn"])
        group = _sanitize_tsv_field(entry.get("proposed_group") or f"AS{asn}")
        entity = _sanitize_tsv_field(entry.get("organization") or f"AS{asn}")
        evidence_url = _canonical_evidence_url(asn, entry)
        rec_class = entry["recommended_class"]
        pol_class = _policy_class_for_tsv(rec_class)
        pol_note = _policy_note_for_class(rec_class)

        new_tsv_lines.append(f"AS{asn}\t{group}\t{entity}\t{evidence_url}")
        new_pol_lines.append(f"AS{asn}\t{pol_class}\t{group}\t{pol_note}")

    def _append_lines(original: str, additions: list[str]) -> str:
        if not additions:
            return original
        base = original.rstrip("\r\n") + "\n"
        return base + "\n".join(additions) + "\n"

    updated_tsv = _append_lines(orig_tsv, new_tsv_lines)
    updated_txt = _append_lines(orig_txt, new_tsv_lines)
    updated_pol = _append_lines(orig_pol, new_pol_lines)

    diffs = {}
    for label, before, after in [
        ("geoip_RU_company_asns.tsv", orig_tsv, updated_tsv),
        ("geoip_RU_company_asns.txt", orig_txt, updated_txt),
        ("geoip_RU_company_asn_policy.tsv", orig_pol, updated_pol),
    ]:
        if before != after:
            diffs[label] = "".join(
                difflib.unified_diff(
                    before.splitlines(keepends=True),
                    after.splitlines(keepends=True),
                    fromfile=f"a/{label}",
                    tofile=f"b/{label}",
                )
            )

    fingerprint = compute_evidence_fingerprint(selected) if selected else ""
    batch_id = f"adm-{current.strftime('%Y%m%dT%H%M%SZ')}-{fingerprint[:12]}" if selected else ""

    return {
        "has_changes": bool(selected),
        "batch_id": batch_id,
        "evidence_fingerprint": fingerprint,
        "base_sha": base_sha,
        "branch": branch,
        "created_at": current.isoformat(),
        "selected_asns": [int(e["asn"]) for e in selected],
        "admission_classes": {str(int(e["asn"])): str(e["recommended_class"]) for e in selected},
        "selected_entries": selected,
        "source_independence": evidence_diagnostics,
        "deferred": deferred,
        "batch_uncovered_v4_ips": batch_v4_ips,
        "batch_protected_v4_ips": batch_protected_v4_ips,
        "batch_v6_prefixes": batch_v6_prefixes,
        "batch_v6_slash48_units": batch_v6_slash48_units,
        "updated_files": {
            "tsv": updated_tsv,
            "txt": updated_txt,
            "policy": updated_pol,
        },
        "diffs": diffs,
    }


def apply_admission_plan(
    plan: dict[str, Any],
    state: dict[str, Any],
    *,
    data_dir: Path = DATA_DIR,
    company_txt_path: Path = DEFAULT_COMPANY_TXT_PATH,
    state_path: Path | None = None,
    now: datetime | None = None,
) -> str:
    """Atomically write validated registry changes and transition state to VALIDATION_PENDING."""
    current = now or datetime.now(timezone.utc)
    now_iso = current.isoformat()
    next_check_iso = (current + timedelta(hours=6)).isoformat()

    if not plan["has_changes"]:
        changed_deferred = False
        for item in plan.get("deferred") or []:
            if item["reason"].startswith("exceeds_single_asn_ipv4_budget"):
                key = str(item["asn"])
                if key in (state.get("candidates") or {}):
                    state["candidates"][key]["lifecycle_status"] = "VALIDATION_FAILED"
                    state["candidates"][key]["deferred_reason"] = item["reason"]
                    state["candidates"][key]["state_changed_at"] = now_iso
                    state["candidates"][key]["next_recheck_at"] = (current + timedelta(days=1)).isoformat()
                    changed_deferred = True
        if changed_deferred and state_path is not None:
            save_research_state(state_path, state)
        return ""

    tsv_path = data_dir / "geoip_RU_company_asns.tsv"
    policy_path = data_dir / "geoip_RU_company_asn_policy.tsv"
    guard_path = data_dir / "v41-global-infrastructure-asns.tsv"
    if not guard_path.is_file():
        guard_path = DEFAULT_GLOBAL_GUARD_PATH

    # Recheck lineage immediately before any registry mutation, including
    # callers reusing a saved plan. This is not a new admission/merge pathway.
    selected = plan.get("selected_entries") or []
    if not selected or [int(e["asn"]) for e in selected] != plan["selected_asns"]:
        raise ValueError("missing admission evidence")
    for entry in selected:
        decision = entry.get("decision_record") or {}
        if decision.get("rules_version") != RULES_VERSION or independence_failure(entry):
            raise ValueError("invalid admission evidence lineage")
    if plan.get("evidence_fingerprint") != compute_evidence_fingerprint(selected):
        raise ValueError("admission evidence fingerprint mismatch")

    atomic_write(tsv_path, plan["updated_files"]["tsv"])
    atomic_write(company_txt_path, plan["updated_files"]["txt"])
    atomic_write(policy_path, plan["updated_files"]["policy"])

    # Verify post-write registry and policy invariants immediately
    reg = read_company_registry(tsv_path, global_guard_path=guard_path)
    read_policy(policy_path, reg, global_guard_path=guard_path)
    txt_reg = read_company_registry(company_txt_path, global_guard_path=guard_path)
    if reg != txt_reg:
        raise ValueError("Synchronization mismatch between geoip_RU_company_asns.tsv and geoip_RU_company_asns.txt")

    batch_id = str(plan.get("batch_id") or "")
    if not batch_id:
        fp = str(plan.get("evidence_fingerprint") or compute_evidence_fingerprint(plan.get("selected_entries") or []))
        batch_id = f"adm-{current.strftime('%Y%m%dT%H%M%SZ')}-{fp[:12]}"

    batches = state.setdefault("admission_batches", {})
    batches[batch_id] = {
        "batch_id": batch_id,
        "asns": [int(a) for a in plan["selected_asns"]],
        "admission_classes": dict(plan.get("admission_classes") or {}),
        "branch": str(plan.get("branch") or MANAGED_ADMISSION_BRANCH),
        "pr_number": None,
        "pr_url": "",
        "head_sha": "",
        "base_sha": str(plan.get("base_sha") or ""),
        "evidence_fingerprint": str(plan.get("evidence_fingerprint") or ""),
        "created_at": str(plan.get("created_at") or now_iso),
        "updated_at": now_iso,
        "status": "VALIDATION_PENDING",
        "ci_status": "NOT_STARTED",
        "ci_checks": {},
        "auto_merge_enabled": False,
        "merge_sha": "",
        "publication_status": "NOT_STARTED",
        "published_snapshot_tag": "",
        "published_at": "",
        "error_reasons": [],
        "next_check_at": next_check_iso,
    }

    for asn in plan["selected_asns"]:
        key = str(asn)
        if key in (state.get("candidates") or {}):
            cand = state["candidates"][key]
            cand["lifecycle_status"] = "VALIDATION_PENDING"
            cand["admission_batch_id"] = batch_id
            cand["state_changed_at"] = now_iso
            cand["next_recheck_at"] = next_check_iso

    for item in plan["deferred"]:
        if item["reason"].startswith("exceeds_single_asn_ipv4_budget"):
            key = str(item["asn"])
            if key in (state.get("candidates") or {}):
                state["candidates"][key]["lifecycle_status"] = "VALIDATION_FAILED"
                state["candidates"][key]["deferred_reason"] = item["reason"]
                state["candidates"][key]["state_changed_at"] = now_iso
                state["candidates"][key]["next_recheck_at"] = (current + timedelta(days=1)).isoformat()

    save_research_state(state_path, state)
    return batch_id


def _append_unique_error(batch: dict[str, Any], reason: str) -> None:
    if not reason:
        return
    reasons = batch.setdefault("error_reasons", [])
    if reason not in reasons:
        reasons.append(reason)


def record_validation_outcome(
    state: dict[str, Any],
    batch_id: str,
    *,
    passed: bool,
    error_reason: str = "",
    state_path: Path | None = None,
    now: datetime | None = None,
) -> None:
    """Record local pre-PR validation gate outcome for an admission batch."""
    current = now or datetime.now(timezone.utc)
    now_iso = current.isoformat()
    batches = state.setdefault("admission_batches", {})
    batch = batches.get(batch_id)
    if not isinstance(batch, dict):
        return
    new_status = "ADMISSION_PLANNED" if passed else "VALIDATION_FAILED"
    next_at = (current + timedelta(hours=6 if passed else 24)).isoformat()
    batch["status"] = new_status
    batch["updated_at"] = now_iso
    batch["next_check_at"] = next_at
    if not passed and error_reason:
        _append_unique_error(batch, error_reason)
    cands = state.get("candidates") or {}
    for asn in batch.get("asns") or []:
        cand = cands.get(str(asn))
        if isinstance(cand, dict):
            cand["lifecycle_status"] = new_status
            cand["state_changed_at"] = now_iso
            cand["next_recheck_at"] = next_at
            if not passed and error_reason:
                cand["deferred_reason"] = error_reason
    if state_path is not None:
        save_research_state(state_path, state)


def record_authorization_blocked(
    state: dict[str, Any],
    *,
    batch_id: str | None = None,
    plan: dict[str, Any] | None = None,
    reason: str = "missing_auto_admission_token",
    state_path: Path | None = None,
    now: datetime | None = None,
) -> str:
    """Preserve candidates and plan as BLOCKED_AUTHORIZATION without creating a PR."""
    current = now or datetime.now(timezone.utc)
    now_iso = current.isoformat()
    next_at = (current + timedelta(days=1)).isoformat()
    batches = state.setdefault("admission_batches", {})
    cands = state.get("candidates") or {}

    target_batch_id = batch_id or ""
    if target_batch_id and isinstance(batches.get(target_batch_id), dict):
        batch = batches[target_batch_id]
        batch["status"] = "BLOCKED_AUTHORIZATION"
        batch["updated_at"] = now_iso
        batch["next_check_at"] = next_at
        _append_unique_error(batch, reason)
        asns = batch.get("asns") or []
    elif plan and plan.get("has_changes"):
        target_batch_id = str(plan.get("batch_id") or "")
        if not target_batch_id:
            fp = str(plan.get("evidence_fingerprint") or compute_evidence_fingerprint(plan.get("selected_entries") or []))
            target_batch_id = f"adm-{current.strftime('%Y%m%dT%H%M%SZ')}-{fp[:12]}"
        asns = [int(a) for a in plan["selected_asns"]]
        batches[target_batch_id] = {
            "batch_id": target_batch_id,
            "asns": asns,
            "admission_classes": dict(plan.get("admission_classes") or {}),
            "branch": str(plan.get("branch") or MANAGED_ADMISSION_BRANCH),
            "pr_number": None,
            "pr_url": "",
            "head_sha": "",
            "base_sha": str(plan.get("base_sha") or ""),
            "evidence_fingerprint": str(plan.get("evidence_fingerprint") or ""),
            "created_at": str(plan.get("created_at") or now_iso),
            "updated_at": now_iso,
            "status": "BLOCKED_AUTHORIZATION",
            "ci_status": "NOT_STARTED",
            "ci_checks": {},
            "auto_merge_enabled": False,
            "merge_sha": "",
            "publication_status": "NOT_STARTED",
            "published_snapshot_tag": "",
            "published_at": "",
            "error_reasons": [reason] if reason else [],
            "next_check_at": next_at,
        }
    else:
        asns = []

    for asn in asns:
        cand = cands.get(str(asn))
        if isinstance(cand, dict):
            cand["lifecycle_status"] = "BLOCKED_AUTHORIZATION"
            cand["admission_batch_id"] = target_batch_id
            cand["deferred_reason"] = reason
            cand["state_changed_at"] = now_iso
            cand["next_recheck_at"] = next_at

    if state_path is not None:
        save_research_state(state_path, state)
    return target_batch_id


def rollback_uncreated_pr(
    state: dict[str, Any],
    batch_id: str,
    *,
    reason: str,
    is_auth_error: bool = False,
    max_evidence_age_days: int = DEFAULT_MAX_EVIDENCE_AGE_DAYS,
    state_path: Path | None = None,
    now: datetime | None = None,
) -> None:
    """Roll back candidates when git push or gh pr create fails; never leave in PR_PENDING."""
    current = now or datetime.now(timezone.utc)
    now_iso = current.isoformat()
    if is_auth_error:
        record_authorization_blocked(state, batch_id=batch_id, reason=reason, state_path=state_path, now=current)
        return

    batches = state.setdefault("admission_batches", {})
    batch = batches.get(batch_id)
    if not isinstance(batch, dict):
        return
    batch["status"] = "PUSH_OR_PR_FAILED"
    batch["updated_at"] = now_iso
    batch["next_check_at"] = (current + timedelta(hours=6)).isoformat()
    _append_unique_error(batch, reason)

    cands = state.get("candidates") or {}
    for asn in batch.get("asns") or []:
        cand = cands.get(str(asn))
        if not isinstance(cand, dict):
            continue
        fresh = _is_entry_evidence_fresh(cand, now=current, max_evidence_age_days=max_evidence_age_days)
        cand["lifecycle_status"] = "AUTO_APPROVED" if fresh else "RECHECK_PENDING"
        cand["deferred_reason"] = reason
        cand["state_changed_at"] = now_iso
        cand["next_recheck_at"] = now_iso
        cand.pop("admission_batch_id", None)
    if state_path is not None:
        save_research_state(state_path, state)


def record_pr_created(
    state: dict[str, Any],
    batch_id: str,
    *,
    pr_number: int,
    pr_url: str,
    head_sha: str,
    base_sha: str,
    auto_merge_enabled: bool = False,
    state_path: Path | None = None,
    now: datetime | None = None,
) -> None:
    """Record confirmed PR creation with exact head/base SHA binding."""
    if pr_number <= 0:
        raise ValueError(f"Invalid pr_number: {pr_number}")
    if not _SHA40_RE.fullmatch(head_sha) or not _SHA40_RE.fullmatch(base_sha):
        raise ValueError("head_sha and base_sha must be 40-char lowercase hex SHAs")

    current = now or datetime.now(timezone.utc)
    now_iso = current.isoformat()
    next_at = (current + timedelta(days=1)).isoformat()
    batches = state.setdefault("admission_batches", {})
    batch = batches.get(batch_id)
    if not isinstance(batch, dict):
        raise ValueError(f"Unknown admission batch: {batch_id}")

    batch["pr_number"] = int(pr_number)
    batch["pr_url"] = str(pr_url)
    batch["head_sha"] = head_sha
    batch["base_sha"] = base_sha
    batch["auto_merge_enabled"] = bool(auto_merge_enabled)
    batch["ci_status"] = "PENDING"
    batch["status"] = "PR_CREATED"
    batch["updated_at"] = now_iso
    batch["next_check_at"] = next_at

    cands = state.get("candidates") or {}
    for asn in batch.get("asns") or []:
        cand = cands.get(str(asn))
        if isinstance(cand, dict):
            cand["lifecycle_status"] = "PR_CREATED"
            cand["admission_batch_id"] = batch_id
            cand["pr_number"] = int(pr_number)
            cand["state_changed_at"] = now_iso
            cand["next_recheck_at"] = next_at

    if state_path is not None:
        save_research_state(state_path, state)


def mark_admitted_from_registries(
    state: dict[str, Any],
    *,
    data_dir: Path = DATA_DIR,
    state_path: Path | None = None,
    publication_confirmed: bool | None = None,
    published_snapshot_tag: str = "",
    now: datetime | None = None,
) -> list[int]:
    """Transition candidates present in production registries to ADMITTED / PUBLICATION_PENDING / PUBLISHED."""
    current_dt = now or datetime.now(timezone.utc)
    current = current_dt.isoformat()
    guard_path = data_dir / "v41-global-infrastructure-asns.tsv"
    if not guard_path.is_file():
        guard_path = DEFAULT_GLOBAL_GUARD_PATH
    reg = read_company_registry(data_dir / "geoip_RU_company_asns.tsv", global_guard_path=guard_path)
    overlay = read_overlay_registry(OVERLAY_DEFAULT_PATH, global_guard_path=guard_path)
    known = set(reg) | set(overlay)
    marked: list[int] = []
    for key, entry in (state.get("candidates") or {}).items():
        try:
            asn = int(key)
        except ValueError:
            continue
        if asn not in known:
            continue
        cur_status = entry.get("lifecycle_status")
        if publication_confirmed is True:
            if cur_status != "PUBLISHED":
                entry["lifecycle_status"] = "PUBLISHED"
                entry["publication_status"] = "PUBLISHED"
                entry["admitted_at"] = entry.get("admitted_at") or current
                entry["published_at"] = current
                if published_snapshot_tag:
                    entry["published_snapshot_tag"] = published_snapshot_tag
                entry["state_changed_at"] = current
                marked.append(asn)
        elif publication_confirmed is False:
            if cur_status not in {"PUBLICATION_PENDING", "PUBLISHED"}:
                entry["lifecycle_status"] = "PUBLICATION_PENDING"
                entry["publication_status"] = "PUBLICATION_PENDING"
                entry["admitted_at"] = entry.get("admitted_at") or current
                entry["state_changed_at"] = current
                entry["next_recheck_at"] = (current_dt + timedelta(hours=6)).isoformat()
                marked.append(asn)
        else:
            if cur_status not in {"ADMITTED", "PUBLICATION_PENDING", "PUBLISHED"}:
                entry["lifecycle_status"] = "ADMITTED"
                entry["publication_status"] = "PUBLICATION_PENDING"
                entry["admitted_at"] = current
                entry["state_changed_at"] = current
                entry["next_recheck_at"] = (current_dt + timedelta(hours=6)).isoformat()
                marked.append(asn)
    if marked and state_path is not None:
        save_research_state(state_path, state)
    return sorted(marked)


def _evaluate_pr_checks(pr: dict[str, Any]) -> tuple[str, dict[str, str], list[str]]:
    """Classify PR statusCheckRollup against REQUIRED_PR_CHECKS."""
    raw_rollup = pr.get("statusCheckRollup") or pr.get("checks") or []
    checks: dict[str, str] = {}
    for item in raw_rollup:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or item.get("context") or "").strip()
        if not name:
            continue
        status = str(item.get("status") or "").upper()
        conclusion = str(item.get("conclusion") or item.get("state") or "").upper()
        if conclusion in {"SUCCESS", "NEUTRAL", "SKIPPED"}:
            checks[name] = "SUCCESS"
        elif conclusion in {"FAILURE", "TIMED_OUT", "ACTION_REQUIRED", "STARTUP_FAILURE", "CANCELLED", "ERROR"}:
            checks[name] = conclusion
        elif status in {"QUEUED", "IN_PROGRESS", "WAITING", "PENDING", "REQUESTED"} or conclusion == "PENDING":
            checks[name] = "PENDING"
        elif status == "COMPLETED" and conclusion:
            checks[name] = conclusion
        else:
            checks[name] = "PENDING"

    failed = [name for name, st in checks.items() if st in {"FAILURE", "TIMED_OUT", "ACTION_REQUIRED", "STARTUP_FAILURE", "CANCELLED", "ERROR"}]
    if failed:
        return "FAILED", checks, sorted(failed)

    missing_or_pending = [req for req in REQUIRED_PR_CHECKS if checks.get(req) != "SUCCESS"]
    if not checks or missing_or_pending or any(st == "PENDING" for st in checks.values()):
        return "PENDING", checks, []

    return "SUCCESS", checks, []


def _is_merge_published(
    merge_sha: str,
    *,
    published_manifest: dict[str, Any] | None,
    published_release_confirmed: bool,
    is_ancestor_fn: Callable[[str, str], bool] | None,
) -> bool:
    if not published_release_confirmed or not published_manifest or not merge_sha:
        return False
    src_commit = str(published_manifest.get("source_commit") or "")
    if not _SHA40_RE.fullmatch(src_commit):
        return False
    if merge_sha == src_commit:
        return True
    if is_ancestor_fn is not None:
        return bool(is_ancestor_fn(merge_sha, src_commit))
    return False


def reconcile_admission_state(
    state: dict[str, Any],
    *,
    github_prs: list[dict[str, Any]],
    current_main_sha: str,
    data_dir: Path = DATA_DIR,
    published_manifest: dict[str, Any] | None = None,
    published_release_confirmed: bool = False,
    published_snapshot_tag: str = "",
    is_ancestor_fn: Callable[[str, str], bool] | None = None,
    has_valid_token: bool = True,
    token_error: str = "",
    max_evidence_age_days: int = DEFAULT_MAX_EVIDENCE_AGE_DAYS,
    state_path: Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Reconcile incomplete admission batches and candidates with actual GitHub PR & publication state."""
    current = now or datetime.now(timezone.utc)
    now_iso = current.isoformat()
    guard_path = data_dir / "v41-global-infrastructure-asns.tsv"
    if not guard_path.is_file():
        guard_path = DEFAULT_GLOBAL_GUARD_PATH
    company_reg = read_company_registry(data_dir / "geoip_RU_company_asns.tsv", global_guard_path=guard_path)
    overlay_reg = read_overlay_registry(OVERLAY_DEFAULT_PATH, global_guard_path=guard_path)
    known_main = set(company_reg) | set(overlay_reg)

    pr_by_number: dict[int, dict[str, Any]] = {}
    open_managed_pr: dict[str, Any] | None = None
    for pr in github_prs:
        if not isinstance(pr, dict) or not pr.get("number"):
            continue
        num = int(pr["number"])
        pr_by_number[num] = pr
        if str(pr.get("state") or "").upper() == "OPEN" and str(pr.get("headRefName") or MANAGED_ADMISSION_BRANCH) == MANAGED_ADMISSION_BRANCH:
            if open_managed_pr is None or num > int(open_managed_pr.get("number") or 0):
                open_managed_pr = pr

    batches = state.setdefault("admission_batches", {})
    cands = state.get("candidates") or {}

    actions: list[dict[str, Any]] = []
    requeued_asns: list[int] = []
    recheck_asns: list[int] = []
    published_asns: list[int] = []
    publication_pending_asns: list[int] = []
    active_pr_locked = False
    lock_reason = ""
    needs_replan_on_new_base = False
    mutated = False

    def _requeue_asn(asn: int, *, reason: str, force_recheck: bool = False) -> None:
        nonlocal mutated
        cand = cands.get(str(asn))
        if not isinstance(cand, dict):
            return
        fresh = (not force_recheck) and _is_entry_evidence_fresh(cand, now=current, max_evidence_age_days=max_evidence_age_days)
        new_st = "AUTO_APPROVED" if fresh else "RECHECK_PENDING"
        cand["lifecycle_status"] = new_st
        cand["deferred_reason"] = reason
        cand["state_changed_at"] = now_iso
        cand["next_recheck_at"] = now_iso
        cand.pop("admission_batch_id", None)
        cand.pop("pr_number", None)
        if new_st == "AUTO_APPROVED":
            requeued_asns.append(asn)
        else:
            recheck_asns.append(asn)
        mutated = True

    active_batch_asns: set[int] = set()
    for batch_id in sorted(batches):
        batch = batches[batch_id]
        if not isinstance(batch, dict):
            continue
        b_status = str(batch.get("status") or "")
        asns = [int(a) for a in (batch.get("asns") or [])]

        if b_status in {"PUBLISHED", "REQUEUED_NO_PR", "REQUEUED_PR_MISSING", "CLOSED_WITHOUT_MERGE", "SUPERSEDED_REQUEUED", "PUSH_OR_PR_FAILED"}:
            continue

        if b_status == "BLOCKED_AUTHORIZATION":
            if has_valid_token:
                batch["status"] = "SUPERSEDED_REQUEUED"
                batch["updated_at"] = now_iso
                for asn in asns:
                    _requeue_asn(asn, reason="authorization_restored")
                actions.append({"batch_id": batch_id, "action": "requeue_after_auth_restored", "asns": asns})
                mutated = True
            else:
                _append_unique_error(batch, token_error or "authorization_blocked")
                batch["updated_at"] = now_iso
                batch["next_check_at"] = (current + timedelta(days=1)).isoformat()
                mutated = True
            continue

        if b_status in {"VALIDATION_PENDING", "ADMISSION_PLANNED"} and not batch.get("pr_number"):
            batch["status"] = "REQUEUED_NO_PR"
            batch["updated_at"] = now_iso
            _append_unique_error(batch, "pr_not_created")
            for asn in asns:
                _requeue_asn(asn, reason="pr_not_created")
            actions.append({"batch_id": batch_id, "action": "requeue_uncreated_pr", "asns": asns})
            continue

        if b_status in {"ADMITTED", "PUBLICATION_PENDING"}:
            merge_sha = str(batch.get("merge_sha") or "")
            pub_ok = _is_merge_published(
                merge_sha,
                published_manifest=published_manifest,
                published_release_confirmed=published_release_confirmed,
                is_ancestor_fn=is_ancestor_fn,
            )
            if pub_ok and all(asn in known_main for asn in asns):
                batch["status"] = "PUBLISHED"
                batch["publication_status"] = "PUBLISHED"
                batch["published_at"] = now_iso
                if published_snapshot_tag:
                    batch["published_snapshot_tag"] = published_snapshot_tag
                batch["updated_at"] = now_iso
                for asn in asns:
                    cand = cands.get(str(asn))
                    if isinstance(cand, dict):
                        cand["lifecycle_status"] = "PUBLISHED"
                        cand["publication_status"] = "PUBLISHED"
                        cand["published_at"] = now_iso
                        if published_snapshot_tag:
                            cand["published_snapshot_tag"] = published_snapshot_tag
                        cand["state_changed_at"] = now_iso
                    published_asns.append(asn)
                actions.append({"batch_id": batch_id, "action": "confirmed_published", "asns": asns})
                mutated = True
            else:
                batch["status"] = "PUBLICATION_PENDING"
                batch["publication_status"] = "PUBLICATION_PENDING"
                batch["next_check_at"] = (current + timedelta(hours=6)).isoformat()
                batch["updated_at"] = now_iso
                for asn in asns:
                    cand = cands.get(str(asn))
                    if isinstance(cand, dict) and cand.get("lifecycle_status") != "PUBLICATION_PENDING":
                        cand["lifecycle_status"] = "PUBLICATION_PENDING"
                        cand["publication_status"] = "PUBLICATION_PENDING"
                        cand["state_changed_at"] = now_iso
                        cand["next_recheck_at"] = (current + timedelta(hours=6)).isoformat()
                        mutated = True
                    publication_pending_asns.append(asn)
            continue

        pr_num = batch.get("pr_number")
        pr = pr_by_number.get(int(pr_num)) if pr_num else None
        if pr is None:
            batch["status"] = "REQUEUED_PR_MISSING"
            batch["updated_at"] = now_iso
            _append_unique_error(batch, "pr_missing_on_github")
            for asn in asns:
                _requeue_asn(asn, reason="pr_missing_on_github")
            actions.append({"batch_id": batch_id, "action": "requeue_missing_pr", "asns": asns})
            continue

        pr_state = str(pr.get("state") or "").upper()
        if pr_state == "OPEN":
            active_batch_asns.update(asns)
            pr_head = str(pr.get("headRefOid") or "")
            pr_base = str(pr.get("baseRefOid") or "")
            if batch.get("head_sha") and pr_head and pr_head != batch["head_sha"]:
                _append_unique_error(batch, "head_sha_mismatch")
                active_pr_locked = True
                lock_reason = lock_reason or "head_sha_mismatch"

            ci_state, checks_map, failed_checks = _evaluate_pr_checks(pr)
            batch["ci_checks"] = checks_map
            batch["updated_at"] = now_iso

            if ci_state == "FAILED":
                batch["ci_status"] = "FAILED"
                batch["status"] = "CI_FAILED"
                batch["next_check_at"] = (current + timedelta(days=1)).isoformat()
                _append_unique_error(batch, f"ci_failed:{','.join(failed_checks)}")
                for asn in asns:
                    cand = cands.get(str(asn))
                    if isinstance(cand, dict):
                        fresh = _is_entry_evidence_fresh(cand, now=current, max_evidence_age_days=max_evidence_age_days)
                        cand["lifecycle_status"] = "CI_FAILED" if fresh else "RECHECK_PENDING"
                        cand["deferred_reason"] = f"ci_failed:{','.join(failed_checks)}"
                        cand["state_changed_at"] = now_iso
                        cand["next_recheck_at"] = now_iso if not fresh else (current + timedelta(days=1)).isoformat()
                actions.append({"batch_id": batch_id, "action": "ci_failed", "failed_checks": failed_checks})
                mutated = True
            elif ci_state == "PENDING":
                batch["ci_status"] = "PENDING"
                batch["status"] = "CI_PENDING"
                batch["next_check_at"] = (current + timedelta(hours=1)).isoformat()
                active_pr_locked = True
                lock_reason = lock_reason or "ci_in_progress"
                for asn in asns:
                    cand = cands.get(str(asn))
                    if isinstance(cand, dict):
                        cand["lifecycle_status"] = "CI_PENDING"
                        cand["state_changed_at"] = now_iso
                        cand["next_recheck_at"] = (current + timedelta(hours=1)).isoformat()
                actions.append({"batch_id": batch_id, "action": "wait_ci_pending", "pr_number": pr_num})
                mutated = True
            else:
                batch["ci_status"] = "SUCCESS"
                batch["status"] = "MERGE_PENDING"
                batch["next_check_at"] = (current + timedelta(hours=1)).isoformat()
                if pr.get("autoMergeRequest"):
                    active_pr_locked = True
                    lock_reason = lock_reason or "auto_merge_in_progress"
                for asn in asns:
                    cand = cands.get(str(asn))
                    if isinstance(cand, dict):
                        cand["lifecycle_status"] = "MERGE_PENDING"
                        cand["state_changed_at"] = now_iso
                        cand["next_recheck_at"] = (current + timedelta(hours=1)).isoformat()
                actions.append({"batch_id": batch_id, "action": "merge_pending", "pr_number": pr_num})
                mutated = True

            if current_main_sha and pr_base and pr_base != current_main_sha and not active_pr_locked:
                needs_replan_on_new_base = True
                _append_unique_error(batch, "base_sha_changed")

        elif pr_state == "CLOSED":
            batch["status"] = "CLOSED_WITHOUT_MERGE"
            batch["updated_at"] = now_iso
            _append_unique_error(batch, "pr_closed_without_merge")
            for asn in asns:
                _requeue_asn(asn, reason="pr_closed_without_merge", force_recheck=True)
            actions.append({"batch_id": batch_id, "action": "recheck_closed_pr", "asns": asns})

        elif pr_state == "MERGED":
            merge_commit = pr.get("mergeCommit") or {}
            merge_sha = str(merge_commit.get("oid") or pr.get("merge_commit_sha") or "")
            batch["merge_sha"] = merge_sha
            batch["updated_at"] = now_iso
            missing_in_main = [asn for asn in asns if asn not in known_main]
            if missing_in_main:
                batch["status"] = "RECHECK_PENDING"
                _append_unique_error(batch, "merged_pr_missing_from_main")
                for asn in missing_in_main:
                    _requeue_asn(asn, reason="merged_pr_missing_from_main", force_recheck=True)
            pub_ok = _is_merge_published(
                merge_sha,
                published_manifest=published_manifest,
                published_release_confirmed=published_release_confirmed,
                is_ancestor_fn=is_ancestor_fn,
            )
            present_asns = [asn for asn in asns if asn in known_main]
            if present_asns and pub_ok:
                batch["status"] = "PUBLISHED"
                batch["publication_status"] = "PUBLISHED"
                batch["published_at"] = now_iso
                if published_snapshot_tag:
                    batch["published_snapshot_tag"] = published_snapshot_tag
                for asn in present_asns:
                    cand = cands.get(str(asn))
                    if isinstance(cand, dict):
                        cand["lifecycle_status"] = "PUBLISHED"
                        cand["publication_status"] = "PUBLISHED"
                        cand["admitted_at"] = cand.get("admitted_at") or now_iso
                        cand["published_at"] = now_iso
                        if published_snapshot_tag:
                            cand["published_snapshot_tag"] = published_snapshot_tag
                        cand["state_changed_at"] = now_iso
                    published_asns.append(asn)
                actions.append({"batch_id": batch_id, "action": "merged_and_published", "asns": present_asns})
                mutated = True
            elif present_asns:
                batch["status"] = "PUBLICATION_PENDING"
                batch["publication_status"] = "PUBLICATION_PENDING"
                batch["next_check_at"] = (current + timedelta(hours=6)).isoformat()
                for asn in present_asns:
                    cand = cands.get(str(asn))
                    if isinstance(cand, dict):
                        cand["lifecycle_status"] = "PUBLICATION_PENDING"
                        cand["publication_status"] = "PUBLICATION_PENDING"
                        cand["admitted_at"] = cand.get("admitted_at") or now_iso
                        cand["state_changed_at"] = now_iso
                        cand["next_recheck_at"] = (current + timedelta(hours=6)).isoformat()
                    publication_pending_asns.append(asn)
                actions.append({"batch_id": batch_id, "action": "merged_publication_pending", "asns": present_asns})
                mutated = True

    # Reconcile any orphaned/legacy candidates stuck in pre-merge statuses without a matching active batch
    for key, cand in cands.items():
        if not isinstance(cand, dict):
            continue
        try:
            asn = int(key)
        except ValueError:
            continue
        if asn in active_batch_asns:
            continue
        st = str(cand.get("lifecycle_status") or "")
        if st in ACTIVE_PR_STATUSES:
            if asn in known_main:
                cand["lifecycle_status"] = "PUBLISHED" if published_release_confirmed else "PUBLICATION_PENDING"
                cand["publication_status"] = cand["lifecycle_status"]
                cand["admitted_at"] = cand.get("admitted_at") or now_iso
                cand["state_changed_at"] = now_iso
                if published_release_confirmed:
                    published_asns.append(asn)
                else:
                    publication_pending_asns.append(asn)
                mutated = True
            elif open_managed_pr is None:
                _requeue_asn(asn, reason=f"orphaned_{st.lower()}")
                actions.append({"batch_id": "", "action": "requeue_orphaned_candidate", "asns": [asn]})

    if mutated and state_path is not None:
        save_research_state(state_path, state)

    return {
        "actions": actions,
        "active_pr_locked": active_pr_locked,
        "lock_reason": lock_reason,
        "needs_replan_on_new_base": needs_replan_on_new_base,
        "requeued_asns": sorted(set(requeued_asns)),
        "recheck_asns": sorted(set(recheck_asns)),
        "published_asns": sorted(set(published_asns)),
        "publication_pending_asns": sorted(set(publication_pending_asns)),
        "open_managed_pr": open_managed_pr,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=DATA_DIR)
    parser.add_argument("--company-txt", type=Path, default=DEFAULT_COMPANY_TXT_PATH)
    parser.add_argument("--state", type=Path, default=DEFAULT_STATE_PATH)
    parser.add_argument("--max-batch-asns", type=int, default=DEFAULT_MAX_BATCH_ASNS)
    parser.add_argument("--max-asn-ipv4-ips", type=int, default=DEFAULT_MAX_ASN_IPV4_IPS)
    parser.add_argument("--max-batch-ipv4-ips", type=int, default=DEFAULT_MAX_BATCH_IPV4_IPS)
    parser.add_argument("--max-batch-ipv6-prefixes", type=int, default=DEFAULT_MAX_BATCH_IPV6_PREFIXES)
    parser.add_argument("--max-evidence-age-days", type=int, default=DEFAULT_MAX_EVIDENCE_AGE_DAYS)
    parser.add_argument("--apply", action="store_true", help="Write registry changes and update research state")
    parser.add_argument("--dry-run", action="store_true", help="Compute plan and diff without mutating files")
    parser.add_argument("--mark-admitted", action="store_true", help="Sync ADMITTED status from current registries")
    parser.add_argument("--allow-extended-batch", action="store_true", help="Allow manual override above DEFAULT_MAX_BATCH_ASNS=25")
    parser.add_argument("--base-sha", default="")
    parser.add_argument("--validation-failed", action="store_true", help="Record local validation failure for --batch-id")
    parser.add_argument("--batch-id", default="")
    parser.add_argument("--error-reason", default="local_validation_gates_failed")
    parser.add_argument("--plan-out", type=Path, default=None)
    args = parser.parse_args(argv)

    state = load_research_state(args.state)
    if args.validation_failed:
        if not args.batch_id:
            raise SystemExit("--batch-id is required with --validation-failed")
        record_validation_outcome(state, args.batch_id, passed=False, error_reason=args.error_reason, state_path=args.state)
        return 0

    if args.max_batch_asns <= 0:
        raise SystemExit("--max-batch-asns must be positive")
    if args.max_batch_asns > DEFAULT_MAX_BATCH_ASNS and not args.allow_extended_batch:
        raise SystemExit(
            f"--max-batch-asns={args.max_batch_asns} exceeds DEFAULT_MAX_BATCH_ASNS={DEFAULT_MAX_BATCH_ASNS}; "
            "pass --allow-extended-batch only for explicit manual overrides"
        )

    if args.mark_admitted:
        marked = mark_admitted_from_registries(state, data_dir=args.data_dir, state_path=args.state if args.apply else None)
        print(f"Synced ADMITTED status for {len(marked)} ASN(s)")

    plan = plan_admission_batch(
        state,
        data_dir=args.data_dir,
        company_txt_path=args.company_txt,
        max_batch_asns=args.max_batch_asns,
        max_asn_ipv4_ips=args.max_asn_ipv4_ips,
        max_batch_ipv4_ips=args.max_batch_ipv4_ips,
        max_batch_ipv6_prefixes=args.max_batch_ipv6_prefixes,
        max_evidence_age_days=args.max_evidence_age_days,
        base_sha=args.base_sha,
        allow_extended_batch=args.allow_extended_batch,
    )

    batch_id = plan.get("batch_id") or ""
    if args.apply and not args.dry_run:
        applied_id = apply_admission_plan(
            plan,
            state,
            data_dir=args.data_dir,
            company_txt_path=args.company_txt,
            state_path=args.state,
        )
        if applied_id:
            batch_id = applied_id

    summary = {
        "mode": "dry-run" if (args.dry_run or not args.apply) else "apply",
        "has_changes": plan["has_changes"],
        "batch_id": batch_id,
        "evidence_fingerprint": plan.get("evidence_fingerprint", ""),
        "base_sha": plan.get("base_sha", ""),
        "selected_asns": plan["selected_asns"],
        "source_independence": plan["source_independence"],
        "deferred": plan["deferred"],
        "batch_uncovered_v4_ips": plan["batch_uncovered_v4_ips"],
        "batch_protected_v4_ips": plan.get("batch_protected_v4_ips", 0),
        "batch_v6_prefixes": plan["batch_v6_prefixes"],
        "batch_v6_slash48_units": plan.get("batch_v6_slash48_units", 0),
    }
    if args.plan_out:
        atomic_write(args.plan_out, json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    for name, diff_text in plan["diffs"].items():
        print(f"--- DIFF: {name} ---")
        print(diff_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
