#!/usr/bin/env python3
"""Persistent findings lifecycle, deduplication, and automated investigation for GeoIP v42."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from v42_asn_research import (
    AuditBudgetExpired,
    IntervalSet,
    SourceUnavailableError,
    atomic_write,
    collect_asn_evidence,
    compute_exact_dat_coverage,
    evaluate_candidate,
)

FINDING_LIFECYCLE_STATUSES = frozenset({
    "NEW",
    "RESEARCH_PENDING",
    "INVESTIGATING",
    "CONFIRMED",
    "EXPECTED",
    "RESOLVED",
    "RECHECK_PENDING",
    "SOURCE_UNAVAILABLE",
    "POLICY_VIOLATION",
})

BGP_DISAPPEARANCE_STATES = frozenset({
    "ACTIVE_CONFIRMED",
    "TEMPORARILY_UNOBSERVED",
    "INACTIVE_MONITORING",
    "MIGRATION_DETECTED",
    "OWNERSHIP_CHANGED",
    "SOURCE_UNAVAILABLE",
    "RECHECK_PENDING",
})

HARD_OVERLAP_STATES = frozenset({
    "EXPECTED_POLICY_OVERLAP",
    "EXPECTED_PROTECTED_OVERLAP",
    "POLICY_VIOLATION",
    "RECHECK_PENDING",
})

# Initial recheck (1d) -> 7d -> 30d -> 90d owner recheck
BGP_RECHECK_CADENCE_DAYS = (1, 7, 30, 90)


def load_findings_state(path: Path | None) -> dict[str, Any]:
    default = {
        "schema": "v42-findings-state-v1",
        "findings": {},
    }
    if path is None or not path.is_file():
        return default
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("findings"), dict):
            return default
        data.setdefault("schema", "v42-findings-state-v1")
        return data
    except (OSError, ValueError):
        return default


def save_findings_state(path: Path | None, state: dict[str, Any]) -> None:
    if path is None:
        return
    state["updated_at"] = datetime.now(timezone.utc).isoformat()
    atomic_write(path, json.dumps(state, indent=2, sort_keys=True, ensure_ascii=False) + "\n")


def finding_key(subject: str, finding_type: str) -> str:
    return f"{subject}:{finding_type}"


def compute_finding_fingerprint(
    *,
    subject: str,
    finding_type: str,
    policy_class: str,
    evidence: str,
    prefixes: list[str] | None = None,
    holder: str = "",
) -> str:
    payload = json.dumps(
        {
            "subject": subject,
            "type": finding_type,
            "policy_class": policy_class,
            "evidence": evidence,
            "prefixes": sorted(prefixes or []),
            "holder": holder,
        },
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _next_recheck(days: int, now: datetime) -> str:
    return (now + timedelta(days=days)).isoformat()


def investigate_hard_exclusion_overlap(
    *,
    asn: int,
    policy_class: str,
    announced_prefixes: list[str],
    hard_nets: list[ipaddress._BaseNetwork],
    dat_ru_set: IntervalSet,
) -> dict[str, Any]:
    """Distinguish expected policy/protected overlaps from actual final-DAT policy violations."""
    overlaps: list[dict[str, Any]] = []
    leaked_hard_ips = 0

    for raw in announced_prefixes:
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            continue
        matched_hard = [h for h in hard_nets if h.version == net.version and net.overlaps(h)]
        if not matched_hard:
            continue
        for h in matched_hard:
            in_dat = dat_ru_set.overlap_ips(h.version, int(h.network_address), int(h.broadcast_address))
            leaked_hard_ips += in_dat
        overlaps.append({
            "announced_prefix": str(net),
            "hard_exclusions": [str(h) for h in matched_hard],
        })

    if not overlaps:
        return {
            "sub_status": "RECHECK_PENDING",
            "lifecycle": "RESOLVED",
            "severity": "INFO",
            "overlaps": [],
            "leaked_hard_ips": 0,
            "resolution": "No hard-exclusion overlap currently observed",
        }

    if policy_class == "CORE_CORPORATE":
        return {
            "sub_status": "EXPECTED_PROTECTED_OVERLAP",
            "lifecycle": "EXPECTED",
            "severity": "INFO",
            "overlaps": overlaps,
            "leaked_hard_ips": leaked_hard_ips,
            "resolution": f"Protected CORE_CORPORATE priority over {len(overlaps)} overlapping prefix(es)",
        }

    if leaked_hard_ips == 0:
        return {
            "sub_status": "EXPECTED_POLICY_OVERLAP",
            "lifecycle": "EXPECTED",
            "severity": "INFO",
            "overlaps": overlaps,
            "leaked_hard_ips": 0,
            "resolution": f"Hard exclusions properly stripped from final DAT across {len(overlaps)} overlapping prefix(es)",
        }

    return {
        "sub_status": "POLICY_VIOLATION",
        "lifecycle": "POLICY_VIOLATION",
        "severity": "HIGH",
        "overlaps": overlaps,
        "leaked_hard_ips": leaked_hard_ips,
        "resolution": f"POLICY_VIOLATION: {leaked_hard_ips} hard-excluded IP(s) present in final DAT",
    }


def investigate_bgp_disappearance(
    *,
    asn: int,
    prev_snapshot: dict[str, Any] | None,
    current_snapshot: dict[str, Any] | None,
    client: Any,
    attempts: int,
    now: datetime,
) -> dict[str, Any]:
    """Investigate BGP_ANNOUNCEMENTS_DISAPPEARED using shared v42_asn_research evidence."""
    if client is None and current_snapshot is None:
        return {
            "sub_status": "SOURCE_UNAVAILABLE",
            "lifecycle": "SOURCE_UNAVAILABLE",
            "severity": "UNKNOWN",
            "next_recheck": _next_recheck(1, now),
            "resolution": "BGP sources unavailable",
        }

    cur_v4 = (current_snapshot or {}).get("ipv4_prefixes") or []
    cur_v6 = (current_snapshot or {}).get("ipv6_prefixes") or []
    if cur_v4 or cur_v6:
        return {
            "sub_status": "ACTIVE_CONFIRMED",
            "lifecycle": "RESOLVED",
            "severity": "INFO",
            "next_recheck": "",
            "resolution": f"Active BGP announcements restored ({len(cur_v4)} IPv4, {len(cur_v6)} IPv6)",
        }

    ev: dict[str, Any] = {}
    if client is not None:
        try:
            ev = collect_asn_evidence(asn, client=client)
        except AuditBudgetExpired:
            raise
        except SourceUnavailableError:
            return {
                "sub_status": "SOURCE_UNAVAILABLE",
                "lifecycle": "SOURCE_UNAVAILABLE",
                "severity": "UNKNOWN",
                "next_recheck": _next_recheck(1, now),
                "resolution": "BGP/registration sources temporarily unavailable",
            }

    if ev.get("ipv4_prefixes") or ev.get("ipv6_prefixes"):
        return {
            "sub_status": "ACTIVE_CONFIRMED",
            "lifecycle": "RESOLVED",
            "severity": "INFO",
            "next_recheck": "",
            "resolution": "Active BGP announcements confirmed during deep research",
        }

    prev_holder = ((prev_snapshot or {}).get("holder") or "").strip()
    cur_holder = (ev.get("holder") or (current_snapshot or {}).get("holder") or "").strip()
    if prev_holder and cur_holder and prev_holder != cur_holder:
        return {
            "sub_status": "OWNERSHIP_CHANGED",
            "lifecycle": "CONFIRMED",
            "severity": "HIGH",
            "next_recheck": _next_recheck(7, now),
            "resolution": f"Holder changed from {prev_holder!r} to {cur_holder!r} while unannounced",
        }

    # Check if previous prefixes migrated to another origin ASN
    prev_prefixes = list((prev_snapshot or {}).get("ipv4_prefixes") or [])[:3]
    migrated_to: dict[str, list[int]] = {}
    if client is not None and prev_prefixes:
        for pref in prev_prefixes:
            try:
                po_url = "https://stat.ripe.net/data/prefix-overview/data.json?" + urllib.parse.urlencode({"resource": pref})
                po_data = client.get_json(po_url).get("data") or {}
                origins = sorted({int(a["asn"]) for a in (po_data.get("asns") or []) if "asn" in a and int(a["asn"]) != asn})
                if origins:
                    migrated_to[pref] = origins
            except AuditBudgetExpired:
                raise
            except SourceUnavailableError:
                continue

    if migrated_to:
        return {
            "sub_status": "MIGRATION_DETECTED",
            "lifecycle": "CONFIRMED",
            "severity": "HIGH",
            "next_recheck": _next_recheck(7, now),
            "resolution": f"Prior prefixes now originated by other ASN(s): {migrated_to}",
            "migrated_to": migrated_to,
        }

    cadence_idx = min(max(attempts, 0), len(BGP_RECHECK_CADENCE_DAYS) - 1)
    days = BGP_RECHECK_CADENCE_DAYS[cadence_idx]
    sub_status = "TEMPORARILY_UNOBSERVED" if attempts == 0 else "INACTIVE_MONITORING"
    return {
        "sub_status": sub_status,
        "lifecycle": "RECHECK_PENDING",
        "severity": "MEDIUM",
        "next_recheck": _next_recheck(days, now),
        "resolution": f"ASN registration preserved; 0 announcements observed ({sub_status}); next recheck in {days}d",
    }


def investigate_possible_mixed_hosting(
    *,
    asn: int,
    group_name: str,
    policy_class: str,
    client: Any,
    company_registry: dict[int, dict[str, str]],
    overlay_registry: dict[int, dict[str, str]],
    global_guard_asns: frozenset[int],
    coverage_sets: dict[str, IntervalSet],
    now: datetime,
) -> dict[str, Any]:
    """Investigate POSSIBLE_MIXED_HOSTING without treating Telecom/Cloud keywords alone as proof."""
    if client is None:
        return {
            "lifecycle": "SOURCE_UNAVAILABLE",
            "severity": "UNKNOWN",
            "next_recheck": _next_recheck(1, now),
            "resolution": "No HTTP client available to verify mixed hosting",
        }
    try:
        ev = collect_asn_evidence(asn, client=client, presumed_group=group_name)
    except AuditBudgetExpired:
        raise
    except SourceUnavailableError:
        return {
            "lifecycle": "SOURCE_UNAVAILABLE",
            "severity": "UNKNOWN",
            "next_recheck": _next_recheck(1, now),
            "resolution": "Research sources temporarily unavailable",
        }

    cov = compute_exact_dat_coverage(ev.get("ipv4_prefixes") or [], ev.get("ipv6_prefixes") or [], coverage_sets)
    res = evaluate_candidate(
        ev,
        coverage=cov,
        company_registry=company_registry,
        overlay_registry=overlay_registry,
        global_guard_asns=global_guard_asns,
    )
    pdb_type = (ev.get("peeringdb_type") or "").strip()
    if pdb_type in {"Cable/DSL/ISP", "NSP", "Content"}:
        return {
            "lifecycle": "CONFIRMED",
            "severity": "MEDIUM",
            "next_recheck": _next_recheck(30, now),
            "resolution": f"PeeringDB info_type={pdb_type!r} indicates third-party/mixed infrastructure; prepare reclassification PR",
            "recommended_action": "RECLASSIFY_SHARED_INFRA",
            "evidence_snapshot": res["decision_record"]["verified_facts"],
        }

    # If corporate group/first-party indicators or no third-party hosting evidence in PeeringDB/WHOIS
    return {
        "lifecycle": "EXPECTED",
        "severity": "INFO",
        "next_recheck": _next_recheck(90, now),
        "resolution": (
            f"Corporate group {group_name!r} infrastructure verified; Telecom/Cloud naming alone is not proof of third-party hosting"
        ),
        "evidence_snapshot": res["decision_record"]["verified_facts"],
    }


def reconcile_findings(
    *,
    monitoring_report: dict[str, Any],
    findings_state: dict[str, Any],
    client: Any = None,
    company_registry: dict[int, dict[str, str]] | None = None,
    overlay_registry: dict[int, dict[str, str]] | None = None,
    global_guard_asns: frozenset[int] = frozenset(),
    hard_nets: list[ipaddress._BaseNetwork] | None = None,
    coverage_sets: dict[str, IntervalSet] | None = None,
    previous_snapshots: dict[int, dict[str, Any]] | None = None,
    max_investigate: int = 20,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Deduplicate, investigate, and persist lifecycle state for monitoring findings."""
    current = now or datetime.now(timezone.utc)
    now_iso = current.isoformat()
    store: dict[str, dict[str, Any]] = findings_state.setdefault("findings", {})
    seen_keys: set[str] = set()

    new_count = 0
    changed_count = 0
    investigated = 0

    for row in monitoring_report.get("monitored_asns") or []:
        asn = int(row["asn"])
        subject = f"AS{asn}"
        policy_class = row.get("policy_class") or "UNKNOWN"
        group_name = row.get("group") or subject
        snap = row.get("snapshot")
        prefixes = ((snap or {}).get("ipv4_prefixes") or []) + ((snap or {}).get("ipv6_prefixes") or [])
        holder = (snap or {}).get("holder") or ""

        for finding in row.get("findings") or []:
            ftype = finding["type"]
            if ftype == "SOURCE_UNAVAILABLE":
                continue
            fkey = finding_key(subject, ftype)
            seen_keys.add(fkey)
            fp = compute_finding_fingerprint(
                subject=subject,
                finding_type=ftype,
                policy_class=policy_class,
                evidence=finding.get("evidence") or "",
                prefixes=prefixes,
                holder=holder,
            )
            existing = store.get(fkey)
            if existing is None:
                new_count += 1
                existing = {
                    "key": fkey,
                    "asn": asn,
                    "subject": subject,
                    "type": ftype,
                    "fingerprint": fp,
                    "first_seen": now_iso,
                    "last_seen": now_iso,
                    "last_researched": "",
                    "severity": finding.get("risk") or "MEDIUM",
                    "evidence": finding.get("evidence") or "",
                    "resolution": "",
                    "status": "RESEARCH_PENDING",
                    "next_recheck": now_iso,
                    "attempts": 0,
                    "pr_number": None,
                }
                store[fkey] = existing
            else:
                existing["last_seen"] = now_iso
                existing["evidence"] = finding.get("evidence") or existing.get("evidence") or ""
                if existing.get("fingerprint") != fp:
                    changed_count += 1
                    existing["fingerprint"] = fp
                    existing["status"] = "RECHECK_PENDING"
                    existing["next_recheck"] = now_iso

            needs_research = (
                existing["status"] in {"NEW", "RESEARCH_PENDING", "RECHECK_PENDING", "SOURCE_UNAVAILABLE"}
                and (not existing.get("next_recheck") or existing["next_recheck"] <= now_iso)
            )
            if needs_research and investigated < max_investigate:
                investigated += 1
                existing["status"] = "INVESTIGATING"
                inv: dict[str, Any] = {}
                if ftype == "HARD_EXCLUSION_OVERLAP" and hard_nets is not None and coverage_sets is not None:
                    inv = investigate_hard_exclusion_overlap(
                        asn=asn,
                        policy_class=policy_class,
                        announced_prefixes=prefixes,
                        hard_nets=hard_nets,
                        dat_ru_set=coverage_sets["ru"],
                    )
                elif ftype == "BGP_ANNOUNCEMENTS_DISAPPEARED":
                    inv = investigate_bgp_disappearance(
                        asn=asn,
                        prev_snapshot=(previous_snapshots or {}).get(asn),
                        current_snapshot=snap,
                        client=client,
                        attempts=int(existing.get("attempts") or 0),
                        now=current,
                    )
                elif ftype == "POSSIBLE_MIXED_HOSTING" and coverage_sets is not None:
                    inv = investigate_possible_mixed_hosting(
                        asn=asn,
                        group_name=group_name,
                        policy_class=policy_class,
                        client=client,
                        company_registry=company_registry or {},
                        overlay_registry=overlay_registry or {},
                        global_guard_asns=global_guard_asns,
                        coverage_sets=coverage_sets,
                        now=current,
                    )
                if inv:
                    existing["status"] = inv.get("lifecycle", existing["status"])
                    existing["severity"] = inv.get("severity", existing["severity"])
                    existing["resolution"] = inv.get("resolution", existing["resolution"])
                    existing["next_recheck"] = inv.get("next_recheck", "")
                    existing["last_researched"] = now_iso
                    existing["attempts"] = int(existing.get("attempts") or 0) + 1
                    if "sub_status" in inv:
                        existing["sub_status"] = inv["sub_status"]

    # Mark findings that disappeared from an unrestricted monitoring pass as RESOLVED
    if monitoring_report.get("status") not in {"PARTIAL_BUDGET", "SOURCE_UNAVAILABLE"}:
        for fkey, entry in store.items():
            if fkey not in seen_keys and entry.get("status") not in {"RESOLVED", "EXPECTED"}:
                entry["status"] = "RESOLVED"
                entry["resolution"] = entry.get("resolution") or "Condition no longer observed in monitoring"
                entry["last_researched"] = now_iso

    findings_list = list(store.values())
    active_items = [f for f in findings_list if f.get("status") not in {"RESOLVED", "EXPECTED"}]
    return {
        "unique_affected_asns": len({f["subject"] for f in active_items}),
        "findings_total": len(findings_list),
        "active_findings": len(active_items),
        "new_findings": new_count,
        "changed_findings": changed_count,
        "expected_findings": sum(1 for f in findings_list if f.get("status") == "EXPECTED"),
        "resolved_findings": sum(1 for f in findings_list if f.get("status") == "RESOLVED"),
        "policy_violations": sum(1 for f in findings_list if f.get("status") == "POLICY_VIOLATION"),
    }
