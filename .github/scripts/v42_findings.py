#!/usr/bin/env python3
"""Persistent findings lifecycle, deduplication, and automated investigation for GeoIP v42."""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import build_v41_overlay as builder
from v41_corporate_priority import MANDATORY_TAGS
from v42_asn_research import (
    AuditBudgetExpired,
    IntervalSet,
    SourceUnavailableError,
    atomic_write,
    collect_asn_evidence,
    compute_exact_dat_coverage,
    evaluate_candidate,
)

FINDINGS_RULES_VERSION = "v42-findings-v2"

FINDING_LIFECYCLE_STATUSES = frozenset({
    "NEW",
    "RESEARCH_PENDING",
    "INVESTIGATING",
    "CONFIRMED",
    "EXPECTED",
    "RESOLVED",
    "RECHECK_PENDING",
    "SOURCE_UNAVAILABLE",
    "EVIDENCE_INSUFFICIENT",
    "POLICY_VIOLATION",
})

REINVESTIGATABLE_STATUSES = frozenset({
    "NEW",
    "RESEARCH_PENDING",
    "INVESTIGATING",
    "CONFIRMED",
    "EXPECTED",
    "RECHECK_PENDING",
    "SOURCE_UNAVAILABLE",
    "EVIDENCE_INSUFFICIENT",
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
    "EVIDENCE_INSUFFICIENT",
    "SOURCE_UNAVAILABLE",
    "NO_OVERLAP",
    "RECHECK_PENDING",
})

EXCLUSION_CATEGORIES = (
    "private",
    "telegram",
    "mandatory_hard",
    "external_subnet",
    "admission_exclusion",
    "global_guard",
    "resolver_only",
    "reviewed_unreachable",
    "unprovenanced_hard",
)

MIXED_HOSTING_ROLES = (
    "OWN_CONTENT",
    "CORPORATE_SERVICES",
    "PUBLIC_HOSTING",
    "CLOUD_SERVICES",
    "THIRD_PARTY_CLIENTS",
    "TRANSIT",
    "OPERATOR_INFRA",
    "MIXED_USE",
)

# Initial recheck (1d) -> 7d -> 30d -> 90d owner recheck
BGP_RECHECK_CADENCE_DAYS = (1, 7, 30, 90)

_PUBLIC_HOSTING_PATTERNS = (
    "vps",
    "vds",
    "colocation",
    "colo",
    "dedicated server",
    "web hosting",
    "webhosting",
    "shared hosting",
    "virtual private server",
    "rental of servers",
    "server hosting",
    "cloud hosting",
    "ddos-guard",
    "vdsina",
    "timeweb",
    "reg.ru",
    "firstvds",
    "selectel",
    "hetzner",
)

_THIRD_PARTY_CLIENT_PATTERNS = (
    "for clients",
    "for customers",
    "customer networks",
    "client networks",
    "third-party",
    "third party",
    "reseller",
    "broadband subscribers",
    "residential subscribers",
    "retail subscribers",
    "subscriber",
    "end users",
    "b2c",
)

_TRANSIT_PATTERNS = (
    "transit",
    "backbone",
    "carrier",
    "wholesale",
    "ixp",
    "internet exchange",
    "retn",
    "globalone",
)

_OPERATOR_PATTERNS = (
    "mobile operator",
    "broadband",
    "cable",
    "dsl",
    "ftth",
    "fttb",
    "access provider",
    "telecommunications operator",
)

_PUBLIC_CLOUD_PATTERNS = (
    "iaas",
    "paas",
    "public cloud",
    "cloud platform",
    "cloud provider",
    "cloud services",
)

_OWN_CONTENT_PATTERNS = (
    "internet holding",
    "rambler",
    "media",
    "portal",
    "news",
    "search engine",
    "e-commerce",
    "marketplace",
    "content",
    "entertainment",
    "video",
    "music",
)

_CORP_SERVICE_PATTERNS = (
    "bank",
    "fintech",
    "retail",
    "internal",
    "corporate",
    "enterprise",
    "holding",
    "sber",
    "yandex",
    "alfa",
    "wildberries",
    "ozon",
    "tinkoff",
    "vtb",
    "gazprom",
    "lukoil",
    "rosneft",
    "vk",
    "mail.ru",
)


def load_findings_state(path: Path | None) -> dict[str, Any]:
    """Load persistent findings state or initialize an empty v42 structure."""
    default: dict[str, Any] = {
        "schema": "v42-findings-state-v1",
        "rules_version": FINDINGS_RULES_VERSION,
        "state_version": 0,
        "findings": {},
        "corrective_actions": {},
        "incidents": [],
    }
    if path is None or not path.is_file():
        return default
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("findings"), dict):
            return default
        data.setdefault("schema", "v42-findings-state-v1")
        data.setdefault("rules_version", FINDINGS_RULES_VERSION)
        data.setdefault("state_version", 0)
        if not isinstance(data.get("corrective_actions"), dict):
            data["corrective_actions"] = {}
        if not isinstance(data.get("incidents"), list):
            data["incidents"] = []
        return data
    except (OSError, ValueError):
        return default


def save_findings_state(path: Path | None, state: dict[str, Any]) -> None:
    """Atomically save findings state with incremented state_version."""
    if path is None:
        return
    state["state_version"] = int(state.get("state_version") or 0) + 1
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
    policy_note: str = "",
    hard_exclusions_fingerprint: str = "",
    production_policy_fingerprint: str = "",
    dat_coverage_fingerprint: str = "",
    origin_asns: list[int] | None = None,
    rules_version: str = FINDINGS_RULES_VERSION,
) -> str:
    """Compute deterministic fingerprint covering ASN state, policy, hard exclusions, and DAT."""
    payload = json.dumps(
        {
            "subject": subject,
            "type": finding_type,
            "policy_class": policy_class,
            "policy_note": policy_note,
            "evidence": evidence,
            "prefixes": sorted(prefixes or []),
            "holder": holder,
            "hard_exclusions_fingerprint": hard_exclusions_fingerprint,
            "production_policy_fingerprint": production_policy_fingerprint,
            "dat_coverage_fingerprint": dat_coverage_fingerprint,
            "origin_asns": sorted(set(origin_asns or [])),
            "rules_version": rules_version,
        },
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _next_recheck(days: int, now: datetime) -> str:
    return (now + timedelta(days=days)).isoformat()


def _parse_cidr_lines(path: Path | None, *, first_tsv_col: bool = False) -> list[ipaddress._BaseNetwork]:
    if path is None or not path.is_file():
        return []
    out: list[ipaddress._BaseNetwork] = []
    for raw in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        token = raw.partition("#")[0].strip()
        if not token:
            continue
        if first_tsv_col:
            token = token.split("\t")[0].strip()
            if not token or token.lower() in {"prefix", "cidr", "ip"}:
                continue
        try:
            out.append(ipaddress.ip_network(token, strict=False))
        except ValueError:
            continue
    return out


def load_categorized_exclusions(
    *,
    hard_exclusions_exact_path: Path | None = None,
    hard_exclusions_path: Path | None = None,
    reviewed_rkn_path: Path | None = None,
    telegram_path: Path | None = None,
    resolver_only_path: Path | None = None,
    admission_exclusions_path: Path | None = None,
    ipv6_admission_exclusions_path: Path | None = None,
    reviewed_unreachable_path: Path | None = None,
    private_nets: list[ipaddress._BaseNetwork] | None = None,
    global_guard_nets: list[ipaddress._BaseNetwork] | None = None,
) -> dict[str, list[ipaddress._BaseNetwork]]:
    """Load exclusion layers categorized with production provenance semantics."""
    layers: dict[str, list[ipaddress._BaseNetwork]] = {cat: [] for cat in EXCLUSION_CATEGORIES}
    if private_nets:
        layers["private"].extend(private_nets)
    if global_guard_nets:
        layers["global_guard"].extend(global_guard_nets)

    provenanced_seen: set[ipaddress._BaseNetwork] = set()

    if hard_exclusions_exact_path is not None and hard_exclusions_exact_path.is_file():
        for raw in hard_exclusions_exact_path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            pref_part, sep, prov = line.partition("#")
            try:
                net = ipaddress.ip_network(pref_part.strip(), strict=False)
            except ValueError:
                continue
            provenanced_seen.add(net)
            prov_s = prov.strip()
            if sep and prov_s.startswith("sources="):
                tags = {t.strip() for t in prov_s[len("sources="):].split(",") if t.strip()}
            else:
                tags = set()
            if "runetfreedom-static-telegram" in tags:
                layers["telegram"].append(net)
            if "reviewed-rkn-ip-record" in tags:
                layers["mandatory_hard"].append(net)
            if "antifilter-subnet.lst" in tags and not (tags & MANDATORY_TAGS):
                layers["external_subnet"].append(net)
            if not tags:
                layers["unprovenanced_hard"].append(net)

    for net in _parse_cidr_lines(reviewed_rkn_path, first_tsv_col=True):
        layers["mandatory_hard"].append(net)
        provenanced_seen.add(net)

    for net in _parse_cidr_lines(telegram_path):
        layers["telegram"].append(net)
        provenanced_seen.add(net)

    if hard_exclusions_path is not None and hard_exclusions_path.is_file():
        for raw in hard_exclusions_path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            pref_part, sep, prov = line.partition("#")
            try:
                net = ipaddress.ip_network(pref_part.strip(), strict=False)
            except ValueError:
                continue
            prov_s = prov.strip()
            if sep and prov_s.startswith("sources="):
                tags = {t.strip() for t in prov_s[len("sources="):].split(",") if t.strip()}
                if "runetfreedom-static-telegram" in tags:
                    layers["telegram"].append(net)
                if "reviewed-rkn-ip-record" in tags:
                    layers["mandatory_hard"].append(net)
                if "antifilter-subnet.lst" in tags and not (tags & MANDATORY_TAGS):
                    layers["external_subnet"].append(net)
                provenanced_seen.add(net)
            elif net not in provenanced_seen:
                layers["unprovenanced_hard"].append(net)

    layers["resolver_only"].extend(_parse_cidr_lines(resolver_only_path))
    layers["admission_exclusion"].extend(_parse_cidr_lines(admission_exclusions_path, first_tsv_col=True))
    layers["admission_exclusion"].extend(_parse_cidr_lines(ipv6_admission_exclusions_path, first_tsv_col=True))
    layers["reviewed_unreachable"].extend(_parse_cidr_lines(reviewed_unreachable_path, first_tsv_col=True))
    return layers


def _merge_intervals(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not intervals:
        return []
    ordered = sorted(intervals)
    merged: list[tuple[int, int]] = [ordered[0]]
    for start, end in ordered[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end + 1:
            if end > prev_end:
                merged[-1] = (prev_start, end)
        else:
            merged.append((start, end))
    return merged


def _intervalset_to_iv(iset: IntervalSet | None) -> dict[int, list[tuple[int, int]]]:
    if iset is None:
        return {4: [], 6: []}
    return {
        4: list(zip(iset._starts[4], iset._ends[4])),
        6: list(zip(iset._starts[6], iset._ends[6])),
    }


def _iv_cidrs(iv: list[tuple[int, int]], version: int, limit: int = 20) -> list[str]:
    if not iv:
        return []
    return sorted(str(n) for n in builder.networks_from_intervals(iv, version))[:limit]


def investigate_hard_exclusion_overlap(
    *,
    asn: int,
    policy_class: str,
    announced_prefixes: list[str],
    hard_nets: list[ipaddress._BaseNetwork],
    dat_ru_set: IntervalSet | None,
    exclusion_layers: dict[str, list[ipaddress._BaseNetwork]] | None = None,
    policy_note: str = "",
    is_byoip: bool = False,
    is_global_guard_asn: bool = False,
    static_override_nets: list[ipaddress._BaseNetwork] | None = None,
    hard_sources_unavailable: bool = False,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Distinguish expected policy/protected overlaps from actual final-DAT policy violations.

    Uses exact interval arithmetic from ``build_v41_overlay`` and priority rules
    from ``v41_corporate_priority`` separately for IPv4 and IPv6, strictly
    intersecting ``ASN announced prefixes ∩ exclusion ∩ final DAT``.
    """
    current = now or datetime.now(timezone.utc)
    if hard_sources_unavailable or dat_ru_set is None:
        return {
            "sub_status": "SOURCE_UNAVAILABLE",
            "lifecycle": "SOURCE_UNAVAILABLE",
            "severity": "UNKNOWN",
            "overlaps": [],
            "leaked_hard_ips": 0,
            "leaked_violation_ips": 0,
            "next_recheck": _next_recheck(1, current),
            "recommended_action": "RETRY_WHEN_SOURCE_AVAILABLE",
            "resolution": "Hard exclusion or DAT coverage source unavailable",
        }

    ann_by_ver: dict[int, list[ipaddress._BaseNetwork]] = {4: [], 6: []}
    for raw in announced_prefixes:
        try:
            net = ipaddress.ip_network(raw, strict=False)
            ann_by_ver[net.version].append(net)
        except ValueError:
            continue

    ann_iv = {v: builder.intervals(ann_by_ver[v], v) for v in (4, 6)}
    dat_iv = _intervalset_to_iv(dat_ru_set)

    # Effective policy class capabilities matching v41_corporate_priority.compute_masks & build_v41_overlay.py
    note_tokens = {tok.strip() for tok in policy_note.split(";") if tok.strip()}
    is_core = policy_class == "CORE_CORPORATE"
    is_local_cloud = (policy_class == "LOCAL_CLOUD") or (policy_class == "SHARED_INFRA" and "LOCAL_CLOUD" in note_tokens)
    is_service_overlay = policy_class == "SERVICE_OVERLAY"

    can_override_external_subnet = is_core or is_byoip or is_local_cloud
    can_override_admission = is_core or is_byoip
    can_override_unreachable = is_core or is_byoip or is_local_cloud or is_service_overlay
    can_override_resolver_only = is_core or is_byoip or is_local_cloud or is_service_overlay or (policy_class == "SHARED_INFRA")

    layers: dict[str, list[ipaddress._BaseNetwork]] = {cat: [] for cat in EXCLUSION_CATEGORIES}
    if exclusion_layers is not None:
        for cat in EXCLUSION_CATEGORIES:
            layers[cat] = list(exclusion_layers.get(cat) or [])
        if hard_nets:
            known_hard_iv = {
                v: _merge_intervals(
                    builder.intervals(layers["mandatory_hard"], v)
                    + builder.intervals(layers["telegram"], v)
                    + builder.intervals(layers["external_subnet"], v)
                )
                for v in (4, 6)
            }
            for h in hard_nets:
                h_iv = builder.intervals([h], h.version)
                rem = builder.subtract(h_iv, known_hard_iv[h.version])
                if rem:
                    layers["unprovenanced_hard"].extend(builder.networks_from_intervals(rem, h.version))
    else:
        layers["unprovenanced_hard"] = list(hard_nets or [])

    overlaps: list[dict[str, Any]] = []
    category_summary: dict[str, dict[str, Any]] = {}

    violation_leaked_by_ver = {4: 0, 6: 0}
    ambiguous_leaked_by_ver = {4: 0, 6: 0}
    protected_in_dat_by_ver = {4: 0, 6: 0}
    total_overlap_by_ver = {4: 0, 6: 0}

    for v in (4, 6):
        if not ann_iv[v]:
            continue
        priv_iv = builder.intervals([n for n in layers["private"] if n.version == v], v)
        tg_iv = builder.intervals([n for n in layers["telegram"] if n.version == v], v)
        mand_iv = builder.intervals([n for n in layers["mandatory_hard"] if n.version == v], v)
        mandatory_all_iv = _merge_intervals(priv_iv + tg_iv + mand_iv)

        static_iv = builder.intervals([n for n in (static_override_nets or []) if n.version == v], v)
        gg_raw_iv = builder.intervals([n for n in layers["global_guard"] if n.version == v], v)
        if is_global_guard_asn:
            gg_raw_iv = _merge_intervals(gg_raw_iv + ann_iv[v])
        gg_enforced_iv = builder.subtract(gg_raw_iv, static_iv)
        gg_protected_iv = builder.intersect(gg_raw_iv, static_iv)

        ext_raw_iv = builder.intervals([n for n in layers["external_subnet"] if n.version == v], v)
        ext_net_iv = builder.subtract(ext_raw_iv, mandatory_all_iv)

        adm_raw_iv = builder.intervals([n for n in layers["admission_exclusion"] if n.version == v], v)
        adm_net_iv = builder.subtract(adm_raw_iv, mandatory_all_iv)

        unreach_raw_iv = builder.intervals([n for n in layers["reviewed_unreachable"] if n.version == v], v)
        unreach_net_iv = builder.subtract(unreach_raw_iv, mandatory_all_iv)

        res_raw_iv = builder.intervals([n for n in layers["resolver_only"] if n.version == v], v)
        res_net_iv = builder.subtract(res_raw_iv, _merge_intervals(mandatory_all_iv + ext_raw_iv + adm_raw_iv))

        unprov_raw_iv = builder.intervals([n for n in layers["unprovenanced_hard"] if n.version == v], v)
        unprov_net_iv = builder.subtract(
            unprov_raw_iv,
            _merge_intervals(mandatory_all_iv + ext_raw_iv + adm_raw_iv + unreach_raw_iv + res_raw_iv),
        )

        # Build enforced vs protected vs ambiguous masks
        enforced_parts = list(mandatory_all_iv) + list(gg_enforced_iv)
        protected_parts = list(gg_protected_iv)
        ambiguous_parts: list[tuple[int, int]] = []

        if can_override_external_subnet:
            protected_parts.extend(ext_net_iv)
        else:
            enforced_parts.extend(ext_net_iv)

        if can_override_admission:
            protected_parts.extend(adm_net_iv)
        else:
            enforced_parts.extend(adm_net_iv)

        if can_override_unreachable:
            protected_parts.extend(unreach_net_iv)
        else:
            enforced_parts.extend(unreach_net_iv)

        if can_override_resolver_only:
            protected_parts.extend(res_net_iv)
        else:
            enforced_parts.extend(res_net_iv)

        if can_override_external_subnet:
            ambiguous_parts.extend(unprov_net_iv)
        else:
            enforced_parts.extend(unprov_net_iv)

        enforced_iv = _merge_intervals(enforced_parts)
        protected_iv = builder.subtract(_merge_intervals(protected_parts), enforced_iv)
        ambiguous_iv = builder.subtract(_merge_intervals(ambiguous_parts), _merge_intervals(enforced_iv + protected_iv))

        enforced_ov = builder.intersect(ann_iv[v], enforced_iv)
        protected_ov = builder.intersect(ann_iv[v], protected_iv)
        ambiguous_ov = builder.intersect(ann_iv[v], ambiguous_iv)

        enforced_in_dat = builder.intersect(enforced_ov, dat_iv[v])
        protected_in_dat = builder.intersect(protected_ov, dat_iv[v])
        ambiguous_in_dat = builder.intersect(ambiguous_ov, dat_iv[v])

        violation_leaked_by_ver[v] = builder.interval_size(enforced_in_dat)
        ambiguous_leaked_by_ver[v] = builder.interval_size(ambiguous_in_dat)
        protected_in_dat_by_ver[v] = builder.interval_size(protected_in_dat)
        all_ov = _merge_intervals(enforced_ov + protected_ov + ambiguous_ov)
        total_overlap_by_ver[v] = builder.interval_size(all_ov)

        cat_ivs = {
            "private": priv_iv,
            "telegram": tg_iv,
            "mandatory_hard": mand_iv,
            "external_subnet": ext_net_iv,
            "admission_exclusion": adm_net_iv,
            "global_guard": _merge_intervals(gg_enforced_iv + gg_protected_iv),
            "resolver_only": res_net_iv,
            "reviewed_unreachable": unreach_net_iv,
            "unprovenanced_hard": unprov_net_iv,
        }
        for cat, c_iv in cat_ivs.items():
            ov = builder.intersect(ann_iv[v], c_iv)
            if not ov:
                continue
            leaked = builder.intersect(ov, dat_iv[v])
            c_key = f"{cat}:ipv{v}"
            category_summary[c_key] = {
                "category": cat,
                "ip_version": v,
                "overlap_ips": builder.interval_size(ov),
                "in_dat_ips": builder.interval_size(leaked),
                "overlap_cidrs": _iv_cidrs(ov, v),
                "leaked_cidrs": _iv_cidrs(leaked, v),
            }
            overlaps.append({
                "category": cat,
                "ip_version": v,
                "overlap_cidrs": _iv_cidrs(ov, v),
                "in_dat_ips": builder.interval_size(leaked),
            })

    total_overlap = total_overlap_by_ver[4] + total_overlap_by_ver[6]
    violation_leaked = violation_leaked_by_ver[4] + violation_leaked_by_ver[6]
    ambiguous_leaked = ambiguous_leaked_by_ver[4] + ambiguous_leaked_by_ver[6]
    protected_in_dat = protected_in_dat_by_ver[4] + protected_in_dat_by_ver[6]
    leaked_total = violation_leaked + ambiguous_leaked

    evidence_snapshot = {
        "asn": asn,
        "policy_class": policy_class,
        "policy_note": policy_note,
        "is_byoip": is_byoip,
        "is_local_cloud": is_local_cloud,
        "overlap_ips_v4": total_overlap_by_ver[4],
        "overlap_ips_v6": total_overlap_by_ver[6],
        "leaked_violation_ips_v4": violation_leaked_by_ver[4],
        "leaked_violation_ips_v6": violation_leaked_by_ver[6],
        "ambiguous_in_dat_ips_v4": ambiguous_leaked_by_ver[4],
        "ambiguous_in_dat_ips_v6": ambiguous_leaked_by_ver[6],
        "protected_in_dat_ips_v4": protected_in_dat_by_ver[4],
        "protected_in_dat_ips_v6": protected_in_dat_by_ver[6],
        "categories": category_summary,
    }

    if total_overlap == 0:
        return {
            "sub_status": "NO_OVERLAP",
            "lifecycle": "RESOLVED",
            "severity": "INFO",
            "overlaps": [],
            "categories": {},
            "leaked_hard_ips": 0,
            "leaked_violation_ips": 0,
            "next_recheck": "",
            "recommended_action": "NONE",
            "resolution": "No hard-exclusion overlap currently observed",
            "evidence_snapshot": evidence_snapshot,
        }

    if violation_leaked > 0:
        incident = {
            "asn": asn,
            "subject": f"AS{asn}",
            "type": "HARD_EXCLUSION_OVERLAP",
            "policy_class": policy_class,
            "leaked_violation_ips_v4": violation_leaked_by_ver[4],
            "leaked_violation_ips_v6": violation_leaked_by_ver[6],
            "detected_at": current.isoformat(),
            "publish_gate": "BLOCK_NEW_PUBLICATION",
            "preserve_published_release": True,
            "auto_delete_release": False,
        }
        return {
            "sub_status": "POLICY_VIOLATION",
            "lifecycle": "POLICY_VIOLATION",
            "severity": "HIGH",
            "overlaps": overlaps,
            "categories": category_summary,
            "leaked_hard_ips": leaked_total,
            "leaked_violation_ips": violation_leaked,
            "next_recheck": _next_recheck(1, current),
            "recommended_action": "OPEN_CORRECTIVE_PR_AND_BLOCK_PUBLICATION",
            "publish_gate": "BLOCK_NEW_PUBLICATION",
            "preserve_published_release": True,
            "auto_delete_release": False,
            "corrective_pr_ready": True,
            "incident": incident,
            "resolution": (
                f"POLICY_VIOLATION: {violation_leaked} mandatory/enforced IP(s) leaked into final DAT "
                f"(v4={violation_leaked_by_ver[4]}, v6={violation_leaked_by_ver[6]}) under {policy_class}"
            ),
            "evidence_snapshot": evidence_snapshot,
        }

    if ambiguous_leaked > 0:
        return {
            "sub_status": "EVIDENCE_INSUFFICIENT",
            "lifecycle": "EVIDENCE_INSUFFICIENT",
            "severity": "MEDIUM",
            "overlaps": overlaps,
            "categories": category_summary,
            "leaked_hard_ips": leaked_total,
            "leaked_violation_ips": 0,
            "next_recheck": _next_recheck(1, current),
            "recommended_action": "COLLECT_HARD_EXCLUSION_PROVENANCE",
            "resolution": (
                f"Unprovenanced hard-exclusion overlap ({ambiguous_leaked} IP(s) in DAT) under {policy_class}; "
                "cannot suppress without source provenance"
            ),
            "evidence_snapshot": evidence_snapshot,
        }

    if protected_in_dat > 0:
        return {
            "sub_status": "EXPECTED_PROTECTED_OVERLAP",
            "lifecycle": "EXPECTED",
            "severity": "INFO",
            "overlaps": overlaps,
            "categories": category_summary,
            "leaked_hard_ips": 0,
            "leaked_violation_ips": 0,
            "protected_in_dat_ips": protected_in_dat,
            "next_recheck": _next_recheck(30, current),
            "recommended_action": "PERIODIC_RECHECK",
            "resolution": (
                f"Permitted policy-protected overlap ({protected_in_dat} IP(s) retained under {policy_class}; "
                "0 mandatory/enforced leaks)"
            ),
            "evidence_snapshot": evidence_snapshot,
        }

    return {
        "sub_status": "EXPECTED_POLICY_OVERLAP",
        "lifecycle": "EXPECTED",
        "severity": "INFO",
        "overlaps": overlaps,
        "categories": category_summary,
        "leaked_hard_ips": 0,
        "leaked_violation_ips": 0,
        "next_recheck": _next_recheck(30, current),
        "recommended_action": "PERIODIC_RECHECK",
        "resolution": f"Hard exclusions properly stripped from final DAT across {len(overlaps)} overlapping layer(s)",
        "evidence_snapshot": evidence_snapshot,
    }


def _fetch_routing_status(client: Any, asn: int) -> dict[str, Any]:
    """Query RIPEstat routing-status for independent BGP visibility & freshness."""
    url = f"https://stat.ripe.net/data/routing-status/data.json?resource=AS{asn}"
    payload = client.get_json(url)
    data = payload.get("data") or {}
    announced_space = data.get("announced_space") or {}
    v4_prefs = int((announced_space.get("v4") or {}).get("prefixes") or 0)
    v6_prefs = int((announced_space.get("v6") or {}).get("prefixes") or 0)
    v4_ips = int((announced_space.get("v4") or {}).get("ips") or 0)
    v6_48s = int((announced_space.get("v6") or {}).get("48s") or 0)
    vis = data.get("visibility") or {}
    ris_peers_seeing = int((vis.get("v4") or {}).get("ris_peers_seeing") or 0) + int(
        (vis.get("v6") or {}).get("ris_peers_seeing") or 0
    )
    return {
        "active": (v4_prefs > 0 or v6_prefs > 0 or v4_ips > 0 or v6_48s > 0),
        "v4_prefixes": v4_prefs,
        "v6_prefixes": v6_prefs,
        "ris_peers_seeing": ris_peers_seeing,
        "last_seen": (data.get("last_seen") or {}).get("time") or "",
        "query_starttime": payload.get("query_starttime") or "",
        "data_call_status": payload.get("data_call_status") or "",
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
    """Investigate BGP_ANNOUNCEMENTS_DISAPPEARED using RIPEstat, RIR/RDAP, and prefix migration."""
    if client is None and current_snapshot is None:
        return {
            "sub_status": "SOURCE_UNAVAILABLE",
            "lifecycle": "SOURCE_UNAVAILABLE",
            "severity": "UNKNOWN",
            "next_recheck": _next_recheck(1, now),
            "recommended_action": "RETRY_WHEN_SOURCE_AVAILABLE",
            "auto_delete_asn": False,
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
            "recommended_action": "NONE",
            "auto_delete_asn": False,
            "resolution": f"Active BGP announcements restored ({len(cur_v4)} IPv4, {len(cur_v6)} IPv6)",
        }

    ev: dict[str, Any] = {}
    routing_status: dict[str, Any] = {}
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
                "recommended_action": "RETRY_WHEN_SOURCE_AVAILABLE",
                "auto_delete_asn": False,
                "resolution": "BGP/registration sources temporarily unavailable",
            }
        try:
            routing_status = _fetch_routing_status(client, asn)
        except AuditBudgetExpired:
            raise
        except SourceUnavailableError:
            routing_status = {}

    if ev.get("ipv4_prefixes") or ev.get("ipv6_prefixes") or routing_status.get("active"):
        return {
            "sub_status": "ACTIVE_CONFIRMED",
            "lifecycle": "RESOLVED",
            "severity": "INFO",
            "next_recheck": "",
            "recommended_action": "NONE",
            "auto_delete_asn": False,
            "resolution": "Active BGP announcements confirmed during deep research",
            "evidence_snapshot": {
                "ipv4_prefixes": ev.get("ipv4_prefixes") or [],
                "ipv6_prefixes": ev.get("ipv6_prefixes") or [],
                "routing_status": routing_status,
            },
        }

    prev_holder = ((prev_snapshot or {}).get("holder") or "").strip()
    cur_holder = (ev.get("holder") or (current_snapshot or {}).get("holder") or "").strip()
    prev_org = ((prev_snapshot or {}).get("org_name") or "").strip()
    cur_org = (ev.get("org_name") or "").strip()
    owner_preserved = True
    if prev_holder and cur_holder and prev_holder != cur_holder:
        owner_preserved = False
    elif prev_org and cur_org and prev_org != cur_org:
        owner_preserved = False

    if not owner_preserved:
        return {
            "sub_status": "OWNERSHIP_CHANGED",
            "lifecycle": "CONFIRMED",
            "severity": "HIGH",
            "next_recheck": _next_recheck(7, now),
            "recommended_action": "CREATE_CORRECTIVE_PLAN_OWNERSHIP_CHANGE",
            "auto_delete_asn": False,
            "resolution": (
                f"Holder/org changed while unannounced (holder: {prev_holder!r} -> {cur_holder!r}, "
                f"org: {prev_org!r} -> {cur_org!r})"
            ),
            "evidence_snapshot": {
                "prev_holder": prev_holder,
                "cur_holder": cur_holder,
                "prev_org": prev_org,
                "cur_org": cur_org,
                "org_handle": ev.get("org_handle") or "",
                "registration_country": ev.get("registration_country") or "UNKNOWN",
                "routing_status": routing_status,
            },
        }

    # Check if previous IPv4 or IPv6 prefixes migrated to another origin ASN
    prev_v4 = list((prev_snapshot or {}).get("ipv4_prefixes") or [])[:3]
    prev_v6 = list((prev_snapshot or {}).get("ipv6_prefixes") or [])[:2]
    prev_prefixes = prev_v4 + prev_v6
    migrated_to: dict[str, list[int]] = {}
    all_new_origins: set[int] = set()
    if client is not None and prev_prefixes:
        for pref in prev_prefixes:
            try:
                po_url = "https://stat.ripe.net/data/prefix-overview/data.json?" + urllib.parse.urlencode({"resource": pref})
                po_data = client.get_json(po_url).get("data") or {}
                origins = sorted({int(a["asn"]) for a in (po_data.get("asns") or []) if "asn" in a and int(a["asn"]) != asn})
                if origins:
                    migrated_to[pref] = origins
                    all_new_origins.update(origins)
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
            "recommended_action": "ENQUEUE_MIGRATED_ORIGIN_FOR_RESEARCH",
            "auto_delete_asn": False,
            "resolution": f"Prior prefixes now originated by other ASN(s): {migrated_to}",
            "migrated_to": migrated_to,
            "new_origin_asns": sorted(all_new_origins),
            "evidence_snapshot": {
                "migrated_to": migrated_to,
                "new_origin_asns": sorted(all_new_origins),
                "holder": cur_holder,
                "org_name": cur_org,
                "registration_country": ev.get("registration_country") or "UNKNOWN",
                "routing_status": routing_status,
            },
        }

    cadence_idx = min(max(attempts, 0), len(BGP_RECHECK_CADENCE_DAYS) - 1)
    days = BGP_RECHECK_CADENCE_DAYS[cadence_idx]
    sub_status = "TEMPORARILY_UNOBSERVED" if attempts == 0 else "INACTIVE_MONITORING"
    return {
        "sub_status": sub_status,
        "lifecycle": "RECHECK_PENDING",
        "severity": "MEDIUM",
        "next_recheck": _next_recheck(days, now),
        "recommended_action": "RETAIN_REGISTRY_AND_RECHECK",
        "auto_delete_asn": False,
        "resolution": (
            f"ASN registration preserved (holder={cur_holder or prev_holder or 'UNKNOWN'}); "
            f"0 announcements observed ({sub_status}); next recheck in {days}d"
        ),
        "evidence_snapshot": {
            "holder": cur_holder or prev_holder,
            "org_name": cur_org or prev_org,
            "org_handle": ev.get("org_handle") or "",
            "registration_country": ev.get("registration_country") or "UNKNOWN",
            "prev_prefixes_checked": prev_prefixes,
            "routing_status": routing_status,
            "sources": ev.get("sources") or [],
        },
    }


def _match_any_pattern(text: str, patterns: tuple[str, ...]) -> list[str]:
    lowered = text.lower()
    return [pat for pat in patterns if re.search(rf"\b{re.escape(pat)}\b", lowered)]


def assess_mixed_hosting_evidence(
    ev: dict[str, Any],
    *,
    group_name: str,
    policy_class: str,
) -> dict[str, Any]:
    """Separately evaluate corporate, own-content, cloud, hosting, transit, and operator roles.

    Never treats PeeringDB ``Content`` or a single Telecom/Cloud keyword as proof of
    third-party commercial hosting. Requires >= 2 independent source families for
    either ``CONFIRMED`` mixed hosting or ``EXPECTED`` first-party verification.
    """
    pdb_type = (ev.get("peeringdb_type") or "").strip()
    holder = (ev.get("holder") or "").strip()
    org_name = (ev.get("org_name") or "").strip()
    as_name = (ev.get("as_name") or "").strip()
    peeringdb_name = (ev.get("peeringdb_name") or "").strip()
    peeringdb_website = (ev.get("peeringdb_website") or "").strip()
    descr_text = " ".join(ev.get("descr") or [])
    sources = set(ev.get("sources") or [])
    indep_families = sorted(set(ev.get("independent_families") or []))

    # Separate text blobs by source family so we can verify multi-source corroboration
    whois_text = " ".join([org_name, descr_text, as_name]).strip()
    bgp_text = holder
    pdb_text = " ".join([peeringdb_name, peeringdb_website, pdb_type]).strip()

    roles: dict[str, dict[str, Any]] = {role: {"present": False, "families": [], "signals": []} for role in MIXED_HOSTING_ROLES}

    def add_role(role: str, family: str, signal: str) -> None:
        roles[role]["present"] = True
        if family not in roles[role]["families"]:
            roles[role]["families"].append(family)
        if signal not in roles[role]["signals"]:
            roles[role]["signals"].append(signal)

    # 1. OWN_CONTENT (PeeringDB Content is own content, NOT third-party hosting)
    if pdb_type == "Content":
        add_role("OWN_CONTENT", "PEERINGDB", "peeringdb:info_type=Content")
    for fam, txt in (("RIPE_DB_REGISTRATION", whois_text), ("BGP_ROUTING", bgp_text), ("PEERINGDB", pdb_text)):
        for m in _match_any_pattern(txt, _OWN_CONTENT_PATTERNS):
            add_role("OWN_CONTENT", fam, f"own_content:{m}")

    # 2. CORPORATE_SERVICES
    if pdb_type in {"Enterprise", "Educational/Research", "Non-Profit"}:
        add_role("CORPORATE_SERVICES", "PEERINGDB", f"peeringdb:info_type={pdb_type}")
    group_tokens = [tok.lower() for tok in re.split(r"[^A-Za-z0-9]+", group_name) if len(tok) >= 3]
    for fam, txt in (("RIPE_DB_REGISTRATION", whois_text), ("BGP_ROUTING", bgp_text), ("PEERINGDB", pdb_text)):
        low = txt.lower()
        for gtok in group_tokens:
            if gtok in low:
                add_role("CORPORATE_SERVICES", fam, f"group_match:{gtok}")
        for m in _match_any_pattern(txt, _CORP_SERVICE_PATTERNS):
            add_role("CORPORATE_SERVICES", fam, f"corp_indicator:{m}")

    # 3. PUBLIC_HOSTING (explicit third-party hosting / VPS / colo, NOT bare 'telecom')
    for fam, txt in (("RIPE_DB_REGISTRATION", whois_text), ("BGP_ROUTING", bgp_text), ("PEERINGDB", pdb_text)):
        for m in _match_any_pattern(txt, _PUBLIC_HOSTING_PATTERNS):
            add_role("PUBLIC_HOSTING", fam, f"hosting:{m}")

    # 4. THIRD_PARTY_CLIENTS
    for fam, txt in (("RIPE_DB_REGISTRATION", whois_text), ("BGP_ROUTING", bgp_text), ("PEERINGDB", pdb_text)):
        for m in _match_any_pattern(txt, _THIRD_PARTY_CLIENT_PATTERNS):
            add_role("THIRD_PARTY_CLIENTS", fam, f"clients:{m}")

    # 5. CLOUD_SERVICES
    for fam, txt in (("RIPE_DB_REGISTRATION", whois_text), ("BGP_ROUTING", bgp_text), ("PEERINGDB", pdb_text)):
        for m in _match_any_pattern(txt, _PUBLIC_CLOUD_PATTERNS):
            add_role("CLOUD_SERVICES", fam, f"cloud:{m}")

    # 6. TRANSIT
    for fam, txt in (("RIPE_DB_REGISTRATION", whois_text), ("BGP_ROUTING", bgp_text), ("PEERINGDB", pdb_text)):
        for m in _match_any_pattern(txt, _TRANSIT_PATTERNS):
            add_role("TRANSIT", fam, f"transit:{m}")

    # 7. OPERATOR_INFRA
    if pdb_type in {"Cable/DSL/ISP", "NSP"}:
        add_role("OPERATOR_INFRA", "PEERINGDB", f"peeringdb:info_type={pdb_type}")
    for fam, txt in (("RIPE_DB_REGISTRATION", whois_text), ("BGP_ROUTING", bgp_text), ("PEERINGDB", pdb_text)):
        for m in _match_any_pattern(txt, _OPERATOR_PATTERNS):
            add_role("OPERATOR_INFRA", fam, f"operator:{m}")

    third_party_families = sorted(
        set(roles["PUBLIC_HOSTING"]["families"])
        | set(roles["THIRD_PARTY_CLIENTS"]["families"])
        | set(roles["TRANSIT"]["families"])
        | set(roles["OPERATOR_INFRA"]["families"])
    )
    first_party_families = sorted(
        set(roles["OWN_CONTENT"]["families"])
        | set(roles["CORPORATE_SERVICES"]["families"])
    )
    cloud_families = sorted(set(roles["CLOUD_SERVICES"]["families"]))

    has_first_party = bool(first_party_families)
    has_third_party = bool(third_party_families)
    if has_first_party and has_third_party:
        for fam in sorted(set(first_party_families) | set(third_party_families)):
            add_role("MIXED_USE", fam, "combined_first_and_third_party")

    return {
        "policy_class": policy_class,
        "group_name": group_name,
        "peeringdb_type": pdb_type,
        "peeringdb_present": "peeringdb:net" in sources,
        "independent_families": indep_families,
        "roles": roles,
        "first_party_families": first_party_families,
        "third_party_families": third_party_families,
        "cloud_families": cloud_families,
        "org_name": org_name,
        "holder": holder,
        "descr": ev.get("descr") or [],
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
    """Investigate POSSIBLE_MIXED_HOSTING using multi-source evidence and role separation."""
    if client is None:
        return {
            "sub_status": "SOURCE_UNAVAILABLE",
            "lifecycle": "SOURCE_UNAVAILABLE",
            "severity": "UNKNOWN",
            "next_recheck": _next_recheck(1, now),
            "recommended_action": "RETRY_WHEN_SOURCE_AVAILABLE",
            "resolution": "No HTTP client available to verify mixed hosting",
        }
    try:
        ev = collect_asn_evidence(asn, client=client, presumed_group=group_name)
    except AuditBudgetExpired:
        raise
    except SourceUnavailableError:
        return {
            "sub_status": "SOURCE_UNAVAILABLE",
            "lifecycle": "SOURCE_UNAVAILABLE",
            "severity": "UNKNOWN",
            "next_recheck": _next_recheck(1, now),
            "recommended_action": "RETRY_WHEN_SOURCE_AVAILABLE",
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
    assessment = assess_mixed_hosting_evidence(ev, group_name=group_name, policy_class=policy_class)
    third_party_fams = assessment["third_party_families"]
    first_party_fams = assessment["first_party_families"]
    cloud_fams = assessment["cloud_families"]
    indep_fams = assessment["independent_families"]

    snapshot = {
        **assessment,
        "verified_facts": res["decision_record"]["verified_facts"],
    }

    # Corroborated third-party commercial hosting / ISP / transit requires >= 2 independent source families
    if len(third_party_fams) >= 2:
        return {
            "sub_status": "CONFIRMED_MIXED_HOSTING",
            "lifecycle": "CONFIRMED",
            "severity": "MEDIUM",
            "next_recheck": _next_recheck(30, now),
            "recommended_action": "RECLASSIFY_SHARED_INFRA",
            "resolution": (
                f"Multi-source evidence ({', '.join(third_party_fams)}) confirms third-party hosting/operator "
                "infrastructure; prepare corrective reclassification PR with full CI"
            ),
            "evidence_snapshot": snapshot,
        }

    # Uncorroborated single-source third-party signal or unverified public cloud ambiguity -> EVIDENCE_INSUFFICIENT
    if third_party_fams or cloud_fams:
        return {
            "sub_status": "EVIDENCE_INSUFFICIENT",
            "lifecycle": "EVIDENCE_INSUFFICIENT",
            "severity": "MEDIUM",
            "next_recheck": _next_recheck(14, now),
            "recommended_action": "COLLECT_MULTI_SOURCE_INFRA_EVIDENCE",
            "resolution": (
                f"Single-source or ambiguous cloud/operator signal (third_party={third_party_fams}, "
                f"cloud={cloud_fams}); retaining {policy_class} pending multi-source verification"
            ),
            "evidence_snapshot": snapshot,
        }

    # First-party corporate/own-content confirmed by >= 2 independent source families and zero third-party signals
    if len(first_party_fams) >= 2 and len(indep_fams) >= 2:
        return {
            "sub_status": "FIRST_PARTY_VERIFIED",
            "lifecycle": "EXPECTED",
            "severity": "INFO",
            "next_recheck": _next_recheck(90, now),
            "recommended_action": "PERIODIC_RECHECK",
            "resolution": (
                f"Corporate group {group_name!r} first-party/own-content infrastructure verified across "
                f"{', '.join(first_party_fams)}; retaining {policy_class}"
            ),
            "evidence_snapshot": snapshot,
        }

    return {
        "sub_status": "EVIDENCE_INSUFFICIENT",
        "lifecycle": "EVIDENCE_INSUFFICIENT",
        "severity": "MEDIUM",
        "next_recheck": _next_recheck(14, now),
        "recommended_action": "COLLECT_MULTI_SOURCE_INFRA_EVIDENCE",
        "resolution": (
            f"Incomplete multi-source evidence (families={indep_fams}); "
            f"retaining {policy_class} and scheduling recheck"
        ),
        "evidence_snapshot": snapshot,
    }


def _investigate_other_finding_type(
    *,
    ftype: str,
    asn: int,
    policy_class: str,
    finding: dict[str, Any],
    prefixes: list[str],
    client: Any,
    coverage_sets: dict[str, IntervalSet] | None,
    now: datetime,
) -> dict[str, Any]:
    """Handle NEW_PREFIXES_DETECTED, OWNER_CHANGED, GLOBAL_GUARD_OVERLAP, MOAS, SPIKE, etc."""
    if ftype == "GLOBAL_GUARD_OVERLAP":
        return {
            "sub_status": "GLOBAL_GUARD_VIOLATION",
            "lifecycle": "POLICY_VIOLATION",
            "severity": "HIGH",
            "next_recheck": _next_recheck(1, now),
            "recommended_action": "OPEN_CORRECTIVE_PR_REMOVE_GLOBAL_GUARD_OVERLAP",
            "publish_gate": "BLOCK_NEW_PUBLICATION",
            "preserve_published_release": True,
            "auto_delete_release": False,
            "corrective_pr_ready": True,
            "incident": {
                "asn": asn,
                "subject": f"AS{asn}",
                "type": ftype,
                "policy_class": policy_class,
                "detected_at": now.isoformat(),
                "publish_gate": "BLOCK_NEW_PUBLICATION",
                "preserve_published_release": True,
                "auto_delete_release": False,
            },
            "resolution": finding.get("evidence") or f"AS{asn} overlaps Global Guard",
            "evidence_snapshot": {"asn": asn, "policy_class": policy_class, "prefixes": prefixes[:10]},
        }

    if ftype == "NEW_PREFIXES_DETECTED":
        cov = (
            compute_exact_dat_coverage(
                [p for p in prefixes if ":" not in p],
                [p for p in prefixes if ":" in p],
                coverage_sets,
            )
            if coverage_sets is not None
            else {}
        )
        return {
            "sub_status": "PREFIXES_RECORDED",
            "lifecycle": "CONFIRMED",
            "severity": finding.get("risk") or "MEDIUM",
            "next_recheck": _next_recheck(14, now),
            "recommended_action": "REVIEW_NEW_PREFIX_COVERAGE",
            "resolution": finding.get("evidence") or f"New prefixes recorded for AS{asn}",
            "evidence_snapshot": {
                "asn": asn,
                "policy_class": policy_class,
                "prefix_count": len(prefixes),
                "coverage": cov,
            },
        }

    if ftype == "OWNER_CHANGED":
        return {
            "sub_status": "OWNERSHIP_CHANGE_OBSERVED",
            "lifecycle": "CONFIRMED",
            "severity": "HIGH",
            "next_recheck": _next_recheck(7, now),
            "recommended_action": "CREATE_CORRECTIVE_PLAN_OWNERSHIP_CHANGE",
            "resolution": finding.get("evidence") or f"Ownership change detected for AS{asn}",
            "evidence_snapshot": {"asn": asn, "policy_class": policy_class},
        }

    if ftype in {"MOAS_OR_ORIGIN_CHANGE", "ANOMALOUS_ROUTE_SPIKE"}:
        return {
            "sub_status": "ROUTING_ANOMALY_CONFIRMED",
            "lifecycle": "CONFIRMED",
            "severity": finding.get("risk") or "HIGH",
            "next_recheck": _next_recheck(7, now),
            "recommended_action": "REVIEW_ROUTING_ANOMALY",
            "resolution": finding.get("evidence") or f"Routing anomaly {ftype} for AS{asn}",
            "evidence_snapshot": {"asn": asn, "policy_class": policy_class, "prefix_count": len(prefixes)},
        }

    if ftype == "COUNTRY_CHANGED_SIGNAL":
        return {
            "sub_status": "COUNTRY_SIGNAL_RECHECK",
            "lifecycle": "RECHECK_PENDING",
            "severity": finding.get("risk") or "MEDIUM",
            "next_recheck": _next_recheck(14, now),
            "recommended_action": "VERIFY_REGIONAL_AFFILIATION",
            "resolution": finding.get("evidence") or f"Country signal changed for AS{asn}",
            "evidence_snapshot": {"asn": asn, "policy_class": policy_class},
        }

    return {
        "sub_status": "UNCLASSIFIED_FINDING",
        "lifecycle": "RECHECK_PENDING",
        "severity": finding.get("risk") or "MEDIUM",
        "next_recheck": _next_recheck(7, now),
        "recommended_action": "MANUAL_REVIEW_FINDING",
        "resolution": finding.get("evidence") or f"Finding {ftype} queued for review",
        "evidence_snapshot": {"asn": asn, "type": ftype},
    }


def _policy_fingerprint(
    *,
    asn: int,
    policy_class: str,
    policy_note: str,
    is_byoip: bool,
    is_global_guard_asn: bool,
    static_override_nets: list[ipaddress._BaseNetwork] | None,
) -> str:
    payload = json.dumps(
        {
            "asn": asn,
            "policy_class": policy_class,
            "policy_note": policy_note,
            "is_byoip": is_byoip,
            "is_global_guard_asn": is_global_guard_asn,
            "static_overrides": sorted(str(n) for n in (static_override_nets or [])),
        },
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _hard_overlap_fingerprint(
    *,
    prefixes: list[str],
    hard_nets: list[ipaddress._BaseNetwork] | None,
    exclusion_layers: dict[str, list[ipaddress._BaseNetwork]] | None,
) -> str:
    ann = []
    for raw in prefixes:
        try:
            ann.append(ipaddress.ip_network(raw, strict=False))
        except ValueError:
            continue
    if not ann:
        return ""
    hits: list[str] = []
    if exclusion_layers is not None:
        for cat in EXCLUSION_CATEGORIES:
            for h in exclusion_layers.get(cat) or []:
                if any(a.version == h.version and a.overlaps(h) for a in ann):
                    hits.append(f"{cat}:{h}")
    elif hard_nets:
        for h in hard_nets:
            if any(a.version == h.version and a.overlaps(h) for a in ann):
                hits.append(f"hard:{h}")
    return hashlib.sha256(json.dumps(sorted(set(hits))).encode("utf-8")).hexdigest()[:16]


def _dat_overlap_fingerprint(prefixes: list[str], coverage_sets: dict[str, IntervalSet] | None) -> str:
    if coverage_sets is None:
        return ""
    v4 = [p for p in prefixes if ":" not in p]
    v6 = [p for p in prefixes if ":" in p]
    cov = compute_exact_dat_coverage(v4, v6, coverage_sets)
    return hashlib.sha256(
        json.dumps(
            {
                "v4_cov": cov.get("covered_v4_ips", 0),
                "v6_cov": cov.get("covered_v6_ips", 0),
                "hard_v4": cov.get("hard_excluded_v4_ips", 0),
            },
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()[:16]


def _enqueue_migrated_origins(
    research_state: dict[str, Any] | None,
    origin_asns: list[int],
    *,
    source_asn: int,
    migrated_to: dict[str, list[int]],
    now_iso: str,
) -> None:
    if research_state is None or not origin_asns:
        return
    cands = research_state.setdefault("candidates", {})
    for orig in origin_asns:
        key = str(orig)
        if key not in cands:
            cands[key] = {
                "asn": orig,
                "lifecycle_status": "NEW",
                "first_seen_at": now_iso,
                "organization": "",
                "presumed_group": "",
                "evidence_sources": [f"bgp-migration:AS{source_asn}"],
                "discovery_reasons": [f"Originates prefix migrated from AS{source_asn}: {sorted(migrated_to.keys())[:3]}"],
                "recheck_attempts": 0,
            }


def _apply_investigation_result(
    existing: dict[str, Any],
    inv: dict[str, Any],
    *,
    findings_state: dict[str, Any],
    now_iso: str,
) -> None:
    fkey = existing["key"]
    new_status = inv.get("lifecycle", existing.get("status") or "RECHECK_PENDING")
    if new_status == "INVESTIGATING":
        new_status = "RECHECK_PENDING"
    existing["status"] = new_status
    existing["severity"] = inv.get("severity", existing.get("severity") or "MEDIUM")
    existing["resolution"] = inv.get("resolution", existing.get("resolution") or "")
    existing["next_recheck"] = inv.get("next_recheck", "")
    if new_status != "RESOLVED" and not existing["next_recheck"]:
        existing["next_recheck"] = _next_recheck(30, datetime.fromisoformat(now_iso))
    existing["last_researched"] = now_iso
    existing["attempts"] = int(existing.get("attempts") or 0) + 1
    existing["rules_version"] = FINDINGS_RULES_VERSION
    if "sub_status" in inv:
        existing["sub_status"] = inv["sub_status"]
    if "recommended_action" in inv:
        existing["recommended_action"] = inv["recommended_action"]
    elif new_status == "RESOLVED":
        existing["recommended_action"] = "NONE"
    elif not existing.get("recommended_action"):
        existing["recommended_action"] = "PERIODIC_RECHECK"
    if "evidence_snapshot" in inv:
        existing["evidence_snapshot"] = inv["evidence_snapshot"]
        existing["evidence_fingerprint"] = hashlib.sha256(
            json.dumps(inv["evidence_snapshot"], sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()[:16]

    actions = findings_state.setdefault("corrective_actions", {})
    if new_status == "POLICY_VIOLATION" or (
        new_status == "CONFIRMED" and existing.get("recommended_action") not in {"", "NONE", "PERIODIC_RECHECK"}
    ):
        prev_act = actions.get(fkey) or {}
        act_status = prev_act.get("status") if prev_act.get("pr_number") else "PENDING_PR"
        actions[fkey] = {
            "key": fkey,
            "asn": existing["asn"],
            "subject": existing["subject"],
            "type": existing["type"],
            "status": act_status,
            "recommended_action": existing.get("recommended_action") or "",
            "publish_gate": inv.get("publish_gate", "NONE"),
            "preserve_published_release": bool(inv.get("preserve_published_release", True)),
            "auto_delete_release": bool(inv.get("auto_delete_release", False)),
            "pr_number": existing.get("pr_number") or prev_act.get("pr_number"),
            "updated_at": now_iso,
        }
        existing["corrective_action_status"] = act_status
    elif new_status in {"EXPECTED", "RESOLVED"}:
        if fkey in actions and actions[fkey].get("status") not in {"MERGED", "CANCELLED_RESOLVED"}:
            actions[fkey]["status"] = "CANCELLED_RESOLVED"
            actions[fkey]["updated_at"] = now_iso
        existing["corrective_action_status"] = "NONE" if new_status == "RESOLVED" else "MONITORING_ONLY"
    else:
        existing.setdefault("corrective_action_status", "NONE")

    if inv.get("incident"):
        incidents = findings_state.setdefault("incidents", [])
        incidents.append(inv["incident"])
        if len(incidents) > 100:
            findings_state["incidents"] = incidents[-100:]


def select_due_findings(
    findings_state: dict[str, Any],
    *,
    now: datetime | None = None,
    max_items: int = 20,
    finding_types: set[str] | None = None,
) -> list[str]:
    """Select finding keys whose next_recheck is due without scanning all monitored ASNs."""
    current = now or datetime.now(timezone.utc)
    now_iso = current.isoformat()
    store = findings_state.get("findings") or {}
    due: list[tuple[str, str]] = []
    for fkey, entry in store.items():
        if not isinstance(entry, dict):
            continue
        if finding_types and entry.get("type") not in finding_types:
            continue
        status = entry.get("status") or "NEW"
        if status not in REINVESTIGATABLE_STATUSES:
            continue
        next_at = entry.get("next_recheck") or ""
        if status == "INVESTIGATING" or not next_at or next_at <= now_iso:
            due.append((next_at, fkey))
    due.sort()
    return [fkey for _, fkey in due[:max_items]]


def run_due_findings_recheck(
    *,
    findings_state: dict[str, Any],
    client: Any,
    company_registry: dict[int, dict[str, str]] | None = None,
    company_policy: dict[int, dict[str, str]] | None = None,
    overlay_registry: dict[int, dict[str, str]] | None = None,
    global_guard_asns: frozenset[int] = frozenset(),
    hard_nets: list[ipaddress._BaseNetwork] | None = None,
    exclusion_layers: dict[str, list[ipaddress._BaseNetwork]] | None = None,
    coverage_sets: dict[str, IntervalSet] | None = None,
    previous_snapshots: dict[int, dict[str, Any]] | None = None,
    research_state: dict[str, Any] | None = None,
    max_items: int = 20,
    finding_types: set[str] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Bounded due-recheck pass for BGP_ANNOUNCEMENTS_DISAPPEARED and other due findings."""
    current = now or datetime.now(timezone.utc)
    now_iso = current.isoformat()
    store = findings_state.setdefault("findings", {})
    due_keys = select_due_findings(findings_state, now=current, max_items=max_items, finding_types=finding_types)
    rechecked = 0
    resolved = 0

    for fkey in due_keys:
        entry = store.get(fkey)
        if not entry:
            continue
        ftype = entry.get("type") or ""
        asn = int(entry["asn"])
        policy_class = (company_policy or {}).get(asn, {}).get("class") or "UNKNOWN"
        group_name = (company_registry or {}).get(asn, {}).get("group") or f"AS{asn}"
        entry["status"] = "INVESTIGATING"
        try:
            if ftype == "BGP_ANNOUNCEMENTS_DISAPPEARED":
                inv = investigate_bgp_disappearance(
                    asn=asn,
                    prev_snapshot=(previous_snapshots or {}).get(asn),
                    current_snapshot=None,
                    client=client,
                    attempts=int(entry.get("attempts") or 0),
                    now=current,
                )
                if inv.get("new_origin_asns"):
                    _enqueue_migrated_origins(
                        research_state,
                        inv["new_origin_asns"],
                        source_asn=asn,
                        migrated_to=inv.get("migrated_to") or {},
                        now_iso=now_iso,
                    )
            elif ftype == "HARD_EXCLUSION_OVERLAP" and (
                (hard_nets is not None or exclusion_layers is not None) and coverage_sets is not None
            ):
                prefixes: list[str] = []
                if client is not None:
                    ap = client.get_json(f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}")
                    prefixes = [
                        str(p.get("prefix"))
                        for p in ((ap.get("data") or {}).get("prefixes") or [])
                        if isinstance(p, dict) and p.get("prefix")
                    ]
                if not prefixes:
                    prev_snap = (previous_snapshots or {}).get(asn) or {}
                    prefixes = list(prev_snap.get("prefixes") or prev_snap.get("ipv4_prefixes") or [])
                inv = investigate_hard_exclusion_overlap(
                    asn=asn,
                    policy_class=policy_class,
                    announced_prefixes=prefixes,
                    hard_nets=hard_nets or [],
                    dat_ru_set=coverage_sets["ru"],
                    exclusion_layers=exclusion_layers,
                    policy_note=(company_policy or {}).get(asn, {}).get("note") or "",
                    is_global_guard_asn=(asn in global_guard_asns),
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
            else:
                inv = _investigate_other_finding_type(
                    ftype=ftype,
                    asn=asn,
                    policy_class=policy_class,
                    finding={"evidence": entry.get("evidence") or "", "risk": entry.get("severity") or "MEDIUM"},
                    prefixes=[],
                    client=client,
                    coverage_sets=coverage_sets,
                    now=current,
                )
            _apply_investigation_result(entry, inv, findings_state=findings_state, now_iso=now_iso)
            rechecked += 1
            if entry.get("status") == "RESOLVED":
                resolved += 1
        except AuditBudgetExpired:
            entry["status"] = "RECHECK_PENDING"
            entry["next_recheck"] = now_iso
            entry["recommended_action"] = "RETRY_AFTER_BUDGET_TIMEOUT"
            break
        except SourceUnavailableError:
            entry["status"] = "SOURCE_UNAVAILABLE"
            entry["next_recheck"] = _next_recheck(1, current)
            entry["recommended_action"] = "RETRY_WHEN_SOURCE_AVAILABLE"
        except Exception as exc:
            entry["status"] = "RECHECK_PENDING"
            entry["next_recheck"] = _next_recheck(1, current)
            entry["recommended_action"] = "RETRY_AFTER_INVESTIGATION_ERROR"
            entry["last_error"] = str(exc)

    return {"due_total": len(due_keys), "rechecked": rechecked, "resolved": resolved}


def reconcile_findings(
    *,
    monitoring_report: dict[str, Any],
    findings_state: dict[str, Any],
    client: Any = None,
    company_registry: dict[int, dict[str, str]] | None = None,
    company_policy: dict[int, dict[str, str]] | None = None,
    overlay_registry: dict[int, dict[str, str]] | None = None,
    global_guard_asns: frozenset[int] = frozenset(),
    hard_nets: list[ipaddress._BaseNetwork] | None = None,
    exclusion_layers: dict[str, list[ipaddress._BaseNetwork]] | None = None,
    coverage_sets: dict[str, IntervalSet] | None = None,
    previous_snapshots: dict[int, dict[str, Any]] | None = None,
    research_state: dict[str, Any] | None = None,
    hard_exclusions_loaded: bool = True,
    policy_metadata: dict[int, dict[str, Any]] | None = None,
    max_investigate: int = 20,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Deduplicate, investigate, and persist lifecycle state for monitoring findings."""
    current = now or datetime.now(timezone.utc)
    now_iso = current.isoformat()
    store: dict[str, dict[str, Any]] = findings_state.setdefault("findings", {})
    findings_state.setdefault("corrective_actions", {})
    findings_state.setdefault("incidents", [])
    findings_state["rules_version"] = FINDINGS_RULES_VERSION

    # Recover any stale INVESTIGATING records left by an interrupted run
    for entry in store.values():
        if isinstance(entry, dict) and entry.get("status") == "INVESTIGATING":
            entry["status"] = "RECHECK_PENDING"
            entry["next_recheck"] = now_iso
            entry.setdefault("recommended_action", "RETRY_AFTER_INTERRUPTED_RUN")

    seen_keys: set[str] = set()
    verified_subjects: set[str] = set()
    new_count = 0
    changed_count = 0
    investigated = 0
    budget_expired = False

    for row in monitoring_report.get("monitored_asns") or []:
        asn = int(row["asn"])
        subject = f"AS{asn}"
        policy_class = row.get("policy_class") or (company_policy or {}).get(asn, {}).get("class") or "UNKNOWN"
        policy_note = (company_policy or {}).get(asn, {}).get("note", "")
        group_name = row.get("group") or subject
        snap = row.get("snapshot")
        prefixes = ((snap or {}).get("ipv4_prefixes") or []) + ((snap or {}).get("ipv6_prefixes") or [])
        holder = (snap or {}).get("holder") or ""

        if row.get("status") not in {"SOURCE_UNAVAILABLE", "UNKNOWN"} and snap is not None:
            verified_subjects.add(subject)

        p_meta = (policy_metadata or {}).get(asn, {})
        is_byoip = bool(p_meta.get("is_byoip", False))
        static_nets = p_meta.get("static_override_nets")
        pol_fp = _policy_fingerprint(
            asn=asn,
            policy_class=policy_class,
            policy_note=policy_note,
            is_byoip=is_byoip,
            is_global_guard_asn=(asn in global_guard_asns),
            static_override_nets=static_nets,
        )
        hard_fp = _hard_overlap_fingerprint(
            prefixes=prefixes,
            hard_nets=hard_nets,
            exclusion_layers=exclusion_layers,
        )
        dat_fp = _dat_overlap_fingerprint(prefixes, coverage_sets)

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
                policy_note=policy_note,
                evidence=finding.get("evidence") or "",
                prefixes=prefixes,
                holder=holder,
                hard_exclusions_fingerprint=hard_fp,
                production_policy_fingerprint=pol_fp,
                dat_coverage_fingerprint=dat_fp,
                rules_version=FINDINGS_RULES_VERSION,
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
                    "policy_fingerprint": pol_fp,
                    "rules_version": FINDINGS_RULES_VERSION,
                    "first_seen": now_iso,
                    "last_seen": now_iso,
                    "last_researched": "",
                    "severity": finding.get("risk") or "MEDIUM",
                    "evidence": finding.get("evidence") or "",
                    "resolution": "",
                    "recommended_action": "INVESTIGATE_FINDING",
                    "status": "RESEARCH_PENDING",
                    "next_recheck": now_iso,
                    "attempts": 0,
                    "pr_number": None,
                    "corrective_action_status": "NONE",
                }
                store[fkey] = existing
            else:
                existing["last_seen"] = now_iso
                existing["evidence"] = finding.get("evidence") or existing.get("evidence") or ""
                if existing.get("fingerprint") != fp or existing.get("rules_version") != FINDINGS_RULES_VERSION:
                    changed_count += 1
                    existing["fingerprint"] = fp
                    existing["policy_fingerprint"] = pol_fp
                    existing["rules_version"] = FINDINGS_RULES_VERSION
                    existing["status"] = "RECHECK_PENDING"
                    existing["next_recheck"] = now_iso

            needs_research = (
                not budget_expired
                and existing["status"] in REINVESTIGATABLE_STATUSES
                and (not existing.get("next_recheck") or existing["next_recheck"] <= now_iso)
            )
            if needs_research and investigated < max_investigate:
                investigated += 1
                existing["status"] = "INVESTIGATING"
                inv: dict[str, Any] = {}
                try:
                    if ftype == "HARD_EXCLUSION_OVERLAP" and (
                        (hard_nets is not None or exclusion_layers is not None) and coverage_sets is not None
                    ):
                        inv = investigate_hard_exclusion_overlap(
                            asn=asn,
                            policy_class=policy_class,
                            announced_prefixes=prefixes,
                            hard_nets=hard_nets or [],
                            dat_ru_set=coverage_sets["ru"],
                            exclusion_layers=exclusion_layers,
                            policy_note=policy_note,
                            is_byoip=is_byoip,
                            is_global_guard_asn=(asn in global_guard_asns),
                            static_override_nets=static_nets,
                            hard_sources_unavailable=not hard_exclusions_loaded,
                            now=current,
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
                        if inv.get("new_origin_asns"):
                            _enqueue_migrated_origins(
                                research_state,
                                inv["new_origin_asns"],
                                source_asn=asn,
                                migrated_to=inv.get("migrated_to") or {},
                                now_iso=now_iso,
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
                    else:
                        inv = _investigate_other_finding_type(
                            ftype=ftype,
                            asn=asn,
                            policy_class=policy_class,
                            finding=finding,
                            prefixes=prefixes,
                            client=client,
                            coverage_sets=coverage_sets,
                            now=current,
                        )
                except AuditBudgetExpired:
                    budget_expired = True
                    existing["status"] = "RECHECK_PENDING"
                    existing["next_recheck"] = now_iso
                    existing["recommended_action"] = "RETRY_AFTER_BUDGET_TIMEOUT"
                    existing["last_error"] = "AuditBudgetExpired"
                    inv = {}
                except SourceUnavailableError as exc:
                    inv = {
                        "sub_status": "SOURCE_UNAVAILABLE",
                        "lifecycle": "SOURCE_UNAVAILABLE",
                        "severity": "UNKNOWN",
                        "next_recheck": _next_recheck(1, current),
                        "recommended_action": "RETRY_WHEN_SOURCE_AVAILABLE",
                        "resolution": f"Upstream source unavailable: {exc}",
                    }
                except Exception as exc:
                    inv = {
                        "sub_status": "INVESTIGATION_ERROR",
                        "lifecycle": "RECHECK_PENDING",
                        "severity": existing.get("severity") or "MEDIUM",
                        "next_recheck": _next_recheck(1, current),
                        "recommended_action": "RETRY_AFTER_INVESTIGATION_ERROR",
                        "resolution": f"Investigation error recovered to RECHECK_PENDING: {exc}",
                    }

                if inv:
                    _apply_investigation_result(existing, inv, findings_state=findings_state, now_iso=now_iso)
                elif existing.get("status") == "INVESTIGATING":
                    existing["status"] = "RECHECK_PENDING"
                    existing["next_recheck"] = _next_recheck(1, current)
                    existing["recommended_action"] = "RETRY_INVESTIGATION"

    # Mark findings that disappeared ONLY when monitoring was unrestricted AND the specific ASN was verified
    if monitoring_report.get("status") not in {"PARTIAL_BUDGET", "SOURCE_UNAVAILABLE", "UNKNOWN"}:
        for fkey, entry in store.items():
            if fkey in seen_keys or entry.get("status") == "RESOLVED":
                continue
            if entry.get("subject") not in verified_subjects:
                continue
            if entry.get("type") == "HARD_EXCLUSION_OVERLAP" and not hard_exclusions_loaded:
                continue
            if entry.get("status") == "EXPECTED" and entry.get("type") != "HARD_EXCLUSION_OVERLAP":
                continue
            entry["status"] = "RESOLVED"
            entry["next_recheck"] = ""
            entry["recommended_action"] = "NONE"
            entry["corrective_action_status"] = "NONE"
            entry["resolution"] = "Condition no longer observed in verified monitoring pass"
            entry["last_researched"] = now_iso
            actions = findings_state.get("corrective_actions") or {}
            if fkey in actions and actions[fkey].get("status") not in {"MERGED", "CANCELLED_RESOLVED"}:
                actions[fkey]["status"] = "CANCELLED_RESOLVED"
                actions[fkey]["updated_at"] = now_iso

    findings_list = list(store.values())
    active_items = [f for f in findings_list if f.get("status") not in {"RESOLVED", "EXPECTED"}]
    actions_map = findings_state.get("corrective_actions") or {}
    pending_pr = sum(
        1
        for a in actions_map.values()
        if isinstance(a, dict) and a.get("status") in {"PENDING_PR", "PR_OPEN"}
    )
    return {
        "unique_asns_total": len({f["subject"] for f in findings_list}),
        "unique_affected_asns": len({f["subject"] for f in active_items}),
        "findings_total": len(findings_list),
        "active_findings": len(active_items),
        "new_findings": new_count,
        "changed_findings": changed_count,
        "confirmed_findings": sum(1 for f in findings_list if f.get("status") == "CONFIRMED"),
        "expected_findings": sum(1 for f in findings_list if f.get("status") == "EXPECTED"),
        "expected_overlaps": sum(
            1
            for f in findings_list
            if f.get("type") == "HARD_EXCLUSION_OVERLAP" and f.get("status") == "EXPECTED"
        ),
        "source_unavailable_findings": sum(1 for f in findings_list if f.get("status") == "SOURCE_UNAVAILABLE"),
        "evidence_insufficient_findings": sum(1 for f in findings_list if f.get("status") == "EVIDENCE_INSUFFICIENT"),
        "recheck_pending_findings": sum(1 for f in findings_list if f.get("status") == "RECHECK_PENDING"),
        "resolved_findings": sum(1 for f in findings_list if f.get("status") == "RESOLVED"),
        "policy_violations": sum(1 for f in findings_list if f.get("status") == "POLICY_VIOLATION"),
        "pending_corrective_pr": pending_pr,
        "investigated_count": investigated,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--findings-state", type=Path, required=True)
    parser.add_argument("--research-state", type=Path, default=None)
    parser.add_argument("--due-recheck", action="store_true", help="Run bounded due-recheck on due findings")
    parser.add_argument("--max-items", type=int, default=20)
    parser.add_argument("--finding-type", action="append", default=None)
    parser.add_argument("--cache-dir", type=Path, default=None)
    args = parser.parse_args(argv)

    from build_company_asn_prefix_classes_v41 import read_company_registry, read_policy
    from v41_global_guard import DEFAULT_GLOBAL_GUARD_PATH, load_global_guard_asns
    from v42_asn_audit import BoundedHttpClient, DATA_DIR
    from v42_asn_research import load_research_state, save_research_state
    from v42_service_overlay import DEFAULT_PATH as OVERLAY_DEFAULT_PATH, read_overlay_registry

    f_state = load_findings_state(args.findings_state)
    r_state = load_research_state(args.research_state) if args.research_state else None
    if args.due_recheck:
        comp = read_company_registry(DATA_DIR / "geoip_RU_company_asns.tsv")
        pol = read_policy(DATA_DIR / "geoip_RU_company_asn_policy.tsv", comp)
        ov = read_overlay_registry(OVERLAY_DEFAULT_PATH)
        gg = load_global_guard_asns(DEFAULT_GLOBAL_GUARD_PATH)
        client = BoundedHttpClient(cache_dir=args.cache_dir)
        res = run_due_findings_recheck(
            findings_state=f_state,
            client=client,
            company_registry=comp,
            company_policy=pol,
            overlay_registry=ov,
            global_guard_asns=gg,
            research_state=r_state,
            max_items=args.max_items,
            finding_types=set(args.finding_type) if args.finding_type else None,
        )
        save_findings_state(args.findings_state, f_state)
        if args.research_state and r_state is not None:
            save_research_state(args.research_state, r_state)
        print(json.dumps(res, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
