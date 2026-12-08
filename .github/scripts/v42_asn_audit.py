#!/usr/bin/env python3
"""Automated corporate ASN monitoring and candidate discovery for GeoIP v42.

Read-only audit: never mutates production registries or publishes changes.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from build_company_asn_prefix_classes_v41 import read_company_registry, read_policy
from v41_global_guard import DEFAULT_GLOBAL_GUARD_PATH, load_global_guard_asns
from v42_service_overlay import DEFAULT_PATH as OVERLAY_DEFAULT_PATH, read_overlay_registry

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
RIPE_ORG_RE = re.compile(r"(ORG-[A-Z0-9-]+-RIPE)", re.IGNORECASE)
RIPE_MNT_RE = re.compile(r"([A-Z0-9-]+-MNT)", re.IGNORECASE)
HOSTING_HINTS = ("hosting", "vps", "cloud", "colocation", "datacenter", "dedicated", "isp", "telecom")


class SourceUnavailableError(RuntimeError):
    """Raised when an upstream research API cannot be reached or rate-limits."""


class BoundedHttpClient:
    """Rate-limited, bounded-retry HTTP JSON client with optional disk cache."""

    def __init__(
        self,
        *,
        timeout: float = 12.0,
        max_retries: int = 2,
        min_interval: float = 0.25,
        cache_dir: Path | None = None,
        fetcher: Callable[[str, float], bytes] | None = None,
    ) -> None:
        self.timeout = timeout
        self.max_retries = max_retries
        self.min_interval = min_interval
        self.cache_dir = cache_dir
        self._fetcher = fetcher
        self._last_request_ts = 0.0

    def get_json(self, url: str) -> dict[str, Any]:
        if self.cache_dir is not None:
            key = hashlib.sha256(url.encode("utf-8")).hexdigest()
            cache_file = self.cache_dir / f"{key}.json"
            if cache_file.is_file():
                try:
                    return json.loads(cache_file.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    pass

        last_err: Exception | None = None
        for attempt in range(self.max_retries + 1):
            elapsed = time.monotonic() - self._last_request_ts
            if self.min_interval > 0 and elapsed < self.min_interval:
                time.sleep(self.min_interval - elapsed)
            self._last_request_ts = time.monotonic()
            try:
                if self._fetcher is not None:
                    raw = self._fetcher(url, self.timeout)
                else:
                    req = urllib.request.Request(
                        url,
                        headers={"User-Agent": "Geoip-ru-server-v42-audit/1.0", "Accept": "application/json"},
                    )
                    with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                        raw = resp.read()
                payload = json.loads(raw.decode("utf-8"))
                if self.cache_dir is not None:
                    self.cache_dir.mkdir(parents=True, exist_ok=True)
                    key = hashlib.sha256(url.encode("utf-8")).hexdigest()
                    (self.cache_dir / f"{key}.json").write_text(json.dumps(payload), encoding="utf-8")
                return payload
            except urllib.error.HTTPError as exc:
                last_err = exc
                if exc.code in (429, 502, 503, 504) and attempt < self.max_retries:
                    time.sleep(min(2.0 * (attempt + 1), 5.0))
                    continue
                raise SourceUnavailableError(f"HTTP {exc.code} for {url}") from exc
            except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
                last_err = exc
                if attempt < self.max_retries:
                    time.sleep(1.0 * (attempt + 1))
                    continue
                raise SourceUnavailableError(f"Request failed for {url}: {exc}") from exc
        raise SourceUnavailableError(f"Request failed for {url}: {last_err}")


def fetch_ripestat_asn_snapshot(client: BoundedHttpClient, asn: int) -> dict[str, Any]:
    """Fetch holder, country, and announced prefixes for an ASN from RIPEstat."""
    ov_url = f"https://stat.ripe.net/data/as-overview/data.json?resource=AS{asn}"
    ap_url = f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}"
    overview = client.get_json(ov_url).get("data") or {}
    announced = client.get_json(ap_url).get("data") or {}

    prefixes = [item.get("prefix") for item in (announced.get("prefixes") or []) if item.get("prefix")]
    v4 = [p for p in prefixes if ":" not in p]
    v6 = [p for p in prefixes if ":" in p]
    holder = (overview.get("holder") or "").strip()
    block = overview.get("block") or {}
    country = (overview.get("country") or block.get("country") or "").strip().upper()
    return {
        "asn": asn,
        "holder": holder,
        "country": country,
        "announced": bool(overview.get("announced", bool(prefixes))),
        "ipv4_prefixes": sorted(set(v4)),
        "ipv6_prefixes": sorted(set(v6)),
        "sources": ["ripestat:as-overview", "ripestat:announced-prefixes"],
    }


def _load_prefix_set(path: Path | None) -> list[ipaddress._BaseNetwork]:
    if path is None or not path.is_file():
        return []
    nets: list[ipaddress._BaseNetwork] = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        token = raw.partition("#")[0].strip()
        if not token:
            continue
        try:
            nets.append(ipaddress.ip_network(token, strict=False))
        except ValueError:
            continue
    return nets


def _prefixes_overlap(prefixes: list[str], mask_nets: list[ipaddress._BaseNetwork]) -> list[str]:
    if not prefixes or not mask_nets:
        return []
    hits: list[str] = []
    for p in prefixes:
        try:
            net = ipaddress.ip_network(p, strict=False)
        except ValueError:
            continue
        if any(net.version == m.version and net.overlaps(m) for m in mask_nets):
            hits.append(p)
    return hits


def monitor_existing_asns(
    *,
    company_registry: dict[int, dict[str, str]],
    company_policy: dict[int, dict[str, str]],
    overlay_registry: dict[int, dict[str, str]],
    global_guard_asns: frozenset[int],
    client: BoundedHttpClient | None,
    previous_report: dict[str, Any] | None = None,
    hard_exclusions_path: Path | None = None,
    max_asns: int | None = None,
) -> dict[str, Any]:
    """Monitor existing corporate and Verified Service Overlay ASNs for anomalies."""
    prev_by_asn: dict[int, dict[str, Any]] = {}
    if previous_report:
        for item in (previous_report.get("monitored_asns") or []):
            if isinstance(item, dict) and "asn" in item:
                prev_by_asn[int(item["asn"])] = item

    hard_nets = _load_prefix_set(hard_exclusions_path)
    all_targets: list[tuple[int, str, str, str]] = []
    for asn in sorted(company_registry):
        cls = company_policy.get(asn, {}).get("class", "UNKNOWN")
        all_targets.append((asn, "CORPORATE", company_registry[asn]["group"], cls))
    for asn in sorted(overlay_registry):
        all_targets.append((asn, "VERIFIED_SERVICE_OVERLAY", overlay_registry[asn]["service"], "SERVICE_OVERLAY"))

    if max_asns is not None and max_asns > 0:
        all_targets = all_targets[:max_asns]

    results: list[dict[str, Any]] = []
    unavailable_count = 0
    alert_count = 0

    for asn, source_layer, group_name, policy_class in all_targets:
        findings: list[dict[str, str]] = []
        if asn in global_guard_asns:
            findings.append({
                "type": "GLOBAL_GUARD_OVERLAP",
                "signal_kind": "CONFIRMED_CHANGE",
                "risk": "HIGH",
                "evidence": f"AS{asn} is present in Global Guard DENY_GEOIP_ONLY / AS714",
            })

        snap: dict[str, Any] | None = None
        status = "PASS"
        if client is not None:
            try:
                snap = fetch_ripestat_asn_snapshot(client, asn)
            except SourceUnavailableError as exc:
                status = "SOURCE_UNAVAILABLE"
                unavailable_count += 1
                findings.append({
                    "type": "SOURCE_UNAVAILABLE",
                    "signal_kind": "SOURCE_UNAVAILABLE",
                    "risk": "UNKNOWN",
                    "evidence": str(exc),
                })
        else:
            status = "UNKNOWN"

        if snap is not None:
            total_prefixes = len(snap["ipv4_prefixes"]) + len(snap["ipv6_prefixes"])
            if total_prefixes == 0:
                findings.append({
                    "type": "BGP_ANNOUNCEMENTS_DISAPPEARED",
                    "signal_kind": "CONFIRMED_CHANGE",
                    "risk": "HIGH" if policy_class == "CORE_CORPORATE" else "MEDIUM",
                    "evidence": f"AS{asn} currently announces 0 prefixes in RIPEstat",
                })

            holder_lower = snap["holder"].lower()
            if policy_class == "CORE_CORPORATE" and any(hint in holder_lower for hint in HOSTING_HINTS):
                findings.append({
                    "type": "POSSIBLE_MIXED_HOSTING",
                    "signal_kind": "HEURISTIC_RISK",
                    "risk": "MEDIUM",
                    "evidence": f"CORE_CORPORATE AS{asn} holder {snap['holder']!r} matches hosting/ISP keyword",
                })

            if source_layer == "VERIFIED_SERVICE_OVERLAY":
                expected_country = overlay_registry[asn]["country"]
                if snap["country"] and snap["country"] != expected_country:
                    findings.append({
                        "type": "COUNTRY_CHANGED_SIGNAL",
                        "signal_kind": "HEURISTIC_RISK",
                        "risk": "MEDIUM",
                        "evidence": f"RIR country {snap['country']} differs from registry {expected_country} (review signal)",
                    })

            if hard_nets:
                hard_hits = _prefixes_overlap(snap["ipv4_prefixes"] + snap["ipv6_prefixes"], hard_nets)
                if hard_hits:
                    findings.append({
                        "type": "HARD_EXCLUSION_OVERLAP",
                        "signal_kind": "CONFIRMED_CHANGE",
                        "risk": "MEDIUM",
                        "evidence": f"{len(hard_hits)} prefix(es) overlap hard exclusions (e.g. {hard_hits[0]})",
                    })

            prev = prev_by_asn.get(asn)
            if prev and prev.get("snapshot"):
                prev_snap = prev["snapshot"]
                if prev_snap.get("holder") and snap["holder"] and prev_snap["holder"] != snap["holder"]:
                    findings.append({
                        "type": "OWNER_CHANGED",
                        "signal_kind": "CONFIRMED_CHANGE",
                        "risk": "HIGH",
                        "evidence": f"Holder changed from {prev_snap['holder']!r} to {snap['holder']!r}",
                    })
                if prev_snap.get("country") and snap["country"] and prev_snap["country"] != snap["country"]:
                    findings.append({
                        "type": "COUNTRY_CHANGED_SIGNAL",
                        "signal_kind": "HEURISTIC_RISK",
                        "risk": "MEDIUM",
                        "evidence": f"Country changed from {prev_snap['country']} to {snap['country']} (review signal)",
                    })
                prev_v4 = set(prev_snap.get("ipv4_prefixes", []))
                prev_v6 = set(prev_snap.get("ipv6_prefixes", []))
                cur_v4 = set(snap["ipv4_prefixes"])
                cur_v6 = set(snap["ipv6_prefixes"])
                excluded_raw = overlay_registry.get(asn, {}).get("excluded_prefixes", "-")
                excluded_set = set() if excluded_raw == "-" else {p.strip() for p in excluded_raw.split(",") if p.strip()}
                new_prefixes = sorted((cur_v4 - prev_v4 - excluded_set) | (cur_v6 - prev_v6 - excluded_set))
                if new_prefixes:
                    findings.append({
                        "type": "NEW_PREFIXES_DETECTED",
                        "signal_kind": "CONFIRMED_CHANGE",
                        "risk": "HIGH" if source_layer == "VERIFIED_SERVICE_OVERLAY" else "MEDIUM",
                        "evidence": f"{len(new_prefixes)} new prefix(es) detected (e.g. {', '.join(new_prefixes[:3])})",
                    })
                    if client is not None:
                        for new_p in new_prefixes[:3]:
                            try:
                                po_url = "https://stat.ripe.net/data/prefix-overview/data.json?" + urllib.parse.urlencode({"resource": new_p})
                                po_data = client.get_json(po_url).get("data") or {}
                                origins = sorted({int(a["asn"]) for a in (po_data.get("asns") or []) if "asn" in a})
                                if len(origins) > 1 or (origins and asn not in origins):
                                    findings.append({
                                        "type": "MOAS_OR_ORIGIN_CHANGE",
                                        "signal_kind": "CONFIRMED_CHANGE",
                                        "risk": "HIGH",
                                        "evidence": f"New prefix {new_p} observed with origins {origins}",
                                    })
                            except SourceUnavailableError:
                                pass
                prev_total = len(prev_v4) + len(prev_v6)
                if prev_total > 0 and total_prefixes >= max(prev_total * 2, prev_total + 25):
                    findings.append({
                        "type": "ANOMALOUS_ROUTE_SPIKE",
                        "signal_kind": "HEURISTIC_RISK",
                        "risk": "HIGH",
                        "evidence": f"Prefix count jumped from {prev_total} to {total_prefixes}",
                    })

            if any(f["risk"] in {"HIGH", "MEDIUM"} for f in findings):
                status = "REVIEW_REQUIRED"
                alert_count += 1

        results.append({
            "asn": asn,
            "layer": source_layer,
            "group": group_name,
            "policy_class": policy_class,
            "status": status,
            "findings": findings,
            "snapshot": snap,
        })

    overall = "PASS"
    if unavailable_count == len(results) and results:
        overall = "SOURCE_UNAVAILABLE"
    elif unavailable_count > 0:
        overall = "PARTIAL_SOURCE_UNAVAILABLE"
    elif alert_count > 0:
        overall = "REVIEW_REQUIRED"

    return {
        "status": overall,
        "baseline_status": "FOUND" if previous_report else "MISSING_OR_EXPIRED",
        "total_monitored": len(results),
        "alerts": alert_count,
        "source_unavailable": unavailable_count,
        "monitored_asns": results,
    }


def _extract_ripe_handles(company_registry: dict[int, dict[str, str]]) -> dict[str, set[str]]:
    """Extract ORG-*-RIPE and *-MNT handles from existing corporate registry evidence."""
    orgs: dict[str, set[str]] = {}
    for row in company_registry.values():
        group = row["group"]
        text = f"{row['entity']} {row['evidence']}"
        for match in RIPE_ORG_RE.findall(text):
            orgs.setdefault(match.upper(), set()).add(group)
        for match in RIPE_MNT_RE.findall(text):
            orgs.setdefault(match.upper(), set()).add(group)
    return orgs


def _resolve_group_handles_via_whois(
    client: BoundedHttpClient,
    company_registry: dict[int, dict[str, str]],
    *,
    start_cursor: int,
    max_groups: int,
) -> tuple[dict[str, set[str]], int, int, int, list[str]]:
    """Resolve ORG/MNT handles from RIPEstat WHOIS for a rotated slice of corporate groups."""
    by_group: dict[str, list[int]] = {}
    for asn, row in sorted(company_registry.items()):
        by_group.setdefault(row["group"], []).append(asn)
    sorted_groups = sorted(by_group.items())
    total_groups = len(sorted_groups)
    if total_groups == 0:
        return {}, 0, 0, 0, []

    cursor = start_cursor % total_groups
    rotated = sorted_groups[cursor:] + sorted_groups[:cursor]
    handles: dict[str, set[str]] = {}
    errors: list[str] = []
    queried_groups = 0
    for group, asns in rotated:
        if queried_groups >= max_groups:
            break
        queried_groups += 1
        rep_asn = asns[0]
        url = f"https://stat.ripe.net/data/whois/data.json?resource=AS{rep_asn}"
        try:
            payload = client.get_json(url).get("data") or {}
        except SourceUnavailableError as exc:
            errors.append(str(exc))
            continue
        for rec in payload.get("records") or []:
            for attr in rec:
                key = (attr.get("key") or "").lower()
                val = (attr.get("value") or "").strip().upper()
                if key == "org" and val.startswith("ORG-"):
                    handles.setdefault(val, set()).add(group)
                elif key == "mnt-by" and val and not val.startswith(("RIPE-NCC-", "ARIN-", "APNIC-", "LACNIC-", "AFRINIC-")):
                    handles.setdefault(val, set()).add(group)
    next_cursor = (cursor + queried_groups) % total_groups
    return handles, total_groups, cursor, next_cursor, errors


def discover_candidate_asns(
    *,
    company_registry: dict[int, dict[str, str]],
    overlay_registry: dict[int, dict[str, str]],
    global_guard_asns: frozenset[int],
    client: BoundedHttpClient | None,
    previous_report: dict[str, Any] | None = None,
    ru_prefixes_path: Path | None = None,
    max_queries: int = 20,
) -> dict[str, Any]:
    """Discover new corporate ASN candidates via RIPE DB inverse lookups and RIPEstat."""
    if client is None:
        return {"status": "SOURCE_UNAVAILABLE", "candidates": [], "errors": ["No HTTP client configured"]}

    known_asns = set(company_registry) | set(overlay_registry) | set(global_guard_asns)
    ru_nets = _load_prefix_set(ru_prefixes_path)
    prev_fingerprints: dict[int, str] = {}
    if previous_report:
        for cand in (previous_report.get("discovery", {}).get("candidates") or []):
            if "asn" in cand and "fingerprint" in cand:
                prev_fingerprints[int(cand["asn"])] = cand["fingerprint"]

    handles = _extract_ripe_handles(company_registry)
    errors: list[str] = []
    if handles:
        sorted_handles = sorted(handles.items())
        total_units = len(sorted_handles)
        start_cursor = 0
        if previous_report and total_units > 0:
            raw_cursor = (previous_report.get("discovery") or {}).get("next_cursor", 0)
            if isinstance(raw_cursor, int) and raw_cursor >= 0:
                start_cursor = raw_cursor % total_units
        rotated_handles = sorted_handles[start_cursor:] + sorted_handles[:start_cursor]
        queried_units = 0
        query_items: list[tuple[str, set[str]]] = []
        for handle, groups in rotated_handles:
            if queried_units >= max_queries:
                break
            queried_units += 1
            query_items.append((handle, groups))
        next_cursor = (start_cursor + queried_units) % total_units if total_units > 0 else 0
    else:
        raw_cursor = int((previous_report or {}).get("discovery", {}).get("next_cursor", 0) or 0)
        group_budget = max(1, max_queries // 2)
        resolved_handles, total_units, start_cursor, next_cursor, whois_errors = _resolve_group_handles_via_whois(
            client, company_registry, start_cursor=raw_cursor, max_groups=group_budget
        )
        errors.extend(whois_errors)
        query_items = sorted(resolved_handles.items())[:max_queries]

    candidates_by_asn: dict[int, dict[str, Any]] = {}
    queried = 0

    for handle, groups in query_items:
        if queried >= max_queries:
            break
        queried += 1
        attr = "org" if handle.startswith("ORG-") else "mnt-by"
        url = (
            "https://rest.db.ripe.net/search.json?"
            + urllib.parse.urlencode({"inverse-attribute": attr, "type-filter": "aut-num", "query-string": handle})
        )
        try:
            data = client.get_json(url)
        except SourceUnavailableError as exc:
            errors.append(str(exc))
            continue

        objects = ((data.get("objects") or {}).get("object")) or []
        if len(objects) > 100 and attr == "mnt-by":
            # Generic/shared ISP maintainer; skip to avoid unbounded noise and API load.
            continue
        for obj in objects:
            pk = ((obj.get("primary-key") or {}).get("attribute") or [{}])[0].get("value", "")
            if not pk.upper().startswith("AS") or not pk[2:].isdigit():
                continue
            asn = int(pk[2:])
            if asn in known_asns:
                continue
            attrs = {a.get("name"): a.get("value") for a in ((obj.get("attributes") or {}).get("attribute") or [])}
            org_name = attrs.get("as-name") or attrs.get("descr") or ""
            entry = candidates_by_asn.setdefault(
                asn,
                {
                    "asn": asn,
                    "organization": org_name,
                    "presumed_group": ", ".join(sorted(groups)),
                    "evidence_sources": set(),
                    "discovery_reasons": set(),
                },
            )
            entry["evidence_sources"].add(f"ripe-db:inverse-{attr}:{handle}")
            entry["discovery_reasons"].add(f"Shared RIPE {attr} handle {handle}")

    final_candidates: list[dict[str, Any]] = []
    for asn in sorted(candidates_by_asn)[:50]:
        item = candidates_by_asn[asn]
        try:
            snap = fetch_ripestat_asn_snapshot(client, asn)
        except SourceUnavailableError as exc:
            errors.append(str(exc))
            snap = {"holder": item["organization"], "country": "UNKNOWN", "ipv4_prefixes": [], "ipv6_prefixes": [], "sources": []}

        v4 = snap["ipv4_prefixes"]
        v6 = snap["ipv6_prefixes"]
        already_in_ru = len(_prefixes_overlap(v4 + v6, ru_nets))
        potential_gain = len(v4) + len(v6) - already_in_ru
        holder = snap["holder"] or item["organization"]
        is_hosting = any(h in holder.lower() for h in HOSTING_HINTS)
        rec_class = "SHARED_INFRA" if is_hosting else "CORE_CORPORATE"
        false_risk = "HIGH" if (is_hosting or snap["country"] not in {"RU", "BY", "KZ", ""}) else "LOW"
        sources = sorted(item["evidence_sources"] | set(snap["sources"]))
        reasons = sorted(item["discovery_reasons"])

        fp_payload = json.dumps({
            "asn": asn,
            "holder": holder,
            "country": snap["country"],
            "v4": v4,
            "v6": v6,
            "reasons": reasons,
        }, sort_keys=True)
        fp = hashlib.sha256(fp_payload.encode("utf-8")).hexdigest()[:16]
        dedup_status = "UNCHANGED" if prev_fingerprints.get(asn) == fp else ("CHANGED" if asn in prev_fingerprints else "NEW")

        final_candidates.append({
            "asn": asn,
            "organization": holder,
            "presumed_group": item["presumed_group"],
            "rir_country": snap["country"] or "UNKNOWN",
            "active_ipv4_prefixes": v4,
            "active_ipv6_prefixes": v6,
            "evidence_sources": sources,
            "discovery_reason": "; ".join(reasons),
            "recommended_class": rec_class,
            "current_ru_coverage": already_in_ru,
            "potential_coverage_gain": max(potential_gain, 0),
            "false_direct_risk": false_risk,
            "manual_review_required": True,
            "dedup_status": dedup_status,
            "fingerprint": fp,
        })

    status = "PASS"
    if errors and not final_candidates and queried > 0:
        status = "SOURCE_UNAVAILABLE"
    elif errors:
        status = "PARTIAL_SOURCE_UNAVAILABLE"

    return {
        "status": status,
        "baseline_status": "FOUND" if previous_report else "MISSING_OR_EXPIRED",
        "total_handles": total_units,
        "start_cursor": start_cursor,
        "next_cursor": next_cursor,
        "queried_handles": queried,
        "candidates_total": len(final_candidates),
        "new_or_changed": sum(1 for c in final_candidates if c["dedup_status"] != "UNCHANGED"),
        "candidates": final_candidates,
        "errors": errors,
    }


def run_asn_audit(
    *,
    data_dir: Path = DATA_DIR,
    client: BoundedHttpClient | None = None,
    previous_report: dict[str, Any] | None = None,
    hard_exclusions_path: Path | None = None,
    ru_prefixes_path: Path | None = None,
    max_monitor: int | None = None,
    max_discovery_queries: int = 20,
) -> dict[str, Any]:
    company_registry = read_company_registry(data_dir / "geoip_RU_company_asns.tsv")
    company_policy = read_policy(data_dir / "geoip_RU_company_asn_policy.tsv", company_registry)
    overlay_registry = read_overlay_registry(OVERLAY_DEFAULT_PATH)
    guard_asns = load_global_guard_asns(DEFAULT_GLOBAL_GUARD_PATH)

    monitoring = monitor_existing_asns(
        company_registry=company_registry,
        company_policy=company_policy,
        overlay_registry=overlay_registry,
        global_guard_asns=guard_asns,
        client=client,
        previous_report=previous_report,
        hard_exclusions_path=hard_exclusions_path,
        max_asns=max_monitor,
    )
    discovery = discover_candidate_asns(
        company_registry=company_registry,
        overlay_registry=overlay_registry,
        global_guard_asns=guard_asns,
        client=client,
        previous_report=previous_report,
        ru_prefixes_path=ru_prefixes_path,
        max_queries=max_discovery_queries,
    )
    return {
        "schema": "v42-asn-audit-v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "baseline_status": "FOUND" if previous_report else "MISSING_OR_EXPIRED",
        "monitoring": monitoring,
        "discovery": discovery,
    }


def format_markdown(report: dict[str, Any]) -> str:
    mon = report["monitoring"]
    disc = report["discovery"]
    lines = [
        "## Corporate ASN Monitoring & Discovery",
        "",
        f"- **Baseline**: `{report.get('baseline_status', 'UNKNOWN')}`",
        f"- **Monitoring status**: `{mon['status']}` (monitored={mon['total_monitored']}, alerts={mon['alerts']}, source_unavailable={mon['source_unavailable']})",
        f"- **Discovery status**: `{disc['status']}` (queried={disc.get('queried_handles', 0)}/{disc.get('total_handles', 0)} from cursor {disc.get('start_cursor', 0)} -> {disc.get('next_cursor', 0)}, candidates={disc.get('candidates_total', 0)}, new_or_changed={disc.get('new_or_changed', 0)})",
        "",
    ]
    alert_rows = [item for item in mon["monitored_asns"] if item["findings"]]
    if alert_rows:
        lines.extend(["### Monitoring Findings", "", "| ASN | Layer | Group | Finding | Risk | Evidence |", "| --- | --- | --- | --- | --- | --- |"])
        for item in alert_rows[:50]:
            for f in item["findings"]:
                lines.append(f"| `AS{item['asn']}` | `{item['layer']}` | {item['group']} | `{f['type']}` | `{f['risk']}` | {f['evidence']} |")
        lines.append("")

    cands = [c for c in (disc.get("candidates") or []) if c["dedup_status"] != "UNCHANGED"]
    if cands:
        lines.extend(["### New/Changed Candidate ASNs (Manual Review Required)", "", "| ASN | Organization | Presumed Group | Country | IPv4/IPv6 | Rec. Class | False Risk | Reason |", "| --- | --- | --- | --- | --- | --- | --- | --- |"])
        for c in cands[:50]:
            lines.append(
                f"| `AS{c['asn']}` | {c['organization']} | {c['presumed_group']} | `{c['rir_country']}` | "
                f"{len(c['active_ipv4_prefixes'])}/{len(c['active_ipv6_prefixes'])} | `{c['recommended_class']}` | `{c['false_direct_risk']}` | {c['discovery_reason']} |"
            )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=DATA_DIR)
    parser.add_argument("--previous-report", type=Path, default=None)
    parser.add_argument("--cache-dir", type=Path, default=None)
    parser.add_argument("--hard-exclusions", type=Path, default=None)
    parser.add_argument("--ru-prefixes", type=Path, default=None)
    parser.add_argument("--max-monitor", type=int, default=None)
    parser.add_argument("--max-discovery-queries", type=int, default=20)
    parser.add_argument("--json-out", type=Path, default=None)
    parser.add_argument("--md-out", type=Path, default=None)
    args = parser.parse_args(argv)

    prev = None
    if args.previous_report and args.previous_report.is_file():
        prev = json.loads(args.previous_report.read_text(encoding="utf-8"))

    client = BoundedHttpClient(cache_dir=args.cache_dir)
    report = run_asn_audit(
        data_dir=args.data_dir,
        client=client,
        previous_report=prev,
        hard_exclusions_path=args.hard_exclusions,
        ru_prefixes_path=args.ru_prefixes,
        max_monitor=args.max_monitor,
        max_discovery_queries=args.max_discovery_queries,
    )
    md = format_markdown(report)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.md_out:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(md, encoding="utf-8")
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
