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
from bisect import bisect_left
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock
from typing import Any, Callable

from build_company_asn_prefix_classes_v41 import read_company_registry, read_policy
from v41_global_guard import DEFAULT_GLOBAL_GUARD_PATH, load_global_guard_asns
from v42_asn_research import (
    AuditBudgetExpired,
    SourceUnavailableError,
    atomic_write as _atomic_write,
    collect_asn_evidence,
    compute_exact_dat_coverage,
    evaluate_candidate,
    load_dat_coverage_sets,
    load_research_state,
    measure_shadow_value,
    read_shadow_hard_exclusions,
    next_recheck_timestamp,
    save_research_state,
    select_research_batch,
    shadow_coverage_sets,
)
from v42_service_overlay import DEFAULT_PATH as OVERLAY_DEFAULT_PATH, read_overlay_registry

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
RIPE_ORG_RE = re.compile(r"(ORG-[A-Z0-9-]+-RIPE)", re.IGNORECASE)
RIPE_MNT_RE = re.compile(r"([A-Z0-9-]+-MNT)", re.IGNORECASE)
HOSTING_HINTS = ("hosting", "vps", "cloud", "colocation", "datacenter", "dedicated", "isp", "telecom")


class BoundedHttpClient:
    """Rate-limited, bounded-retry HTTP JSON client with optional disk cache."""

    def __init__(
        self,
        *,
        timeout: float = 8.0,
        max_retries: int = 1,
        min_interval: float = 0.25,
        cache_dir: Path | None = None,
        deadline: float | None = None,
        fetcher: Callable[[str, float], bytes] | None = None,
    ) -> None:
        self.timeout = timeout
        self.max_retries = max_retries
        self.min_interval = min_interval
        self.cache_dir = cache_dir
        self._fetcher = fetcher
        self._last_request_ts = 0.0
        self._rate_lock = Lock()
        self._cache_lock = Lock()
        self.deadline = deadline

    def remaining(self) -> float | None:
        if self.deadline is None:
            return None
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise AuditBudgetExpired
        return remaining

    def _pause(self, delay: float) -> None:
        remaining = self.remaining()
        if remaining is not None and delay >= remaining:
            raise AuditBudgetExpired
        if delay > 0:
            time.sleep(delay)

    def get_json(self, url: str) -> dict[str, Any]:
        self.remaining()
        cache_file = None
        if self.cache_dir is not None:
            key = hashlib.sha256(url.encode("utf-8")).hexdigest()
            cache_file = self.cache_dir / f"{key}.json"
            with self._cache_lock:
                try:
                    return json.loads(cache_file.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    pass

        last_err: Exception | None = None
        for attempt in range(self.max_retries + 1):
            with self._rate_lock:
                elapsed = time.monotonic() - self._last_request_ts
                self._pause(self.min_interval - elapsed)
                remaining = self.remaining()
                timeout = self.timeout if remaining is None else min(self.timeout, remaining)
                self._last_request_ts = time.monotonic()
            try:
                if self._fetcher is not None:
                    raw = self._fetcher(url, timeout)
                else:
                    req = urllib.request.Request(
                        url,
                        headers={"User-Agent": "Geoip-ru-server-v42-audit/1.0", "Accept": "application/json"},
                    )
                    with urllib.request.urlopen(req, timeout=timeout) as resp:
                        raw = resp.read()
                payload = json.loads(raw.decode("utf-8"))
                if cache_file is not None:
                    with self._cache_lock:
                        try:
                            _atomic_write(cache_file, json.dumps(payload))
                        except OSError:
                            # A cache write failure must not trigger another HTTP request.
                            pass
                return payload
            except urllib.error.HTTPError as exc:
                last_err = exc
                if exc.code in (429, 502, 503, 504) and attempt < self.max_retries:
                    self._pause(min(2.0 * (attempt + 1), 5.0))
                    continue
                raise SourceUnavailableError(f"HTTP {exc.code} for {url}") from exc
            except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
                last_err = exc
                if attempt < self.max_retries:
                    self._pause(1.0 * (attempt + 1))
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


class PrefixOverlapIndex:
    def __init__(self, networks: list[ipaddress._BaseNetwork]) -> None:
        self._ranges: dict[int, tuple[list[int], list[int]]] = {}
        for version in (4, 6):
            intervals = sorted(
                (int(net.network_address), int(net.broadcast_address))
                for net in networks if net.version == version
            )
            starts: list[int] = []
            ends: list[int] = []
            for start, end in intervals:
                starts.append(start)
                # The largest end seen so far also covers nested prefixes.
                ends.append(max(end, ends[-1]) if ends else end)
            self._ranges[version] = starts, ends

    def overlapping(self, prefixes: list[str]) -> list[str]:
        hits: list[str] = []
        for prefix in prefixes:
            try:
                net = ipaddress.ip_network(prefix, strict=False)
            except ValueError:
                continue
            starts, ends = self._ranges[net.version]
            index = bisect_left(ends, int(net.network_address))
            if index < len(starts) and starts[index] <= int(net.broadcast_address):
                hits.append(prefix)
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
    checkpoint: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Monitor existing corporate and Verified Service Overlay ASNs for anomalies."""
    prev_by_asn: dict[int, dict[str, Any]] = {}
    baseline = (previous_report or {}).get("monitoring") or previous_report or {}
    if baseline:
        for item in (baseline.get("monitored_asns") or []):
            if isinstance(item, dict) and "asn" in item:
                prev_by_asn[int(item["asn"])] = item

    hard_index = PrefixOverlapIndex(_load_prefix_set(hard_exclusions_path))
    all_targets: list[tuple[int, str, str, str]] = []
    for asn in sorted(company_registry):
        cls = company_policy.get(asn, {}).get("class", "UNKNOWN")
        all_targets.append((asn, "CORPORATE", company_registry[asn]["group"], cls))
    for asn in sorted(overlay_registry):
        all_targets.append((asn, "VERIFIED_SERVICE_OVERLAY", overlay_registry[asn]["service"], "SERVICE_OVERLAY"))

    if max_asns is not None and max_asns > 0:
        all_targets = all_targets[:max_asns]

    def monitor_target(target: tuple[int, str, str, str]) -> dict[str, Any]:
        asn, source_layer, group_name, policy_class = target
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

            if hard_hits := hard_index.overlapping(snap["ipv4_prefixes"] + snap["ipv6_prefixes"]):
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
                prev_v4 = prev_snap.get("ipv4_prefixes")
                prev_v6 = prev_snap.get("ipv6_prefixes")
                cur_v4 = set(snap["ipv4_prefixes"])
                cur_v6 = set(snap["ipv6_prefixes"])
                excluded_raw = overlay_registry.get(asn, {}).get("excluded_prefixes", "-")
                excluded_set = set() if excluded_raw == "-" else {p.strip() for p in excluded_raw.split(",") if p.strip()}
                new_v4 = cur_v4 - set(prev_v4) if isinstance(prev_v4, list) else set()
                new_v6 = cur_v6 - set(prev_v6) if isinstance(prev_v6, list) else set()
                new_prefixes = sorted((new_v4 | new_v6) - excluded_set)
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
                prev_total = len(prev_v4) + len(prev_v6) if isinstance(prev_v4, list) and isinstance(prev_v6, list) else 0
                if prev_total > 0 and total_prefixes >= max(prev_total * 2, prev_total + 25):
                    findings.append({
                        "type": "ANOMALOUS_ROUTE_SPIKE",
                        "signal_kind": "HEURISTIC_RISK",
                        "risk": "HIGH",
                        "evidence": f"Prefix count jumped from {prev_total} to {total_prefixes}",
                    })

            if any(f["risk"] in {"HIGH", "MEDIUM"} for f in findings):
                status = "REVIEW_REQUIRED"

        return {
            "asn": asn,
            "layer": source_layer,
            "group": group_name,
            "policy_class": policy_class,
            "status": status,
            "findings": findings,
            "snapshot": snap,
        }

    results: dict[int, dict[str, Any]] = {}

    def report(partial: bool) -> dict[str, Any]:
        rows = [results[index] for index in sorted(results)]
        unavailable_count = sum(item["status"] == "SOURCE_UNAVAILABLE" for item in rows)
        alert_count = sum(item["status"] == "REVIEW_REQUIRED" for item in rows)
        overall = "PASS"
        if partial:
            overall = "PARTIAL_BUDGET"
        elif rows and unavailable_count == len(rows):
            overall = "SOURCE_UNAVAILABLE"
        elif unavailable_count:
            overall = "PARTIAL_SOURCE_UNAVAILABLE"
        elif alert_count:
            overall = "REVIEW_REQUIRED"
        return {
            "status": overall,
            "baseline_status": "FOUND" if baseline else "MISSING_OR_EXPIRED",
            "total_targets": len(all_targets),
            "total_monitored": len(rows),
            "alerts": alert_count,
            "source_unavailable": unavailable_count,
            "monitored_asns": rows,
        }

    if checkpoint is not None:
        checkpoint(report(partial=True))
    pool = ThreadPoolExecutor(max_workers=4)
    targets = iter(enumerate(all_targets))
    pending = {}

    def submit_next() -> None:
        task = next(targets, None)
        if task is not None:
            index, target = task
            pending[pool.submit(monitor_target, target)] = index

    try:
        for _ in range(4):
            submit_next()
        expired = False
        while pending:
            remaining = client.remaining() if client is not None else None
            done, _ = wait(pending, timeout=remaining, return_when=FIRST_COMPLETED)
            if not done:
                break
            for future in done:
                index = pending.pop(future)
                try:
                    results[index] = future.result()
                except AuditBudgetExpired:
                    expired = True
                    continue
                count = len(results)
                if count % 10 == 0:
                    print(f"ASN monitoring: {count}/{len(all_targets)} processed", flush=True)
                if checkpoint is not None and count % 20 == 0:
                    checkpoint(report(partial=True))
                if not expired:
                    submit_next()
    except AuditBudgetExpired:
        pass
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    return report(partial=len(results) < len(all_targets))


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


def _whois_seed_order(company_registry: dict[int, dict[str, str]]) -> list[int]:
    """Interleave corporate groups without revisiting a seed before the roster wraps."""
    by_group: dict[str, list[int]] = {}
    for asn, row in sorted(company_registry.items()):
        by_group.setdefault(row["group"], []).append(asn)
    groups = [asns for _, asns in sorted(by_group.items())]
    return [
        asns[index]
        for index in range(max(map(len, groups), default=0))
        for asns in groups
        if index < len(asns)
    ]


def _resolve_group_handles_via_whois(
    client: BoundedHttpClient,
    seeds: list[int],
    *,
    start_cursor: int,
    max_seeds: int,
) -> tuple[dict[int, set[str]], int, int, int, list[str]]:
    """Resolve ORG/MNT handles from a bounded cyclic slice of distinct ASN seeds."""
    total_seeds = len(seeds)
    if total_seeds == 0:
        return {}, 0, 0, 0, []

    cursor = start_cursor % total_seeds
    rotated = seeds[cursor:] + seeds[:cursor]
    observations: dict[int, set[str]] = {}
    errors: list[str] = []
    queried_seeds = 0
    for rep_asn in rotated[:max_seeds]:
        queried_seeds += 1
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
                    observations.setdefault(rep_asn, set()).add(val)
                elif key == "mnt-by" and val and not val.startswith(("RIPE-NCC-", "ARIN-", "APNIC-", "LACNIC-", "AFRINIC-")):
                    observations.setdefault(rep_asn, set()).add(val)
    next_cursor = (cursor + queried_seeds) % total_seeds
    return observations, total_seeds, cursor, next_cursor, errors


def _reconcile_whois_pending(
    observations: dict[int, set[str]],
    registry: dict[int, dict[str, str]],
    pending: dict[str, dict[str, Any]],
) -> dict[str, dict[str, str]]:
    """Keep a handle while at least one of its ASN/group bindings survives."""
    # String keys survive JSON round trips. Only a positive WHOIS observation
    # replaces old evidence; outages and empty responses are inconclusive.
    active = {str(asn): row["group"] for asn, row in registry.items()}
    refreshed = {str(asn) for asn in observations}
    sources: dict[str, dict[str, str]] = {}
    for asn, identifiers in observations.items():
        for handle in identifiers:
            sources.setdefault(handle, {})[str(asn)] = active[str(asn)]
    for handle, entry in pending.items():
        for seed, group in entry.get("whois_seeds", {}).items():
            if seed not in refreshed and active.get(seed) == group:
                sources.setdefault(handle, {})[seed] = group
    return sources


def _await_legacy_whois_confirmation(
    pending: dict[str, dict[str, Any]],
    history: dict[str, dict[str, Any]],
    registry: dict[int, dict[str, str]],
    observations: dict[int, set[str]],
    sources: dict[str, dict[str, str]],
) -> set[str]:
    """Old retries name groups, not seeds. Never use unverified members as evidence."""
    waiting = set()
    for handle, entry in pending.items():
        if handle in sources or "whois_seeds" in entry:
            continue
        unchecked = entry.get("whois_unchecked")
        remaining = {
            str(asn): row["group"] for asn, row in registry.items()
            if asn not in observations and row["group"] in (entry.get("groups") or [])
            and (unchecked is None or unchecked.get(str(asn)) == row["group"])
        }
        if remaining:
            waiting.add(handle)
            if remaining != unchecked:
                pending[handle] = history[handle] = {
                    **entry, "whois_unchecked": remaining, "version": int(entry.get("version") or 0) + 1,
                }
    return waiting


def _retire_unbound_handles(
    pending: dict[str, dict[str, Any]],
    history: dict[str, dict[str, Any]],
    active: set[str],
    now_iso: str,
) -> None:
    # Versioned markers prevent an older state from reviving obsolete work.
    for handle in pending.keys() - active:
        entry = pending.pop(handle)
        history[handle] = {
            "handle": handle, "status": "superseded", "updated_at": now_iso,
            "version": int(entry.get("version") or 0) + 1,
        }


def _whois_inverse_queue(
    resolved: dict[str, set[str]],
    pending: dict[str, dict[str, Any]],
    history: dict[str, dict[str, Any]],
    max_queries: int,
) -> list[tuple[str, set[str], bool]]:
    """Reserve at most half the budget for unseen handles; give old work FIFO service."""
    def order(handle: str) -> tuple[str, bool, str]:
        entry = pending[handle]
        # A failed attempt rejoins behind untried peers from the same run.
        return str(entry.get("updated_at") or ""), entry["status"] == "retry", handle

    available = {h for h in resolved if history.get(h, {}).get("status") != "permanently_skipped"}
    new = sorted(available - history.keys())[:max_queries // 2]
    items = [(h, resolved[h], False) for h in new]
    for handle in sorted(pending.keys() & resolved.keys(), key=order):
        items.append((handle, resolved[handle], True))
    items.extend((h, resolved[h], False) for h in sorted(available - pending.keys() - set(new)))
    return items


def discover_candidate_asns(
    *,
    company_registry: dict[int, dict[str, str]],
    overlay_registry: dict[int, dict[str, str]],
    global_guard_asns: frozenset[int],
    client: BoundedHttpClient | None,
    previous_report: dict[str, Any] | None = None,
    ru_prefixes_path: Path | None = None,
    dat_path: Path | None = None,
    hard_exclusions_path: Path | None = None,
    admission_exclusions_path: Path | None = None,
    research_state_path: Path | None = None,
    max_queries: int = 20,
    max_research: int = 50,
    checkpoint_interval: int = 5,
) -> dict[str, Any]:
    """Discover new corporate ASN candidates and run multi-source research + exact DAT coverage."""
    if client is None:
        return {"status": "SOURCE_UNAVAILABLE", "candidates": [], "errors": ["No HTTP client configured"]}

    known_asns = set(company_registry) | set(overlay_registry) | set(global_guard_asns)
    coverage_sets = load_dat_coverage_sets(
        dat_path=dat_path,
        ru_prefixes_path=ru_prefixes_path,
        hard_exclusions_path=hard_exclusions_path,
        admission_exclusions_path=admission_exclusions_path,
    )
    state = load_research_state(research_state_path)
    previous_discovery = (previous_report or {}).get("discovery") or {}
    prev_fingerprints: dict[int, str] = {}
    if previous_report:
        for cand in (previous_discovery.get("candidates") or []):
            if "asn" in cand and "fingerprint" in cand:
                prev_fingerprints[int(cand["asn"])] = cand["fingerprint"]

    handles = _extract_ripe_handles(company_registry)
    inline_observations = {
        asn: set(_extract_ripe_handles({asn: row}))
        for asn, row in company_registry.items()
    }
    inline_observations = {asn: ids for asn, ids in inline_observations.items() if ids}
    whois_seeds = _whois_seed_order({
        asn: row for asn, row in company_registry.items() if asn not in inline_observations
    })
    inline_only = bool(handles) and not whois_seeds
    errors: list[str] = []
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()

    handle_states: dict[str, dict[str, Any]] = {
        str(k): dict(v)
        for k, v in (state.get("handle_states") or {}).items()
        if isinstance(v, dict)
    }
    for item in (state.get("retry_handles") or []):
        if isinstance(item, dict) and item.get("handle"):
            h_key = str(item["handle"])
            if h_key not in handle_states:
                handle_states[h_key] = {**item, "status": "retry", "version": int(item.get("version") or 0)}
    for item in (state.get("skipped_handles") or []):
        if isinstance(item, dict) and item.get("handle"):
            h_key = str(item["handle"])
            if h_key not in handle_states:
                handle_states[h_key] = {**item, "status": "permanently_skipped", "version": int(item.get("version") or 0)}

    retry_queue: dict[str, dict[str, Any]] = {
        h_key: dict(h_val)
        for h_key, h_val in handle_states.items()
        if h_val.get("status") in {"retry", "deferred"}
    }

    disc_meta = dict(state.get("discovery_cursor_meta") or {})
    cycle_gen = int(disc_meta.get("cycle_generation") or 0)
    processed_total = int(disc_meta.get("processed_count") or 0)
    known_units = set(str(u) for u in (state.get("known_discovery_units") or []))
    new_units_added: list[str] = []

    waiting: set[str] = set()
    if inline_only:
        _retire_unbound_handles(retry_queue, handle_states, set(handles), now_iso)
        sorted_handles = sorted(handles.items())
        handle_keys = [h for h, _ in sorted_handles]
        total_units = len(sorted_handles)
        unit_hash = hashlib.sha256(json.dumps(handle_keys).encode("utf-8")).hexdigest()[:16]

        if known_units:
            new_units_added = [h for h in handle_keys if h not in known_units]
            for nh in new_units_added:
                if nh not in handle_states or handle_states[nh].get("status") == "completed":
                    handle_states[nh] = {
                        "handle": nh,
                        "groups": sorted(handles[nh]),
                        "status": "pending",
                        "version": int((handle_states.get(nh) or {}).get("version") or 0) + 1,
                        "updated_at": now_iso,
                    }
        state["known_discovery_units"] = handle_keys

        raw_cursor = state.get("discovery_cursor")
        if (research_state_path is None or raw_cursor is None) and previous_report and previous_discovery.get("next_cursor") is not None:
            raw_cursor = previous_discovery.get("next_cursor", 0)

        anchor_id = str(disc_meta.get("anchor_id") or "")
        if anchor_id and disc_meta.get("unit_list_hash") and disc_meta.get("unit_list_hash") != unit_hash and total_units > 0:
            start_cursor = bisect_left(handle_keys, anchor_id) % total_units
        elif isinstance(raw_cursor, int) and raw_cursor >= 0 and total_units > 0:
            start_cursor = int(raw_cursor) % total_units
        else:
            start_cursor = 0

        rotated_handles = sorted_handles[start_cursor:] + sorted_handles[:start_cursor]
        queried_units = 0
        query_items: list[tuple[str, set[str], bool]] = []
        # Process retry_handles first without advancing discovery_cursor past them
        for r_handle in sorted(retry_queue):
            if queried_units >= max_queries:
                break
            groups = handles.get(r_handle) or set(retry_queue[r_handle].get("groups") or [])
            query_items.append((r_handle, groups, True))
            queried_units += 1
        # Process newly added corporate handles before continuing rotation so they are never skipped
        for nh in new_units_added:
            if queried_units >= max_queries:
                break
            if nh in retry_queue:
                continue
            query_items.append((nh, handles[nh], True))
            queried_units += 1
        new_units_set = set(new_units_added)
        for handle, groups in rotated_handles:
            if queried_units >= max_queries:
                break
            if handle in retry_queue or handle in new_units_set:
                continue
            queried_units += 1
            query_items.append((handle, groups, False))
        next_cursor = start_cursor
    else:
        seed_keys = [f"AS{asn}" for asn in whois_seeds]
        unit_hash = "whois:" + hashlib.sha256(json.dumps(seed_keys).encode("utf-8")).hexdigest()[:16]
        raw_cursor = state.get("discovery_cursor")
        if research_state_path is None or raw_cursor is None:
            raw_cursor = previous_discovery.get("next_cursor", 0)
            cycle_gen = int(previous_discovery.get("whois_cycle_generation") or 0)
            cursor_meta = previous_discovery.get("whois_cursor_meta") or {}
        else:
            cursor_meta = disc_meta
        if cursor_meta.get("unit_list_hash") != unit_hash:
            # Old group cursors have different units. Start a new ASN sweep;
            # on roster edits resume at the surviving anchor, if any.
            anchor = cursor_meta.get("anchor_id")
            raw_cursor = seed_keys.index(anchor) if anchor in seed_keys else 0
        if not isinstance(raw_cursor, int) or raw_cursor < 0:
            raw_cursor = 0
        group_budget = max(1, max_queries // 2)
        observations, total_units, start_cursor, next_cursor, whois_errors = _resolve_group_handles_via_whois(
            client, whois_seeds, start_cursor=raw_cursor, max_seeds=group_budget
        )
        errors.extend(whois_errors)
        observations.update(inline_observations)
        whois_sources = _reconcile_whois_pending(observations, company_registry, retry_queue)
        waiting = _await_legacy_whois_confirmation(
            retry_queue, handle_states, company_registry, observations, whois_sources,
        )
        _retire_unbound_handles(retry_queue, handle_states, set(whois_sources) | waiting, now_iso)
        query_items = _whois_inverse_queue(
            {h: set(seeds.values()) for h, seeds in whois_sources.items()}, retry_queue, handle_states, max_queries,
        )

    candidates_by_asn: dict[int, dict[str, Any]] = {}
    skipped_by_handle = {
        h_key: dict(h_val)
        for h_key, h_val in handle_states.items()
        if h_val.get("status") == "permanently_skipped"
    }
    queried = 0
    advanced_non_retry = 0
    budget_expired = False

    for handle, groups, is_retry in query_items:
        if queried >= max_queries:
            break
        attr = "org" if handle.startswith("ORG-") else "mnt-by"
        url = (
            "https://rest.db.ripe.net/search.json?"
            + urllib.parse.urlencode({"inverse-attribute": attr, "type-filter": "aut-num", "query-string": handle})
        )
        try:
            data = client.get_json(url)
            queried += 1
            retry_queue.pop(handle, None)
            prev_hs = handle_states.get(handle) or {}
            handle_states[handle] = {
                "handle": handle,
                "groups": sorted(groups),
                "status": "completed",
                "version": int(prev_hs.get("version") or 0) + 1,
                "updated_at": now_iso,
            }
            if not is_retry and inline_only and total_units > 0:
                advanced_non_retry += 1
                next_cursor = (start_cursor + advanced_non_retry) % total_units
                state["discovery_cursor"] = next_cursor
        except AuditBudgetExpired:
            budget_expired = True
            break
        except SourceUnavailableError as exc:
            queried += 1
            errors.append(str(exc))
            prev_hs = handle_states.get(handle) or {}
            retry_entry = {
                "handle": handle,
                "groups": sorted(groups),
                "last_error": str(exc),
                "failed_at": now_iso,
                "queued_at": prev_hs.get("queued_at") or prev_hs.get("failed_at") or (
                    prev_hs.get("updated_at") if handle in retry_queue else now_iso
                ) or now_iso,
                "status": "retry",
                "attempts": int(prev_hs.get("attempts") or 0) + 1,
                "version": int(prev_hs.get("version") or 0) + 1,
                "updated_at": now_iso,
            }
            if not inline_only:
                retry_entry["whois_seeds"] = whois_sources[handle]
            retry_queue[handle] = retry_entry
            handle_states[handle] = retry_entry
            if not is_retry and inline_only and total_units > 0:
                advanced_non_retry += 1
                next_cursor = (start_cursor + advanced_non_retry) % total_units
                state["discovery_cursor"] = next_cursor
            continue

        objects = ((data.get("objects") or {}).get("object")) or []
        if len(objects) > 100 and attr == "mnt-by":
            prev_hs = handle_states.get(handle) or {}
            skip_entry = {
                "handle": handle,
                "attr": attr,
                "count": len(objects),
                "reason": "exceeded_100_objects_generic_mnt",
                "skipped_at": now_iso,
                "status": "permanently_skipped",
                "version": int(prev_hs.get("version") or 0) + 1,
                "updated_at": now_iso,
            }
            skipped_by_handle[handle] = skip_entry
            handle_states[handle] = skip_entry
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

    if not inline_only:
        # queried counts successes and source failures, not interrupted requests.
        # Keep original queue age when a later WHOIS slice repeats a handle.
        for handle, groups, _ in query_items[queried:]:
            previous = handle_states.get(handle, {})
            if handle in retry_queue and previous.get("whois_seeds") == whois_sources[handle]:
                continue
            deferred = {
                **(retry_queue.get(handle) or {"handle": handle, "status": "deferred", "updated_at": now_iso}),
                "groups": sorted(groups),
                "whois_seeds": whois_sources[handle],
                "queued_at": previous.get("queued_at") or (
                    previous.get("updated_at") if handle in retry_queue else now_iso
                ) or now_iso,
                "version": int(previous.get("version") or 0) + 1,
            }
            deferred.pop("whois_unchecked", None)
            handle_states[handle] = retry_queue[handle] = deferred
        if budget_expired:
            # Retry this slice: its inverse lookups were interrupted.
            next_cursor = start_cursor
        else:
            state["discovery_cursor"] = next_cursor
    if total_units > 0 and (inline_only or not budget_expired):
        # Persist the sweep with its cursor so state sync keeps both together.
        advanced = advanced_non_retry if inline_only else min(group_budget, total_units)
        if start_cursor + advanced >= total_units:
            cycle_gen += 1
        state["discovery_cursor_meta"] = {
            "cycle_generation": cycle_gen,
            "index": next_cursor,
            "anchor_id": handle_keys[next_cursor] if inline_only else seed_keys[next_cursor],
            "processed_count": processed_total + advanced,
            "total_units": total_units,
            "unit_list_hash": unit_hash,
            "updated_at": now_iso,
            "state_version": int(state.get("state_version") or 0),
        }
    state["handle_states"] = handle_states
    state["retry_handles"] = [retry_queue[k] for k in sorted(retry_queue)]
    skipped_handles = [skipped_by_handle[k] for k in sorted(skipped_by_handle)]

    # Enqueue all discovered candidates into persistent state without [:50] truncation
    for asn, item in candidates_by_asn.items():
        key = str(asn)
        existing = state["candidates"].get(key)
        if existing is None:
            state["candidates"][key] = {
                "asn": asn,
                "lifecycle_status": "NEW",
                "first_seen_at": now.isoformat(),
                "organization": item["organization"],
                "presumed_group": item["presumed_group"],
                "evidence_sources": sorted(item["evidence_sources"]),
                "discovery_reasons": sorted(item["discovery_reasons"]),
                "recheck_attempts": 0,
            }
        else:
            merged_sources = sorted(set(existing.get("evidence_sources") or []) | item["evidence_sources"])
            merged_reasons = sorted(set(existing.get("discovery_reasons") or []) | item["discovery_reasons"])
            existing["evidence_sources"] = merged_sources
            existing["discovery_reasons"] = merged_reasons

    state["skipped_handles"] = skipped_handles
    # Checkpoint immediately after discovery so discovered candidates and cursor are durable
    save_research_state(research_state_path, state)

    final_candidates: list[dict[str, Any]] = []
    if not budget_expired and max_research > 0:
        # Keep the original selection inputs until the ordered results are committed.
        # Candidate entries below are replaced, not mutated in place.
        selection_state = {**state, "candidates": state["candidates"].copy()}
        batch_asns = select_research_batch(selection_state.copy(), max_items=max_research, now=now)
        processed_in_batch = 0
        pool = ThreadPoolExecutor(max_workers=4)
        remaining_asns = iter(batch_asns)
        pending = {}

        def submit_next() -> None:
            asn = next(remaining_asns, None)
            if asn is not None:
                entry = selection_state["candidates"][str(asn)]
                pending[asn] = pool.submit(
                    collect_asn_evidence,
                    asn,
                    client=client,
                    discovery_reasons=entry.get("discovery_reasons") or [],
                    evidence_sources=entry.get("evidence_sources") or [],
                    presumed_group=entry.get("presumed_group") or "",
                )

        def checkpoint_research() -> None:
            if processed_in_batch:
                progress = selection_state.copy()
                select_research_batch(progress, max_items=processed_in_batch, now=now)
                state["research_cursor"] = progress["research_cursor"]
                state["research_cursor_meta"] = progress["research_cursor_meta"]
            save_research_state(research_state_path, state)

        try:
            for _ in range(4):
                submit_next()
            for asn in batch_asns:
                st_entry = dict(state["candidates"][str(asn)])
                try:
                    future = pending.pop(asn)
                    done, _ = wait([future], timeout=client.remaining())
                    if not done:
                        raise AuditBudgetExpired
                    evidence = future.result()
                except AuditBudgetExpired:
                    budget_expired = True
                    # Do not commit later, speculative results past an interrupted ASN.
                    break
                except SourceUnavailableError as exc:
                    errors.append(str(exc))
                    processed_in_batch += 1
                    if checkpoint_interval > 0 and processed_in_batch % checkpoint_interval == 0:
                        checkpoint_research()
                    submit_next()
                    continue

                errors.extend(evidence.get("errors") or [])
                coverage = compute_exact_dat_coverage(
                    evidence.get("ipv4_prefixes") or [],
                    evidence.get("ipv6_prefixes") or [],
                    coverage_sets,
                )
                evaluation = evaluate_candidate(
                    evidence,
                    coverage=coverage,
                    company_registry=company_registry,
                    overlay_registry=overlay_registry,
                    global_guard_asns=global_guard_asns,
                )

                lifecycle = evaluation["lifecycle_status"]
                attempts = int(st_entry.get("recheck_attempts") or 0)
                if lifecycle in {"EVIDENCE_INSUFFICIENT", "EVIDENCE_CONFLICTING", "SOURCE_UNAVAILABLE", "INACTIVE_MONITORING", "VALIDATION_FAILED"}:
                    next_at = next_recheck_timestamp(attempts, now=now)
                    attempts += 1
                else:
                    next_at = ""

                st_entry.update(evaluation)
                st_entry["last_researched_at"] = now.isoformat()
                st_entry["next_recheck_at"] = next_at
                st_entry["recheck_attempts"] = attempts
                state["candidates"][str(asn)] = st_entry

                fp = evaluation["fingerprint"]
                dedup_status = "UNCHANGED" if prev_fingerprints.get(asn) == fp else ("CHANGED" if asn in prev_fingerprints else "NEW")
                candidate_row = {
                    **evaluation,
                    "rir_country": evaluation["registration_country"],
                    "presumed_group": evaluation["proposed_group"],
                    "evidence_sources": evaluation["decision_record"]["sources"],
                    "discovery_reason": "; ".join(st_entry.get("discovery_reasons") or evaluation["decision_record"]["reasons"]),
                    "current_ru_coverage": coverage["covered_v4_ips"],
                    "potential_coverage_gain": coverage["uncovered_v4_ips"],
                    "manual_review_required": lifecycle != "AUTO_APPROVED",
                    "dedup_status": dedup_status,
                }
                final_candidates.append(candidate_row)
                processed_in_batch += 1

                if checkpoint_interval > 0 and processed_in_batch % checkpoint_interval == 0:
                    checkpoint_research()
                submit_next()
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
            checkpoint_research()
    else:
        save_research_state(research_state_path, state)

    status = "PASS"
    if budget_expired:
        status = "PARTIAL_BUDGET"
    elif errors and not final_candidates and queried > 0:
        status = "SOURCE_UNAVAILABLE"
    elif errors:
        status = "PARTIAL_SOURCE_UNAVAILABLE"

    return {
        "status": status,
        "baseline_status": "FOUND" if previous_report else "MISSING_OR_EXPIRED",
        "total_handles": total_units,
        "start_cursor": start_cursor,
        "next_cursor": next_cursor,
        **({
            "whois_cycle_generation": cycle_gen,
            "whois_cursor_meta": {
                "unit_list_hash": unit_hash,
                "anchor_id": seed_keys[next_cursor] if seed_keys else "",
            },
            "whois_seed_count": len(whois_seeds),
        } if not inline_only else {}),
        "queried_handles": queried,
        "awaiting_whois_confirmation": len(waiting),
        "deferred_handles": sum(item["status"] == "deferred" for item in retry_queue.values()),
        "retry_handles_total": sum(item["status"] == "retry" for item in retry_queue.values()),
        "handle_history_total": len(handle_states),
        "oldest_pending_at": min(
            (item.get("queued_at") or item.get("updated_at") or item.get("failed_at") or now_iso
             for item in retry_queue.values()), default=None,
        ),
        "skipped_handles": skipped_handles,
        "queued_total": len(state["candidates"]),
        "candidates_total": len(final_candidates),
        "new_or_changed": sum(1 for c in final_candidates if c["dedup_status"] != "UNCHANGED"),
        "candidates": final_candidates,
        "errors": errors,
    }


def read_incremental_rir_seeds(paths: list[Path]) -> dict[int, set[str]]:
    """Independent RIR delegated ASN leads (registration is not routing proof)."""
    seeds: dict[int, set[str]] = {}
    for path in paths:
        with path.open(encoding="utf-8") as stream:
            for raw in stream:
                if not raw.strip() or raw.startswith("#"):
                    continue
                fields = raw.strip().split("|")
                if len(fields) < 7 or fields[2] != "asn" or fields[1] not in {"RU", "BY", "KZ"}:
                    continue
                registry, country, _, first, count, _, status = fields[:7]
                if status not in {"allocated", "assigned"}:
                    continue
                start, size = int(first), int(count)
                if not 0 < start <= start + size - 1 <= 4294967295 or size > 100_000:
                    raise ValueError("invalid delegated ASN range")
                for asn in range(start, start + size):
                    seeds.setdefault(asn, set()).add(f"rir-delegated:{registry}:{country}")
                if len(seeds) > 100_000:
                    raise ValueError("incremental RIR ASN seed limit exceeded")
    return seeds


def fetch_incremental_observations(
    seeds: dict[int, set[str]], client: BoundedHttpClient, *, offset: int, limit: int,
) -> tuple[list[dict[str, Any]], int | None, list[str]]:
    """Bounded deterministic page of independent ASN seeds; query route observations."""
    if offset < 0 or limit <= 0:
        raise ValueError("invalid incremental offset or limit")
    observations: list[dict[str, Any]] = []
    errors: list[str] = []
    ordered = sorted(seeds)
    next_offset = offset
    for asn in ordered[offset:offset + limit]:
        prefixes: list[str] = []
        source = "ripestat:announced-prefixes"
        try:
            url = f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}"
            payload = client.get_json(url)
            routes = payload["data"]["prefixes"]
            if not isinstance(routes, list):
                raise ValueError("invalid announced-prefixes response")
            prefixes = sorted({str(ipaddress.ip_network(row["prefix"], strict=True)) for row in routes})
        except AuditBudgetExpired:
            errors.append(f"AS{asn}: audit budget expired")
            break
        except (SourceUnavailableError, ValueError, KeyError, TypeError) as exc:
            errors.append(f"AS{asn}: {exc}")
            source = "ripestat:announced-prefixes-unavailable"
        for lead in sorted(seeds[asn]):
            observations.append({"asn": asn, "source": lead, "prefixes": []})
        observations.append({"asn": asn, "source": source, "prefixes": prefixes})
        next_offset += 1
    return observations, next_offset if next_offset < len(ordered) else None, errors


def discover_incremental_prefixes(
    observations: list[dict[str, Any]],
    *,
    known_asns: set[int],
    global_guard_asns: frozenset[int],
    coverage_sets: dict[str, Any],
) -> dict[str, Any]:
    """Isolated shadow discovery keyed by ASN and exact prefix, never by RIPE handle.

    Inputs are leads, not validated ownership/region/route admission evidence.
    Known ASNs are deliberately not filtered. No research/admission state is read
    or written, and no AUTO_APPROVED lifecycle is emitted.
    """
    grouped: dict[int, dict[str, set[str]]] = {}
    asn_sources: dict[int, set[str]] = {}
    if not isinstance(observations, list):
        raise ValueError("incremental observations must be a list")
    for row in observations:
        if not isinstance(row, dict):
            raise ValueError("invalid incremental observation")
        asn, source, prefixes = row.get("asn"), row.get("source"), row.get("prefixes")
        if (type(asn) is not int or not 0 < asn <= 4294967295
                or not isinstance(source, str) or not source.strip()
                or not isinstance(prefixes, list)):
            raise ValueError("invalid incremental ASN/source/prefixes")
        entries = grouped.setdefault(asn, {})
        asn_sources.setdefault(asn, set()).add(source)
        for raw in prefixes:
            if not isinstance(raw, str):
                raise ValueError("invalid incremental prefix")
            net = ipaddress.ip_network(raw, strict=True)
            if net.prefixlen == 0:
                raise ValueError("default route is not an incremental candidate")
            entries.setdefault(str(net), set()).add(source)

    candidates: list[dict[str, Any]] = []
    asn_summaries: list[dict[str, Any]] = []
    for asn, entries in sorted(grouped.items()):
        known = asn in known_asns
        guarded = asn in global_guard_asns
        summary = measure_shadow_value(sorted(entries), coverage_sets)
        if guarded:
            summary.update(expansion_pr_eligible=False, expansion_gate_reason="global_guard")
        asn_summaries.append({
            "asn": asn, "known_asn": known, "sources": sorted(asn_sources[asn]),
            "prefix_count": len(entries), **summary,
        })
        for prefix, sources in sorted(entries.items()):
            value = measure_shadow_value([prefix], coverage_sets)
            if guarded:
                value.update(expansion_pr_eligible=False, expansion_gate_reason="global_guard")
            candidates.append({
                "asn": asn, "prefix": prefix, "known_asn": known,
                "candidate_kind": "KNOWN_ASN_PREFIX" if known else "INDEPENDENT_ASN_PREFIX",
                "sources": sorted(sources), **value,
            })
    return {
        "schema": "v42-incremental-prefix-discovery-v1",
        "mode": "advisory/shadow",
        "automatic_admission": False,
        "production_registry_mutation": False,
        "asn_summaries": asn_summaries,
        "candidates": candidates,
        "expansion_review_queue": [row for row in candidates if row["expansion_pr_eligible"]],
        "note": "Manual research only; overlapping candidate gains are not additive.",
    }


def run_incremental_shadow(args: argparse.Namespace) -> dict[str, Any]:
    from validate_v41_publication_bounds import read

    errors: list[str] = []
    categories, digest = None, None
    if args.dat is not None:
        try:
            categories, digest = read(args.dat)
        except (OSError, ValueError, TypeError) as exc:
            errors.append(f"DAT unavailable: {exc}")
    hard = read_shadow_hard_exclusions(args.hard_exclusions_exact)
    if hard is None:
        errors.append("Complete hard-exclusion CIDR file unavailable")
    companies = read_company_registry(args.data_dir / "geoip_RU_company_asns.tsv")
    overlays = read_overlay_registry(OVERLAY_DEFAULT_PATH)
    guards = load_global_guard_asns(DEFAULT_GLOBAL_GUARD_PATH)
    next_offset = None
    if args.incremental_seeds is not None:
        if args.incremental_seeds.stat().st_size > 8 * 1024 * 1024:
            raise ValueError("incremental observation file exceeds 8 MiB")
        observations = json.loads(args.incremental_seeds.read_text(encoding="utf-8"))
    else:
        seeds = read_incremental_rir_seeds(args.incremental_rir)
        client = BoundedHttpClient(deadline=time.monotonic() + args.budget_seconds)
        observations, next_offset, source_errors = fetch_incremental_observations(
            seeds, client, offset=args.incremental_offset, limit=args.max_research,
        )
        errors.extend(source_errors)
    report = discover_incremental_prefixes(
        observations, known_asns=set(companies) | set(overlays) | set(guards),
        global_guard_asns=guards, coverage_sets=shadow_coverage_sets(categories, hard),
    )
    return {**report, "dat_sha256": digest, "next_offset": next_offset, "errors": errors}


def run_asn_audit(
    *,
    data_dir: Path = DATA_DIR,
    client: BoundedHttpClient | None = None,
    previous_report: dict[str, Any] | None = None,
    hard_exclusions_path: Path | None = None,
    hard_exclusions_exact_path: Path | None = None,
    ru_prefixes_path: Path | None = None,
    dat_path: Path | None = None,
    admission_exclusions_path: Path | None = None,
    research_state_path: Path | None = None,
    findings_state_path: Path | None = None,
    max_monitor: int | None = None,
    max_discovery_queries: int = 20,
    max_research: int = 50,
    checkpoint: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    company_registry = read_company_registry(data_dir / "geoip_RU_company_asns.tsv")
    company_policy = read_policy(data_dir / "geoip_RU_company_asn_policy.tsv", company_registry)
    overlay_registry = read_overlay_registry(OVERLAY_DEFAULT_PATH)
    guard_asns = load_global_guard_asns(DEFAULT_GLOBAL_GUARD_PATH)

    discovery_pending: dict[str, Any] = {"status": "PARTIAL_BUDGET", "candidates": []}

    def make_report(monitoring: dict[str, Any], discovery: dict[str, Any]) -> dict[str, Any]:
        return {
            "schema": "v42-asn-audit-v1",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "baseline_status": "FOUND" if previous_report else "MISSING_OR_EXPIRED",
            "monitoring": monitoring,
            "discovery": discovery,
        }

    def save_monitoring(monitoring: dict[str, Any]) -> None:
        if checkpoint is not None:
            checkpoint(make_report(monitoring, discovery_pending))

    monitoring = monitor_existing_asns(
        company_registry=company_registry,
        company_policy=company_policy,
        overlay_registry=overlay_registry,
        global_guard_asns=guard_asns,
        client=client,
        previous_report=previous_report,
        hard_exclusions_path=hard_exclusions_path,
        max_asns=max_monitor,
        checkpoint=save_monitoring if checkpoint is not None else None,
    )
    save_monitoring(monitoring)
    findings_summary: dict[str, Any] | None = None
    if findings_state_path is not None:
        import build_v41_overlay as _builder
        from v42_findings import (
            load_categorized_exclusions,
            load_findings_state,
            reconcile_findings,
            save_findings_state,
        )

        f_state = load_findings_state(findings_state_path)
        r_state = load_research_state(research_state_path) if research_state_path is not None else None
        prev_snaps: dict[int, dict[str, Any]] = {}
        prev_mon = (previous_report or {}).get("monitoring") or previous_report or {}
        for row in prev_mon.get("monitored_asns") or []:
            if isinstance(row, dict) and "asn" in row and row.get("snapshot"):
                prev_snaps[int(row["asn"])] = row["snapshot"]
        cov_sets = load_dat_coverage_sets(
            dat_path=dat_path,
            ru_prefixes_path=ru_prefixes_path,
            hard_exclusions_path=hard_exclusions_path,
            admission_exclusions_path=admission_exclusions_path,
        )
        private_nets: list[ipaddress._BaseNetwork] = []
        for _ver in (4, 6):
            _ivs = list(zip(cov_sets["private"]._starts[_ver], cov_sets["private"]._ends[_ver]))
            if _ivs:
                private_nets.extend(_builder.networks_from_intervals(_ivs, _ver))
        exclusion_layers = load_categorized_exclusions(
            hard_exclusions_exact_path=hard_exclusions_exact_path,
            hard_exclusions_path=hard_exclusions_path,
            reviewed_rkn_path=data_dir / "v41-reviewed-rkn-ip-records.tsv",
            admission_exclusions_path=admission_exclusions_path or (data_dir / "v41-regional-admission-exclusions.tsv"),
            ipv6_admission_exclusions_path=data_dir / "v41-reviewed-ipv6-admission-exclusions.tsv",
            reviewed_unreachable_path=data_dir / "v41-reviewed-unreachable.tsv",
            private_nets=private_nets,
        )
        hard_nets = _load_prefix_set(hard_exclusions_path)
        hard_loaded = bool(
            (hard_exclusions_path is not None and hard_exclusions_path.is_file())
            or (hard_exclusions_exact_path is not None and hard_exclusions_exact_path.is_file())
        )
        try:
            findings_summary = reconcile_findings(
                monitoring_report=monitoring,
                findings_state=f_state,
                client=client,
                company_registry=company_registry,
                company_policy=company_policy,
                overlay_registry=overlay_registry,
                global_guard_asns=guard_asns,
                hard_nets=hard_nets,
                exclusion_layers=exclusion_layers,
                coverage_sets=cov_sets,
                previous_snapshots=prev_snaps,
                research_state=r_state,
                hard_exclusions_loaded=hard_loaded,
            )
        except AuditBudgetExpired:
            pass
        finally:
            save_findings_state(findings_state_path, f_state)
            if research_state_path is not None and r_state is not None:
                save_research_state(research_state_path, r_state)

    discovery = discovery_pending
    if monitoring["status"] != "PARTIAL_BUDGET":
        try:
            discovery = discover_candidate_asns(
                company_registry=company_registry,
                overlay_registry=overlay_registry,
                global_guard_asns=guard_asns,
                client=client,
                previous_report=previous_report,
                ru_prefixes_path=ru_prefixes_path,
                dat_path=dat_path,
                hard_exclusions_path=hard_exclusions_path,
                admission_exclusions_path=admission_exclusions_path,
                research_state_path=research_state_path,
                max_queries=max_discovery_queries,
                max_research=max_research,
            )
        except AuditBudgetExpired:
            pass
    rep = make_report(monitoring, discovery)
    if findings_summary is not None:
        rep["findings_lifecycle"] = findings_summary
    return rep


def format_markdown(report: dict[str, Any]) -> str:
    mon = report["monitoring"]
    disc = report["discovery"]
    lines = [
        "## Corporate ASN Monitoring & Discovery",
        "",
        f"- **Baseline**: `{report.get('baseline_status', 'UNKNOWN')}`",
        f"- **Monitoring status**: `{mon['status']}` (monitored={mon['total_monitored']}, alerts={mon['alerts']}, source_unavailable={mon['source_unavailable']})",
        *(
            [
                f"- **Findings lifecycle**: unique_asns={report['findings_lifecycle']['unique_affected_asns']}, "
                f"total={report['findings_lifecycle']['findings_total']}, "
                f"new={report['findings_lifecycle']['new_findings']}, "
                f"changed={report['findings_lifecycle']['changed_findings']}, "
                f"expected={report['findings_lifecycle']['expected_findings']}, "
                f"resolved={report['findings_lifecycle']['resolved_findings']}, "
                f"policy_violations={report['findings_lifecycle']['policy_violations']}"
            ]
            if report.get("findings_lifecycle")
            else []
        ),
        f"- **Discovery status**: `{disc['status']}` (queried={disc.get('queried_handles', 0)}, cursor={disc.get('start_cursor', 0)} -> {disc.get('next_cursor', 0)}/{disc.get('total_handles', 0)}, queued={disc.get('queued_total', disc.get('candidates_total', 0))}, researched={disc.get('candidates_total', 0)}, new_or_changed={disc.get('new_or_changed', 0)})",
        f"- **Inverse queue**: deferred={disc.get('deferred_handles', 0)}, retries={disc.get('retry_handles_total', 0)}, awaiting_confirmation={disc.get('awaiting_whois_confirmation', 0)}, history={disc.get('handle_history_total', 0)}, oldest_pending_at={disc.get('oldest_pending_at') or 'none'}",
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
        lines.extend(["### Automated Candidate Research", "", "| ASN | Organization | Group | Reg/Region | Infra | Class | Risk | Lifecycle |", "| --- | --- | --- | --- | --- | --- | --- | --- |"])
        for c in cands[:50]:
            reg = c.get("registration_country") or c.get("rir_country", "UNKNOWN")
            aff = c.get("regional_affiliation", "UNKNOWN")
            infra = c.get("infrastructure_type", "UNKNOWN")
            lifecycle = c.get("lifecycle_status", "RESEARCH_PENDING")
            grp = c.get("proposed_group") or c.get("presumed_group", "")
            lines.append(
                f"| `AS{c['asn']}` | {c['organization']} | {grp} | `{reg}/{aff}` | "
                f"`{infra}` | `{c['recommended_class']}` | `{c['false_direct_risk']}` | `{lifecycle}` |"
            )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=DATA_DIR)
    incremental = parser.add_mutually_exclusive_group()
    incremental.add_argument("--incremental-seeds", type=Path, help="Shadow JSON observations: [{asn, source, prefixes}]")
    incremental.add_argument("--incremental-rir", type=Path, action="append", help="Shadow discovery from delegated RIR ASN statistics")
    parser.add_argument("--incremental-offset", type=int, default=0, help="Start offset in sorted RIR ASN seeds")
    parser.add_argument("--previous-report", type=Path, default=None)
    parser.add_argument("--cache-dir", type=Path, default=None)
    parser.add_argument("--hard-exclusions", type=Path, default=None)
    parser.add_argument("--hard-exclusions-exact", type=Path, default=None)
    parser.add_argument("--admission-exclusions", type=Path, default=None)
    parser.add_argument("--ru-prefixes", type=Path, default=None)
    parser.add_argument("--dat", type=Path, default=None)
    parser.add_argument("--research-state", type=Path, default=None)
    parser.add_argument("--findings-state", type=Path, default=None)
    parser.add_argument("--max-monitor", type=int, default=None)
    parser.add_argument("--max-discovery-queries", type=int, default=20)
    parser.add_argument("--max-research", type=int, default=50)
    parser.add_argument("--due-recheck", action="store_true", help="Run bounded due findings/BGP recheck only")
    parser.add_argument("--max-due-items", type=int, default=20)
    parser.add_argument("--budget-seconds", type=float, default=25 * 60)
    parser.add_argument("--json-out", type=Path, default=None)
    parser.add_argument("--md-out", type=Path, default=None)
    args = parser.parse_args(argv)

    if args.incremental_seeds is not None or args.incremental_rir:
        if any((args.research_state, args.findings_state, args.due_recheck,
                args.json_out, args.md_out, args.cache_dir, args.previous_report,
                args.ru_prefixes, args.hard_exclusions, args.admission_exclusions)):
            parser.error("shadow discovery is stdout-only, has no state/cache, and requires exact DAT/hard inputs")
        try:
            print(json.dumps(run_incremental_shadow(args), ensure_ascii=False, indent=2))
        except (OSError, ValueError, TypeError, KeyError) as exc:
            parser.exit(1, f"ERROR: {exc}\n")
        return 0

    prev = None
    if args.previous_report and args.previous_report.is_file():
        prev = json.loads(args.previous_report.read_text(encoding="utf-8"))

    def save_report(report: dict[str, Any]) -> None:
        if args.json_out:
            _atomic_write(args.json_out, json.dumps(report, indent=2, ensure_ascii=False) + "\n")
        if args.md_out:
            _atomic_write(args.md_out, format_markdown(report))

    client = BoundedHttpClient(cache_dir=args.cache_dir, deadline=time.monotonic() + args.budget_seconds)
    if args.due_recheck:
        import build_v41_overlay as _builder
        from v42_findings import (
            load_categorized_exclusions,
            load_findings_state,
            run_due_findings_recheck,
            save_findings_state,
        )

        if args.findings_state is None:
            raise SystemExit("--findings-state is required with --due-recheck")
        company_registry = read_company_registry(args.data_dir / "geoip_RU_company_asns.tsv")
        company_policy = read_policy(args.data_dir / "geoip_RU_company_asn_policy.tsv", company_registry)
        overlay_registry = read_overlay_registry(OVERLAY_DEFAULT_PATH)
        guard_asns = load_global_guard_asns(DEFAULT_GLOBAL_GUARD_PATH)
        f_state = load_findings_state(args.findings_state)
        r_state = load_research_state(args.research_state) if args.research_state else None
        cov_sets = load_dat_coverage_sets(
            dat_path=args.dat,
            ru_prefixes_path=args.ru_prefixes,
            hard_exclusions_path=args.hard_exclusions,
            admission_exclusions_path=args.admission_exclusions,
        )
        private_nets: list[ipaddress._BaseNetwork] = []
        for _ver in (4, 6):
            _ivs = list(zip(cov_sets["private"]._starts[_ver], cov_sets["private"]._ends[_ver]))
            if _ivs:
                private_nets.extend(_builder.networks_from_intervals(_ivs, _ver))
        exclusion_layers = load_categorized_exclusions(
            hard_exclusions_exact_path=args.hard_exclusions_exact,
            hard_exclusions_path=args.hard_exclusions,
            reviewed_rkn_path=args.data_dir / "v41-reviewed-rkn-ip-records.tsv",
            admission_exclusions_path=args.admission_exclusions or (args.data_dir / "v41-regional-admission-exclusions.tsv"),
            ipv6_admission_exclusions_path=args.data_dir / "v41-reviewed-ipv6-admission-exclusions.tsv",
            reviewed_unreachable_path=args.data_dir / "v41-reviewed-unreachable.tsv",
            private_nets=private_nets,
        )
        due_summary = run_due_findings_recheck(
            findings_state=f_state,
            client=client,
            company_registry=company_registry,
            company_policy=company_policy,
            overlay_registry=overlay_registry,
            global_guard_asns=guard_asns,
            hard_nets=_load_prefix_set(args.hard_exclusions),
            exclusion_layers=exclusion_layers,
            coverage_sets=cov_sets,
            research_state=r_state,
            max_items=args.max_due_items,
        )
        save_findings_state(args.findings_state, f_state)
        if args.research_state and r_state is not None:
            save_research_state(args.research_state, r_state)
        if args.json_out:
            _atomic_write(args.json_out, json.dumps(due_summary, indent=2, ensure_ascii=False) + "\n")
        if args.md_out:
            md_lines = [
                "## Daily Due Findings Recheck",
                "",
                f"- **Due total**: `{due_summary.get('due_total', 0)}`",
                f"- **Rechecked**: `{due_summary.get('rechecked', 0)}`",
                f"- **Resolved**: `{due_summary.get('resolved', 0)}`",
            ]
            _atomic_write(args.md_out, "\n".join(md_lines) + "\n")
        print(json.dumps(due_summary, ensure_ascii=False))
        return 0

    report = run_asn_audit(
        data_dir=args.data_dir,
        client=client,
        previous_report=prev,
        hard_exclusions_path=args.hard_exclusions,
        hard_exclusions_exact_path=args.hard_exclusions_exact,
        ru_prefixes_path=args.ru_prefixes,
        dat_path=args.dat,
        admission_exclusions_path=args.admission_exclusions,
        research_state_path=args.research_state,
        findings_state_path=args.findings_state,
        max_monitor=args.max_monitor,
        max_discovery_queries=args.max_discovery_queries,
        max_research=args.max_research,
        checkpoint=save_report,
    )
    save_report(report)
    print(format_markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
