#!/usr/bin/env python3
"""Offline Wave 11 evidence report. Never admit, remove or publish a route."""
from __future__ import annotations

import argparse
import csv
import hashlib
import ipaddress as ip
import json
import re
from bisect import bisect_left
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from fractions import Fraction
from pathlib import Path


def utc(value):
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|\+00:00)", value):
        raise ValueError("expected ISO-8601 UTC timestamp")
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def freshness(updated, as_of, hours):
    if hours <= 0:
        raise ValueError("freshness threshold must be positive")
    if updated is None:
        return {"status": "UNKNOWN", "age_microseconds": None, "threshold_hours": hours}
    age = as_of - updated
    micros = (age.days * 86400 + age.seconds) * 1000000 + age.microseconds
    status = "FUTURE" if age < timedelta(0) else "STALE" if age > timedelta(hours=hours) else "FRESH"
    return {"status": status, "updated_at": updated.isoformat(),
            "age_microseconds": micros, "threshold_hours": hours}


def network(value):
    if "/" not in value or "%" in value:
        raise ValueError("explicit CIDR required")
    return ip.ip_network(value, strict=True)


def interval(net):
    return int(net.network_address), int(net.broadcast_address) + 1


def union(ranges):
    out = []
    for lo, hi in sorted(ranges):
        if out and lo <= out[-1][1]:
            out[-1] = (out[-1][0], max(hi, out[-1][1]))
        else:
            out.append((lo, hi))
    return out


def indexes(nets, af):
    return union(interval(n) for n in nets if n.version == af)


def intersect(left, right):
    out = []
    for lo, hi in left:
        pos = max(0, bisect_left(right, (lo,)) - 1)
        while pos < len(right) and right[pos][0] < hi:
            a, b = right[pos]
            if max(a, lo) < min(b, hi):
                out.append((max(a, lo), min(b, hi)))
            pos += 1
    return out


def difference(left, right):
    out = []
    for lo, hi in left:
        cursor = lo
        for a, b in intersect([(lo, hi)], right):
            if cursor < a:
                out.append((cursor, a))
            cursor = b
        if cursor < hi:
            out.append((cursor, hi))
    return out


def size(ranges):
    return sum(hi - lo for lo, hi in ranges)


def measure(ranges, af):
    addr = ip.IPv4Address if af == 4 else ip.IPv6Address
    n = size(ranges)
    result = {"addresses": str(n), "canonical_cidrs": sum(
        sum(1 for _ in ip.summarize_address_range(addr(lo), addr(hi - 1))) for lo, hi in ranges)}
    if af == 6:
        result.update(eq48=str(Fraction(n, 2**80)), eq64=str(Fraction(n, 2**64)))
    return result


def discrepancy(left, right, af):
    a = {n for n in left if n.version == af}
    b = {n for n in right if n.version == af}
    ai, bi = indexes(a, af), indexes(b, af)
    return {"exact_prefixes_missing": len(a - b),
            "fully_uncovered_prefixes": sum(not intersect([interval(n)], bi) for n in a),
            "interval_difference": measure(difference(ai, bi), af)}


def partition(direct, rir, observed_ru, observed_all):
    """Observed non-RU/ambiguous origins are not unannounced RIR space."""
    if difference(observed_ru, observed_all):
        raise ValueError("RU observations must be a subset of global observations")
    observed = intersect(direct, observed_ru)
    residual = intersect(difference(direct, observed_all), rir)
    other = difference(difference(direct, observed), residual)
    if size(observed) + size(residual) + size(other) != size(direct):
        raise ValueError("partition does not conserve DIRECT coverage")
    return {"BGP_OBSERVED_RU": observed, "RIR_RESIDUAL_UNANNOUNCED": residual,
            "OVERLAY_AND_OTHER": other}


def records(path):
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            line = line.strip()
            if line and not line.startswith(("#", "%")):
                yield line


def read_prefixes(path):
    return {network(line.split()[0]) for line in records(path)}


def read_selected(path):
    selected = defaultdict(set)
    for line in records(path):
        prefix, sep, provenance = line.partition("#")
        if not sep:
            raise ValueError("selected origin provenance missing")
        if "[STATIC-DIRECT]" in provenance:
            continue
        origins = {int(n) for n in re.findall(r"\bAS(\d+)\[", provenance)}
        if not origins or any(not 0 < n <= 4294967295 for n in origins):
            raise ValueError("invalid selected origin provenance")
        selected[network(prefix.strip())].update(origins)
    return dict(selected)


def read_rir(path):
    with path.open(encoding="utf-8", newline="") as stream:
        rows = csv.DictReader(stream, delimiter="\t", strict=True)
        if tuple(rows.fieldnames or ()) != ("country", "prefix", "registry", "status"):
            raise ValueError("unexpected normalized RIR schema")
        result = set()
        for row in rows:
            if row["country"] not in {"RU", "BY", "KZ"} or row["status"] not in {"allocated", "assigned", "legacy"}:
                raise ValueError("invalid normalized RIR row")
            result.add((row["country"], network(row["prefix"]), row["registry"], row["status"]))
    return sorted(result, key=lambda r: (r[0], r[1].version, int(r[1].network_address), r[1].prefixlen, r[2], r[3]))


def delegated_metadata(paths):
    result = defaultdict(set)
    for path in paths:
        for line in records(path):
            f = line.split("|")
            if len(f) < 7 or f[1] != "RU" or f[2] != "ipv6" or f[6] not in {"allocated", "assigned", "legacy"}:
                continue
            net = network(f"{f[3]}/{f[4]}")
            if net.version != 6:
                raise ValueError("invalid delegated IPv6 family")
            stamp = None if f[5] in {"", "00000000"} else datetime.strptime(f[5], "%Y%m%d").date()
            holder = f[7] if len(f) > 7 and f[7] else None
            result[(f[1], net, f[0], f[6])].add((stamp, holder))
    return result


def residual_details(rows, residual, direct, observed, metadata, as_of):
    buckets = defaultdict(list)
    holders = defaultdict(list)
    count = partial = total = 0
    for row in rows:
        country, net, registry, status = row
        if country != "RU" or net.version != 6:
            continue
        scope = [interval(net)]
        total += bool(intersect(scope, direct))
        rest = intersect(scope, residual)
        if not rest:
            continue
        count += 1
        partial += bool(intersect(intersect(scope, direct), observed))
        length = net.prefixlen
        band = "29-36" if 29 <= length <= 36 else "37-48" if 37 <= length <= 48 else ">48" if length > 48 else "<29"
        entries = metadata.get(row, set())
        stamp, holder = next(iter(entries)) if len(entries) == 1 else (None, None)
        days = (as_of - stamp).days if stamp else -1
        age = "UNKNOWN" if days < 0 else "0-365d" if days <= 365 else "366-1825d" if days <= 1825 else ">1825d"
        for key in (f"prefix_length:{band}", f"status:{status}", f"registry:{registry}", f"age:{age}"):
            buckets[key].extend(rest)
        identity = "UNKNOWN" if holder is None else registry + ":" + hashlib.sha256(holder.encode()).hexdigest()[:16]
        holders[identity].extend(rest)
    top = sorted(((key, measure(union(v), 6)) for key, v in holders.items()),
                 key=lambda x: (-int(x[1]["addresses"]), x[0]))[:10]
    return {"rir_rows_with_direct": total, "rir_rows_with_residual": count,
            "partially_observed_rows_with_residual": partial,
            "partial_fraction": str(Fraction(partial, count)) if count else None,
            "group_overlap_possible": True, "groups": {k: measure(union(v), 6) for k, v in sorted(buckets.items())},
            "largest_opaque_holder_groups": dict(top), "holder_identity_verified": False}


def panel_overlap(panel, ranges, af):
    result = {}
    for label in ("DIRECT", "PROXY", "OBSERVE", "PRIVATE"):
        scopes = [row["ranges"] for row in panel if row["net"].version == af and row["expected_route"] == label]
        intersections = [intersect(scope, ranges) for scope in scopes]
        result[label] = {"rows_intersected": sum(bool(x) for x in intersections),
                         **measure(union(r for part in intersections for r in part), af)}
    return result


def read_collector(path):
    routes = defaultdict(dict)
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream, delimiter="\t", strict=True)
        if tuple(reader.fieldnames or ()) != ("prefix", "origin_asn", "peers"):
            raise ValueError("unexpected collector schema")
        for row in reader:
            net = network(row["prefix"])
            asn = int(row["origin_asn"].removeprefix("AS"))
            peers = int(row["peers"])
            if not 0 <= asn <= 4294967295 or peers < 0:
                raise ValueError("invalid collector origin or peers")
            routes[net][asn] = max(peers, routes[net].get(asn, 0))
    return dict(routes)


def visible(routes, af, min_origin_peers=1):
    return {net: {a for a, p in origins.items() if p >= min_origin_peers} for net, origins in routes.items()
            if net.version == af and net.prefixlen >= (12 if af == 6 else 1)
            and any(p >= min_origin_peers for p in origins.values())}


def report_family(af, direct, rir_rows, selected, global_prefixes, ru_asns, collectors,
                  other_sources, protected, panel, metadata, as_of, vrp=None, *, min_origin_peers=1):
    d = indexes(direct, af)
    all_rir = indexes((r[1] for r in rir_rows), af)
    rir = indexes((r[1] for r in rir_rows if r[0] == "RU"), af)
    historical = indexes(global_prefixes, af)
    historical_ru = {n for n, origins in selected.items() if origins & ru_asns and n.version == af}
    admitted = intersect(d, indexes(selected, af))
    upper = difference(admitted, all_rir)
    exclusive = None if other_sources is None else difference(upper, indexes(other_sources, af))
    cross_scope = upper if exclusive is None else exclusive
    proxy_observed = intersect(d, historical)
    proxy_residual = intersect(difference(d, historical), rir)
    proxy = {"IPVERSE_GLOBAL_OVERLAP": proxy_observed, "RIR_RU_OUTSIDE_IPVERSE": proxy_residual,
             "OTHER_OUTSIDE_IPVERSE": difference(difference(d, historical), rir)}
    output = {"direct": measure(d, af), "ipverse_ru_origin": {"exact_prefixes": len(historical_ru),
              **measure(indexes(historical_ru, af), af)}, "selected_ipverse_in_direct": measure(admitted, af),
              "selected_direct_outside_regional_rir_upper_bound": measure(upper, af),
              "conditional_raw_exclusive": None if exclusive is None else measure(exclusive, af),
              "policy_marginal_contribution": None, "ipverse_proxy_partition": {k: measure(v, af) for k, v in proxy.items()},
              "independent_collectors": {}, "independent_partition": None,
              "exclusive_panel_scope": "UPPER_BOUND" if exclusive is None else "CONDITIONAL_RAW_EXCLUSIVE",
              "exclusive_panel": None if panel is None else panel_overlap(panel, cross_scope, af),
              "exclusive_rov": None}
    if af == 6:
        output["ipverse_proxy_residual_details"] = residual_details(rir_rows, proxy_residual, d, historical, metadata, as_of.date())
        output["ipverse_proxy_residual_protected"] = {k: measure(intersect(proxy_residual, indexes(v, af)), af) for k, v in sorted(protected.items())}
        output["ipverse_proxy_residual_panel"] = None if panel is None else panel_overlap(panel, proxy_residual, af)
    combined = defaultdict(set)
    for name, routes in sorted(collectors.items()):
        current = visible(routes, af, min_origin_peers)
        if not current:
            continue
        current_ru = {n for n, a in current.items() if a & ru_asns}
        for n, a in current.items():
            combined[n].update(a)
        output["independent_collectors"][name] = {
            "global_ipverse_not_observed": discrepancy(global_prefixes, current, af),
            "ru_ipverse_not_observed_global": discrepancy(historical_ru, current, af),
            "ru_ipverse_not_observed_ru": discrepancy(historical_ru, current_ru, af),
            "ru_bgp_not_in_ipverse_ru": discrepancy(current_ru, historical_ru, af),
            "ru_bgp_not_in_ipverse_global": discrepancy(current_ru, global_prefixes, af),
            "ru_moas_with_non_ru_or_ambiguous_origin": sum(bool(current[n] - ru_asns) for n in current_ru),
            "exact_prefix_ru_origin_set_changed": sum(bool((selected[n] & ru_asns) ^ (current[n] & ru_asns))
                                                        for n in historical_ru & current_ru)}
    if combined:
        observed = indexes(combined, af)
        observed_ru = indexes((n for n, a in combined.items() if a & ru_asns), af)
        parts = partition(d, rir, observed_ru, observed)
        output["independent_partition"] = {k: measure(v, af) for k, v in parts.items()}
        output["observed_non_ru_rir_direct"] = measure(intersect(intersect(d, rir), difference(observed, observed_ru)), af)
        if af == 6:
            residual = parts["RIR_RESIDUAL_UNANNOUNCED"]
            output["residual_details"] = residual_details(rir_rows, residual, d, observed, metadata, as_of.date())
            output["residual_protected"] = {k: measure(intersect(residual, indexes(v, af)), af) for k, v in sorted(protected.items())}
            output["residual_panel"] = None if panel is None else panel_overlap(panel, residual, af)
    if vrp is not None:
        statuses = Counter(vrp.validate(str(n), a).status for n, origins in selected.items()
                           if n.version == af and intersect([interval(n)], cross_scope) for a in origins)
        output["exclusive_rov"] = {"prefix_origin_pairs_by_status": dict(sorted(statuses.items())), "snapshot": vrp.metadata()}
    return output


def render_json(report):
    return json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def render_markdown(report):
    lines = ["# Wave 11 diagnostics", "", "Advisory only; no automatic admission or removal.", "",
             f"As of: {report['as_of']}", f"ipverse freshness: {report['freshness']['status']}", ""]
    if "min_origin_peers" in report:
        lines += [f"Minimum peers per collector prefix/origin: {report['min_origin_peers']}", ""]
    lines += ["| AF | Metric | CIDRs | Addresses |", "|---|---|---:|---:|"]
    for af, family in sorted(report["families"].items()):
        for key in ("direct", "selected_ipverse_in_direct", "selected_direct_outside_regional_rir_upper_bound", "conditional_raw_exclusive"):
            value = family[key]
            lines.append(f"| {af} | {key} | {value['canonical_cidrs'] if value else 'UNKNOWN'} | {value['addresses'] if value else 'UNKNOWN'} |")
        for key in ("ipverse_proxy_partition", "independent_partition"):
            if family[key] is None:
                lines.append(f"| {af} | {key} | UNKNOWN | UNKNOWN |")
            else:
                for label, value in sorted(family[key].items()):
                    lines.append(f"| {af} | {label} | {value['canonical_cidrs']} | {value['addresses']} |")
    lines.extend(["", "The ipverse proxy is not an independent BGP measurement. Collector non-observation does not establish withdrawal, geolocation or RF reachability.",
                  "OTHER is a complement, not an attribution to overlays. Policy marginal contribution requires fixed-input decision replay.",
                  "See JSON for exact fractional /48 and /64 equivalents, collector differences, panel, RIR and ROV aggregates.", ""])
    return "\n".join(lines)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--as-of", required=True, type=utc)
    p.add_argument("--ipverse-updated-at", type=utc)
    p.add_argument("--freshness-hours", type=int, default=24)
    p.add_argument("--collector-max-age-hours", type=int, default=24)
    p.add_argument("--min-bgp-v4", type=int, default=100000)
    p.add_argument("--min-bgp-v6", type=int, default=10000)
    p.add_argument("--min-origin-peers", type=int, default=1, metavar="N",
                   help="Require N peers per prefix/origin within each collector before family size checks "
                        "(default: 1; use 5 for the Wave 11 sensitivity run).")
    direct = p.add_mutually_exclusive_group(required=True)
    direct.add_argument("--dat", type=Path)
    direct.add_argument("--direct-cidrs", type=Path)
    for name in ("ipverse-selected", "ipverse-global", "ru-asns", "rir-tsv"):
        p.add_argument("--" + name, required=True, type=Path)
    for name in ("panel", "prefix-provenance", "classified-origins", "vrp", "ris-v4", "ris-v6", "hard"):
        p.add_argument("--" + name, type=Path)
    p.add_argument("--ris-v4-observed-at", type=utc)
    p.add_argument("--ris-v6-observed-at", type=utc)
    p.add_argument("--collector", nargs=3, action="append", default=[], metavar=("NAME", "UTC", "TSV"))
    p.add_argument("--delegated", type=Path, action="append", default=[])
    p.add_argument("--other-decision", type=Path, action="append", default=[])
    p.add_argument("--other-decision-complete", action="store_true")
    p.add_argument("--protected", nargs=2, action="append", default=[], metavar=("NAME", "CIDRS"))
    p.add_argument("--min-vrp-v4", type=int, default=1)
    p.add_argument("--min-vrp-v6", type=int, default=1)
    p.add_argument("--snapshot")
    p.add_argument("--json-out", type=Path, required=True)
    p.add_argument("--md-out", type=Path, required=True)
    a = p.parse_args(argv)
    if a.min_origin_peers < 1:
        p.error("--min-origin-peers must be positive")
    if min(a.min_bgp_v4, a.min_bgp_v6, a.min_vrp_v4, a.min_vrp_v6) <= 0:
        p.error("minimum row counts must be positive")
    if a.json_out.resolve() == a.md_out.resolve() or a.json_out.exists() or a.md_out.exists():
        p.error("output paths must be distinct and new")
    if a.other_decision_complete and not a.other_decision:
        p.error("complete other-decision inventory requires explicit files")
    if a.dat:
        from build_v41_overlay import parse_geoip_dat
        categories = parse_geoip_dat(a.dat)
        nets, private = categories["RU"], categories["PRIVATE"]
    else:
        nets, private = read_prefixes(a.direct_cidrs), None
    selected, global_prefixes = read_selected(a.ipverse_selected), read_prefixes(a.ipverse_global)
    if not selected or not global_prefixes or set(selected) - global_prefixes:
        p.error("selected ipverse export inconsistent with global export")
    ru_asns = {int(line.removeprefix("AS")) for line in records(a.ru_asns)}
    if not ru_asns or any(not 0 < n <= 4294967295 for n in ru_asns):
        p.error("invalid RU ASN inventory")
    rir_rows = read_rir(a.rir_tsv)
    if not rir_rows:
        p.error("empty RIR inventory")
    panel = None
    if a.panel:
        from audit_v42_ground_truth import read_panel
        panel = read_panel(a.panel)
    protected = {name: read_prefixes(Path(path)) for name, path in a.protected}
    if a.prefix_provenance:
        labels = {"core-company-asn-origins": "CORE", "verified-service-overlay": "VERIFIED_SERVICE_OVERLAY"}
        with a.prefix_provenance.open(encoding="utf-8", newline="") as stream:
            for row in csv.DictReader(stream, delimiter="\t", strict=True):
                if row["source_id"] in labels:
                    protected.setdefault(labels[row["source_id"]], set()).add(network(row["prefix"]))
    if a.classified_origins:
        from v41_corporate_priority import local_cloud_prefixes
        protected["LOCAL_CLOUD"] = local_cloud_prefixes(a.classified_origins)
    other = set().union(*(read_prefixes(path) for path in a.other_decision)) if a.other_decision_complete else None
    collectors, collector_meta = {}, {}

    def add_collector(name, stamp, routes, path):
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", name) or name in collector_meta:
            raise ValueError("invalid or duplicate collector name")
        health = freshness(stamp, a.as_of, a.collector_max_age_hours)
        health["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        accepted = {}
        for af, minimum in ((4, a.min_bgp_v4), (6, a.min_bgp_v6)):
            count = len(visible(routes, af, a.min_origin_peers))
            health[f"ipv{af}_visible_prefixes"] = count
            if count >= minimum and health["status"] == "FRESH":
                accepted.update({n: origins for n, origins in routes.items() if n.version == af})
        collector_meta[name] = health
        collectors[name] = accepted

    for name, stamp, path in a.collector:
        add_collector(name, utc(stamp), read_collector(Path(path)), Path(path))
    for af, path, stamp in ((4, a.ris_v4, a.ris_v4_observed_at), (6, a.ris_v6, a.ris_v6_observed_at)):
        if bool(path) != bool(stamp):
            p.error("RIS dump requires its actual observation timestamp")
        if path:
            from v41_riswhois import parse_dump
            routes, _ = parse_dump(path, af)
            add_collector(f"RIPE_RIS_ipv{af}", stamp, routes, path)
    vrp = None
    if a.vrp:
        from v42_rpki_rov import load_snapshot
        vrp = load_snapshot(a.vrp, as_of=a.as_of, min_ipv4=a.min_vrp_v4, min_ipv6=a.min_vrp_v6)
    metadata = delegated_metadata(a.delegated)
    hard = read_prefixes(a.hard) if a.hard else None
    report = {"schema": 1, "as_of": a.as_of.isoformat(), "snapshot": a.snapshot,
              "allows_auto_admission": False, "allows_auto_removal": False, "production_step2": "NO_GO_DIAGNOSTIC_ONLY",
              "freshness": freshness(a.ipverse_updated_at, a.as_of, a.freshness_hours),
              "collector_health": collector_meta, "families": {}, "input_sha256": {},
              "other_decision_inventory_declared_complete": a.other_decision_complete,
              "missing_protected_layers": sorted({"CORE", "LOCAL_CLOUD", "VERIFIED_SERVICE_OVERLAY"} - protected.keys())}
    # Keep historical default reports byte-compatible.
    if a.min_origin_peers != 1:
        report["min_origin_peers"] = a.min_origin_peers
    for name, value in vars(a).items():
        if isinstance(value, Path) and name not in {"json_out", "md_out"}:
            report["input_sha256"][name] = hashlib.sha256(value.read_bytes()).hexdigest()
    for name, paths in (("delegated", a.delegated), ("other_decision", a.other_decision),
                        ("collector", [Path(row[2]) for row in a.collector]),
                        ("protected", [Path(row[1]) for row in a.protected])):
        report["input_sha256"][name] = sorted(hashlib.sha256(path.read_bytes()).hexdigest() for path in paths)
    for af in (4, 6):
        family = report_family(af, nets, rir_rows, selected, global_prefixes, ru_asns, collectors,
                               other, protected, panel, metadata, a.as_of, vrp,
                               min_origin_peers=a.min_origin_peers)
        d = indexes(nets, af)
        family["ru_private_overlap"] = None if private is None else measure(intersect(d, indexes(private, af)), af)
        family["ru_effective_hard_overlap"] = None if hard is None else measure(intersect(d, indexes(hard, af)), af)
        report["families"][f"IPv{af}"] = family
    with a.json_out.open("x", encoding="utf-8") as stream:
        stream.write(render_json(report))
    with a.md_out.open("x", encoding="utf-8") as stream:
        stream.write(render_markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
