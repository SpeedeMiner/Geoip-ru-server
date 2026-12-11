#!/usr/bin/env python3
"""Wave 12 offline advisory: exact selected-prefix MOAS and regional origin drift.

No network access, publication, registry writes or admission. Input contracts
and limitations are documented in the Wave 12 implementation report.
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import ipaddress
import json
import re
import tarfile
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

from v42_rpki_rov import load_snapshot

MOAS = (
    "PURE_RU_MOAS", "RU_PLUS_GLOBAL_CDN", "ANYCAST_OR_SHARED_INFRA",
    "MIXED_RU_FOREIGN_ORIGIN", "UNCLASSIFIED_OR_UNKNOWN",
)
ROV = ("ALL_VALID", "MIXED_VALID_INVALID", "ALL_INVALID", "NO_ROA", "UNKNOWN")
DRIFT = (
    "STABLE_ORIGIN", "ORIGIN_DRIFT_SAME_GROUP", "ORIGIN_DRIFT_CROSS_BOUNDARY",
    "TEMPORARILY_ABSENT_OR_FLAPPING", "PERSISTENTLY_ABSENT_IN_BGP",
    "INSUFFICIENT_HISTORY",
)
CONTRACT = {"proves_geolocation": False, "allows_auto_admission": False,
            "allows_auto_removal": False}
UNKNOWN = MOAS[-1]
INSUFFICIENT = DRIFT[-1]


def utc(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|\+00:00)", value
    ):
        raise ValueError("explicit ISO-8601 UTC timestamp required")
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def asn(value):
    if isinstance(value, str) and re.fullmatch(r"(?:AS)?[1-9]\d{0,9}", value):
        value = int(value.removeprefix("AS"))
    if type(value) is not int or not 0 < value <= 4294967295:
        raise ValueError("invalid origin ASN")
    return value


def network(value):
    if not isinstance(value, str) or "/" not in value or "%" in value:
        raise ValueError("explicit CIDR required")
    result = ipaddress.ip_network(value, strict=True)
    if result.prefixlen == 0:
        raise ValueError("default route is not exact origin evidence")
    return result


def key(net):
    return net.version, int(net.network_address), net.prefixlen


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def tsv(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream, delimiter="\t", strict=True)
        if not reader.fieldnames or len(set(reader.fieldnames)) != len(reader.fieldnames):
            raise ValueError("invalid TSV header")
        rows = list(reader)
    if any(None in r or any(v is None for v in r.values()) for r in rows):
        raise ValueError("malformed TSV row")
    return rows


def read_selected(path):
    """Separate selected-prefix universe from observed origins and static pins."""
    routes, pins, meta = {}, {}, {}
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        prefix, sep, labels = line.partition("#")
        net = network(prefix.strip())
        if not sep or net in routes:
            raise ValueError("duplicate or unlabeled selected prefix")
        observed, static = set(), set()
        for label in labels.strip().split(","):
            match = re.fullmatch(r"AS([1-9]\d{0,9})\[([^\]]+)\](\[STATIC-DIRECT\])?", label.strip())
            if not match:
                raise ValueError("invalid selected-origin label")
            origin = asn(match[1])
            if match[3]:
                # Static pins may also be observed. Without the archive this
                # cannot be proved: do not count the label as BGP evidence.
                static.add(origin)
            else:
                observed.add(origin)
            tokens = match[2].split("+")
            if "RIR-RU" in tokens:
                meta[origin] = {"country": "RU", "group": "", "kind": "UNKNOWN",
                                "evidence": "selected RIR-RU annotation only"}
        routes[net], pins[net] = observed, static
    if not routes:
        raise ValueError("empty selected input")
    return routes, pins, meta


def read_routes(rows):
    """Normalized exact BGP pairs; merge duplicates rather than lose MOAS."""
    if not isinstance(rows, list):
        raise ValueError("routes must be an array")
    result = defaultdict(set)
    for row in rows:
        net = network(row["prefix"])
        origins = row["origins"]
        if not isinstance(origins, list) or not origins:
            raise ValueError("a present route needs a nonempty origin array")
        result[net].update(asn(x) for x in origins)
    return dict(result)


def read_ipverse(path, expected_sha256, targets):
    """Stream the pinned rolling ipverse archive; never infer live RIB absence."""
    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256) or digest(path) != expected_sha256:
        raise ValueError("ipverse SHA-256 mismatch")
    from v41_asn_observations import parse_announced_prefixes
    from verify_v41_ipverse_archive import MIN_AGGREGATED_RECORDS

    result = defaultdict(set)
    seen = set()
    with gzip.open(path, "rb") as compressed, tarfile.open(
        fileobj=compressed, mode="r|", bufsize=1024 * 1024
    ) as archive:
        for member in archive:
            if not member.isfile() or not member.name.endswith("/aggregated.json"):
                continue
            if member.size > 64 * 1024 * 1024:
                raise ValueError("oversized ipverse record")
            with archive.extractfile(member) as stream:
                row = json.load(stream)
            origin = asn(row["asn"])
            if origin in seen:
                raise ValueError("duplicate ipverse ASN")
            seen.add(origin)
            prefixes = row["prefixes"]
            if not isinstance(prefixes, dict):
                raise ValueError("invalid ipverse prefixes")
            parsed, invalid, _ = parse_announced_prefixes(prefixes)
            if invalid:
                raise ValueError("malformed prefix in complete-origin input")
            for _, net in parsed:
                if net in targets:
                    result[net].add(origin)
    if len(seen) < MIN_AGGREGATED_RECORDS:
        raise ValueError("incomplete ipverse archive")
    return dict(result)


def read_metadata(paths, fallback):
    result = dict(fallback)
    seen = set()
    for path in paths:
        for row in tsv(path):
            origin = asn(row["asn"])
            if origin in seen:
                raise ValueError("duplicate ASN metadata")
            seen.add(origin)
            if (not re.fullmatch(r"[A-Z]{2}|UNKNOWN", row["country"])
                    or row["kind"] not in {"NETWORK", "GLOBAL_CDN", "SHARED", "UNKNOWN"}
                    or not row["evidence"].strip()):
                raise ValueError("invalid ASN metadata")
            result[origin] = {k: row[k] for k in ("country", "group", "kind", "evidence")}
    return result


def classify_moas(origins, metadata, *, complete, shared_prefix=False):
    if not complete or len(origins) < 2:
        return UNKNOWN
    rows = [metadata.get(a, {}) for a in sorted(origins)]
    ru = any(r.get("country") == "RU" for r in rows)
    if ru and any(r.get("kind") == "GLOBAL_CDN" for r in rows):
        return MOAS[1]
    if shared_prefix or any(r.get("kind") == "SHARED" for r in rows):
        return MOAS[2]
    groups = {r.get("group") for r in rows}
    if all(r.get("country") == "RU" and r.get("kind") == "NETWORK" for r in rows):
        return MOAS[0]
    if (ru and len(groups) == 1 and None not in groups and "" not in groups
            and all(r.get("kind") == "NETWORK" for r in rows)):
        return MOAS[0]
    if (ru and all(r.get("kind") == "NETWORK" and r.get("country") not in {None, "UNKNOWN"}
                   for r in rows)
            and any(r["country"] != "RU" for r in rows)):
        return MOAS[3]
    return UNKNOWN


def read_exclusions(paths):
    result = {}
    for path in paths:
        for row in tsv(path):
            net = network(row["prefix"])
            if net in result:
                raise ValueError("duplicate regional exclusion")
            origin = asn(row["origin_asn"])
            result[net] = {"registry_origin": origin,
                           "assignment_country": row["assignment_country"],
                           "checked_on": row["checked_on"]}
    if not result:
        raise ValueError("empty exclusion inventory")
    return result


def read_window(path, as_of):
    doc = json.loads(path.read_text(encoding="utf-8"))
    start, end = utc(doc["start"]), utc(doc["end"])
    if not as_of - timedelta(days=90) <= start <= end <= as_of:
        raise ValueError("history window outside the last 90 days")
    if (doc["scope"] not in {"COMPLETE_RIB", "RISWHOIS_SNAPSHOT", "SELECTED_ONLY", "ROLLING_AGGREGATE"}
            or not re.fullmatch(r"[0-9a-f]{64}", doc["source_sha256"])
            or not doc["source"].strip()):
        raise ValueError("invalid history provenance")
    families = doc.get("complete_af", [])
    if not isinstance(families, list) or any(type(v) is not int or v not in (4, 6) for v in families):
        raise ValueError("invalid complete_af")
    routes = read_routes(doc["routes"])
    if doc["scope"] == "COMPLETE_RIB" and any(not any(n.version == v for n in routes) for v in families):
        raise ValueError("declared complete AF is empty")
    return {"start": start, "end": end, "scope": doc["scope"], "source": doc["source"],
            "source_sha256": doc["source_sha256"], "complete_af": set(families), "routes": routes}


def independent_windows(windows, version):
    """Distinct dated observations, at least 24h apart; RIS is positive-only."""
    candidates = sorted(
        (w for w in windows if w["scope"] in {"COMPLETE_RIB", "RISWHOIS_SNAPSHOT"}
         and version in w["complete_af"]),
        key=lambda w: (w["end"], w["start"], w["source_sha256"], w["source"]),
    )
    chosen, hashes = [], set()
    for w in candidates:
        if w["source_sha256"] in hashes or (chosen and (
            w["start"] <= chosen[-1]["end"]
            or w["end"] - chosen[-1]["end"] < timedelta(hours=24)
        )):
            continue
        chosen.append(w)
        hashes.add(w["source_sha256"])
    return chosen


def observation(net, window):
    routes = window["routes"]
    if net in routes:
        return "PRESENT", tuple(sorted(routes[net]))
    if window["scope"] != "COMPLETE_RIB" or net.version not in window["complete_af"]:
        return "UNKNOWN", ()
    if any(n.version == net.version and n.overlaps(net) for n in routes):
        return "NON_EXACT", ()
    return "ABSENT", ()


def classify_drift(net, windows, metadata):
    chosen = independent_windows(windows, net.version)
    if len(chosen) < 2:
        return INSUFFICIENT
    states = [observation(net, w) for w in chosen]
    if any(s == "UNKNOWN" for s, _ in states):
        return INSUFFICIENT
    if all(s == "ABSENT" for s, _ in states):
        span = chosen[-1]["end"] - chosen[0]["end"]
        return DRIFT[4] if len(chosen) >= 3 and span >= timedelta(days=30) else DRIFT[3]
    if any(s != "PRESENT" for s, _ in states):
        return DRIFT[3]
    origins = [o for _, o in states]
    changes = sum(a != b for a, b in zip(origins, origins[1:]))
    if not changes:
        # Non-independent observations cannot establish stability, but an
        # observed conflicting origin must not be discarded by window thinning.
        other = [observation(net, w) for w in windows
                 if w["scope"] in {"COMPLETE_RIB", "RISWHOIS_SNAPSHOT"}
                 and net.version in w["complete_af"] and w not in chosen]
        if any(state == "PRESENT" and values != origins[0] for state, values in other):
            return DRIFT[3]
        return DRIFT[0]
    if changes > 1:
        return DRIFT[3]
    # A one-off terminal change or two-point comparison is not confirmed drift.
    if len(origins) < 3 or origins[-1] != origins[-2]:
        return INSUFFICIENT
    rows = [metadata.get(a, {}) for a in sorted(set().union(*origins))]
    groups = {r.get("group") for r in rows}
    if any(r.get("kind") == "GLOBAL_CDN" for r in rows):
        return DRIFT[2]
    if len(groups) == 1 and None not in groups and "" not in groups:
        return DRIFT[1]
    if all(r.get("country") not in {None, "UNKNOWN"} for r in rows):
        if len({r["country"] for r in rows}) > 1 or (
            None not in groups and "" not in groups and len(groups) > 1
        ):
            return DRIFT[2]
    return INSUFFICIENT


def registry_consistency(net, windows, registry_origin):
    """Temporal positive-only comparison with stored origin, not a removal rule."""
    chosen = independent_windows(windows, net.version)
    states = [observation(net, w) for w in chosen]
    if len(states) < 2 or any(state != "PRESENT" for state, _ in states):
        return "UNKNOWN"
    if all(registry_origin in origins for _, origins in states):
        return "MATCH"
    if all(registry_origin not in origins for _, origins in states):
        return "CONFIRMED_MISMATCH"
    return "MIXED_OBSERVATIONS"


def interval(net):
    return int(net.network_address), int(net.broadcast_address)


def union(ranges):
    result = []
    for lo, hi in sorted(ranges):
        if result and lo <= result[-1][1] + 1:
            result[-1] = (result[-1][0], max(result[-1][1], hi))
        else:
            result.append((lo, hi))
    return result


def intersect(left, right):
    result = []
    i = j = 0
    while i < len(left) and j < len(right):
        lo, hi = left[i]
        start, end = right[j]
        if max(lo, start) <= min(hi, end):
            result.append((max(lo, start), min(hi, end)))
        if hi < end:
            i += 1
        else:
            j += 1
    return result


def size(ranges):
    return sum(hi - lo + 1 for lo, hi in ranges)


def closed_ranges(ranges):
    """Convert F-048 half-open intervals to Wave 12 inclusive intervals."""
    result = []
    for lo, hi in ranges:
        if hi <= lo:
            raise ValueError("invalid half-open interval")
        result.append((lo, hi - 1))
    return result


def load_coverage(direct, private, panel_path):
    from audit_v42_ground_truth import load_candidate, read_panel

    candidate = load_candidate(direct, private)
    masks = {name: {4: closed_ranges(candidate[category]["ipv4"]),
                    6: closed_ranges(candidate[category]["ipv6"])}
             for name, category in (("direct", "RU"), ("private", "PRIVATE"))}
    panel = [dict(row, ranges=closed_ranges(row["ranges"])) for row in read_panel(panel_path)]
    return masks, panel


def coverage(net, masks, panel):
    af = net.version
    ranges = [interval(net)]
    return {
        "addresses": str(net.num_addresses),
        **{name + "_addresses": str(size(intersect(ranges, data[af])))
           for name, data in sorted(masks.items())},
        "panel_ids": sorted(row["entry_id"] for row in panel
                            if row["net"].version == af and intersect(ranges, row["ranges"])),
    }


def summarize(rows, categories, status_field, masks):
    result = {}
    for version in (4, 6):
        family = [r for r in rows if network(r["prefix"]).version == version]
        ranges = union(interval(network(r["prefix"])) for r in family)
        result[str(version)] = {
            "prefixes": len(family), "unique_addresses": str(size(ranges)),
            "categories": {c: sum(r[status_field] == c for r in family) for c in categories},
            **{name + "_addresses": str(size(intersect(ranges, data[version])))
               for name, data in sorted(masks.items())},
            "panel_ids": sorted({i for row in family for i in row["panel_ids"]}),
        }
    return result


def build_report(selected, pins, current, complete, metadata, exclusions, windows,
                 snapshot, masks, panel, *, prefix_shared=None):
    shared = prefix_shared or set()
    moas, drift = [], []
    for net in sorted(selected, key=key):
        origins = current.get(net, set()) if complete else selected[net]
        # With full origin evidence also find prefixes with one selected and
        # another previously invisible origin. Never treat static pins as BGP.
        if len(origins) < 2:
            continue
        rov = snapshot.validate_moas(str(net), sorted(origins))
        moas.append({
            "prefix": str(net), "origins": sorted(origins), "origin_set_complete": complete,
            "selected_origins": sorted(selected[net]), "static_pins": sorted(pins.get(net, ())),
            "origin_metadata": {str(a): metadata.get(a) for a in sorted(origins)},
            "category": classify_moas(origins, metadata, complete=complete, shared_prefix=net in shared),
            "observed_subset_category": classify_moas(origins, metadata, complete=True,
                                                      shared_prefix=net in shared),
            "rpki": rov, **coverage(net, masks, panel),
        })
    for net, registry in sorted(exclusions.items(), key=lambda pair: key(pair[0])):
        status = classify_drift(net, windows, metadata)
        chosen = independent_windows(windows, net.version)
        consistency = registry_consistency(net, windows, registry["registry_origin"])
        observations, observed = [], set(current.get(net, ()))
        if not complete:
            observed.update(selected.get(net, ()))
        for w in sorted(windows, key=lambda w: (w["start"], w["end"], w["source_sha256"], w["source"])):
            state, origins = observation(net, w)
            observed.update(origins)
            observations.append({
                "start": w["start"].isoformat(), "end": w["end"].isoformat(),
                "source": w["source"], "source_sha256": w["source_sha256"],
                "scope": w["scope"], "independent": w in chosen,
                "state": state, "origins": list(origins),
            })
        drift.append({
            "prefix": str(net), **registry, "status": status, "independent_windows": len(chosen),
            "registry_origin_consistency": consistency,
            "independent_span_days": ((chosen[-1]["end"] - chosen[0]["end"]).total_seconds() / 86400
                                      if len(chosen) > 1 else 0),
            "observations": observations, "current_origins": sorted(current.get(net, ()) if complete
                                                                     else selected.get(net, ())),
            "rpki": snapshot.validate_moas(str(net), sorted(observed)),
            "recommendation": "KEEP_EXCLUSION",
            "manual_review": (status in {DRIFT[1], DRIFT[2], DRIFT[4]}
                              or consistency == "CONFIRMED_MISMATCH"),
            **CONTRACT, **coverage(net, masks, panel),
        })
    msummary = summarize(moas, MOAS, "category", masks)
    for version in (4, 6):
        family = [r for r in moas if network(r["prefix"]).version == version]
        msummary[str(version)]["rpki"] = {s: sum(r["rpki"]["status"] == s for r in family) for s in ROV}
        msummary[str(version)]["category_rpki"] = {
            c: {s: sum(r["category"] == c and r["rpki"]["status"] == s for r in family)
                for s in ROV} for c in MOAS
        }
        msummary[str(version)]["category_coverage"] = {
            c: summarize([r for r in family if r["category"] == c], (c,), "category", masks)[str(version)]
            for c in MOAS
        }
    return {
        "schema": "v42-wave12-advisory-v1", **CONTRACT,
        "origin_scope": "FULL_ORIGIN_ROLLING_OR_EXPLICIT" if complete else "SELECTED_ONLY_INCOMPLETE",
        "snapshot": snapshot.metadata(), "moas": moas, "drift": drift,
        "moas_summary": msummary, "drift_summary": summarize(drift, DRIFT, "status", masks),
        "history_windows": len(windows),
        "history_independent_windows": {str(v): len(independent_windows(windows, v)) for v in (4, 6)},
        "ru_private_overlap": {str(v): str(size(intersect(masks["direct"][v], masks["private"][v])))
                               for v in (4, 6)} if {"direct", "private"} <= masks.keys() else None,
        "ru_hard_overlap": {str(v): str(size(intersect(masks["direct"][v], masks["hard"][v])))
                            for v in (4, 6)} if {"direct", "hard"} <= masks.keys() else None,
    }


def render_json(report):
    return json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def render_markdown(report):
    lines = ["# Wave 12 MOAS and origin drift (advisory)", "",
             "proves_geolocation: false", "allows_auto_admission: false",
             "allows_auto_removal: false", "", "Origin scope: " + report["origin_scope"],
             "VRP: " + report["snapshot"]["status"] + " / " + report["snapshot"]["reason"],
             "", "| AF | MOAS category | Prefixes |", "|---|---|---:|"]
    for af, data in sorted(report["moas_summary"].items()):
        for category, count in data["categories"].items():
            lines.append(f"| IPv{af} | {category} | {count} |")
    lines += ["", "| AF | RPKI aggregate | Prefixes |", "|---|---|---:|"]
    for af, data in sorted(report["moas_summary"].items()):
        for status, count in data["rpki"].items():
            lines.append(f"| IPv{af} | {status} | {count} |")
    lines += ["", "| AF | Drift status | Records |", "|---|---|---:|"]
    for af, data in sorted(report["drift_summary"].items()):
        for status, count in data["categories"].items():
            lines.append(f"| IPv{af} | {status} | {count} |")
    lines += ["", "| Prefix | Category | RPKI | DIRECT addresses | Hard addresses |",
              "|---|---|---|---:|---:|"]
    for row in report["moas"]:
        lines.append(f"| {row['prefix']} | {row['category']} | {row['rpki']['status']} | "
                     f"{row.get('direct_addresses', 'UNKNOWN')} | {row.get('hard_addresses', 'UNKNOWN')} |")
    lines += ["", "| Exclusion | Drift | Independent windows | Registry origin | Decision |",
              "|---|---|---:|---|---|"]
    for row in report["drift"]:
        lines.append(f"| {row['prefix']} | {row['status']} | {row['independent_windows']} | "
                     f"{row['registry_origin_consistency']} | KEEP_EXCLUSION |")
    lines += ["", "No automatic admission, exclusion or removal. ROV is origin authorization only.",
              "UNKNOWN is not NOT_FOUND. Missing exact route in selected/rolling data is not absence.",
              "Full provenance and interval counts are in the JSON sidecar."]
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--as-of", required=True)
    parser.add_argument("--selected", required=True, type=Path)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--bgp", type=Path, help="JSON exact routes; explicit full-origin declaration")
    group.add_argument("--ipverse-archive", type=Path)
    parser.add_argument("--ipverse-sha256")
    parser.add_argument("--asn-metadata", type=Path, action="append", default=[])
    parser.add_argument("--shared-prefixes", type=Path, help="TSV prefix, evidence; reviewed exact shared/anycast")
    parser.add_argument("--exclusions", type=Path, action="append", required=True)
    parser.add_argument("--history", type=Path, action="append", default=[])
    parser.add_argument("--vrp", type=Path)
    parser.add_argument("--vrp-min-ipv4", type=int, default=1)
    parser.add_argument("--vrp-min-ipv6", type=int, default=1)
    parser.add_argument("--vrp-ttl-seconds", type=int, default=86400)
    parser.add_argument("--direct", type=Path, required=True, help="Published DAT or exact CIDR list")
    parser.add_argument("--private", type=Path, help="Required with non-DAT DIRECT")
    parser.add_argument("--hard", type=Path, action="append", required=True,
                        help="Complete mandatory hard-exclusion CIDR lists, not raw review candidates")
    parser.add_argument("--effective-blocks", type=Path)
    parser.add_argument("--panel", type=Path, required=True)
    parser.add_argument("--json-out", type=Path, required=True)
    parser.add_argument("--md-out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        from audit_v42_ground_truth import read_list

        as_of = utc(args.as_of)
        selected, pins, fallback = read_selected(args.selected)
        exclusions = read_exclusions(args.exclusions)
        metadata = read_metadata(args.asn_metadata, fallback)
        complete = False
        current = selected
        if args.ipverse_archive:
            if not args.ipverse_sha256:
                raise ValueError("archive requires pinned SHA-256")
            current = read_ipverse(args.ipverse_archive, args.ipverse_sha256, set(selected) | set(exclusions))
            complete = True
        elif args.bgp:
            doc = json.loads(args.bgp.read_text(encoding="utf-8"))
            if doc["scope"] != "FULL_ORIGIN" or not doc["source"].strip() or utc(doc["as_of"]) > as_of:
                raise ValueError("explicit full-origin provenance required")
            current = read_routes(doc["routes"])
            complete = True
        elif args.ipverse_sha256:
            raise ValueError("unexpected archive SHA-256")
        if complete and any(not origins <= current.get(net, set()) for net, origins in selected.items()):
            raise ValueError("full-origin input does not contain selected observations")
        shared = set()
        if args.shared_prefixes:
            for row in tsv(args.shared_prefixes):
                if not row["evidence"].strip():
                    raise ValueError("shared prefix requires evidence")
                shared.add(network(row["prefix"]))
        masks, panel = load_coverage(args.direct, args.private, args.panel)
        hard = [n for path in args.hard for n in read_list(path)]
        if not hard:
            raise ValueError("empty mandatory hard input")
        masks["hard"] = {v: union(interval(n) for n in hard if n.version == v) for v in (4, 6)}
        if args.effective_blocks:
            effective = read_list(args.effective_blocks)
            masks["effective_blocks"] = {v: union(interval(n) for n in effective if n.version == v) for v in (4, 6)}
        windows = [read_window(path, as_of) for path in args.history]
        snapshot = load_snapshot(args.vrp, as_of=as_of, ttl_seconds=args.vrp_ttl_seconds,
                                 min_ipv4=args.vrp_min_ipv4, min_ipv6=args.vrp_min_ipv6)
        report = build_report(selected, pins, current, complete, metadata, exclusions, windows,
                              snapshot, masks, panel, prefix_shared=shared)
        inputs = [args.selected, args.direct, args.panel, *args.exclusions, *args.history,
                  *args.asn_metadata, *args.hard, args.private, args.bgp, args.ipverse_archive,
                  args.shared_prefixes, args.effective_blocks]
        report["input_sha256"] = sorted(digest(p) for p in inputs if p is not None)
        outputs = [args.json_out, args.md_out]
        if outputs[0].resolve() == outputs[1].resolve() or any(p.exists() or p.is_symlink() for p in outputs):
            raise ValueError("outputs must be distinct new files; never overwrite inputs")
        rendered = [render_json(report), render_markdown(report)]
        for path, content in zip(outputs, rendered):
            with path.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(content)
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
