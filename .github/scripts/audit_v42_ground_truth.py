#!/usr/bin/env python3
"""Offline IP-only policy sentinel evaluation; never imports or updates policy registries."""

import argparse
from bisect import bisect_left
import csv
from datetime import datetime
from hashlib import sha256
import ipaddress
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

PANEL = Path(__file__).resolve().parents[1] / "eval/v42-ground-truth-panel.tsv"
HEADER = (
    "entry_id", "target_cidr", "af", "stratum", "expected_route", "scope",
    "entity_name", "provenance_source", "verified_at", "rationale",
)
STRATA = {
    "RU_CORE_SERVICES": "DIRECT",
    "RU_REGIONAL_AND_LOCAL_CLOUD": "DIRECT",
    "FOREIGN_AND_GLOBAL_SERVICES": "PROXY",
    "GLOBAL_CDN_HARD_EXCLUDED": "PROXY",
    "PRIVATE_AND_SPECIAL": "PRIVATE",
    "DISPUTED_OBSERVE_ONLY": "OBSERVE",
}
FAMILIES = {"ipv4": 4, "ipv6": 6}


def network(value):
    if not isinstance(value, str) or "/" not in value or "%" in value:
        raise ValueError("expected an explicit CIDR")
    return ipaddress.ip_network(value, strict=True)


def interval(net):
    return int(net.network_address), int(net.broadcast_address) + 1


def union(ranges):
    result = []
    for lo, hi in sorted(ranges):
        if result and lo <= result[-1][1]:
            result[-1] = (result[-1][0], max(hi, result[-1][1]))
        else:
            result.append((lo, hi))
    return result


def intersect(left, right):
    result = []
    # The second list is sorted and disjoint; search near each left interval.
    for lo, hi in left:
        i = max(0, bisect_left(right, (lo,)) - 1)
        while i < len(right) and right[i][0] < hi:
            a, b = right[i]
            if max(a, lo) < min(b, hi):
                result.append((max(a, lo), min(b, hi)))
            i += 1
    return result


def difference(left, right):
    result = []
    for lo, hi in left:
        cursor = lo
        for a, b in intersect([(lo, hi)], right):
            if cursor < a:
                result.append((cursor, a))
            cursor = b
        if cursor < hi:
            result.append((cursor, hi))
    return result


def size(ranges):
    return sum(hi - lo for lo, hi in ranges)


def read_panel(path):
    entries = []
    ids = set()
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream, delimiter="\t", strict=True)
        if tuple(reader.fieldnames or ()) not in (HEADER, HEADER + ("priority",)):
            raise ValueError("invalid panel header")
        for row in reader:
            if None in row or any(not v or v != v.strip() for v in row.values()):
                raise ValueError(f"missing or malformed field at line {reader.line_num}")
            eid = row["entry_id"]
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", eid) or eid in ids:
                raise ValueError(f"duplicate or invalid entry_id: {eid}")
            ids.add(eid)
            net = network(row["target_cidr"])
            if FAMILIES.get(row["af"]) != net.version:
                raise ValueError(f"AF mismatch: {eid}")
            if STRATA.get(row["stratum"]) != row["expected_route"]:
                raise ValueError(f"invalid stratum/route: {eid}")
            if row["scope"] != ("HOST" if net.prefixlen == net.max_prefixlen else "PREFIX"):
                raise ValueError(f"invalid scope: {eid}")
            stamp = row["verified_at"]
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|\+00:00)", stamp):
                raise ValueError(f"invalid UTC verified_at: {eid}")
            datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            p = row.get("priority", "0")
            if not re.fullmatch(r"0|[1-9]\d{0,5}", p):
                raise ValueError(f"invalid priority: {eid}")
            entries.append(dict(row, net=net, priority=int(p)))
    if not entries:
        raise ValueError("empty panel")
    for i, a in enumerate(entries):
        for b in entries[i+1:]:
            x, y = a["net"], b["net"]
            if x.version != y.version or not x.overlaps(y):
                continue
            parent, child = (a, b) if y.subnet_of(x) else (b, a)
            if x == y or child["priority"] <= parent["priority"]:
                raise ValueError(f"overlap without explicit higher child priority: {a['entry_id']}, {b['entry_id']}")
    for a in entries:
        net = a["net"]
        cuts = union(interval(b["net"]) for b in entries
                     if b["net"].version == net.version and b["net"] != net
                     and b["net"].subnet_of(net))
        a["ranges"] = difference([interval(net)], cuts)
        if not a["ranges"]:
            raise ValueError(f"empty effective scope: {a['entry_id']}")
    return sorted(entries, key=lambda row: row["entry_id"])


def read_list(path):
    if path.suffix.lower() == ".srs":
        tool = shutil.which("sing-box")
        if not tool:
            raise ValueError("sing-box unavailable; supply a decompiled version-1 JSON export")
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "rules.json"
            subprocess.run([tool, "rule-set", "decompile", "--output", str(output), str(path.resolve())],
                           check=True, capture_output=True, timeout=120)
            return read_list(output)
    if path.suffix.lower() == ".json":
        doc = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(doc, dict) or set(doc) != {"version", "rules"} or type(doc["version"]) is not int or doc["version"] != 1:
            raise ValueError("expected version-1 pure IP rule-set JSON")
        rules = doc["rules"]
        if (not isinstance(rules, list) or len(rules) != 1
                or not isinstance(rules[0], dict) or set(rules[0]) != {"ip_cidr"}
                or not isinstance(rules[0]["ip_cidr"], list)):
            raise ValueError("expected single ip_cidr rule")
        return [network(x) for x in rules[0]["ip_cidr"]]
    if path.suffix.lower() not in (".txt", ".cidr", ".list"):
        raise ValueError("unsupported input; use DAT, SRS, decompiled JSON or CIDR text")
    return [network(line.strip()) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")]


def load_candidate(path, private=None):
    if path.suffix.lower() == ".dat":
        if private is not None:
            raise ValueError("DAT contains PRIVATE; do not supply a second source")
        # Read-only parser already used by the repository's DAT/SRS parity validator.
        from build_v41_overlay import parse_geoip_dat
        categories = parse_geoip_dat(path)
        if set(categories) != {"RU", "PRIVATE"}:
            raise ValueError("expected exactly RU and PRIVATE DAT categories")
    else:
        if private is None:
            raise ValueError("explicit companion PRIVATE list or rule-set required")
        categories = {"RU": read_list(path), "PRIVATE": read_list(private)}
    return {category: {af: union(interval(n) for n in nets if n.version == version)
                       for af, version in FAMILIES.items()}
            for category, nets in categories.items()}


def measure(panel, candidate):
    rows = []
    for entry in panel:
        af, expected = entry["af"], entry["expected_route"]
        ranges = entry["ranges"]
        ru = intersect(ranges, candidate["RU"][af])
        private = intersect(ranges, candidate["PRIVATE"][af])
        total, d, p = size(ranges), size(ru), size(private)
        row = {k: entry[k] for k in ("entry_id", "target_cidr", "af", "stratum", "expected_route")}
        # Decimal strings keep exact IPv6 counts portable to JSON consumers.
        row.update(total_addresses=str(total), direct_addresses=str(d), private_addresses=str(p),
                   direct_state="NONE" if not d else "FULL" if d == total else "PARTIAL",
                   result={"DIRECT": "TP" if d == total else "FN",
                           "PROXY": "FP" if d else "TN",
                           "PRIVATE": "PRIVATE_LEAK" if d else "PRIVATE_OK" if p == total else "PRIVATE_MISSING",
                           "OBSERVE": "OBSERVE"}[expected])
        rows.append(row)
    return rows


def metrics(rows):
    counts = {key: sum(r["result"] == key for r in rows) for key in ("TP", "FP", "FN", "TN")}
    tp, fp, fn, tn = (counts[key] for key in ("TP", "FP", "FN", "TN"))

    def rate(num, den):
        return {"numerator": num, "denominator": den, "value": num / den if den else None}

    return dict(counts, entries=len(rows), labeled=tp+fp+fn+tn, false_proxy=fn, false_direct=fp,
                precision=rate(tp, tp+fp), recall=rate(tp, tp+fn), f1=rate(2*tp, 2*tp+fp+fn),
                false_direct_rate=rate(fp, fp+tn), false_proxy_rate=rate(fn, fn+tp),
                false_direct_among_direct=rate(fp, tp+fp),
                private_leak=sum(r["result"] == "PRIVATE_LEAK" for r in rows),
                private_missing=sum(r["expected_route"] == "PRIVATE"
                                    and r["private_addresses"] != r["total_addresses"] for r in rows),
                observe={state: sum(r["result"] == "OBSERVE" and r["direct_state"] == state
                                    for r in rows) for state in ("NONE", "PARTIAL", "FULL")})


def evaluate(panel, candidate):
    rows = measure(panel, candidate)
    return {
        "overall": metrics(rows),
        "by_af": {af: metrics([r for r in rows if r["af"] == af]) for af in FAMILIES},
        "by_stratum": {s: metrics([r for r in rows if r["stratum"] == s]) for s in STRATA},
        "by_stratum_af": {s: {af: metrics([r for r in rows if r["stratum"] == s and r["af"] == af])
                             for af in FAMILIES} for s in STRATA},
        "ru_private_overlap": {af: str(size(intersect(candidate["RU"][af], candidate["PRIVATE"][af])))
                               for af in FAMILIES},
        "entries": rows,
    }


def compare(panel, baseline, candidate):
    changes = {key: [] for key in ("new_false_proxy", "new_false_direct", "new_private_leak",
                                    "fixed_false_proxy", "fixed_false_direct",
                                    "new_private_missing", "fixed_private_missing")}
    for row in panel:
        af, expected, ranges = row["af"], row["expected_route"], row["ranges"]
        old = intersect(ranges, baseline["RU"][af])
        new = intersect(ranges, candidate["RU"][af])
        added, removed = difference(new, old), difference(old, new)

        def record(kind, changed, entry_id=row["entry_id"], stratum=row["stratum"], family=af):
            if changed:
                changes[kind].append({"entry_id": entry_id, "stratum": stratum,
                                      "af": family, "changed_addresses": str(size(changed))})

        if expected == "DIRECT":
            record("new_false_proxy", removed)
            record("fixed_false_proxy", added)
        elif expected == "PROXY":
            record("new_false_direct", added)
            record("fixed_false_direct", removed)
        elif expected == "PRIVATE":
            record("new_private_leak", added)
            before = intersect(ranges, baseline["PRIVATE"][af])
            after = intersect(ranges, candidate["PRIVATE"][af])
            record("new_private_missing", difference(before, after))
            record("fixed_private_missing", difference(after, before))
    return changes


def render_markdown(report):
    lines = ["# v42 ground truth — IP-only policy sentinels", "",
             f"Panel SHA-256: {report['panel_sha256']}", "",
             "Unweighted descriptive sample, not national or end-to-end client accuracy.",
             "Rates with zero denominator are N/A; OBSERVE and PRIVATE are excluded from confusion.", ""]
    for name in ("baseline", "candidate"):
        if name not in report:
            continue
        data = report[name]
        lines += [f"## {name}", "",
                  "| Group | N | TP | FP | FN | TN | Precision | Recall | F1 | FPR | FNR | PRIVATE leak/missing | OBSERVE none/partial/full |",
                  "|---|---:|---:|---:|---:|---:|---|---|---|---|---|---|---|"]

        def display(metric):
            n, d = metric["numerator"], metric["denominator"]
            return f"{n}/{d} ({metric['value']:.2%})" if d else "N/A (0/0)"

        groups = [("overall", data["overall"]), *data["by_af"].items(), *data["by_stratum"].items()]
        groups += [(f"{s}/{af}", m) for s, families in data["by_stratum_af"].items()
                   for af, m in families.items()]
        for group, m in groups:
            obs = m["observe"]
            values = [group, m["entries"], m["TP"], m["FP"], m["FN"], m["TN"],
                      *(display(m[k]) for k in ("precision", "recall", "f1", "false_direct_rate", "false_proxy_rate")),
                      f"{m['private_leak']}/{m['private_missing']}",
                      f"{obs['NONE']}/{obs['PARTIAL']}/{obs['FULL']}"]
            lines.append("| " + " | ".join(map(str, values)) + " |")
        lines += ["", "RU ∩ PRIVATE (addresses): " + json.dumps(data["ru_private_overlap"], sort_keys=True), "",
                  "| Entry | AF | Result | DIRECT / total | PRIVATE |", "|---|---|---|---|---|"]
        for row in data["entries"]:
            lines.append(f"| {row['entry_id']} | {row['af']} | {row['result']} | "
                         f"{row['direct_addresses']}/{row['total_addresses']} | {row['private_addresses']} |")
        lines.append("")
    if "comparison" in report:
        lines += ["## Paired changes", ""]
        for kind, rows in report["comparison"].items():
            lines.append(f"- {kind}: {len(rows)}")
            for row in rows:
                lines.append(f"  - {row['entry_id']} ({row['stratum']}, {row['af']}): {row['changed_addresses']} addresses")
    if "gate" in report:
        lines += ["", f"Gate: {report['gate']}"]
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--panel", type=Path, default=PANEL)
    parser.add_argument("--validate-panel", action="store_true")
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--candidate-private", type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--baseline-private", type=Path)
    parser.add_argument("--fail-on-regression", action="store_true")
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--md-out", type=Path)
    args = parser.parse_args(argv)
    try:
        if not args.candidate and (not args.validate_panel or args.baseline or args.fail_on_regression
                                   or args.candidate_private or args.baseline_private):
            raise ValueError("supply --candidate or standalone --validate-panel")
        if (args.fail_on_regression or args.baseline_private) and not args.baseline:
            raise ValueError("comparison options require --baseline")
        panel = read_panel(args.panel)
        report = {"schema_version": 1, "panel_sha256": sha256(args.panel.read_bytes()).hexdigest(),
                  "panel_entries": len(panel), "method": "ip_only_policy_sentinels"}
        failed = False
        if args.candidate:
            candidate = load_candidate(args.candidate, args.candidate_private)
            report["candidate"] = evaluate(panel, candidate)
            report["candidate"]["input_sha256"] = {"RU_or_DAT": sha256(args.candidate.read_bytes()).hexdigest(),
                                                     "PRIVATE": sha256(args.candidate_private.read_bytes()).hexdigest()
                                                     if args.candidate_private else None}
            if args.baseline:
                baseline = load_candidate(args.baseline, args.baseline_private)
                report["baseline"] = evaluate(panel, baseline)
                report["baseline"]["input_sha256"] = {"RU_or_DAT": sha256(args.baseline.read_bytes()).hexdigest(),
                                                        "PRIVATE": sha256(args.baseline_private.read_bytes()).hexdigest()
                                                        if args.baseline_private else None}
                changes = compare(panel, baseline, candidate)
                report["comparison"] = changes
                overall = report["candidate"]["overall"]
                failed = (any(changes[k] for k in ("new_false_proxy", "new_false_direct",
                                                    "new_private_leak", "new_private_missing"))
                          or overall["private_leak"] > 0
                          or any(int(v) for v in report["candidate"]["ru_private_overlap"].values()))
                report["gate"] = "NO_GO" if failed else "GO"
        output = json.dumps(report, sort_keys=True, indent=2, allow_nan=False) + "\n"
        # Exclusive creation prevents overwriting inputs or existing artifacts.
        if args.json_out:
            with args.json_out.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(output)
        if args.md_out:
            with args.md_out.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(render_markdown(report))
        if not args.json_out and not args.md_out:
            print(output, end="")
        return 1 if args.fail_on_regression and failed else 0
    except (ValueError, OSError, csv.Error, subprocess.SubprocessError) as exc:
        print(f"ground truth: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
