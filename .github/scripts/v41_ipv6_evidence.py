"""Read-only interval evidence for the final v41 RU set."""
import csv
import json
import os
import sys
from bisect import bisect_left
from collections import Counter, defaultdict
from ipaddress import ip_network
from pathlib import Path

from build_v41_overlay import intervals, parse_geoip_dat
from v41_corporate_byoip import read_registry
from v41_corporate_priority import local_cloud_prefixes
from v41_riswhois import MIN_PEERS, ipv6_coverage, parse_dump

MIN_RIS_PREFIXLEN = 12
DEPENDENT = ("2a02:6160::/32", "2a04:d2c0::/29", "2a04:e080::/29", "2a0b:d700::/29")
MASKS = ("29-32", "33-47", "48", "49-63", "64", "other")


def coverage(index, net):
    lo, hi = int(net.network_address), int(net.broadcast_address)
    pos = bisect_left(index, (lo,))
    if pos and index[pos - 1][1] >= lo:
        pos -= 1
    if pos == len(index) or index[pos][0] > hi:
        return "none"
    start, end = index[pos]
    return "full" if start <= lo and hi <= end else "partial"


def ris_indexes(path):
    try:
        if builder := os.environ.get("V42_GEOIP_BUILDER"):
            groups, ignored = ipv6_coverage(builder, path, MIN_RIS_PREFIXLEN)
            return tuple(intervals(group, 6) for group in groups), ignored
        routes, _ = parse_dump(path, 6)
    except (OSError, ValueError, EOFError):
        print("RIS UNKNOWN")
        return None, None
    # Count distinct prefixes once, even for multi-origin announcements.
    ignored = [net for net in routes if net.prefixlen < MIN_RIS_PREFIXLEN]
    for net in ignored:
        del routes[net]
    indexes = tuple(intervals((net for net, origins in routes.items()
                            if any(test(n) for n in origins.values())), 6)
                 for test in (lambda n: n >= MIN_PEERS, lambda n: 0 < n < MIN_PEERS))
    return indexes, len(ignored)


def classify(net, ipverse, ris):
    ip = coverage(ipverse, net)
    if ris is None:
        return "UNKNOWN", ip, "unknown", "unknown"
    strong, weak = (coverage(index, net) for index in ris)
    if strong != "none":
        status = "RIS_GE_5"
    elif weak != "none":
        status = "LOW_VISIBILITY"
    elif ip != "none":
        status = "IPVERSE_ONLY"
    else:
        status = "UNOBSERVED_BOTH"
    return status, ip, strong, weak


def layers(root):
    data = defaultdict(set)
    data["LOCAL_CLOUD"] = local_cloud_prefixes(root / "geoip_RU_v41_rir_ru_and_company_origin_prefixes.txt")
    data["BYOIP"] = set(read_registry(root / ".github/data/v41-reviewed-corporate-byoip.tsv"))
    names = {"core-company-asn-origins": "CORE_CORPORATE", "static-override": "overrides"}
    services = {"kyoresuas-standard", "operator-whitelist", "w1zardz-service-direct",
                "hydra-whitelist", "reviewed-operator-prefixes", "reviewed-reachable-cdn",
                "temporary-release-retention", "verified-service-overlay"}
    with (root / "geoip_RU_v41_prefix_provenance.tsv").open() as f:
        for row in csv.DictReader(f, delimiter="\t"):
            source = row["source_id"]
            if row["category"] == "excluded-game-ip" or ":" not in row["prefix"]:
                continue
            if source in names or source in services:
                data[names.get(source, source)].add(ip_network(row["prefix"]))
    return {key: intervals(nets, 6) for key, nets in data.items()}


def bucket(n):
    for label, (a, b) in zip(MASKS, ((29, 32), (33, 47), (48, 48), (49, 63), (64, 64))):
        if a <= n <= b:
            return label
    return "other"


def main(root, dump, out):
    out.mkdir(parents=True, exist_ok=True)
    ru = sorted(n for n in parse_geoip_dat(root / "geoip_RU.dat")["RU"] if n.version == 6)
    with (root / "geoip_RU_global_bgp_prefixes.txt").open() as f:
        ip = intervals((ip_network(s.split()[0]) for s in f if not s.startswith("#") and ":" in s), 6)
    ris, ignored = ris_indexes(dump)
    masks = layers(root)

    def row(net):
        state, obs, strong, weak = classify(net, ip, ris)
        reasons = sorted(k for k, idx in masks.items() if coverage(idx, net) != "none")
        return dict(prefix=str(net), status=state, ipverse=obs, ris_ge5=strong,
                    ris_1_4=weak, basis=",".join(reasons) or "GeoIP-only")

    total, absent = Counter(), Counter()
    groups = {k: Counter({"protected": 0, "GeoIP-only": 0}) for k in MASKS}
    with (out / "v41-ipv6-bgp-evidence.tsv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(row(ru[0])), delimiter="\t")
        writer.writeheader()
        for net in ru:
            item = row(net)
            writer.writerow(item)
            state = item["status"]
            total[state] += 1
            if item["ipverse"] == "none":
                absent[state] += 1
            if state == "UNOBSERVED_BOTH":
                key = "protected" if item["basis"] != "GeoIP-only" else "GeoIP-only"
                groups[bucket(net.prefixlen)][key] += 1
    count = sum(g["GeoIP-only"] for g in groups.values())
    result = dict(ignored_overbroad_routes=ignored,
                  role="diagnostic-only", total=len(ru), statuses=total, no_ipverse=sum(absent.values()),
                  no_ipverse_status=absent, unobserved=groups, potential_geo_only_cidrs=count,
                  estimated_dat_bytes=22 * count, dependent=[row(ip_network(s)) for s in DEPENDENT])
    print("IPv6 evidence", json.dumps(result))
    (out / "v41-ipv6-bgp-evidence-summary.json").write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main(*map(Path, sys.argv[1:]))
