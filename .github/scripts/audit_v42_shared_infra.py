"""Compare old and new offline builds on identical retained inputs."""
import argparse
import csv
import ipaddress
import json
from pathlib import Path

import build_v41_overlay as b
from audit_v41_direct_provenance import split_evidence
from build_rir_rukzby_prefixes import ALLOWED_STATUS, parse_resource
from v42_shared_infra import read_inputs

RIR_FILES = {
    "afrinic": "delegated-afrinic-latest", "apnic": "delegated-apnic-latest",
    "arin": "delegated-arin-extended-latest", "lacnic": "delegated-lacnic-latest",
    "ripencc": "delegated-ripencc-latest",
}


def report(old, new, output):
    evidence = read_inputs(new)
    before, after = (b.parse_geoip_dat(root / "geoip_RU.dat") for root in (old, new))
    if any(b.intervals(before["PRIVATE"], v) != b.intervals(after["PRIVATE"], v) for v in (4, 6)):
        raise ValueError("PRIVATE changed in same-input A/B")
    removed = b.subtract_networks(before["RU"], after["RU"])
    added = b.subtract_networks(after["RU"], before["RU"])
    if added:
        raise ValueError("classification-only change unexpectedly added DIRECT")
    shared = evidence["ordinary_shared"]
    scope = {v: b.intervals(removed, v) for v in (4, 6)}
    by_family = {v: {f"AS{asn}": b.intervals(nets, v) for asn, nets in shared.items()} for v in (4, 6)}
    if b.subtract_networks(removed, b.union_networks(*shared.values())):
        raise ValueError("A/B loss outside ordinary SHARED_INFRA")
    for registry, name in RIR_FILES.items():
        with (new / name).open(encoding="utf-8-sig") as stream:
            for line in stream:
                fields = line.rstrip().split("|")
                if len(fields) < 7:
                    continue
                rir, country, kind, start, value, _, status = fields[:7]
                if rir != registry or status not in ALLOWED_STATUS or kind not in ("ipv4", "ipv6") or not country or country == "*":
                    continue
                v = 4 if kind == "ipv4" else 6
                if not scope[v]:
                    continue
                try:
                    records = parse_resource(country, kind, start, value)
                except (ValueError, OverflowError):
                    continue
                for value in records:
                    net = ipaddress.ip_network(value)
                    overlap = b.intersect_one_range(int(net.network_address), int(net.broadcast_address), scope[v])
                    if overlap:
                        by_family[v].setdefault(f"RIR:{rir}:{country}:{status}", []).extend(overlap)
    output.mkdir(parents=True, exist_ok=True)
    rows = []
    for v in (4, 6):
        for lo, hi, labels in split_evidence(scope[v], by_family[v]):
            asns = [label for label in labels if label.startswith("AS")]
            countries = [label.removeprefix("RIR:") for label in labels if label.startswith("RIR:")]
            for net in b.networks_from_intervals([(lo, hi)], v):
                for asn in asns:
                    group = evidence["policy"][int(asn[2:])]["group"]
                    rows.append((asn, group, str(net), ",".join(countries) or "UNATTRIBUTED", str(net.num_addresses)))
    with (output / "removed.tsv").open("w", newline="") as stream:
        writer = csv.writer(stream, delimiter="\t", lineterminator="\n")
        writer.writerow(["ASN", "COMPANY", "CIDR", "RIR_COUNTRY_STATUS", "ADDRESSES"])
        writer.writerows(rows)
    fixtures = []
    with (Path(__file__).resolve().parent.parent / "data/v41-routing-fixtures.tsv").open() as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            net = ipaddress.ip_network(row["address"])
            if row["expected"] == "DIRECT" and b.intersect(b.intervals({net}, net.version), scope[net.version]):
                fixtures.append(row["address"])
    critical = sorted({(asn, group) for asn, group, *_ in rows
                       if any(word in group.casefold() for word in ("stormwall", "ddos", "qrator", "servicepipe", "bank", "nspk"))})
    result = {"scope": "same-input offline old-main vs candidate", "old_sha256": b.sha256((old / "geoip_RU.dat").read_bytes()),
              "new_sha256": b.sha256((new / "geoip_RU.dat").read_bytes()),
              "removed": {str(v): {"addresses": str(b.interval_size(scope[v])), "cidrs": sum(n.version == v for n in removed)}
                          for v in (4, 6)}, "added": 0, "private_changed": False,
              "golden_direct_removed": fixtures, "critical_provider_review": critical,
              "note": "RIR means registration, not geolocation. Provider overlap is not proof of customer service impact."}
    (output / "summary.json").write_text(json.dumps(result, indent=2) + "\n")
    print("SHARED_INFRA_SAME_INPUT_AB:", json.dumps(result, sort_keys=True))
    if len(rows) <= 200:
        print((output / "removed.tsv").read_text())
    if fixtures:
        raise ValueError("DIRECT Golden Routing Fixture lost in same-input A/B")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("old", type=Path)
    parser.add_argument("new", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    report(args.old, args.new, args.output)
