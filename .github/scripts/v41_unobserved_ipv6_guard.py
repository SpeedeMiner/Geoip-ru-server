"""Conservative IPv6-only admission mask from frozen independent evidence.

No network requests. Unknown input health never establishes absence.
"""
import csv
import hashlib
import ipaddress
import json
import tarfile
from collections import Counter, defaultdict
from pathlib import Path

import build_v41_overlay as b
from build_rir_rukzby_prefixes import snapshot_header
from v41_asn_observations import parse_announced_prefixes
from v41_ipv6_evidence import classify, coverage, ris_indexes
from v41_riswhois import digest, verify_bundle
from verify_v41_ipverse_archive import MIN_AGGREGATED_RECORDS, verify_archive

KEY = "unobserved_non_regional_ipv6_guard"
REGIONAL = {"RU", "BY", "KZ"}
RIRS = {
    "afrinic": "delegated-afrinic-latest",
    "apnic": "delegated-apnic-latest",
    "arin": "delegated-arin-extended-latest",
    "lacnic": "delegated-lacnic-latest",
    "ripencc": "delegated-ripencc-latest",
}
DATA = Path(__file__).resolve().parent.parent / "data"
INPUT_ERRORS = (OSError, ValueError, EOFError, KeyError, TypeError, AttributeError,
                tarfile.TarError, UnicodeError, OverflowError)


def bound_file(root, name, provenance):
    rows = [r for r in provenance if r["LOCAL_FILE"] == name]
    path = root / name
    if (len(rows) != 1 or rows[0]["STATUS"] != "downloaded"
            or path.stat().st_size <= 0
            or int(rows[0]["BYTES"]) != path.stat().st_size
            or rows[0]["SHA256"] != digest(path)):
        raise ValueError("unbound input: " + name)
    return path


def load_rir(root, provenance):
    regional, groups = set(), defaultdict(set)
    for registry, name in RIRS.items():
        path = bound_file(root, name, provenance)
        lines = path.read_text(encoding="utf-8").splitlines()
        header = snapshot_header(lines, registry)
        totals, summaries = Counter(), {}
        count = 0
        for raw in lines:
            line = raw.lstrip("\ufeff").strip()
            if not line or line.startswith("#"):
                continue
            fields = [x.strip() for x in line.split("|")]
            if fields == header:
                continue
            if fields[0] != registry:
                raise ValueError("unexpected registry row: " + registry)
            if len(fields) == 6 and fields[5].lower() == "summary":
                if fields[2] in summaries:
                    raise ValueError("duplicate delegated summary")
                summaries[fields[2]] = int(fields[4])
                continue
            if len(fields) < 7:
                raise ValueError("malformed delegated row: " + registry)
            _, country, kind, start, value, _, status = fields[:7]
            if kind not in {"asn", "ipv4", "ipv6"}:
                raise ValueError("unknown delegated record type")
            totals[kind] += 1
            if kind != "ipv6":
                continue
            net = ipaddress.ip_network(f"{start}/{value}", strict=True)
            if net.version != 6 or net.prefixlen == 0:
                raise ValueError("invalid delegated IPv6")
            country, status = country.upper(), status.lower()
            if status not in {"allocated", "assigned", "legacy", "reserved", "available"}:
                raise ValueError("unknown delegated status")
            count += 1
            if country in REGIONAL:
                regional.add(net)
            else:
                label = ("available" if status == "available" else
                         country if len(country) == 2 and country.isalpha() else
                         "no-country-" + status)
                groups[label].add(net)
        if (not count or sum(totals.values()) != int(header[3])
                or set(summaries) != {"asn", "ipv4", "ipv6"}
                or any(totals[k] != v for k, v in summaries.items())):
            raise ValueError("incomplete delegated inventory: " + registry)
    return b.intervals(regional, 6), {k: b.intervals(v, 6) for k, v in groups.items()}


def load_ipverse(root, provenance):
    path = bound_file(root, "as-ip-blocks.tar.gz", provenance)
    verify_archive(root / "geoip_RU_input_provenance.tsv", path)
    nets, seen = set(), set()
    with tarfile.open(path, "r:gz") as archive:
        for member in archive:
            if not member.name.endswith("/aggregated.json"):
                continue
            if not member.isfile() or not 0 < member.size <= 16 * 1024 * 1024:
                raise ValueError("invalid ipverse member")
            with archive.extractfile(member) as stream:
                obj = json.load(stream)
            asn = obj["asn"]
            if type(asn) is not int or asn in seen:
                raise ValueError("invalid or duplicate ipverse ASN")
            seen.add(asn)
            prefixes = obj["prefixes"]
            if any(not isinstance(prefixes.get(k), list) for k in ("ipv4", "ipv6")):
                raise ValueError("invalid ipverse families")
            if any(not isinstance(text, str) for text in prefixes["ipv4"]):
                raise ValueError("invalid ipverse prefixes")
            if prefixes["ipv6"]:
                parsed, invalid, _ = parse_announced_prefixes({"ipv4": [], "ipv6": prefixes["ipv6"]})
                if invalid:
                    raise ValueError("invalid ipverse prefixes")
                nets.update(net for _, net in parsed if net.version == 6)
    if len(seen) < MIN_AGGREGATED_RECORDS or not nets:
        raise ValueError("incomplete ipverse")
    return b.intervals(nets, 6)


def load_ris(ris_dir):
    bundle = verify_bundle(ris_dir / "v41-riswhois-inputs.tar.gz")
    row = bundle["sources"]["6"]
    path = ris_dir / "riswhoisdump.IPv6.gz"
    if (row["status"] != "available" or path.stat().st_size != row["bytes"]
            or digest(path) != row["sha256"]):
        raise ValueError("unavailable or unbound RIS IPv6")
    indexes, ignored = ris_indexes(path)
    if indexes is None or not any(indexes):
        raise ValueError("empty or invalid RIS IPv6 evidence")
    return indexes, ignored


def select(ru, protected, regional, foreign, ipverse, ris):
    """Never split a final CIDR: any partial positive evidence preserves it."""
    protected_index = b.intervals(protected, 6)
    removed, groups, addresses = set(), Counter(), Counter()
    regional_kept = protected_kept = 0
    for net in sorted(n for n in ru if n.version == 6):
        if classify(net, ipverse, ris)[0] != "UNOBSERVED_BOTH":
            continue
        if coverage(regional, net) != "none":
            regional_kept += 1
            continue
        if coverage(protected_index, net) != "none":
            protected_kept += 1
            continue
        labels = sorted(k for k, index in foreign.items() if coverage(index, net) != "none")
        label = "+".join(labels) if labels else "no-RIR-record"
        removed.add(net)
        groups[label] += 1
        addresses[label] += net.num_addresses
    return removed, dict(sorted(groups.items())), {
        k: str(v) for k, v in sorted(addresses.items())
    }, regional_kept, protected_kept


def compute(ru, protected, root, ris_dir):
    root, ris_dir = Path(root), Path(ris_dir)
    before = sum(n.num_addresses for n in ru if n.version == 6)
    record = {"role": "ipv6-whole-cidr-only", "status": "skipped", "reason": None,
              "removed_cidrs": 0, "removed_addresses": "0",
              "before_ipv6_addresses": str(before), "after_ipv6_addresses": str(before)}
    stage = "provenance"
    try:
        with (root / "geoip_RU_input_provenance.tsv").open() as stream:
            provenance = list(csv.DictReader(stream, delimiter="\t"))
        stage = "RIR"
        regional, foreign = load_rir(root, provenance)
        stage = "ipverse"
        ipverse = load_ipverse(root, provenance)
        stage = "RIS IPv6"
        ris, ignored = load_ris(ris_dir)
        stage = "golden"
        with (DATA / "v41-routing-fixtures.tsv").open() as stream:
            golden = {ipaddress.ip_network(row["address"]) for row in
                      csv.DictReader(stream, delimiter="\t")
                      if row["evidence_type"] != "SNAPSHOT_POLICY"}
        if not golden:
            raise ValueError("empty golden fixtures")
    except INPUT_ERRORS as exc:
        record["reason"] = stage + ": " + type(exc).__name__
        return set(), record
    mask, groups, addresses, kept, protected_kept = select(
        ru, set(protected) | golden, regional, foreign, ipverse, ris)
    removed = sum(n.num_addresses for n in mask)
    record.update(status="applied", reason=None, removed_cidrs=len(mask),
                  removed_addresses=str(removed), after_ipv6_addresses=str(before - removed),
                  regional_unobserved_retained=kept, protected_unobserved_retained=protected_kept,
                  removed_cidrs_by_rir_group=groups, removed_addresses_by_rir_group=addresses,
                  ignored_overbroad_ris_routes=ignored,
                  mask_sha256=hashlib.sha256("".join(str(n) + "\n" for n in sorted(mask)).encode()).hexdigest())
    return mask, record
