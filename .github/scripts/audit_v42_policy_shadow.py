"""Pinned input bindings and exact-reference framing for the offline diagnostic."""

import hashlib
import json
from pathlib import Path


STAGES = frozenset({*(f"P{n:02d}" for n in range(1, 13)), "mandatory"})
DATA = Path(__file__).resolve().parent.parent / "data"

REPLAY_FILES = {
    "iana-v4": "iana-ipv4-special-registry.csv",
    "iana-v6": "iana-ipv6-special-registry.csv",
    "loyalsoldier-private": "loyalsoldier-private.dat",
    "telegram": "telegram-official-cidrs.txt",
    "hard-blocks": "geoip_RU_blocked_ip_exact_and_legacy_hard.txt",
    "ipverse": "as-ip-blocks.tar.gz",
    "historical-baseline": "geoip_RU_v38_approved_blocked_baseline.txt",
    "historical-dns": "geoip_RU_v38_pinned_antifilter-ip.lst",
    "historical-resolver": "geoip_RU_v38_pinned_antifilter-ipresolve.lst",
    "historical-subnet": "geoip_RU_v38_pinned_antifilter-subnet.lst",
    "current-dns": "antifilter-ip.lst",
    **{name: name for name in ("delegated-afrinic-latest", "delegated-apnic-latest",
                                "delegated-arin-extended-latest", "delegated-lacnic-latest",
                                "delegated-ripencc-latest")},
}
REGISTRIES = {
    "service-registry": "v42-verified-service-overlay.tsv",
    "company-policy": "geoip_RU_company_asn_policy.tsv",
    "static-registry": "v41-static-overrides.tsv",
    "operators": "v41-reviewed-operator-prefixes.tsv",
    "byoip": "v41-reviewed-corporate-byoip.tsv",
    "cdn": "v41-reviewed-reachable-cdn.tsv",
    "regional-exclusions": "v41-regional-admission-exclusions.tsv",
    "ipv6-exclusions": "v41-reviewed-ipv6-admission-exclusions.tsv",
    "reviewed-unreachable": "v41-reviewed-unreachable.tsv",
    "retention": "v41-temporary-release-retention.tsv",
    "hold-policy": "v42-temporary-hold-policy.json",
    "golden": "v41-routing-fixtures.tsv",
}
INDEX_FILES = (
    "index-manifest.json", "regional_asn_observations.jsonl", "global_asn_ipverse.jsonl",
    "ipverse_conflicts.tsv", "global_asns.txt", "target_asns.txt",
    "ipv6_guard_ipverse_prefixes.txt",
)


def bind_snapshot(root, index, as_of, output):
    files = {key: root / name for key, name in REPLAY_FILES.items()}
    files.update({key: DATA / name for key, name in REGISTRIES.items()})
    files.update({name: index / name for name in INDEX_FILES})
    for family in (4, 6):
        raw = root / "ris" / f"riswhoisdump.IPv{family}.gz"
        if raw.is_file():
            files[f"ris{family}"] = raw
            name = f"ris_routes_v{family}.tsv"
            files[name] = index / name
            if family == 6:
                for form in ("strong", "weak"):
                    name = f"ipv6_guard_ris_{form}_prefixes.txt"
                    files[name] = index / name
    maximum = 0
    bindings = {}
    for name, path in files.items():
        with path.open("rb") as stream:
            bindings[name] = {"path": str(path), "sha256": hashlib.file_digest(stream, "sha256").hexdigest()}
            maximum += path.stat().st_size
    output.write_text(json.dumps({"as_of": as_of, "files": bindings}, sort_keys=True) + "\n")
    return maximum


def write_sets(stream, sets, *, case):
    for key, networks in sorted(sets.items()):
        for net in sorted(map(str, networks)) or ["-"]:
            stream.write(f"{case}\t{key}\t{net}\n")
