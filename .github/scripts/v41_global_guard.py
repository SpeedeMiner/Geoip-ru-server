#!/usr/bin/env python3
"""Shared Global Guard ASN validation for corporate and service registries."""
from __future__ import annotations

import csv
from collections.abc import Iterable
from pathlib import Path

DEFAULT_GLOBAL_GUARD_PATH = Path(__file__).resolve().parent.parent / "data" / "v41-global-infrastructure-asns.tsv"


def load_global_guard_asns(path: Path = DEFAULT_GLOBAL_GUARD_PATH) -> frozenset[int]:
    """Return ASNs that must never enter GeoIP-only corporate or overlay registries."""
    guarded = {714}
    if not path.is_file():
        return frozenset(guarded)
    with path.open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            if row.get("POLICY") == "DENY_GEOIP_ONLY":
                guarded.add(int(row["ASN"].removeprefix("AS")))
    return frozenset(guarded)


def validate_not_global_guard_asn(
    asn: int,
    *,
    context: str = "corporate ASN registry",
    global_guard_path: Path = DEFAULT_GLOBAL_GUARD_PATH,
    guard_asns: frozenset[int] | None = None,
) -> None:
    """Raise ValueError if asn is AS714 or a DENY_GEOIP_ONLY Global Guard ASN."""
    guarded = load_global_guard_asns(global_guard_path) if guard_asns is None else guard_asns
    if asn in guarded:
        raise ValueError(f"Global Guard ASN AS{asn} cannot enter {context}")


def validate_company_asns_not_global_guard(
    asns: Iterable[int],
    *,
    context: str = "corporate ASN registry",
    global_guard_path: Path = DEFAULT_GLOBAL_GUARD_PATH,
) -> None:
    """Validate an iterable of ASNs against the Global Guard policy."""
    guarded = load_global_guard_asns(global_guard_path)
    for asn in asns:
        validate_not_global_guard_asn(asn, context=context, guard_asns=guarded)
