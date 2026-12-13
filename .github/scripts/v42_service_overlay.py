"""Curated v42 Verified Service Overlay for Russian infrastructure on foreign ASNs.

Prefixes are extracted directly from pinned BGP inventories (ipverse and RISwhois
with peer visibility floor), never from third-party routing-intent feeds.
"""
from __future__ import annotations

import csv
from datetime import date
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import tarfile

from v41_asn_observations import parse_announced_prefixes
from v41_global_guard import DEFAULT_GLOBAL_GUARD_PATH as GLOBAL_GUARD_PATH, load_global_guard_asns, validate_not_global_guard_asn
from v41_riswhois import MAPPED, MIN_PEERS, digest, parse_dumps, verify_bundle
from verify_v41_ipverse_archive import verify_archive

RIS_BUNDLE = "v41-riswhois-inputs.tar.gz"
DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DEFAULT_PATH = DATA_DIR / "v42-verified-service-overlay.tsv"
HEADER = ["asn", "service", "country", "reason", "reviewed_at", "source_evidence"]
HEADER_WITH_EXCLUSIONS = [*HEADER, "excluded_prefixes"]
REGIONAL_COUNTRIES = frozenset({"RU", "BY", "KZ"})
RECORD_KEY = "verified_service_overlay"
SOURCE_ID = "verified-service-overlay"


def _prefix_digest(networks) -> str:
    ordered = sorted(networks, key=lambda n: (n.version, int(n.network_address), n.prefixlen))
    payload = "".join(f"{n}\n" for n in ordered).encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def _valid_route(net: ipaddress._BaseNetwork) -> bool:
    minimum = 8 if net.version == 4 else 24
    if net.prefixlen < minimum or not net.is_global or net.is_multicast:
        return False
    if net.version == 6 and net.subnet_of(MAPPED):
        return False
    return True


def _parse_excluded_prefixes(raw: str, path: Path, line_num: int) -> list[str]:
    if raw == "-":
        return []
    seen: set[ipaddress._BaseNetwork] = set()
    ordered: list[str] = []
    for part in raw.split(","):
        token = part.strip()
        if not token:
            raise ValueError(f"{path}:{line_num}: empty excluded prefix entry")
        try:
            net = ipaddress.ip_network(token, strict=True)
        except ValueError as exc:
            raise ValueError(f"{path}:{line_num}: invalid excluded prefix {token!r}") from exc
        if str(net) != token or not _valid_route(net) or net in seen:
            raise ValueError(f"{path}:{line_num}: invalid or duplicate excluded prefix {token!r}")
        seen.add(net)
        ordered.append(str(net))
    return ordered


def read_overlay_registry(
    path: Path = DEFAULT_PATH,
    *,
    as_of: date | None = None,
    global_guard_path: Path = GLOBAL_GUARD_PATH,
) -> dict[int, dict[str, str]]:
    guard_asns = load_global_guard_asns(global_guard_path)
    records: dict[int, dict[str, str]] = {}
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream, delimiter="\t")
        if reader.fieldnames not in (HEADER, HEADER_WITH_EXCLUSIONS):
            raise ValueError(f"{path}: invalid verified service overlay header")
        active_fields = reader.fieldnames
        for row in reader:
            if None in row or any(not (row.get(k) or "").strip() or row[k] != row[k].strip() for k in active_fields):
                raise ValueError(f"{path}:{reader.line_num}: incomplete or unstripped row")
            asn_text = row["asn"]
            if not re.fullmatch(r"AS[1-9][0-9]{0,9}", asn_text):
                raise ValueError(f"{path}:{reader.line_num}: invalid ASN {asn_text!r}")
            asn = int(asn_text[2:])
            if not 1 <= asn <= 4294967295 or asn in records:
                raise ValueError(f"{path}:{reader.line_num}: duplicate or out-of-range ASN {asn_text}")
            try:
                validate_not_global_guard_asn(asn, context="service overlay", guard_asns=guard_asns)
            except ValueError as exc:
                raise ValueError(f"{path}:{reader.line_num}: {exc}") from exc
            country = row["country"]
            if not re.fullmatch(r"[A-Z]{2}", country) or country in REGIONAL_COUNTRIES:
                raise ValueError(f"{path}:{reader.line_num}: expected foreign ISO country code, got {country!r}")
            reviewed = date.fromisoformat(row["reviewed_at"])
            if reviewed.isoformat() != row["reviewed_at"] or (as_of is not None and reviewed > as_of):
                raise ValueError(f"{path}:{reader.line_num}: invalid or future reviewed_at date {row['reviewed_at']!r}")
            evidence = row["source_evidence"]
            if not re.fullmatch(r"https://[^\s/]+/[^\s]*", evidence):
                raise ValueError(f"{path}:{reader.line_num}: invalid source_evidence URL")
            if "excluded_prefixes" in row:
                _parse_excluded_prefixes(row["excluded_prefixes"], path, reader.line_num)
            records[asn] = {k: row[k] for k in active_fields}
    if not records:
        raise ValueError(f"{path}: verified service overlay registry cannot be empty")
    return records


def extract_overlay_prefixes(
    root: Path,
    ris_dir: Path | None = None,
    *,
    registry_path: Path = DEFAULT_PATH,
    as_of: date | None = None,
):
    import build_v41_overlay as b

    root = Path(root)
    records = read_overlay_registry(registry_path, as_of=as_of)
    wanted = set(records)
    archive_path = root / "as-ip-blocks.tar.gz"
    provenance_path = root / "geoip_RU_input_provenance.tsv"
    if provenance_path.is_file():
        verify_archive(provenance_path, archive_path)

    ipverse_by_asn: dict[int, set[ipaddress._BaseNetwork]] = {asn: set() for asn in wanted}
    with tarfile.open(archive_path, "r:gz") as archive:
        for member in archive:
            if not member.isfile() or not member.name.endswith("/aggregated.json"):
                continue
            parts = member.name.split("/")
            if len(parts) < 2 or not parts[-2].isdigit() or int(parts[-2]) not in wanted:
                continue
            if not 0 < member.size <= 16 * 1024 * 1024:
                raise ValueError("invalid ipverse member size")
            with archive.extractfile(member) as stream:
                item = json.load(stream)
            asn = int(item["asn"])
            if asn not in wanted:
                continue
            parsed, invalid, _ = parse_announced_prefixes(item.get("prefixes") or {})
            if invalid:
                raise ValueError(f"invalid ipverse prefixes for AS{asn}")
            for _, net in parsed:
                if not _valid_route(net):
                    raise ValueError(f"unsafe overlay prefix {net} in ipverse for AS{asn}")
                ipverse_by_asn[asn].add(net)

    ris_by_asn: dict[int, set[ipaddress._BaseNetwork]] = {asn: set() for asn in wanted}
    ris_sha = None
    ris_sources = None
    if ris_dir is not None:
        ris_dir = Path(ris_dir)
        meta = verify_bundle(ris_dir / RIS_BUNDLE)
        if meta != json.loads((ris_dir / "riswhois-manifest.json").read_text(encoding="utf-8")):
            raise ValueError("RIS manifest differs from retained bundle")
        if meta["ipverse_sha256"] != digest(archive_path):
            raise ValueError("RIS bundle refers to a different ipverse input")
        ris_sha = digest(ris_dir / RIS_BUNDLE)
        ris_sources = meta["sources"]
        paths = {}
        for family in (4, 6):
            spec = meta["sources"][str(family)]
            if spec["status"] != "available":
                continue
            dump_path = ris_dir / f"riswhoisdump.IPv{family}.gz"
            if digest(dump_path) != spec["sha256"]:
                raise ValueError("RIS digest mismatch in service overlay")
            paths[family] = dump_path
        for family, (table, _) in parse_dumps(paths, asns=wanted).items():
            for net, origins in table.items():
                if family == 6 and net.prefixlen < 12:
                    continue
                for asn, peers in origins.items():
                    if asn in wanted and peers >= MIN_PEERS and _valid_route(net):
                        ris_by_asn[asn].add(net)

    per_asn = {}
    provenance_rows = []
    union_raw: set[ipaddress._BaseNetwork] = set()
    for asn in sorted(wanted):
        info = records[asn]
        raw_excluded = info.get("excluded_prefixes", "-")
        excluded = {
            ipaddress.ip_network(p, strict=True)
            for p in (_parse_excluded_prefixes(raw_excluded, registry_path, 0) if raw_excluded != "-" else [])
        }
        observed = ipverse_by_asn[asn] | ris_by_asn[asn]
        filtered = set(b.subtract_networks(observed, excluded)) if excluded else observed
        combined = set(b.collapse(filtered))
        if not combined:
            raise ValueError(f"verified service overlay ASN AS{asn} ({info['service']}) has no observed BGP prefixes")
        union_raw.update(combined)
        counts = b.addr_counts(combined)
        entry = {
            "service": info["service"],
            "country": info["country"],
            "ipverse_cidrs": len(ipverse_by_asn[asn]),
            "ris_ge5_cidrs": len(ris_by_asn[asn]),
            "collapsed_cidrs": len(combined),
            "address_space": counts,
        }
        if excluded:
            entry["excluded_prefixes"] = sorted(str(n) for n in excluded)
        per_asn[info["asn"]] = entry
        for net in sorted(combined, key=lambda n: (n.version, int(n.network_address), n.prefixlen)):
            provenance_rows.append({
                "source_id": SOURCE_ID,
                "category": info["country"],
                "service": info["service"],
                "tier": "verified-bgp-origin",
                "asn_list": info["asn"],
                "domains": "",
                "prefix": str(net),
            })

    networks = set(b.collapse(union_raw))
    manifest_record = {
        "schema": 1,
        "role": "curated-foreign-asn-bgp-service-overlay",
        "precedence": "PRIVATE > mandatory blocks > external subnet & geographic exclusions > Verified Service Overlay > Global/IPv6 Guards",
        "input_sha256": digest(registry_path),
        "ipverse_sha256": digest(archive_path),
        "ris_inputs_sha256": ris_sha,
        "ris_sources": ris_sources,
        "records": [records[asn] for asn in sorted(records)],
        "per_asn": per_asn,
        "unique_cidrs": len(networks),
        "address_space": b.addr_counts(networks),
        "prefixes_sha256": _prefix_digest(networks),
    }
    return networks, manifest_record, provenance_rows


def verify_overlay_manifest(
    manifest: dict,
    root: Path,
    ris_dir: Path | None = None,
    *,
    registry_path: Path = DEFAULT_PATH,
    as_of: date | None = None,
):
    recorded = manifest.get(RECORD_KEY)
    if not isinstance(recorded, dict):
        raise ValueError("missing verified_service_overlay manifest record")
    if manifest.get("input_sha256", {}).get(RECORD_KEY) != digest(registry_path):
        raise ValueError("verified_service_overlay input SHA-256 mismatch")
    networks, expected, _ = extract_overlay_prefixes(root, ris_dir, registry_path=registry_path, as_of=as_of)
    if recorded != expected:
        raise ValueError("verified_service_overlay manifest differs from pinned BGP inputs")
    return networks
