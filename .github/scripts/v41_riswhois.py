"""Snapshot RIS observations; no routing mutations."""
import argparse
import gzip
import hashlib
import ipaddress
import json
import os
import subprocess
import tarfile
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from urllib.request import Request, urlopen

from check_v41_bgp_observations import compare, read_ipverse
from v41_corporate_ris_audit import core_asns

URLS = {v: f"https://www.ris.ripe.net/dumps/riswhoisdump.IPv{v}.gz" for v in (4, 6)}
MIN_PEERS = 5
MAPPED = ipaddress.ip_network("::ffff:0:0/96")
MAX_BYTES = 256 * 1024 * 1024
DEFAULT_MIN_ROWS = {4: 100000, 6: 10000}


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _parse_dump_python(path, family, minimum_rows=None, *, retain=None):
    """Read origin<TAB>prefix<TAB>peers, retaining all valid origins for MOAS."""
    if minimum_rows is None:
        minimum_rows = DEFAULT_MIN_ROWS[family]
    routes = {}
    counts = {"rows": 0, "excluded": 0, "low_visibility": 0, "as_set": 0}
    with gzip.open(path, "rt", encoding="ascii") as stream:
        for line in stream:
            line = line.strip()
            if not line or line.startswith(("%", "#")):
                continue
            origin, prefix, peers = line.rsplit(None, 2)
            net = ipaddress.ip_network(prefix, strict=True)
            peers = int(peers)
            if net.version != family or peers < 0:
                raise ValueError("invalid RIS family or peer count")
            counts["rows"] += 1
            if net.prefixlen == 0 or (family == 6 and net.subnet_of(MAPPED)):
                counts["excluded"] += 1
                continue
            token = origin.removeprefix("AS")
            if token.isdecimal():
                asn = int(token)
                if not 0 < asn <= 4294967295:
                    counts["excluded"] += 1
                    continue
            else:
                # Do not silently erase an ambiguous origin from MOAS evidence.
                # Sentinel 0 is never a selected corporate/global ASN.
                counts["as_set"] += 1
                asn = 0
            if peers < MIN_PEERS:
                counts["low_visibility"] += 1
            if retain is not None and not retain(net, asn):
                continue
            seen = routes.setdefault(net, {})
            seen[asn] = max(peers, seen.get(asn, 0))
    if counts["rows"] < minimum_rows or not routes:
        raise ValueError("RIS dump unexpectedly small or empty")
    return routes, counts


def run_builder(builder, command, request, directory):
    """Exchange private input and output files with the local Go builder."""
    request_path = directory / "request.json"
    request_path.write_text(json.dumps(request), encoding="utf-8")
    result = subprocess.run([builder, command, request_path, directory],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    if result.returncode:
        raise ValueError(f"{command} worker failed")


def parse_dumps(paths, minimum_rows=None, *, asns=None, allow_empty_selection=False):
    """Read available families; retain exact maximum peer counts per origin."""
    builder = os.environ.get("V42_GEOIP_BUILDER")
    if not builder:
        result = {}
        for family, path in paths.items():
            select = None if asns is None or allow_empty_selection else lambda _, asn: asn in asns
            routes, counts = _parse_dump_python(path, family, minimum_rows, retain=select)
            if asns is not None and allow_empty_selection:
                routes = {net: selected for net, origins in routes.items()
                          if (selected := {asn: peers for asn, peers in origins.items() if asn in asns})}
            result[family] = routes, counts
        return result

    request = {
        "paths": [str(paths[v]) if v in paths else "" for v in (4, 6)],
        "minimum_rows": [DEFAULT_MIN_ROWS[v] if minimum_rows is None else minimum_rows for v in (4, 6)],
        "asns": sorted(asns) if asns is not None else None,
        "allow_empty_selection": allow_empty_selection,
    }
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        run_builder(builder, "ris-parse", request, root)
        meta = json.loads((root / "ris.json").read_bytes())
        result = {}
        for family in paths:
            routes = {}
            with (root / f"ipv{family}.tsv").open(encoding="ascii") as records:
                if next(records, "").strip() != "cidr\tasn\tpeers":
                    raise ValueError("invalid Go RIS row header")
                for line in records:
                    net, asn, peers = line.split("\t")
                    routes.setdefault(ipaddress.ip_network(net), {})[int(asn)] = int(peers)
            stats = meta[(family - 4) // 2]
            if not stats["present"]:
                raise ValueError("missing Go RIS statistics")
            result[family] = routes, stats["counts"]
        return result


def parse_dump(path, family, minimum_rows=None, *, retain=None, asns=None):
    """Read one family; retain can express arbitrary Python-only predicates."""
    if retain is not None or (asns is None and not os.environ.get("V42_GEOIP_BUILDER")):
        return _parse_dump_python(path, family, minimum_rows, retain=retain)
    return parse_dumps({family: path}, minimum_rows, asns=asns)[family]


def ipv6_coverage(builder, path, minimum_prefix):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        run_builder(builder, "ris-parse", {
            "paths": ["", str(path)], "minimum_rows": [0, DEFAULT_MIN_ROWS[6]],
            "ipv6_minimum_prefixlen": minimum_prefix,
        }, root)
        stats = json.loads((root / "ris.json").read_bytes())[1]
        if not stats["present"]:
            raise ValueError("missing Go IPv6 RIS statistics")
        groups = tuple([ipaddress.ip_network(line) for line in (root / f"{label}.txt").read_text().splitlines()]
                       for label in ("strong", "weak"))
        return groups, stats.get("ipv6_guard_ignored_overbroad_routes", 0)



def _acquire_family(directory, family, url, selected=None):
    path = directory / f"riswhoisdump.IPv{family}.gz"
    row = {"url": url, "status": "unknown"}
    parsed = None
    for attempt in range(3):
        try:
            with urlopen(Request(url, headers={"User-Agent": "GeoIP-v41/1"}), timeout=45) as response, path.open("wb") as out:
                size = 0
                while chunk := response.read(1024 * 1024):
                    size += len(chunk)
                    if size > MAX_BYTES:
                        raise ValueError("RIS input exceeds size cap")
                    out.write(chunk)
                row["last_modified"] = response.headers.get("Last-Modified")
            if selected is None:
                parsed, counts = parse_dump(path, family)
            else:
                parsed, counts = parse_dumps({family: path}, asns=selected, allow_empty_selection=True)[family]
            row.update(status="available", sha256=digest(path), bytes=path.stat().st_size, counts=counts)
            row.pop("reason", None)
            break
        except (OSError, ValueError, EOFError) as exc:
            path.unlink(missing_ok=True)
            parsed = None
            row["reason"] = f"{type(exc).__name__}: {exc}"
            if attempt < 2:
                time.sleep(2 ** attempt)
    row["fetched_at"] = datetime.now(UTC).isoformat()
    return family, parsed, row


def acquire(directory, *, selected=None):
    directory.mkdir(parents=True, exist_ok=True)
    meta, routes = {}, {}
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(_acquire_family, directory, family, url, selected) for family, url in URLS.items()]
        results = {family: (parsed, row) for family, parsed, row in (future.result() for future in futures)}
    for family in URLS:
        parsed, row = results[family]
        if parsed is not None:
            routes[family] = parsed
        meta[str(family)] = row
    return routes, meta


def verify_bundle(path, destination=None):
    """Verify the exact manifest and gzip digests. Optionally restore offline."""
    allowed = {"riswhois-manifest.json", "riswhoisdump.IPv4.gz", "riswhoisdump.IPv6.gz"}
    with tarfile.open(path, "r:gz") as archive:
        members = {}
        for member in archive:
            if (member.name not in allowed or member.name in members or not member.isfile()
                    or not 0 < member.size <= MAX_BYTES):
                raise ValueError("invalid RIS bundle member")
            members[member.name] = member
        manifest_member = members.get("riswhois-manifest.json")
        if manifest_member is None or manifest_member.size > 65536:
            raise ValueError("invalid RIS bundle manifest")
        raw = archive.extractfile(manifest_member).read()
        meta = json.loads(raw)
        if meta.get("schema") != 1 or meta.get("min_peers_seeing") != MIN_PEERS:
            raise ValueError("invalid RIS bundle schema/visibility threshold")
        if set(meta.get("sources", {})) != {"4", "6"}:
            raise ValueError("RIS bundle missing family metadata")
        wanted = {"riswhois-manifest.json"}
        for family in (4, 6):
            row = meta["sources"][str(family)]
            if row.get("url") != URLS[family]:
                raise ValueError("invalid RIS input URL")
            name = f"riswhoisdump.IPv{family}.gz"
            if row.get("status") == "unknown":
                continue
            if row.get("status") != "available" or name not in members:
                raise ValueError("invalid RIS input status")
            wanted.add(name)
            if row.get("bytes") != members[name].size:
                raise ValueError("RIS input size mismatch")
            h = hashlib.sha256()
            with archive.extractfile(members[name]) as source:
                for chunk in iter(lambda: source.read(1024 * 1024), b""):
                    h.update(chunk)
            if h.hexdigest() != row.get("sha256"):
                raise ValueError("RIS input SHA-256 mismatch")
        if set(members) != wanted:
            raise ValueError("unexpected RIS family bytes")
        if destination is not None:
            destination.mkdir(parents=True, exist_ok=False)
            for name, member in members.items():
                with archive.extractfile(member) as source, (destination / name).open("xb") as out:
                    for chunk in iter(lambda: source.read(1024 * 1024), b""):
                        out.write(chunk)
            import shutil
            shutil.copyfile(path, destination / "v41-riswhois-inputs.tar.gz")
    return meta


def corporate_report(asns, observed, routes):
    selected = set(asns)
    seen = {asn: {4: set(), 6: set()} for asn in asns}
    weak = {asn: {4: set(), 6: set()} for asn in asns}
    for family, table in routes.items():
        for net, origins in table.items():
            for asn in selected.intersection(origins):
                (seen if origins[asn] >= MIN_PEERS else weak)[asn][family].add(net)
    result = {}
    for asn in asns:
        old = observed.get(asn, {4: set(), 6: set()})
        differences = compare(old, seen[asn])
        row = {"ipverse_present": asn in observed, "families": {}}
        for family in (4, 6):
            key = f"ipv{family}"
            if family not in routes:
                row["families"][key] = {"status": "UNKNOWN"}
                continue
            d = differences[key]
            a, b = old[family], seen[asn][family]
            if not a and not b:
                status = "LOW_VISIBILITY" if weak[asn][family] else "NOT_OBSERVED"
            elif not a:
                status = "RIS_ONLY"
            elif not b:
                status = "IPVERSE_ONLY"
            else:
                status = "DIFFERENT" if d["ris_only_addresses"] != "0" or d["ipverse_only_addresses"] != "0" else "MATCH"
            row["families"][key] = {"status": status, **d, "low_visibility": len(weak[asn][family])}
        result[f"AS{asn}"] = row
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--policy", type=Path, required=True)
    p.add_argument("--archive", type=Path, required=True)
    p.add_argument("--output-dir", type=Path, required=True)
    p.add_argument("--summary", type=Path)
    a = p.parse_args()
    asns = core_asns(a.policy)
    routes, meta = acquire(a.output_dir, selected=set(asns) if os.environ.get("V42_GEOIP_BUILDER") else None)
    report = corporate_report(asns, read_ipverse(a.archive, set(asns)), routes)
    unknown = sum(any(f["status"] == "UNKNOWN" for f in x["families"].values()) for x in report.values())
    candidates = sum(any(int(f.get("ris_only_addresses", 0)) for f in x["families"].values()) for x in report.values())
    manifest = {"schema": 1, "min_peers_seeing": MIN_PEERS, "sources": meta,
                "ipverse_sha256": digest(a.archive), "policy_sha256": digest(a.policy)}
    (a.output_dir / "riswhois-manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    (a.output_dir / "v41-corporate-ris.json").write_text(json.dumps({"manifest": manifest, "asns": report}, indent=2, sort_keys=True) + "\n")
    with tarfile.open(a.output_dir / "v41-riswhois-inputs.tar.gz", "w:gz", compresslevel=1) as tar:
        for name in ("riswhois-manifest.json", "riswhoisdump.IPv4.gz", "riswhoisdump.IPv6.gz"):
            path = a.output_dir / name
            if path.exists():
                tar.add(path, arcname=name)
    verify_bundle(a.output_dir / "v41-riswhois-inputs.tar.gz")
    lines = [f"RISwhois: checked={len(asns)} unknown={unknown} RIS-only ASNs={candidates}"]
    for asn, row in report.items():
        if not row["ipverse_present"] or any(int(f.get("ris_only_addresses", 0)) for f in row["families"].values()):
            lines.append(asn + ": " + json.dumps(row["families"], sort_keys=True))
    if unknown:
        lines.append("::warning::RISwhois incomplete; publication unaffected.")
    message = "\n".join(lines) + "\n"
    print(message)
    if a.summary:
        with a.summary.open("a") as out:
            out.write(message)


if __name__ == "__main__":
    main()
