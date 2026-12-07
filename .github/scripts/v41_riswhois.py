"""Snapshot RIS observations; no routing mutations."""
import argparse
import gzip
import hashlib
import ipaddress
import json
import tarfile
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


def parse_dump(path, family, minimum_rows=None, *, retain=None):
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


def _acquire_family(directory, family, url):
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
            parsed, counts = parse_dump(path, family)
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


def acquire(directory):
    directory.mkdir(parents=True, exist_ok=True)
    meta, routes = {}, {}
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(_acquire_family, directory, family, url) for family, url in URLS.items()]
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
    routes, meta = acquire(a.output_dir)
    asns = core_asns(a.policy)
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
