#!/usr/bin/env python3
"""Read-only integrity and source review of one exact public historical snapshot."""
from contextlib import contextmanager
import csv
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

import v42_cas_acceptance as acceptance
import v42_locked_inputs_cas as cas
from verify_v41_ipverse_archive import validate_ipverse
from verify_v41_snapshot_replay import IPVERSE, PROVENANCE, load_manifest, restore_inputs
from v41_release_manifest import MANIFEST

# Exact source labels and public URLs from the independently pinned snapshot.
# This is not a generic authorization of arbitrary future public snapshots.
EXPECTED_PROVENANCE = {
    "hydra-geoip.dat": ("ROLLING hydra-geoip.dat",
        "https://github.com/hydraponique/roscomvpn-geoip/releases/download/202612131730/geoip.dat"),
    "loyalsoldier-by.dat": ("ROLLING loyalsoldier-by.dat",
        "https://raw.githubusercontent.com/Loyalsoldier/geoip/188fad39574a1f2b200f99810cba4b599821fec2/dat/by.dat"),
    "loyalsoldier-private.dat": ("ROLLING loyalsoldier-private.dat",
        "https://raw.githubusercontent.com/Loyalsoldier/geoip/188fad39574a1f2b200f99810cba4b599821fec2/dat/private.dat"),
    "loyalsoldier-ru.dat": ("ROLLING loyalsoldier-ru.dat",
        "https://raw.githubusercontent.com/Loyalsoldier/geoip/188fad39574a1f2b200f99810cba4b599821fec2/dat/ru.dat"),
    "v2fly-geoip.dat": ("ROLLING v2fly-geoip.dat",
        "https://github.com/v2fly/geoip/releases/download/202612050636/geoip.dat"),
    "v2fly-geoip.dat.sha256sum": ("ROLLING v2fly-geoip.dat.sha256sum",
        "https://github.com/v2fly/geoip/releases/download/202612050636/geoip.dat.sha256sum"),
    "w1zardz-ru-ipv4.txt": ("ROLLING w1zardz-ru-ipv4.txt",
        "https://raw.githubusercontent.com/w1zardz/amnezia-vpn-russia-split-tunneling/2f9bb8458539d23a8810d5bf9cb7d08a0276bfd6/dist/ru-direct-ipv4.txt"),
    "telegram-official-cidrs.txt": ("TELEGRAM OFFICIAL CIDRS",
        "https://core.telegram.org/resources/cidr.txt"),
    "delegated-afrinic-latest": ("AFRINIC DELEGATED STATS",
        "https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-latest"),
    "delegated-apnic-latest": ("APNIC DELEGATED STATS",
        "https://ftp.apnic.net/pub/stats/apnic/delegated-apnic-latest"),
    "delegated-arin-extended-latest": ("ARIN DELEGATED STATS",
        "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest"),
    "delegated-lacnic-latest": ("LACNIC DELEGATED STATS",
        "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest"),
    "delegated-ripencc-latest": ("RIPE NCC DELEGATED STATS",
        "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-latest"),
    "iana-ipv4-special-registry.csv": ("IANA IPV4 SPECIAL REGISTRY",
        "https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry-1.csv"),
    "iana-ipv6-special-registry.csv": ("IANA IPV6 SPECIAL REGISTRY",
        "https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry-1.csv"),
    "as-ip-blocks.tar.gz": ("IPVERSE ASN/BGP ARCHIVE",
        "https://codeload.github.com/ipverse/as-ip-blocks/tar.gz/refs/heads/master"),
    "antifilter-ip.lst": ("ANTIFILTER EXACT BLOCKED IP LIST",
        "https://antifilter.download/list/ip.lst"),
    "antifilter-ipresolve.lst": ("ANTIFILTER IPRESOLVE LIST",
        "https://antifilter.download/list/ipresolve.lst"),
    "geoip_RU_v38_approved_blocked_baseline.txt": ("PINNED V38 APPROVED BLOCKED BASELINE",
        "https://raw.githubusercontent.com/SpeedeMiner/Geoip-ru-server/3033248ea54cb298bafded25ddcd2805d5f0e7ac/geoip_RU_v38_blocked_ip_exclusions.txt"),
    "geoip_RU_v38_pinned_antifilter-ip.lst": ("PINNED V38 EXACT IP SOURCE",
        "https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v38/antifilter-ip.lst"),
    "geoip_RU_v38_pinned_antifilter-ipresolve.lst": ("PINNED V38 RESOLVER SOURCE (alias)",
        "https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v38/antifilter-ipresolve.lst"),
    "geoip_RU_v38_pinned_antifilter-subnet.lst": ("PINNED V38 SUBNET SOURCE",
        "https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v38/antifilter-subnet.lst"),
    "antifilter-subnet.lst": ("ANTIFILTER SUBNET LIST",
        "https://antifilter.download/list/subnet.lst"),
    "antifilter-ipsum.lst": ("ANTIFILTER IPSUM IPV4 /24 SUMMARY",
        "https://antifilter.download/list/ipsum.lst"),
    "antifilter-community.lst": ("ANTIFILTER COMMUNITY CANDIDATES",
        "https://community.antifilter.download/list/community.lst"),
    "refilter-ipsum.lst": ("RE-FILTER CANDIDATES",
        "https://raw.githubusercontent.com/1andrevich/Re-filter-lists/refs/heads/main/ipsum.lst"),
}


class AuditFailure(ValueError):
    """Failure with a diagnostic constructed only from trusted static labels."""


def require(condition, reason):
    if not condition:
        raise AuditFailure(reason)


def failure_reason(exc):
    return str(exc) if type(exc) is AuditFailure else type(exc).__name__


@contextmanager
def audit_stage(stage):
    try:
        yield
    except Exception as exc:
        raise AuditFailure(f"{stage}: {failure_reason(exc)}") from None


def check_provenance(path):
    seen = set()
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream, delimiter="\t")
        require(reader.fieldnames == ["SOURCE", "LOCAL_FILE", "FETCH_URL",
                                     "SHA256", "BYTES", "STATUS"], "unknown provenance schema")
        for row in reader:
            require(None not in row and all(value is not None for value in row.values()),
                    "malformed provenance row")
            name = row["LOCAL_FILE"]
            require(name in EXPECTED_PROVENANCE and name not in seen
                    and row["STATUS"] == "downloaded", "unexpected provenance member")
            url = urlsplit(row["FETCH_URL"])
            require(url.scheme == "https" and url.hostname and not url.username
                    and not url.password and not url.query and not url.fragment,
                    "unexpected provenance URL")
            require((row["SOURCE"], row["FETCH_URL"]) == EXPECTED_PROVENANCE[name],
                    "unreviewed provenance source")
            require(cas.HASH.fullmatch(row["SHA256"]) and re.fullmatch(r"[1-9][0-9]{0,11}", row["BYTES"]),
                    "invalid provenance digest or size")
            seen.add(name)
    require(seen == set(EXPECTED_PROVENANCE), "incomplete provenance inventory")
    return len(seen)


def audit_snapshot(snapshot, source, work):
    manifest = load_manifest(snapshot / MANIFEST, acceptance.PIN)
    require(manifest["source_commit"] == acceptance.BASE, "wrong historical source")
    require(set(manifest["assets"]) | {MANIFEST} == {p.name for p in snapshot.iterdir()},
            "snapshot asset inventory mismatch")
    with audit_stage("asset-integrity"):
        for name, spec in manifest["assets"].items():
            require(cas.hash_file(snapshot / name, spec["bytes"]) == spec, "snapshot asset mismatch")
    with audit_stage("provenance"):
        rows = check_provenance(snapshot / PROVENANCE)
    # Reuse the project's bounded, format-aware input validators. No generic
    # content-signature scanner or credential-provider network calls.
    with audit_stage("replay-verifier"):
        restore_inputs(manifest, snapshot, source, work / "verified-inputs")
        validate_ipverse(snapshot / IPVERSE)
    print(f"CAS_SNAPSHOT_INTEGRITY_PROVENANCE: PASS assets={len(manifest['assets']) + 1} "
          f"provenance_rows={rows} manifest={acceptance.PIN}", flush=True)
    print("CAS_SECRET_SCAN: NOT_RUN (owner-requested exception); "
          "CAS_LICENSE_REVIEW: NOT_RUN (owner-requested exception); "
          "CAS_EXPORT_AUTHORIZATION: PENDING_REVIEW; CAS_SERVICE_WRITE: NOT_RUN", flush=True)


def main():
    require(os.environ.get("GITHUB_EVENT_NAME") == "pull_request"
            and os.environ.get("GITHUB_REPOSITORY") == cas.REPO
            and os.environ.get("GITHUB_HEAD_REF") == "chore/v42-cas-bootstrap"
            and os.environ.get("PR_BASE") == acceptance.BASE,
            "bootstrap audit requires exact read-only PR base")
    workspace = Path(os.environ["GITHUB_WORKSPACE"])
    for side, sha in (("base", acceptance.BASE), ("head", os.environ["PR_HEAD"])):
        actual = subprocess.check_output(
            ["git", "--no-replace-objects", "-C", str(workspace / side), "rev-parse", "HEAD"],
            text=True).strip()
        require(actual == sha and cas.COMMIT.fullmatch(sha), "checkout identity mismatch")
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as directory:
        work = Path(directory)
        snapshot = acceptance.historical_fixture(work)
        os.environ.pop("GH_TOKEN", None)
        os.environ.pop("GITHUB_TOKEN", None)
        audit_snapshot(snapshot, workspace / "base", work)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Never serialize source data or arbitrary validator exception messages.
        print(f"CAS_SNAPSHOT_INTEGRITY_PROVENANCE: BLOCKED ({failure_reason(exc)})", file=sys.stderr)
        sys.exit(1)
