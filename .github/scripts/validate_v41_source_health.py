#!/usr/bin/env python3
"""Gate conspicuous size collapse of every required downloaded input."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import re
from v41_diagnostic_sources import ADVISORY_DAT

ADVISORY = frozenset(ADVISORY_DAT)

REQUIRED = frozenset({
    "davoyan-geoip.dat", "grimbird-geoip.dat",
    "hydra-geoip.dat", "v2fly-geoip.dat", "v2fly-geoip.dat.sha256sum",
    "loyalsoldier-by.dat", "loyalsoldier-private.dat", "loyalsoldier-ru.dat",
    "escapingworm-operator-cidr.txt", "w1zardz-ru-ipv4.txt", "kyoresuas-ru-standard-ipv4.txt",
    "kyoresuas-ru-standard-ipv6.txt", "kyoresuas-services.json", "telegram-official-cidrs.txt",
    "delegated-afrinic-latest", "delegated-apnic-latest", "delegated-arin-extended-latest",
    "delegated-lacnic-latest", "delegated-ripencc-latest", "iana-ipv4-special-registry.csv",
    "iana-ipv6-special-registry.csv", "as-ip-blocks.tar.gz", "antifilter-ip.lst", "antifilter-subnet.lst",
    "geoip_RU_v38_approved_blocked_baseline.txt", "geoip_RU_v38_pinned_antifilter-ip.lst",
    "geoip_RU_v38_pinned_antifilter-ipresolve.lst", "geoip_RU_v38_pinned_antifilter-subnet.lst",
})


def required_sources(mode):
    from v42_sources import RETIRED
    return REQUIRED - RETIRED if mode == "v42" else REQUIRED


def advisory_sources(mode):
    from v42_sources import RETIRED
    return ADVISORY - RETIRED if mode == "v42" else ADVISORY


def read_provenance(path, required=REQUIRED):
    found = {}
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream, delimiter="\t")
        if reader.fieldnames != ["SOURCE", "LOCAL_FILE", "FETCH_URL", "SHA256", "BYTES", "STATUS"]:
            raise ValueError("unexpected input provenance schema")
        for row in reader:
            name = row.get("LOCAL_FILE")
            if name not in required | ADVISORY:
                continue
            if name in ADVISORY:
                if (None not in row and row["STATUS"] == "downloaded"
                        and re.fullmatch(r"[0-9a-f]{64}", row["SHA256"] or "")
                        and (row["BYTES"] or "").isdigit() and int(row["BYTES"]) > 0):
                    found[name] = int(row["BYTES"])
                continue
            if (None in row or name in found or row["STATUS"] != "downloaded"
                    or not re.fullmatch(r"[0-9a-f]{64}", row["SHA256"])
                    or not row["BYTES"].isdigit() or int(row["BYTES"]) <= 0):
                raise ValueError(f"invalid or duplicate required provenance: {name}")
            found[name] = int(row["BYTES"])
    if not required <= set(found):
        raise ValueError(f"missing required provenance: {sorted(required - set(found))}")
    return found


# Snapshot #458 retains the last known full-profile evidence for the six
# sources removed by v42. Never use it for still-active sources.
ROLLBACK_REFERENCE = Path(__file__).resolve().parent.parent / "data/v42-legacy-source-health-458.tsv"
ROLLBACK_SHA256 = "a91953f10b9ba4153ce626d020c5539393ecbfd1b206181fcd12c084efdbba31"


def read_previous(path, required, previous_manifest=None):
    retired = REQUIRED - required_sources("v42")
    if required != REQUIRED or previous_manifest is None:
        return read_provenance(path, required)
    prior = json.loads(previous_manifest.read_text(encoding="utf-8"))
    if prior.get("input_provenance_sha256") != hashlib.sha256(path.read_bytes()).hexdigest():
        raise ValueError("previous provenance does not match previous manifest")
    if prior.get("pipeline_contract") != "v42-normalized-v1" or "base_v37_sha256" in prior:
        return read_provenance(path, required)
    with path.open(encoding="utf-8", newline="") as stream:
        names = {row.get("LOCAL_FILE") for row in csv.DictReader(stream, delimiter="\t")}
    if names & retired:
        # A full-profile v42 predecessor still has its own baseline; partial
        # evidence is an error, not a reason to fall back.
        return read_provenance(path, required)
    current = read_provenance(path, required - retired)
    if hashlib.sha256(ROLLBACK_REFERENCE.read_bytes()).hexdigest() != ROLLBACK_SHA256:
        raise ValueError("pinned rollback provenance checksum mismatch")
    pinned = read_provenance(ROLLBACK_REFERENCE, retired)
    current.update({name: pinned[name] for name in retired})
    print("::notice::Legacy source health: restored six retired-source baselines from snapshot #458")
    return current


def compare(previous, current, required=REQUIRED, *, advisory=ADVISORY):
    rows = [{"file": name, "previous_bytes": previous[name], "current_bytes": current[name],
             "required": True, "needs_review": current[name] * 2 < previous[name]} for name in sorted(required)]
    for name in sorted(advisory):
        before, after = previous.get(name, 0), current.get(name, 0)
        rows.append({"file": name, "previous_bytes": before, "current_bytes": after,
                     "required": False, "needs_review": not after or after * 2 < before})
    return rows


def enforce(rows, report_only=False):
    for row in rows:
        if not row.get("required", True) and row["needs_review"]:
            print(f"::warning::Advisory source missing or below 50%: {row['file']}", flush=True)
    if any(row.get("required", True) and row["needs_review"] for row in rows) and not report_only:
        raise ValueError("required source size fell below 50% of previous release; repair or explicitly revise the source guard")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("previous", "candidate", "manifest", "dat"):
        parser.add_argument("--" + flag, type=Path, required=True)
    parser.add_argument("--previous-manifest", type=Path)
    parser.add_argument("--report-only", action="store_true")
    args = parser.parse_args()
    data = json.loads(args.manifest.read_text(encoding="utf-8"))
    candidate_sha = hashlib.sha256(args.dat.read_bytes()).hexdigest()
    if (data.get("output_sha256") != candidate_sha
            or data.get("input_provenance_sha256") != hashlib.sha256(args.candidate.read_bytes()).hexdigest()):
        raise ValueError("candidate DAT and source provenance do not match manifest")
    import os
    mode = os.environ.get("V42_PIPELINE_MODE")
    required = required_sources(mode)
    advisory = advisory_sources(mode)
    rows = compare(read_previous(args.previous, required, args.previous_manifest),
                   read_provenance(args.candidate, required), required, advisory=advisory)
    needs_review = any(row["required"] and row["needs_review"] for row in rows)
    print(json.dumps({"candidate_sha256": candidate_sha, "required_sources": len(required),
                      "advisory_sources": len(advisory),
                      "minimum": "50% of previous bytes; structural validation remains mandatory",
                      "needs_review": needs_review, "sources": rows}), flush=True)
    enforce(rows, args.report_only)


if __name__ == "__main__":
    main()
