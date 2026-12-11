#!/usr/bin/env python3
"""Read-only F-020 audit of local, pinned client inputs; no downloads or publication."""
import argparse
from datetime import datetime
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from audit_v42_ground_truth import (
    FAMILIES, difference, intersect, interval, read_list, read_panel, size, union,
)
from build_v41_overlay import parse_geoip_dat, protobuf_fields


BREAKING = "BREAKING_CONTRACT_VIOLATION"
RISK = "ROUTING_CONFLICT_RISK"
DRIFT = "ADVISORY_DRIFT"
OK = "COMPATIBLE"
LAYERS = ("artifact_transport", "binary_equivalence", "routing_boundary", "breaking_guard")
ARTIFACTS = {
    "geoip_RU.dat": ["RU", "PRIVATE"],
    "geoip_RU.srs": ["RU"],
    "geoip_PRIVATE.srs": ["PRIVATE"],
    "geoip_RU.mrs": ["RU"],
}
ROLLING = "latest-geoip-client-v41"
GEOSITE_TAG = "latest-optimized"
RIS = "v41-riswhois-inputs.tar.gz"
REPO = "SpeedeMiner/Geoip-ru-server"
SITE_REPO = "SpeedeMiner/Geosite-ru-light"
MAX_BYTES = 128 * 1024 * 1024
PRIORITY = ["PRIVATE", "DOMAIN_PROXY", "DOMAIN_DIRECT", "IP_RU", "FALLBACK_PROXY"]


def expected_contract():
    geoip_urls = [
        url for name in sorted(ARTIFACTS) for url in (
            f"https://github.com/{REPO}/releases/download/{ROLLING}/{name}",
            f"https://cdn.jsdelivr.net/gh/{REPO}@cdn/{name}",
        )
    ]
    site_names = ["geosite_RU.srs", "geosite_BLOCK.srs", "geosite_RU.mrs",
                  "geosite_BLOCK.mrs"]
    site_urls = [
        f"https://github.com/{SITE_REPO}/releases/download/{GEOSITE_TAG}/geosite_RU.dat",
        *(f"https://raw.githubusercontent.com/{SITE_REPO}/release/{n}" for n in site_names),
        *(f"https://cdn.jsdelivr.net/gh/{SITE_REPO}@release/{n}" for n in (
            "geosite_RU.dat", "geosite_RU.srs", "geosite_RU.mrs", "geosite_BLOCK.mrs")),
    ]
    assets = sorted([n for name in ARTIFACTS for n in (name, name + ".sha256sum")] + [
        "geoip_RU_v41_manifest.json", "geoip_RU_quality_report.txt",
        "geoip_RU_input_provenance.tsv", "as-ip-blocks.tar.gz", "v41-registry-inputs.tar.gz",
        "v41-upstream-inputs.tar.gz", "v41-block-inputs.tar.gz", RIS,
    ])
    return {
        "schema": 1, "rolling_tag": ROLLING, "geosite_tag": GEOSITE_TAG,
        "artifacts": ARTIFACTS, "geoip_urls": geoip_urls, "geosite_urls": sorted(site_urls),
        "geosite_categories": ["RU", "BLOCK"], "srs_version": 1, "mrs_behavior": "ipcidr",
        "geosite_mrs_behavior": "domain", "manifest_schemas": [2, 3],
        "manifest_assets": assets, "priority": PRIORITY,
    }


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)


def load_contract(path):
    document = read_json(path)
    # Canonical serialization also rejects bool/float masquerading as integer versions.
    if json.dumps(document, sort_keys=True) != json.dumps(expected_contract(), sort_keys=True):
        raise ValueError("unsupported or changed frozen contract")
    return document


def describe(path):
    digest = hashlib.sha256()
    count = 0
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            count += len(chunk)
            if count > MAX_BYTES:
                raise ValueError("asset exceeds size bound")
            digest.update(chunk)
    if not count:
        raise ValueError("empty asset")
    return {"bytes": count, "sha256": digest.hexdigest()}


def utc(value):
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|\+00:00)", value):
        raise ValueError("expected ISO-8601 UTC timestamp")
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def manifest_assets(path, contract):
    doc = read_json(path)
    schema = doc["schema"]
    if (type(schema) is not int or schema not in contract["manifest_schemas"]
            or not re.fullmatch(r"[a-f0-9]{40}", doc["source_commit"])
            or not re.fullmatch(rf"https://github\.com/{REPO}/actions/runs/[1-9]\d*",
                                doc["workflow_run"])
            or type(doc["run_attempt"]) is not int or doc["run_attempt"] < 1):
        raise ValueError("invalid release identity")
    assets = doc["assets"]
    required = set(contract["manifest_assets"]) - ({RIS} if schema == 2 else set())
    if not isinstance(assets, dict) or not required <= assets.keys():
        raise ValueError("missing required manifest assets")
    if any(name in assets for name in ("geoip_PRIVATE.mrs", "geoip_PRIVATE.mrs.sha256sum")):
        raise ValueError("forbidden PRIVATE MRS")
    for name in sorted(required):
        item = assets[name]
        if (set(item) != {"bytes", "sha256"} or type(item["bytes"]) is not int
                or not 0 < item["bytes"] <= MAX_BYTES
                or not re.fullmatch(r"[0-9a-f]{64}", item["sha256"])):
            raise ValueError("invalid asset metadata")
    return doc, sorted(assets.keys() - required)


def verify_transport(args, contract):
    if args.rolling_tag != contract["rolling_tag"] or args.geosite_tag != contract["geosite_tag"]:
        return False
    for path, key in ((args.geoip_readme, "geoip_urls"), (args.geosite_readme, "geosite_urls")):
        text = path.read_text(encoding="utf-8")
        for url in contract[key]:
            if not re.search(re.escape(url) + r'(?=[\s)"<>]|$)', text):
                return False
    return True


def geosite_markers(path):
    text = path.read_text(encoding="utf-8")
    return all(marker in text for marker in (
        "ext:geosite_RU.dat:ru", "ext:geosite_RU.dat:block",
        "behavior: domain", "format: mrs",
    ))


def as_ranges(networks):
    if not networks:
        raise ValueError("empty CIDR coverage")
    return {af: union(interval(n) for n in networks if n.version == version)
            for af, version in FAMILIES.items()}


def dat_categories(path):
    # The existing parser normalizes case; additionally require exact wire labels.
    if path.stat().st_size > MAX_BYTES:
        raise ValueError("oversize DAT")
    labels = []
    for number, wire, entry in protobuf_fields(path.read_bytes()):
        if number == 1 and wire == 2:
            labels.extend(value.decode("ascii") for n, w, value in protobuf_fields(entry)
                          if n == 1 and w == 2)
    if sorted(labels) != ["PRIVATE", "RU"]:
        raise ValueError("DAT category labels differ")
    categories = parse_geoip_dat(path)
    return {name: as_ranges(categories[name]) for name in ("RU", "PRIVATE")}


def decode_srs(binary, executable, equivalent, work):
    with binary.open("rb") as stream:
        if stream.read(4) != b"SRS\x01":
            raise ValueError("invalid SRS version/header")
    if executable:
        output = work / (binary.stem + ".json")
        subprocess.run([str(executable), "rule-set", "decompile", "--output", str(output),
                        str(binary.resolve())], check=True, capture_output=True, timeout=120)
    else:
        output = equivalent
    if output is None or output.suffix.lower() != ".json":
        raise ValueError("version-1 SRS JSON evidence required")
    read_json(output)  # Reject duplicate keys before the shared strict rule-set reader.
    return as_ranges(read_list(output))


def decode_mrs(binary, executable, equivalent, work):
    with binary.open("rb") as stream:
        if stream.read(4) != bytes.fromhex("28b52ffd"):
            raise ValueError("invalid MRS frame")
    if executable:
        output = work / "ru.mrs.txt"
        subprocess.run([str(executable), "convert-ruleset", "ipcidr", "mrs",
                        str(binary.resolve()), str(output)], check=True, capture_output=True,
                       timeout=60)
    else:
        output = equivalent
    if output is None or output.suffix.lower() not in (".txt", ".cidr", ".list"):
        raise ValueError("MRS CIDR evidence required")
    return as_ranges(read_list(output))


def overlap(left, right):
    return {af: str(size(intersect(left[af], right[af]))) for af in FAMILIES}


def parity(reference, candidate):
    return {af: {"added": str(size(difference(candidate[af], reference[af]))),
                 "removed": str(size(difference(reference[af], candidate[af])))}
            for af in FAMILIES}


def route(address, domain_proxy, domain_direct, ru, private):
    """Policy model only: flags are explicit domain matches, not live DNS or sniffing."""
    ip = ipaddress.ip_address(address) if address is not None else None

    def contains(cidrs):
        return ip is not None and any(ip in ipaddress.ip_network(cidr) for cidr in cidrs)

    if contains(private):
        return "PRIVATE"
    if domain_proxy:
        return "PROXY"
    if domain_direct or contains(ru):
        return "DIRECT"
    return "PROXY"


INPUT_ERRORS = (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError)


def audit(args):
    findings = []
    evaluated = set()
    evidence = {}

    def add(layer, code, status=BREAKING):
        findings.append({"layer": layer, "code": code, "classification": status})

    def result():
        ranking = {OK: 0, DRIFT: 1, RISK: 2, BREAKING: 3}
        layers = {}
        for layer in LAYERS:
            statuses = [x["classification"] for x in findings if x["layer"] == layer]
            layers[layer] = {
                "evaluated": layer in evaluated,
                "status": max(statuses or ([OK] if layer in evaluated else [DRIFT]),
                              key=ranking.__getitem__),
            }
        status = max((x["status"] for x in layers.values()), key=ranking.__getitem__)
        return {"schema": 1, "as_of": args.as_of, "status": status, "layers": layers,
                "findings": findings, "evidence": evidence}

    transport, formats, routing, guard = LAYERS
    evaluated.add(guard)
    try:
        cutoff = utc(args.as_of)
        contract = load_contract(args.contract)
        evidence["contract_sha256"] = describe(args.contract)["sha256"]
    except INPUT_ERRORS:
        add(guard, "CONTRACT_INVALID")
        return result()

    evaluated.add(transport)
    try:
        if not verify_transport(args, contract):
            add(transport, "TRANSPORT_DRIFT")
        if not geosite_markers(args.geosite_readme):
            add(transport, "GEOSITE_CATEGORY_OR_FORMAT_DRIFT")
        geoip_text = args.geoip_readme.read_text(encoding="utf-8")
        if "домены, которым нужен PROXY → проверенные домены DIRECT →" in geoip_text:
            add(routing, "DOCUMENTED_DOMAIN_FIRST_PRIVATE_ORDER", RISK)
    except INPUT_ERRORS:
        add(transport, "TRANSPORT_INPUT_INVALID")
    try:
        manifest, extra = manifest_assets(args.manifest, contract)
        evidence["manifest_sha256"] = describe(args.manifest)["sha256"]
        evidence["source_commit"] = manifest["source_commit"]
        if extra:
            add(transport, "ADDITIONAL_MANIFEST_ASSETS", DRIFT)
    except INPUT_ERRORS:
        add(transport, "MANIFEST_STRUCTURE")
        return result()
    try:
        for name in ("geoip_PRIVATE.mrs", "geoip_PRIVATE.mrs.sha256sum"):
            if (args.artifacts / name).exists() or (args.artifacts / name).is_symlink():
                raise ValueError("forbidden PRIVATE MRS")
        for name in sorted(ARTIFACTS):
            path = args.artifacts / name
            actual = describe(path)
            sidecar = args.artifacts / (name + ".sha256sum")
            if (actual != manifest["assets"][name]
                    or describe(sidecar) != manifest["assets"][sidecar.name]
                    or sidecar.read_bytes() != f"{actual['sha256']}  {name}\n".encode("ascii")):
                raise ValueError("client asset or checksum mismatch")
    except INPUT_ERRORS:
        add(transport, "ARTIFACT_INTEGRITY")
        return result()

    evaluated.add(formats)
    try:
        dat = dat_categories(args.artifacts / "geoip_RU.dat")
    except INPUT_ERRORS:
        add(formats, "DAT_STRUCTURE")
        return result()
    evidence["binary_decode"] = {"dat": True, "srs": False, "mrs": False}
    if not args.sing_box or not args.mihomo:
        add(formats, "UNBOUND_EQUIVALENT_EXPORTS", DRIFT)
    try:
        with TemporaryDirectory(prefix="f020-") as tmp:
            work = Path(tmp)
            ru_srs = decode_srs(args.artifacts / "geoip_RU.srs", args.sing_box,
                                args.ru_srs_json, work)
            private_srs = decode_srs(args.artifacts / "geoip_PRIVATE.srs", args.sing_box,
                                     args.private_srs_json, work)
            ru_mrs = decode_mrs(args.artifacts / "geoip_RU.mrs", args.mihomo,
                                args.ru_mrs_cidrs, work)
        evidence["binary_decode"].update(srs=bool(args.sing_box), mrs=bool(args.mihomo))
        comparisons = {"ru_srs": parity(dat["RU"], ru_srs),
                       "ru_mrs": parity(dat["RU"], ru_mrs),
                       "private_srs": parity(dat["PRIVATE"], private_srs)}
        evidence["parity"] = comparisons
        for label, comparison in comparisons.items():
            if any(int(n) for af in comparison.values() for n in af.values()):
                add(formats, "PRIVATE_PARITY" if label == "private_srs" else "RU_PARITY")
    except INPUT_ERRORS:
        add(formats, "FORMAT_INVALID")

    evaluated.add(routing)
    evidence["priority"] = PRIORITY
    private_overlap = overlap(dat["RU"], dat["PRIVATE"])
    evidence["ru_private_overlap"] = private_overlap
    if any(map(int, private_overlap.values())):
        add(routing, "PRIVATE_OVERLAP")
    try:
        hard = []
        for path in args.hard_cidrs:
            if path.suffix.lower() not in (".txt", ".cidr", ".list", ".json"):
                raise ValueError("hard exclusions must be explicit local CIDRs or JSON")
            hard.extend(read_list(path))
        hard_overlap = overlap(dat["RU"], as_ranges(hard))
        evidence["ru_hard_overlap"] = hard_overlap
        evidence["hard_input_sha256"] = sorted(describe(p)["sha256"] for p in args.hard_cidrs)
        if any(map(int, hard_overlap.values())):
            add(routing, "HARD_OVERLAP")
    except INPUT_ERRORS:
        add(routing, "HARD_INPUT_INVALID")
    try:
        panel = read_panel(args.panel)
        evidence["panel_sha256"] = describe(args.panel)["sha256"]
        evidence["panel_entries"] = len(panel)
        if any(utc(row["verified_at"]) > cutoff for row in panel):
            raise ValueError("panel observation newer than as-of")
        for expected in ("PROXY", "PRIVATE"):
            if {r["af"] for r in panel if r["expected_route"] == expected} != set(FAMILIES):
                raise ValueError("panel lacks required AF coverage")
        if not any(r["stratum"] == "GLOBAL_CDN_HARD_EXCLUDED" for r in panel):
            raise ValueError("panel lacks CDN sentinel")
        counts = {"proxy_conflicts": 0, "private_conflicts": 0, "direct_missing": 0}
        for row in panel:
            af, expected, ranges = row["af"], row["expected_route"], row["ranges"]
            d = size(intersect(ranges, dat["RU"][af]))
            p = size(intersect(ranges, dat["PRIVATE"][af]))
            if expected == "PROXY" and (d or p):
                counts["proxy_conflicts"] += 1
            elif expected == "PRIVATE" and (d or p != size(ranges)):
                counts["private_conflicts"] += 1
            elif expected == "DIRECT" and d != size(ranges):
                counts["direct_missing"] += 1
        evidence["panel_counts"] = counts
        if counts["proxy_conflicts"]:
            add(routing, "PANEL_PROXY_CONFLICT")
        if counts["private_conflicts"]:
            add(routing, "PANEL_PRIVATE_CONFLICT")
        if counts["direct_missing"]:
            add(routing, "PANEL_DIRECT_MISSING", RISK)
    except INPUT_ERRORS:
        add(routing, "PANEL_INVALID")
    return result()


def markdown(report):
    lines = ["# F-020 GeoIP / Geosite compatibility", "",
             f"As of: {report['as_of']}", f"Status: {report['status']}", "",
             "| Layer | Evaluated | Status |", "| --- | --- | --- |"]
    for layer, item in report["layers"].items():
        lines.append(f"| {layer} | {item['evaluated']} | {item['status']} |")
    lines += ["", "## Findings", ""]
    lines.extend(f"- {item['layer']}: {item['code']} ({item['classification']})"
                 for item in report["findings"])
    lines += ["", "## Aggregate evidence", "", "\x60\x60\x60json",
              json.dumps(report["evidence"], indent=2, sort_keys=True), "\x60\x60\x60", ""]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--as-of", required=True)
    parser.add_argument("--rolling-tag", required=True)
    parser.add_argument("--geosite-tag", required=True)
    for name in ("contract", "artifacts", "manifest", "geoip-readme", "geosite-readme",
                 "panel", "json-out", "md-out"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--hard-cidrs", type=Path, action="append", required=True)
    for name in ("sing-box", "mihomo", "ru-srs-json", "private-srs-json", "ru-mrs-cidrs"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--fail-on-breaking", action="store_true")
    args = parser.parse_args(argv)
    inputs = {args.contract, args.manifest, args.geoip_readme, args.geosite_readme, args.panel,
              *args.hard_cidrs, args.ru_srs_json, args.private_srs_json, args.ru_mrs_cidrs,
              args.sing_box, args.mihomo}
    resolved = {p.resolve() for p in inputs if p is not None}
    outputs = {args.json_out.resolve(), args.md_out.resolve()}
    if (len(outputs) != 2 or outputs & resolved
            or any(p.is_relative_to(args.artifacts.resolve()) for p in outputs)):
        parser.error("report outputs must be distinct and outside the audited inputs")
    report = audit(args)
    args.json_out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    args.md_out.write_text(markdown(report), encoding="utf-8")
    if any(x["code"] == "CONTRACT_INVALID" for x in report["findings"]):
        return 1
    if args.fail_on_breaking:
        if report["status"] == BREAKING:
            return 1
        if any(x["code"] == "UNBOUND_EQUIVALENT_EXPORTS" for x in report["findings"]):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
