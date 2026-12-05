"""Global CDN/cloud admission guard; independent admissions always win.

Inputs are local, pinned ipverse and RIS dumps. No network calls. The mask is
computed only inside the already valid legacy DIRECT output, never used to
override PRIVATE or a hard exclusion, and never adds any address.
"""
import csv
import hashlib
import json
from pathlib import Path

import build_v41_overlay as b
from v41_global_infrastructure_shadow import geographic_sources, origin_evidence, classify
from v41_riswhois import digest, verify_bundle

REGISTRY = Path(__file__).resolve().parent.parent / "data/v41-global-infrastructure-asns.tsv"
BUNDLE = "v41-riswhois-inputs.tar.gz"
KEY = "global_infrastructure_guard"


def mask_digest(mask):
    payload = "".join(str(n) + "\n" for n in sorted(mask, key=lambda n: (n.version, int(n.network_address), n.prefixlen)))
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


def compute(legacy, independent, root, ris_dir, registry=REGISTRY):
    """M = (G ∩ B) \\ A, with visible equal/more-specific origin protection."""
    root, ris_dir = Path(root), Path(ris_dir)
    meta_bound = verify_bundle(ris_dir / BUNDLE)
    if meta_bound != json.loads((ris_dir / 'riswhois-manifest.json').read_text()):
        raise ValueError('RIS manifest differs from retained bundle')
    if meta_bound['ipverse_sha256'] != digest(root / 'as-ip-blocks.tar.gz'):
        raise ValueError('RIS bundle refers to a different ipverse input')
    if meta_bound['policy_sha256'] != digest(Path(__file__).resolve().parent.parent / 'data/geoip_RU_company_asn_policy.tsv'):
        raise ValueError('RIS bundle refers to a different corporate policy')
    geo = geographic_sources(root)
    with (root / 'geoip_RU_input_provenance.tsv').open() as stream:
        provenance = list(csv.DictReader(stream, delimiter='\t'))
    names = {label.split(':')[1] for label in geo}
    for name in names:
        rows = [row for row in provenance if row['LOCAL_FILE'] == name]
        if len(rows) != 1 or rows[0]['STATUS'] != 'downloaded' or rows[0]['SHA256'] != digest(root / name):
            raise ValueError('global guard geographic input is not bound: ' + name)
    providers, owners, ambiguity, diagnostics, meta = origin_evidence(
        root / "as-ip-blocks.tar.gz", registry, legacy, ris_dir, active=True)
    global_union = b.union_networks(*providers.values())
    # classify excludes un-attributed v37 contributions instead of guessing
    # they are geographic. The independent union includes literal overrides.
    mask = set()
    for family in (4, 6):
        for lo, hi, _, decision in classify(
                legacy, geo, {"independent": independent}, global_union, ambiguity, family):
            if decision == "GEOIP_ONLY":
                mask.update(b.networks_from_intervals([(lo, hi)], family))
    mask = set(b.collapse(mask))
    for family in (4, 6):
        if b.intersect(b.intervals(mask, family), b.intervals(independent, family)):
            raise ValueError("global guard intersects independent admission")
    # Fail-open per RIS family: unavailable RIS input adds no origin evidence;
    # pinned ipverse still supplies the existing guard inventory.
    record = {
        "schema": 1, "mode": "DENY_GEOIP_ONLY",
        "registry_sha256": digest(registry),
        "ipverse_sha256": digest(root / "as-ip-blocks.tar.gz"),
        "ris_inputs_sha256": digest(ris_dir / BUNDLE),
        "ris_sources": meta["sources"],
        "mask_sha256": mask_digest(mask),
        "removed_addresses": {f"ipv{v}": str(b.interval_size(b.intervals(mask, v))) for v in (4, 6)},
        "removed_cidrs": {f"ipv{v}": sum(n.version == v for n in mask) for v in (4, 6)},
    }
    return mask, record


def verify(legacy, independent, actual, root, ris_dir, record):
    mask, expected_record = compute(legacy, independent, root, ris_dir)
    if expected_record != record:
        raise ValueError("global guard manifest differs from pinned inputs")
    expected = b.subtract_networks(legacy, mask)
    for family in (4, 6):
        if b.intervals(expected, family) != b.intervals(actual, family):
            raise ValueError(f"global guard IPv{family} exact coverage mismatch")
    return mask


def write_mask(path, mask):
    path.write_text("".join(str(n) + "\n" for n in sorted(mask, key=lambda n: (n.version, int(n.network_address), n.prefixlen))), encoding="ascii")
