"""Global CDN/cloud admission guard; independent admissions always win.

Inputs are local, pinned ipverse and RIS dumps. No network calls. The mask is
computed only inside the already valid legacy DIRECT output, never used to
override PRIVATE or a hard exclusion, and never adds any address.
"""
import csv
import hashlib
import ipaddress
import json
from pathlib import Path

import build_v41_overlay as b
from v41_global_infrastructure_shadow import geographic_sources, origin_evidence, classify
from v41_riswhois import digest, verify_bundle

REGISTRY = Path(__file__).resolve().parent.parent / "data/v41-global-infrastructure-asns.tsv"
POLICY = REGISTRY.with_name("geoip_RU_company_asn_policy.tsv")
BUNDLE = "v41-riswhois-inputs.tar.gz"
KEY = "global_infrastructure_guard"


def mask_digest(mask):
    payload = "".join(str(n) + "\n" for n in sorted(mask, key=lambda n: (n.version, int(n.network_address), n.prefixlen)))
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


def mask_from_evidence(legacy, geo, independent, provider, ambiguity, *, authoritative_core=False):
    """Only eligible, unprotected geographic or Hydra DIRECT coverage is denied."""
    mask = set()
    for family in (4, 6):
        for lo, hi, _, decision in classify(
                legacy, geo, {"independent": independent}, provider, ambiguity, family):
            if decision == "GEOIP_ONLY" or (authoritative_core and decision != "PRESERVE"):
                mask.update(b.networks_from_intervals([(lo, hi)], family))
    return set(b.collapse(mask))


def hydra_audit(legacy, direct, whitelist, providers, mask, data, audit_path=None, *, authoritative_core=False):
    """Measure the marginal effect relative to the old DIRECT exemption.

    All counts are address-space unions per provider; provider rows may overlap.
    Raw source overlap includes already excluded space; marginal removal does not.
    """
    def intersection(a, other):
        return b.union_networks(*(b.networks_from_intervals(
            b.intersect(b.intervals(a, v), b.intervals(other, v)), v) for v in (4, 6)))

    def stats(nets):
        return {f"ipv{v}": {"addresses": str(b.interval_size(b.intervals(nets, v))),
                            "cidrs": sum(n.version == v for n in nets)} for v in (4, 6)}

    marginal = intersection(mask, direct)
    if not authoritative_core and intersection(mask, whitelist):
        raise ValueError("global guard removed Hydra WHITELIST")
    # Audit only: the checked ranges do not create admissions or exceptions.
    # https://support.apple.com/en-ie/102266
    apns = {ipaddress.ip_network(p) for p in (
        "17.0.0.0/8", "2620:149:a44::/48", "2403:300:a42::/48",
        "2403:300:a51::/48", "2a01:b740:a42::/48")}
    with (data / "v41-routing-fixtures.tsv").open() as stream:
        golden = {ipaddress.ip_network(row["address"]) for row in
                  csv.DictReader(stream, delimiter="\t") if row["expected"] == "DIRECT"
                  and row["evidence_type"] != "SNAPSHOT_POLICY"}
    checked = golden if authoritative_core else (apns | golden)
    if intersection(marginal, checked):
        raise ValueError("Hydra DIRECT global guard overlaps APNs or DIRECT golden fixture; review required")
    old = b.subtract_networks(legacy, b.subtract_networks(mask, marginal))
    new = b.subtract_networks(legacy, mask)
    report = {"whitelist_role": ("advisory-no-admission" if authoritative_core
                                 else "unchanged-independent-routing-intent"),
              "apns_removed": stats(intersection(marginal, apns)),
              "golden_direct_removed": stats(intersection(marginal, golden)),
              "before_ru": stats(old), "after_ru": stats(new),
              "marginal_removed": stats(marginal), "providers": {}}
    rows = []
    for name, nets in [*sorted(providers.items()), ("ALL_GLOBAL_UNION", b.union_networks(*providers.values()))]:
        raw = intersection(direct, nets)
        eligible = intersection(raw, old)
        removed = intersection(marginal, nets)
        retained = b.subtract_networks(eligible, removed)
        white = intersection(whitelist, nets)
        groups = {"direct_raw_overlap": raw, "direct_previous_ru_overlap": eligible,
                  "direct_removed": removed, "direct_retained": retained,
                  "whitelist_raw_overlap": white,
                  "whitelist_previous_ru_overlap": intersection(white, old)}
        report["providers"][name] = {key: stats(value) for key, value in groups.items()}
        for key, value in groups.items():
            for n in sorted(value, key=lambda n: (n.version, int(n.network_address), n.prefixlen)):
                rows.append((name, n.version, str(n), str(n.num_addresses), key))
    if audit_path is not None:
        audit_path = Path(audit_path)
        audit_path.parent.mkdir(parents=True, exist_ok=True)
        with audit_path.open("w", newline="") as stream:
            writer = csv.writer(stream, delimiter="\t")
            writer.writerow(["provider", "family", "cidr", "addresses", "decision"])
            writer.writerows(rows)
        audit_path.with_suffix(".json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


def compute(legacy, independent, root, ris_dir, registry=REGISTRY, *,
            audit_path=None, normalized_geo=None, authoritative_core=False, policy_path=None,
            engine="python", bgp_index_dir=None):
    """M = (G ∩ B) \\ A, with visible equal/more-specific origin protection.

    Current builds use the checkout policy. Historical audits must explicitly
    supply the policy from the same pinned source commit as their RIS bundle.
    """
    root, ris_dir = Path(root), Path(ris_dir)
    meta_bound = verify_bundle(ris_dir / BUNDLE)
    if meta_bound != json.loads((ris_dir / 'riswhois-manifest.json').read_text()):
        raise ValueError('RIS manifest differs from retained bundle')
    if meta_bound['ipverse_sha256'] != digest(root / 'as-ip-blocks.tar.gz'):
        raise ValueError('RIS bundle refers to a different ipverse input')
    policy_path = POLICY if policy_path is None else Path(policy_path)
    if meta_bound['policy_sha256'] != digest(policy_path):
        raise ValueError('RIS bundle refers to a different corporate policy')
    # Advisory duplicates never decide an active deny mask. Shadow reports may
    # still inspect them. Frozen production 458 replay enforces zero byte diff.
    # Authoritative admission has no legacy geographic inputs. Both the
    # builder and independent verifiers must avoid retired DAT files.
    if authoritative_core:
        geo = {}
    elif normalized_geo is not None:
        geo = dict(normalized_geo)
    else:
        geo = geographic_sources(root, include_advisory=False)
    hydra = b.parse_hydra_direct_whitelist(root / "hydra-geoip.dat")
    direct, whitelist = hydra["hydra-direct"], hydra["hydra-whitelist"]
    geo["hydra-direct:hydra-geoip.dat:DIRECT"] = direct
    if not authoritative_core:
        # WHITELIST keeps its previous explicit admission role in legacy mode.
        independent = b.union_networks(independent, whitelist)
    with (root / 'geoip_RU_input_provenance.tsv').open() as stream:
        provenance = list(csv.DictReader(stream, delimiter='\t'))
    names = {label.split(':')[1] for label in geo}
    for name in names:
        rows = [row for row in provenance if row['LOCAL_FILE'] == name]
        if len(rows) != 1 or rows[0]['STATUS'] != 'downloaded' or rows[0]['SHA256'] != digest(root / name):
            raise ValueError('global guard geographic input is not bound: ' + name)
    providers, owners, ambiguity, diagnostics, meta = origin_evidence(
        root / "as-ip-blocks.tar.gz", registry, legacy, ris_dir, active=True,
        engine=engine, bgp_index_dir=bgp_index_dir,
        **({"scoped": True} if normalized_geo is not None or authoritative_core else {}))
    global_union = b.union_networks(*providers.values())
    # classify excludes un-attributed v37 contributions instead of guessing
    # they are geographic. The independent union includes literal overrides.
    mask = mask_from_evidence(legacy, geo, independent, global_union, ambiguity,
                              authoritative_core=authoritative_core)
    hydra_report = hydra_audit(legacy, direct, whitelist, providers, mask, registry.parent,
                               audit_path, authoritative_core=authoritative_core)
    for family in (4, 6):
        if b.intersect(b.intervals(mask, family), b.intervals(independent, family)):
            raise ValueError("global guard intersects independent admission")
    # Fail-open per RIS family: unavailable RIS input adds no origin evidence;
    # pinned ipverse still supplies the existing guard inventory.
    record = {
        "schema": 2, "mode": "DENY_GEOIP_OR_HYDRA_DIRECT_ONLY",
        "hydra_direct_audit": hydra_report,
        "registry_sha256": digest(registry),
        "ipverse_sha256": digest(root / "as-ip-blocks.tar.gz"),
        "ris_inputs_sha256": digest(ris_dir / BUNDLE),
        "ris_sources": meta["sources"],
        "mask_sha256": mask_digest(mask),
        "removed_addresses": {f"ipv{v}": str(b.interval_size(b.intervals(mask, v))) for v in (4, 6)},
        "removed_cidrs": {f"ipv{v}": sum(n.version == v for n in mask) for v in (4, 6)},
    }
    return mask, record


def verify(legacy, independent, actual, root, ris_dir, record, *,
           unobserved_record=None, extra_protected=(), authoritative_core=False,
           engine="python", bgp_index_dir=None):
    mask, expected_record = compute(legacy, independent, root, ris_dir,
                                    authoritative_core=authoritative_core,
                                    engine=engine, bgp_index_dir=bgp_index_dir)
    if expected_record != record:
        raise ValueError("global guard manifest differs from pinned inputs")
    expected = set(b.collapse(b.subtract_networks(legacy, mask)))
    if unobserved_record is not None:
        from v41_unobserved_ipv6_guard import compute as compute_unobserved
        unobserved_mask, expected_unobserved = compute_unobserved(
            expected, set(independent) | set(extra_protected), root, ris_dir,
            engine=engine, bgp_index_dir=bgp_index_dir)
        if expected_unobserved != unobserved_record:
            raise ValueError("unobserved IPv6 guard manifest differs from pinned inputs")
        expected = b.subtract_networks(expected, unobserved_mask)
        mask |= unobserved_mask
    for family in (4, 6):
        if b.intervals(expected, family) != b.intervals(actual, family):
            raise ValueError(f"global guard IPv{family} exact coverage mismatch")
    return mask


def write_mask(path, mask):
    path.write_text("".join(str(n) + "\n" for n in sorted(mask, key=lambda n: (n.version, int(n.network_address), n.prefixlen))), encoding="ascii")
