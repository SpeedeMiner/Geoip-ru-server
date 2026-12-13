"""v42 independent ASN admission; SHARED_INFRA is classification, not authority."""
from pathlib import Path
import ipaddress
import re

from build_company_asn_prefix_classes_v41 import read_company_registry, read_policy, sha256
from build_company_asn_prefixes import read_rir_ru_asns
from v41_static_overrides import read_overrides

DATA = Path(__file__).resolve().parent.parent / "data"
SELECTED = "geoip_RU_BY_KZ_asn_bgp_prefixes.txt"
RU_ASNS = "geoip_RU_registered_asns.txt"
BY_KZ_ASNS = "geoip_BY_KZ_registered_asns.txt"
ROLE = "classification-only-v1"
ASN = re.compile(r"\bAS(\d+)\b")


def partition(path, policy, regional_asns, static):
    """Use exact origin labels, never countryCode or company affiliation as region."""
    regional, core, cloud, selected = set(), set(), set(), set()
    shared = {}
    eligible_asns = regional_asns | policy.keys()
    for number, line in enumerate(Path(path).read_text(encoding="utf-8-sig").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        prefix, sep, labels = line.partition("#")
        net = ipaddress.ip_network(prefix.strip(), strict=True)
        origins = {int(value) for value in ASN.findall(labels)}
        if not sep or not origins or net.prefixlen == 0 or net in selected:
            raise ValueError(f"invalid or duplicate selected origin at {path}:{number}")
        selected.add(net)
        if origins & regional_asns:
            regional.add(net)
        for asn in origins & policy.keys():
            row = policy[asn]
            if row["class"] == "CORE_CORPORATE":
                core.add(net)
            elif "LOCAL_CLOUD" in row["note"].split("; "):
                cloud.add(net)
            else:
                shared.setdefault(asn, set()).add(net)
        if origins.isdisjoint(eligible_asns) and net not in static:
            raise ValueError(f"unattributed selected origin at {path}:{number}")
    if not selected or not static <= selected:
        raise ValueError("selected-origin evidence empty or missing reviewed static pin")
    return {"regional": regional, "core": core, "cloud": cloud, "static": static,
            "ordinary_shared": shared, "selected": selected,
            "admitted": regional | core | cloud | static}


def read_inputs(root, data=DATA, *, selected=None):
    root, data = Path(root), Path(data)
    paths = {
        "selected_origins": Path(selected) if selected is not None else root / SELECTED,
        "rir_ru_asns": root / RU_ASNS, "rir_by_kz_asns": root / BY_KZ_ASNS,
        "company_registry": data / "geoip_RU_company_asns.tsv",
        "company_policy": data / "geoip_RU_company_asn_policy.tsv",
        "static_overrides": data / "v41-static-overrides.tsv",
    }
    policy = read_policy(paths["company_policy"], read_company_registry(paths["company_registry"]))
    regional = read_rir_ru_asns(paths["rir_ru_asns"]) | read_rir_ru_asns(paths["rir_by_kz_asns"], label="RIR-BY/KZ")
    static = {ipaddress.ip_network(value) for value in read_overrides(paths["static_overrides"])}
    result = partition(paths["selected_origins"], policy, regional, static)
    result["policy"] = policy
    result["binding"] = {"role": ROLE, "input_sha256": {key: sha256(path) for key, path in paths.items()}}
    return result


def verify_inputs(root, manifest, data=DATA):
    evidence = read_inputs(root, data)
    if manifest.get("shared_infra_admission") != evidence["binding"]:
        raise ValueError("v42 shared classification/independent origin input binding mismatch")
    return evidence


def classification_rows(evidence, final):
    """Only surviving DIRECT space receives classification; no admission side effects."""
    import build_v41_overlay as b
    result = []
    final_iv = {v: b.intervals(final, v) for v in (4, 6)}
    for asn, nets in sorted(evidence["ordinary_shared"].items()):
        for v in (4, 6):
            overlap = b.intersect(b.intervals(nets, v), final_iv[v])
            for net in b.networks_from_intervals(overlap, v):
                result.append({"source_id": "shared-infrastructure-classification",
                               "category": "SHARED_INFRA classification-only",
                               "service": evidence["policy"][asn]["group"],
                               "tier": "", "asn_list": f"AS{asn}", "domains": "", "prefix": str(net)})
    return result
