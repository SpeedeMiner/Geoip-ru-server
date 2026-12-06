"""Reconcile normalized streams with raw input hashes and retained audit tables."""
import csv
import hashlib
import json
import os
from pathlib import Path

from v41_diagnostic_sources import STATUS, verify_unavailable_file
from v42_geoip_admission import classify, validate_masks
from v42_normalized_inputs import NormalizedInputs

FILES = {
    "hydra": "hydra-geoip.dat",
    "grimbird": "grimbird-geoip.dat",
    "digne": "digne-geoip.dat",
    "davoyan": "davoyan-geoip.dat",
    "kirill": "kirill-geoip.dat",
    "golukon": "golukon-geoip.dat",
    "v2fly": "v2fly-geoip.dat",
    "loyalsoldier": "loyalsoldier-ru.dat",
    "loyalsoldier-by": "loyalsoldier-by.dat",
    "loyalsoldier-private": "loyalsoldier-private.dat",
    "hxehex-whitelist": "hxehex-cidrwhitelist.txt",
    "w1zardz-ru": "w1zardz-ru-ipv4.txt",
    "iana-non-global": "geoip_RU_iana_non_global_prefixes.txt",
    "iana-global-exceptions": "geoip_RU_iana_global_exceptions.txt"
}


def reports(directory):
    reader = NormalizedInputs(directory)
    inputs = json.loads((reader.root / "manifest.json").read_bytes())["inputs"]
    sources = {row["source_id"]: row for row in inputs}
    if sources.keys() - FILES.keys():
        raise ValueError("unknown normalized source")
    for name, filename in FILES.items():
        if name not in sources:
            if name not in {"digne", "kirill", "golukon", "hxehex-whitelist"}:
                raise ValueError("missing required source " + name)
            with open(os.environ["INPUT_PROVENANCE"], encoding="utf-8") as stream:
                row, = [r for r in csv.DictReader(stream, delimiter="\t") if r["LOCAL_FILE"] == filename]
            if row["STATUS"] != STATUS:
                raise ValueError("missing downloaded source")
            verify_unavailable_file(filename, row["SOURCE"], row["FETCH_URL"], row["SHA256"], row["BYTES"])
            continue
        item = sources[name]
        if hashlib.sha256(Path(filename).read_bytes()).hexdigest() != item["input_sha256"] or item["invalid"]:
            raise ValueError("invalid raw input or checksum: " + filename)
    required = {("v2fly", c) for c in ("ru", "by", "kz")} | {
        ("loyalsoldier", "ru"), ("loyalsoldier-by", "by"), ("loyalsoldier-private", "private"),
        ("davoyan", "ru"), ("hydra", "direct"), ("hydra", "whitelist")}
    active = set()
    counts = ["source_id\tcategories\tcidrs\tskipped\tinvalid"]
    audit = ["source_id\traw_category_json\tbefore\tafter"]
    for name, item in sorted(sources.items()):
        rows = sorted((cat, row) for (src, cat), row in reader.index.items() if src == name)
        total = 0
        for cat, row in rows:
            before, after = [sum(f["cidrs"] for f in row[stage].values()) for stage in ("before", "after")]
            total += before
            label = json.dumps(cat, ensure_ascii=False).replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
            audit.append(f"{name}\t{label}\t{before}\t{after}")
        counts.append(f"{name}\t{len(rows)}\t{total}\t{item['skipped']}\t{item['invalid']}")
    for filename, lines in (("source-counts.tsv", counts), ("category-audit.tsv", audit)):
        if (reader.root / filename).read_bytes() != ("\n".join(lines) + "\n").encode():
            raise ValueError("inconsistent normalized audit: " + filename)
    for key, row in reader.index.items():
        nets = reader.load(*key)
        source, category = key
        if not nets:
            continue
        role = classify(*key)
        if role and role != "private":
            validate_masks(row)
        active.add(source)
        required.discard((source, category.strip().lower()))
        for family in ("ipv4", "ipv6"):
            pre, post = row["before"][family], row["after"][family]
            if source != "private" and (pre["cidrs"] < post["cidrs"] or int(pre["addresses"]) < int(post["addresses"])):
                raise ValueError("inconsistent normalized counts")
    if required or active != set(sources) | {"private"}:
        raise ValueError(f"incomplete normalized categories: {required}")
    return {"SOURCE_COUNTS": (reader.root / "source-counts.tsv").read_bytes(),
            "CATEGORY_AUDIT": (reader.root / "category-audit.tsv").read_bytes(),
            "SOURCE_FILE": "".join(f"{s}\t{r['input_sha256']}\n" for s, r in sorted(sources.items())).encode()}


if __name__ == "__main__":
    for key, data in reports(os.environ["NORMALIZED_DIR"]).items():
        Path(os.environ[key]).write_bytes(data)
