"""Offline v42 shadow. Run from the prepared v41 replay root in an empty netns."""
import csv
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import resource
import shlex
import shutil
import subprocess
import sys
import time
from bisect import bisect_right

import build_v41_overlay as policy
from v42_legacy_compat import run
from v42_normalized_inputs import NormalizedInputs

BASE = "e6b0a8b8b8dab73b04571afafbeb847114700ca590526df711bd138d996973ec"
CLIENTS = {
    "geoip_RU.dat": (440553, "6ca942f3dd9d25bf968404ea1a0ed126fd19e0fcb3bcb2ac6b6ef71917d02a4f"),
    "geoip_RU.srs": (121492, "5efe8417044f3c1a760279e7dfd42dccffeffe6615d3c481813612de6ec8fcdc"),
    "geoip_PRIVATE.srs": (228, "b9ea6381ea61e286298aea76c10cb85a252ff0d20c49d6de3527be1353c107c4"),
    "geoip_RU.mrs": (139954, "d30d5d6e1e5d5966c192985fedcc82ba646141ba76799859f71bcd24d5c93e86"),
}
FIELDS = ("CIDR FAMILY ADDRESSES OLD_PRESENT NEW_PRESENT SOURCE_IDS TRUSTED "
          "ADDITIONAL_QUORUM RIR_RU REGIONAL_ASN CORPORATE_CLASS STATIC_OVERRIDE "
          "PRIVATE LEGACY_BLOCK EFFECTIVE_BLOCK GLOBAL_GUARD DECISION_STAGE DECISION_REASON").split()
SCRIPT = Path(__file__).resolve()
ENV = os.environ


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write_sets(groups):
    for name, nets in groups.items():
        with Path(name).open("w") as stream:
            stream.writelines(f"{n}\n" for n in nets)


def read(path):
    with path.open() as stream:
        return {ipaddress.ip_network(line.strip()) for line in stream if line.strip()}


def command(prefix):
    # Reuse the exact offline argument lists. Never evaluate arbitrary shell.
    text = SCRIPT.with_name("replay_v41_offline.sh").read_text().replace("\\\n", " ")
    line, = [s for s in text.splitlines() if s.startswith(prefix)]
    return [os.path.expandvars(arg) for arg in shlex.split(line)]


def worker(mode):
    ENV["V42_PIPELINE_MODE"] = "v42" if mode == "single" else "legacy"
    if mode != "single":
        ENV["RETENTION_TABLE"] = ".github/data/v41-legacy-retention.tsv"
    started = time.monotonic()
    builder = command('"$OFFLINE_TOOLS/geoip-direct')
    if mode == "A":
        subprocess.run(builder, check=True, timeout=600)
    else:
        subprocess.run([builder[0], "extract", ".", "normalized"], check=True, timeout=300)
    sys.argv = command("python3 .github/scripts/build_v42_policy.py")[1:]
    if mode == "A":
        status = policy.main(observe=write_sets)
    elif mode == "single":
        from build_v42_policy import main as single_pass_main
        ENV["V42_PIPELINE_MODE"] = "v42"
        status = single_pass_main(observe=write_sets)
    else:
        status = run(write_sets)
    if status:
        raise RuntimeError(status)
    policy_seconds = time.monotonic() - started
    for name in ("srs", "mrs"):
        subprocess.run(command(f"python3 .github/scripts/build_v41_{name}.py"), check=True, timeout=300)
    metrics = {"policy_s": round(policy_seconds, 3),
               "wall_s": round(time.monotonic() - started, 3),
               "peak_kib": max(resource.getrusage(who).ru_maxrss for who in
                               (resource.RUSAGE_SELF, resource.RUSAGE_CHILDREN))}
    Path("timing.json").write_text(json.dumps(metrics))


def stats(rows):
    result = {"sha256": digest("".join(f"{n}\n" for n in rows).encode())}
    for v in (4, 6):
        family = [n for n in rows if n.version == v]
        result[str(v)] = [len(family), sum(n.num_addresses for n in family)]
    return result


def compare(old, new):
    a, b = policy.collapse(old), policy.collapse(new)
    gone = policy.subtract_networks(a, b) if a != b else set()
    gained = policy.subtract_networks(b, a) if a != b else set()
    return {"old": stats(a), "new": stats(b), "removed": stats(policy.collapse(gone)),
            "added": stats(policy.collapse(gained))}, gone, gained


def require_equal(errors):
    if errors:
        raise ValueError(f"shadow mismatch: {errors}")


def raw_check(a, b, out, errors):
    reader = NormalizedInputs(b / "normalized")
    raw = {}
    files = set((a / "raw").iterdir())
    for (source, cat), item in reader.index.items():
        if source == "private":
            continue
        file = a / "raw" / (source + "-" + digest(cat.encode()))
        files.remove(file)
        key = source + "/" + cat
        nets = reader.load(source, cat)
        # Reference trie output and normalized streams are both sorted, minimal.
        left = file.read_bytes()
        right = "".join(f"{n}\n" for n in nets).encode()
        if left == right:
            data = stats(nets)
            empty = stats([])
            raw[key] = dict(old=data, new=data, removed=empty, added=empty)
        else:
            raw[key], gone, gained = compare(read(file), nets)
            if gone or gained:
                errors.append(key)
    require_equal(files)
    (out / "raw.json").write_text(json.dumps(raw, sort_keys=True))
    result = {}
    for side in ("old", "new", "removed", "added"):
        # P00 counts per-source records, not a union across categories.
        data = {k: row[side] for k, row in raw.items()}
        result[side] = {"sha256": digest(json.dumps(data, sort_keys=True).encode())}
        for v in ("4", "6"):
            result[side][v] = [sum(row[v][i] for row in data.values()) for i in (0, 1)]
    print("RAW", len(raw), "including", sum(k.endswith("/text") for k in raw), "text")
    return result


def differences(path, changes, root):
    unexplained = 0
    with path.open("w", newline="") as f:
        writer = csv.writer(f, delimiter="\t", lineterminator="\n")
        writer.writerow(FIELDS)
        if not changes:
            return 0
        names = "P02 P03 rir P04 core shared cloud byoip static P01 legacy P08 P10 P09 P11 P07".split()
        layers = {name: read(root / name) for name in names}
        reader = NormalizedInputs(root / "normalized")
        from v42_geoip_admission import classify
        for key in reader.index:
            if classify(*key) in {"trusted", "grimbird", "davoyan"}:
                layers["/".join(key)] = reader.load(*key)
        for version in (4, 6):
            ranges = {k: policy.intervals(nets, version) for k, nets in layers.items()}
            cuts = sorted({x for group in ranges.values() for lo, hi in group for x in (lo, hi + 1)})
            starts = {k: [lo for lo, hi in group] for k, group in ranges.items()}
            for stage, added, net in changes:
                if net.version != version:
                    continue
                lo, hi = int(net.network_address), int(net.broadcast_address)
                edges = [lo] + cuts[bisect_right(cuts, lo):bisect_right(cuts, hi)] + [hi + 1]
                for first, end in zip(edges, edges[1:]):
                    flags = {}
                    for k, spans in ranges.items():
                        index = bisect_right(starts[k], first) - 1
                        flags[k] = int(index >= 0 and spans[index][1] >= first)
                    corp = ",".join(k for k in ("core", "shared", "cloud", "byoip") if flags[k])
                    ids = ",".join(k for k in layers if flags[k] and ("/" in k or k in {"rir", "P04", "P07"}))
                    explained = (stage == "single" and added and flags["legacy"]
                                 and any(flags[k] for k in ("P02", "P03", "P04"))
                                 and not any(flags[k] for k in ("P01", "P08", "P09", "P10", "P11", "P07")))
                    if not explained:
                        unexplained += end - first
                    for n in policy.collapse(policy.networks_from_intervals([(first, end-1)], version)):
                        writer.writerow([str(n), version, n.num_addresses, int(not added), int(added), ids,
                                         flags["P02"], flags["P03"], flags["rir"], flags["P04"], corp,
                                         flags["static"], flags["P01"], flags["legacy"], flags["P08"],
                                         flags["P10"], stage, "legacy-only carve" if explained else "unexplained"])
    return unexplained


def prepare(root):
    root.mkdir()
    shutil.copytree(".github", root / ".github")
    outputs = {"OUTPUT_FILE", "V41_OUTPUT_FILE", "V41_MANIFEST", "CATEGORY_FILE",
               "SOURCE_FILE", "SOURCE_COUNTS", "QUALITY_REPORT", "CATEGORY_AUDIT",
               "PROVENANCE_FILE", "V41_QUALITY_REPORT", "V41_METRICS", "V41_BLOCKED_FILE",
               "V41_PREFIX_PROVENANCE", "V41_BLOCKED_PROVENANCE"}
    for name, value in ENV.items():
        if name in outputs or not value or "/" in value or len(value) > 250:
            continue
        path = Path(value)
        if path.is_file():
            shutil.copyfile(path, root / path)
    for path in Path(".").glob("*.tar.gz"):
        if not (root / path).exists():
            shutil.copyfile(path, root / path)


def carve_audit(root):
    """Partition the actual v37 loss by first later stage that masks it."""
    loss = policy.subtract_networks(read(root / "P05"), read(root / "P06"))
    result = {"initial": stats(policy.collapse(loss))}
    for key in ("P07", "P08", "P09", "P10", "P11"):
        remaining = policy.subtract_networks(loss, read(root / key))
        result[key] = stats(policy.collapse(policy.subtract_networks(loss, remaining)))
        loss = remaining
    result["remaining"] = stats(policy.collapse(loss))
    return result


def shadow(out, reference, pinned):
    out.mkdir()
    work = out.parent / (out.name + "-work")
    work.mkdir()
    a, b, single = [work / mode for mode in ("A", "B", "single")]
    timing = {}
    for root in (a, b, single):
        prepare(root)
        subprocess.run([sys.executable, SCRIPT, "worker", root.name], cwd=root, check=True, timeout=900)
        timing[root.name] = json.loads((root / "timing.json").read_text())
        print("BENCH", root.name, timing[root.name], flush=True)
        if root != a and (root / ENV["OUTPUT_FILE"]).exists():
            raise ValueError("candidate wrote legacy base")
    subprocess.run([reference, "-test.run=^TestShadowReference$", "-test.v"], cwd=a,
                   env=dict(ENV, V42_REFERENCE="1"), check=True, timeout=600)
    errors, changes, report = [], [], {}
    report["P00"] = raw_check(a, b, out, errors)
    baseline = a / ENV["OUTPUT_FILE"]
    decoded = policy.parse_geoip_dat(baseline)
    virtual = policy.encode_geoip({"PRIVATE": read(b / "P01"), "RU": read(b / "P06")})
    print("BASE", digest(baseline.read_bytes()), digest(virtual))
    expected = policy.subtract_networks(read(b / "P02") | read(b / "P04"), read(b / "P01"))
    if read(single / "P03") or policy.collapse(expected) != policy.collapse(read(single / "P06")):
        errors.append("unexpected reduced pre-overlay set")
    if baseline.read_bytes() != virtual or (pinned and digest(virtual) != BASE):
        errors.append("baseline bytes")
    for i in range(1, 13):
        key = f"P{i:02d}"
        if i == 6:
            old = decoded["RU"]
        elif i == 1:
            old = decoded["PRIVATE"]
            if old != read(a / key):
                errors.append("reference PRIVATE")
        else:
            old = read(a / key)
        report[key], gone, gained = compare(old, read(b / key))
        if gone or gained:
            errors.append(key)
            changes.extend((key, False, n) for n in gone)
            changes.extend((key, True, n) for n in gained)
    hashes = {}
    single_hashes = {}
    for name, expected in CLIENTS.items():
        left, right = (a / name).read_bytes(), (b / name).read_bytes()
        hashes[name] = [len(left), digest(left), len(right), digest(right)]
        candidate = (single / name).read_bytes()
        single_hashes[name] = [len(candidate), digest(candidate)]
        if left != candidate:
            errors.append("single-pass bytes: " + name)
        if left != right or left != Path(name).read_bytes() or (pinned and (len(left), digest(left)) != expected):
            errors.append(name)
    report["P13"] = {}
    for category in ("RU", "PRIVATE"):
        report["P13"][category], gone, gained = compare(
            policy.parse_geoip_dat(a / "geoip_RU.dat")[category],
            policy.parse_geoip_dat(b / "geoip_RU.dat")[category])
        if gone or gained:
            errors.append(category)
    for key, value in report.items():
        print("CHECK", key, json.dumps(value))
    unexplained = differences(out / "v42-legacy-reconstruction-diff.tsv", changes, b)
    delta, gone, gained = compare(read(b / "P12"), read(single / "P12"))
    diagnostic = [("single", True, n) for n in gained] + [("single", False, n) for n in gone]
    unknown = differences(out / "v42-single-pass-delta.tsv", diagnostic, b)
    carve = carve_audit(b)
    print("CARVE", {key: [v["4"][1], v["6"][1]] for key, v in carve.items()})
    summary = {"carve": carve, "points": report, "clients": hashes, "single_clients": single_hashes,
               "timing": timing, "single": delta,
               "single_unexplained": unknown, "unexplained": unexplained, "errors": errors,
               "review_date": ENV["V41_REVIEW_AS_OF"], "base_sha256": digest(virtual)}
    (out / "summary.json").write_text(json.dumps(summary, indent=2))
    print("CLIENTS", hashes)
    print("DELTA", delta, "unexplained", unknown, "parity unexplained", unexplained)
    with (out / "v42-single-pass-delta.tsv").open() as stream:
        counts = {}
        for row in csv.DictReader(stream, delimiter="\t"):
            key = tuple(row[k] for k in ("FAMILY", "TRUSTED", "ADDITIONAL_QUORUM", "REGIONAL_ASN",
                                         "CORPORATE_CLASS", "STATIC_OVERRIDE", "DECISION_REASON"))
            counts[key] = counts.get(key, 0) + int(row["ADDRESSES"])
        print("LAYERS", counts)
    shutil.rmtree(work)
    if unknown or gone or gained:
        errors.append("nonzero single-pass delta")
    require_equal(errors)


if __name__ == "__main__":
    if sys.argv[1] == "worker":
        worker(sys.argv[2])
    else:
        _, env_path, parent, output, binary, snapshot = sys.argv
        if os.getuid() == 0 or os.readlink("/proc/self/ns/net") == parent:
            raise RuntimeError("non-root offline namespace required")
        for record in Path(env_path).read_bytes().split(b"\0"):
            if record:
                key, value = record.decode().split("=", 1)
                ENV[key] = value
        ENV["TZ"] = "UTC"
        shadow(Path(output), binary, snapshot == "post72")
