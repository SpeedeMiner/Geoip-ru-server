import gzip
import hashlib
import ipaddress
import json
import tempfile
import unittest
from pathlib import Path

from v42_normalized_inputs import NormalizedInputs


class ContractTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        data = gzip.compress(b"10.0.0.0/8\n")
        stats = {"ipv4": {"cidrs": 1, "addresses": "16777216"},
                 "ipv6": {"cidrs": 0, "addresses": "0"}}
        rows = []
        for source, cat, name in [
            ("private", "PRIVATE", "private.cidr.gz"),
            ("test", "RU", "test/c-" + hashlib.sha256(b"RU").hexdigest() + ".cidr.gz"),
        ]:
            path = self.root / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(data)
            rows.append(dict(source_id=source, raw_category=cat, path=name,
                             normalized_sha256=hashlib.sha256(data).hexdigest(),
                             before=stats, after=stats))
        self.doc = dict(schema_version="v42-normalized-v1", sets=rows,
                        inputs=[dict(source_id="test", input_sha256="0" * 64,
                                     status="ok", skipped=0, invalid=0)])
        self.save()

    def save(self):
        (self.root / "manifest.json").write_text(json.dumps(self.doc))

    def test_valid(self):
        reader = NormalizedInputs(self.root)
        self.assertEqual(reader.private(), reader.load("test", "RU"))
        self.assertEqual(str(reader.private()[0]), "10.0.0.0/8")

    def test_corrupt(self):
        reader = NormalizedInputs(self.root)
        (self.root / "private.cidr.gz").write_bytes(b"bad")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            reader.private()

    def test_schema(self):
        self.doc["schema_version"] = "unknown"
        self.save()
        with self.assertRaises(ValueError):
            NormalizedInputs(self.root)

    def test_path(self):
        self.doc["sets"][0]["path"] = "../private.cidr.gz"
        self.save()
        with self.assertRaises(ValueError):
            NormalizedInputs(self.root)


class CoreContractTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "normalized"
        self.root.mkdir()
        self.raw = Path(temp.name) / "raw"
        self.raw.mkdir()
        self.doc = {"schema_version": "v42-core-v1", "source_profile": "core-v42", "inputs": [], "sets": []}
        for source, name, cat, lines in (
            ("iana-global-exceptions", "geoip_RU_iana_global_exceptions.txt", "text", ["192.0.2.0/25"]),
            ("iana-non-global", "geoip_RU_iana_non_global_prefixes.txt", "text", ["192.0.2.0/24"]),
            ("loyalsoldier-private", "loyalsoldier-private.dat", "PRIVATE", ["10.0.0.0/8", "fc00::/7"]),
            ("private", None, "PRIVATE", ["10.0.0.0/8", "192.0.2.128/25", "fc00::/7"]),
        ):
            data = ("\n".join(lines) + "\n").encode()
            if name:
                (self.raw / name).write_bytes(data)
                self.doc["inputs"].append({
                    "source_id": source, "raw_path": name, "input_bytes": len(data),
                    "input_sha256": hashlib.sha256(data).hexdigest(), "status": "ok", "invalid": 0, "skipped": 0,
                })
            self.add_set(source, cat, lines)
        self.save()

    def add_set(self, source, cat, lines):
        path = ("private.cidr.gz" if source == "private" else
                f"{source}/c-{hashlib.sha256(cat.encode()).hexdigest()}.cidr.gz")
        output = self.root / path
        output.parent.mkdir(exist_ok=True)
        data = gzip.compress(("\n".join(lines) + "\n").encode())
        output.write_bytes(data)
        nets = [ipaddress.ip_network(line) for line in lines]
        stats = {}
        minima = {}
        for version, bits in ((4, 32), (6, 128)):
            group = [n for n in nets if n.version == version]
            stats[f"ipv{version}"] = {"cidrs": len(group), "addresses": str(sum(n.num_addresses for n in group))}
            minima[f"min_bits_{bits}"] = min((n.prefixlen for n in group), default=bits + 1)
        row = {"source_id": source, "raw_category": cat, "path": path, "normalized_bytes": len(data),
               "normalized_sha256": hashlib.sha256(data).hexdigest(), "before": stats, "after": stats}
        if source != "private":
            row.update(minima)
        self.doc["sets"] = [r for r in self.doc["sets"] if r["source_id"] != source] + [row]

    def save(self):
        (self.root / "manifest.json").write_text(json.dumps(self.doc), encoding="utf-8")

    def reader(self):
        return NormalizedInputs(self.root, raw_dir=self.raw)

    def test_core_inventory_and_private(self):
        reader = self.reader()
        self.assertEqual(reader.schema_version, "v42-core-v1")
        self.assertEqual(set(reader.index), {
            ("iana-global-exceptions", "text"), ("iana-non-global", "text"),
            ("loyalsoldier-private", "PRIVATE"), ("private", "PRIVATE"),
        })
        self.assertEqual(tuple(map(str, reader.private())), ("10.0.0.0/8", "192.0.2.128/25", "fc00::/7"))
        with self.assertRaises(ValueError):
            NormalizedInputs(self.root)

    def test_raw_missing_same_size_corruption_and_size(self):
        path = self.raw / "loyalsoldier-private.dat"
        original = path.read_bytes()
        path.write_bytes(b"x" * len(original))
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            self.reader()
        path.write_bytes(original[:-1])
        with self.assertRaises(ValueError):
            self.reader()
        path.unlink()
        with self.assertRaises(ValueError):
            self.reader()

    def test_normalized_hash_verified_at_open_and_load(self):
        reader = self.reader()
        path = self.root / "private.cidr.gz"
        original = path.read_bytes()
        path.write_bytes(b"x" + original[1:])
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            self.reader()
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            reader.private()
        path.write_bytes(original[:-1])
        with self.assertRaises(ValueError):
            self.reader()

    def test_strict_manifest(self):
        original = json.dumps(self.doc)
        for change in (
            lambda d: d.update(source_profile="discovery-v42"),
            lambda d: d.update(extra=True),
            lambda d: d["inputs"].pop(),
            lambda d: d["inputs"].append(d["inputs"][0]),
            lambda d: d["inputs"][0].update(source_id="hydra"),
            lambda d: d["inputs"][0].update(raw_path="../other"),
            lambda d: d["inputs"][0].update(input_bytes=True),
            lambda d: d["inputs"][0].update(status="downloaded"),
            lambda d: d["inputs"][0].update(invalid=1),
            lambda d: d["sets"].pop(),
            lambda d: d["sets"][0].update(path="../other"),
            lambda d: d["sets"][0].update(normalized_bytes=True),
            lambda d: d["sets"][0].update(extra=True),
        ):
            self.doc = json.loads(original)
            change(self.doc)
            self.save()
            with self.subTest(doc=self.doc), self.assertRaises(ValueError):
                self.reader()
        (self.root / "manifest.json").write_text(original.replace('"source_profile":', '"source_profile": "x", "source_profile":', 1),
                                                 encoding="utf-8")
        with self.assertRaises(ValueError):
            self.reader()

    def test_core_requires_both_private_families_and_canonical_sets(self):
        self.add_set("loyalsoldier-private", "PRIVATE", ["10.0.0.0/8"])
        self.save()
        with self.assertRaises(ValueError):
            self.reader()
        self.add_set("loyalsoldier-private", "PRIVATE", ["10.0.0.0/8", "10.0.0.0/9", "fc00::/7"])
        self.save()
        with self.assertRaises(ValueError):
            self.reader()

    def test_core_rejects_symlink_even_with_matching_digest(self):
        path = self.raw / "loyalsoldier-private.dat"
        target = self.raw / "copy.dat"
        path.rename(target)
        path.symlink_to(target)
        with self.assertRaises(ValueError):
            self.reader()

    def test_core_report_reconciles_raw_records_private_and_totals(self):
        from audit_v42_wave15a import historical_builtin_private
        from build_v41_overlay import collapse, encode_geoip, subtract_networks
        from v42_reports import core_report

        private = {ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("fc00::/7")}
        data = encode_geoip({"PRIVATE": private})
        (self.raw / "loyalsoldier-private.dat").write_bytes(data)
        self.doc["inputs"][2].update(input_bytes=len(data), input_sha256=hashlib.sha256(data).hexdigest())
        built_in = historical_builtin_private(Path(__file__).resolve().parent / "geoip-v37-builder/main.go")
        raw = list(built_in) + list(private) + [ipaddress.ip_network("192.0.2.0/24")]
        expected = subtract_networks(raw, [ipaddress.ip_network("192.0.2.0/25")])
        self.add_set("private", "PRIVATE", list(map(str, collapse(expected))))
        final = self.doc["sets"][-1]
        final["before"] = {
            f"ipv{v}": {"cidrs": sum(n.version == v for n in raw),
                        "addresses": str(sum(n.num_addresses for n in raw if n.version == v))}
            for v in (4, 6)
        }
        counts = ("source_id\tcategories\tcidrs\tskipped\tinvalid\n"
                  "iana-global-exceptions\t1\t1\t0\t0\niana-non-global\t1\t1\t0\t0\n"
                  "loyalsoldier-private\t1\t2\t0\t0\n")
        audit = ('source_id\traw_category_json\tbefore\tafter\niana-global-exceptions\t"text"\t1\t1\n'
                 'iana-non-global\t"text"\t1\t1\nloyalsoldier-private\t"PRIVATE"\t2\t2\n')
        (self.root / "source-counts.tsv").write_text(counts, encoding="utf-8")
        (self.root / "category-audit.tsv").write_text(audit, encoding="utf-8")
        self.save()
        result = core_report(self.root, self.raw)
        self.assertEqual(result["source_record_totals"]["sources"], 3)
        self.assertEqual(result["source_record_totals"]["before"]["ipv4"]["cidrs"], 3)
        self.assertEqual(result["source_record_totals"]["before"]["ipv6"]["cidrs"], 1)
        self.assertEqual(result["private"]["after"], final["after"])
        (self.root / "source-counts.tsv").write_text(counts.replace("\t2\t0\t0", "\t3\t0\t0"), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "audit"):
            core_report(self.root, self.raw)
        (self.root / "source-counts.tsv").write_text(counts, encoding="utf-8")
        # A self-consistent gzip hash and counts do not prove that PRIVATE is complete.
        self.add_set("private", "PRIVATE", ["10.0.0.0/8", "fc00::/7"])
        self.save()
        with self.assertRaisesRegex(ValueError, "PRIVATE reconciliation"):
            core_report(self.root, self.raw)


    def test_shadow_pre_overlay_requires_pinned_hash_and_bidirectional_delta(self):
        from types import SimpleNamespace
        from v42_legacy_compat import contract, reconstruct_policy_inputs
        from v42_reports import shadow_pre_overlay

        core = self.reader()
        old = SimpleNamespace(schema_version="v42-normalized-v1", root=self.root,
                              index=core.index, private=core.private, load=core.load)
        sidecars = {"single_pass": True, "advisory": True,
                    "asn": {ipaddress.ip_network("198.51.100.0/24")},
                    "rir": set(), "blocked": set(), "additions": set(), "exclusions": set()}
        base, _, _, _ = reconstruct_policy_inputs({("private", "PRIVATE"): old.private()}, sidecars)
        pinned = contract(old.root, base)["pre_overlay_sha256"]
        result = shadow_pre_overlay(old, core, sidecars, pinned)
        self.assertEqual(result["status"], "ZERO_DIFF_PRE_OVERLAY")
        self.assertEqual(shadow_pre_overlay(old, core, sidecars, "0" * 64)["status"], "NO_GO")
        before = old.private()
        old.private = lambda: before
        self.add_set("private", "PRIVATE", ["10.0.0.0/8", "192.0.2.0/25", "fc00::/7"])
        self.save()
        result = shadow_pre_overlay(old, self.reader(), sidecars, pinned)
        self.assertEqual(result["status"], "NO_GO")
        self.assertEqual(result["delta"]["PRIVATE"]["ipv4"], {"added": "128", "removed": "128", "net": "0"})
