"""Offline tests for the independent policy sentinel evaluator."""
import contextlib
import csv
import io
import json
from pathlib import Path
import tempfile
import unittest

import audit_v42_ground_truth as audit


def fixture(eid, cidr, stratum, route):
    net = audit.network(cidr)
    return [eid, cidr, f"ipv{net.version}", stratum, route,
            "HOST" if net.prefixlen == net.max_prefixlen else "PREFIX",
            "Synthetic fixture", "https://example.invalid/evidence",
            "2026-12-10T00:00:00Z", "Synthetic offline test"]


D = "RU_CORE_SERVICES"
P = "FOREIGN_AND_GLOBAL_SERVICES"
V = "PRIVATE_AND_SPECIAL"
O = "DISPUTED_OBSERVE_ONLY"


class GroundTruthTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.panel = self.root / "panel.tsv"

    def write_panel(self, rows, priority=False):
        with self.panel.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream, delimiter="\t")
            writer.writerow(audit.HEADER + (("priority",) if priority else ()))
            writer.writerows(rows)
        return audit.read_panel(self.panel)

    def text(self, name, content):
        path = self.root / name
        path.write_text(content, encoding="utf-8")
        return path

    def cli(self, *args):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return audit.main([str(x) for x in args])

    def test_real_panel(self):
        panel = audit.read_panel(audit.PANEL)
        self.assertEqual({r["stratum"] for r in panel}, set(audit.STRATA))
        self.assertEqual({r["af"] for r in panel}, set(audit.FAMILIES))
        self.assertEqual(self.cli("--validate-panel"), 0)

    def test_invalid_fields(self):
        for col, bad in ((1, "invalid/24"), (1, "192.0.2.1/24"),
                         (2, "ipv6"), (7, ""), (8, "2026-02-30T00:00:00Z"),
                         (8, "2026-12-10T00:00:00+05:00"), (8, "2026-12-10"),
                         (5, "PREFIX"), (4, "OBSERVE")):
            with self.subTest(col=col, bad=bad):
                row = fixture("a", "192.0.2.1/32", D, "DIRECT")
                row[col] = bad
                with self.assertRaises(ValueError):
                    self.write_panel([row])
        with self.assertRaises(ValueError):
            self.write_panel([fixture("a", "192.0.2.1/32", D, "DIRECT"),
                              fixture("a", "192.0.2.2/32", D, "DIRECT")])

    def test_overlap_fail_closed_and_priority(self):
        parent = fixture("parent", "192.0.2.0/24", D, "DIRECT")
        child = fixture("child", "192.0.2.128/25", P, "PROXY")
        with self.assertRaises(ValueError):
            self.write_panel([parent, child])
        with self.assertRaises(ValueError):
            self.write_panel([parent + ["2"], child + ["1"]], priority=True)
        with self.assertRaises(ValueError):
            self.write_panel([parent + ["0"], fixture("dup", "192.0.2.0/24", P, "PROXY") + ["1"]],
                             priority=True)
        rows = self.write_panel([parent + ["0"], child + ["1"]], priority=True)
        self.assertEqual([audit.size(r["ranges"]) for r in rows], [128, 128])
        ru = self.text("ru.txt", "192.0.2.0/25\n")
        private = self.text("private.txt", "")
        result = audit.evaluate(rows, audit.load_candidate(ru, private))["overall"]
        self.assertEqual((result["TP"], result["TN"]), (1, 1))

    def test_confusion_dual_stack_and_partial(self):
        rows = []
        direct = []
        for af, prefix, suffix in ((4, "192.0.2.", "/32"), (6, "2001:db8::", "/128")):
            for i, route in enumerate(("DIRECT", "DIRECT", "PROXY", "PROXY"), 1):
                cidr = prefix + str(i) + suffix
                rows.append(fixture(f"{af}-{i}", cidr, D if route == "DIRECT" else P, route))
                if i in (1, 3):
                    direct.append(cidr)
            obs = prefix + "5" + suffix
            rows.append(fixture(f"{af}-obs", obs, O, "OBSERVE"))
            direct.append(obs)
        rows += [fixture("private", "10.0.0.0/8", V, "PRIVATE"),
                 fixture("partial", "198.51.100.0/24", D, "DIRECT")]
        direct += ["10.0.0.1/32", "198.51.100.0/25"]
        panel = self.write_panel(rows)
        ru = self.text("ru.txt", "\n".join(direct))
        private = self.text("private.txt", "10.0.0.0/8\n")
        report = audit.evaluate(panel, audit.load_candidate(ru, private))
        for af, expected in (("ipv4", (1, 1, 2, 1)), ("ipv6", (1, 1, 1, 1))):
            m = report["by_af"][af]
            self.assertEqual(tuple(m[k] for k in ("TP", "FP", "FN", "TN")), expected)
            self.assertEqual(m["precision"]["value"], 0.5)
            self.assertAlmostEqual(m["recall"]["value"], 1 / (1 + expected[2]))
            self.assertAlmostEqual(m["f1"]["value"], 2 / (3 + expected[2]))
            self.assertEqual(m["observe"]["FULL"], 1)
        self.assertEqual(report["overall"]["private_leak"], 1)
        self.assertEqual(report["ru_private_overlap"]["ipv4"], "1")
        self.assertIsNone(report["by_stratum"][O]["precision"]["value"])
        self.assertEqual(next(r for r in report["entries"] if r["entry_id"] == "partial")["direct_state"], "PARTIAL")

    def test_paired_exact_changes_and_gate(self):
        self.write_panel([fixture("d", "192.0.2.0/24", D, "DIRECT"),
                          fixture("p", "198.51.100.0/24", P, "PROXY"),
                          fixture("v", "10.0.0.0/8", V, "PRIVATE")])
        private = self.text("private.txt", "10.0.0.0/8\n")
        old = self.text("old.txt", "192.0.2.0/25\n198.51.100.0/25\n")
        new = self.text("new.txt", "192.0.2.128/25\n198.51.100.128/25\n10.0.0.1/32\n")
        good = self.text("good.txt", "192.0.2.0/24\n")
        args = ("--panel", self.panel, "--baseline", old, "--baseline-private", private,
                "--candidate-private", private, "--fail-on-regression")
        report = self.root / "result.json"
        self.assertEqual(self.cli(*args, "--candidate", new, "--json-out", report), 1)
        changes = json.loads(report.read_text(encoding="utf-8"))["comparison"]
        for name, eid in (("new_false_proxy", "d"), ("new_false_direct", "p"),
                          ("new_private_leak", "v"), ("fixed_false_proxy", "d"),
                          ("fixed_false_direct", "p")):
            self.assertEqual(changes[name][0]["entry_id"], eid)
            self.assertIn("stratum", changes[name][0])
        self.assertEqual(changes["new_false_proxy"][0]["changed_addresses"], "128")
        self.assertEqual(self.cli(*args, "--candidate", good), 0)
        self.assertEqual(self.cli("--panel", self.panel, "--baseline", new, "--candidate", new,
                                  "--baseline-private", private, "--candidate-private", private,
                                  "--fail-on-regression"), 1)

    def test_json_determinism_and_read_only(self):
        self.write_panel([fixture("d", "2001:db8::/32", D, "DIRECT")])
        candidate = self.text("ru.json", '{"version":1,"rules":[{"ip_cidr":["2001:db8::/32"]}]}')
        private = self.text("private.txt", "::1/128\n")
        args = ("--panel", self.panel, "--candidate", candidate, "--candidate-private", private)
        original = candidate.read_bytes()
        for i in (1, 2):
            self.assertEqual(self.cli(*args, "--json-out", self.root / f"out{i}.json",
                                      "--md-out", self.root / f"out{i}.md"), 0)
        for ext in ("json", "md"):
            self.assertEqual((self.root / f"out1.{ext}").read_bytes(),
                             (self.root / f"out2.{ext}").read_bytes())
        self.assertEqual(self.cli(*args, "--json-out", candidate), 2)
        self.assertEqual(candidate.read_bytes(), original)
        self.assertEqual(self.cli("--panel", self.panel, "--candidate", candidate), 2)
        invalid = self.text("bad.json", '{"version":1,"rules":[{"ip_cidr":["2001:db8::/32"],"invert":true}]}')
        self.assertEqual(self.cli("--panel", self.panel, "--candidate", invalid,
                                  "--candidate-private", private), 2)

    def test_ipv6_boundary_and_global_overlap(self):
        panel = self.write_panel([fixture("max", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", P, "PROXY")])
        ru = self.text("ru.txt", "::/0\n")
        private = self.text("private.txt", "::1/128\n")
        result = audit.evaluate(panel, audit.load_candidate(ru, private))
        self.assertEqual(result["overall"]["FP"], 1)
        self.assertEqual(result["ru_private_overlap"]["ipv6"], "1")

    def test_dat_real_format_roundtrip(self):
        from build_v41_overlay import encode_geoip
        panel = self.write_panel([fixture("d", "192.0.2.1/32", D, "DIRECT"),
                                  fixture("v", "::1/128", V, "PRIVATE")])
        dat = self.root / "candidate.dat"
        dat.write_bytes(encode_geoip({"RU": {audit.network("192.0.2.1/32")},
                                     "PRIVATE": {audit.network("::1/128")}}))
        result = audit.evaluate(panel, audit.load_candidate(dat))
        self.assertEqual(result["overall"]["TP"], 1)
        self.assertEqual(result["overall"]["private_missing"], 0)


if __name__ == "__main__":
    unittest.main()
