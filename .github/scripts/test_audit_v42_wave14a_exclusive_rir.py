"""Offline tests: synthetic scopes only, no external services or production writes."""
import csv
import ipaddress
import json
import tempfile
import unittest
from pathlib import Path

import audit_v42_ground_truth as gt
import audit_v42_wave14a_exclusive_rir as audit


def r(*cidrs):
    return audit.ranges(gt.network(cidr) for cidr in cidrs)


def empty_protected():
    return {key: r() for key in audit.PROTECTED}


def empty_metadata():
    return {key: r() for key in audit.CATEGORIES}


def entry(eid, cidr, stratum, route):
    net = ipaddress.ip_network(cidr)
    return {"entry_id": eid, "target_cidr": cidr, "af": f"ipv{net.version}",
            "stratum": stratum, "expected_route": route, "net": net,
            "ranges": [gt.interval(net)]}


class ExclusiveRirTests(unittest.TestCase):
    def setUp(self):
        self.baseline = {"RU": r("198.18.0.0/24", "2001:db8:1::/48"),
                         "PRIVATE": r("10.0.0.0/8", "fc00::/7")}
        self.rir = {"allocated": self.baseline["RU"], "assigned": r(), "legacy": r()}
        self.non_rir = r("198.18.0.64/26", "2001:db8:1:4000::/50")
        self.panel = [
            entry("good4", "198.18.0.1/32", "RU_CORE_SERVICES", "DIRECT"),
            entry("bad4", "198.18.0.2/32", "FOREIGN_AND_GLOBAL_SERVICES", "PROXY"),
            entry("good6", "2001:db8:1::1/128", "RU_CORE_SERVICES", "DIRECT"),
            entry("bad6", "2001:db8:1::2/128", "FOREIGN_AND_GLOBAL_SERVICES", "PROXY"),
            entry("private4", "10.0.0.0/8", "PRIVATE_AND_SPECIAL", "PRIVATE"),
            entry("observe6", "2001:db8:1:8000::/50", "DISPUTED_OBSERVE_ONLY", "OBSERVE"),
        ]

    def run_analysis(self, metadata=None, protected=None, bgp=None, **kwargs):
        return audit.analyze(self.baseline, self.rir, self.non_rir,
                             metadata if metadata is not None else empty_metadata(),
                             self.panel, protected if protected is not None else empty_protected(),
                             r(), r(), bgp=bgp, **kwargs)

    def test_partial_supernet_and_exact_identity_both_families(self):
        result = self.run_analysis()
        for af, total, removed in (("ipv4", 256, 64), ("ipv6", 1 << 80, 1 << 78)):
            family = result["families"][af]
            self.assertEqual(int(family["exclusive"]["addresses"]), total - removed)
            self.assertEqual(int(family["overlap_with_non_rir"]["addresses"]), removed)
            self.assertEqual(int(family["direct_intersect_rir"]["addresses"]), total)
            self.assertEqual(family["exclusive"]["intervals"], 2)
            self.assertTrue(family["partition_exact"])
        self.assertEqual(result["families"]["ipv6"]["exclusive"]["equivalent_48"], "3/4")
        self.assertEqual(result["families"]["ipv6"]["exclusive"]["equivalent_64"], "49152")

    def test_boundary_single_address_and_max_integer(self):
        for cidr, af in (("255.255.255.255/32", "ipv4"),
                         ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", "ipv6")):
            whole = r(cidr)
            self.assertEqual(gt.size(whole[af]), 1)
            self.assertEqual(gt.difference(whole[af], whole[af]), [])
            self.assertEqual(audit.stats(whole[af], af)["addresses"], "1")
        self.assertEqual(audit.stats(r("::/128")["ipv6"], "ipv6")["equivalent_48"],
                         "1/1208925819614629174706176")

    def test_seven_categories_conflict_and_explicit_unknown(self):
        meta = empty_metadata()
        for i, key in enumerate(audit.CATEGORIES):
            meta[key] = r(f"198.18.0.{i * 4}/30", f"2001:db8:1::{i * 4:x}/126")
        # Conflicting distinct positive purpose claims: neither wins.
        meta[audit.CATEGORIES[1]] = audit.join(meta[audit.CATEGORIES[1]], r("198.18.0.0/31"))
        result = self.run_analysis(meta)
        for af in audit.AF:
            cats = result["families"][af]["categories"]
            self.assertEqual(set(cats), set(audit.CATEGORIES))
            self.assertEqual(sum(int(c["addresses"]) for c in cats.values()),
                             int(result["families"][af]["exclusive"]["addresses"]))
            self.assertTrue(all(int(c["addresses"]) > 0 for c in cats.values()))
        self.assertEqual(result["families"]["ipv4"]["categories"][audit.CATEGORIES[0]]["addresses"], "2")
        self.assertEqual(result["what_if"][audit.UNKNOWN]["recommendation"], "NO_GO_UNKNOWN")

    def test_paired_panel_loss_and_gain_for_each_family(self):
        meta = empty_metadata()
        key = audit.CATEGORIES[0]
        meta[key] = r("198.18.0.0/30", "2001:db8:1::/126")
        result = self.run_analysis(meta)
        scenario = result["what_if"][key]
        self.assertEqual(scenario["recommendation"], "NO_GO_PROTECTED_OR_PANEL_LOSS")
        for af in audit.AF:
            self.assertEqual(scenario["by_af"][af]["new_false_proxy"], {"entries": 1, "addresses": "1"})
            self.assertEqual(scenario["by_af"][af]["fixed_false_direct"], {"entries": 1, "addresses": "1"})
            self.assertEqual(scenario["panel_after"]["by_af"][af]["FN"], 1)
            self.assertEqual(scenario["panel_after"]["by_af"][af]["TN"], 1)
        self.assertEqual(scenario["metric_delta"]["overall"]["recall"], "-1")
        self.assertEqual(scenario["metric_delta"]["overall"]["f1"], "-2/3")
        self.assertFalse(scenario["allows_auto_removal"])

    def test_protection_loss_and_unknown_never_approved(self):
        meta = empty_metadata()
        key = audit.CATEGORIES[4]
        meta[key] = r("198.18.0.16/28")
        protected = empty_protected()
        protected["CORE"] = r("198.18.0.16/29")
        scenario = self.run_analysis(meta, protected)["what_if"][key]
        self.assertEqual(scenario["recommendation"], "NO_GO_PROTECTED_OR_PANEL_LOSS")
        self.assertEqual(scenario["protected_loss"]["ipv4"]["CORE"]["addresses"], "8")
        result = self.run_analysis()
        self.assertEqual(result["what_if"][audit.UNKNOWN]["recommendation"], "NO_GO_UNKNOWN")
        self.assertFalse(result["allows_auto_removal"])
        self.assertEqual(result["step2"], "NO_GO")

    def test_targeted_review_is_not_removal(self):
        meta = empty_metadata()
        key = audit.CATEGORIES[5]
        meta[key] = r("198.18.0.2/32", "2001:db8:1::2/128")
        scenario = self.run_analysis(meta)["what_if"][key]
        self.assertEqual(scenario["recommendation"], "TARGETED_REVIEW_ONLY")
        self.assertFalse(scenario["allows_auto_removal"])
        self.assertEqual(scenario["metric_delta"]["overall"]["precision"], "1/2")

    def test_status_conflict_and_partial_bgp_visibility(self):
        self.rir["assigned"] = r("198.18.0.0/28")
        bgp = r("198.18.0.0/29", "2001:db8:1::/64")
        result = self.run_analysis(bgp=bgp)
        f = result["families"]["ipv4"]
        self.assertEqual(f["rir_status"]["CONFLICT_OR_UNKNOWN"]["addresses"], "16")
        self.assertEqual(f["exclusive"]["bgp"]["observed"]["addresses"], "8")
        self.assertEqual(f["exclusive"]["bgp"]["blocks_with_evidence"], 1)
        self.assertIsNone(f["exclusive"]["bgp"]["unannounced"])
        global_result = self.run_analysis(bgp=bgp, bgp_scope="global_snapshot")
        self.assertEqual(global_result["families"]["ipv4"]["exclusive"]["bgp"]["unannounced"]["addresses"], "184")

    def test_unattributed_and_guard_overlap_rejected(self):
        with self.assertRaisesRegex(ValueError, "incomplete decision"):
            audit.analyze(self.baseline, {"allocated": r()}, self.non_rir,
                          empty_metadata(), self.panel, empty_protected(), r(), r())
        with self.assertRaisesRegex(ValueError, "PRIVATE/hard"):
            audit.analyze(self.baseline, self.rir, self.non_rir, empty_metadata(),
                          self.panel, empty_protected(), r("198.18.0.1/32"), r())

    def test_partial_prefix_false_proxy_counts_exact_addresses(self):
        self.panel = [entry("prefix", "198.18.0.0/28", "RU_CORE_SERVICES", "DIRECT")]
        meta = empty_metadata()
        key = audit.CATEGORIES[0]
        meta[key] = r("198.18.0.0/30")
        scenario = self.run_analysis(meta)["what_if"][key]
        self.assertEqual(scenario["by_af"]["ipv4"]["new_false_proxy"], {"entries": 1, "addresses": "4"})
        self.assertEqual(scenario["panel_after"]["overall"]["FN"], 1)

    def test_deterministic_json_and_markdown(self):
        one = self.run_analysis()
        two = self.run_analysis()
        self.assertEqual(audit.render_json(one), audit.render_json(two))
        self.assertEqual(audit.render_markdown(one), audit.render_markdown(two))
        self.assertEqual(json.loads(audit.render_json(one))["step2"], "NO_GO")


class CliTests(unittest.TestCase):
    def test_offline_cli_and_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def write(name, content):
                path = root / name
                path.write_text(content, encoding="utf-8")
                return str(path)

            ru = write("ru.txt", "198.18.0.0/24\n2001:db8:1::/48\n")
            private = write("private.txt", "10.0.0.0/8\nfc00::/7\n")
            rir = write("rir.tsv", "country\tprefix\tregistry\tstatus\n"
                        "RU\t198.18.0.0/24\tripencc\tallocated\n"
                        "RU\t2001:db8:1::/48\tripencc\tassigned\n")
            non = write("non.txt", "198.18.0.0/25\n2001:db8:1::/49\n")
            empty = write("empty.txt", "")
            meta = write("meta.tsv", "prefix\tcategory\tprovenance\tverified_at\n")
            mandatory = write("mandatory.txt", "192.0.2.0/24 # sources=reviewed-rkn-ip-record\n")
            telegram = write("telegram.txt", "203.0.113.0/24\n")
            effective = write("effective.txt", "192.0.2.0/24\n203.0.113.0/24\n")
            panel = root / "panel.tsv"
            with panel.open("w", encoding="utf-8", newline="") as stream:
                writer = csv.writer(stream, delimiter="\t")
                writer.writerow(gt.HEADER)
                writer.writerow(("test", "198.18.0.200/32", "ipv4", "RU_CORE_SERVICES",
                                 "DIRECT", "HOST", "Synthetic", "fixture", "2026-12-10T00:00:00Z",
                                 "Synthetic offline test"))
            args = ["--as-of", "2026-12-11T00:00:00Z", "--production-direct", ru,
                    "--private", private, "--rir", rir, "--non-rir", non, "--metadata", meta,
                    "--panel", str(panel), "--core", empty, "--local-cloud", empty,
                    "--verified-service-overlay", empty, "--mandatory-tagged", mandatory,
                    "--telegram", telegram, "--effective-hard", effective]
            out = ["--json-out", str(root / "a.json"), "--md-out", str(root / "a.md")]
            self.assertEqual(audit.main(args + out), 0)
            self.assertEqual(audit.main(args + ["--json-out", str(root / "b.json"),
                                               "--md-out", str(root / "b.md")]), 0)
            for suffix in ("json", "md"):
                self.assertEqual((root / f"a.{suffix}").read_bytes(), (root / f"b.{suffix}").read_bytes())
            with self.assertRaises(SystemExit) as cm:
                audit.main(args + out)
            self.assertEqual(cm.exception.code, 2)
            self.assertEqual(json.loads((root / "a.json").read_text(encoding="utf-8"))["step2"], "NO_GO")

    def test_future_or_unrecognized_metadata_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "meta.tsv"
            header = "prefix\tcategory\tprovenance\tverified_at\n"
            for category, stamp in ((audit.CATEGORIES[0], "2026-12-12T00:00:00Z"),
                                    ("GUESSED", "2026-12-10T00:00:00Z")):
                path.write_text(header + f"198.18.0.0/24\t{category}\tfixture\t{stamp}\n", encoding="utf-8")
                with self.assertRaises(ValueError):
                    audit.metadata_rows(path, audit.utc("2026-12-11T00:00:00Z"))


if __name__ == "__main__":
    unittest.main()
