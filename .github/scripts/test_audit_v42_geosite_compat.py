"""Offline F-020 contract fixtures; no real decoder executable or network needed."""
import ipaddress
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import audit_v42_geosite_compat as audit
from build_v41_overlay import encode_geoip


CONTRACT = Path(__file__).resolve().parents[1] / "eval/v42-geosite-compat-contract.json"
RU = ["203.0.113.0/25", "2001:db8:1::/48"]
PRIVATE = ["10.0.0.0/8", "fc00::/7"]
HARD = ["192.0.2.0/24", "2001:db8:2::/48"]
HEADER = ("entry_id\ttarget_cidr\taf\tstratum\texpected_route\tscope\t"
          "entity_name\tprovenance_source\tverified_at\trationale\n")


def rule_set(cidrs):
    return {"version": 1, "rules": [{"ip_cidr": cidrs}]}


class CompatTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.assets = self.root / "assets"
        self.assets.mkdir()
        self.contract = audit.load_contract(CONTRACT)
        self.contract_path = self.root / "contract.json"
        self.write_json(self.contract_path, self.contract)
        self.ru = list(RU)
        self.private = list(PRIVATE)
        self.srs_ru = list(RU)
        self.srs_private = list(PRIVATE)
        self.mrs = list(RU)
        self.hard = self.root / "hard.txt"
        self.hard.write_text("\n".join(HARD) + "\n")
        self.panel = self.root / "panel.tsv"
        rows = [
            ("p4", HARD[0], "ipv4", "GLOBAL_CDN_HARD_EXCLUDED", "PROXY"),
            ("p6", HARD[1], "ipv6", "FOREIGN_AND_GLOBAL_SERVICES", "PROXY"),
            ("l4", PRIVATE[0], "ipv4", "PRIVATE_AND_SPECIAL", "PRIVATE"),
            ("l6", PRIVATE[1], "ipv6", "PRIVATE_AND_SPECIAL", "PRIVATE"),
        ]
        self.panel.write_text(HEADER + "".join(
            "\t".join((*r, "PREFIX", "fixture", "https://example.invalid",
                       "2026-12-11T00:00:00Z", "fixture")) + "\n" for r in rows))
        self.geoip = self.root / "geoip.md"
        self.geosite = self.root / "geosite.md"
        for path, key in ((self.geoip, "geoip_urls"), (self.geosite, "geosite_urls")):
            path.write_text("\n".join(f"[asset]({url})" for url in self.contract[key]))
        self.geosite.write_text(self.geosite.read_text() + "\n"
                                "ext:geosite_RU.dat:ru ext:geosite_RU.dat:block\n"
                                "behavior: domain\nformat: mrs\n")
        self.manifest = self.root / "manifest.json"
        self.json_out = self.root / "result.json"
        self.md_out = self.root / "result.md"
        self.args = [
            "--as-of", "2026-12-12T00:00:00Z", "--contract", str(self.contract_path),
            "--artifacts", str(self.assets), "--manifest", str(self.manifest),
            "--geoip-readme", str(self.geoip), "--geosite-readme", str(self.geosite),
            "--rolling-tag", "latest-geoip-client-v41", "--geosite-tag", "latest-optimized",
            "--panel", str(self.panel), "--hard-cidrs", str(self.hard),
            "--sing-box", "/fixture/sing-box", "--mihomo", "/fixture/mihomo",
            "--json-out", str(self.json_out), "--md-out", str(self.md_out), "--fail-on-breaking",
        ]
        self.make_assets()

    @staticmethod
    def write_json(path, data):
        path.write_text(json.dumps(data), encoding="utf-8")

    def make_assets(self, categories=None):
        if categories is None:
            categories = {"RU": self.ru, "PRIVATE": self.private}
        (self.assets / "geoip_RU.dat").write_bytes(encode_geoip({
            name: {ipaddress.ip_network(cidr) for cidr in values}
            for name, values in categories.items()
        }))
        (self.assets / "geoip_RU.srs").write_bytes(b"SRS\x01fixture")
        (self.assets / "geoip_PRIVATE.srs").write_bytes(b"SRS\x01private")
        (self.assets / "geoip_RU.mrs").write_bytes(bytes.fromhex("28b52ffd") + b"fixture")
        entries = {name: {"bytes": 1, "sha256": "a" * 64}
                   for name in self.contract["manifest_assets"]}
        for name in self.contract["artifacts"]:
            entries[name] = audit.describe(self.assets / name)
            sidecar = self.assets / (name + ".sha256sum")
            sidecar.write_text(f"{entries[name]['sha256']}  {name}\n")
            entries[sidecar.name] = audit.describe(sidecar)
        self.write_json(self.manifest, {
            "schema": 3, "source_commit": "a" * 40, "run_attempt": 1,
            "workflow_run": "https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/1",
            "assets": entries,
        })

    def decoder(self, command, **kwargs):
        self.assertTrue(kwargs["check"])
        if command[0].endswith("sing-box"):
            self.assertEqual(command[1:4], ["rule-set", "decompile", "--output"])
            values = self.srs_private if "PRIVATE" in command[-1] else self.srs_ru
            self.write_json(Path(command[4]), rule_set(values))
        else:
            self.assertEqual(command[1:4], ["convert-ruleset", "ipcidr", "mrs"])
            Path(command[-1]).write_text("\n".join(self.mrs) + "\n")

    def run_gate(self, expected):
        with patch.object(audit.subprocess, "run", side_effect=self.decoder), \
                patch("socket.socket", side_effect=AssertionError("network forbidden")):
            self.assertEqual(audit.main(self.args), expected)
        return json.loads(self.json_out.read_text())

    def assert_breaking(self, code):
        report = self.run_gate(1)
        self.assertIn(code, [item["code"] for item in report["findings"]])

    def test_real_contract(self):
        self.assertEqual(set(self.contract["artifacts"]), {
            "geoip_RU.dat", "geoip_RU.srs", "geoip_PRIVATE.srs", "geoip_RU.mrs"})
        self.assertEqual(self.contract["priority"], ["PRIVATE", "DOMAIN_PROXY",
                         "DOMAIN_DIRECT", "IP_RU", "FALLBACK_PROXY"])

    def test_positive_and_deterministic(self):
        # Different CIDR partition, same exact union.
        self.mrs = ["203.0.113.0/26", "203.0.113.64/26", RU[1]]
        report = self.run_gate(0)
        self.assertEqual(report["status"], "COMPATIBLE")
        self.assertEqual(len(report["layers"]), 4)
        first = (self.json_out.read_bytes(), self.md_out.read_bytes())
        self.run_gate(0)
        self.assertEqual(first, (self.json_out.read_bytes(), self.md_out.read_bytes()))

    def test_missing_artifact(self):
        for name in ("geoip_RU.mrs", "geoip_PRIVATE.srs"):
            with self.subTest(name=name):
                path = self.assets / name
                path.rename(path.with_suffix(".renamed"))
                self.assert_breaking("ARTIFACT_INTEGRITY")
                path.with_suffix(".renamed").rename(path)

    def test_empty_artifact(self):
        (self.assets / "geoip_RU.mrs").write_bytes(b"")
        self.assert_breaking("ARTIFACT_INTEGRITY")

    def test_tag_drift(self):
        self.args[self.args.index("--rolling-tag") + 1] = "v42"
        self.assert_breaking("TRANSPORT_DRIFT")

    def test_url_drift(self):
        self.geoip.write_text(self.geoip.read_text().replace("@cdn/", "@main/"))
        self.assert_breaking("TRANSPORT_DRIFT")

    def test_geosite_category_drift(self):
        self.geosite.write_text(self.geosite.read_text().replace(":block", ":renamed"))
        self.assert_breaking("GEOSITE_CATEGORY_OR_FORMAT_DRIFT")

    def test_manifest_removal(self):
        doc = json.loads(self.manifest.read_text())
        del doc["assets"]["geoip_RU.srs"]
        self.write_json(self.manifest, doc)
        self.assert_breaking("MANIFEST_STRUCTURE")

    def test_category_removal_and_case(self):
        for name in ("OTHER", "ru"):
            with self.subTest(name=name):
                self.make_assets({name: self.ru, "PRIVATE": self.private})
                self.assert_breaking("DAT_STRUCTURE")

    def test_mrs_parity(self):
        self.mrs[0] = "203.0.113.0/26"
        self.assert_breaking("RU_PARITY")

    def test_srs_private_parity_ipv6(self):
        self.srs_private[1] = "fc00::/8"
        self.assert_breaking("PRIVATE_PARITY")

    def test_private_leak(self):
        self.ru.append("10.0.0.1/32")
        self.srs_ru = self.mrs = list(self.ru)
        self.make_assets()
        self.assert_breaking("PRIVATE_OVERLAP")

    def test_hard_leak(self):
        self.ru.append("2001:db8:2::1/128")
        self.srs_ru = self.mrs = list(self.ru)
        self.make_assets()
        self.assert_breaking("HARD_OVERLAP")

    def test_proxy_panel_independent_of_hard(self):
        self.hard.write_text("198.51.100.0/24\n2001:db8:3::/48\n")
        self.ru.append("192.0.2.255/32")
        self.srs_ru = self.mrs = list(self.ru)
        self.make_assets()
        self.assert_breaking("PANEL_PROXY_CONFLICT")

    def test_private_missing(self):
        self.private[0] = "10.0.0.0/9"
        self.srs_private = list(self.private)
        self.make_assets()
        self.assert_breaking("PANEL_PRIVATE_CONFLICT")

    def test_corrupt_contract(self):
        self.contract_path.write_text("{")
        self.assert_breaking("CONTRACT_INVALID")
        self.write_json(self.contract_path, {**self.contract, "artifacts": []})
        self.assert_breaking("CONTRACT_INVALID")

    def test_route_priority(self):
        for version, direct, private, proxy in (
            (4, "203.0.113.1", "10.0.0.1", "192.0.2.1"),
            (6, "2001:db8:1::1", "fc00::1", "2001:db8:2::1"),
        ):
            with self.subTest(version=version):
                self.assertEqual(audit.route(private, True, True, RU, PRIVATE), "PRIVATE")
                self.assertEqual(audit.route(direct, True, True, RU, PRIVATE), "PROXY")
                self.assertEqual(audit.route(proxy, False, True, RU, PRIVATE), "DIRECT")
                self.assertEqual(audit.route(direct, False, False, RU, PRIVATE), "DIRECT")
                self.assertEqual(audit.route(proxy, False, False, RU, PRIVATE), "PROXY")
        self.assertEqual(audit.route(None, False, False, RU, PRIVATE), "PROXY")
        self.assertEqual(audit.route(None, False, True, RU, PRIVATE), "DIRECT")

    def test_malformed_srs(self):
        def bad(command, **kwargs):
            self.decoder(command, **kwargs)
            if command[0].endswith("sing-box"):
                self.write_json(Path(command[4]), {"version": 2, "rules": []})
        with patch.object(audit.subprocess, "run", side_effect=bad):
            self.assertEqual(audit.main(self.args), 1)
        self.assertIn("FORMAT_INVALID", self.json_out.read_text())

    def test_equivalents_are_not_binary_proof(self):
        for option in ("--sing-box", "--mihomo"):
            pos = self.args.index(option)
            del self.args[pos:pos + 2]
        for name, option, data in (
            ("ru.json", "--ru-srs-json", rule_set(RU)),
            ("private.json", "--private-srs-json", rule_set(PRIVATE)),
        ):
            path = self.root / name
            self.write_json(path, data)
            self.args.extend([option, str(path)])
        path = self.root / "mrs.txt"
        path.write_text("\n".join(RU) + "\n")
        self.args.extend(["--ru-mrs-cidrs", str(path)])
        report = self.run_gate(2)
        self.assertEqual(report["status"], "ADVISORY_DRIFT")


if __name__ == "__main__":
    unittest.main()
