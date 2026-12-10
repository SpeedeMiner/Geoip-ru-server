import unittest
from ipaddress import ip_network as net
from pathlib import Path
from unittest.mock import patch

from build_v41_overlay import intervals
from v41_unobserved_ipv6_guard import compute, select
from v41_ipv6_evidence import ris_indexes


EVIDENCE = intervals({net("2001:4860::/32")}, 6)


class UnobservedIPv6GuardTest(unittest.TestCase):
    def test_remove_only_unprotected_nonregional(self):
        rows = {net(f"2001:db8:{i:x}::/48") for i in range(1, 9)}
        a = sorted(rows)
        regional = intervals(a[:3], 6)
        protected = {net("2001:db8:4::1/128"), a[4]}
        ip = intervals([net("2001:db8:6::/64")], 6)
        weak = intervals([a[6]], 6)
        mask, groups, _, kept, protected_kept = select(
            rows | {net("192.0.2.0/24")}, protected, regional,
            {"SC": intervals([a[7]], 6)}, ip, ([], weak))
        self.assertEqual(mask, {a[7]})
        self.assertEqual(groups, {"SC": 1})
        self.assertEqual(kept, 3)
        self.assertEqual(protected_kept, 2)

    def test_partial_regional_and_strong_ris_preserved(self):
        target = net("2001:db8::/32")
        mask, *_ = select({target}, set(), intervals([net("2001:db8:1::/48")], 6),
                          {}, [], ([], []))
        self.assertFalse(mask)
        mask, *_ = select({target}, set(), [], {}, [], (intervals([net("2001:db8:1::/48")], 6), []))
        self.assertFalse(mask)

    @patch("v41_ipv6_evidence.parse_dump")
    def test_overbroad_routes_not_evidence(self, parse):
        parse.return_value = ({net("2000::/3"): {1: 15},
                               net("2a00::/12"): {2: 1}}, {})
        ris, ignored = ris_indexes(Path("fixture"))
        self.assertEqual(ignored, 1)
        target = net("2001:db8::/32")
        mask, *_ = select({target}, set(), [], {}, [], ris)
        self.assertEqual(mask, {target})

    def test_fail_open_missing_provenance(self):
        target = net("2001:db8::/32")
        mask, report = compute({target}, set(), Path("/nonexistent"), Path("/nonexistent"))
        self.assertFalse(mask)
        self.assertEqual(report["status"], "skipped")
        self.assertEqual(report["status_code"], "SKIPPED")
        self.assertEqual(report["reason_code"], "PROVENANCE_INVALID")
        self.assertEqual(report["removed_cidrs"], 0)

    def test_fail_open_sources(self):
        from tempfile import TemporaryDirectory
        reasons = {"load_rir": "RIR_UNAVAILABLE_OR_INVALID",
                   "load_ipverse": "IPVERSE_UNAVAILABLE_OR_INVALID",
                   "load_ris": "RIS_IPV6_UNAVAILABLE_OR_INVALID"}
        for source in reasons:
            with self.subTest(source=source), TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "geoip_RU_input_provenance.tsv").write_text("LOCAL_FILE\n")
                with patch("v41_unobserved_ipv6_guard.load_rir", return_value=(EVIDENCE, {"ZZ": EVIDENCE})), \
                     patch("v41_unobserved_ipv6_guard.load_ipverse", return_value=EVIDENCE), \
                     patch("v41_unobserved_ipv6_guard.load_ris", return_value=((EVIDENCE, []), 0)), \
                     patch("v41_unobserved_ipv6_guard." + source, side_effect=OSError("missing")):
                    mask, report = compute({net("2001:db8::/32")}, set(), root, root)
                    self.assertFalse(mask)
                    self.assertEqual(report["status"], "skipped")
                    self.assertEqual(report["status_code"], "SKIPPED")
                    self.assertEqual(report["reason_code"], reasons[source])
                    self.assertEqual(report["removed_addresses"], "0")
                    self.assertEqual(report["before_ipv6_addresses"], report["after_ipv6_addresses"])

    def test_empty_evidence_is_skipped_not_absence(self):
        from tempfile import TemporaryDirectory

        for source, empty, reason in (
            ("load_rir", ([], {}), "RIR_UNAVAILABLE_OR_INVALID"),
            ("load_ipverse", [], "IPVERSE_UNAVAILABLE_OR_INVALID"),
            ("load_ris", (([], []), 0), "RIS_IPV6_UNAVAILABLE_OR_INVALID"),
        ):
            with self.subTest(source=source), TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "geoip_RU_input_provenance.tsv").write_text("LOCAL_FILE\n")
                target = net("2001:db8::/32")
                with patch("v41_unobserved_ipv6_guard.load_rir", return_value=(EVIDENCE, {"ZZ": EVIDENCE})), \
                     patch("v41_unobserved_ipv6_guard.load_ipverse", return_value=EVIDENCE), \
                     patch("v41_unobserved_ipv6_guard.load_ris", return_value=((EVIDENCE, []), 0)), \
                     patch("v41_unobserved_ipv6_guard." + source, return_value=empty):
                    mask, report = compute({target}, set(), root, root)
                self.assertFalse(mask)
                self.assertEqual(report["status_code"], "SKIPPED")
                self.assertEqual(report["reason_code"], reason)
                self.assertEqual(report["before_ipv6_addresses"], report["after_ipv6_addresses"])

    def test_golden_is_protected_in_compute(self):
        from tempfile import TemporaryDirectory
        target = net("2a02:6b8::/32")
        other = net("2001:db8:20::/48")
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "geoip_RU_input_provenance.tsv").write_text("LOCAL_FILE\n")
            with patch("v41_unobserved_ipv6_guard.load_rir", return_value=(EVIDENCE, {"ZZ": EVIDENCE})), \
                 patch("v41_unobserved_ipv6_guard.load_ipverse", return_value=EVIDENCE), \
                 patch("v41_unobserved_ipv6_guard.load_ris", return_value=((EVIDENCE, []), 2)):
                mask, report = compute({target, other}, set(), root, root)
            self.assertEqual(mask, {other})
            self.assertEqual(report["protected_unobserved_retained"], 1)
            self.assertEqual(report["status"], "applied")
            self.assertEqual(report["status_code"], "APPLIED")
            self.assertIsNone(report["reason_code"])

    def test_truncated_delegated_file_cannot_prove_absence(self):
        from tempfile import TemporaryDirectory
        from v41_unobserved_ipv6_guard import RIRS, load_rir
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for registry, name in RIRS.items():
                (root / name).write_text(
                    f"2|{registry}|1|2|20260101|20260101|+0000\n"
                    f"{registry}|*|asn|*|0|summary\n"
                    f"{registry}|*|ipv4|*|0|summary\n"
                    f"{registry}|*|ipv6|*|2|summary\n"
                    f"{registry}|RU|ipv6|2001:db8::|32|20260101|allocated\n")
            with patch("v41_unobserved_ipv6_guard.bound_file", side_effect=lambda root, name, rows: root / name):
                with self.assertRaises(ValueError):
                    load_rir(root, [])

    def test_snapshot_proxy_fixture_does_not_protect_removed_prefix(self):
        from tempfile import TemporaryDirectory
        target = net("2001:678:858::/48")
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "geoip_RU_input_provenance.tsv").write_text("LOCAL_FILE\n")
            with patch("v41_unobserved_ipv6_guard.load_rir", return_value=(EVIDENCE, {"ZZ": EVIDENCE})), \
                 patch("v41_unobserved_ipv6_guard.load_ipverse", return_value=EVIDENCE), \
                 patch("v41_unobserved_ipv6_guard.load_ris", return_value=((EVIDENCE, []), 2)):
                mask, report = compute({target}, set(), root, root)
            self.assertEqual(mask, {target})
            self.assertEqual(report["status"], "applied")
            self.assertEqual(report["status_code"], "APPLIED")
            self.assertIsNone(report["reason_code"])

    def test_load_ipverse_skips_ipv4_network_construction(self):
        import io
        import json
        import tarfile
        from tempfile import TemporaryDirectory

        from v41_unobserved_ipv6_guard import load_ipverse

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "as-ip-blocks.tar.gz"
            with tarfile.open(archive, "w:gz") as tar:
                for asn, v4, v6 in (
                    (13335, ["1.1.1.0/24", "1.0.0.0/24"], ["2606:4700::/32"]),
                    (64512, ["192.0.2.0/24"], []),
                ):
                    payload = json.dumps({"asn": asn, "prefixes": {"ipv4": v4, "ipv6": v6}}).encode()
                    info = tarfile.TarInfo(f"as/{asn}/aggregated.json")
                    info.size = len(payload)
                    tar.addfile(info, io.BytesIO(payload))
            seen_calls = []

            def fake_parse(prefixes):
                seen_calls.append(prefixes)
                return [(text, net(text)) for text in prefixes["ipv6"]], [], []

            with patch("v41_unobserved_ipv6_guard.bound_file", return_value=archive), \
                 patch("v41_unobserved_ipv6_guard.verify_archive"), \
                 patch("v41_unobserved_ipv6_guard.MIN_AGGREGATED_RECORDS", 2), \
                 patch("v41_unobserved_ipv6_guard.parse_announced_prefixes", side_effect=fake_parse):
                result = load_ipverse(root, [])
            self.assertEqual(result, intervals([net("2606:4700::/32")], 6))
            self.assertEqual(seen_calls, [{"ipv4": [], "ipv6": ["2606:4700::/32"]}])
