#!/usr/bin/env python3
"""Regression tests for unified Global Guard enforcement and AS59692 overlay exclusions."""
from __future__ import annotations

import json
import tarfile
import tempfile
import unittest
from datetime import date
from pathlib import Path

from build_company_asn_prefix_classes_v41 import read_company_registry, read_policy
from build_company_asn_prefixes import read_company_asns as read_prefixes_company_asns
from build_company_prefix_review import read_company_registry as read_review_registry
from extract_ru_asn_prefixes_v41 import read_company_asns as read_extractor_company_asns
from v41_global_guard import load_global_guard_asns, validate_not_global_guard_asn
from v42_service_overlay import DEFAULT_PATH as OVERLAY_DEFAULT_PATH, extract_overlay_prefixes, read_overlay_registry

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DATA_DIR = REPO_ROOT / ".github" / "data"


def _write_company_rows(path: Path, extra_row: str | None = None) -> None:
    rows = [
        f"AS{65000 + idx}\tTestGroup{idx}\tTest Entity {idx}\thttps://example.org/as{65000 + idx}"
        for idx in range(10)
    ]
    if extra_row:
        rows.append(extra_row)
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")


def _write_policy_rows(path: Path, extra_row: str | None = None) -> None:
    rows = ["ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE"]
    for idx in range(10):
        rows.append(f"AS{65000 + idx}\tCORE_CORPORATE\tTestGroup{idx}\ttest note")
    if extra_row:
        rows.append(extra_row)
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")


class GlobalGuardUnifiedTests(unittest.TestCase):
    def test_guard_set_includes_as714_and_deny_geoip_only_asns(self):
        guarded = load_global_guard_asns(DATA_DIR / "v41-global-infrastructure-asns.tsv")
        self.assertIn(714, guarded)
        self.assertIn(13335, guarded)
        self.assertIn(16509, guarded)
        validate_not_global_guard_asn(65001, guard_asns=guarded)
        with self.assertRaisesRegex(ValueError, "Global Guard ASN AS714"):
            validate_not_global_guard_asn(714, guard_asns=guarded)

    def test_all_corporate_readers_reject_as714_and_deny_geoip_only(self):
        for bad_asn in ("AS714", "AS13335", "AS16509"):
            with self.subTest(bad_asn=bad_asn), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                reg = root / "company_asns.tsv"
                pol = root / "company_policy.tsv"
                _write_company_rows(reg, f"{bad_asn}\tBad\tBad Corp\thttps://example.org/{bad_asn}")
                _write_policy_rows(pol, f"{bad_asn}\tCORE_CORPORATE\tBad\tbad note")

                with self.assertRaisesRegex(ValueError, f"Global Guard ASN {bad_asn}"):
                    read_company_registry(reg)
                with self.assertRaisesRegex(ValueError, f"Global Guard ASN {bad_asn}"):
                    read_prefixes_company_asns(reg)
                with self.assertRaisesRegex(ValueError, f"Global Guard ASN {bad_asn}"):
                    read_review_registry(reg)
                with self.assertRaises(SystemExit) as cm:
                    read_extractor_company_asns(reg)
                self.assertIn(f"Global Guard ASN {bad_asn}", str(cm.exception))

                # Also verify read_policy rejects bad_asn even if registry dict was passed directly
                valid_reg = {65000 + idx: {"group": f"TestGroup{idx}", "entity": "e", "evidence": "u"} for idx in range(10)}
                valid_reg[int(bad_asn[2:])] = {"group": "Bad", "entity": "Bad Corp", "evidence": "u"}
                with self.assertRaisesRegex(ValueError, f"Global Guard ASN {bad_asn}"):
                    read_policy(pol, valid_reg)

    def test_all_corporate_readers_accept_valid_registry(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reg = root / "company_asns.tsv"
            pol = root / "company_policy.tsv"
            _write_company_rows(reg)
            _write_policy_rows(pol)
            r1 = read_company_registry(reg)
            r2 = read_prefixes_company_asns(reg)
            r3 = read_review_registry(reg)
            r4 = read_extractor_company_asns(reg)
            p1 = read_policy(pol, r1)
            self.assertEqual(set(r1), set(r2))
            self.assertEqual(set(r1), set(r3))
            self.assertEqual(set(r1), set(r4))
            self.assertEqual(set(r1), set(p1))

    def test_production_registries_and_overlay_pass_global_guard(self):
        reg_tsv = read_company_registry(DATA_DIR / "geoip_RU_company_asns.tsv")
        reg_txt = read_extractor_company_asns(REPO_ROOT / "geoip_RU_company_asns.txt")
        self.assertEqual(set(reg_tsv), set(reg_txt))
        read_prefixes_company_asns(DATA_DIR / "geoip_RU_company_asns.tsv")
        read_review_registry(DATA_DIR / "geoip_RU_company_asns.tsv")
        read_policy(DATA_DIR / "geoip_RU_company_asn_policy.tsv", reg_tsv)
        overlay = read_overlay_registry(OVERLAY_DEFAULT_PATH, as_of=date(2026, 12, 8))
        self.assertFalse(set(overlay) & load_global_guard_asns())


class ServiceOverlayExclusionsTests(unittest.TestCase):
    def test_as59692_excludes_six_foreign_prefixes_and_preserves_iqweb(self):
        records = read_overlay_registry(OVERLAY_DEFAULT_PATH, as_of=date(2026, 12, 8))
        self.assertIn(59692, records)
        excluded_list = records[59692]["excluded_prefixes"].split(",")
        self.assertEqual(
            excluded_list,
            [
                "31.57.152.0/24",
                "45.135.239.0/24",
                "89.125.171.0/24",
                "89.219.1.0/24",
                "93.171.200.0/24",
                "181.214.208.0/24",
            ],
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive_path = root / "as-ip-blocks.tar.gz"
            with tarfile.open(archive_path, "w:gz") as tar:
                for asn, prefixes in (
                    (200449, ["178.248.232.0/21"]),
                    (209671, ["185.94.24.0/22"]),
                    (211112, ["185.222.140.0/22"]),
                    (202614, ["185.236.244.0/22"]),
                    (59796, ["88.212.248.0/22"]),
                    (
                        59692,
                        [
                            "186.2.163.0/24",
                            "186.2.160.0/24",
                            "31.57.152.0/24",
                            "45.135.239.0/24",
                            "89.125.171.0/24",
                            "89.219.1.0/24",
                            "93.171.200.0/24",
                            "181.214.208.0/24",
                        ],
                    ),
                ):
                    payload = json.dumps({"asn": asn, "prefixes": {"ipv4": prefixes, "ipv6": []}}).encode("utf-8")
                    info = tarfile.TarInfo(f"as/{asn}/aggregated.json")
                    info.size = len(payload)
                    import io
                    tar.addfile(info, io.BytesIO(payload))

            networks, manifest_rec, _ = extract_overlay_prefixes(
                root, None, registry_path=OVERLAY_DEFAULT_PATH, as_of=date(2026, 12, 8)
            )
            net_strs = {str(n) for n in networks}
            self.assertIn("186.2.163.0/24", net_strs)
            self.assertIn("186.2.160.0/24", net_strs)
            for foreign in excluded_list:
                self.assertNotIn(foreign, net_strs)
            self.assertEqual(manifest_rec["per_asn"]["AS59692"]["collapsed_cidrs"], 2)
            self.assertEqual(manifest_rec["per_asn"]["AS59692"]["excluded_prefixes"], sorted(excluded_list))

    def test_invalid_excluded_prefixes_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "overlay.tsv"
            for bad in ("31.57.152.1/24", "0.0.0.0/8", "31.57.152.0/24,31.57.152.0/24", ""):
                p.write_text(
                    "asn\tservice\tcountry\treason\treviewed_at\tsource_evidence\texcluded_prefixes\n"
                    f"AS59692\tDDoS-Guard\tAE\treason\t2026-12-08\thttps://rdap.db.ripe.net/autnum/59692\t{bad}\n",
                    encoding="utf-8",
                )
                with self.assertRaises(ValueError):
                    read_overlay_registry(p, as_of=date(2026, 12, 8))


if __name__ == "__main__":
    unittest.main()
