#!/usr/bin/env python3
"""Stage C regression tests: automated review schedule, legacy retention, and Yandex Turkey."""
from __future__ import annotations

import ipaddress
import json
import shutil
import tempfile
import unittest
from datetime import date, datetime, timezone
from pathlib import Path

from v42_asn_audit import BoundedHttpClient
from v42_asn_research import IntervalSet, SourceUnavailableError
from v42_review_schedule import (
    DATE_SPECS,
    REGISTRY_POLICIES,
    audit_review_dates,
    investigate_static_override_entry,
    load_review_state,
)

REPO_DATA = Path(__file__).resolve().parent.parent / "data"


def _mock_client(responses: dict[str, dict | Exception]) -> BoundedHttpClient:
    def fetch(url: str, _timeout: float) -> bytes:
        for needle, payload in responses.items():
            if needle in url:
                if isinstance(payload, Exception):
                    raise payload
                return json.dumps(payload).encode("utf-8")
        return json.dumps({"data": {}}).encode("utf-8")

    return BoundedHttpClient(min_interval=0.0, max_retries=0, fetcher=fetch)


class ReviewScheduleStageCTests(unittest.TestCase):
    def test_all_dated_registries_have_explicit_policies(self):
        for filename, *_ in DATE_SPECS:
            self.assertIn(filename, REGISTRY_POLICIES)
            pol = REGISTRY_POLICIES[filename]
            self.assertTrue(pol["evidence_required"])
            self.assertTrue(pol["mandatory_checks"])

    def test_legacy_retention_completes_once_and_does_not_repeat_overdue_warnings(self):
        client = _mock_client({
            "prefix-overview/data.json": {"data": {"asns": [{"asn": 17561}], "announced": True}},
            "rir-stats-country/data.json": {"data": {"located_resources": [{"location": "SC"}]}},
        })
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            data_dir.mkdir()
            for fname in (
                *(spec[0] for spec in DATE_SPECS),
                "geoip_RU_company_asns.tsv",
                "v41-global-infrastructure-asns.tsv",
            ):
                shutil.copy2(REPO_DATA / fname, data_dir / fname)
            state_path = Path(tmp) / "review_state.json"

            # First run on 2026-12-18 (overdue) investigates all 6 and records HISTORICAL_REVIEW_COMPLETED
            r1 = audit_review_dates(
                data_dir,
                as_of=date(2026, 12, 18),
                review_state_path=state_path,
                client=client,
            )
            self.assertEqual(r1["counts"]["HISTORICAL_COMPLETED"], 6)
            self.assertEqual(r1["counts"]["OVERDUE"], 0)
            self.assertEqual(r1["status"], "PASS")
            st = load_review_state(state_path)
            self.assertEqual(len(st["entries"]), 6)

            # Second run does NOT re-emit overdue warnings for completed historical entries
            r2 = audit_review_dates(
                data_dir,
                as_of=date(2027, 1, 10),
                review_state_path=state_path,
                client=None,
            )
            self.assertEqual(r2["counts"]["HISTORICAL_COMPLETED"], 6)
            self.assertEqual(r2["counts"]["OVERDUE"], 0)
            self.assertEqual(r2["status"], "PASS")

    def test_yandex_turkey_retain_and_renew_and_insufficient_evidence(self):
        now = datetime(2027, 2, 3, 12, 0, tzinfo=timezone.utc)
        dat_set = IntervalSet([ipaddress.ip_network("45.148.65.0/24"), ipaddress.ip_network("2a14:48c6::/48")])

        # Confirmed AS212066 with AE RIR country -> RETAIN_AND_RENEW
        client_ok = _mock_client({
            "as-overview/data.json?resource=AS212066": {"data": {"holder": "YANDEX-TR", "announced": True}},
            "announced-prefixes/data.json?resource=AS212066": {"data": {"prefixes": [{"prefix": "45.148.65.0/24"}]}},
            "rir-stats-country/data.json?resource=AS212066": {"data": {"located_resources": [{"location": "AE"}]}},
            "prefix-overview/data.json": {"data": {"asns": [{"asn": 212066}]}},
        })
        res_ok = investigate_static_override_entry(
            cidr="45.148.65.0/24",
            asn_str="AS212066",
            client=client_ok,
            dat_ru_set=dat_set,
            company_registry={212066: {"group": "Yandex", "entity": "Yandex Turkey", "evidence": ""}},
            global_guard_asns=frozenset({714}),
            now=now,
        )
        self.assertEqual(res_ok["decision"], "RETAIN_AND_RENEW")
        self.assertEqual(res_ok["dat_covered_ips"], 256)

        # Insufficient evidence / source unavailable -> preserves override (EVIDENCE_INSUFFICIENT)
        class FailingClient(BoundedHttpClient):
            def get_json(self, url: str):
                raise SourceUnavailableError("503 unavailable")

        res_fail = investigate_static_override_entry(
            cidr="45.148.65.0/24",
            asn_str="AS212066",
            client=FailingClient(min_interval=0.0, max_retries=0),
            dat_ru_set=dat_set,
            company_registry={212066: {"group": "Yandex", "entity": "Yandex Turkey", "evidence": ""}},
            global_guard_asns=frozenset({714}),
            now=now,
        )
        self.assertEqual(res_fail["decision"], "EVIDENCE_INSUFFICIENT")


if __name__ == "__main__":
    unittest.main()
