"""Offline dependency-class and quorum regressions."""
import unittest
from datetime import datetime, timedelta, timezone

from v42_source_independence import GEO, asn_independence, make_asn_claim, network_components, summarize

NOW = datetime(2026, 12, 12, tzinfo=timezone.utc)
GAP = timedelta(hours=6)
MATCH = timedelta(minutes=30)


def row(asn, ip, source="GLOBALPING", hour=8, country="RU", result="TCP_CONNECTED"):
    line = {"GLOBALPING": "GLOBALPING", "VPN_GATE_VOLUNTEER": "VPN_GATE_VOLUNTEER",
            "RIPE_ATLAS": "RIPE_ATLAS"}[source]
    stamp = NOW - timedelta(hours=hour)
    return {"source": source, "upstream_source": line, "access_asn": asn,
            "reported_asn": asn, "exit_ip": ip, "country": country,
            "network_classification": "RESIDENTIAL_ISP", "target_id": "t",
            "af": 4, "result": result, "start": stamp, "end": stamp}


def summary(rows):
    return summarize(rows, bounds=lambda r: (r["start"], r["end"]),
                     gap=GAP, match=MATCH,
                     positive_control=lambda r: r["result"] == "TCP_CONNECTED")


class IndependenceTests(unittest.TestCase):
    def test_asn_lineage_map_and_claim_types(self):
        ts = NOW.isoformat()
        sources = ["ripestat:as-overview", "ripestat:rir-stats-country",
                   "rdap:ripe-autnum", "ripestat:prefix-whois",
                   "ripe-ris:prefixes", "routeviews:prefixes", "ipverse:asn-prefixes"]
        signals = [
            make_asn_claim("ripestat:as-overview", 12345, ts, "RU", GEO),
            make_asn_claim("rdap:ripe-autnum", 12345, ts, "RU", GEO),
        ]
        result = asn_independence(sources, 12345, ts, signals, [])
        self.assertEqual(result["raw_source_count"], 7)
        self.assertEqual(result["effective_independent_count"], 2)
        self.assertEqual(result["regional"]["effective_independent_count"], 1)
        self.assertEqual(result["regional"]["status"], "UNKNOWN")
        self.assertIsNone(make_asn_claim("ripestat:announced-prefixes", 12345, ts, "RU", GEO))
        self.assertIsNone(make_asn_claim("rdap:ripe-autnum-spoof", 12345, ts, "RU", GEO))
        signals[1]["upstream_lineage"] = "forged"
        self.assertEqual(asn_independence(sources, 12345, ts, signals, [])["regional"]["effective_independent_count"], 1)
        self.assertEqual(asn_independence(sources, 12345, None, signals, [])["effective_independent_count"], 0)

    def test_same_asn_across_mechanisms(self):
        rows = [row(12345, "8.8.8.8"), row(12345, "9.9.9.9", "VPN_GATE_VOLUNTEER")]
        result = summary(rows)
        self.assertEqual(result["effective_independent_count"]["access_asns"], 1)
        self.assertEqual(result["subscriber_quorum_status"], "UNKNOWN")
        self.assertIn("SAME_ACCESS_ASN",
                      {d["collapsed_reason"] for d in result["collapsed_observations"]})

    def test_subnet_and_transitive_aliases(self):
        for first, second, third in [
            ("8.8.8.8", "8.8.8.9", "9.9.9.9"),
            ("2001:4860:4860::8888", "2001:4860:4860:1::1", "2606:4700::1111"),
        ]:
            rows = [row(12345, first), row(12346, second), row(12346, third)]
            components, reasons = network_components(rows, "access_asn")
            self.assertEqual(len(set(components)), 1)
            self.assertIn("SAME_EGRESS_SUBNET", {r["collapsed_reason"] for r in reasons})

    def test_same_lineage_and_temporal_burst(self):
        rows = [row(12345 + i, f"8.{i + 1}.8.8") for i in range(5)]
        for i, item in enumerate(rows):
            item["start"] += timedelta(seconds=45 * i)
            item["end"] = item["start"]
        result = summary(rows)
        self.assertEqual(result["effective_independent_count"]["source_families"], 1)
        self.assertEqual(result["effective_independent_count"]["time_windows"], 1)
        self.assertEqual(result["subscriber_quorum_status"], "UNKNOWN")

    def test_nonresidential_and_missing(self):
        a, b, c = row(12345, "8.8.8.8"), row(12346, "9.9.9.9"), row(None, "1.1.1.1")
        a["network_classification"] = b["network_classification"] = "HOSTING_DC"
        result = summary([a, b, c])
        self.assertEqual(result["effective_independent_count"]["access_asns"], 0)
        self.assertEqual(result["subscriber_quorum_status"], "UNKNOWN")
        self.assertEqual({d["collapsed_reason"] for d in result["collapsed_observations"]},
                         {"MISSING_PROVENANCE", "NON_RESIDENTIAL_VANTAGE",
                          "SHARED_UPSTREAM_LINEAGE"})

    def test_conflict(self):
        a, b = row(12345, "8.8.8.8"), row(12345, "9.9.9.9", result="TCP_TIMEOUT")
        self.assertEqual(summary([a, b])["subscriber_quorum_status"], "CONFLICT")
        b["access_asn"] = 12346
        self.assertEqual(summary([a, b])["subscriber_quorum_status"], "CONFLICT")

    def test_positive_and_gap_boundary(self):
        rows = []
        for hour in (8, 2):
            rows.extend([row(12345, "8.8.8.8", hour=hour),
                         row(12346, "9.9.9.9", "VPN_GATE_VOLUNTEER", hour),
                         row(12347, "1.1.1.1", "RIPE_ATLAS", hour, "DE")])
        result = summary(rows)
        self.assertEqual(result["subscriber_quorum_status"], "CORROBORATED_ADVISORY")
        self.assertEqual(result["effective_independent_count"]["controlled_quorum_windows"], 2)
        for item in rows[3:]:
            item["start"] -= timedelta(seconds=1)
            item["end"] = item["start"]
        self.assertEqual(summary(rows)["subscriber_quorum_status"], "UNKNOWN")
        self.assertEqual(summary(rows[:2])["subscriber_quorum_status"], "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
