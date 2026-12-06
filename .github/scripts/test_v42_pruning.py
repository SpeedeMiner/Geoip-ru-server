import json
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import ipaddress

from build_v41_overlay import load_service_inputs, read_temporary_retention
from validate_v41_source_health import required_sources
from v42_geoip_admission import classify
from v42_sources import select, RETIRED
from v42_reports import FILES
from v42_sources import EXTRACT_RETIRED

DATA = Path(__file__).resolve().parents[1] / "data"


class PruningTests(unittest.TestCase):
    def test_profiles(self):
        groups = json.loads((DATA / "v41-upstream-sources.json").read_bytes())
        names = lambda mode: {n for g in select(groups, mode) for n in g["files"]}
        self.assertEqual(names("reference"), RETIRED)
        self.assertEqual(names("legacy") - RETIRED, names("v42"))
        self.assertFalse(names("v42") & RETIRED)
        self.assertEqual(len(required_sources("v42")), 22)
        self.assertEqual(len(required_sources("legacy")), 28)
        self.assertEqual(len(FILES.keys() - EXTRACT_RETIRED), 8)
        self.assertEqual(read_temporary_retention(DATA / "v41-temporary-release-retention.tsv"), {})
        self.assertEqual(len(read_temporary_retention(DATA / "v41-legacy-retention.tsv")), 6)

    def test_services_without_retired_files(self):
        args = SimpleNamespace(w1zardz=Path("w1"), escapingworm=None)
        with patch("build_v41_overlay.parse_cidr_file", return_value=({ipaddress.ip_network("192.0.2.0/24")}, {"raw_rows": 1})):
            sources, _, _ = load_service_inputs(args, reduced=True)
        self.assertEqual(set(sources), {"w1zardz-service-direct"})

    def test_no_quorum(self):
        for name in ("grimbird", "davoyan"):
            self.assertIsNone(classify(name, "RU", reduced=True))
            self.assertEqual(classify(name, "RU"), name)
        self.assertEqual(classify("loyalsoldier-private", "PRIVATE", reduced=True), "private")
