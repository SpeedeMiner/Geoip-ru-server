import ipaddress
import tempfile
import unittest
from pathlib import Path

from v42_shadow_parity import compare, differences, require_equal, FIELDS, command


class Shadow(unittest.TestCase):
    def test_compare(self):
        n = ipaddress.ip_network
        row, gone, gained = compare([n("2001:db8::/32")], [n("2001:db8::/33")])
        self.assertEqual(row["removed"]["6"], [1, 2**95])
        self.assertFalse(gained)
        with self.assertRaises(ValueError):
            require_equal(gone)

    def test_header(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "diff.tsv"
            self.assertEqual(differences(file, [], None), 0)
            self.assertEqual(file.read_text().strip().split("\t"), FIELDS)

    def test_legacy_cli(self):
        self.assertEqual(len(command('"$OFFLINE_TOOLS/geoip-direct')), 26)
