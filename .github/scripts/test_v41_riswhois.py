import gzip
import ipaddress
from pathlib import Path
import tempfile
import unittest

from v41_riswhois import parse_dump, corporate_report


class RISWhoisTest(unittest.TestCase):
    def test_threshold_and_moas(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "test.gz"
            with gzip.open(p, "wt") as stream:
                stream.write("% header\n13335\t1.1.1.0/24\t5\n1234\t1.1.1.0/24\t4\n1234\t0.0.0.0/0\t50\n")
            routes, counts = parse_dump(p, 4, minimum_rows=1)
            self.assertEqual(routes[ipaddress.ip_network("1.1.1.0/24")], {13335: 5, 1234: 4})
            self.assertEqual(counts["excluded"], 1)
            result = corporate_report([13335, 1234], {}, {4: routes})
            self.assertEqual(result["AS13335"]["families"]["ipv4"]["status"], "RIS_ONLY")
            self.assertEqual(result["AS1234"]["families"]["ipv4"]["status"], "LOW_VISIBILITY")
            self.assertEqual(result["AS1234"]["families"]["ipv6"]["status"], "UNKNOWN")

    def test_mapped_and_bad_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "test.gz"
            with gzip.open(p, "wt") as stream:
                stream.write("1234\t::ffff:0:0/96\t10\n1234\t2001:4860::/32\t6\n")
            rows, counts = parse_dump(p, 6, minimum_rows=1)
            self.assertEqual(len(rows), 1)
            self.assertEqual(counts["excluded"], 1)
            p.write_bytes(b"not gzip")
            with self.assertRaises(OSError):
                parse_dump(p, 6, minimum_rows=1)


if __name__ == "__main__":
    unittest.main()
