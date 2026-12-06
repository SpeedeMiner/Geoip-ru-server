import ipaddress
import unittest

from v42_geoip_admission import approved, classify, validate_masks


class Admission(unittest.TestCase):
    def test_roles(self):
        for source, category in (("v2fly", " KZ "), ("loyalsoldier-by", "by"), ("loyalsoldier", "ru")):
            self.assertEqual(classify(source, category), "trusted")
        self.assertEqual(classify("grimbird", "RU-msk"), "grimbird")
        for token in ("blocked", "blacklist", "deny", "antifilter", "re-filter"):
            self.assertIsNone(classify("grimbird", "ru-" + token))
        for token in ("direct", "whitelist", "wl-ru"):
            self.assertEqual(classify("grimbird", "ru-" + token), "candidate")
        self.assertEqual(classify("davoyan", "wl-ru"), "candidate")
        for source in ("golukon", "digne"):
            self.assertEqual(classify(source, "ru"), "advisory")
            self.assertEqual(classify(source, "ru", False), source)

    def test_masks(self):
        validate_masks({"min_bits_32": 8, "min_bits_128": 24})
        for a, b in ((7, 24), (8, 23)):
            with self.assertRaises(ValueError):
                validate_masks({"min_bits_32": a, "min_bits_128": b})
        for cidr in ("2001:b28:f23c::/47", "1.2.0.0/16", "2001:db8::/112"):
            self.assertTrue(approved(ipaddress.ip_network(cidr)))
        for cidr in ("1.2.0.0/15", "2001:db8::/111"):
            self.assertFalse(approved(ipaddress.ip_network(cidr)))
