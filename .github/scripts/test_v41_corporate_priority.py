import ipaddress
import tempfile
import unittest
from pathlib import Path
import v41_corporate_priority as p


def nets(*items):
    return {ipaddress.ip_network(item) for item in items}


def contains(sets, address):
    a = ipaddress.ip_address(address)
    return any(a.version == n.version and a in n for n in sets)


class PriorityTests(unittest.TestCase):
    def test_timeweb_origin_is_recognized_as_local_cloud(self):
        with tempfile.TemporaryDirectory() as tmp:
            origin = Path(tmp) / 'origins.txt'
            origin.write_text('5.42.127.0/24 # AS210976[Timeweb]\n', encoding='utf-8')
            self.assertEqual(p.local_cloud_prefixes(origin), nets('5.42.127.0/24'))

    def test_core_and_byoip_survive_geo_and_external_but_not_mandatory(self):
        masks = p.compute_masks(nets('1.1.1.0/24'), nets('2.2.2.0/24'),
            nets('1.1.1.0/28'), nets('1.1.1.16/28'), nets('1.1.1.0/24', '3.3.3.0/24'),
            nets('2.2.2.0/24', '4.4.4.0/24'))
        out = p.apply_to_direct(nets('3.3.3.0/24', '4.4.4.0/24'), masks)
        self.assertFalse(contains(out, '1.1.1.1'))
        self.assertFalse(contains(out, '1.1.1.17'))
        self.assertTrue(contains(out, '1.1.1.33'))
        self.assertTrue(contains(out, '2.2.2.1'))
        self.assertFalse(contains(out, '3.3.3.1'))
        self.assertFalse(contains(out, '4.4.4.1'))
        self.assertEqual(masks['conflicts']['ipv4']['external']['addresses'], '256')
        self.assertEqual(masks['conflicts']['ipv4']['geography']['addresses'], '256')

    def test_local_cloud_rejects_external_subnet_but_mandatory_wins(self):
        local = nets('5.5.5.0/24')
        masks = p.compute_masks(set(), set(), set(), nets('5.5.5.1/32'),
                                nets('5.5.5.0/24'), set(), local)
        out = p.apply_to_direct(local, masks)
        self.assertFalse(contains(out, '5.5.5.1'))
        self.assertTrue(contains(out, '5.5.5.2'))

    def test_ipv6_partial_overlap_exact_subtraction(self):
        masks = p.compute_masks(nets('2001:db8::/48'), set(), set(),
                                nets('2001:db8:1::/48'),
                                nets('2001:db8::/47'), nets('2001:db8::/47'))
        out = p.apply_to_direct(nets('2001:db8::/47'), masks)
        self.assertTrue(contains(out, '2001:db8::1'))
        self.assertFalse(contains(out, '2001:db8:1::1'))


if __name__ == '__main__':
    unittest.main()
