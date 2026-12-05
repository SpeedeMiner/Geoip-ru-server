import ipaddress
import tempfile
import unittest
from datetime import date
from pathlib import Path

import v41_corporate_review_report as review


class CorporateReviewTests(unittest.TestCase):
    def test_fresh_dns_status_never_treats_missing_as_inactive(self):
        net = ipaddress.ip_network("1.1.1.0/24")
        host = ipaddress.ip_network("1.1.1.2/32")
        self.assertEqual(review.dns_conflict(net, {"ip": set(), "resolve": None})[0], "unknown")
        self.assertEqual(review.dns_conflict(net, {"ip": {host}, "resolve": None})[0], "active")
        self.assertEqual(review.dns_conflict(net, {"ip": set(), "resolve": set()})[0], "inactive")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "feed"
            path.write_text("1.1.1.0/24\n")
            self.assertIsNone(review.fresh_dns_feed(path, "test", minimum=1))
            path.write_text("1.1.1.2\n")
            self.assertEqual(review.fresh_dns_feed(path, "test", minimum=1), {host})

    def test_byoip_due_date_is_reported_without_asn_claim(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'retention.tsv'
            path.write_text('prefix\tprevious_release\treview_on\n')
            net = ipaddress.ip_network('1.1.1.0/24')
            records = {net: {'company': 'Example', 'review_after': '2026-12-05'}}
            rows = review.collect({}, path, set(), set(), set(), {net}, date(2026, 12, 5), records)
            self.assertEqual(rows[0]['due_status'], 'due')
            self.assertIsNone(rows[0]['asn'])
            self.assertEqual(rows[0]['byoip_company'], 'Example')

    def test_fragmentation_separates_address_families(self):
        rows = {ipaddress.ip_network('1.1.1.0/24'), ipaddress.ip_network('2.0.0.0/8'),
                ipaddress.ip_network('2001:db8::/32')}
        result = review.fragmentation(rows)
        self.assertEqual(result['ipv4']['prefixes_24_to_32'], 1)
        self.assertEqual(result['ipv4']['share_24_to_32'], .5)
        self.assertEqual(result['ipv6']['cidrs'], 1)

    def test_due_record_deduplicates_sources_and_reports_overlap(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'retention.tsv'
            path.write_text('prefix\tprevious_release\treview_on\n1.1.1.0/24\tabc\t2026-12-17\n')
            overrides = {'1.1.1.0/24': {'asn': 'AS1', 'review_after': '2026-12-17'}}
            net = ipaddress.ip_network('1.1.1.0/24')
            host = ipaddress.ip_network('1.1.1.3/32')
            rows = review.collect(overrides, path, {net}, set(), {host}, {net}, date(2026, 12, 10))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]['due_status'], 'soon')
            self.assertEqual(rows[0]['hard_overlap_addresses'], 1)
            self.assertTrue(rows[0]['final_ru_cover'])
            self.assertFalse(rows[0]['rir_cover'])


if __name__ == '__main__':
    unittest.main()
