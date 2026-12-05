import ipaddress
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import v41_corporate_ris_audit as audit


class CorporateRisAuditTests(unittest.TestCase):
    def test_selects_only_core(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'policy.tsv'
            path.write_text('ASN\tEXCEPTION_CLASS\nAS12\tCORE_CORPORATE\nAS13\tSHARED_INFRA\n')
            self.assertEqual(audit.core_asns(path), [12])

    def test_timeout_is_unknown(self):
        end = datetime.now(timezone.utc)
        with patch.object(audit, 'get_ris', side_effect=TimeoutError('timeout')):
            row = audit.crosscheck(12, {}, end - timedelta(days=1), end)
        self.assertEqual(row['status'], 'unknown')
        self.assertEqual(row['reason_type'], 'TimeoutError')

    def test_missing_ipverse_is_not_no_routes(self):
        end = datetime.now(timezone.utc).replace(microsecond=0)
        start = end - timedelta(days=1)
        data = {4: {ipaddress.ip_network('1.1.1.0/24')}, 6: set()}
        metadata = {'query_starttime': start.isoformat(), 'query_endtime': end.isoformat()}
        with patch.object(audit, 'get_ris', return_value=(data, metadata)):
            row = audit.crosscheck(12, {}, start, end)
        self.assertEqual(row['status'], 'unknown')
        self.assertEqual(row['ris_prefixes']['ipv4'], ['1.1.1.0/24'])


if __name__ == '__main__':
    unittest.main()
