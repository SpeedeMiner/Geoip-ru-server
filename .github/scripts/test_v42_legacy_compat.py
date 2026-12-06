import ipaddress
import unittest

from v42_legacy_compat import reconstruct, quorum


def nets(*values):
    return {ipaddress.ip_network(value) for value in values}


class AdmissionMath(unittest.TestCase):
    def test_quorum(self):
        groups = dict(grimbird=nets("1.2.3.0/24"), davoyan=nets("1.2.3.0/26"),
                      digne=nets("2.0.0.0/8"), golukon=nets("2.0.0.0/8"))
        self.assertEqual(quorum(groups, nets("1.2.3.128/25")), nets("1.2.3.0/26", "1.2.3.128/25"))
        self.assertIn(ipaddress.ip_network("2.0.0.0/8"), quorum(groups, set(), False))

    def test_carve(self):
        args = (dict(trusted=nets("1.2.3.0/24"), grimbird=set(), davoyan=set()),
                nets("1.2.3.0/26"), set(), set(), nets("1.2.3.128/25"))
        self.assertEqual(reconstruct(*args)["P06"], nets("1.2.3.64/26"))
        self.assertEqual(reconstruct(*args, single_pass=True)["P06"],
                         nets("1.2.3.64/26", "1.2.3.128/25"))
