
import unittest

from netpolicy.network import NetworkAnalyzer


class TestNetworkAnalyzer(unittest.TestCase):

    def setUp(self):
        self.analyzer = NetworkAnalyzer()

    def test_same_network(self):
        result = self.analyzer.is_same_network(
            "192.168.10.0/24",
            "192.168.10.0/24"
        )

        self.assertTrue(result)

    def test_contains_ip(self):
        result = self.analyzer.contains_ip(
            "192.168.10.0/24",
            "192.168.10.25"
        )

        self.assertTrue(result)

    def test_overlapping_networks(self):
        result = self.analyzer.overlaps(
            "192.168.10.0/24",
            "192.168.10.128/25"
        )

        self.assertTrue(result)

    def test_non_overlapping_networks(self):
        result = self.analyzer.overlaps(
            "192.168.10.0/24",
            "192.168.20.0/24"
        )

        self.assertFalse(result)


if __name__ == "__main__":
    unittest.main()
