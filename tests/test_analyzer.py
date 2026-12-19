import unittest
from netpolicy.analyzer import FirewallAnalyzer

class TestFirewallAnalyzer(unittest.TestCase):

    def setUp(self):
        self.analyzer = FirewallAnalyzer()

    def test_public_ssh_access(self):
        rules = [{
            "id": "FW-001",
            "action": "allow",
            "source": "0.0.0.0/0",
            "destination": "10.10.20.10/32",
            "protocol": "tcp",
            "port": 22
        }]

        findings = self.analyzer.analyze(rules)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "CRITICAL")

    def test_restricted_source(self):
        rules = [{
            "id": "FW-002",
            "action": "allow",
            "source": "192.168.10.0/24",
            "destination": "10.10.20.20/32",
            "protocol": "tcp",
            "port": 443
        }]

        findings = self.analyzer.analyze(rules)

        self.assertEqual(findings, [])

    def test_invalid_source_network(self):
        rules = [{
            "id": "FW-003",
            "action": "allow",
            "source": "192.168.10.999/24",
            "destination": "10.10.20.20/32",
            "protocol": "tcp",
            "port": 443
        }]

        findings = self.analyzer.analyze(rules)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "ERROR")


if __name__ == "__main__":
    unittest.main()
