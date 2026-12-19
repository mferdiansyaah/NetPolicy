
import ipaddress


class FirewallAnalyzer:

    def analyze(self, rules: list[dict]) -> list[dict]:
        findings = []

        for rule in rules:
            rule_id = rule["id"]

            source = self._parse_network(
                rule["source"], "source", rule_id, findings
            )

            destination = self._parse_network(
                rule["destination"], "destination", rule_id, findings
            )

            if source is None or destination is None:
                continue

            if rule["action"].lower() != "allow":
                continue

            if source.prefixlen == 0:
                protocol = rule["protocol"].lower()
                port = rule["port"]

                if protocol == "tcp" and port in {22, 3389}:
                    findings.append({
                        "rule_id": rule_id,
                        "severity": "CRITICAL",
                        "issue": "Public Management Port Exposure",
                        "description": (
                            f"TCP port {port} is accessible "
                            "from any IP address."
                        )
                    })

                else:
                    findings.append({
                        "rule_id": rule_id,
                        "severity": "HIGH",
                        "issue": "Unrestricted Source Access",
                        "description": (
                            "Traffic is allowed from "
                            "any IP address."
                        )
                    })

        return findings

    def _parse_network(
        self,
        value: str,
        field: str,
        rule_id: str,
        findings: list[dict]
    ):
        try:
            return ipaddress.ip_network(value, strict=False)

        except (ValueError, TypeError):
            findings.append({
                "rule_id": rule_id,
                "severity": "ERROR",
                "issue": "Invalid Network Configuration",
                "description": (
                    f"The {field} network '{value}' "
                    "is not a valid IP network."
                )
            })

            return None
