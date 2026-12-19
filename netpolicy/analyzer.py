class FirewallAnalyzer:

    def analyze(self, rules: list[dict]) -> list[dict]:
        findings = []

        for rule in rules:
            if rule["action"].lower() != "allow":
                continue

            source = rule["source"]
            port = rule["port"]

            if source == "0.0.0.0/0":
                if port in [22, 3389]:
                    findings.append({
                        "rule_id": rule["id"],
                        "severity": "CRITICAL",
                        "issue": "Public Management Port Exposure",
                        "description": (
                            f"Port {port} is accessible "
                            "from any IPv4 address."
                        )
                    })

                else:
                    findings.append({
                        "rule_id": rule["id"],
                        "severity": "HIGH",
                        "issue": "Unrestricted Source Access",
                        "description": (
                            "Traffic is allowed from "
                            "any IPv4 address."
                        )
                    })
                    
        return findings