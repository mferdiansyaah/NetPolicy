import json

from netpolicy.analyzer import FirewallAnalyzer

def main():

    with open("examples/firewall_rules.json") as file:
        rules = json.load(file)

    analyzer = FirewallAnalyzer()
    findings = analyzer.analyze(rules)
    print("\n=== NETPOLICY SECURITY ANALYSIS ===")

    if not findings:
        print("No security issues detected.")
        return

    for finding in findings:

        print(f"\n[{finding['severity']}]")
        print(f"Rule ID    : {finding['rule_id']}")
        print(f"Issue      : {finding['issue']}")
        print(f"Description: {finding['description']}")


if __name__ == "__main__":
    main()
