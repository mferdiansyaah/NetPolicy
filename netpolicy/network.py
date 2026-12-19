
import ipaddress


class NetworkAnalyzer:

    def get_network(self, cidr: str):
        return ipaddress.ip_network(cidr, strict=False)

    def is_same_network(self, first: str, second: str) -> bool:
        network_a = self.get_network(first)
        network_b = self.get_network(second)

        return (
            network_a.version == network_b.version
            and network_a == network_b
        )

    def contains_ip(self, cidr: str, address: str) -> bool:
        network = self.get_network(cidr)
        ip = ipaddress.ip_address(address)

        return ip in network

    def overlaps(self, first: str, second: str) -> bool:
        network_a = self.get_network(first)
        network_b = self.get_network(second)

        if network_a.version != network_b.version:
            return False

        return network_a.overlaps(network_b)
