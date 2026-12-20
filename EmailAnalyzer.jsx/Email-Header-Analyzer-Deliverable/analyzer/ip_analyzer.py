import re
import ipaddress


def classify_ip(ip: str) -> str:
    """Classify an IP address."""

    try:
        ip_obj = ipaddress.ip_address(ip)

        # Documentation/example ranges
        documentation_networks = [
            ipaddress.ip_network("192.0.2.0/24"),
            ipaddress.ip_network("198.51.100.0/24"),
            ipaddress.ip_network("203.0.113.0/24"),
        ]

        for network in documentation_networks:
            if ip_obj in network:
                return "documentation"

        if ip_obj.is_loopback:
            return "loopback"

        if ip_obj.is_private:
            return "private"

        if ip_obj.is_link_local:
            return "link-local"

        if ip_obj.is_multicast:
            return "multicast"

        return "public"

    except ValueError:
        return "invalid"


def analyze_received_headers(raw_header: str) -> dict:
    """
    Extract IP addresses from Received headers
    and classify them.
    """

    received_headers = re.findall(
        r"^Received:\s*(.*)$",
        raw_header,
        re.IGNORECASE | re.MULTILINE
    )

    source_ips = []
    ip_details = []

    for header in received_headers:

        ips = re.findall(
            r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
            header
        )

        for ip in ips:

            if ip in source_ips:
                continue

            ip_type = classify_ip(ip)

            if ip_type == "invalid":
                continue

            source_ips.append(ip)

            ip_details.append({
                "ip": ip,
                "type": ip_type
            })

    return {
        "received_hops": len(received_headers),
        "source_ips": source_ips,
        "ip_details": ip_details
    }