import socket
import time

import dns.resolver
import dns.reversename


# ============================================================
# CONFIGURATION
# ============================================================

DNS_RECORD_TYPES = [
    "A",
    "AAAA",
    "CNAME",
    "MX",
    "NS",
    "TXT",
    "SOA",
    "CAA",
    "SRV"
]

DNS_SERVERS = [
    "8.8.8.8",      # Google DNS
    "1.1.1.1"       # Cloudflare DNS
]

DNS_TIMEOUT = 3


# ============================================================
# DOMAIN CLEANING
# ============================================================

def clean_domain(domain):
    """
    Clean and normalize the user-provided domain.
    """

    domain = domain.strip().lower()

    if domain.startswith("https://"):
        domain = domain[8:]

    elif domain.startswith("http://"):
        domain = domain[7:]

    domain = domain.split("/")[0]

    # Remove port if present
    if ":" in domain and not domain.startswith("["):
        domain = domain.split(":")[0]

    domain = domain.rstrip(".")

    return domain


# ============================================================
# DNS RESOLVER
# ============================================================

def create_resolver(nameserver):
    """
    Create a DNS resolver using a specific DNS server.
    """

    resolver = dns.resolver.Resolver(
        configure=False
    )

    resolver.nameservers = [nameserver]

    resolver.timeout = DNS_TIMEOUT
    resolver.lifetime = DNS_TIMEOUT

    return resolver


def resolve_dns_record(domain, record_type):
    """
    Try DNS resolution using Google DNS first,
    then Cloudflare DNS as fallback.
    """

    for nameserver in DNS_SERVERS:

        try:

            resolver = create_resolver(
                nameserver
            )

            answers = resolver.resolve(
                domain,
                record_type
            )

            return answers

        except Exception:

            continue

    return None


# ============================================================
# IP ADDRESS INFORMATION
# ============================================================

def get_ip_addresses(domain):
    """
    Get all IPv4 and IPv6 addresses of a domain.
    """

    ipv4 = []
    ipv6 = []

    try:

        results = socket.getaddrinfo(
            domain,
            None,
            socket.AF_UNSPEC,
            socket.SOCK_STREAM
        )

        for result in results:

            ip = result[4][0]

            if ":" in ip:

                if ip not in ipv6:
                    ipv6.append(ip)

            else:

                if ip not in ipv4:
                    ipv4.append(ip)

    except socket.gaierror:
        pass

    return {
        "ipv4": ipv4,
        "ipv6": ipv6
    }


# ============================================================
# REVERSE DNS
# ============================================================

def get_reverse_dns(ip):
    """
    Perform reverse DNS / PTR lookup.
    """

    try:

        reverse_name = dns.reversename.from_address(
            ip
        )

        for nameserver in DNS_SERVERS:

            try:

                resolver = create_resolver(
                    nameserver
                )

                answer = resolver.resolve(
                    reverse_name,
                    "PTR"
                )

                return [
                    str(record).rstrip(".")
                    for record in answer
                ]

            except Exception:

                continue

    except Exception:

        pass

    return []


# ============================================================
# FORMAT DNS RECORD
# ============================================================

def format_dns_record(record_type, answer):
    """
    Convert DNS answer into JSON-friendly data.
    """

    # MX
    if record_type == "MX":

        return {
            "priority": answer.preference,
            "server": str(
                answer.exchange
            ).rstrip(".")
        }

    # SOA
    if record_type == "SOA":

        return {
            "primary_nameserver": str(
                answer.mname
            ).rstrip("."),

            "responsible_mailbox": str(
                answer.rname
            ).rstrip("."),

            "serial": answer.serial,

            "refresh": answer.refresh,

            "retry": answer.retry,

            "expire": answer.expire,

            "minimum": answer.minimum
        }

    # Other records
    value = str(answer)

    # Remove surrounding quotes
    if (
        value.startswith('"')
        and value.endswith('"')
    ):

        value = value[1:-1]

    return value.rstrip(".")


# ============================================================
# DNS RECORDS
# ============================================================

def get_dns_records(domain):
    """
    Retrieve important DNS records.
    """

    records = {}

    for record_type in DNS_RECORD_TYPES:

        answers = resolve_dns_record(
            domain,
            record_type
        )

        if answers is None:

            records[record_type] = []

            continue

        values = []

        for answer in answers:

            try:

                formatted = format_dns_record(
                    record_type,
                    answer
                )

                values.append(formatted)

            except Exception:

                continue

        records[record_type] = values

    return records


# ============================================================
# DNS RESOLUTION TIME
# ============================================================

def get_resolution_time(domain):
    """
    Measure approximate DNS resolution time.
    """

    start_time = time.perf_counter()

    try:

        socket.getaddrinfo(
            domain,
            None
        )

        end_time = time.perf_counter()

        return round(
            (end_time - start_time) * 1000,
            2
        )

    except socket.gaierror:

        return None


# ============================================================
# IP INTELLIGENCE
# ============================================================

def get_ip_intelligence(ip):
    return {"status": "Not configured"}


# ============================================================
# MAIN CHECK FUNCTION
# ============================================================

def check_domain(domain):
    """
    Main IP & DNS information checker.

    Returns structured dictionary data.
    """

    domain = clean_domain(domain)

    # Get IP addresses
    ip_information = get_ip_addresses(
        domain
    )

    # Get DNS records
    dns_records = get_dns_records(
        domain
    )

    # Reverse DNS and IP intelligence
    reverse_dns = {}
    ip_intelligence = {}

    all_ips = (
        ip_information["ipv4"]
        + ip_information["ipv6"]
    )

    for ip in all_ips:

        reverse_dns[ip] = get_reverse_dns(
            ip
        )

        ip_intelligence[ip] = (
            get_ip_intelligence(ip)
        )

    # Resolution time
    resolution_time = get_resolution_time(
        domain
    )

    # Resolution status
    is_resolved = bool(all_ips)

    return {

        "domain": domain,

        "resolution_status": (
            "Resolved"
            if is_resolved
            else "Unable to resolve"
        ),

        "resolution_time_ms":
            resolution_time,

        "ip_addresses": {

            "ipv4":
                ip_information["ipv4"],

            "ipv6":
                ip_information["ipv6"]
        },

        "reverse_dns":
            reverse_dns,

        "ip_intelligence":
            ip_intelligence,

        "dns_records":
            dns_records
    }


# ============================================================
# DISPLAY RESULT
# ============================================================

def display_result(result):

    print("\n" + "=" * 65)

    print(
        "              IP & DNS INFORMATION"
    )

    print("=" * 65)

    # --------------------------------------------------------
    # DOMAIN
    # --------------------------------------------------------

    print(
        f"\nDomain: {result['domain']}"
    )

    print(
        f"Resolution Status: "
        f"{result['resolution_status']}"
    )

    if result[
        "resolution_time_ms"
    ] is not None:

        print(
            f"DNS Resolution Time: "
            f"{result['resolution_time_ms']} ms"
        )

    # --------------------------------------------------------
    # IP ADDRESSES
    # --------------------------------------------------------

    print("\n" + "-" * 65)
    print("IP ADDRESSES")
    print("-" * 65)

    print("\nIPv4:")

    ipv4 = result[
        "ip_addresses"
    ]["ipv4"]

    if ipv4:

        for ip in ipv4:

            print(
                f"  - {ip}"
            )

    else:

        print(
            "  Not found"
        )

    print("\nIPv6:")

    ipv6 = result[
        "ip_addresses"
    ]["ipv6"]

    if ipv6:

        for ip in ipv6:

            print(
                f"  - {ip}"
            )

    else:

        print(
            "  Not found"
        )

    # --------------------------------------------------------
    # REVERSE DNS
    # --------------------------------------------------------

    print("\n" + "-" * 65)
    print("REVERSE DNS")
    print("-" * 65)

    if result["reverse_dns"]:

        for ip, hostnames in (
            result["reverse_dns"].items()
        ):

            if hostnames:

                for hostname in hostnames:

                    print(
                        f"  {ip} -> "
                        f"{hostname}"
                    )

            else:

                print(
                    f"  {ip} -> "
                    f"Not found"
                )

    else:

        print(
            "  No IP addresses available"
        )

    # --------------------------------------------------------
    # IP INTELLIGENCE
    # --------------------------------------------------------

    print("\n" + "-" * 65)
    print("IP INTELLIGENCE")
    print("-" * 65)

    for ip, info in (
        result["ip_intelligence"].items()
    ):

        print(f"\n{ip}:")

        if info.get(
            "status"
        ) != "Available":

            print(
                "  Information: Not configured; "
                "no third-party geolocation lookup was performed."
            )

            continue

        print(
            f"  ASN: "
            f"{info.get('asn') or 'N/A'}"
        )

        print(
            f"  Organization: "
            f"{info.get('organization') or 'N/A'}"
        )

        print(
            f"  ISP: "
            f"{info.get('isp') or 'N/A'}"
        )

        print(
            f"  Country: "
            f"{info.get('country') or 'N/A'}"
        )

        print(
            f"  Country Code: "
            f"{info.get('country_code') or 'N/A'}"
        )

        print(
            f"  Region: "
            f"{info.get('region') or 'N/A'}"
        )

        print(
            f"  City: "
            f"{info.get('city') or 'N/A'}"
        )

        print(
            f"  Latitude: "
            f"{info.get('latitude') or 'N/A'}"
        )

        print(
            f"  Longitude: "
            f"{info.get('longitude') or 'N/A'}"
        )

    # --------------------------------------------------------
    # DNS RECORDS
    # --------------------------------------------------------

    print("\n" + "-" * 65)
    print("DNS RECORDS")
    print("-" * 65)

    for record_type, values in (
        result["dns_records"].items()
    ):

        print(
            f"\n{record_type}:"
        )

        if not values:

            print(
                "  Not found"
            )

            continue

        for value in values:

            # MX
            if record_type == "MX":

                print(
                    f"  - Priority: "
                    f"{value['priority']}, "
                    f"Server: "
                    f"{value['server']}"
                )

            # SOA
            elif record_type == "SOA":

                print(
                    f"  - Primary NS: "
                    f"{value['primary_nameserver']}"
                )

                print(
                    f"    Responsible: "
                    f"{value['responsible_mailbox']}"
                )

                print(
                    f"    Serial: "
                    f"{value['serial']}"
                )

                print(
                    f"    Refresh: "
                    f"{value['refresh']}"
                )

                print(
                    f"    Retry: "
                    f"{value['retry']}"
                )

                print(
                    f"    Expire: "
                    f"{value['expire']}"
                )

                print(
                    f"    Minimum: "
                    f"{value['minimum']}"
                )

            else:

                print(
                    f"  - {value}"
                )

    print("\n" + "=" * 65)

    print(
        "                 CHECK COMPLETED"
    )

    print("=" * 65)


# ============================================================
# PROGRAM ENTRY POINT
# ============================================================

if __name__ == "__main__":

    print("=" * 65)

    print(
        "           IP & DNS INFORMATION CHECKER"
    )

    print("=" * 65)

    domain = input(
        "\nEnter domain name: "
    )

    if not domain.strip():

        print(
            "\nError: Domain name cannot be empty."
        )

    else:

        print(
            "\nCollecting IP & DNS information..."
        )

        result = check_domain(
            domain
        )

        display_result(
            result
        )