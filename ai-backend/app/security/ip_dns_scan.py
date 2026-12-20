from __future__ import annotations

import ipaddress
import re
import threading
import time
from collections import defaultdict, deque
from itertools import islice
from typing import Any

import dns.exception
import dns.resolver
import dns.reversename

DNS_RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "SRV")
DNS_QUERY_TIMEOUT_SECONDS = 0.75
DNS_TOTAL_TIMEOUT_SECONDS = 8.0
MAX_RECORDS_PER_TYPE = 20
MAX_IP_ADDRESSES = 20
MAX_PTR_LOOKUPS = 5
IP_DNS_RATE_LIMIT = 20
IP_DNS_RATE_WINDOW_SECONDS = 60

_LABEL_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "fc00::/7",
    )
)
_RESERVED_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "0.0.0.0/8",
        "100.64.0.0/10",
        "240.0.0.0/4",
        "192.0.2.0/24",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "::/128",
        "2001:db8::/32",
    )
)
_rate_lock = threading.Lock()
_user_requests: dict[int, deque[float]] = defaultdict(deque)


class InvalidLookupTarget(ValueError):
    pass


class DNSConfigurationError(RuntimeError):
    pass


class IPDNSRateLimitExceeded(Exception):
    def __init__(self, retry_after: int):
        self.retry_after = retry_after
        super().__init__("Too many IP/DNS lookups. Please try again later.")


def enforce_ip_dns_rate_limit(user_id: int) -> None:
    now = time.monotonic()
    cutoff = now - IP_DNS_RATE_WINDOW_SECONDS
    with _rate_lock:
        requests = _user_requests[user_id]
        while requests and requests[0] <= cutoff:
            requests.popleft()
        if len(requests) >= IP_DNS_RATE_LIMIT:
            retry_after = max(1, int(requests[0] + IP_DNS_RATE_WINDOW_SECONDS - now + 0.999))
            raise IPDNSRateLimitExceeded(retry_after)
        requests.append(now)


def normalize_lookup_target(value: str) -> tuple[str, ipaddress.IPv4Address | ipaddress.IPv6Address | None]:
    if not isinstance(value, str):
        raise InvalidLookupTarget("Enter a valid domain name or IP address.")
    raw = value.strip()
    if not raw or len(raw) > 255 or any(character.isspace() for character in raw):
        raise InvalidLookupTarget("Enter a valid domain name or IP address.")

    candidate = raw
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    elif "[" in candidate or "]" in candidate:
        raise InvalidLookupTarget("Enter a valid domain name or IP address.")

    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        address = None
    if address is not None:
        if getattr(address, "scope_id", None):
            raise InvalidLookupTarget("IPv6 zone identifiers are not supported.")
        return str(address), address
    if any(character in raw for character in "/?#@:\\"):
        raise InvalidLookupTarget("Enter a domain name or a plain IPv4/IPv6 address, not a URL.")

    domain = raw.rstrip(".")
    try:
        ascii_domain = domain.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise InvalidLookupTarget("The domain name is invalid.") from exc

    if not ascii_domain or len(ascii_domain) > 253:
        raise InvalidLookupTarget("The domain name is invalid.")
    labels = ascii_domain.split(".")
    if len(labels) < 2 or any(not _LABEL_PATTERN.fullmatch(label) for label in labels):
        raise InvalidLookupTarget("Enter a valid fully qualified domain name or IP address.")
    if all(label.isdigit() for label in labels):
        raise InvalidLookupTarget("The IP address is invalid.")
    return ascii_domain, None


def classify_ip(address: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    parsed = address if isinstance(address, (ipaddress.IPv4Address, ipaddress.IPv6Address)) else ipaddress.ip_address(address)
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        return classify_ip(parsed.ipv4_mapped)
    if parsed.is_loopback:
        return "Loopback"
    if parsed.is_link_local:
        return "Link-local"
    if parsed.is_multicast:
        return "Multicast"
    if parsed.is_reserved or any(parsed.version == network.version and parsed in network for network in _RESERVED_NETWORKS):
        return "Reserved"
    if any(parsed.version == network.version and parsed in network for network in _PRIVATE_NETWORKS):
        return "Private"
    if parsed.is_global:
        return "Public"
    return "Reserved"


def _unavailable(error: str) -> dict[str, Any]:
    return {"status": "unavailable", "records": [], "error": error}


def _query_records(
    resolver: dns.resolver.Resolver,
    name: str,
    record_type: str,
    deadline: float,
) -> dict[str, Any]:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return _unavailable("The total lookup deadline was exceeded.")

    try:
        answer = resolver.resolve(
            name,
            record_type,
            lifetime=min(DNS_QUERY_TIMEOUT_SECONDS, remaining),
            search=False,
        )
    except dns.resolver.NoAnswer:
        return {"status": "empty", "records": [], "error": None}
    except dns.resolver.NXDOMAIN:
        return _unavailable("The domain does not exist (NXDOMAIN).")
    except dns.exception.Timeout:
        return _unavailable("The DNS query timed out.")
    except (dns.resolver.NoNameservers, dns.exception.DNSException, OSError):
        return _unavailable("The DNS query failed.")

    rrset = getattr(answer, "rrset", answer)
    if rrset is None:
        records: list[str] = []
    else:
        records = [str(record) for record in islice(rrset, MAX_RECORDS_PER_TYPE)]

    if record_type in {"A", "AAAA"}:
        valid_records: list[str] = []
        expected_version = 4 if record_type == "A" else 6
        for record in records:
            try:
                address = ipaddress.ip_address(record)
            except ValueError:
                continue
            if address.version == expected_version and str(address) not in valid_records:
                valid_records.append(str(address))
        records = valid_records

    return {
        "status": "available" if records else "empty",
        "records": records,
        "error": None,
    }


def _ptr_result(
    resolver: dns.resolver.Resolver,
    address: str,
    deadline: float,
    allow_lookup: bool,
) -> dict[str, Any]:
    if not allow_lookup:
        return {
            "status": "not_applicable",
            "records": [],
            "error": "PTR lookup is disabled for non-public IP addresses.",
        }
    try:
        reverse_name = dns.reversename.from_address(address).to_text()
    except ValueError:
        return _unavailable("The IP address could not be converted for reverse lookup.")
    return _query_records(resolver, reverse_name, "PTR", deadline)


def _aggregate_ptr_status(items: list[dict[str, Any]]) -> dict[str, Any]:
    records = [
        f"{item['address']} -> {hostname}"
        for item in items
        for hostname in item["ptr"]["records"]
    ][:MAX_RECORDS_PER_TYPE]
    statuses = {item["ptr"]["status"] for item in items}
    if records:
        status = "available"
        error = None
    elif "unavailable" in statuses:
        status = "unavailable"
        error = "One or more PTR lookups were unavailable."
    elif "empty" in statuses:
        status = "empty"
        error = None
    else:
        status = "not_applicable"
        error = "No public IP addresses were available for PTR lookup."
    return {"status": status, "records": records, "error": error}


def analyze_ip_dns(target: str) -> dict[str, Any]:
    normalized, input_address = normalize_lookup_target(target)
    started = time.monotonic()
    deadline = started + DNS_TOTAL_TIMEOUT_SECONDS
    try:
        resolver = dns.resolver.Resolver(configure=True)
        resolver.timeout = DNS_QUERY_TIMEOUT_SECONDS
        resolver.lifetime = DNS_QUERY_TIMEOUT_SECONDS
    except (dns.exception.DNSException, OSError) as exc:
        raise DNSConfigurationError("The system DNS resolver is unavailable.") from exc

    dns_records: dict[str, dict[str, Any]] = {}
    ip_addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    if input_address is None:
        for record_type in DNS_RECORD_TYPES:
            dns_records[record_type] = _query_records(resolver, normalized, record_type, deadline)
            if record_type in {"A", "AAAA"}:
                for value in dns_records[record_type]["records"]:
                    address = ipaddress.ip_address(value)
                    if all(str(existing) != str(address) for existing in ip_addresses):
                        ip_addresses.append(address)
                        if len(ip_addresses) >= MAX_IP_ADDRESSES:
                            break
        ip_addresses = ip_addresses[:MAX_IP_ADDRESSES]
    else:
        ip_addresses = [input_address]
        for record_type in DNS_RECORD_TYPES:
            dns_records[record_type] = {
                "status": "not_applicable",
                "records": [],
                "error": "This record type requires a domain name.",
            }

    ip_results: list[dict[str, Any]] = []
    public_ptr_count = 0
    for address in ip_addresses:
        classification = classify_ip(address)
        if classification != "Public":
            ptr = _ptr_result(resolver, str(address), deadline, False)
        elif public_ptr_count < MAX_PTR_LOOKUPS:
            public_ptr_count += 1
            ptr = _ptr_result(resolver, str(address), deadline, True)
        else:
            ptr = _unavailable("The PTR lookup limit was reached.")
        ip_results.append(
            {
                "address": str(address),
                "version": address.version,
                "classification": classification,
                "ptr": ptr,
            }
        )

    dns_records["PTR"] = _aggregate_ptr_status(ip_results)
    applicable_statuses = [
        record["status"]
        for record in dns_records.values()
        if record["status"] != "not_applicable"
    ]
    if any(status == "unavailable" for status in applicable_statuses):
        lookup_status = "partial" if any(status in {"available", "empty"} for status in applicable_statuses) else "failed"
    else:
        lookup_status = "completed"

    return {
        "query": normalized,
        "query_type": "ip" if input_address is not None else "domain",
        "lookup_status": lookup_status,
        "response_time_ms": round((time.monotonic() - started) * 1000, 2),
        "ip_addresses": ip_results,
        "dns_records": dns_records,
    }
