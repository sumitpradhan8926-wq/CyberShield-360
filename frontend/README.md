# IP & DNS Information Checker

> This file documents the legacy standalone CLI, not the active React scanner. The active UI uses the authenticated `POST /api/v1/scans/ip-dns` endpoint documented in `../ai-backend/README.md`. Example values and older API snippets below are illustrative and are not live scan results.

The standalone script does not query any geolocation, ASN, or ISP service. Such data is reported as not configured.

---

## Overview

The **IP & DNS Information Checker** accepts a domain name as input and performs DNS resolution and IP information gathering.

It collects:

* Domain resolution status
* DNS resolution time
* IPv4 addresses
* IPv6 addresses
* Reverse DNS information
* DNS records

The legacy standalone script uses the configured public DNS resolvers described below. The active backend uses the host's configured DNS resolver and does not make HTTP requests to lookup targets or third-party geolocation services.

---

## Features

### Domain Information

The module provides:

* Domain name
* Resolution status
* DNS resolution time

### IP Address Information

The module identifies:

* IPv4 addresses
* IPv6 addresses
* Multiple IP addresses associated with a domain

### Reverse DNS

For every resolved IP address, the module performs a reverse DNS lookup to identify available PTR hostnames.

### IP Intelligence

Geolocation, ASN, and ISP lookups are disabled. The standalone script returns `Not configured` and does not send domains or IP addresses to a geolocation provider.

### DNS Records

The following DNS record types are supported:

* A
* AAAA
* CNAME
* MX
* NS
* TXT
* SOA
* CAA
* SRV

### DNS Resolver Fallback

The module uses multiple public DNS resolvers:

* Google Public DNS — `8.8.8.8`
* Cloudflare DNS — `1.1.1.1`

If one resolver fails, the module automatically attempts the next configured resolver.

---

## Project Structure

```text
IP-DNS-Information-Checker/
│
├── ip_dns_checker.py
├── requirements.txt
├── README.md
└── venv/
```

### File Description

| File                | Description                                  |
| ------------------- | -------------------------------------------- |
| `ip_dns_checker.py` | Main IP and DNS information gathering module |
| `requirements.txt`  | Python package dependencies                  |
| `README.md`         | Project documentation                        |
| `venv/`             | Local Python virtual environment             |

> The `venv` directory is only required for local development and should not be uploaded to GitHub.

---

## Requirements

The following are required to run this module:

* Python 3.x
* Internet connection
* `dnspython`

The module also uses Python standard libraries such as:

* `socket`
* `time`
* `json`
* `urllib`

These standard libraries do not require separate installation.

---

## Installation

### 1. Open the Project

Open the project folder in Visual Studio Code or a terminal.

### 2. Create a Virtual Environment

Run:

```bash
python -m venv venv
```

### 3. Activate the Virtual Environment

#### Windows PowerShell

```powershell
.\venv\Scripts\Activate.ps1
```

#### Windows Command Prompt

```cmd
venv\Scripts\activate
```

#### Linux / macOS

```bash
source venv/bin/activate
```

### 4. Install Dependencies

Run:

```bash
pip install -r requirements.txt
```

---

## Usage

Run the following command:

```bash
python ip_dns_checker.py
```

The program will ask for a domain name.

Example:

```text
Enter domain name: google.com
```

The module will then collect and display the available IP and DNS information.

---

## Example

Input:

```text
Enter domain name: google.com
```

Example output:

```text
=================================================================
              IP & DNS INFORMATION
=================================================================

Domain: google.com
Resolution Status: Resolved
DNS Resolution Time: 1.39 ms

-----------------------------------------------------------------
IP ADDRESSES
-----------------------------------------------------------------

IPv4:
  - 142.250.xxx.xxx
  - 142.250.xxx.xxx

IPv6:
  - 2404:6800:xxxx::xx

-----------------------------------------------------------------
REVERSE DNS
-----------------------------------------------------------------

142.250.xxx.xxx -> example.1e100.net

-----------------------------------------------------------------
IP INTELLIGENCE
-----------------------------------------------------------------

142.250.xxx.xxx:
  Not configured; no external geolocation lookup was performed.

-----------------------------------------------------------------
DNS RECORDS
-----------------------------------------------------------------

A:
  - 142.250.xxx.xxx

AAAA:
  - 2404:6800:xxxx::xx

CNAME:
  Not found

MX:
  - Priority: 10, Server: smtp.google.com

NS:
  - ns1.google.com
  - ns2.google.com

TXT:
  - v=spf1 include:_spf.google.com ~all

SOA:
  - Primary NS: ns1.google.com
  - Responsible: dns-admin.google.com

CAA:
  - 0 issue "pki.goog"

SRV:
  Not found

=================================================================
                 CHECK COMPLETED
=================================================================
```

> Actual IP addresses and DNS records may vary depending on DNS responses, resolver location, network conditions, and time.

---

## DNS Record Types

| Record Type | Description                                                               |
| ----------- | ------------------------------------------------------------------------- |
| **A**       | Maps a domain name to an IPv4 address                                     |
| **AAAA**    | Maps a domain name to an IPv6 address                                     |
| **CNAME**   | Specifies an alias for another domain name                                |
| **MX**      | Identifies mail servers responsible for receiving email                   |
| **NS**      | Identifies authoritative name servers for a domain                        |
| **TXT**     | Stores text-based DNS information                                         |
| **SOA**     | Contains administrative information about a DNS zone                      |
| **CAA**     | Specifies which certificate authorities are allowed to issue certificates |
| **SRV**     | Specifies the location of servers providing specific services             |

---

## Reverse DNS

Reverse DNS performs the opposite operation of normal DNS resolution.

Normal DNS:

```text
Domain → IP Address
```

Reverse DNS:

```text
IP Address → Hostname
```

The module performs PTR lookups for all resolved IPv4 and IPv6 addresses.

Example:

```text
142.250.xxx.xxx → example.1e100.net
```

If no PTR record is available, the module reports:

```text
Not found
```

---

## IP Intelligence

Geolocation, ASN, and ISP data are not queried or displayed. No third-party geolocation provider is configured.

---

## DNS Resolution

The module uses the following public DNS resolvers:

### Google Public DNS

```text
8.8.8.8
```

### Cloudflare DNS

```text
1.1.1.1
```

The module attempts DNS resolution using the configured resolvers and uses a fallback mechanism if a resolver fails.

This improves reliability compared with depending only on the system's default DNS resolver.

---

## Main Python Function

The main function provided by this module is:

```python
check_domain(domain)
```

Example:

```python
from ip_dns_checker import check_domain

result = check_domain("google.com")

print(result)
```

The function returns a Python dictionary containing the collected information.

---

## Output Structure

The returned result follows this general structure:

```python
{
    "domain": "google.com",

    "resolution_status": "Resolved",

    "resolution_time_ms": 1.39,

    "ip_addresses": {
        "ipv4": [
            "142.250.xxx.xxx"
        ],
        "ipv6": [
            "2404:6800:xxxx::xx"
        ]
    },

    "reverse_dns": {
        "142.250.xxx.xxx": [
            "example.1e100.net"
        ]
    },

    "ip_intelligence": {
        "142.250.xxx.xxx": {
            "status": "Available",
            "asn": 15169,
            "organization": "Google LLC",
            "isp": "Google LLC",
            "country": "India",
            "country_code": "IN",
            "region": "Delhi",
            "city": "Delhi",
            "latitude": 28.6667818,
            "longitude": 77.2166847
        }
    },

    "dns_records": {
        "A": [],
        "AAAA": [],
        "CNAME": [],
        "MX": [],
        "NS": [],
        "TXT": [],
        "SOA": [],
        "CAA": [],
        "SRV": []
    }
}
```

The actual values depend on the domain being checked.

---

## Backend Integration

This module is designed to be integrated into a larger Python backend.

The backend developer can import the main function:

```python
from ip_dns_checker import check_domain
```

Then call:

```python
result = check_domain(domain)
```

The returned Python dictionary can be directly converted into JSON for an API response.

---

## FastAPI Integration Example

The module can be integrated into a FastAPI backend as follows:

```python
from fastapi import FastAPI
from ip_dns_checker import check_domain

app = FastAPI()


@app.get("/ip-dns-check")
def ip_dns_check(domain: str):

    return check_domain(domain)
```

An API request could then look like:

```text
/ip-dns-check?domain=google.com
```

The backend can return the collected information as JSON.

---

## Error Handling

The module handles common DNS and network failures.

If a particular DNS record does not exist, the result is:

```text
Not found
```

Geolocation, ASN, and ISP information is not requested:

```text
Information: Not configured
```

The module continues processing other available information instead of terminating the entire scan.

---

## Limitations

The following limitations should be considered:

1. DNS records can change dynamically.
2. A domain can return different IP addresses at different times.
3. DNS responses may vary depending on resolver location.
4. Reverse DNS is not available for every IP address.
5. Some domains do not publish certain DNS record types.
6. Geolocation, ASN, and ISP data are unavailable because no third-party service is configured.
7. DNS resolution time may vary depending on network conditions.

---

## Security Scope

This module is designed for passive information gathering and reconnaissance.

It only collects publicly available domain and IP-related information.

It does not perform:

* Port scanning
* Vulnerability scanning
* Exploitation
* Brute-force attacks
* Password attacks
* Authentication attacks
* Malware execution
* Active exploitation

---

## Technologies Used

* Python 3
* `dnspython`
* Python Socket API
* DNS
* Google Public DNS
* Cloudflare DNS

---

## Dependencies

The project uses:

```text
dnspython==2.8.0
```

Install the dependency using:

```bash
pip install -r requirements.txt
```

---

## Testing

The module has been tested with publicly accessible domains such as:

```text
google.com
example.com
```

Testing verifies:

* Domain resolution
* IPv4 detection
* IPv6 detection
* Reverse DNS lookup
* DNS record retrieval
* DNS resolution timing
* Error handling

---

## Module Status

**Status: Completed**

### Implemented Features

*  Domain resolution
*  DNS resolution time
*  IPv4 address detection
*  IPv6 address detection
*  Reverse DNS lookup
*  ASN detection
*  Organization detection
*  ISP detection
*  Country detection
*  Region detection
*  City detection
*  Approximate latitude and longitude
*  A record lookup
*  AAAA record lookup
*  CNAME record lookup
*  MX record lookup
*  NS record lookup
*  TXT record lookup
*  SOA record lookup
*  CAA record lookup
*  SRV record lookup
*  DNS resolver fallback
*  Structured Python output
*  Backend integration support

---

## Disclaimer

This tool is intended for educational, research, and authorized cybersecurity purposes only.

Only perform information gathering against domains that you own or have permission to analyze.

The developers are not responsible for misuse of this tool.

---

## Author

**IP & DNS Information Checker Module**


