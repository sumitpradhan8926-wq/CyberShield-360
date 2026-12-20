from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

import requests
import socket
import ssl
import dns.resolver

from urllib.parse import urlparse
from datetime import datetime


# ============================================================
# FASTAPI APP
# ============================================================

app = FastAPI()


app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class WebsiteRequest(BaseModel):
    url: str


# ============================================================
# DNS CHECK
# ============================================================

def check_dns(hostname):
    dns_info = {
        "A": [],
        "AAAA": [],
        "MX": [],
        "NS": [],
        "TXT": []
    }

    record_types = ["A", "AAAA", "MX", "NS", "TXT"]

    for record_type in record_types:
        try:
            answers = dns.resolver.resolve(hostname, record_type)

            for answer in answers:
                dns_info[record_type].append(str(answer))

        except Exception:
            dns_info[record_type] = []

    return dns_info


# ============================================================
# SSL / TLS CHECK
# ============================================================

def check_ssl(hostname):
    ssl_info = {
        "enabled": True,
        "valid": False,
        "issuer": None,
        "subject": None,
        "expires": None,
        "days_remaining": None
    }

    try:
        context = ssl.create_default_context()

        with socket.create_connection(
            (hostname, 443),
            timeout=5
        ) as sock:

            with context.wrap_socket(
                sock,
                server_hostname=hostname
            ) as ssock:

                certificate = ssock.getpeercert()

                ssl_info["issuer"] = certificate.get("issuer")
                ssl_info["subject"] = certificate.get("subject")

                expiry = certificate.get("notAfter")

                if expiry:
                    expiry_date = datetime.strptime(
                        expiry,
                        "%b %d %H:%M:%S %Y %Z"
                    )

                    ssl_info["expires"] = expiry_date.isoformat()

                    days_remaining = (
                        expiry_date - datetime.utcnow()
                    ).days

                    ssl_info["days_remaining"] = days_remaining
                    ssl_info["valid"] = days_remaining > 0

    except Exception as e:
        ssl_info["valid"] = False
        ssl_info["error"] = str(e)

    return ssl_info


# ============================================================
# SECURITY HEADERS CHECK
# ============================================================

def check_security_headers(headers):

    security_headers = {
        "Strict-Transport-Security": {
            "present": False,
            "value": None
        },

        "Content-Security-Policy": {
            "present": False,
            "value": None
        },

        "X-Content-Type-Options": {
            "present": False,
            "value": None
        },

        "X-Frame-Options": {
            "present": False,
            "value": None
        },

        "Referrer-Policy": {
            "present": False,
            "value": None
        },

        "Permissions-Policy": {
            "present": False,
            "value": None
        }
    }

    for header_name in security_headers:

        if header_name in headers:

            security_headers[header_name]["present"] = True

            security_headers[header_name]["value"] = headers.get(
                header_name
            )

    return security_headers


# ============================================================
# RESPONSE HEADERS ANALYSIS
# ============================================================

def analyze_response_headers(headers):

    important_headers = [
        "Server",
        "X-Powered-By",
        "Content-Type",
        "Content-Length",
        "Cache-Control",
        "Location",
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "Permissions-Policy"
    ]

    result = {}

    for header in important_headers:

        if header in headers:

            result[header] = headers.get(header)

    return result


# ============================================================
# COOKIE CHECK
# ============================================================

def check_cookies(response):

    cookies = []

    for cookie in response.cookies:

        cookie_info = {
            "name": cookie.name,
            "value": cookie.value,
            "domain": cookie.domain,
            "path": cookie.path,
            "secure": cookie.secure,
            "httponly": False,
            "samesite": None
        }

        try:

            cookie_info["httponly"] = (
                "HttpOnly" in cookie._rest
            )

            cookie_info["samesite"] = cookie._rest.get(
                "SameSite"
            )

        except Exception:
            pass

        cookies.append(cookie_info)

    return {
        "count": len(cookies),
        "cookies": cookies
    }


# ============================================================
# TECHNOLOGY DETECTION
# ============================================================

def detect_technologies(response):

    headers = response.headers

    technologies = []

    server = headers.get("Server")
    powered_by = headers.get("X-Powered-By")

    if server:

        technologies.append({
            "source": "Server",
            "technology": server
        })

    if powered_by:

        technologies.append({
            "source": "X-Powered-By",
            "technology": powered_by
        })

    if headers.get("CF-Ray"):

        technologies.append({
            "source": "CF-Ray",
            "technology": "Cloudflare"
        })

    if headers.get("X-Vercel-ID"):

        technologies.append({
            "source": "X-Vercel-ID",
            "technology": "Vercel"
        })

    if headers.get("X-Amzn-Trace-ID"):

        technologies.append({
            "source": "X-Amzn-Trace-ID",
            "technology": "Amazon Web Services"
        })

    if headers.get("X-Cache"):

        technologies.append({
            "source": "X-Cache",
            "technology": "Caching/CDN"
        })

    return technologies


# ============================================================
# PORT CHECK
# ============================================================

def check_ports(hostname):

    common_ports = {
        21: "FTP",
        22: "SSH",
        25: "SMTP",
        53: "DNS",
        80: "HTTP",
        110: "POP3",
        143: "IMAP",
        443: "HTTPS",
        587: "SMTP Submission",
        993: "IMAPS",
        995: "POP3S",
        8080: "HTTP Proxy/Alternate HTTP"
    }

    open_ports = []

    for port, service in common_ports.items():

        try:

            sock = socket.socket(
                socket.AF_INET,
                socket.SOCK_STREAM
            )

            sock.settimeout(1)

            result = sock.connect_ex(
                (hostname, port)
            )

            sock.close()

            if result == 0:

                open_ports.append({
                    "port": port,
                    "service": service,
                    "status": "open"
                })

        except Exception:
            pass

    return {
        "open_ports": open_ports,
        "total_open": len(open_ports)
    }


# ============================================================
# HTTP -> HTTPS REDIRECT CHECK
# ============================================================

def check_https_redirect(hostname):

    result = {
        "enabled": False,
        "final_url": None,
        "status_code": None
    }

    try:

        http_url = "http://" + hostname

        response = requests.get(
            http_url,
            timeout=10,
            allow_redirects=True,
            headers={
                "User-Agent": "Website-Security-Checker/1.0"
            }
        )

        result["final_url"] = response.url
        result["status_code"] = response.status_code

        if response.url.lower().startswith("https://"):

            result["enabled"] = True

    except Exception as e:

        result["error"] = str(e)

    return result


# ============================================================
# SECURITY ANALYSIS
# ============================================================

def analyze_security(
    ssl_info,
    security_headers,
    cookies_info,
    https_redirect
):

    score = 100

    findings = []
    recommendations = []

    # --------------------------------------------------------
    # SSL CHECK
    # --------------------------------------------------------

    if not ssl_info.get("valid"):

        score -= 25

        findings.append({
            "severity": "high",
            "issue": "SSL certificate is invalid or unavailable"
        })

        recommendations.append(
            "Install and maintain a valid SSL/TLS certificate."
        )

    # --------------------------------------------------------
    # SECURITY HEADERS
    # --------------------------------------------------------

    if not security_headers[
        "Strict-Transport-Security"
    ]["present"]:

        score -= 10

        findings.append({
            "severity": "medium",
            "issue": "HSTS header is missing"
        })

        recommendations.append(
            "Enable Strict-Transport-Security (HSTS)."
        )

    if not security_headers[
        "Content-Security-Policy"
    ]["present"]:

        score -= 10

        findings.append({
            "severity": "medium",
            "issue": "Content-Security-Policy header is missing"
        })

        recommendations.append(
            "Implement a suitable Content-Security-Policy."
        )

    if not security_headers[
        "X-Content-Type-Options"
    ]["present"]:

        score -= 5

        findings.append({
            "severity": "low",
            "issue": "X-Content-Type-Options header is missing"
        })

        recommendations.append(
            "Add X-Content-Type-Options: nosniff."
        )

    if not security_headers[
        "X-Frame-Options"
    ]["present"]:

        score -= 5

        findings.append({
            "severity": "low",
            "issue": "X-Frame-Options header is missing"
        })

        recommendations.append(
            "Add X-Frame-Options to reduce clickjacking risk."
        )

    if not security_headers[
        "Referrer-Policy"
    ]["present"]:

        score -= 5

        findings.append({
            "severity": "low",
            "issue": "Referrer-Policy header is missing"
        })

        recommendations.append(
            "Configure a suitable Referrer-Policy."
        )

    if not security_headers[
        "Permissions-Policy"
    ]["present"]:

        score -= 5

        findings.append({
            "severity": "low",
            "issue": "Permissions-Policy header is missing"
        })

        recommendations.append(
            "Configure Permissions-Policy where appropriate."
        )

    # --------------------------------------------------------
    # COOKIE CHECK
    # --------------------------------------------------------

    for cookie in cookies_info.get("cookies", []):

        if not cookie.get("secure"):

            score -= 5

            findings.append({
                "severity": "low",
                "issue": (
                    f"Cookie '{cookie.get('name')}' "
                    "does not have Secure flag"
                )
            })

            recommendations.append(
                f"Enable Secure flag for cookie "
                f"'{cookie.get('name')}'."
            )

        if not cookie.get("httponly"):

            score -= 5

            findings.append({
                "severity": "low",
                "issue": (
                    f"Cookie '{cookie.get('name')}' "
                    "does not have HttpOnly flag"
                )
            })

            recommendations.append(
                f"Enable HttpOnly flag for cookie "
                f"'{cookie.get('name')}'."
            )

    # --------------------------------------------------------
    # HTTPS REDIRECT
    # --------------------------------------------------------

    if not https_redirect.get("enabled"):

        score -= 10

        findings.append({
            "severity": "medium",
            "issue": "HTTP does not redirect to HTTPS"
        })

        recommendations.append(
            "Configure HTTP to HTTPS redirection."
        )

    # --------------------------------------------------------
    # SCORE LIMIT
    # --------------------------------------------------------

    score = max(0, score)

    if score >= 80:

        risk_level = "Low"

    elif score >= 50:

        risk_level = "Medium"

    else:

        risk_level = "High"

    return {
        "security_score": score,
        "risk_level": risk_level,
        "findings": findings,
        "recommendations": recommendations
    }


# ============================================================
# SUMMARY
# ============================================================

def create_summary(result):

    ssl_info = result.get("ssl", {})
    ports_info = result.get("ports", {})
    cookies_info = result.get("cookies", {})

    security_analysis = result.get(
        "security_analysis",
        {}
    )

    https_redirect = result.get(
        "https_redirect",
        {}
    )

    return {

        "website_status": result.get("status"),

        "http_status_code": result.get(
            "status_code"
        ),

        "response_time": result.get(
            "response_time"
        ),

        "ip_address": result.get(
            "ip_address"
        ),

        "hostname": result.get(
            "hostname"
        ),

        "security_score": security_analysis.get(
            "security_score"
        ),

        "risk_level": security_analysis.get(
            "risk_level"
        ),

        "open_ports": ports_info.get(
            "open_ports",
            []
        ),

        "total_open_ports": ports_info.get(
            "total_open",
            0
        ),

        "total_cookies": cookies_info.get(
            "count",
            0
        ),

        "ssl_enabled": ssl_info.get(
            "enabled"
        ),

        "ssl_valid": ssl_info.get(
            "valid"
        ),

        "technologies": result.get(
            "technology",
            []
        ),

        "https_enforced": https_redirect.get(
            "enabled"
        ),

        "finding_count": len(
            security_analysis.get(
                "findings",
                []
            )
        )
    }


# ============================================================
# MAIN REUSABLE WEBSITE CHECKER FUNCTION
# ============================================================

def check_website(url):

    """
    Main reusable Website Checker function.
    """

    if not isinstance(url, str):

        raise ValueError(
            "URL must be a string."
        )

    url = url.strip()

    if not url:

        raise ValueError(
            "URL cannot be empty."
        )

    # --------------------------------------------------------
    # Add scheme if missing
    # --------------------------------------------------------

    if not url.startswith(
        ("http://", "https://")
    ):

        url = "https://" + url

    # --------------------------------------------------------
    # Parse URL
    # --------------------------------------------------------

    parsed_url = urlparse(url)

    hostname = parsed_url.hostname

    if not hostname:

        raise ValueError(
            "Invalid URL or hostname."
        )

    # --------------------------------------------------------
    # Website Request
    # --------------------------------------------------------

    start_time = datetime.now()

    try:

        response = requests.get(
            url,
            timeout=15,
            allow_redirects=True,
            headers={
                "User-Agent":
                    "Website-Security-Checker/1.0"
            }
        )

        end_time = datetime.now()

        response_time = (
            end_time - start_time
        ).total_seconds()

        status = "Online"

        status_code = response.status_code

        final_url = response.url

    except requests.exceptions.Timeout as e:

        return {

            "url": url,

            "status": "Timeout",

            "error": str(e),

            "summary": {
                "website_status": "Timeout"
            }
        }

    except requests.exceptions.RequestException as e:

        return {

            "url": url,

            "status": "Offline",

            "error": str(e),

            "summary": {
                "website_status": "Offline"
            }
        }

    # --------------------------------------------------------
    # IP ADDRESS
    # --------------------------------------------------------

    ip_address = None

    try:

        ip_address = socket.gethostbyname(
            hostname
        )

    except socket.gaierror:

        ip_address = None

    # --------------------------------------------------------
    # DNS INFORMATION
    # --------------------------------------------------------

    dns_info = check_dns(hostname)

    # --------------------------------------------------------
    # SSL INFORMATION
    # --------------------------------------------------------

    ssl_info = check_ssl(hostname)

    # --------------------------------------------------------
    # SECURITY HEADERS
    # --------------------------------------------------------

    security_headers = check_security_headers(
        response.headers
    )

    # --------------------------------------------------------
    # RESPONSE HEADERS
    # --------------------------------------------------------

    response_headers = analyze_response_headers(
        response.headers
    )

    # --------------------------------------------------------
    # COOKIES
    # --------------------------------------------------------

    cookies_info = check_cookies(
        response
    )

    # --------------------------------------------------------
    # TECHNOLOGY DETECTION
    # --------------------------------------------------------

    technology = detect_technologies(
        response
    )

    # --------------------------------------------------------
    # PORT SCAN
    # --------------------------------------------------------

    ports = check_ports(
        hostname
    )

    # --------------------------------------------------------
    # HTTPS REDIRECT
    # --------------------------------------------------------

    https_redirect = check_https_redirect(
        hostname
    )

    # --------------------------------------------------------
    # SECURITY ANALYSIS
    # --------------------------------------------------------

    security_analysis = analyze_security(
        ssl_info,
        security_headers,
        cookies_info,
        https_redirect
    )

    # --------------------------------------------------------
    # FINAL RESULT
    # --------------------------------------------------------

    result = {

        "url": url,

        "status": status,

        "status_code": status_code,

        "response_time": response_time,

        "final_url": final_url,

        "ip_address": ip_address,

        "hostname": hostname,

        "dns": dns_info,

        "ssl": ssl_info,

        "security_headers": security_headers,

        "security_analysis": security_analysis,

        "technology": technology,

        "ports": ports,

        "response_headers": response_headers,

        "cookies": cookies_info,

        "https_redirect": https_redirect
    }

    # --------------------------------------------------------
    # SUMMARY
    # --------------------------------------------------------

    result["summary"] = create_summary(
        result
    )

    return result


# ============================================================
# FASTAPI WEBSITE CHECK ENDPOINT
# ============================================================

@app.post("/check-website")
def website_check(request: WebsiteRequest):
    raise HTTPException(
        status_code=410,
        detail=(
            "This legacy checker has been retired. Use the authenticated "
            "website scanner in the main CyberShield 360 API."
        ),
    )


# ============================================================
# OPTIONAL LOCAL TEST
# ============================================================

if __name__ == "__main__":

    test_url = input(
        "Enter website URL: "
    ).strip()

    try:

        result = check_website(
            test_url
        )

        import json

        print(
            json.dumps(
                result,
                indent=4,
                default=str
            )
        )

    except Exception as e:

        print(
            "Error:",
            str(e)
        )