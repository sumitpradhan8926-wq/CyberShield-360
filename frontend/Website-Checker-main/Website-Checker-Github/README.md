# Website Checker

A Python-based Website Checker API developed using **FastAPI**.
The module checks a website's availability, DNS information, SSL/TLS certificate, security headers, cookies, open ports, technologies, HTTP/HTTPS redirection, and overall security status.

## Features

* Website availability check
* HTTP status code detection
* Response time measurement
* Final URL detection
* IP address and hostname detection
* DNS record lookup

  * A
  * AAAA
  * MX
  * NS
  * TXT
* SSL/TLS certificate analysis
* Certificate expiry and validity check
* Security header analysis
* Response header analysis
* Cookie security analysis
* Technology and server detection
* Common port checking
* HTTP to HTTPS redirect check
* Security findings and recommendations
* Overall security score
* Risk level classification
* Final combined security summary

## Technologies Used

* Python
* FastAPI
* Uvicorn
* Requests
* dnspython
* Socket
* SSL/TLS

## Project Structure

```text
Website-Checker/
│
├── main.py
├── requirements.txt
├── README.md
└── .gitignore
```

## Installation

### 1. Clone the Repository

```bash
git clone https://github.com/USERNAME/Website-Checker.git
```

### 2. Open the Project Folder

```bash
cd Website-Checker
```

### 3. Create a Virtual Environment

Windows:

```powershell
python -m venv venv
```

### 4. Activate the Virtual Environment

```powershell
venv\Scripts\activate
```

### 5. Install Dependencies

```powershell
pip install -r requirements.txt
```

## Running the API

Start the FastAPI server using:

```powershell
uvicorn main:app --reload
```

The API will run at:

```text
http://127.0.0.1:8000
```

## Swagger API Documentation

Open the following URL in your browser:

```text
http://127.0.0.1:8000/docs
```

The Swagger interface can be used to test the Website Checker API.

## API Endpoint

### Website Check

**Method:**

```text
POST
```

**Endpoint:**

```text
/api/website-check
```

**Request Body:**

```json
{
  "url": "https://example.com"
}
```

## Example Response

```json
{
  "url": "https://example.com",
  "status": "Online",
  "status_code": 200,
  "response_time": 0.7,
  "final_url": "https://example.com/",
  "ip_address": "172.66.147.243",
  "hostname": "example.com",
  "ssl": {},
  "security_headers": {},
  "response_headers": {},
  "technology": {},
  "ports": [],
  "cookies": {},
  "https_redirect": {},
  "security_analysis": {},
  "summary": {}
}
```

## Security Analysis

The API analyzes common website security controls including:

* Content Security Policy (CSP)
* HTTP Strict Transport Security (HSTS)
* X-Content-Type-Options
* X-Frame-Options
* Referrer-Policy
* Permissions-Policy
* SSL/TLS certificate validity
* SSL certificate expiry
* Cookie security attributes
* HTTP to HTTPS enforcement

## Security Score

The API generates an overall security score based on detected security findings.

The result also includes a risk level:

```text
Low
Medium
High
```

## Frontend Integration

The frontend can send a POST request to:

```text
http://127.0.0.1:8000/api/website-check
```

with:

```json
{
  "url": "https://example.com"
}
```

The frontend can then display the returned information such as:

* Website status
* Response time
* IP address
* SSL status
* Security score
* Risk level
* Security headers
* Cookies
* Open ports
* Technologies
* Security findings
* Recommendations

## Important Note

This project is intended for **authorized website security checking and educational purposes**.

Only scan websites that you own or have permission to test.

## Author

Website Checker Module
Developed as part of a group cybersecurity project.

```
```
