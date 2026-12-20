# Email Header Analyzer

A Python-based Email Header Analyzer module developed for cybersecurity analysis.

This module analyzes raw email headers to identify sender information, authentication results, IP addresses, spoofing indicators, and overall email security risk.

## Features

- Email header parsing
- Sender information analysis
- Sender domain analysis
- SPF analysis
- DKIM analysis
- DMARC analysis
- Authentication-Results extraction
- Spoofing indicator detection
- Display name analysis
- Received header analysis
- Source IP extraction
- Risk score calculation
- Risk level classification
- Suspicious email detection

## Project Structure

Email-Header-Analyzer/
│
├── analyzer/
│   ├── __init__.py
│   ├── email_header_analyzer.py
│   ├── authentication.py
│   ├── domain_analyzer.py
│   ├── header_parser.py
│   ├── ip_analyzer.py
│   ├── risk_score.py
│   ├── sender_analyzer.py
│   └── spoofing_detector.py
│
├── samples/
│
├── tests/
│   └── test_analyzer.py
│
├── .gitignore
├── main.py
├── README.md
└── requirements.txt

## Technologies Used

- Python 3
- FastAPI
- Pydantic
- Pytest

## Installation

1. Clone the repository:

git clone <YOUR-GITHUB-REPOSITORY-LINK>

2. Open the project folder:

cd Email-Header-Analyzer

3. Create a virtual environment:

python -m venv venv

4. Activate the virtual environment on Windows:

venv\Scripts\activate

5. Install dependencies:

pip install -r requirements.txt

## Reusable Analyzer Module

The main reusable analyzer function is:

from analyzer.email_header_analyzer import analyze_email_header

The function accepts a raw email header:

result = analyze_email_header(raw_header)

It returns a dictionary containing:

- Header analysis
- Sender analysis
- Authentication results
- IP analysis
- Spoofing indicators
- Risk analysis

## Example Usage

from analyzer.email_header_analyzer import analyze_email_header

raw_header = """\
From: test@example.com
To: user@example.com
Subject: Test Email
Authentication-Results: example.com;
spf=pass;
dkim=pass;
dmarc=pass;
"""

result = analyze_email_header(raw_header)

print(result)

## Output Structure

The analyzer returns a result containing:

{
    "status": "success",
    "header_analysis": {...},
    "sender_analysis": {...},
    "authentication": {...},
    "ip_analysis": {...},
    "spoofing_indicators": [...],
    "risk_analysis": {...}
}

## Analysis Components

### 1. Header Analysis

Extracts important email header fields such as:

- From
- To
- Subject
- Date
- Reply-To
- Return-Path
- Message-ID
- Received

### 2. Sender Analysis

Analyzes sender information and extracts:

- Sender name
- Sender email address
- Sender domain

### 3. Authentication Analysis

Analyzes email authentication results including:

- SPF
- DKIM
- DMARC

Possible authentication results include:

- pass
- fail
- none

### 4. Spoofing Detection

Identifies suspicious indicators such as:

- Authentication failures
- Suspicious sender information
- Display-name inconsistencies
- Potential spoofing indicators

### 5. IP Analysis

Analyzes Received headers and extracts:

- Received hops
- Source IP addresses

### 6. Risk Analysis

Calculates an overall risk score and determines whether the email appears suspicious.

The risk analysis includes:

- Risk score
- Risk level
- Suspicious status

## Testing

The project includes automated tests using Pytest.

Run all tests with:

python -m pytest

The test suite verifies:

- Legitimate email analysis
- Suspicious email analysis
- Missing authentication
- Received IP analysis
- Complete Email Header Analyzer module

All tests should pass before integration.

## FastAPI API

The project also contains main.py, which provides a FastAPI interface for development and API testing.

Run the API with:

uvicorn main:app --reload

API endpoint:

POST /analyze/header

Request format:

{
    "raw_header": "From: test@example.com\nTo: user@example.com\nSubject: Test Email"
}

The FastAPI layer is provided for API testing and development.

The reusable analyzer module is located at:

analyzer/email_header_analyzer.py

## Frontend / Backend Integration

The analyzer package can be integrated into another Python backend project.

Copy the analyzer folder into the main backend project and import:

from analyzer.email_header_analyzer import analyze_email_header

Then pass the raw email header:

result = analyze_email_header(raw_header)

The returned result can then be sent to the frontend.

Example integration flow:

Frontend
   ↓
Email Header Input
   ↓
Main Backend
   ↓
analyze_email_header(raw_header)
   ↓
Email Header Analyzer
   ↓
Analysis Result
   ↓
Frontend

The reusable analyzer module does not require a browser or localhost server when directly integrated into another Python backend.

## Integration Example

Example backend usage:

from analyzer.email_header_analyzer import analyze_email_header

def process_email_header(raw_header):
    result = analyze_email_header(raw_header)
    return result

The main project can use the returned dictionary to create its own API response for the frontend.

## Security Notice

This project is intended for:

- Cybersecurity education
- Email security analysis
- Authorized security testing
- Research and development

Only analyze email headers that you are authorized to inspect.

## Author

Email Header Analyzer Module

Developed as part of a group cybersecurity project.