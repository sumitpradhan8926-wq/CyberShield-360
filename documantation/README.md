# CyberShield 360
### All-in-One Cyber Security Analysis Platform

**A Comprehensive Web-Based Cybersecurity Analysis and Monitoring Platform**

---

## 1. Project Overview

CyberShield 360 is an all-in-one cybersecurity analysis platform designed to help users identify potential security risks and understand common cyber threats through a collection of integrated security analysis tools.

The platform provides a centralized web interface where users can perform different security assessments, analyze suspicious activities, monitor scan results, and generate security reports.

CyberShield 360 combines modern web technologies, automated security analysis, database management, and AI-powered assistance to provide an accessible cybersecurity solution.

The system is developed using React for the frontend, Python FastAPI for the backend, and PostgreSQL for database management.

## 2. Problem Statement

Cyber threats such as phishing, malicious websites, suspicious files, weak passwords, and unauthorized network services create significant security risks.

Many users do not have access to simple tools that allow them to perform different security checks from one centralized platform.

CyberShield 360 aims to address this problem by integrating multiple cybersecurity analysis tools into a single web-based application.

## 3. Project Objectives

The main objectives of CyberShield 360 are:

1. To develop a centralized cybersecurity analysis platform.
2. To identify suspicious URLs and potential phishing indicators.
3. To analyze website security configurations.
4. To scan uploaded files for known malware signatures.
5. To perform IP address and DNS analysis.
6. To analyze QR codes and identify suspicious embedded URLs.
7. To examine email headers for potential security concerns.
8. To evaluate password strength.
9. To perform authorized port scanning.
10. To provide AI-powered cybersecurity education and assistance.
11. To maintain scan history and security alerts.
12. To generate downloadable security reports.

## 4. Key Features

CyberShield 360 includes nine major security tools.

### 4.1 Phishing Detector
Analyzes URLs using security-related indicators and heuristics to identify potential phishing risks.

### 4.2 Website Security Checker
Examines website security information, including:

- HTTPS availability
- TLS certificate information
- Security headers
- HTTP response information
- Potential configuration weaknesses

### 4.3 File Security Scanner
Uses ClamAV antivirus integration to scan uploaded files for known malware signatures.

It also provides file information and security-related analysis.

### 4.4 IP and DNS Scanner
Provides IP address and domain-related information, including:

- IPv4 and IPv6 addresses
- DNS records
- Reverse DNS information
- Public IP classification

### 4.5 QR Code Scanner
Analyzes QR codes and extracts embedded information, including URLs, to identify potential security concerns.

### 4.6 Email Header Analyzer
Examines email header information to identify suspicious indicators and authentication-related information.

### 4.7 Password Analyzer
Evaluates password strength using local backend analysis and provides feedback about password security.

Raw passwords are not stored in scan history.

### 4.8 Port Scanner
Checks selected network ports on authorized targets to identify their connection status.

The scanner distinguishes between open, closed, and unknown results.

### 4.9 AI Security Assistant
Provides educational cybersecurity explanations and general security guidance using Gemini API integration.

AI-generated responses are informational and are not treated as verified security assessments.

## 5. Technology Stack

| Component | Technology |
|---|---|
| Frontend | React.js |
| Programming Language | JavaScript |
| Frontend Build Tool | Vite |
| Styling | CSS |
| Backend | Python |
| Backend Framework | FastAPI |
| API Server | Uvicorn |
| Database | PostgreSQL |
| ORM | SQLAlchemy |
| Malware Scanner | ClamAV |
| AI Integration | Google Gemini API |
| PDF Generation | ReportLab |
| API Testing | Pytest |
| Development Environment | Visual Studio Code |

## 6. System Architecture

CyberShield 360 follows a frontend-backend architecture.

The frontend communicates with the backend through REST APIs. The backend processes requests, performs security analysis, manages authentication, and interacts with the PostgreSQL database.

### Architecture Diagram

```mermaid
flowchart TD
    A[User] --> B[React Frontend]
    B --> C[FastAPI Backend]
    C --> D[Authentication System]
    C --> E[Security Analysis Tools]
    C --> F[PostgreSQL Database]
    E --> G[ClamAV]
    E --> H[Gemini API]
    E --> I[Network and DNS Analysis]
    C --> J[Report Generation]
    F --> K[Scan History and Alerts]
    J --> L[PDF Reports]
```

## 7. Project Structure

CyberShield 360 is organized into three main components: frontend, backend, and documentation.

### 7.1 Main Directory Structure

```text
Cyber 360/
│
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   ├── pages/
│   │   ├── App.jsx
│   │   └── App.css
│   ├── package.json
│   └── vite.config.js
│
├── ai-backend/
│   ├── app/
│   │   ├── routers/
│   │   ├── config.py
│   │   └── main.py
│   ├── .env
│   └── requirements.txt
│
└── documantation/
    ├── README.md
    ├── INSTALLATION.md
    ├── SYSTEM_REQUIREMENTS.md
    ├── ARCHITECTURE.md
    ├── DATABASE.md
    ├── API_DOCUMENTATION.md
    ├── SECURITY.md
    ├── USER_GUIDE.md
    ├── TESTING.md
    ├── TROUBLESHOOTING.md
    └── DEPLOYMENT.md
```

### 7.2 Frontend

The frontend is developed using React.js, JavaScript, and CSS. It contains the user interface, dashboard, security tools, and other application pages.

### 7.3 Backend

The backend is developed using Python and FastAPI. It handles API requests, authentication, security analysis, database operations, and report generation.

### 7.4 Documentation

The documentation directory contains installation instructions, architecture details, database information, API documentation, security guidelines, testing procedures, and deployment instructions.

*Note: This structure provides a simplified overview. The actual project may contain additional files and directories.*
## 8. Database Overview

CyberShield 360 uses PostgreSQL for persistent data storage.

The database includes the following major tables:

| Table | Purpose |
|---|---|
| users | Stores registered user information |
| scan_history | Stores security scan history |
| security_alerts | Stores security alerts |
| security_reports | Stores report metadata |
| refresh_sessions | Supports refresh-session management |

The database supports user-specific information, scan tracking, security alert management, and report generation.

Sensitive information such as raw passwords is not stored in scan history.

## 9. Security Features

CyberShield 360 incorporates several security controls.

- JWT-based authentication.
- Protected API endpoints.
- User-specific data access.
- Password analysis without storing raw passwords.
- Request rate limiting.
- Input validation.
- File upload validation.
- SSRF protection in website scanning.
- Authorized-target restrictions for port scanning.
- Sensitive information redaction.
- Security headers.
- Database-backed scan history and alert management.

These controls help reduce common application security risks.

## 10. Installation and Setup

### Prerequisites

Install the following software:

- Python
- Node.js and npm
- PostgreSQL
- ClamAV
- Visual Studio Code

### Backend Setup

Open PowerShell and navigate to the backend directory.

```powershell
cd "Cyber 360\ai-backend"
```

Activate the Python virtual environment:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install dependencies if required:

```powershell
pip install -r requirements.txt
```

Configure the required environment variables in the `.env` file.

Start the backend:

```powershell
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8001
```

### Frontend Setup

Open another terminal:

```powershell
cd "Cyber 360\frontend"
```

Install dependencies:

```powershell
npm install
```

Start the frontend:

```powershell
npm run dev
```

Open the application in a browser:

```text
http://127.0.0.1:5173/
```

## 11. API Documentation

The backend provides REST API endpoints through FastAPI.

Interactive API documentation is available at:

```text
http://127.0.0.1:8001/docs
```

The API documentation allows developers to inspect available endpoints, request parameters, and response structures.

## 12. Testing

The project uses automated backend and frontend testing.

### Backend Testing

```powershell
.\.venv\Scripts\python.exe -m pytest
```

### Frontend Testing

```powershell
npm test
```

### Frontend Linting

```powershell
npm run lint
```

### Production Build

```powershell
npm run build
```

Automated tests help verify application functionality and identify potential errors.

## 13. Limitations

Although CyberShield 360 provides multiple cybersecurity analysis capabilities, some limitations should be considered.

1. Phishing detection uses heuristic indicators and does not guarantee that a URL is malicious or safe.
2. Website security analysis does not guarantee that a website is completely secure.
3. ClamAV detection depends on available malware signatures and cannot guarantee that a file is harmless.
4. Password analysis provides an estimate of password strength.
5. Email header analysis does not independently guarantee the authenticity of every authentication result.
6. Port scanning must only be performed against authorized systems.
7. AI-generated information may require independent verification.

## 14. Future Enhancements

Possible future improvements include:

- Integration with additional threat intelligence sources.
- Improved phishing detection mechanisms.
- Advanced security analytics.
- Additional authentication mechanisms.
- Enhanced reporting and visualization.
- Cloud-based deployment.
- Expanded malware detection capabilities.

## 15. Conclusion

CyberShield 360 demonstrates how multiple cybersecurity analysis capabilities can be integrated into a centralized web-based platform.

By combining React, FastAPI, PostgreSQL, ClamAV, and AI integration, the project provides users with a unified environment for performing different security checks.

The project also demonstrates practical applications of web development, database management, authentication, network security, and cybersecurity analysis.

CyberShield 360 aims to make cybersecurity analysis more accessible, organized, and understandable.

---

**Project Name:** CyberShield 360  
**Project Type:** Web-Based Cybersecurity Analysis Platform  
**Frontend:** React.js  
**Backend:** Python FastAPI  
**Database:** PostgreSQL  
**AI Integration:** Google Gemini API