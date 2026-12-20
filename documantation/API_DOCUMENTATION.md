# CyberShield 360 – API Documentation

## 1. Introduction

CyberShield 360 uses RESTful APIs to establish communication between the React frontend and FastAPI backend.

The backend processes incoming requests, validates user information, performs security analysis, communicates with the database, and returns appropriate responses.

FastAPI provides interactive API documentation for developers.

## 2. API Base URL

During local development, the backend runs at:

```text
http://127.0.0.1:8001
```

The API version prefix is:

```text
/api/v1
```

Complete API endpoints use this prefix.

## 3. Interactive API Documentation

FastAPI automatically generates interactive API documentation.

**Swagger UI:**

```text
http://127.0.0.1:8001/docs
```

Developers can inspect:

- Available API endpoints.
- HTTP methods.
- Request parameters.
- Request body schemas.
- Response schemas.
- Authentication requirements.

## 4. HTTP Methods

| Method | Description |
|---|---|
| GET | Retrieve information |
| POST | Submit information or perform operations |
| PUT | Replace existing information |
| PATCH | Update selected information |
| DELETE | Delete information |

## 5. Authentication APIs

The authentication module manages registration, login, and token-related operations.

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/v1/auth/register` | Register a new user |
| POST | `/api/v1/auth/login` | Authenticate a user |
| POST | `/api/v1/auth/refresh` | Refresh authentication tokens |
| POST | `/api/v1/auth/logout` | Log out the user |

Authentication features include:

- User registration.
- Credential validation.
- JWT authentication.
- Access token management.
- Refresh token operations.
- Protected resource access.

## 6. User APIs

The user module provides user-related information.

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1/users/me` | Retrieve current user profile |
| GET | `/api/v1/users/admin-check` | Check administrative access |

## 7. Dashboard APIs

The dashboard module provides statistics and analytical information.

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1/dashboard/stats` | Retrieve dashboard statistics |
| GET | `/api/v1/dashboard/analytics` | Retrieve advanced analytics |
| GET | `/api/v1/dashboard/analytics/export` | Export analytics data |

The analytics endpoint supports a reporting period parameter.

Example:

```http
GET /api/v1/dashboard/analytics?period=30d
```

## 8. Security Scanner APIs

The scanner module provides backend functionality for cybersecurity analysis tools.

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/v1/scans/phishing` | Analyse a URL for phishing indicators |
| POST | `/api/v1/scans/website` | Perform website security analysis |
| POST | `/api/v1/scans/file` | Analyse an uploaded file |
| POST | `/api/v1/scans/ip-dns` | Perform IP and DNS analysis |
| POST | `/api/v1/scans/email/header` | Analyse email headers |
| POST | `/api/v1/scans/password` | Analyse password strength |
| POST | `/api/v1/scans/qr` | Analyse QR code information |
| POST | `/api/v1/scans/port` | Perform authorized port scanning |

These endpoints support the following tools:

1. Phishing Detector
2. Website Security Checker
3. File Security Scanner
4. IP/DNS Scanner
5. QR Scanner
6. Email Header Analyzer
7. Password Analyzer
8. Port Scanner

**Note:** Authentication requirements and request schemas depend on the individual endpoint and are defined in the backend.

## 9. Scan History APIs

The Scan History module manages previous security scan records.

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/v1/history/record` | Record permitted scan metadata |
| GET | `/api/v1/history` | Retrieve scan history |
| GET | `/api/v1/history/{scan_id}` | Retrieve an individual scan |
| DELETE | `/api/v1/history/{scan_id}` | Delete a scan history record |

Password Analyzer history stores permitted result metadata.

Raw passwords are not stored in scan history.

## 10. Security Alert APIs

The Alerts module manages security-related notifications.

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1/alerts/unread-count` | Retrieve unread alert count |
| GET | `/api/v1/alerts` | Retrieve security alerts |
| GET | `/api/v1/alerts/{alert_id}` | Retrieve an individual alert |
| PATCH | `/api/v1/alerts/{alert_id}/read` | Mark an alert as read |
| PATCH | `/api/v1/alerts/{alert_id}/resolve` | Resolve an alert |
| DELETE | `/api/v1/alerts/{alert_id}` | Delete an alert |

The alert module supports user-specific alert management.

## 11. AI Security Assistant API

The AI module communicates with the configured Gemini API integration.

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/v1/ai/chat` | Process cybersecurity-related questions |

The AI Security Assistant provides educational cybersecurity information and guidance.

AI responses should not be treated as verified security assessments of a specific environment.

## 12. Report APIs

The reporting module supports security report generation and download.

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1/reports` | Retrieve available reports |
| GET | `/api/v1/reports/{report_id}` | Retrieve report information |
| POST | `/api/v1/reports/generate/{scan_id}` | Generate a report for a scan |
| GET | `/api/v1/reports/{report_id}/download` | Download a generated report |

PDF report generation uses the ReportLab library.

## 13. Health Check APIs

Health endpoints provide backend application status information.

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | Main application health information |
| GET | `/api/v1/health` | API health information |

## 14. API Security

CyberShield 360 implements several API security measures:

- JWT-based authentication.
- Protected API endpoints.
- Request validation.
- Rate limiting.
- User-specific data access.
- Sensitive information redaction.
- File upload validation.
- SSRF protection for website scanning.
- Authorized-target restrictions for port scanning.

## 15. API Response Handling

The backend uses standard HTTP status codes.

| Status Code | Meaning |
|---|---|
| 200 | Successful request |
| 201 | Resource created |
| 204 | Successful request without response body |
| 400 | Bad request |
| 401 | Authentication required or invalid |
| 403 | Access forbidden |
| 404 | Resource not found |
| 422 | Request validation error |
| 429 | Too many requests |
| 500 | Internal server error |

Actual response codes depend on the endpoint and operation.

## 16. API Testing

Developers can test API functionality through:

1. FastAPI Swagger UI.
2. Frontend application.
3. Automated backend tests.
4. HTTP client tools.

Swagger UI:

```text
http://127.0.0.1:8001/docs
```

Backend automated tests:

```powershell
.\.venv\Scripts\python.exe -m pytest
```

## 17. API Architecture

The general API communication process is:

```mermaid
flowchart TD
    A[React Frontend] --> B[HTTP Request]
    B --> C[FastAPI Backend]
    C --> D[Authentication]
    D --> E[Request Validation]
    E --> F[Business Logic]
    F --> G[Database or External Service]
    G --> H[API Response]
    H --> I[Frontend Display]
```

## 18. Conclusion

The REST API architecture connects the frontend and backend components of CyberShield 360.

FastAPI provides a structured environment for managing authentication, security analysis, scan history, alerts, analytics, AI integration, and reporting.

The interactive API documentation makes it easier for developers to inspect, understand, and test backend functionality.

---

**Project:** CyberShield 360  
**Document:** API Documentation  
**API Framework:** FastAPI  
**Architecture:** REST API  
**API Version Prefix:** `/api/v1`