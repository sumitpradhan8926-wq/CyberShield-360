# CyberShield 360 – System Architecture

## 1. Introduction

CyberShield 360 follows a frontend-backend architecture designed to integrate multiple cybersecurity analysis tools into a centralized web application.

The system separates user interface operations, backend processing, database management, and external security integrations.

This architecture improves maintainability, modularity, and application security.

## 2. Architectural Overview

The system consists of five major components:

1. Frontend Layer
2. Backend Layer
3. Database Layer
4. Security Integration Layer
5. AI and Reporting Layer

Each component performs a specific responsibility and communicates with other components through defined interfaces.

## 3. High-Level Architecture Diagram

```mermaid
flowchart TB
    U[User]

    subgraph Frontend["Frontend Layer"]
        R[React Application]
        D[Dashboard]
        T[Security Tools Interface]
        H[Scan History and Reports]
    end

    subgraph Backend["Backend Layer"]
        API[FastAPI REST API]
        AUTH[Authentication and Authorization]
        SCAN[Security Analysis Modules]
        ALERT[Alert Management]
        REPORT[Report Generation]
    end

    subgraph Database["Database Layer"]
        DB[(PostgreSQL)]
        USERS[Users]
        HISTORY[Scan History]
        ALERTS[Security Alerts]
        REPS[Security Reports]
        SESS[Refresh Sessions]
    end

    subgraph External["External Integrations"]
        CLAM[ClamAV]
        GEM[Gemini API]
        DNS[DNS and Network Services]
    end

    U --> R
    R --> D
    R --> T
    R --> H
    R <--> API

    API --> AUTH
    API --> SCAN
    API --> ALERT
    API --> REPORT

    AUTH <--> DB
    SCAN <--> DB
    ALERT <--> DB
    REPORT <--> DB

    DB --> USERS
    DB --> HISTORY
    DB --> ALERTS
    DB --> REPS
    DB --> SESS

    SCAN --> CLAM
    SCAN --> DNS
    SCAN --> GEM
```

## 4. Frontend Architecture

The frontend is developed using React.js and JavaScript.

Vite is used as the frontend development and build tool.

The frontend is responsible for:

- Displaying the application interface.
- User registration and login interfaces.
- Dashboard visualization.
- Providing access to cybersecurity tools.
- Sending requests to backend APIs.
- Displaying scan results.
- Showing scan history and alerts.
- Providing report download functionality.

### Frontend Communication

The frontend communicates with the backend through HTTP-based REST API requests.

During local development, the frontend runs on port 5173.

## 5. Backend Architecture

The backend is developed using Python and FastAPI.

It handles the application's business logic, authentication, security analysis, database operations, and API communication.

### Main Backend Responsibilities

1. Processing frontend API requests.
2. Validating user input.
3. Managing authentication and authorization.
4. Executing cybersecurity analysis operations.
5. Storing scan metadata.
6. Managing security alerts.
7. Generating PDF reports.
8. Communicating with external integrations.

### Backend Components

| Component | Responsibility |
|---|---|
| Main Application | Initializes the FastAPI application |
| Configuration | Manages application settings |
| Authentication Router | Handles authentication operations |
| Dashboard Router | Provides dashboard information |
| Scanners Router | Handles security scanning APIs |
| Scan History Router | Manages scan history |
| Reports Router | Handles PDF report generation and download operations |
| Users Router | Handles user profile and authorization-related operations |
| Alerts Router | Manages security alerts |
| AI Router | Handles AI assistant requests |

## 6. Database Architecture

CyberShield 360 uses PostgreSQL as its relational database management system.

SQLAlchemy is used for database interaction.

### Main Database Tables

| Table | Description |
|---|---|
| users | User account information |
| scan_history | Records of security scans |
| security_alerts | Security alert information |
| security_reports | Report metadata |
| refresh_sessions | Refresh session information |

### Database Interaction

The backend communicates with PostgreSQL through the configured database connection.

User-related records are managed according to the application's authentication and authorization rules.

Raw passwords entered into the Password Analyzer are not stored in scan history.

## 7. Security Tools Architecture

The platform integrates nine cybersecurity analysis tools.

| Tool | Main Processing Responsibility |
|---|---|
| Phishing Detector | URL heuristic analysis |
| Website Security Checker | Website security configuration analysis |
| File Security Scanner | File validation and ClamAV scanning |
| IP and DNS Scanner | IP and DNS information retrieval |
| QR Code Scanner | QR content extraction and analysis |
| Email Header Analyzer | Email header analysis |
| Password Analyzer | Password strength estimation |
| Port Scanner | Authorized port connectivity checks |
| AI Security Assistant | Educational cybersecurity assistance |

Each tool is accessed through the frontend and processed by the corresponding backend functionality.

## 8. Authentication Architecture

CyberShield 360 uses an authentication system based on JSON Web Tokens (JWT).

The authentication process includes:

1. User submits login credentials.
2. Backend validates the credentials.
3. Backend issues authentication tokens.
4. Frontend uses the authentication mechanism for protected API requests.
5. Backend validates access to protected resources.
6. Refresh sessions support token renewal according to the implementation.

Protected endpoints require appropriate authentication.

## 9. Scan History and Alert Architecture

The platform maintains scan history and security alerts using PostgreSQL.

### Scan History

- Records scan metadata.
- Associates records with authenticated users.
- Supports viewing previous scan results.
- Supports scan history management.

### Security Alerts

- Stores security-related notifications.
- Supports unread alert tracking.
- Supports alert management operations.
- Associates alerts with relevant users.

## 10. Reporting Architecture

CyberShield 360 includes a PDF reporting mechanism using ReportLab.

The report generation process includes:

1. User requests a report.
2. Backend retrieves eligible scan information.
3. Sensitive information is excluded from report content.
4. ReportLab generates the PDF.
5. The generated report is provided for download.
6. Report metadata is maintained in the database.

## 11. AI Integration Architecture

The AI Security Assistant integrates with the Google Gemini API.

The backend handles AI-related requests and communicates with the configured AI service.

The assistant provides educational cybersecurity explanations and general security guidance.

AI-generated responses should not be considered verified security assessments.

## 12. Data Flow Architecture

The general application data flow is:

```mermaid
flowchart TD
    A[User Action] --> B[React Frontend]
    B --> C[REST API Request]
    C --> D[FastAPI Backend]
    D --> E[Authentication and Validation]
    E --> F[Security Analysis]
    F --> G[Database Operations]
    G --> H[PostgreSQL]
    F --> I[External Integrations]
    H --> J[Backend Response]
    I --> J
    J --> K[Frontend Result Display]
```

## 13. Deployment Architecture

The current development environment uses:

| Component | Local Address |
|---|---|
| Frontend | 127.0.0.1:5173 |
| Backend | 127.0.0.1:8001 |
| PostgreSQL | localhost:5432 |

The frontend and backend operate as separate development services.

PostgreSQL provides persistent database storage.

Production deployment requires appropriate production server configuration, secure environment variables, HTTPS, and database protection.

## 14. Architecture Advantages

The architecture provides several advantages:

- Separation of frontend and backend responsibilities.
- Modular cybersecurity tool integration.
- Centralized API management.
- Relational database support.
- User-specific data management.
- Independent development and testing.
- Easier maintenance and future expansion.
- Integration with external security services.

## 15. Conclusion

The architecture of CyberShield 360 combines modern frontend and backend technologies with database management and external cybersecurity integrations.

Its modular design allows different security analysis tools to operate within one centralized application.

The architecture also supports authentication, scan history, security alerts, reporting, and AI-powered educational assistance.

---

**Project:** CyberShield 360  
**Document:** System Architecture  
**Frontend:** React.js  
**Backend:** Python FastAPI  
**Database:** PostgreSQL  
**ORM:** SQLAlchemy