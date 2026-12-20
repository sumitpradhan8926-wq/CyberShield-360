# CyberShield 360 – System Requirements

## 1. Introduction

This document describes the hardware and software requirements for installing, running, and maintaining the CyberShield 360 cybersecurity analysis platform.

CyberShield 360 is a web-based application that uses React, FastAPI, PostgreSQL, ClamAV, and AI integration.

## 2. Hardware Requirements

### Minimum Hardware Requirements

| Component | Minimum Requirement |
|---|---|
| Processor | Dual-core processor |
| RAM | 4 GB |
| Storage | 5 GB free space |
| Display | 1366 × 768 resolution |
| Internet | Required for external integrations |
| Network | Local network connectivity |

### Recommended Hardware Requirements

| Component | Recommended Requirement |
|---|---|
| Processor | Intel Core i5 or equivalent |
| RAM | 8 GB or higher |
| Storage | 10 GB or higher free space |
| Display | Full HD (1920 × 1080) |
| Internet | Stable broadband connection |
| Network | Reliable network connectivity |

These are suggested development requirements, not measured minimum specifications.

## 3. Software Requirements

| Software | Requirement | Purpose |
|---|---|---|
| Operating System | Windows 10/11 | Application environment |
| Python | Python 3.12 | Backend development |
| Node.js | Compatible LTS version | Frontend runtime |
| npm | Compatible with Node.js | Package management |
| PostgreSQL | Compatible supported version | Database |
| ClamAV | Supported version | Malware scanning |
| Visual Studio Code | Recent version | Development environment |
| Web Browser | Chrome, Edge, or Firefox | Application access |

## 4. Programming Languages

The project uses the following programming languages:

- Python: Backend logic and security analysis.
- JavaScript: Frontend functionality.
- HTML: Web page structure.
- CSS: User interface styling.
- SQL: Database operations.

## 5. Frameworks and Libraries

### Frontend

- React.js
- Vite
- JavaScript
- CSS

### Backend

- FastAPI
- Uvicorn
- SQLAlchemy
- Python security-related libraries

### Database

- PostgreSQL

### Additional Integrations

- ClamAV
- Google Gemini API
- ReportLab

## 6. Network Requirements

CyberShield 360 requires network connectivity for certain operations.

Network requirements include:

1. Local communication between frontend and backend.
2. Communication with the PostgreSQL database.
3. Internet connectivity for external API integrations.
4. DNS resolution for domain analysis.
5. Authorized network connectivity for port scanning.

## 7. Application Ports

The following ports are used in the local development configuration:

| Port | Component | Purpose |
|---|---|---|
| 5173 | Vite | Frontend development server |
| 8001 | FastAPI | Backend API server |
| 5432 | PostgreSQL | Database connection |

These are development configuration ports and may vary depending on deployment settings.

## 8. User Requirements

Users should have:

- Basic computer operating knowledge.
- A supported web browser.
- A registered application account where authentication is required.
- Permission to use the security tools and scan targets.
- Basic understanding of cybersecurity concepts.

## 9. Development Environment

The project can be developed and maintained using:

- Visual Studio Code.
- Python virtual environments.
- npm package management.
- PostgreSQL database tools.
- PowerShell terminal.

## 10. Security Requirements

The development environment should follow these security practices:

- Keep API keys confidential.
- Use strong database credentials.
- Protect environment configuration files.
- Use authorized scan targets only.
- Keep dependencies updated.
- Avoid exposing local development services publicly.
- Maintain regular project and database backups.

## 11. Conclusion

CyberShield 360 can operate in a Windows-based development environment with the required software, hardware, and network configuration.

Meeting the recommended requirements can improve development performance and provide a smoother experience when using multiple cybersecurity tools.

---

**Project:** CyberShield 360  
**Document:** System Requirements  
**Operating System:** Windows 10/11  
**Frontend:** React.js  
**Backend:** Python FastAPI  
**Database:** PostgreSQL