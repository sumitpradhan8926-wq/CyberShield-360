# CyberShield 360 – Installation Guide

## 1. Introduction

This document provides step-by-step instructions for installing, configuring, and running the CyberShield 360 cybersecurity analysis platform on a Windows computer.

CyberShield 360 consists of a React frontend, Python FastAPI backend, PostgreSQL database, and external security integrations.

## 2. System Prerequisites

Before installation, ensure that the following software is available.

| Software | Purpose |
|---|---|
| Windows 10/11 | Operating System |
| Python | Backend development |
| Node.js | Frontend runtime |
| npm | Frontend package management |
| PostgreSQL | Database management |
| ClamAV | Malware signature scanning |
| Visual Studio Code | Code editor |

## 3. Install Required Software

Install the required software from their official websites:

- Python: https://www.python.org/
- Node.js: https://nodejs.org/
- PostgreSQL: https://www.postgresql.org/
- ClamAV: https://www.clamav.net/
- Visual Studio Code: https://code.visualstudio.com/

Verify the installations using PowerShell:

```powershell
python --version
node --version
npm --version
```

Check PostgreSQL and ClamAV according to their installed configurations.

## 4. Project Setup

### Step 1: Open the Project

Open Visual Studio Code.

Select:

File → Open Folder

Choose the Cyber 360 project directory.

Project location:

```text
C:\Users\SUMIT PRADHAN\Downloads\Cyber 360 (3)\Cyber 360
```

### Step 2: Backend Configuration

Open PowerShell and navigate to the backend directory:

```powershell
cd "C:\Users\SUMIT PRADHAN\Downloads\Cyber 360 (3)\Cyber 360\ai-backend"
```

Create a Python virtual environment if it does not already exist:

```powershell
python -m venv .venv
```

Install the required Python packages:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### Step 3: Environment Configuration

Create or configure the `.env` file inside the backend directory.

The environment configuration must contain the required settings for:

- PostgreSQL database connection.
- JWT authentication.
- Application environment.
- Gemini API integration.
- Other required backend configuration.

Use the actual configuration variable names defined by the backend.

Never share the `.env` file or expose its secrets.

### Step 4: PostgreSQL Database Setup

Ensure PostgreSQL is installed and running.

The project database is named:

```text
cyber360
```

If the database does not already exist, create it:

```sql
CREATE DATABASE cyber360;
```

Configure the database connection using the backend environment settings.

Ensure that the configured PostgreSQL user has the required database permissions.

Use the project's existing database initialization or migration procedure to prepare the tables.

## 5. Backend Startup

Open PowerShell inside the `ai-backend` directory.

Start the FastAPI backend:

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8001
```

If startup is successful, the backend will be available at:

```text
http://127.0.0.1:8001
```

### Backend Health Check

Open:

```text
http://127.0.0.1:8001/health
```

Interactive API documentation:

```text
http://127.0.0.1:8001/docs
```

## 6. Frontend Startup

Open a second PowerShell terminal.

Navigate to the frontend directory:

```powershell
cd "C:\Users\SUMIT PRADHAN\Downloads\Cyber 360 (3)\Cyber 360\frontend"
```

Install dependencies if required:

```powershell
npm install
```

Start the frontend development server:

```powershell
npm run dev
```

The frontend will normally be available at:

```text
http://127.0.0.1:5173/
```

## 7. Accessing CyberShield 360

After successfully starting both frontend and backend:

1. Open a web browser.
2. Navigate to `http://127.0.0.1:5173/`.
3. Register a user account if registration is available.
4. Log in using the registered credentials.
5. Access the dashboard.
6. Select the required cybersecurity analysis tool.

## 8. External Security Integrations

### ClamAV

ClamAV must be installed and configured for file malware scanning.

Ensure the antivirus service or scanning executable is accessible according to the backend configuration.

Update malware signatures using the supported ClamAV update mechanism.

### Gemini API

The AI Security Assistant requires valid Gemini API configuration.

Store the API key securely in the backend environment configuration.

Never include API keys in frontend source code or public documentation.

## 9. Important Configuration Notes

- Keep the backend running while using the frontend.
- PostgreSQL must be available for database-backed functionality.
- Do not expose development servers publicly.
- Do not disable security validation to bypass errors.
- Use authorized systems for port scanning.
- Use valid configuration values for external integrations.

## 10. Stopping the Application

To stop the frontend development server, press:

```text
Ctrl + C
```

To stop the backend server, press:

```text
Ctrl + C
```

Both servers can be stopped independently.

## 11. Common Installation Problems

| Problem | Possible Solution |
|---|---|
| Python not recognized | Check Python installation and PATH |
| npm not recognized | Reinstall or configure Node.js |
| Backend connection refused | Check whether backend is running on port 8001 |
| Database connection error | Verify PostgreSQL service and database configuration |
| Frontend API error | Check backend availability and frontend proxy settings |
| ClamAV unavailable | Verify ClamAV installation and backend configuration |
| Gemini API error | Check API key and model configuration |

## 12. Installation Completion

After completing all installation steps, CyberShield 360 should be ready for local development and testing.

Verify that:

- Frontend loads successfully.
- Backend health endpoint responds.
- PostgreSQL connection works.
- User authentication works.
- Required security tools are accessible.

---

**Project:** CyberShield 360  
**Document:** Installation Guide  
**Platform:** Windows  
**Backend:** FastAPI  
**Frontend:** React.js