# Deployment Documentation

## 1. Introduction

This document describes the deployment requirements and procedures for the CyberShield 360 platform.

CyberShield 360 is a web-based cybersecurity analysis platform developed using React, FastAPI, Python, and PostgreSQL.

This guide describes the preparation required to run the application in a deployment environment.

## 2. Deployment Architecture

The application follows a three-layer architecture:

1. **Frontend Layer:** React application responsible for the user interface.
2. **Backend Layer:** FastAPI application responsible for business logic and security analysis.
3. **Database Layer:** PostgreSQL responsible for storing user accounts, scan history, alerts, reports, and refresh sessions.

### Architecture Diagram

```text
                 Users
                   |
                   v
             Web Browser
                   |
                   v
           React Frontend
                   |
                   v
            FastAPI Backend
                   |
          -------------------
          |        |        |
          v        v        v
      PostgreSQL  ClamAV  Gemini API
       Database  Scanner  Integration
```

## 3. Deployment Requirements

### Hardware Requirements

- Multi-core processor.
- Minimum 8 GB RAM recommended.
- Sufficient storage for application files and database backups.
- Stable internet connection for external integrations.

### Software Requirements

- Windows or a supported Linux server.
- Python 3.12 or compatible supported version.
- Node.js and npm.
- PostgreSQL.
- ClamAV.
- Web browser.
- Gemini API credentials for AI functionality.

## 4. Environment Configuration

Before deployment, configure the backend environment variables.

The `.env` file should contain the required configuration, including:

- Database connection settings.
- Authentication and JWT settings.
- Application environment.
- Gemini API configuration.
- Security-related settings.

**Important Security Requirements:**

- Never commit `.env` files to public repositories.
- Use strong, unique production secrets.
- Do not expose API keys.
- Use environment-specific configurations.
- Restrict database access.

## 5. Backend Deployment Preparation

Navigate to the backend directory:

```powershell
cd ai-backend
```

Activate the Python virtual environment:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install the required dependencies if necessary:

```powershell
pip install -r requirements.txt
```

For local development, the backend can be started using:

```powershell
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8001
```

**Production Note:** Do not use `--reload` in production. Use a production-appropriate server configuration and bind only to an approved network interface.

## 6. Frontend Deployment Preparation

Navigate to the frontend directory:

```powershell
cd frontend
```

Install dependencies:

```powershell
npm install
```

Create the production build:

```powershell
npm run build
```

The generated production files are stored in the `dist` directory.

These files can be served using a properly configured production web server.

## 7. Database Deployment

PostgreSQL must be installed and configured before starting the backend.

Deployment preparation includes:

1. Create the required database.
2. Configure database credentials.
3. Apply the application's database schema and migrations as appropriate.
4. Verify database connectivity.
5. Configure regular database backups.
6. Restrict database network access.

The application database is named:

`cyber360`

## 8. Security Configuration

Before production deployment:

- Enable HTTPS.
- Use secure authentication settings.
- Configure appropriate CORS origins.
- Protect API endpoints.
- Keep rate limiting enabled.
- Maintain SSRF protection.
- Restrict port scanning to authorized targets.
- Configure secure file upload limits.
- Protect database credentials.
- Avoid exposing development tools publicly.
- Keep dependencies updated.

## 9. Deployment Verification

After deployment, verify the following:

| Component | Verification |
|---|---|
| Frontend | Application loads correctly. |
| Backend | Health endpoint responds successfully. |
| Database | Database connection works. |
| Authentication | Login and registration work. |
| Scan History | User scan records are accessible. |
| Alerts | Security alerts load correctly. |
| Reports | Reports can be generated and downloaded. |
| Security Tools | Authorized test operations work. |
| AI Assistant | AI integration responds when configured. |

Backend health endpoint:

`/health`

API documentation:

`/docs`

These endpoints should only be exposed according to the production security policy.

## 10. Backup and Recovery

Regular backups are important for protecting project data.

Recommended backup components:

- Project source code.
- PostgreSQL database.
- Required configuration files, stored securely.
- Deployment documentation.

Database backups should be stored separately from the production database.

Test restoration procedures periodically to verify that backups are usable.

## 11. Maintenance

Regular maintenance activities include:

- Updating application dependencies.
- Monitoring backend logs.
- Monitoring database health.
- Reviewing security alerts.
- Checking available storage.
- Testing backup restoration.
- Fixing reported bugs.
- Reviewing security configurations.

## 12. Deployment Limitations

The following points should be considered:

- Some security tools depend on external network availability.
- AI functionality requires valid Gemini API configuration.
- File scanning depends on ClamAV availability.
- Security analysis results are heuristic or tool-dependent and should not be treated as absolute guarantees.
- Port scanning must only be performed on authorized systems.
- Production deployment requires additional environment-specific testing.

## 13. Conclusion

CyberShield 360 is designed with separate frontend, backend, and database layers.

Following this deployment guide helps prepare the application for a controlled deployment environment.

Production deployment should be performed only after completing environment configuration, security verification, testing, and backup preparation.