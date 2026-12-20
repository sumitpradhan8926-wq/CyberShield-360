# Testing Documentation

## 1. Introduction

This document describes the testing process used to verify the functionality, reliability, and basic security of the CyberShield 360 platform.

Testing includes backend testing, frontend testing, API testing, database testing, and manual functional testing.

## 2. Testing Objectives

The main objectives are:

- Verify that all major features work correctly.
- Check frontend and backend communication.
- Verify API responses and error handling.
- Confirm database operations and user data isolation.
- Test authentication and authorization.
- Identify and fix bugs.
- Check that the application builds successfully.

## 3. Testing Environment

| Component | Technology |
|---|---|
| Operating System | Windows |
| Backend | Python, FastAPI |
| Frontend | React, JavaScript |
| Database | PostgreSQL |
| Backend Server | Uvicorn |
| Frontend Server | Vite |
| Backend Testing | Pytest |
| Frontend Testing | JavaScript Test Runner |
| API Testing | Swagger UI |

## 4. Backend Testing

Backend tests are performed using Pytest.

### Command

Run from the `ai-backend` directory:

```powershell
.\.venv\Scripts\python.exe -m pytest
```

### Backend Test Coverage

The backend testing process includes:

- User registration and login.
- Authentication and JWT token handling.
- Protected API access.
- User data isolation.
- Rate limiting.
- Port scanner validation.
- Security feature validation.
- API error handling.
- Backend functionality.

### Recorded Test Result

**385 tests passed, 1 warning.**

The warning was related to the Starlette TestClient and HTTPX deprecation. It did not cause a test failure.

## 5. Frontend Testing

Frontend tests verify the behaviour of React components and application logic.

### Run Tests

Run from the `frontend` directory:

```powershell
npm test
```

### Frontend Test Result

**32 tests passed, 0 failed.**

### Code Quality Check

Run:

```powershell
npm run lint
```

Recorded result:

- 0 warnings.
- 0 errors.

## 6. Production Build Testing

The production build checks whether the frontend can be compiled successfully.

### Command

```powershell
npm run build
```

### Recorded Result

**Build successful.**

Vite displayed a bundle-size advisory because the main JavaScript file exceeded 500 kB. This was a performance warning, not a build failure.

## 7. Manual Functional Testing

The following application features can be tested manually through the web interface.

| Feature | Testing Activity |
|---|---|
| Phishing Detector | Check URLs using the phishing analysis tool. |
| Website Security Checker | Analyse a permitted public website. |
| File Security | Upload a test file and review the scan result. |
| IP/DNS Scanner | Check a public IP address or domain. |
| QR Scanner | Upload a QR code image and inspect its result. |
| Email Header Analyzer | Analyse a sample email header. |
| Password Analyzer | Test password strength using synthetic test passwords. |
| Port Scanner | Scan localhost or another explicitly authorized target. |
| AI Security Assistant | Ask cybersecurity-related educational questions. |

## 8. Database Testing

Database testing verifies:

- PostgreSQL connection.
- User registration data storage.
- Scan history storage.
- Security alert storage.
- Report metadata storage.
- Refresh session management.
- User-level data isolation.

Database connectivity was also checked using a read-only SQL query.

## 9. Authentication Testing

Authentication testing checks:

- New user registration.
- Login with valid credentials.
- Rejection of invalid credentials.
- Access to protected endpoints.
- JWT token refresh.
- Logout and session handling.
- Prevention of unauthorized access.

## 10. Security Testing

Basic security testing includes checking:

- Password handling.
- Authentication and authorization.
- API request validation.
- SQL injection protection.
- SSRF protection.
- File upload validation.
- Port scanner authorization.
- Rate limiting.
- User data isolation.
- Sensitive information protection.

These checks do not represent a complete independent penetration test or security certification.

## 11. Overall Automated Test Results

Previously recorded automated test results:

| Test Category | Passed | Failed |
|---|---:|---:|
| Backend Tests | 385 | 0 |
| Frontend Tests | 32 | 0 |
| **Total** | **417** | **0** |

Additional results:

- Backend test execution completed.
- Frontend lint completed successfully.
- Production build completed successfully.

## 12. Conclusion

Testing helped verify the major backend and frontend functionalities of CyberShield 360.

The recorded automated test run completed with 417 passing tests and no failures. Manual testing was also performed on the application's major security tools and features.

Testing is an ongoing process. Additional testing is recommended whenever new features, security changes, or bug fixes are introduced.