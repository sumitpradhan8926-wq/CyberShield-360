# CyberShield 360 – User Guide

## 1. Introduction

This user guide explains how to use the CyberShield 360 cybersecurity analysis platform.

It provides instructions for accessing the application, using its security tools, viewing scan history, managing alerts, and generating security reports.

The platform is designed to provide multiple cybersecurity analysis capabilities through a single web-based interface.

## 2. Accessing the Application

Before accessing CyberShield 360, ensure that:

- The backend server is running.
- The frontend development server is running.
- PostgreSQL is available.
- Required external integrations are configured.

Open a supported web browser and navigate to:

```text
http://127.0.0.1:5173/
```

The application interface will appear.

## 3. User Registration

If you are a new user:

1. Open the CyberShield 360 application.
2. Navigate to the registration page.
3. Enter the required registration information.
4. Submit the registration form.
5. Follow the application's instructions to complete registration.

## 4. User Login

To access protected application features:

1. Open the login page.
2. Enter your registered credentials.
3. Submit the login form.
4. After successful authentication, access the dashboard.

## 5. Dashboard

The dashboard provides a centralized view of the application's security analysis functionality.

Users can access available security tools, review dashboard statistics, and navigate to different application sections.

The dashboard helps users monitor their security analysis activities.

## 6. Using Security Tools

CyberShield 360 provides nine cybersecurity analysis tools.

### 6.1 Phishing Detector

Purpose: Identify potentially suspicious URLs.

Steps:

1. Open the Phishing Detector.
2. Enter the URL you want to analyze.
3. Submit the URL.
4. Wait for the analysis to complete.
5. Review the risk score and security indicators.

The result is based on heuristic analysis and should not be treated as a guaranteed verdict.

### 6.2 Website Security Checker

Purpose: Analyze website security configurations.

Steps:

1. Open Website Security Checker.
2. Enter a valid website URL.
3. Start the scan.
4. Wait for the backend analysis.
5. Review the security score and available findings.

The result may include HTTPS, TLS certificate, HTTP response, and security-header information.

### 6.3 File Security Scanner

Purpose: Scan uploaded files for known malware signatures.

Steps:

1. Open File Security.
2. Select a file from your computer.
3. Submit the file for scanning.
4. Wait for the analysis.
5. Review the scan result and file information.

ClamAV is used for malware signature scanning.

A CLEAN result does not guarantee that a file is completely safe.

### 6.4 IP and DNS Scanner

Purpose: Retrieve IP address and DNS-related information.

Steps:

1. Open IP and DNS Scanner.
2. Enter an IP address or domain name.
3. Start the analysis.
4. Wait for the results.
5. Review the available network and DNS information.

The results may include:

- IPv4 information.
- IPv6 information.
- DNS records.
- Reverse DNS information.
- Public IP classification.

### 6.5 QR Code Scanner

Purpose: Extract and analyze information embedded in QR codes.

Steps:

1. Open QR Scanner.
2. Provide a QR code using the available scanning or upload option.
3. Start the analysis.
4. Review the extracted content.
5. Examine any detected URL-related security indicators.

Avoid opening unknown or suspicious QR code destinations.

### 6.6 Email Header Analyzer

Purpose: Examine email header information.

Steps:

1. Open Email Header Analyzer.
2. Provide the required email header information.
3. Submit the information.
4. Wait for the analysis.
5. Review the available security indicators.

The analyzer can help identify suspicious header information and authentication-related details.

### 6.7 Password Analyzer

Purpose: Estimate password strength.

Steps:

1. Open Password Analyzer.
2. Enter a test password or use the available generation option.
3. Select Analyze.
4. Review the strength score and feedback.
5. Clear the password when finished.

Important:

- Password analysis is performed by the backend.
- Raw passwords are not stored in scan history.
- Never use your actual banking or primary account password for demonstrations.

### 6.8 Port Scanner

Purpose: Check the connectivity status of selected network ports.

Steps:

1. Open Port Scanner.
2. Enter an authorized target.
3. Select the required ports.
4. Start the scan.
5. Review the port results.

Possible results include:

- OPEN
- CLOSED
- UNKNOWN

Only scan systems for which you have explicit permission.

### 6.9 AI Security Assistant

Purpose: Provide educational cybersecurity information.

Steps:

1. Open AI Security Assistant.
2. Enter a cybersecurity-related question.
3. Submit the question.
4. Wait for the response.
5. Review the generated explanation.

AI responses are educational and should be independently verified.

## 7. Scan History

The Scan History section allows authenticated users to view previous security analysis records.

Users can:

- View previous scans.
- Review available scan information.
- Open individual scan records.
- Delete eligible records.

Scan history is associated with the authenticated user.

## 8. Security Alerts

The Alerts section displays security-related notifications.

Users can:

- View security alerts.
- Check unread alert information.
- Review alert details.
- Update alert status.
- Delete eligible alerts.

## 9. Security Reports

The Reports section provides access to security report functionality.

Users can generate and download available PDF reports.

The reports are generated using eligible scan information.

Sensitive information is excluded according to the application's report-generation rules.

## 10. Analytics Dashboard

The Analytics Dashboard provides summarized information about security analysis activities.

Users can review available statistics and analytical information.

Supported export options may include CSV and PDF.

## 11. Logout

To end an application session:

1. Navigate to the user account or logout option.
2. Select Logout.
3. Confirm that the application returns to the login interface.

Logging out helps prevent unauthorized access to the account from the current session.

## 12. Important User Safety Guidelines

Users should follow these safety practices:

- Never share login credentials.
- Avoid uploading confidential files.
- Do not enter real personal passwords into demonstrations.
- Verify suspicious URLs before opening them.
- Scan only authorized network targets.
- Do not assume that a CLEAN file result guarantees safety.
- Verify AI-generated security recommendations.
- Keep application credentials confidential.

## 13. Conclusion

CyberShield 360 provides a centralized interface for performing different cybersecurity analysis activities.

By following this guide, users can access the security tools, review analysis results, manage alerts, and generate security reports.

The platform is designed to make cybersecurity analysis more accessible and understandable.

---

**Project:** CyberShield 360  
**Document:** User Guide  
**Application Type:** Web-Based Cybersecurity Platform