# Troubleshooting Guide

## 1. Introduction

This document provides solutions to common problems that may occur while installing, running, or using CyberShield 360.

It helps developers and users identify errors and resolve them.

## 2. Backend Server Problems

### Problem: Backend Server Not Starting

**Possible Causes:**
- Python virtual environment is missing.
- Required Python packages are not installed.
- Port 8001 is already in use.
- Configuration errors.

**Solutions:**

1. Open PowerShell.
2. Navigate to the backend directory.
3. Check that the virtual environment exists.
4. Install the required dependencies if necessary.
5. Start the backend server.

```powershell
cd "C:\Users\SUMIT PRADHAN\Downloads\Cyber 360 (3)\Cyber 360\ai-backend"
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8001
```

Backend health check:

`http://127.0.0.1:8001/health`

## 3. Frontend Problems

### Problem: Frontend Not Opening

**Possible Causes:**
- Node.js is not installed.
- Dependencies are missing.
- Vite server is not running.
- Port 5173 is unavailable.

**Solutions:**

```powershell
cd "C:\Users\SUMIT PRADHAN\Downloads\Cyber 360 (3)\Cyber 360\frontend"
npm install
npm run dev
```

Open:

`http://127.0.0.1:5173/`

## 4. Backend and Frontend Connection Error

### Problem: ECONNREFUSED 127.0.0.1:8001

**Possible Cause:**

The frontend cannot connect to the backend server.

**Solutions:**

1. Check whether the backend server is running.
2. Confirm that the backend is using port 8001.
3. Open the backend health endpoint.
4. Restart the backend if necessary.
5. Refresh the frontend application.

Keep both frontend and backend servers running.

## 5. Database Connection Problems

### Problem: PostgreSQL Connection Failed

**Possible Causes:**

- PostgreSQL service is stopped.
- Database configuration is incorrect.
- Database does not exist.
- Incorrect credentials.

**Solutions:**

1. Check whether PostgreSQL is running.
2. Verify the database configuration in the backend `.env` file.
3. Confirm that the database name is `cyber360`.
4. Check the database host and port.
5. Restart the backend after fixing configuration.

Never share the `.env` file because it may contain sensitive credentials.

## 6. Authentication Problems

### Problem: Login Failed

**Possible Causes:**

- Incorrect email or password.
- Invalid or expired authentication token.
- Backend authentication service is unavailable.

**Solutions:**

1. Check the login credentials.
2. Confirm that the backend is running.
3. Log in again if the session has expired.
4. Check the browser console and backend logs for errors.

## 7. Port Scanner Problems

### Problem: Port Scanner Shows Unknown

**Possible Causes:**

- Connection timeout.
- Firewall restrictions.
- Network restrictions.
- Target service is not responding.

**Solutions:**

1. Verify the target address.
2. Check the selected port numbers.
3. Confirm that the target is authorized for testing.
4. Check whether a service is listening on the selected port.
5. Review the scanner error message.

**Important:** Only scan systems that you own or have explicit permission to test.

### Problem: Port Scanner Shows 422 Error

**Possible Cause:**

The API request contains invalid or missing input.

**Solutions:**

1. Enter a valid target.
2. Use valid port numbers between 1 and 65535.
3. Check that the selected ports are submitted as valid numbers.
4. Review the validation message displayed by the application.

## 8. Website Security Checker Problems

### Problem: Website Scan Failed

**Possible Causes:**

- DNS resolution failure.
- Website is unavailable.
- Connection timeout.
- Website resolves to a restricted private or non-public IP address.
- Security restrictions block the request.

**Solutions:**

1. Check the website URL.
2. Confirm that the website is accessible.
3. Try again after a short interval.
4. Review the error message.

Do not disable SSRF protection to force a scan.

## 9. File Security Problems

### Problem: File Scan Failed

**Possible Causes:**

- Unsupported file type.
- File size exceeds the configured limit.
- ClamAV is unavailable.
- Upload validation failed.

**Solutions:**

1. Check the file format.
2. Verify the configured upload size limit.
3. Confirm that ClamAV is running and available.
4. Try uploading a permitted test file again.

A CLEAN result does not guarantee that a file is completely safe.

## 10. IP/DNS Scanner Problems

### Problem: DNS Records Not Found

**Possible Causes:**

- Invalid domain name.
- DNS records do not exist.
- DNS server timeout.
- Temporary network issue.

**Solutions:**

1. Check the domain spelling.
2. Use a valid domain name for DNS record lookup.
3. Check the internet connection.
4. Retry the scan.

## 11. QR Scanner Problems

### Problem: QR Code Not Detected

**Possible Causes:**

- Blurry image.
- Poor lighting or low image quality.
- QR code is damaged.
- Unsupported image format.

**Solutions:**

1. Upload a clear image.
2. Make sure the complete QR code is visible.
3. Use a supported image format.
4. Try scanning again.

Avoid opening suspicious QR destinations.

## 12. Email Header Analyzer Problems

### Problem: Email Header Analysis Failed

**Possible Causes:**

- Incomplete email header.
- Incorrect header format.
- Missing required header fields.

**Solutions:**

1. Copy the complete email header.
2. Check that the header text is not damaged.
3. Paste it into the analyzer.
4. Run the analysis again.

## 13. Password Analyzer Problems

### Problem: Password Analysis Failed

**Possible Causes:**

- Invalid request.
- Backend connection problem.
- Request validation failure.

**Solutions:**

1. Check the backend connection.
2. Enter a test password.
3. Run the analysis again.
4. Check the displayed error message.

**Security Note:** Never share real passwords. Passwords are analysed in memory and should not be stored in scan history.

## 14. AI Security Assistant Problems

### Problem: AI Assistant Not Responding

**Possible Causes:**

- Missing or invalid Gemini API configuration.
- API quota or rate limit reached.
- Internet connection problem.
- AI provider service unavailable.

**Solutions:**

1. Check the Gemini API configuration.
2. Verify the internet connection.
3. Review backend logs.
4. Check API quota and service availability.
5. Retry later.

Never publish or share API keys.

## 15. General Troubleshooting Checklist

Before reporting a problem:

- Check whether the frontend is running.
- Check whether the backend is running.
- Verify PostgreSQL availability.
- Check the `.env` configuration.
- Review browser console errors.
- Review backend terminal errors.
- Restart the affected service if necessary.
- Avoid changing security settings without understanding the consequences.

## 16. Conclusion

This troubleshooting guide provides basic solutions for common CyberShield 360 problems.

If an issue continues after following these steps, inspect the relevant application logs and test the affected component separately.