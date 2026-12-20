# CyberShield 360 – Database Documentation

## 1. Introduction

CyberShield 360 uses PostgreSQL as its primary relational database management system.

The database is responsible for storing user account information, security scan history, security alerts, report metadata, and authentication session information.

SQLAlchemy is used as the Object Relational Mapper (ORM) to interact with the database from the FastAPI backend.

## 2. Database Technology

| Component | Technology |
|---|---|
| Database Management System | PostgreSQL |
| ORM | SQLAlchemy |
| Backend Framework | FastAPI |
| Database Language | SQL |
| Database Host | localhost |
| Default Port | 5432 |
| Database Name | cyber360 |

The database connection is configured through backend environment settings.

## 3. Database Architecture

The database contains five major tables:

1. users
2. scan_history
3. security_alerts
4. security_reports
5. refresh_sessions

These tables support the main data management functionality of CyberShield 360.

## 4. Database Tables

### 4.1 users

The `users` table manages registered application users.

Main responsibilities:

- Maintaining user account information.
- Supporting user authentication.
- Identifying authenticated users.
- Supporting user-specific data access.

### 4.2 scan_history

The `scan_history` table stores security scan records.

Main responsibilities:

- Maintaining previous scan information.
- Associating scan records with users.
- Supporting scan history retrieval.
- Supporting scan history management.
- Providing data for reports and analytics.

The platform supports scan history for its different security analysis tools.

Raw passwords submitted to the Password Analyzer are not stored in scan history.

### 4.3 security_alerts

The `security_alerts` table stores security-related alerts.

Main responsibilities:

- Maintaining security notifications.
- Associating alerts with users.
- Tracking unread alert information.
- Supporting alert management.
- Providing alert information to the dashboard.

### 4.4 security_reports

The `security_reports` table maintains security report metadata.

Main responsibilities:

- Maintaining report-related information.
- Associating reports with users.
- Supporting report management.
- Supporting report retrieval and generation workflows.

PDF reports are generated using ReportLab from eligible scan information.

### 4.5 refresh_sessions

The `refresh_sessions` table supports authentication session management.

Main responsibilities:

- Maintaining refresh-session information.
- Supporting token refresh operations.
- Supporting session lifecycle management.
- Helping manage authenticated user sessions.

## 5. Database Relationship Overview

The following diagram provides a conceptual overview of the database.

```mermaid
erDiagram
    users ||--o{ scan_history : owns
    users ||--o{ security_alerts : receives
    users ||--o{ security_reports : owns
    users ||--o{ refresh_sessions : maintains

    users {
        int id
    }

    scan_history {
        int id
        int user_id
    }

    security_alerts {
        int id
        int user_id
    }

    security_reports {
        int id
        int user_id
    }

    refresh_sessions {
        int id
        int user_id
    }
```

*Note: This is a conceptual relationship diagram. Actual column names, data types, primary keys, foreign keys, and constraints should be verified against the SQLAlchemy models and database schema.*

## 6. Database Connection

The FastAPI backend connects to PostgreSQL using the database connection configuration.

The connection settings are maintained in the backend environment configuration.

Example connection format:

```text
postgresql://USERNAME:PASSWORD@localhost:5432/cyber360
```

The actual database credentials must remain confidential.

## 7. Database Operations

The backend performs different database operations.

### Create

Stores new information such as:

- User registration records.
- Scan history records.
- Security alerts.
- Report metadata.
- Refresh-session records.

### Read

Retrieves:

- User information.
- Previous scan results.
- Dashboard statistics.
- Security alerts.
- Report metadata.

### Update

Updates information such as:

- User-related records.
- Alert read status.
- Session-related information.

### Delete

Supports deletion of eligible records, including scan history and security alerts according to application rules.

## 8. Data Security

CyberShield 360 applies several data protection practices.

- Authentication is required for protected operations.
- User-specific data access is enforced by the backend.
- Sensitive information is excluded from appropriate scan records.
- Raw Password Analyzer inputs are not stored in scan history.
- Database credentials are maintained in environment configuration.
- API responses are controlled by backend validation and authorization.

## 9. Database Backup and Recovery

Regular database backups help protect project information.

PostgreSQL provides the `pg_dump` utility for creating database backups.

Example backup command:

```powershell
pg_dump -U postgres -d cyber360 -F c -f cyber360_backup.dump
```

The `pg_restore` utility can be used to inspect or restore custom-format database backups.

Example backup inspection:

```powershell
pg_restore -l cyber360_backup.dump
```

A successful backup listing confirms that the archive can be read. It does not independently confirm that a full database restoration will succeed.

Database backups should be stored securely and protected from unauthorized access.

## 10. Database Maintenance

Recommended database maintenance activities include:

1. Monitoring database connectivity.
2. Maintaining regular backups.
3. Checking database storage.
4. Reviewing database errors.
5. Managing database permissions.
6. Keeping PostgreSQL updated.
7. Verifying database recovery procedures.

## 11. Database Advantages

PostgreSQL provides several advantages:

- Reliable relational data storage.
- Support for structured queries.
- Data integrity through constraints.
- Transaction management.
- Support for indexes.
- Integration with Python applications.
- Scalability for growing application requirements.

## 12. Conclusion

The PostgreSQL database plays an important role in CyberShield 360.

It provides persistent storage for application users, scan history, security alerts, reports, and refresh sessions.

Through SQLAlchemy integration, the FastAPI backend can perform database operations while supporting authentication, data management, and application functionality.

---

**Project:** CyberShield 360  
**Document:** Database Documentation  
**Database:** PostgreSQL  
**ORM:** SQLAlchemy  
**Backend:** FastAPI