# CyberShield 360 Backend

This directory contains the unified FastAPI backend foundation for the CyberShield 360 cybersecurity dashboard.

## Project layout

- `app/config.py` — environment-based configuration and CORS settings
- `app/core/logging.py` — centralized logging
- `app/core/exceptions.py` — global exception handling
- `app/db/session.py` — database session wiring with a PostgreSQL-ready configuration
- `app/routers/auth.py` — authentication endpoints
- `app/routers/users.py` — authenticated user profile and role checks
- `app/models/user.py` — user and refresh-session ORM models
- `migrations/` — Alembic migration environment and additive schema revision
- `app/routers/ai.py` — AI assistant route
- `app/routers/scanners.py` — scanner endpoints for phishing, website, file, IP/DNS, email, and QR checks
- `app/routers/scan_history.py` — scan history endpoints
- `app/main.py` — the unified FastAPI application

## Current status

The Phase 1 backend foundation remains in place. Phase 2 adds:

- modular router structure
- centralized config management
- global validation and exception handling
- health checks, CORS configuration, and security response headers
- database readiness hooks
- an API contract that the frontend can target without breaking existing UI code
- PostgreSQL-backed users and hashed refresh-session records
- Argon2id password hashing, short-lived JWT access tokens, and rotating refresh tokens
- authenticated profile and role-based authorization dependencies
- database-backed authentication rate limiting shared across workers

The legacy backend files already present in this project were kept intact and were not overwritten.

## Scan history retention

`MAX_SCAN_HISTORY` sets the per-user target maximum number of scan-history records to retain (default `100`) and must be a positive integer. `SCAN_HISTORY_RETENTION_ENABLED` defaults to `true`; set it to `false` to disable automatic pruning. When a new scan is saved, the backend prunes older excess records for that same user in the same database transaction. A failed save also rolls back its retention cleanup.

Reports require their source scan and are preserved with it; report-linked history may therefore exceed the configured target. Alerts are not deleted by automatic retention: when an eligible old scan is pruned, its same-user alert is retained and detached from the scan (`scan_history_id` becomes `NULL`). Records with a report or a link owned by another account are not pruned. Retention is count-based, not age-based, and is event-triggered when a scan is saved; there is no background cleanup schedule. Inactive users' excess scans remain until their next saved scan. Operators who require time-based expiration or cleanup for inactive accounts must design and deploy a separate reviewed retention job rather than assuming this setting deletes records on a timer.

Manual history deletion is separate from automatic retention. The API returns a confirmation-required response when alerts or reports are linked; the history UI shows their counts and requests explicit confirmation. Confirming deletes only related records belonging to the authenticated user. Deletion is refused if related records belong to another account. The existing database cascade constraints remain in place as a final integrity safeguard; no schema migration is required. History, alert, and report list endpoints cap page sizes at 100 and offsets at 100,000.

## Environment setup

Copy `.env.example` to `.env` and fill in the appropriate values. Do not commit real secrets. Set `DATABASE_URL` to a PostgreSQL database you control and generate a random `JWT_SECRET_KEY` of at least 32 bytes. `ALLOWED_ORIGINS` should list only the trusted frontend origins.

```bash
copy .env.example .env
```

For a local PostgreSQL setup, create a new development database explicitly before migrating; never point local setup or tests at production data. The application does not create tables at startup.

```bash
createdb cyber360
python -m alembic upgrade head
```

Review migration SQL before applying it to any existing database:

```bash
python -m alembic upgrade head --sql
```

The initial migration adds `users` and `refresh_sessions`. To inspect migration status without applying changes, run `python -m alembic current`.

## Startup

```bash
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8001
```

The development server binds to loopback by default. Configure a trusted reverse proxy/firewall before exposing the API to a network. In production (`APP_ENV=production`), OpenAPI/Swagger documentation routes are disabled and HSTS is sent; all environments receive anti-sniffing, frame, referrer, permissions, and restrictive CSP headers. Configure TLS and trusted CORS origins at the deployment boundary.

## Authentication API

- `POST /api/v1/auth/register` — create an account (`username`, `email`, `password`; password minimum 12 characters)
- `POST /api/v1/auth/login` — authenticate with `username_or_email` and `password`
- `POST /api/v1/auth/refresh` — rotate a refresh token and issue a new access token
- `POST /api/v1/auth/logout` — revoke the supplied refresh token; existing access JWTs expire naturally
- `GET /api/v1/users/me` — return the authenticated profile (Bearer access token required)

Refresh tokens are returned once and only their hashes are stored. The React client keeps both tokens in memory rather than persistent browser storage. The default access token lifetime is 15 minutes; refresh tokens expire after 7 days.

Login attempts are limited by source IP (10 per 60 seconds by default) and by a SHA-256 digest of the normalized login identifier (5 per 60 seconds). Registration attempts are limited by source IP (5 per hour), normalized username/email digests (3 per hour each), and a process-wide registration ceiling (300 per hour). Configure these values with `LOGIN_RATE_LIMIT`, `LOGIN_IDENTIFIER_RATE_LIMIT`, `LOGIN_RATE_WINDOW_SECONDS`, `REGISTRATION_RATE_LIMIT`, `REGISTRATION_IDENTIFIER_RATE_LIMIT`, `REGISTRATION_GLOBAL_RATE_LIMIT`, and `REGISTRATION_RATE_WINDOW_SECONDS`. Limits return HTTP 429 with a generic message and `Retry-After`. Registration responses are uniform for new and existing identifiers to reduce account enumeration; login failures use the same generic credentials error.

Authentication counters are stored as hashed bucket keys in the shared database, so login and registration limits apply across workers and instances using that database. The additive Alembic migration creates the rate-limit table; apply reviewed migrations before deploying this version. Expired buckets are periodically pruned. Do not trust client-supplied forwarding headers as source IPs unless a trusted-proxy configuration strips and sets them.

## Website security check

`POST /api/v1/scans/website` accepts `{"url": "https://example.com"}` and checks HTTPS/TLS, certificate expiry, a fixed set of HTTP security headers, server response headers, and redirects. URLs without a scheme default to HTTPS. The response includes a 0–100 risk score and explained findings.

TLS verification uses the certifi CA bundle with certificate-chain, hostname, and validity-period verification enabled. The checker only connects to globally routable addresses on ports 80 and 443. It resolves and validates every destination immediately before connecting, pins the connection to the validated IP, blocks private/loopback/link-local targets and unsafe redirects, limits redirects and request duration, caps response headers, and does not read response bodies. This endpoint provides technical observations, not a guarantee that a website is safe.

## File security scan

`POST /api/v1/scans/file` accepts an authenticated `multipart/form-data` upload with a `file` field. The default maximum file size is 10 MiB and can be changed with `MAX_FILE_UPLOAD_BYTES`. The request body is separately bounded to allow only a small multipart overhead. Uploads are streamed in chunks to a temporary directory outside the public web root, hashed incrementally with SHA-256, and deleted after analysis.

The scanner recognizes UTF-8 text, PDF, PNG, JPEG, GIF, BMP, Windows PE, and ELF content. It rejects empty, malformed, oversized, and unsupported files. Filename-extension and declared-MIME mismatches are reported as heuristic findings rather than treated as proof of malware. Uploaded files are never executed.

ClamAV is configured with `CLAMAV_EXECUTABLE_PATH` and `CLAMAV_DATABASE_PATH` (defaults match the standard Windows installation paths in `.env.example`). The API invokes the configured executable with `subprocess.run(shell=False)` in a worker thread, explicitly selects the database directory, and enforces a 30-second timeout. A missing executable returns `not_configured`; missing database, scanner errors, and timeouts do not produce a clean verdict and leave the overall result `UNKNOWN`. Overall `CLEAN` means only that ClamAV found no known signatures, not that the file is guaranteed safe. Heuristic scores are indicators, not antivirus results.

Uploads are limited by `FILE_SCAN_RATE_LIMIT` per authenticated user per `FILE_SCAN_RATE_WINDOW_SECONDS` (defaults: 5 per 60 seconds). `FILE_SCAN_MAX_CONCURRENCY` bounds simultaneous ClamAV/file analyses per backend worker (default: 2); total capacity scales with worker count, so size worker pools and gateway limits accordingly.

Scan-history persistence redacts credential-like URL query parameters, URL user-info, bearer values, and common key/token assignments. Avoid placing secrets in URLs; query values unrelated to the sensitive-key patterns are retained.

The legacy standalone `frontend/Website-Checker-main/Website-Checker-Github` checker is retired: its `/check-website` route returns HTTP 410 and makes no outbound request. Use the authenticated `/api/v1/scans/website` route instead.

## IP/DNS lookup

`POST /api/v1/scans/ip-dns` accepts `{"domain": "example.com"}` or a plain IPv4/IPv6 address in the `domain` field and requires a Bearer access token. It queries A, AAAA, CNAME, MX, NS, TXT, SOA, CAA, SRV, and PTR records through the host-configured DNS resolver. Requests are rate-limited to 20 per authenticated user per minute per backend process. DNS queries have individual timeouts, an eight-second total deadline, and bounded result counts.

The response distinguishes `available`, `empty`, `unavailable`, and `not_applicable` record results. Returned addresses are classified as Public, Private, Loopback, Link-local, Reserved, or Multicast. PTR lookup is limited to public addresses. The scanner makes no HTTP requests to the supplied target and does not query external geolocation, ASN, or ISP services.

## QR content analysis

`POST /api/v1/scans/qr` accepts `{"content": "decoded QR text"}` and requires a Bearer access token. Camera and image decoding remain in the browser; the decoded text is sent to the backend for heuristic analysis. Content is limited to 1–10,000 characters, and requests are limited to 20 per authenticated user per minute per backend process.

The response contains a `risk_score` from 0 to 100, a `risk_level` of `LOW`, `MEDIUM`, or `HIGH`, and findings with codes, severity, titles, and reasons. The checks are indicators only, not guaranteed phishing or malware detection. The backend parses content locally and never visits, fetches, or opens decoded URLs.

## Email header analysis

`POST /api/v1/scans/email/header` accepts `{"raw_header": "From: ..."}` and requires a Bearer access token. Headers are limited to 20,000 characters and 20 analyses per authenticated user per minute per backend process. Malformed fields, invalid folding/control characters, and message bodies are rejected. The endpoint analyzes headers in memory; it does not store or log raw header content and does not send email or contact mail servers.

The result includes parsed common fields, sender and Reply-To/Return-Path domain comparisons, Received hops and observed IPv4/IPv6 classifications, authentication reports, explainable findings, a 0–100 heuristic score, recommendations, and trust-boundary notes. Received fields may be forged before a trusted receiver adds its hop, so observed addresses are not independently attributable sender IPs.

SPF, DKIM, and DMARC values are taken only from `Authentication-Results` fields whose `authserv-id` matches a configured `TRUSTED_EMAIL_AUTHSERV_IDS` value (comma-separated). With no trusted IDs configured, reported claims remain `NOT VERIFIED`. Missing evidence is `NONE`, conflicting or malformed trusted evidence is `INVALID`, and trusted receiver-reported PASS/FAIL values are not independent verification. DKIM cryptographic verification requires message-body and signature evidence that this header-only endpoint does not receive. No result or score guarantees authenticity or safety. The separate legacy `Email-Header-Analyzer-Deliverable/main.py` entrypoint is retained for compatibility; the authenticated application UI uses the unified API route.

## Password strength analysis

`POST /api/v1/scans/password` accepts `{"password": "..."}` and requires a Bearer access token. Input is a strict string of 1–1,024 Unicode code points; request bodies are bounded and requests are limited to 10 per authenticated user per minute per backend process. The endpoint returns only the password length, a heuristic score/strength, character-class flags, local common/pattern findings, recommendations, and a theoretical entropy estimate with its assumptions. It never returns, stores, or logs the submitted password and makes no external API calls.

The entropy estimate assumes independently and uniformly chosen code points from detected ASCII character pools; its Unicode pool approximates only distinct non-ASCII code points present. This can overestimate real guessability and is not measured entropy. The common-password list and sequence checks are intentionally local heuristics, not a comprehensive breached-password database. In production the frontend uses a same-origin API path by default or a configured `VITE_API_BASE_URL`; non-loopback HTTP endpoints are rejected. Local development may use loopback HTTP.

## Authorized port scan

`POST /api/v1/scans/port` requires a valid Bearer access token. `ALLOWED_SCAN_HOSTS` is a server-global, operator-managed list of public hostnames or IP addresses; it is empty by default. Every authenticated user is limited to this same list. There are no per-user target grants or APIs that let an account edit the list, and request bodies cannot supply an alternate user or allowlist. If the application later adopts per-user grants, they must be stored and administered separately with explicit ownership checks.

The route attributes scan history to the user resolved from the verified access token. Hostnames are normalized and must match the configured list before DNS lookup. DNS resolution is performed once per scan, every returned address must be public, and sockets connect only to those validated numeric addresses, preventing a second lookup from redirecting the connection. Private, loopback, link-local, reserved, multicast, unspecified, and known cloud metadata addresses are rejected, including when a hostname returns a mix of public and unsafe addresses.

For a college demo, a separate opt-in local test mode can permit loopback connections. Set both `DEBUG=true` and `PORT_SCANNER_LOCAL_TEST_MODE=true` in the local `.env`, and keep `APP_ENV` set to a non-production value such as `development`. The mode permits only literal `127.0.0.1` and `::1` targets; `localhost`, private LAN addresses, hostnames that resolve to loopback/private addresses, cloud metadata, and every other internal or reserved address remain blocked. It is disabled by default and is automatically ineffective when `APP_ENV` is `production` or `prod`, even if the variable is set accidentally.

This opt-in mode still requires a valid Bearer JWT and preserves the 1–100 port limit, two-second-per-port timeout, 12-second total deadline, four-scan concurrency limit, and five-request-per-minute-per-user rate limit. Example local `.env` settings:

```dotenv
APP_ENV=development
DEBUG=true
PORT_SCANNER_LOCAL_TEST_MODE=true
ALLOWED_SCAN_HOSTS=
```

Do not enable `PORT_SCANNER_LOCAL_TEST_MODE` in production or expose a debug/development backend to untrusted networks.

Requests contain 1–100 distinct integer ports in the 1–65535 range and a per-port timeout no greater than two seconds. Each process permits up to four concurrent scans, applies a 12-second total deadline, and limits each authenticated user to five requests per minute. DNS and socket work runs in a worker thread; a timed-out DNS resolver may finish in the background, but its worker retains a global scan slot until it exits. These in-memory limits are per process; deploy a shared rate/concurrency control at the gateway for multi-worker or multi-instance deployments.

The result reports open, closed, blocked, and unknown ports. An open result means `connect_ex` or the final socket `SO_ERROR` confirmed success. A closed result means connection refusal. Timeouts, unreachable networks, unresolved in-progress connections, and other network errors are reported as unknown; they are inconclusive and do not prove that a port is closed. Results are observations from the backend's network location and do not establish that the target is safe or that you are authorized to scan it.

## AI Security Assistant

`POST /api/v1/ai/chat` requires a Bearer access token and accepts a JSON body containing `message`. The unified FastAPI application and the legacy application entrypoint share this route. The legacy `/ai/chat` path is deprecated and returns HTTP 410.

Set `GEMINI_API_KEY` only in the backend environment or `.env` file. Never add it to React source or `VITE_*` variables. The frontend is configured with `VITE_API_BASE_URL` and sends the access token with AI requests.

AI requests are limited to 5,000 input characters by default, 512 output tokens by default, 10 requests per authenticated user per minute, and three concurrent provider calls. These values can be changed with `AI_MAX_INPUT_LENGTH`, `AI_MAX_OUTPUT_TOKENS`, `AI_PROVIDER_TIMEOUT_SECONDS`, `AI_RATE_LIMIT`, `AI_RATE_WINDOW_SECONDS`, and `AI_MAX_CONCURRENT_REQUESTS`.

Gemini calls run in a worker thread with an explicit provider timeout and safety settings. Prompt and provider details are not logged. Provider failures return generic errors, and generated responses containing obvious secret patterns are blocked. Responses are guidance and are not verified security scan findings.

## Health check

```bash
curl http://127.0.0.1:8000/health
curl http://127.0.0.1:8000/api/v1/health
```

## Database note

A PostgreSQL database is the intended persistent store for production, but no database is currently configured in the repository. The backend is prepared for `DATABASE_URL`, but it will remain in a safe not-configured state until a real PostgreSQL instance is provided.
