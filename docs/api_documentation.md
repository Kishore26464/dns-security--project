# API Documentation — DNS Shield

Base URL: `http://127.0.0.1:8000`

All endpoints except `/api/health`, `/api/auth/register`, and `/api/auth/login` require `Authorization: Bearer <jwt_token>`.

## Authentication
- `POST /api/auth/register` — Register a new analyst (`name`, `email`, `password`, `confirm_password`). Returns JWT + user profile.
- `POST /api/auth/login` — Authenticate (`email`, `password`). Returns JWT + user profile.
- `GET /api/auth/me` — Return current authenticated user.
- `POST /api/auth/logout` — Revoke current JWT token.

## DNS Scans
- `POST /api/scans` — Start a live DNS security scan (`domain`, optional `dkim_selector`, `authorized`). Rate-limited.
- `GET /api/scans` — Paginated scan history with `search`, `risk_level`, `page`, `page_size`.
- `GET /api/scans/{scan_id}` — Full scan details, records, findings, checks, and score breakdown.
- `GET /api/scans/{scan_id}/records` — DNS records for a scan (optional `record_type` filter).
- `GET /api/scans/{scan_id}/findings` — Findings for a scan (optional `severity` filter).
- `GET /api/scans/{scan_id}/report` — Full 20-section JSON assessment report.
- `DELETE /api/scans/{scan_id}` — Delete a scan and cascade its records/findings.

## Dashboard
- `GET /api/dashboard/stats` — Aggregated counts, average score, severity distribution, record statuses, scan activity, and domain summary from SQLite.
- `GET /api/dashboard/recent-scans` — Latest scans (`limit`).
- `GET /api/dashboard/findings-summary` — Latest findings (`limit`).

## Findings, Comparison, Reports & User Profile
- `GET /api/findings` — Query findings across scans (`severity`, `domain`, `category`, `scan_date`, `search`).
- `GET /api/findings/{finding_id}` — Single finding details.
- `POST /api/compare` — Compare 2–5 previously scanned domains (`{ "domains": ["example.com", "google.com"] }`).
- `GET /api/reports/{scan_id}` — 20-section JSON report.
- `GET /api/reports/{scan_id}/pdf` — Downloadable PDF report.
- `GET /api/reports/{scan_id}/csv` — Downloadable CSV report.
- `GET /api/user/profile` — Fetch user profile and preferences.
- `PUT /api/user/profile` — Update user name, default DKIM selector, DNS timeout, report preferences, and theme.
