# DNS Shield — DNS Security Analysis and Misconfiguration Detection System

A full-stack cybersecurity web application for real-time public DNS security analysis, misconfiguration detection, transparent weighted risk scoring, domain comparison, and PDF/CSV security reporting.

## Features
- **Live Async DNS Scanner**: Queries `A`, `AAAA`, `MX`, `NS`, `SOA`, `TXT`, `CNAME`, `CAA`, `_dmarc`, and optional `<selector>._domainkey` using `dnspython` (no shell commands).
- **DNSSEC Validation**: Distinguishes `Secure` (`AD=1` + cryptographic chain), `Insecure` (unsigned), `Bogus / validation failure`, and `Indeterminate`.
- **Email Security Analysis**: Deep SPF (syntax, duplicates, `+all`/`?all`/`~all`/`-all`, RFC 7208 10-lookup check), DMARC (`p=none`/`quarantine`/`reject`, `pct`, `rua`/`ruf`), and selector-based DKIM verification.
- **Misconfiguration Detection Engine**: Flags dangling CNAMEs, unresolvable MX/NS targets, SOA/NS mismatches, missing CAA records, DNS query errors, and non-public IP exposure.
- **Transparent Scoring (0–100)**: Weighted scoring across performed checks only, with explicit coverage, confidence, and deduction explanations.
- **SOC Dashboard & Reports**: Real-time database analytics with Recharts, Scan History, Domain Comparison, Remediation Guide, and downloadable PDF/CSV/Print reports.

## Project Structure
```text
dns-security-analysis/
├── backend/       # FastAPI + SQLAlchemy + dnspython + fpdf2
├── frontend/      # React + Vite + Tailwind CSS + Recharts + Lucide
└── docs/          # Architecture, API, and Security Checks documentation
```

## Setup & Installation

### 1. Backend (FastAPI + SQLite)
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
copy .env.example .env
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000
```
The SQLite database (`dns_security.db`) is automatically initialized on startup.
API documentation is available at `http://127.0.0.1:8000/docs`.

### 2. Frontend (React + Vite)
```powershell
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173` in your browser. Vite proxies `/api` requests to `http://127.0.0.1:8000`.

### 3. Running Backend Tests
```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```
