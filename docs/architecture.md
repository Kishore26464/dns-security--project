# System Architecture — DNS Shield

## Overview
The **DNS Security Analysis and Misconfiguration Detection System (DNS Shield)** is structured as a decoupled full-stack web application:

- **Frontend (React + Vite + Tailwind CSS)**: Security Operations Center (SOC) dashboard consuming REST endpoints via Axios with JWT bearer authentication, interactive Recharts visualizations, record exploration, domain comparison, and printable/downloadable reports.
- **Backend (FastAPI + Pydantic + SQLAlchemy)**: Asynchronous REST API handling authentication, strict domain validation, rate limiting, live DNS scanning, rule-based misconfiguration detection, weighted risk scoring, and PDF/CSV export.
- **Database (SQLite + SQLAlchemy ORM)**: Persists users, scan metadata, normalized DNS records, structured security findings, and per-check evaluation logs.

## Scan Execution Pipeline
1. **Validation & SSRF Guard (`app/utils/domain_validator.py`)**: Rejects IP literals, URLs, ports, control characters, single-label names, and reserved/internal TLDs (`.local`, `.internal`, `.arpa`, `localhost`).
2. **Async DNS Resolution (`app/services/dns_scanner/resolver.py`)**: Uses `dnspython` async resolver pointed at configured public recursive nameservers (`1.1.1.1`, `8.8.8.8`) with explicit per-query timeout and lifetime bounds. No shell commands are executed.
3. **Record Collection (`record_collector.py`)**: Queries `A`, `AAAA`, `MX`, `NS`, `SOA`, `TXT`, `CNAME`, `CAA`, and `www.<domain>` `CNAME`.
4. **Specialized Security Analyzers**:
   - `dnssec_checker.py`: Probes `SOA`/`A`, `DS`, `DNSKEY` with EDNS0 `DO=1` and compares against `CD=1` on `SERVFAIL` to distinguish `Secure`, `Insecure`, `Bogus / validation failure`, and `Indeterminate`.
   - `spf_analyzer.py`: Parses `v=spf1` TXT records, detects duplicates, syntax issues, `+all`/`?all`/`~all`/`-all`, and estimates RFC 7208 DNS lookup count.
   - `dmarc_analyzer.py`: Queries `_dmarc.<domain>`, validates tags (`v`, `p`, `sp`, `pct`, `rua`, `ruf`).
   - `dkim_checker.py`: Queries `<selector>._domainkey.<domain>` when a selector is supplied; explicitly documents selector discovery limitations when omitted.
   - `caa_checker.py`, `mx_analyzer.py`, `nameserver_analyzer.py`: Validates CA restrictions, mail exchanger target resolution / Null MX, and NS redundancy / SOA consistency.
5. **Misconfiguration & Scoring (`misconfiguration_engine.py`, `scoring_engine.py`)**: Emits evidence-backed findings and computes a 0–100 score normalized only across successfully performed checks.
6. **Reporting (`report_generator.py`, `pdf_exporter.py`)**: Builds a 20-section assessment report exportable as JSON, PDF, CSV, or print view.
