import os
import sys
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

# Ensure backend root is importable
BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ["DATABASE_URL"] = "sqlite:///./test_dns_security.db"

from app.database import Base, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.services.dns_scanner.misconfiguration_engine import run_misconfiguration_engine  # noqa: E402
from app.services.dns_scanner.record_collector import NormalizedDNSRecord  # noqa: E402
from app.services.dns_scanner.resolver import DNSQueryResult  # noqa: E402
from app.services.dns_scanner.scoring_engine import calculate_security_score  # noqa: E402
from app.utils.domain_validator import DomainValidationError, validate_and_normalize_domain  # noqa: E402


@pytest.fixture(autouse=True)
def clean_db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


def test_domain_validator_ssrf_and_normalization():
    assert validate_and_normalize_domain("  EXAMPLE.COM. ") == "example.com"
    assert validate_and_normalize_domain("sub.github.com") == "sub.github.com"

    invalid_inputs = [
        "",
        "localhost",
        "127.0.0.1",
        "192.168.1.10",
        "::1",
        "http://example.com",
        "example.com/admin",
        "internal.local",
        "corp.internal",
        "singlelabel",
        "bad domain.com",
    ]
    for bad in invalid_inputs:
        with pytest.raises(DomainValidationError):
            validate_and_normalize_domain(bad)


def test_scoring_engine_excludes_unavailable_and_marks_preliminary():
    score_data = calculate_security_score(
        dnssec_result={"status": "Indeterminate", "check_status": "unavailable", "explanation": "Timeout"},
        dmarc_result={"status": "Enforced (p=reject)", "check_status": "performed", "policy": "reject", "explanation": "OK"},
        spf_result={"status": "Valid (-all)", "check_status": "performed", "explanation": "OK"},
        caa_result={"status": "Configured", "check_status": "performed", "explanation": "OK"},
        ns_result={"status": "Healthy", "check_status": "performed", "explanation": "OK"},
        mx_result={"status": "Configured", "check_status": "performed", "explanation": "OK"},
        consistency_issues=[],
        records_collected_ok=True,
    )
    assert score_data["is_preliminary"] is True
    assert score_data["unavailable_checks"] == ["DNSSEC"]
    assert score_data["scan_coverage"] == 80.0
    assert score_data["security_score"] == 100.0


def test_misconfiguration_engine_flags_critical_and_dangling_cname():
    raw_results = {
        t: DNSQueryResult(qname="weak.example", rdtype=t, status="NODATA")
        for t in ("A", "AAAA", "MX", "NS", "SOA", "TXT", "CNAME", "CAA")
    }
    res = run_misconfiguration_engine(
        domain="weak.example",
        raw_results=raw_results,
        records=[],
        dnssec_result={"status": "Bogus / validation failure", "check_status": "performed", "explanation": "SERVFAIL"},
        spf_result={"status": "Permissive (+all)", "check_status": "performed", "records": ["v=spf1 +all"], "explanation": "+all"},
        dmarc_result={"status": "Missing", "check_status": "performed", "record": None, "policy": None, "issues": [], "explanation": "Missing"},
        dkim_result={"status": "Not Checked", "check_status": "not_checked", "explanation": "No selector"},
        caa_result={"status": "Missing", "check_status": "performed", "records": [], "explanation": "Missing"},
        mx_result={"status": "Missing", "check_status": "performed", "records": [], "explanation": "Missing"},
        ns_result={"status": "Healthy", "check_status": "performed", "nameservers": ["ns1.weak.example", "ns2.weak.example"], "explanation": "OK"},
        cname_analysis=[{"record_name": "www.weak.example", "target": "old-app.herokuapp.com", "status": "Possible dangling reference", "a_status": "NXDOMAIN", "aaaa_status": "NXDOMAIN", "resolved_ips": []}],
        txt_classification=[],
    )
    titles = [f["title"] for f in res["findings"]]
    assert "Overly Permissive SPF Record (+all)" in titles
    assert "DNSSEC Validation Failure (Bogus)" in titles
    assert "Missing DMARC Record" in titles
    assert any("Possible Dangling CNAME" in t for t in titles)


def test_full_api_lifecycle_with_mocked_dns():
    client = TestClient(app)

    # 1. Register
    reg = client.post(
        "/api/auth/register",
        json={
            "name": "SOC Analyst",
            "email": "analyst@example.com",
            "password": "StrongPassword123!",
            "confirm_password": "StrongPassword123!",
        },
    )
    assert reg.status_code == 201, reg.text
    token = reg.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # 2. Me & Profile update
    me = client.get("/api/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["email"] == "analyst@example.com"

    upd = client.put("/api/user/profile", headers=headers, json={"default_dkim_selector": "google", "default_timeout_seconds": 5.0})
    assert upd.status_code == 200
    assert upd.json()["default_dkim_selector"] == "google"

    # 3. Mock DNS collection/analysis for deterministic scan execution
    fake_records = [
        NormalizedDNSRecord("A", "example.com", "93.184.216.34", 3600, "NOERROR", {}),
        NormalizedDNSRecord("NS", "example.com", "a.iana-servers.net", 86400, "NOERROR", {}),
        NormalizedDNSRecord("NS", "example.com", "b.iana-servers.net", 86400, "NOERROR", {}),
        NormalizedDNSRecord("TXT", "example.com", "v=spf1 -all", 3600, "NOERROR", {}),
    ]
    fake_raw = {t: DNSQueryResult(qname="example.com", rdtype=t, status="NOERROR") for t in ("A", "AAAA", "MX", "NS", "SOA", "TXT", "CNAME", "CAA")}

    with (
        patch("app.services.scan_service.collect_dns_records", new=AsyncMock(return_value={"raw_results": fake_raw, "records": fake_records})),
        patch("app.services.scan_service.analyze_dnssec", new=AsyncMock(return_value={"status": "Secure", "check_status": "performed", "ad_flag": True, "has_ds": True, "has_dnskey": True, "has_rrsig": True, "explanation": "AD=1"})),
        patch("app.services.scan_service.analyze_spf", new=AsyncMock(return_value={"status": "Valid (-all)", "check_status": "performed", "records": ["v=spf1 -all"], "all_policy": "-all", "lookup_count": 0, "syntax_errors": [], "explanation": "Valid SPF"})),
        patch("app.services.scan_service.analyze_dmarc", new=AsyncMock(return_value={"status": "Enforced (p=reject)", "check_status": "performed", "record": "v=DMARC1; p=reject;", "policy": "reject", "subdomain_policy": None, "pct": 100, "rua": [], "ruf": [], "issues": [], "explanation": "Valid DMARC"})),
        patch("app.services.scan_service.analyze_dkim", new=AsyncMock(return_value={"status": "Not Found for Selector", "check_status": "performed", "selector": "google", "qname": "google._domainkey.example.com", "record": None, "key_type": None, "revoked": False, "testing_mode": False, "explanation": "Not found"})),
        patch("app.services.scan_service.analyze_mx", new=AsyncMock(return_value={"status": "Null MX (No Mail Accepted)", "check_status": "performed", "records": [], "resolved_targets": [], "unresolved_targets": [], "ip_literal_targets": [], "is_null_mx": True, "explanation": "Null MX"})),
        patch("app.services.scan_service.analyze_nameservers", new=AsyncMock(return_value={"status": "Healthy", "check_status": "performed", "nameservers": ["a.iana-servers.net", "b.iana-servers.net"], "resolved_ns": [], "unresolved_ns": [], "soa_primary_ns": "a.iana-servers.net", "soa_consistent": True, "explanation": "Healthy"})),
        patch("app.services.scan_service.analyze_cnames", new=AsyncMock(return_value=[])),
    ):
        scan1 = client.post("/api/scans", headers=headers, json={"domain": "example.com"})
        assert scan1.status_code == 201
        scan1_id = scan1.json()["id"]
        assert scan1.json()["security_score"] == 93.0  # Missing CAA deducts 7 pts

        scan2 = client.post("/api/scans", headers=headers, json={"domain": "google.com"})
        assert scan2.status_code == 201

    # 4. Dashboard stats, history, findings, compare, reports (JSON, PDF, CSV)
    stats = client.get("/api/dashboard/stats", headers=headers)
    assert stats.status_code == 200
    assert stats.json()["total_scans"] == 2
    assert stats.json()["total_domains_scanned"] == 2

    cmp_res = client.post("/api/compare", headers=headers, json={"domains": ["example.com", "google.com"]})
    assert cmp_res.status_code == 200
    assert len(cmp_res.json()) == 2

    pdf_res = client.get(f"/api/reports/{scan1_id}/pdf", headers=headers)
    assert pdf_res.status_code == 200
    assert pdf_res.headers["content-type"] == "application/pdf"
    assert pdf_res.content[:4] == b"%PDF"

    csv_res = client.get(f"/api/reports/{scan1_id}/csv", headers=headers)
    assert csv_res.status_code == 200
    assert "DNS Record" in csv_res.text

    # 5. Delete scan and logout
    del_res = client.delete(f"/api/scans/{scan1_id}", headers=headers)
    assert del_res.status_code == 200

    logout_res = client.post("/api/auth/logout", headers=headers)
    assert logout_res.status_code == 200

    # Revoked token should be rejected
    me_after = client.get("/api/auth/me", headers=headers)
    assert me_after.status_code == 401
