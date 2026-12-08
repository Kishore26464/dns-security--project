import asyncio
import json
import time
from datetime import datetime, timezone
from typing import Optional
from sqlalchemy.orm import Session
from app.models import DNSRecord, Finding, Scan, ScanCheck, User
from app.services.dns_scanner.caa_checker import analyze_caa
from app.services.dns_scanner.dkim_checker import analyze_dkim
from app.services.dns_scanner.dmarc_analyzer import analyze_dmarc
from app.services.dns_scanner.dnssec_checker import analyze_dnssec
from app.services.dns_scanner.misconfiguration_engine import (
    analyze_cnames,
    classify_txt_records,
    run_misconfiguration_engine,
)
from app.services.dns_scanner.mx_analyzer import analyze_mx
from app.services.dns_scanner.nameserver_analyzer import analyze_nameservers
from app.services.dns_scanner.record_collector import collect_dns_records
from app.services.dns_scanner.resolver import SafeDNSResolver
from app.services.dns_scanner.scoring_engine import calculate_security_score
from app.services.dns_scanner.spf_analyzer import analyze_spf


async def execute_domain_scan(
    db: Session,
    user: User,
    domain: str,
    dkim_selector: Optional[str] = None,
) -> Scan:
    """
    Execute the complete DNS security scan workflow for a validated public domain
    and persist records, checks, findings, and risk score to the database.
    """
    start_ts = time.perf_counter()
    started_at = datetime.now(timezone.utc)

    scan = Scan(
        user_id=user.id,
        domain=domain,
        dkim_selector=dkim_selector,
        scan_status="running",
        started_at=started_at,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    timeout = float(user.default_timeout_seconds or 4.0)
    resolver = SafeDNSResolver(timeout=timeout, lifetime=max(timeout * 2.0, 6.0))

    try:
        # Step 4-6: Collect core DNS + CAA records
        collected = await collect_dns_records(domain, resolver)
        raw_results = collected["raw_results"]
        records = collected["records"]

        txt_records = [r for r in records if r.record_type == "TXT"]
        txt_values = [r.record_value for r in txt_records if r.query_status == "NOERROR" and r.record_value]
        txt_status = raw_results["TXT"].status

        caa_records = [r for r in records if r.record_type == "CAA"]
        mx_records = [r for r in records if r.record_type == "MX"]
        ns_records = [r for r in records if r.record_type == "NS"]
        soa_records = [r for r in records if r.record_type == "SOA"]
        cname_records = [r for r in records if r.record_type == "CNAME"]

        # Step 7-11: Run DNSSEC, SPF, DMARC, DKIM, MX, NS, CNAME analyses concurrently
        dnssec_result, spf_result, dmarc_result, dkim_result, mx_result, ns_result, cname_analysis = await asyncio.gather(
            analyze_dnssec(domain, resolver),
            analyze_spf(domain, txt_values, txt_status, resolver),
            analyze_dmarc(domain, resolver),
            analyze_dkim(domain, dkim_selector, resolver),
            analyze_mx(mx_records, raw_results["MX"].status, resolver),
            analyze_nameservers(ns_records, raw_results["NS"].status, soa_records, resolver),
            analyze_cnames(cname_records, resolver),
        )

        caa_result = analyze_caa(caa_records, raw_results["CAA"].status)
        txt_classification = classify_txt_records(txt_records)

        # Step 12-13: Run misconfiguration detection engine
        misconfig = run_misconfiguration_engine(
            domain=domain,
            raw_results=raw_results,
            records=records,
            dnssec_result=dnssec_result,
            spf_result=spf_result,
            dmarc_result=dmarc_result,
            dkim_result=dkim_result,
            caa_result=caa_result,
            mx_result=mx_result,
            ns_result=ns_result,
            cname_analysis=cname_analysis,
            txt_classification=txt_classification,
        )

        # Check if core records were reachable at all
        core_statuses = [raw_results[t].status for t in ("A", "NS", "SOA", "TXT")]
        records_collected_ok = any(st in ("NOERROR", "NODATA") for st in core_statuses)

        # Step 14: Calculate weighted security score
        score_data = calculate_security_score(
            dnssec_result=dnssec_result,
            dmarc_result=dmarc_result,
            spf_result=spf_result,
            caa_result=caa_result,
            ns_result=ns_result,
            mx_result=mx_result,
            consistency_issues=misconfig["consistency_issues"],
            records_collected_ok=records_collected_ok,
        )

        # Persist DNS records
        for rec in records:
            db.add(
                DNSRecord(
                    scan_id=scan.id,
                    record_type=rec.record_type,
                    record_name=rec.record_name,
                    record_value=rec.record_value,
                    ttl=rec.ttl,
                    query_status=rec.query_status,
                    extra_json=json.dumps(rec.extra) if rec.extra else None,
                )
            )

        # Persist DKIM record if discovered
        if dkim_result.get("record") and dkim_result.get("qname"):
            db.add(
                DNSRecord(
                    scan_id=scan.id,
                    record_type="DKIM",
                    record_name=dkim_result["qname"],
                    record_value=dkim_result["record"],
                    ttl=None,
                    query_status="NOERROR",
                    extra_json=json.dumps(
                        {
                            "selector": dkim_result["selector"],
                            "key_type": dkim_result["key_type"],
                            "status": dkim_result["status"],
                        }
                    ),
                )
            )

        # Persist DMARC record if discovered
        if dmarc_result.get("record"):
            db.add(
                DNSRecord(
                    scan_id=scan.id,
                    record_type="DMARC",
                    record_name=f"_dmarc.{domain}",
                    record_value=dmarc_result["record"],
                    ttl=None,
                    query_status="NOERROR",
                    extra_json=json.dumps(
                        {
                            "policy": dmarc_result.get("policy"),
                            "subdomain_policy": dmarc_result.get("subdomain_policy"),
                            "pct": dmarc_result.get("pct"),
                            "rua": dmarc_result.get("rua"),
                        }
                    ),
                )
            )

        # Persist findings
        for f in misconfig["findings"]:
            db.add(
                Finding(
                    scan_id=scan.id,
                    title=f["title"],
                    category=f["category"],
                    severity=f["severity"],
                    description=f["description"],
                    evidence=f["evidence"],
                    risk_explanation=f["risk_explanation"],
                    recommendation=f["recommendation"],
                    finding_status=f["finding_status"],
                )
            )

        # Persist checks (including DKIM informational check)
        for chk in score_data["checks_summary"]:
            db.add(
                ScanCheck(
                    scan_id=scan.id,
                    check_name=chk["check_name"],
                    check_status=chk["check_status"],
                    check_result=chk["check_result"],
                    explanation=chk["explanation"],
                    points_earned=chk["points_earned"],
                    max_points=chk["max_points"],
                )
            )

        db.add(
            ScanCheck(
                scan_id=scan.id,
                check_name="DKIM",
                check_status=dkim_result["check_status"],
                check_result=dkim_result["status"],
                explanation=dkim_result["explanation"],
                points_earned=None,
                max_points=None,
            )
        )

        # Step 15-16: Finalize scan record
        duration = round(time.perf_counter() - start_ts, 3)
        scan.scan_status = "completed"
        scan.security_score = score_data["security_score"]
        scan.risk_level = score_data["risk_level"]
        scan.scan_coverage = score_data["scan_coverage"]
        scan.confidence_level = score_data["confidence_level"]
        scan.is_preliminary = score_data["is_preliminary"]
        scan.score_breakdown_json = json.dumps(score_data)
        scan.summary_json = json.dumps(
            {
                "dnssec": dnssec_result,
                "spf": spf_result,
                "dmarc": dmarc_result,
                "dkim": dkim_result,
                "caa": caa_result,
                "mx": mx_result,
                "ns": ns_result,
                "cname": cname_analysis,
                "txt_classification": txt_classification,
            }
        )
        scan.completed_at = datetime.now(timezone.utc)
        scan.scan_duration = duration

        db.commit()
        db.refresh(scan)
        return scan
    except Exception as exc:
        scan.scan_status = "failed"
        scan.completed_at = datetime.now(timezone.utc)
        scan.scan_duration = round(time.perf_counter() - start_ts, 3)
        scan.summary_json = json.dumps({"error": str(exc)})
        db.commit()
        raise
