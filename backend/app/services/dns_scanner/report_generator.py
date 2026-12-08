import json
from typing import Any, Dict, List
from app.models import Scan


def build_scan_report(scan: Scan) -> Dict[str, Any]:
    """Generates the full 20-section cybersecurity DNS assessment report from persisted Scan data."""
    breakdown = json.loads(scan.score_breakdown_json) if scan.score_breakdown_json else {}
    summary = json.loads(scan.summary_json) if scan.summary_json else {}

    records_list = [
        {
            "id": r.id,
            "record_type": r.record_type,
            "record_name": r.record_name,
            "record_value": r.record_value,
            "ttl": r.ttl,
            "query_status": r.query_status,
            "extra": json.loads(r.extra_json) if r.extra_json else {},
        }
        for r in scan.dns_records
    ]

    findings_list = [
        {
            "id": f.id,
            "title": f.title,
            "category": f.category,
            "severity": f.severity,
            "description": f.description,
            "evidence": f.evidence,
            "risk_explanation": f.risk_explanation,
            "recommendation": f.recommendation,
            "finding_status": f.finding_status,
            "created_at": f.created_at.isoformat() if f.created_at else None,
        }
        for f in scan.findings
    ]

    severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    for f in findings_list:
        sev = f["severity"]
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    actionable_findings = [f for f in findings_list if f["severity"] != "Informational"]
    recommendations: List[Dict[str, str]] = [
        {
            "title": f["title"],
            "severity": f["severity"],
            "category": f["category"],
            "recommendation": f["recommendation"],
        }
        for f in actionable_findings
    ]

    limitations = [
        "DKIM records require knowing the exact selector (<selector>._domainkey.<domain>); arbitrary selector brute-forcing is not performed.",
        "DNS queries reflect recursive public resolver state at the time of scan and may be subject to caching up to each record's TTL.",
        "Dangling CNAME findings indicate potential risk and require manual confirmation of target service ownership.",
    ]
    if scan.is_preliminary:
        limitations.append(
            f"Scan coverage was {scan.scan_coverage}% due to unavailable checks: {', '.join(breakdown.get('unavailable_checks', []))}. Score is marked preliminary."
        )

    exec_summary = (
        f"Automated DNS security assessment of '{scan.domain}' completed in {scan.scan_duration or 0:.2f}s. "
        f"The domain achieved a security score of {scan.security_score if scan.security_score is not None else 'N/A'}/100 "
        f"(Risk Classification: {scan.risk_level}, Coverage: {scan.scan_coverage}%, Confidence: {scan.confidence_level}). "
        f"Analysis identified {len(actionable_findings)} actionable misconfiguration finding(s): "
        f"{severity_counts['Critical']} Critical, {severity_counts['High']} High, "
        f"{severity_counts['Medium']} Medium, and {severity_counts['Low']} Low."
    )

    conclusion = (
        f"Overall DNS posture for {scan.domain} is rated {scan.risk_level}. "
        + (
            "Prioritize resolving Critical and High severity findings first—especially email authentication enforcement (DMARC/SPF) "
            "and DNSSEC chain validation—before re-scanning to confirm remediation."
            if (severity_counts["Critical"] + severity_counts["High"]) > 0
            else "Continue maintaining current DNS security controls, monitor DMARC reports, and periodically audit DNS records."
        )
    )

    return {
        "report_title": f"DNS Security Assessment Report — {scan.domain}",
        "domain": scan.domain,
        "scan_id": scan.id,
        "scan_date": scan.started_at.isoformat() if scan.started_at else None,
        "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
        "scan_duration": scan.scan_duration,
        "executive_summary": exec_summary,
        "security_score": scan.security_score,
        "risk_classification": scan.risk_level,
        "scan_coverage": {
            "coverage_percent": scan.scan_coverage,
            "confidence_level": scan.confidence_level,
            "is_preliminary": scan.is_preliminary,
            "unavailable_checks": breakdown.get("unavailable_checks", []),
            "explanation": breakdown.get("explanation", ""),
            "deductions": breakdown.get("deductions", []),
        },
        "dns_records": records_list,
        "dnssec_status": summary.get("dnssec", {}),
        "spf_analysis": summary.get("spf", {}),
        "dmarc_analysis": summary.get("dmarc", {}),
        "dkim_status": summary.get("dkim", {}),
        "caa_analysis": summary.get("caa", {}),
        "mx_and_ns_analysis": {
            "mx": summary.get("mx", {}),
            "ns": summary.get("ns", {}),
            "cname": summary.get("cname", []),
            "txt_classification": summary.get("txt_classification", []),
        },
        "misconfiguration_findings": findings_list,
        "severity_counts": severity_counts,
        "evidence": [{"finding": f["title"], "severity": f["severity"], "evidence": f["evidence"]} for f in findings_list],
        "recommendations": recommendations,
        "limitations": limitations,
        "conclusion": conclusion,
        "checks": [
            {
                "check_name": c.check_name,
                "check_status": c.check_status,
                "check_result": c.check_result,
                "explanation": c.explanation,
                "points_earned": c.points_earned,
                "max_points": c.max_points,
            }
            for c in scan.scan_checks
        ],
    }
