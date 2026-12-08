from collections import defaultdict
from typing import Any, Dict, List
from fastapi import APIRouter, Depends, Query
from sqlalchemy import desc
from sqlalchemy.orm import Session, joinedload
from app.database import get_db
from app.dependencies import get_current_user
from app.models import DNSRecord, Finding, Scan, User
from app.schemas import DashboardStatsResponse, FindingResponse, ScanSummaryItem
from app.routers.scans import _to_scan_summary

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/stats", response_model=DashboardStatsResponse)
def get_dashboard_stats(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scans: List[Scan] = (
        db.query(Scan)
        .options(joinedload(Scan.findings), joinedload(Scan.dns_records))
        .filter(Scan.user_id == current_user.id)
        .order_by(Scan.started_at.asc())
        .all()
    )

    total_scans = len(scans)
    unique_domains = {s.domain for s in scans}
    scored = [s.security_score for s in scans if s.security_score is not None]
    avg_score = round(sum(scored) / len(scored), 1) if scored else 0.0

    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    secure_findings = 0
    warning_findings = 0
    critical_findings = 0

    for s in scans:
        for f in s.findings:
            sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
            if f.severity == "Informational" and f.finding_status == "Verified":
                secure_findings += 1
            elif f.severity in ("Medium", "Low"):
                warning_findings += 1
            elif f.severity in ("Critical", "High"):
                critical_findings += 1

    severity_distribution = [
        {"name": "Critical", "count": sev_counts["Critical"], "color": "#EF4444"},
        {"name": "High", "count": sev_counts["High"], "color": "#F97316"},
        {"name": "Medium", "count": sev_counts["Medium"], "color": "#F59E0B"},
        {"name": "Low", "count": sev_counts["Low"], "color": "#3B82F6"},
        {"name": "Informational", "count": sev_counts["Informational"], "color": "#10B981"},
    ]

    # Record status counts across all scanned records
    rec_type_stats: Dict[str, Dict[str, int]] = defaultdict(lambda: {"resolved": 0, "missing": 0, "error": 0})
    for s in scans:
        seen_types_for_scan = set()
        for r in s.dns_records:
            rt = r.record_type
            if rt in ("DMARC", "DKIM"):
                continue
            if r.query_status == "NOERROR" and r.record_value:
                if rt not in seen_types_for_scan:
                    rec_type_stats[rt]["resolved"] += 1
                    seen_types_for_scan.add(rt)
            elif r.query_status in ("NODATA", "NXDOMAIN"):
                if rt not in seen_types_for_scan:
                    rec_type_stats[rt]["missing"] += 1
                    seen_types_for_scan.add(rt)
            else:
                if rt not in seen_types_for_scan:
                    rec_type_stats[rt]["error"] += 1
                    seen_types_for_scan.add(rt)

    record_status_distribution = [
        {"record_type": rt, "resolved": vals["resolved"], "missing": vals["missing"], "error": vals["error"]}
        for rt, vals in sorted(rec_type_stats.items())
    ]

    # Scan activity by day
    activity_map: Dict[str, Dict[str, Any]] = {}
    for s in scans:
        day = s.started_at.strftime("%Y-%m-%d")
        if day not in activity_map:
            activity_map[day] = {"date": day, "scans": 0, "avg_score": 0.0, "_scores": []}
        activity_map[day]["scans"] += 1
        if s.security_score is not None:
            activity_map[day]["_scores"].append(s.security_score)

    scan_activity = []
    for day, info in sorted(activity_map.items()):
        sc = info["_scores"]
        scan_activity.append(
            {
                "date": day,
                "scans": info["scans"],
                "avg_score": round(sum(sc) / len(sc), 1) if sc else 0,
            }
        )

    score_trend = [
        {
            "label": f"{s.domain} (#{s.id})",
            "domain": s.domain,
            "score": s.security_score if s.security_score is not None else 0,
            "date": s.started_at.strftime("%m-%d %H:%M"),
        }
        for s in scans[-10:]
    ]

    # Latest scan per domain
    latest_by_domain: Dict[str, Scan] = {}
    for s in scans:
        latest_by_domain[s.domain] = s

    domain_summary = [
        {
            "scan_id": s.id,
            "domain": s.domain,
            "security_score": s.security_score,
            "risk_level": s.risk_level,
            "scan_coverage": s.scan_coverage,
            "last_scanned": s.started_at.isoformat(),
            "actionable_findings": sum(1 for f in s.findings if f.severity != "Informational"),
        }
        for s in sorted(latest_by_domain.values(), key=lambda x: x.started_at, reverse=True)[:10]
    ]

    return DashboardStatsResponse(
        total_domains_scanned=len(unique_domains),
        total_scans=total_scans,
        secure_findings=secure_findings,
        warning_findings=warning_findings,
        critical_findings=critical_findings,
        average_security_score=avg_score,
        severity_distribution=severity_distribution,
        record_status_distribution=record_status_distribution,
        scan_activity=scan_activity,
        score_trend=score_trend,
        domain_summary=domain_summary,
    )


@router.get("/recent-scans", response_model=List[ScanSummaryItem])
def get_recent_scans(
    limit: int = Query(8, ge=1, le=50),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scans = (
        db.query(Scan)
        .options(joinedload(Scan.findings))
        .filter(Scan.user_id == current_user.id)
        .order_by(desc(Scan.started_at))
        .limit(limit)
        .all()
    )
    return [_to_scan_summary(s) for s in scans]


@router.get("/findings-summary", response_model=List[FindingResponse])
def get_findings_summary(
    limit: int = Query(10, ge=1, le=50),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    rows = (
        db.query(Finding, Scan.domain)
        .join(Scan, Finding.scan_id == Scan.id)
        .filter(Scan.user_id == current_user.id)
        .order_by(desc(Finding.created_at))
        .limit(limit)
        .all()
    )
    return [
        FindingResponse(
            id=f.id,
            scan_id=f.scan_id,
            domain=domain,
            title=f.title,
            category=f.category,
            severity=f.severity,
            description=f.description,
            evidence=f.evidence,
            risk_explanation=f.risk_explanation,
            recommendation=f.recommendation,
            finding_status=f.finding_status,
            created_at=f.created_at,
        )
        for f, domain in rows
    ]
