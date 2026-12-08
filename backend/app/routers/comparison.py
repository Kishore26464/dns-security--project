import json
from typing import List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import desc
from sqlalchemy.orm import Session, joinedload
from app.database import get_db
from app.dependencies import get_current_user
from app.models import Scan, User
from app.schemas import CompareRequest, DomainComparisonItem

router = APIRouter(prefix="/api/compare", tags=["Domain Comparison"])


@router.post("", response_model=List[DomainComparisonItem])
def compare_domains(
    payload: CompareRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    normalized = [d.strip().lower().rstrip(".") for d in payload.domains if d.strip()]
    unique_domains = list(dict.fromkeys(normalized))
    if len(unique_domains) < 2:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Select at least two distinct previously scanned domains to compare.",
        )

    items: List[DomainComparisonItem] = []
    missing: List[str] = []

    for dom in unique_domains:
        scan = (
            db.query(Scan)
            .options(joinedload(Scan.findings))
            .filter(Scan.user_id == current_user.id, Scan.domain == dom, Scan.scan_status == "completed")
            .order_by(desc(Scan.started_at))
            .first()
        )
        if not scan:
            missing.append(dom)
            continue

        summary = json.loads(scan.summary_json) if scan.summary_json else {}
        sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
        for f in scan.findings:
            sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
        actionable = sum(v for k, v in sev_counts.items() if k != "Informational")

        items.append(
            DomainComparisonItem(
                scan_id=scan.id,
                domain=scan.domain,
                scan_date=scan.started_at,
                security_score=scan.security_score,
                risk_level=scan.risk_level,
                scan_coverage=scan.scan_coverage,
                dnssec_status=summary.get("dnssec", {}).get("status", "Unavailable"),
                spf_status=summary.get("spf", {}).get("status", "Unavailable"),
                dmarc_status=summary.get("dmarc", {}).get("status", "Unavailable"),
                caa_status=summary.get("caa", {}).get("status", "Unavailable"),
                mx_status=summary.get("mx", {}).get("status", "Unavailable"),
                ns_status=summary.get("ns", {}).get("status", "Unavailable"),
                total_findings=actionable,
                severity_counts=sev_counts,
            )
        )

    if missing:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Only previously scanned domains can be compared. Not scanned yet: {', '.join(missing)}",
        )

    return items
