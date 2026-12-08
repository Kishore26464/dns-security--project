import json
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import desc
from sqlalchemy.orm import Session, joinedload
from app.config import get_settings
from app.database import get_db
from app.dependencies import get_current_user
from app.models import Finding, Scan, User
from app.schemas import (
    DNSRecordResponse,
    FindingResponse,
    ScanCheckResponse,
    ScanCreateRequest,
    ScanDetailResponse,
    ScanListResponse,
    ScanSummaryItem,
)
from app.services.dns_scanner.report_generator import build_scan_report
from app.services.scan_service import execute_domain_scan
from app.utils.domain_validator import (
    DomainValidationError,
    validate_and_normalize_domain,
    validate_dkim_selector,
)
from app.utils.rate_limiter import SlidingWindowRateLimiter

router = APIRouter(prefix="/api/scans", tags=["DNS Scans"])
settings = get_settings()
scan_limiter = SlidingWindowRateLimiter(max_requests=settings.RATE_LIMIT_SCANS_PER_MINUTE, window_seconds=60, scope="scans")


def _to_scan_summary(scan: Scan) -> ScanSummaryItem:
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    for f in scan.findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    actionable = sum(v for k, v in counts.items() if k != "Informational")
    return ScanSummaryItem(
        id=scan.id,
        domain=scan.domain,
        dkim_selector=scan.dkim_selector,
        scan_status=scan.scan_status,
        security_score=scan.security_score,
        risk_level=scan.risk_level,
        scan_coverage=scan.scan_coverage,
        confidence_level=scan.confidence_level,
        is_preliminary=scan.is_preliminary,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        scan_duration=scan.scan_duration,
        findings_count=actionable,
        critical_count=counts["Critical"],
        high_count=counts["High"],
        medium_count=counts["Medium"],
        low_count=counts["Low"],
        info_count=counts["Informational"],
    )


def _to_scan_detail(scan: Scan) -> ScanDetailResponse:
    summary_item = _to_scan_summary(scan)
    records = [
        DNSRecordResponse(
            id=r.id,
            scan_id=r.scan_id,
            record_type=r.record_type,
            record_name=r.record_name,
            record_value=r.record_value,
            ttl=r.ttl,
            query_status=r.query_status,
            extra=json.loads(r.extra_json) if r.extra_json else None,
        )
        for r in scan.dns_records
    ]
    findings = [
        FindingResponse(
            id=f.id,
            scan_id=f.scan_id,
            domain=scan.domain,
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
        for f in scan.findings
    ]
    checks = [ScanCheckResponse.model_validate(c) for c in scan.scan_checks]
    return ScanDetailResponse(
        **summary_item.model_dump(),
        score_breakdown=json.loads(scan.score_breakdown_json) if scan.score_breakdown_json else None,
        summary=json.loads(scan.summary_json) if scan.summary_json else None,
        dns_records=records,
        findings=findings,
        scan_checks=checks,
    )


def _get_user_scan_or_404(db: Session, scan_id: int, user_id: int) -> Scan:
    scan = (
        db.query(Scan)
        .options(joinedload(Scan.dns_records), joinedload(Scan.findings), joinedload(Scan.scan_checks))
        .filter(Scan.id == scan_id, Scan.user_id == user_id)
        .first()
    )
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    return scan


@router.post("", response_model=ScanDetailResponse, status_code=status.HTTP_201_CREATED, dependencies=[Depends(scan_limiter.dependency())])
async def create_scan(
    payload: ScanCreateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if not payload.authorized:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You must confirm that the target is a public domain or authorized for assessment.",
        )
    try:
        domain = validate_and_normalize_domain(payload.domain)
        selector = validate_dkim_selector(payload.dkim_selector or current_user.default_dkim_selector or None)
    except DomainValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc))

    scan = await execute_domain_scan(db=db, user=current_user, domain=domain, dkim_selector=selector)
    scan = _get_user_scan_or_404(db, scan.id, current_user.id)
    return _to_scan_detail(scan)


@router.get("", response_model=ScanListResponse)
def list_scans(
    search: Optional[str] = Query(None, max_length=255),
    risk_level: Optional[str] = Query(None, max_length=40),
    page: int = Query(1, ge=1),
    page_size: int = Query(12, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = db.query(Scan).options(joinedload(Scan.findings)).filter(Scan.user_id == current_user.id)
    if search:
        query = query.filter(Scan.domain.ilike(f"%{search.strip()}%"))
    if risk_level:
        query = query.filter(Scan.risk_level == risk_level)

    total = query.count()
    scans = (
        query.order_by(desc(Scan.started_at))
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    return ScanListResponse(
        items=[_to_scan_summary(s) for s in scans],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/{scan_id}", response_model=ScanDetailResponse)
def get_scan(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scan = _get_user_scan_or_404(db, scan_id, current_user.id)
    return _to_scan_detail(scan)


@router.get("/{scan_id}/records", response_model=List[DNSRecordResponse])
def get_scan_records(
    scan_id: int,
    record_type: Optional[str] = Query(None, max_length=20),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scan = _get_user_scan_or_404(db, scan_id, current_user.id)
    recs = scan.dns_records
    if record_type:
        rt = record_type.strip().upper()
        recs = [r for r in recs if r.record_type.upper() == rt]
    return [
        DNSRecordResponse(
            id=r.id,
            scan_id=r.scan_id,
            record_type=r.record_type,
            record_name=r.record_name,
            record_value=r.record_value,
            ttl=r.ttl,
            query_status=r.query_status,
            extra=json.loads(r.extra_json) if r.extra_json else None,
        )
        for r in recs
    ]


@router.get("/{scan_id}/findings", response_model=List[FindingResponse])
def get_scan_findings(
    scan_id: int,
    severity: Optional[str] = Query(None, max_length=30),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scan = _get_user_scan_or_404(db, scan_id, current_user.id)
    items = scan.findings
    if severity:
        items = [f for f in items if f.severity.lower() == severity.strip().lower()]
    return [
        FindingResponse(
            id=f.id,
            scan_id=f.scan_id,
            domain=scan.domain,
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
        for f in items
    ]


@router.get("/{scan_id}/report")
def get_scan_report(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scan = _get_user_scan_or_404(db, scan_id, current_user.id)
    return build_scan_report(scan)


@router.delete("/{scan_id}", status_code=status.HTTP_200_OK)
def delete_scan(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scan = db.query(Scan).filter(Scan.id == scan_id, Scan.user_id == current_user.id).first()
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    db.delete(scan)
    db.commit()
    return {"message": f"Scan #{scan_id} ({scan.domain}) deleted.", "deleted_id": scan_id}
