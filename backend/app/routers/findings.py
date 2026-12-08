from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import desc
from sqlalchemy.orm import Session
from app.database import get_db
from app.dependencies import get_current_user
from app.models import Finding, Scan, User
from app.schemas import FindingResponse

router = APIRouter(prefix="/api/findings", tags=["Security Findings"])


@router.get("", response_model=List[FindingResponse])
def list_findings(
    severity: Optional[str] = Query(None, max_length=30),
    domain: Optional[str] = Query(None, max_length=255),
    category: Optional[str] = Query(None, max_length=80),
    scan_date: Optional[str] = Query(None, description="YYYY-MM-DD filter"),
    search: Optional[str] = Query(None, max_length=120),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = (
        db.query(Finding, Scan.domain)
        .join(Scan, Finding.scan_id == Scan.id)
        .filter(Scan.user_id == current_user.id)
    )
    if severity:
        query = query.filter(Finding.severity.ilike(severity.strip()))
    if domain:
        query = query.filter(Scan.domain.ilike(f"%{domain.strip()}%"))
    if category:
        query = query.filter(Finding.category.ilike(f"%{category.strip()}%"))
    if search:
        term = f"%{search.strip()}%"
        query = query.filter(Finding.title.ilike(term) | Finding.description.ilike(term) | Scan.domain.ilike(term))

    rows = query.order_by(desc(Finding.created_at)).limit(300).all()

    results = []
    for f, dom in rows:
        if scan_date:
            if f.created_at.strftime("%Y-%m-%d") != scan_date.strip():
                continue
        results.append(
            FindingResponse(
                id=f.id,
                scan_id=f.scan_id,
                domain=dom,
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
        )
    return results


@router.get("/{finding_id}", response_model=FindingResponse)
def get_finding(
    finding_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    row = (
        db.query(Finding, Scan.domain)
        .join(Scan, Finding.scan_id == Scan.id)
        .filter(Finding.id == finding_id, Scan.user_id == current_user.id)
        .first()
    )
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")
    f, dom = row
    return FindingResponse(
        id=f.id,
        scan_id=f.scan_id,
        domain=dom,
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
