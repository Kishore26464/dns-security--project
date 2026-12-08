import csv
import io
from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy.orm import Session, joinedload
from app.database import get_db
from app.dependencies import get_current_user
from app.models import Scan, User
from app.services.dns_scanner.report_generator import build_scan_report
from app.utils.pdf_exporter import generate_pdf_bytes

router = APIRouter(prefix="/api/reports", tags=["Reports"])


def _get_scan_for_report(db: Session, scan_id: int, user_id: int) -> Scan:
    scan = (
        db.query(Scan)
        .options(joinedload(Scan.dns_records), joinedload(Scan.findings), joinedload(Scan.scan_checks))
        .filter(Scan.id == scan_id, Scan.user_id == user_id)
        .first()
    )
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")
    return scan


@router.get("/{scan_id}")
def get_report(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scan = _get_scan_for_report(db, scan_id, current_user.id)
    return build_scan_report(scan)


@router.get("/{scan_id}/pdf")
def download_report_pdf(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scan = _get_scan_for_report(db, scan_id, current_user.id)
    report = build_scan_report(scan)
    pdf_bytes = generate_pdf_bytes(report)
    filename = f"dns-shield-report-{scan.domain}-scan-{scan.id}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/{scan_id}/csv")
def download_report_csv(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scan = _get_scan_for_report(db, scan_id, current_user.id)
    report = build_scan_report(scan)

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Section", "Type/Category", "Name/Title", "Value/Severity", "TTL/Status", "Details/Recommendation"])

    for rec in report["dns_records"]:
        writer.writerow([
            "DNS Record",
            rec["record_type"],
            rec["record_name"],
            rec["record_value"],
            f"TTL={rec['ttl']} | {rec['query_status']}",
            "",
        ])

    for f in report["misconfiguration_findings"]:
        writer.writerow([
            "Security Finding",
            f["category"],
            f["title"],
            f["severity"],
            f["finding_status"],
            f"Evidence: {f['evidence']} | Recommendation: {f['recommendation']}",
        ])

    filename = f"dns-shield-report-{scan.domain}-scan-{scan.id}.csv"
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
