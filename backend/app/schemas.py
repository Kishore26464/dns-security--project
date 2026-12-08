from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, EmailStr, Field, field_validator


# --- Auth Schemas ---
class UserRegister(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=128)
    confirm_password: str = Field(..., min_length=8, max_length=128)

    @field_validator("name")
    @classmethod
    def clean_name(cls, v: str) -> str:
        cleaned = v.strip()
        if len(cleaned) < 2:
            raise ValueError("Name must be at least 2 characters.")
        return cleaned

    @field_validator("confirm_password")
    @classmethod
    def passwords_match(cls, v: str, info) -> str:
        if "password" in info.data and v != info.data["password"]:
            raise ValueError("Passwords do not match.")
        return v


class UserLogin(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=1, max_length=128)


class UserResponse(BaseModel):
    id: int
    name: str
    email: EmailStr
    created_at: datetime
    default_dkim_selector: Optional[str] = ""
    default_timeout_seconds: float = 4.0
    include_info_in_reports: bool = True
    report_format_preference: str = "pdf"
    theme_preference: str = "dark-soc"

    model_config = {"from_attributes": True}


class UserProfileUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=2, max_length=120)
    default_dkim_selector: Optional[str] = Field(None, max_length=63)
    default_timeout_seconds: Optional[float] = Field(None, ge=1.0, le=15.0)
    include_info_in_reports: Optional[bool] = None
    report_format_preference: Optional[str] = Field(None, pattern="^(pdf|csv|print)$")
    theme_preference: Optional[str] = Field(None, pattern="^(dark-soc|high-contrast)$")


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserResponse


# --- Scan Schemas ---
class ScanCreateRequest(BaseModel):
    domain: str = Field(..., min_length=3, max_length=253)
    dkim_selector: Optional[str] = Field(None, max_length=63)
    authorized: bool = Field(
        True,
        description="Confirmation that the domain is public or authorized for security assessment.",
    )


class DNSRecordResponse(BaseModel):
    id: int
    scan_id: int
    record_type: str
    record_name: str
    record_value: str
    ttl: Optional[int] = None
    query_status: str
    extra: Optional[Dict[str, Any]] = None

    model_config = {"from_attributes": True}


class FindingResponse(BaseModel):
    id: int
    scan_id: int
    domain: Optional[str] = None
    title: str
    category: str
    severity: str
    description: str
    evidence: str
    risk_explanation: str
    recommendation: str
    finding_status: str
    created_at: datetime

    model_config = {"from_attributes": True}


class ScanCheckResponse(BaseModel):
    id: int
    scan_id: int
    check_name: str
    check_status: str
    check_result: str
    explanation: str
    points_earned: Optional[float] = None
    max_points: Optional[float] = None

    model_config = {"from_attributes": True}


class ScanSummaryItem(BaseModel):
    id: int
    domain: str
    dkim_selector: Optional[str] = None
    scan_status: str
    security_score: Optional[float] = None
    risk_level: Optional[str] = None
    scan_coverage: float
    confidence_level: str
    is_preliminary: bool
    started_at: datetime
    completed_at: Optional[datetime] = None
    scan_duration: Optional[float] = None
    findings_count: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0

    model_config = {"from_attributes": True}


class ScanDetailResponse(ScanSummaryItem):
    score_breakdown: Optional[Dict[str, Any]] = None
    summary: Optional[Dict[str, Any]] = None
    dns_records: List[DNSRecordResponse] = []
    findings: List[FindingResponse] = []
    scan_checks: List[ScanCheckResponse] = []


class ScanListResponse(BaseModel):
    items: List[ScanSummaryItem]
    total: int
    page: int
    page_size: int


# --- Dashboard Schemas ---
class DashboardStatsResponse(BaseModel):
    total_domains_scanned: int
    total_scans: int
    secure_findings: int
    warning_findings: int
    critical_findings: int
    average_security_score: float
    severity_distribution: List[Dict[str, Any]]
    record_status_distribution: List[Dict[str, Any]]
    scan_activity: List[Dict[str, Any]]
    score_trend: List[Dict[str, Any]]
    domain_summary: List[Dict[str, Any]]


# --- Comparison Schemas ---
class CompareRequest(BaseModel):
    domains: List[str] = Field(..., min_length=2, max_length=5)


class DomainComparisonItem(BaseModel):
    scan_id: int
    domain: str
    scan_date: datetime
    security_score: Optional[float] = None
    risk_level: Optional[str] = None
    scan_coverage: float
    dnssec_status: str
    spf_status: str
    dmarc_status: str
    caa_status: str
    mx_status: str
    ns_status: str
    total_findings: int
    severity_counts: Dict[str, int]
