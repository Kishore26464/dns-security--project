from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import relationship
from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(120), nullable=False)
    email = Column(String(255), unique=True, index=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    # User preferences (Module 13)
    default_dkim_selector = Column(String(100), nullable=True, default="")
    default_timeout_seconds = Column(Float, nullable=False, default=4.0)
    include_info_in_reports = Column(Boolean, nullable=False, default=True)
    report_format_preference = Column(String(20), nullable=False, default="pdf")
    theme_preference = Column(String(20), nullable=False, default="dark-soc")

    scans = relationship("Scan", back_populates="user", cascade="all, delete-orphan")


class Scan(Base):
    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    domain = Column(String(255), index=True, nullable=False)
    dkim_selector = Column(String(100), nullable=True)
    scan_status = Column(String(40), nullable=False, default="pending")
    security_score = Column(Float, nullable=True)
    risk_level = Column(String(40), nullable=True)
    scan_coverage = Column(Float, nullable=False, default=0.0)
    confidence_level = Column(String(30), nullable=False, default="Low")
    is_preliminary = Column(Boolean, nullable=False, default=False)
    score_breakdown_json = Column(Text, nullable=True)
    summary_json = Column(Text, nullable=True)
    started_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    scan_duration = Column(Float, nullable=True)

    user = relationship("User", back_populates="scans")
    dns_records = relationship("DNSRecord", back_populates="scan", cascade="all, delete-orphan")
    findings = relationship("Finding", back_populates="scan", cascade="all, delete-orphan")
    scan_checks = relationship("ScanCheck", back_populates="scan", cascade="all, delete-orphan")


class DNSRecord(Base):
    __tablename__ = "dns_records"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    record_type = Column(String(20), index=True, nullable=False)
    record_name = Column(String(255), nullable=False)
    record_value = Column(Text, nullable=False)
    ttl = Column(Integer, nullable=True)
    query_status = Column(String(40), nullable=False, default="NOERROR")
    extra_json = Column(Text, nullable=True)

    scan = relationship("Scan", back_populates="dns_records")


class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    category = Column(String(80), index=True, nullable=False)
    severity = Column(String(30), index=True, nullable=False)
    description = Column(Text, nullable=False)
    evidence = Column(Text, nullable=False)
    risk_explanation = Column(Text, nullable=False)
    recommendation = Column(Text, nullable=False)
    finding_status = Column(String(50), nullable=False, default="Open")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    scan = relationship("Scan", back_populates="findings")


class ScanCheck(Base):
    __tablename__ = "scan_checks"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    check_name = Column(String(80), nullable=False)
    check_status = Column(String(40), nullable=False)
    check_result = Column(String(80), nullable=False)
    explanation = Column(Text, nullable=False)
    points_earned = Column(Float, nullable=True)
    max_points = Column(Float, nullable=True)

    scan = relationship("Scan", back_populates="scan_checks")
