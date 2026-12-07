"""SQLAlchemy models (schema documented in docs/03-architecture-and-database.md §5).

check_definition / control_mapping tables are added in Phase 4; until then
check metadata is served directly from the catalogue.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import JSON, CheckConstraint, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class AwsAccount(Base):
    __tablename__ = "aws_account"
    __table_args__ = (
        UniqueConstraint("aws_account_id", "profile_name"),
        CheckConstraint("length(aws_account_id) = 12", name="ck_account_id_len"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    display_name: Mapped[str] = mapped_column(String(64))
    aws_account_id: Mapped[str] = mapped_column(String(12))
    profile_name: Mapped[str] = mapped_column(String(128))  # the profile NAME only, never credentials
    default_regions: Mapped[list[str]] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)

    scans: Mapped[list["Scan"]] = relationship(back_populates="account", cascade="all, delete-orphan")


class Scan(Base):
    __tablename__ = "scan"
    __table_args__ = (
        CheckConstraint("status IN ('pending','running','completed','partial','failed')", name="ck_scan_status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    account_id: Mapped[int] = mapped_column(ForeignKey("aws_account.id", ondelete="CASCADE"))
    status: Mapped[str] = mapped_column(String(16), default="pending")
    progress: Mapped[int] = mapped_column(Integer, default=0)
    progress_message: Mapped[str | None] = mapped_column(String(128))
    regions: Mapped[list[str]] = mapped_column(JSON)
    caller_arn: Mapped[str | None] = mapped_column(String(2048))
    engine_version: Mapped[str] = mapped_column(String(32))
    catalogue_version: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]
    duration_ms: Mapped[int | None]
    posture_score: Mapped[float | None] = mapped_column(Float)
    count_pass: Mapped[int] = mapped_column(Integer, default=0)
    count_fail: Mapped[int] = mapped_column(Integer, default=0)
    count_error: Mapped[int] = mapped_column(Integer, default=0)
    count_na: Mapped[int] = mapped_column(Integer, default=0)
    failure_reason: Mapped[str | None] = mapped_column(Text)

    account: Mapped[AwsAccount] = relationship(back_populates="scans")
    results: Mapped[list["CheckResultRecord"]] = relationship(cascade="all, delete-orphan")
    errors: Mapped[list["ScanErrorRecord"]] = relationship(cascade="all, delete-orphan")


class CheckResultRecord(Base):
    __tablename__ = "check_result"
    __table_args__ = (
        CheckConstraint("status IN ('PASS','FAIL','ERROR','NOT_APPLICABLE')", name="ck_result_status"),
        CheckConstraint("severity IS NULL OR severity IN ('Critical','High','Medium','Low')", name="ck_result_sev"),
        Index("ix_result_scan_status", "scan_id", "status"),
        Index("ix_result_check", "check_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scan.id", ondelete="CASCADE"))
    check_id: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16))
    severity: Mapped[str | None] = mapped_column(String(16))
    severity_reason: Mapped[str | None] = mapped_column(Text)
    region: Mapped[str] = mapped_column(String(32))
    resource_type: Mapped[str] = mapped_column(String(64))
    resource_id: Mapped[str] = mapped_column(String(2048))
    message: Mapped[str] = mapped_column(Text)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class ScanErrorRecord(Base):
    __tablename__ = "scan_error"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scan.id", ondelete="CASCADE"))
    service: Mapped[str] = mapped_column(String(32))
    region: Mapped[str] = mapped_column(String(32))
    api_call: Mapped[str] = mapped_column(String(128))
    error_code: Mapped[str] = mapped_column(String(128))
    message: Mapped[str] = mapped_column(Text)


class RiskAcceptance(Base):
    """A finding the user has knowingly accepted (FR-18). Keyed by account, check and
    resource so it applies to future scans until revoked or expired. Accepted findings
    stay FAIL for compliance; they are only excluded from the adjusted posture score."""

    __tablename__ = "risk_acceptance"
    __table_args__ = (UniqueConstraint("account_id", "check_id", "resource_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    account_id: Mapped[int] = mapped_column(ForeignKey("aws_account.id", ondelete="CASCADE"))
    check_id: Mapped[str] = mapped_column(String(32))
    resource_id: Mapped[str] = mapped_column(String(2048))
    justification: Mapped[str] = mapped_column(Text)
    accepted_by: Mapped[str] = mapped_column(String(128))
    accepted_at: Mapped[datetime] = mapped_column(default=utcnow)
    expires_at: Mapped[datetime | None]

    def active(self, at: datetime | None = None) -> bool:
        if self.expires_at is None:
            return True
        expires = self.expires_at if self.expires_at.tzinfo else self.expires_at.replace(tzinfo=timezone.utc)
        return expires > (at or utcnow())


class Report(Base):
    __tablename__ = "report"
    __table_args__ = (CheckConstraint("format IN ('html')", name="ck_report_format"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scan.id", ondelete="CASCADE"))
    format: Mapped[str] = mapped_column(String(8), default="html")
    file_name: Mapped[str] = mapped_column(String(255))  # stored under <data_dir>/reports only
    sha256: Mapped[str] = mapped_column(String(64))
    generated_at: Mapped[datetime] = mapped_column(default=utcnow)
