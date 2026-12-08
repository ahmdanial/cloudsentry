"""Pydantic request/response schemas (input validation, SR-07)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class AccountCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")  # rejects unexpected fields such as access keys

    display_name: str = Field(min_length=1, max_length=64)
    profile_name: str = Field(min_length=1, max_length=128)
    default_regions: list[str] = Field(min_length=1, max_length=20)


class AccountOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    display_name: str
    aws_account_id: str
    profile_name: str
    default_regions: list[str]
    created_at: datetime


class ScanCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    account_id: int
    regions: list[str] | None = Field(default=None, min_length=1, max_length=20)


class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    account_id: int
    status: str
    progress: int
    progress_message: str | None
    regions: list[str]
    caller_arn: str | None
    engine_version: str
    catalogue_version: str
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    duration_ms: int | None
    posture_score: float | None
    count_pass: int
    count_fail: int
    count_error: int
    count_na: int
    failure_reason: str | None


class ResultOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    check_id: str
    title: str
    category: str
    status: str
    severity: str | None
    severity_reason: str | None
    accepted: bool
    region: str
    resource_type: str
    resource_id: str
    message: str
    evidence: dict[str, Any]


class ScanErrorOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    service: str
    region: str
    api_call: str
    error_code: str
    message: str
    cause: str
    guidance: str


class MappingOut(BaseModel):
    framework: str
    control_id: str
    control_title: str
    mapping_type: str


class CheckOut(BaseModel):
    id: str
    title: str
    category: str
    service: str
    scope: str
    resource_type: str
    severity: str
    description: str
    rationale: str
    remediation_text: str
    remediation_cli: str | None
    references: list[str]
    cis_extension: bool
    mappings: list[MappingOut]


class RiskAcceptanceCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    account_id: int
    check_id: str = Field(pattern=r"^CS-[A-Z0-9]+-\d{3}$")
    resource_id: str = Field(min_length=1, max_length=2048)
    justification: str = Field(min_length=10, max_length=2000)
    accepted_by: str = Field(min_length=1, max_length=128)
    expires_at: datetime | None = None


class RiskAcceptanceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    account_id: int
    check_id: str
    resource_id: str
    justification: str
    accepted_by: str
    accepted_at: datetime
    expires_at: datetime | None


class ReportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    scan_id: int
    format: str
    file_name: str
    sha256: str
    generated_at: datetime