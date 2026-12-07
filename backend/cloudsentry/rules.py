"""Check registry and result types.

A check is a pure function ``(snapshot, region) -> iterable of Finding`` registered
under a catalogue ID with ``@check("CS-XXX-NNN")``. Metadata (title, severity,
mappings, remediation) lives in the catalogue, not in code, so every result is
traceable to one rule and one catalogue entry (FR-06).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Iterable

from cloudsentry.snapshot import CollectionError, Snapshot


class Status(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    ERROR = "ERROR"
    NOT_APPLICABLE = "NOT_APPLICABLE"


@dataclass
class Finding:
    status: Status
    resource_id: str
    message: str
    evidence: dict[str, Any] = field(default_factory=dict)
    resource_type: str | None = None  # defaults to the catalogue's resource_type

    @classmethod
    def passed(cls, resource_id: str, message: str, evidence: dict[str, Any] | None = None, **kw: Any) -> "Finding":
        return cls(Status.PASS, resource_id, message, evidence or {}, **kw)

    @classmethod
    def failed(cls, resource_id: str, message: str, evidence: dict[str, Any] | None = None, **kw: Any) -> "Finding":
        return cls(Status.FAIL, resource_id, message, evidence or {}, **kw)

    @classmethod
    def error(cls, resource_id: str, error: CollectionError, **kw: Any) -> "Finding":
        return cls(
            Status.ERROR,
            resource_id,
            f"Could not evaluate: {error.describe()}",
            {"api_call": error.api_call, "error_code": error.error_code, "region": error.region},
            **kw,
        )


CheckFunc = Callable[[Snapshot, str], Iterable[Finding]]

_REGISTRY: dict[str, CheckFunc] = {}


def check(check_id: str) -> Callable[[CheckFunc], CheckFunc]:
    def decorator(fn: CheckFunc) -> CheckFunc:
        if check_id in _REGISTRY:
            raise ValueError(f"Duplicate check registration: {check_id}")
        _REGISTRY[check_id] = fn
        return fn

    return decorator


def registered_checks() -> dict[str, CheckFunc]:
    # Import here so the registry is complete regardless of import order
    # (cloudsentry.checks imports this module, so a top-level import would be circular).
    import cloudsentry.checks  # noqa: F401

    return dict(_REGISTRY)
