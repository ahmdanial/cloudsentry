"""Check catalogue: metadata and framework mappings for every check.

``checks.yaml`` is the single source of truth for titles, severities,
remediation and compliance mappings. ``frameworks.yaml`` lists the framework
controls that mappings may reference, so a typo in a control ID fails at
start-up instead of producing an untraceable mapping.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import Any

import yaml

SEVERITIES = ("Critical", "High", "Medium", "Low")
CATEGORIES = ("IAM", "Storage", "Network", "Logging", "Encryption")
SCOPES = ("global", "regional")
FRAMEWORKS = ("CIS_AWS_3.0.0", "NIST_CSF_2.0", "ISO27001_2022")
MAPPING_TYPES = ("direct", "supporting")
_ID_PATTERN = re.compile(r"^CS-[A-Z0-9]+-\d{3}$")


class CatalogueError(ValueError):
    pass


@dataclass(frozen=True)
class Mapping:
    framework: str
    control_id: str
    control_title: str
    mapping_type: str


@dataclass(frozen=True)
class CheckMeta:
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
    references: tuple[str, ...]
    mappings: tuple[Mapping, ...]

    @property
    def cis_extension(self) -> bool:
        return not any(m.framework == "CIS_AWS_3.0.0" for m in self.mappings)


@dataclass(frozen=True)
class Catalogue:
    version: str
    checks: dict[str, CheckMeta]
    controls: dict[str, dict[str, str]]  # framework -> control_id -> title


def _require(entry: dict[str, Any], key: str, check_id: str) -> Any:
    value = entry.get(key)
    if value in (None, ""):
        raise CatalogueError(f"{check_id}: missing required field '{key}'")
    return value


def _one_of(value: str, allowed: tuple[str, ...], field_name: str, check_id: str) -> str:
    if value not in allowed:
        raise CatalogueError(f"{check_id}: {field_name} '{value}' must be one of {allowed}")
    return value


def parse_catalogue(checks_doc: dict[str, Any], frameworks_doc: dict[str, Any]) -> Catalogue:
    controls: dict[str, dict[str, str]] = {}
    for framework, entries in frameworks_doc.get("frameworks", {}).items():
        _one_of(framework, FRAMEWORKS, "framework", "frameworks.yaml")
        controls[framework] = {str(k): str(v) for k, v in entries.items()}

    checks: dict[str, CheckMeta] = {}
    for entry in checks_doc.get("checks", []):
        check_id = str(_require(entry, "id", "<unknown>"))
        if not _ID_PATTERN.match(check_id):
            raise CatalogueError(f"Invalid check id '{check_id}'")
        if check_id in checks:
            raise CatalogueError(f"Duplicate check id '{check_id}'")

        mappings = []
        for m in _require(entry, "mappings", check_id):
            framework = _one_of(m["framework"], FRAMEWORKS, "framework", check_id)
            control_id = str(m["control"])
            if control_id not in controls.get(framework, {}):
                raise CatalogueError(f"{check_id}: unknown control '{control_id}' for {framework}")
            mappings.append(
                Mapping(
                    framework=framework,
                    control_id=control_id,
                    control_title=controls[framework][control_id],
                    mapping_type=_one_of(m.get("type", "supporting"), MAPPING_TYPES, "mapping type", check_id),
                )
            )

        remediation = _require(entry, "remediation", check_id)
        checks[check_id] = CheckMeta(
            id=check_id,
            title=_require(entry, "title", check_id),
            category=_one_of(_require(entry, "category", check_id), CATEGORIES, "category", check_id),
            service=_require(entry, "service", check_id),
            scope=_one_of(_require(entry, "scope", check_id), SCOPES, "scope", check_id),
            resource_type=_require(entry, "resource_type", check_id),
            severity=_one_of(_require(entry, "severity", check_id), SEVERITIES, "severity", check_id),
            description=_require(entry, "description", check_id).strip(),
            rationale=_require(entry, "rationale", check_id).strip(),
            remediation_text=_require(remediation, "text", check_id).strip(),
            remediation_cli=(remediation.get("cli") or "").strip() or None,
            references=tuple(entry.get("references", [])),
            mappings=tuple(mappings),
        )

    return Catalogue(version=str(_require(checks_doc, "version", "checks.yaml")), checks=checks, controls=controls)


@lru_cache(maxsize=1)
def load_catalogue() -> Catalogue:
    package = resources.files(__name__)
    checks_doc = yaml.safe_load(package.joinpath("checks.yaml").read_text(encoding="utf-8"))
    frameworks_doc = yaml.safe_load(package.joinpath("frameworks.yaml").read_text(encoding="utf-8"))
    return parse_catalogue(checks_doc, frameworks_doc)
