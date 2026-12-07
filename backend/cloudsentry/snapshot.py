"""Configuration snapshot: the collected AWS state that checks evaluate.

Collectors write datasets into the snapshot; checks only read from it and
never call AWS. A dataset (or a single resource attribute) that could not be
collected is stored as a ``CollectionError`` so the affected checks report
``ERROR`` instead of silently passing (FR-08).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

GLOBAL = "global"


@dataclass(frozen=True)
class CollectionError:
    service: str
    region: str
    api_call: str
    error_code: str
    message: str

    def describe(self) -> str:
        return f"{self.api_call} failed in {self.region}: {self.error_code}"


class DatasetUnavailable(Exception):
    def __init__(self, dataset: str, region: str, error: CollectionError):
        super().__init__(f"Dataset '{dataset}' unavailable in {region}: {error.describe()}")
        self.dataset = dataset
        self.region = region
        self.error = error


def is_error(value: Any) -> bool:
    return isinstance(value, CollectionError)


@dataclass
class Snapshot:
    account_id: str
    regions: list[str]
    # Reference time for age-based checks (credential age, last use); fixed per scan
    # so results are reproducible.
    collected_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    errors: list[CollectionError] = field(default_factory=list)
    _data: dict[tuple[str, str], Any] = field(default_factory=dict)

    def put(self, dataset: str, value: Any, region: str = GLOBAL) -> None:
        self._data[(dataset, region)] = value

    def get(self, dataset: str, region: str = GLOBAL) -> Any:
        key = (dataset, region)
        if key not in self._data:
            # A programming error (check reads a dataset no collector provides),
            # not an AWS failure; let it surface as an internal check error.
            raise KeyError(f"Dataset '{dataset}' was not collected for region '{region}'")
        value = self._data[key]
        if isinstance(value, CollectionError):
            raise DatasetUnavailable(dataset, region, value)
        return value
