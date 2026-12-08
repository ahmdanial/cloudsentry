"""Shared helpers for collectors: error capture and pagination."""

from __future__ import annotations

import logging
from typing import Any, Callable, Iterable

from botocore.exceptions import BotoCoreError, ClientError

from cloudsentry.snapshot import CollectionError, Snapshot

logger = logging.getLogger(__name__)


class CollectorContext:
    """Wraps AWS calls so failures are recorded on the snapshot instead of aborting the scan."""

    def __init__(self, snapshot: Snapshot):
        self.snapshot = snapshot

    def fail(self, service: str, region: str, api_call: str, code: str, message: str) -> CollectionError:
        error = CollectionError(service, region, api_call, code, message)
        self.snapshot.errors.append(error)
        logger.warning("Collection error: %s (%s)", error.describe(), message)
        return error

    def call(
        self,
        service: str,
        region: str,
        api_call: str,
        fn: Callable[[], Any],
        *,
        absent_codes: Iterable[str] = (),
        absent_value: Any = None,
    ) -> Any:
        """Run ``fn``; return its result, ``absent_value`` for expected 'not configured'
        error codes, or a recorded ``CollectionError`` for any other failure."""
        try:
            return fn()
        except ClientError as exc:
            error = exc.response.get("Error", {})
            code = error.get("Code", "Unknown")
            if code in set(absent_codes):
                return absent_value
            return self.fail(service, region, api_call, code, error.get("Message", str(exc)))
        except BotoCoreError as exc:
            return self.fail(service, region, api_call, type(exc).__name__, str(exc))

    def paginate(
        self, service: str, region: str, api_call: str, client: Any, operation: str, result_key: str, **kwargs: Any
    ) -> list[Any] | CollectionError:
        def _run() -> list[Any]:
            items: list[Any] = []
            for page in client.get_paginator(operation).paginate(**kwargs):
                items.extend(page.get(result_key, []))
            return items

        return self.call(service, region, api_call, _run)
