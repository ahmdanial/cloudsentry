"""Encryption key management checks (AWS KMS)."""

from __future__ import annotations

from typing import Iterable

from cloudsentry.collectors.kms import rotation_applicable
from cloudsentry.rules import Finding, check
from cloudsentry.snapshot import Snapshot, is_error


@check("CS-KMS-001")
def kms_key_rotation(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    for key in snapshot.get("kms.keys", region):
        meta = key["metadata"]
        if is_error(meta):
            yield Finding.error(key["Arn"], meta)
            continue
        if not rotation_applicable(meta):
            continue  # asymmetric, HMAC, imported, disabled or pending deletion: rotation cannot be enabled
        rotation = key["rotation_enabled"]
        if is_error(rotation):
            yield Finding.error(key["Arn"], rotation)
            continue
        evidence = {"key_id": key["KeyId"], "key_spec": meta["KeySpec"], "key_state": meta["KeyState"],
                    "KeyRotationEnabled": rotation}
        if rotation:
            yield Finding.passed(key["Arn"], f"KMS key {key['KeyId']} has automatic rotation enabled", evidence)
        else:
            yield Finding.failed(key["Arn"], f"KMS key {key['KeyId']} does not have automatic rotation enabled",
                                 evidence)
