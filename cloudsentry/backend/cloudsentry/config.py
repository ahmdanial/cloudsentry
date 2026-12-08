"""Runtime settings, read from environment variables.

No AWS credentials are configured here: boto3 resolves them from the
user's local AWS profile (SR-02). Settings only cover where CloudSentry
stores its own data and which browser origins may call the API.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    database_url: str
    cors_origins: tuple[str, ...]
    # Host header allow-list. The API has no login and relies on being local, so it
    # must reject requests that reach it through DNS rebinding from a malicious site.
    allowed_hosts: tuple[str, ...] = ("127.0.0.1", "localhost")
    # Demo mode: AWS is emulated (see cloudsentry.demo); the UI and reports say so.
    demo: bool = False


def load_settings() -> Settings:
    data_dir = Path(os.environ.get("CLOUDSENTRY_DATA_DIR", Path.home() / ".cloudsentry"))
    database_url = os.environ.get(
        "CLOUDSENTRY_DATABASE_URL", f"sqlite:///{(data_dir / 'cloudsentry.db').as_posix()}"
    )
    origins = os.environ.get(
        "CLOUDSENTRY_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
    )
    return Settings(
        data_dir=data_dir,
        database_url=database_url,
        cors_origins=tuple(o.strip() for o in origins.split(",") if o.strip()),
    )
