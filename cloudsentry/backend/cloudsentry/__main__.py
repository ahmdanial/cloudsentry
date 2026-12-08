"""Entry point: ``python -m cloudsentry`` starts the API on localhost only (SR-05).

``python -m cloudsentry --demo`` starts it against simulated AWS accounts instead
(see ``cloudsentry.demo``); no real AWS account is contacted.
"""

from __future__ import annotations

import argparse
import logging
import sys

import uvicorn

from cloudsentry.api.app import create_app

logger = logging.getLogger("cloudsentry")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m cloudsentry", description="Start the CloudSentry API.")
    parser.add_argument("--demo", action="store_true",
                        help="use simulated AWS accounts (no real AWS access; data is temporary)")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    # botocore DEBUG logs can include request signing details; keep them quiet.
    logging.getLogger("botocore").setLevel(logging.WARNING)

    if not args.demo:
        uvicorn.run(create_app(), host="127.0.0.1", port=8000)
        return

    from cloudsentry.demo import DEMO_ACCOUNTS, DemoNotAvailable, start_demo
    try:
        settings, provider = start_demo()
    except DemoNotAvailable as exc:
        sys.exit(str(exc))
    lines = ["", "CloudSentry DEMO MODE: AWS is simulated. No real AWS account is contacted.",
             f"Temporary data folder: {settings.data_dir}", "Demo profiles (choose one on the Connect page):"]
    lines += [f"  {profile:<22} {account.business}: {account.story}" for profile, account in DEMO_ACCOUNTS.items()]
    logger.info("\n".join(lines))
    uvicorn.run(create_app(settings, provider), host="127.0.0.1", port=8000)


if __name__ == "__main__":
    main()
