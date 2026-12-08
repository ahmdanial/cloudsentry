"""Command line for the Phase 7 evaluation. Reads from the local CloudSentry API only.

  python -m cloudsentry.evaluation accuracy --scan-id 3 --environment aws --tiers base,public
  python -m cloudsentry.evaluation timing --account-id 1
  python -m cloudsentry.evaluation prowler --scan-id 3 --environment aws --prowler-csv output.csv
  python -m cloudsentry.evaluation mapping-sheet --out ../../docs/results/mapping-review.csv
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from cloudsentry import evaluation
from cloudsentry.catalogue import load_catalogue
from cloudsentry.evaluation import prowler

ROOT = Path(__file__).resolve().parents[3]
DEFAULT_TRUTH = ROOT / "scripts" / "sandbox" / "ground_truth.yaml"
DEFAULT_SEEDED = ROOT / "scripts" / "sandbox" / "seeded-resources.txt"
# Mappings that AWS Security Hub's v3.0.0 table does not list; see catalogue/frameworks.yaml.
PROWLER_ONLY_CIS = {"1.7", "1.13", "1.16"}


class Api:
    def __init__(self, base: str):
        host = urllib.parse.urlparse(base).hostname
        if host not in ("127.0.0.1", "localhost"):
            raise SystemExit("The evaluator only talks to a local CloudSentry API.")
        self.base = base.rstrip("/")

    def _open(self, path: str) -> bytes:
        try:
            with urllib.request.urlopen(f"{self.base}/api{path}", timeout=60) as response:  # nosec B310 (local host enforced)
                return response.read()
        except urllib.error.URLError as exc:
            raise SystemExit(f"Cannot read {path} from the CloudSentry API: {exc}") from exc

    def get(self, path: str) -> Any:
        return json.loads(self._open(path))

    def text(self, path: str) -> str:
        return self._open(path).decode("utf-8")


def _write(text: str, out: str | None) -> None:
    if out:
        path = Path(out)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        print(f"Wrote {path}")
    else:
        sys.stdout.write(text)


def accuracy(args: argparse.Namespace) -> None:
    api = Api(args.api)
    scan = api.get(f"/scans/{args.scan_id}")
    account = next(a for a in api.get("/accounts") if a["id"] == scan["account_id"])
    results = api.get(f"/scans/{args.scan_id}/results?limit=2000")
    tiers = {t.strip() for t in args.tiers.split(",")} | {evaluation.BASE_TIER}
    aliases = evaluation.read_aliases(Path(args.seeded))
    expectations, manual, skipped = evaluation.load_ground_truth(
        Path(args.ground_truth), account["aws_account_id"], aliases, tiers)
    scored = evaluation.score(expectations, results)
    problems = None
    if scan["status"] in ("completed", "partial"):
        counts = {"PASS": scan["count_pass"], "FAIL": scan["count_fail"]}
        problems = evaluation.reconcile_report(api.text(f"/scans/{args.scan_id}/report"), results, counts)
    uncovered = evaluation.uncovered_checks(scored, load_catalogue().checks)
    _write(evaluation.render_markdown(args.environment, scan, tiers, scored, manual, skipped, problems, uncovered), args.out)


def timing(args: argparse.Namespace) -> None:
    scans = Api(args.api).get(f"/scans?account_id={args.account_id}")
    lines = ["# CloudSentry scan timing", "", "| Regions | Runs | Median (s) | Min (s) | Max (s) |", "|---|---|---|---|---|"]
    lines += [f"| {regions} | {t['runs']} | {t['median_s']} | {t['min_s']} | {t['max_s']} |"
              for regions, t in evaluation.timing(scans).items()]
    _write("\n".join(lines) + "\n", args.out)


def compare_prowler(args: argparse.Namespace) -> None:
    results = Api(args.api).get(f"/scans/{args.scan_id}/results?limit=2000")
    rows = prowler.compare(results, prowler.load_prowler_csv(Path(args.prowler_csv)))
    _write(prowler.render_markdown(args.scan_id, rows, args.environment), args.out)


def mapping_sheet(args: argparse.Namespace) -> None:
    """A review sheet for measuring mapping accuracy: a reviewer checks each row against the source."""
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["check_id", "check_title", "framework", "control_id", "control_title", "mapping_type",
                         "number_checked_against", "reviewer_correct_Y_N", "reviewer_notes"])
        count = 0
        for meta in load_catalogue().checks.values():
            for m in meta.mappings:
                if m.framework != "CIS_AWS_3.0.0":
                    source = "not yet reviewed"
                elif m.control_id in PROWLER_ONLY_CIS:
                    source = "Prowler cis_3.0_aws.json"
                else:
                    source = "AWS Security Hub table; Prowler cis_3.0_aws.json"
                writer.writerow([meta.id, meta.title, m.framework, m.control_id, m.control_title, m.mapping_type,
                                 source, "", ""])
                count += 1
    print(f"Wrote {count} mappings to {out}")


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m cloudsentry.evaluation", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--api", default="http://127.0.0.1:8000")
    sub = parser.add_subparsers(dest="command", required=True)

    a = sub.add_parser("accuracy", help="score a scan against the ground truth")
    a.add_argument("--scan-id", type=int, required=True)
    a.add_argument("--environment", choices=("aws", "emulator"), required=True)
    a.add_argument("--tiers", default="base", help="comma-separated seed tiers: base,public,trail,compute")
    a.add_argument("--ground-truth", default=str(DEFAULT_TRUTH))
    a.add_argument("--seeded", default=str(DEFAULT_SEEDED))
    a.add_argument("--out")
    a.set_defaults(func=accuracy)

    t = sub.add_parser("timing", help="scan duration statistics for an account")
    t.add_argument("--account-id", type=int, required=True)
    t.add_argument("--out")
    t.set_defaults(func=timing)

    p = sub.add_parser("prowler", help="compare a scan with Prowler's CSV output")
    p.add_argument("--scan-id", type=int, required=True)
    p.add_argument("--environment", choices=("aws", "emulator"), required=True)
    p.add_argument("--prowler-csv", required=True)
    p.add_argument("--out")
    p.set_defaults(func=compare_prowler)

    m = sub.add_parser("mapping-sheet", help="write a CSV for reviewing framework mappings")
    m.add_argument("--out", required=True)
    m.set_defaults(func=mapping_sheet)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
