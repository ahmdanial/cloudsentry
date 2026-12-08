"""Phase 7 evaluation: score scan results against a ground truth written before scanning.

Definitions (docs/01-requirements-analysis.md §8):
  TP  expected FAIL, reported FAIL
  FN  expected FAIL, reported PASS, or the resource was not reported at all
  FP  expected PASS, reported FAIL
  TN  expected PASS, reported PASS
  UNEVALUATED  the check returned ERROR, or a resource expected to PASS was not reported.
               Excluded from precision and recall and shown separately, so that blocked
               checks can neither improve nor hide in the headline figures.
"""

from __future__ import annotations

import html
import re
import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

import yaml

TP, FN, FP, TN, UNEVALUATED = "TP", "FN", "FP", "TN", "UNEVALUATED"
OUTCOMES = (TP, FN, FP, TN, UNEVALUATED)
BASE_TIER = "base"
_PLACEHOLDER = re.compile(r"\{(\w+)\}")


@dataclass(frozen=True)
class Expectation:
    check: str
    label: str  # the match as written in the file, so reports never show account or resource IDs
    match: str
    expected: str
    tier: str
    exact_suffix: bool = False


@dataclass(frozen=True)
class Scored:
    expectation: Expectation
    observed: str
    outcome: str


def read_aliases(path: Path | None) -> dict[str, str]:
    """Parse the name=value file written by scripts/sandbox/seed.sh."""
    if path is None or not path.exists():
        return {}
    pairs = (line.strip().split("=", 1) for line in path.read_text(encoding="utf-8").splitlines() if "=" in line)
    return {key: value for key, value in pairs}


def load_ground_truth(
    path: Path, account_id: str, aliases: dict[str, str], tiers: Iterable[str] = (BASE_TIER)
) -> tuple[list[Expectation], list[dict[str, str]], list[str]]:
    """Return (expectations for the seeded tiers, manual checks, labels skipped by a `when` condition)."""
    tiers = {tiers} if isinstance(tiers, str) else set(tiers)
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    values = {"account": account_id, **aliases}

    def resolve(template: str, check: str) -> str:
        missing = [n for n in _PLACEHOLDER.findall(template) if n not in values]
        if missing:
            raise ValueError(f"{check}: {missing} not found in the seeded resources file; was this tier seeded?")
        return _PLACEHOLDER.sub(lambda m: values[m.group(1)], template)

    expectations, skipped = [], []
    for entry in doc.get("expectations", []):
        if entry["tier"] not in tiers:
            continue
        label = f"{entry['check']} {entry['match']}"
        if any(aliases.get(key) != wanted for key, wanted in (entry.get("when") or {}).items()):
            skipped.append(label)
            continue
        if entry["expected"] not in ("PASS", "FAIL"):
            raise ValueError(f"{label}: expected must be PASS or FAIL")
        expectations.append(Expectation(
            check=entry["check"], label=entry["match"], match=resolve(entry["match"], entry["check"]),
            expected=entry["expected"], tier=entry["tier"], exact_suffix=bool(entry.get("exact_suffix")),
        ))
    return expectations, doc.get("manual", []), skipped


def _matches(expectation: Expectation, row: dict[str, Any]) -> bool:
    if expectation.exact_suffix:
        return str(row["resource_id"]).endswith(expectation.match)
    return expectation.match in f"{row['resource_id']} {row['message']}"


def observe(expectation: Expectation, results: list[dict[str, Any]]) -> str:
    rows = [r for r in results if r["check_id"] == expectation.check]
    matched = {r["status"] for r in rows if _matches(expectation, r)}
    for status in ("FAIL", "ERROR", "PASS"):
        if status in matched:
            return status
    # A dataset-level failure reports against "*" because no resource could be listed.
    if any(r["status"] == "ERROR" and r["resource_id"] == "*" for r in rows):
        return "ERROR"
    return "MISSING"


def classify(expected: str, observed: str) -> str:
    if observed == "ERROR":
        return UNEVALUATED
    if expected == "FAIL":
        return TP if observed == "FAIL" else FN
    if observed == "MISSING":
        return UNEVALUATED
    return FP if observed == "FAIL" else TN


def score(expectations: list[Expectation], results: list[dict[str, Any]]) -> list[Scored]:
    scored = []
    for e in expectations:
        observed = observe(e, results)
        scored.append(Scored(e, observed, classify(e.expected, observed)))
    return scored


def metrics(scored: Iterable[Scored]) -> dict[str, Any]:
    counts = Counter(s.outcome for s in scored)
    tp, fn, fp, tn = counts[TP], counts[FN], counts[FP], counts[TN]
    total = sum(counts.values())

    def ratio(a: int, b: int) -> float | None:
        return round(a / b, 4) if b else None

    return {
        **{o: counts[o] for o in OUTCOMES},
        "total": total,
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "accuracy": ratio(tp + tn, tp + tn + fp + fn),
        "false_positive_rate": ratio(fp, fp + tn),
        "false_negative_rate": ratio(fn, fn + tp),
        "evaluated_share": ratio(total - counts[UNEVALUATED], total),
    }


def per_check(scored: Iterable[Scored]) -> dict[str, dict[str, Any]]:
    groups: dict[str, list[Scored]] = defaultdict(list)
    for s in scored:
        groups[s.expectation.check].append(s)
    return {check: metrics(items) for check, items in sorted(groups.items())}


def uncovered_checks(scored: Iterable[Scored], catalogue_ids: Iterable[str]) -> dict[str, list[str]]:
    """Which checks the ground truth exercised for each expected outcome, and which it did not."""
    fail_seen = {s.expectation.check for s in scored if s.expectation.expected == "FAIL"}
    pass_seen = {s.expectation.check for s in scored if s.expectation.expected == "PASS"}
    ids = sorted(catalogue_ids)
    return {"no_fail_case": [c for c in ids if c not in fail_seen], "no_pass_case": [c for c in ids if c not in pass_seen]}


def reconcile_report(report_html: str, results: list[dict[str, Any]], counts: dict[str, int]) -> list[str]:
    """Report correctness: everything in the database must appear in the report, and counts must agree."""
    problems = []
    fails = [r for r in results if r["status"] == "FAIL"]
    shown = len(re.findall(r'class="finding[ "]', report_html))
    if shown != len(fails):
        problems.append(f"report shows {shown} findings, database has {len(fails)} failed results")
    for r in fails:
        if r["check_id"] not in report_html or html.escape(str(r["resource_id"])) not in report_html:
            problems.append(f"{r['check_id']} result #{r['id']} is missing from the report")
    for label, key in (("passed", "PASS"), ("failed", "FAIL")):
        if f"<b>{counts[key]}</b> {label}" not in report_html:
            problems.append(f"report summary does not state {counts[key]} {label}")
    return problems


def timing(scans: list[dict[str, Any]]) -> dict[str, Any]:
    """Wall-clock statistics over finished scans, grouped by the number of regions."""
    groups: dict[int, list[int]] = defaultdict(list)
    for s in scans:
        if s["status"] in ("completed", "partial") and s["duration_ms"] is not None:
            groups[len(s["regions"])].append(s["duration_ms"])
    return {
        regions: {"runs": len(v), "median_s": round(statistics.median(v) / 1000, 2),
                  "min_s": round(min(v) / 1000, 2), "max_s": round(max(v) / 1000, 2)}
        for regions, v in sorted(groups.items())
    }


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def render_markdown(
    environment: str, scan: dict[str, Any], tiers: Iterable[str], scored: list[Scored],
    manual: list[dict[str, str]], skipped: list[str], report_problems: list[str] | None,
    uncovered: dict[str, list[str]],
) -> str:
    overall = metrics(scored)
    lines = [f"# CloudSentry accuracy evaluation: scan {scan['id']}", ""]
    if environment != "aws":
        lines += ["> **TOOL VALIDATION ONLY. This scan ran against an emulator, not AWS. These figures test the "
                  "evaluation tooling and must not be cited as detection accuracy.**", ""]
    lines += [
        f"- Environment: {environment}", f"- Scan status: {scan['status']}",
        f"- Scan finished (UTC): {scan['finished_at']}", f"- Regions: {', '.join(scan['regions'])}",
        f"- Engine / catalogue: {scan['engine_version']} / {scan['catalogue_version']}",
        f"- Scan duration: {scan['duration_ms']} ms", f"- Seed tiers: {', '.join(sorted(tiers))}", "",
        "## Overall", "",
        "| TP | FN | FP | TN | Unevaluated | Precision | Recall | Accuracy | FP rate | FN rate | Evaluated |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
        f"| {overall[TP]} | {overall[FN]} | {overall[FP]} | {overall[TN]} | {overall[UNEVALUATED]} | "
        f"{_pct(overall['precision'])} | {_pct(overall['recall'])} | {_pct(overall['accuracy'])} | "
        f"{_pct(overall['false_positive_rate'])} | {_pct(overall['false_negative_rate'])} | "
        f"{_pct(overall['evaluated_share'])} |", "",
        "## Per check", "", "| Check | TP | FN | FP | TN | Unevaluated |", "|---|---|---|---|---|---|",
    ]
    lines += [f"| {c} | {m[TP]} | {m[FN]} | {m[FP]} | {m[TN]} | {m[UNEVALUATED]} |" for c, m in per_check(scored).items()]

    wrong = [s for s in scored if s.outcome != TP and s.outcome != TN]
    lines += ["", "## Results to investigate", ""]
    if wrong:
        lines += ["| Check | Resource | Expected | Observed | Outcome |", "|---|---|---|---|---|"]
        lines += [f"| {s.expectation.check} | `{s.expectation.label}` | {s.expectation.expected} | {s.observed} | "
                  f"{s.outcome} |" for s in wrong]
    else:
        lines.append("None.")

    lines += ["", "## Report correctness", ""]
    if report_problems is None:
        lines.append("Not checked: the report could not be generated for this scan.")
    elif report_problems:
        lines += [f"- {p}" for p in report_problems]
    else:
        lines.append("Every failed result in the database appears in the report, and the counts agree.")

    lines += ["", "## Coverage of this evaluation", "",
              f"- Checks with no expected-FAIL case in these tiers: {', '.join(uncovered['no_fail_case']) or 'none'}",
              f"- Checks with no expected-PASS case in these tiers: {', '.join(uncovered['no_pass_case']) or 'none'}"]
    if skipped:
        lines.append(f"- Skipped because their condition was not met: {'; '.join(skipped)}")
    if manual:
        lines += ["", "## Confirm by hand", "", "These depend on the account's existing state. Compare the CloudSentry "
                  "result with the AWS console and record the outcome.", "",
                  "| Check | Where to look | Confirmed (Y/N) |", "|---|---|---|"]
        lines += [f"| {m['check']} | {m['verify']} |  |" for m in manual]
    return "\n".join(lines) + "\n"
