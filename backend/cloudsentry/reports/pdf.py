"""PDF assessment report (ReportLab).

Built from the same context as the HTML report (``build_context``), so both show
identical figures. Sections: executive summary (with changes since the previous
scan), severity classification,
compliance score breakdown (with failed controls), findings summary, remediation
recommendations, checks that could not be evaluated, and scope/limitations.

Security:
- ReportLab paragraphs interpret a small XML markup language. Resource names,
  tags and messages come from the scanned account and are untrusted, so every
  value is XML-escaped before it is placed in a paragraph (SR-08).
- The 12-digit AWS account ID is redacted everywhere in the PDF, including inside
  resource ARNs, so a shared report does not disclose it. The scanning identity's
  ARN is omitted for the same reason.
"""

from __future__ import annotations

import io
from collections import OrderedDict
from typing import Any, Iterable
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
)

from cloudsentry.compliance import FAILED

REDACTED_ACCOUNT = "[account-id]"
FRAMEWORK_SHORT = {"CIS_AWS_3.0.0": "CIS", "NIST_CSF_2.0": "NIST CSF", "ISO27001_2022": "ISO 27001"}

SEVERITY_COLORS = {
    "Critical": colors.HexColor("#b42318"), "High": colors.HexColor("#c4320a"),
    "Medium": colors.HexColor("#b54708"), "Low": colors.HexColor("#475467"),
}
SEVERITY_DEFINITIONS = {
    "Critical": "Directly exploitable without credentials, or leads to full account compromise.",
    "High": "Exploitable with low effort or one extra condition; significant data or privilege impact.",
    "Medium": "Weakens defence in depth or widens the impact of another weakness.",
    "Low": "Hygiene or best-practice gap with limited direct impact.",
}
_INK = colors.HexColor("#1b2430")
_MUTED = colors.HexColor("#5b6675")
_LINE = colors.HexColor("#d9dee5")
_SOFT = colors.HexColor("#f4f6f9")
_PASS = colors.HexColor("#067647")

# The built-in PDF fonts use WinAnsi encoding; map the few symbols outside it.
_UNSUPPORTED = str.maketrans({"→": "->", "←": "<-", "≥": ">=", "≤": "<=", "✓": "", "✕": "", "⊘": "", "…": "..."})


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=base["BodyText"], fontName="Helvetica", fontSize=9.5, leading=13,
                          textColor=_INK, spaceAfter=4)
    return {
        "title": ParagraphStyle("title", parent=body, fontName="Helvetica-Bold", fontSize=20, leading=24,
                                spaceAfter=2),
        "subtitle": ParagraphStyle("subtitle", parent=body, textColor=_MUTED, fontSize=10.5, spaceAfter=10),
        "h1": ParagraphStyle("h1", parent=body, fontName="Helvetica-Bold", fontSize=14, leading=18,
                             spaceBefore=12, spaceAfter=6),
        "h2": ParagraphStyle("h2", parent=body, fontName="Helvetica-Bold", fontSize=11, leading=14,
                             spaceBefore=8, spaceAfter=4),
        "body": body,
        "small": ParagraphStyle("small", parent=body, fontSize=8, leading=10.5, spaceAfter=0),
        "cell": ParagraphStyle("cell", parent=body, fontSize=8, leading=10.5, spaceAfter=0, wordWrap="CJK"),
        "cellb": ParagraphStyle("cellb", parent=body, fontName="Helvetica-Bold", fontSize=8, leading=10.5,
                                spaceAfter=0),
        "code": ParagraphStyle("code", parent=body, fontName="Courier", fontSize=7.5, leading=9.5,
                               backColor=_SOFT, borderPadding=4, wordWrap="CJK", spaceBefore=2, spaceAfter=6),
        "notice": ParagraphStyle("notice", parent=body, fontSize=8.5, leading=11.5, backColor=colors.HexColor("#fffaeb"),
                                 borderColor=colors.HexColor("#b54708"), borderWidth=0.5, borderPadding=6,
                                 spaceBefore=4, spaceAfter=10),
        "kpi": ParagraphStyle("kpi", parent=body, fontName="Helvetica-Bold", fontSize=16, leading=19,
                              alignment=TA_CENTER, spaceAfter=0),
        "kpilabel": ParagraphStyle("kpilabel", parent=body, fontSize=7.5, leading=9, textColor=_MUTED,
                                   alignment=TA_CENTER, spaceAfter=0),
    }


class _Text:
    """Escapes and redacts every untrusted string before it reaches ReportLab markup."""

    def __init__(self, account_id: str):
        self.account_id = account_id

    def __call__(self, value: Any) -> str:
        text = "" if value is None else str(value)
        if self.account_id:
            text = text.replace(self.account_id, REDACTED_ACCOUNT)
        return escape(text.translate(_UNSUPPORTED))


def _table(rows: list[list[Any]], widths: list[float], header: bool = True,
           extra: Iterable[tuple] = ()) -> Table:
    table = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    style = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("FONTNAME", (0, 0), (-1, -1), "Helvetica"), ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, _LINE),
        ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), _SOFT)]
    table.setStyle(TableStyle(style + list(extra)))
    return table


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value:g}%"


def _overall_statement(open_by_sev: dict[str, int]) -> str:
    if open_by_sev.get("Critical"):
        return ("<b>Overall risk: Critical.</b> At least one weakness can be exploited directly or could lead to "
                "full account compromise. Fix the Critical findings first, ideally today.")
    if open_by_sev.get("High"):
        return ("<b>Overall risk: High.</b> No Critical findings, but High findings expose data or privileges "
                "with little effort. Plan to fix them this week.")
    if open_by_sev.get("Medium") or open_by_sev.get("Low"):
        return ("<b>Overall risk: Moderate.</b> Only Medium and Low findings remain. They weaken defence in "
                "depth; schedule them into routine maintenance.")
    return "<b>No open findings.</b> Every evaluated check passed or its risk was formally accepted."


COMPARISON_LIMIT = 15  # findings listed per change type; the rest are counted


def _hex(color: colors.Color) -> str:
    return "#" + color.hexval()[2:]


def _signed(value: float | None, unit: str = "") -> str:
    if value is None:
        return "n/a"
    return "no change" if value == 0 else f"{value:+g}{unit}"


def _comparison_section(comparison: dict, t: _Text, s: dict, width: float) -> list[Any]:
    """'Changes since previous scan': score changes and the new and fixed findings."""
    story: list[Any] = [Paragraph("Changes since previous scan", s["h2"])]
    previous = comparison["previous"]
    if previous is None:
        story.append(Paragraph("This is the first finished scan of this account in CloudSentry, so there is no "
                               "earlier scan to compare with.", s["body"]))
        return story

    counts = comparison["counts"]
    finished = f" (finished {previous['finished_at']:%Y-%m-%d %H:%M} UTC)" if previous["finished_at"] else ""
    story.append(Paragraph(
        f"Compared with scan {previous['id']}{finished}: <b>{counts['new']}</b> new issue(s), "
        f"<b>{counts['fixed']}</b> fixed (now passing) and <b>{counts['still_failing']}</b> still failing. "
        "A finding counts as fixed only when its check now passes.", s["body"]))
    if counts["not_rechecked"] or counts["no_longer_reported"]:
        story.append(Paragraph(
            f"Not counted as fixed: <b>{counts['not_rechecked']}</b> previously failed finding(s) could not be "
            f"re-checked (ERROR), and <b>{counts['no_longer_reported']}</b> are no longer reported (the resource "
            "was removed, or its region was not scanned).", s["body"]))
    for caveat in comparison["caveats"]:
        story.append(Paragraph(t(caveat), s["notice"]))

    score_rows = [[Paragraph(h, s["cellb"]) for h in ("Measure", "Previous scan", "This scan", "Change")]]
    current = comparison["scan"]
    score_rows.append(["Posture score", "n/a" if previous["posture_score"] is None else f"{previous['posture_score']:g}",
                       "n/a" if current["posture_score"] is None else f"{current['posture_score']:g}",
                       _signed(comparison["posture_change"])])
    for fw in comparison["frameworks"]:
        score_rows.append([Paragraph(t(fw["label"]), s["cell"]), _pct(fw["previous"]), _pct(fw["current"]),
                           _signed(fw["change"], "%")])
    story.append(_table(score_rows, [width * 0.46, width * 0.18, width * 0.18, width * 0.18]))
    story.append(Spacer(1, 6))

    changes = [("New", item) for item in comparison["new"][:COMPARISON_LIMIT]]
    changes += [("Fixed", item) for item in comparison["fixed"][:COMPARISON_LIMIT]]
    if changes:
        rows = [[Paragraph(h, s["cellb"]) for h in ("Change", "Severity", "Check", "Resource")]]
        for kind, item in changes:
            kind_color = _hex(SEVERITY_COLORS["Critical"] if kind == "New" else _PASS)
            sev_color = _hex(SEVERITY_COLORS.get(item["severity"], _INK))
            rows.append([Paragraph(f'<font color="{kind_color}"><b>{kind}</b></font>', s["cell"]),
                         Paragraph(f'<font color="{sev_color}">{t(item["severity"])}</font>', s["cell"]),
                         Paragraph(f"{t(item['check_id'])} {t(item['title'])}", s["cell"]),
                         Paragraph(f"{t(item['resource_id'])} ({t(item['region'])})", s["cell"])])
        story.append(_table(rows, [width * 0.10, width * 0.12, width * 0.38, width * 0.40]))
        hidden = [f"{n - COMPARISON_LIMIT} more {label}" for label, n in
                  (("new", counts["new"]), ("fixed", counts["fixed"])) if n > COMPARISON_LIMIT]
        if hidden:
            story.append(Paragraph(f"Not listed: {', '.join(hidden)}. See the dashboard for the full list.",
                                   s["small"]))
    else:
        story.append(Paragraph("No findings were added or fixed since the previous scan.", s["body"]))
    return story


def _footer(canvas, doc) -> None:  # pragma: no cover - drawing callback
    canvas.saveState()
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(_MUTED)
    canvas.drawString(18 * mm, 10 * mm, "CloudSentry security assessment - confidential. "
                                       "Framework mappings are indicators, not certification.")
    canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def render_pdf(context: dict) -> bytes:
    """Render the assessment report to PDF bytes. ``context`` comes from ``reports.build_context``."""
    s = _styles()
    scan, account, summary = context["scan"], context["account"], context["summary"]
    catalogue, compliance = context["catalogue"], context["compliance"]
    t = _Text(account.aws_account_id)
    width = A4[0] - 36 * mm
    story: list[Any] = []

    # ── Cover / metadata ────────────────────────────────────────────────────
    story += [
        Paragraph("CloudSentry Security Assessment Report", s["title"]),
        Paragraph("AWS configuration misconfiguration and compliance-mapping assessment", s["subtitle"]),
    ]
    if context.get("demo_notice"):
        story.append(Paragraph(f"<b>{t(context['demo_notice'])}</b>", s["notice"]))
    meta = [
        ["Account", f"{t(account.display_name)} (account ID redacted)"],
        ["AWS profile used (read-only)", t(account.profile_name)],
        ["Scan ID / status", f"{scan.id} / {t(scan.status)}"],
        ["Scan started / finished (UTC)",
         f"{scan.started_at:%Y-%m-%d %H:%M:%S} / {scan.finished_at:%Y-%m-%d %H:%M:%S}"
         if scan.started_at and scan.finished_at else "-"],
        ["Duration", f"{scan.duration_ms / 1000:.1f} s" if scan.duration_ms is not None else "-"],
        ["Regions assessed", t(", ".join(scan.regions))],
        ["Engine / catalogue version", f"{t(scan.engine_version)} / {t(scan.catalogue_version)}"],
        ["Report generated (UTC)", f"{context['generated_at']:%Y-%m-%d %H:%M:%S}"],
    ]
    story.append(_table([[Paragraph(k, s["cellb"]), Paragraph(v, s["cell"])] for k, v in meta],
                        [55 * mm, width - 55 * mm], header=False))
    story.append(Paragraph(t(compliance["disclaimer"]), s["notice"]))

    # ── 1. Executive summary ────────────────────────────────────────────────
    counts, open_by_sev = summary["counts"], summary["open_findings_by_severity"]
    evaluated = counts["PASS"] + counts["FAIL"]
    story.append(Paragraph("1. Executive summary", s["h1"]))
    kpis = [("Posture score", "n/a" if summary["posture_score"] is None else f"{summary['posture_score']:g}/100")]
    kpis += [(f"Open {sev}", str(open_by_sev[sev])) for sev in context["severities"]]
    kpis += [("Not evaluated", str(counts["ERROR"]))]
    kpi_row = [[Paragraph(v, s["kpi"]) for _, v in kpis], [Paragraph(k, s["kpilabel"]) for k, _ in kpis]]
    kpi_style = [("BOX", (i, 0), (i, 1), 0.5, _LINE) for i in range(len(kpis))]
    kpi_style += [("TEXTCOLOR", (i + 1, 0), (i + 1, 0), SEVERITY_COLORS[sev])
                  for i, sev in enumerate(context["severities"])]
    story.append(_table(kpi_row, [width / len(kpis)] * len(kpis), header=False, extra=kpi_style))
    story.append(Spacer(1, 6))
    story.append(Paragraph(_overall_statement(open_by_sev), s["body"]))
    story.append(Paragraph(
        f"CloudSentry ran {len(catalogue.checks)} automated checks across IAM, S3, EC2/VPC, CloudTrail, RDS and "
        f"KMS and evaluated <b>{evaluated}</b> resource-level results: <b>{counts['PASS']}</b> passed and "
        f"<b>{counts['FAIL']}</b> failed. <b>{counts['ERROR']}</b> could not be evaluated and "
        f"<b>{counts['NOT_APPLICABLE']}</b> had no in-scope resources.", s["body"]))
    if summary["accepted_findings"]:
        story.append(Paragraph(
            f"{summary['accepted_findings']} failed finding(s) are marked as risk-accepted. Excluding them, the "
            f"adjusted posture score is <b>{summary['adjusted_posture_score']}</b>.", s["body"]))
    if counts["ERROR"]:
        story.append(Paragraph(
            f"<b>Incomplete assessment:</b> {counts['ERROR']} result(s) could not be evaluated (section 6). They are "
            "not counted as passed, and the scores leave them out, so they describe only the part of the account "
            "CloudSentry could read.", s["notice"]))
    fw_rows = [[Paragraph(h, s["cellb"]) for h in ("Framework", "Compliance score", "Controls passed",
                                                   "Controls failed", "Incomplete")]]
    for fw in compliance["frameworks"]:
        fw_rows.append([Paragraph(t(fw["label"]), s["cell"]), Paragraph(f"<b>{_pct(fw['score_percent'])}</b>", s["cell"]),
                        str(fw["summary"]["Passed"]), str(fw["summary"]["Failed"]), str(fw["summary"]["Incomplete"])])
    story.append(_table(fw_rows, [width * 0.40, width * 0.18, width * 0.14, width * 0.14, width * 0.14]))
    if context.get("comparison") is not None:
        story += _comparison_section(context["comparison"], t, s, width)

    # ── 2. Severity classification ──────────────────────────────────────────
    story.append(Paragraph("2. Severity classification", s["h1"]))
    story.append(Paragraph(
        "Each check has a fixed severity from the CloudSentry rubric, which weighs exposure, impact and "
        "exploitability. A few documented context rules adjust it (for example, a bucket that is actually public); "
        "any adjustment is stated on the finding.", s["body"]))
    sev_rows = [[Paragraph(h, s["cellb"]) for h in ("Severity", "Open findings", "Score weight", "Meaning")]]
    sev_style = []
    for i, sev in enumerate(context["severities"], start=1):
        sev_rows.append([Paragraph(f"<b>{sev}</b>", s["cell"]), str(open_by_sev[sev]), str(context["weights"][sev]),
                         Paragraph(SEVERITY_DEFINITIONS[sev], s["cell"])])
        sev_style.append(("TEXTCOLOR", (0, i), (0, i), SEVERITY_COLORS[sev]))
    story.append(_table(sev_rows, [width * 0.14, width * 0.15, width * 0.14, width * 0.57], extra=sev_style))
    story.append(Paragraph(
        "Posture score = 100 x (1 - sum of weights of failed results / sum of weights of evaluated results). "
        "It tracks improvement over time for this account; it is not a compliance percentage.", s["small"]))

    # ── 3. Compliance score breakdown ───────────────────────────────────────
    story.append(Paragraph("3. Compliance score breakdown", s["h1"]))
    story.append(Paragraph(
        "Compliance score = controls passed / (controls passed + controls failed) for the controls CloudSentry "
        "can assess. A control fails if any mapped check failed. Incomplete controls (a mapped check could not be "
        "evaluated) are not counted as passed. Controls marked Not assessed have no automated check and are "
        "excluded.", s["body"]))
    for fw in compliance["frameworks"]:
        summ = fw["summary"]
        story.append(Paragraph(f"{t(fw['label'])}: {_pct(fw['score_percent'])}", s["h2"]))
        story.append(Paragraph(" | ".join(f"{k}: <b>{v}</b>" for k, v in summ.items()), s["small"]))
        failed = [c for c in fw["controls"] if c["status"] == FAILED]
        if not failed:
            story.append(Paragraph("No failed controls.", s["body"]))
            continue
        rows = [[Paragraph(h, s["cellb"]) for h in ("Control", "Requirement", "Why it failed (CloudSentry checks)")]]
        for c in failed:
            reasons = "<br/>".join(
                f"{t(ch['check_id'])}: {t(catalogue.checks[ch['check_id']].title)}"
                for ch in c["checks"] if ch["status"] == "FAIL")
            rows.append([Paragraph(t(c["control_id"]), s["cell"]), Paragraph(t(c["title"]), s["cell"]),
                         Paragraph(reasons, s["cell"])])
        story.append(Spacer(1, 3))
        story.append(_table(rows, [width * 0.12, width * 0.45, width * 0.43]))

    # ── 4. Findings summary ─────────────────────────────────────────────────
    findings = context["findings"]
    story.append(PageBreak())
    story.append(Paragraph(f"4. Findings summary ({len(findings)})", s["h1"]))
    if not findings:
        story.append(Paragraph("No failed checks.", s["body"]))
    else:
        rows = [[Paragraph(h, s["cellb"]) for h in ("#", "Severity", "Check", "Finding", "Affected resource", "Region")]]
        style = []
        for i, f in enumerate(findings, start=1):
            title = t(f["meta"].title) + (" <i>(risk accepted)</i>" if f["accepted"] else "")
            rows.append([str(i), Paragraph(f"<b>{f['severity']}</b>", s["cell"]), Paragraph(t(f["meta"].id), s["cell"]),
                         Paragraph(title, s["cell"]), Paragraph(t(f["row"].resource_id), s["cell"]),
                         Paragraph(t(f["row"].region), s["cell"])])
            style.append(("TEXTCOLOR", (1, i), (1, i), SEVERITY_COLORS[f["severity"]]))
        story.append(_table(rows, [width * 0.05, width * 0.11, width * 0.13, width * 0.29, width * 0.30, width * 0.12],
                            extra=style))

    # ── 5. Remediation recommendations (grouped by check) ───────────────────
    story.append(Paragraph("5. Remediation recommendations", s["h1"]))
    if not findings:
        story.append(Paragraph("Nothing to remediate.", s["body"]))
    groups: OrderedDict[str, list[dict]] = OrderedDict()
    for f in findings:  # already sorted by severity, so groups are too
        groups.setdefault(f["meta"].id, []).append(f)
    for n, (check_id, items) in enumerate(groups.items(), start=1):
        meta = items[0]["meta"]
        worst = items[0]["severity"]
        block = [Paragraph(f"5.{n} <font color='{SEVERITY_COLORS[worst].hexval().replace('0x', '#')}'>[{worst}]</font> "
                           f"{t(meta.title)} ({t(check_id)})", s["h2"]),
                 Paragraph(f"<b>What was found:</b> {t(meta.description)}", s["body"]),
                 Paragraph(f"<b>Why it matters:</b> {t(meta.rationale)}", s["body"])]
        resources = "<br/>".join(
            f"- {t(f['row'].resource_id)} ({t(f['row'].region)}){' - risk accepted' if f['accepted'] else ''}"
            + (f"<br/>&nbsp;&nbsp;<i>Severity adjusted: {t(f['row'].severity_reason)}</i>" if f["row"].severity_reason else "")
            for f in items)
        block.append(Paragraph(f"<b>Affected resources ({len(items)}):</b><br/>{resources}", s["cell"]))
        block.append(Spacer(1, 4))
        block.append(Paragraph(f"<b>How to fix:</b> {t(meta.remediation_text)}", s["body"]))
        if meta.remediation_cli:
            block.append(Paragraph(t(meta.remediation_cli).replace("\n", "<br/>"), s["code"]))
        mappings = ", ".join(f"{FRAMEWORK_SHORT.get(m.framework, t(m.framework))} {t(m.control_id)}" for m in meta.mappings)
        if meta.cis_extension:
            mappings += " (CloudSentry extension: no direct CIS control)"
        block.append(Paragraph(f"<b>Framework controls:</b> {mappings}", s["small"]))
        story.append(KeepTogether(block[:4]))
        story += block[4:]

    # ── 6. Not evaluated ────────────────────────────────────────────────────
    story.append(Paragraph("6. Checks that could not be evaluated", s["h1"]))
    errors = context["errors"]
    if not errors and not context["error_results"]:
        story.append(Paragraph("None. Every AWS API call the assessment needed succeeded.", s["body"]))
    if errors:
        rows = [[Paragraph(h, s["cellb"]) for h in ("API call", "Region", "Cause", "What to do")]]
        for e in errors:
            rows.append([Paragraph(t(e["api_call"]), s["cell"]), Paragraph(t(e["region"]), s["cell"]),
                         Paragraph(t(e["cause"]), s["cell"]), Paragraph(t(e["guidance"]), s["cell"])])
        story.append(_table(rows, [width * 0.25, width * 0.13, width * 0.22, width * 0.40]))

    # ── 7. Scope and limitations ────────────────────────────────────────────
    story.append(Paragraph("7. Scope, method and limitations", s["h1"]))
    for line in (
        "CloudSentry used a read-only AWS profile and blocks every API operation that is not read-only. "
        "No configuration was changed, and remediation is never applied automatically.",
        "Only the automated checks in this report were assessed. Framework controls marked Not assessed, and "
        "organisational or procedural requirements, were not evaluated. The compliance scores therefore indicate "
        "technical alignment of the assessed controls; they are not a CIS, ISO/IEC 27001 or NIST certification, "
        "audit opinion or formal assessment.",
        "Severity is assessed per configuration; CloudSentry does not analyse end-to-end reachability.",
        "Results reflect the configuration at the time of the scan only. Test remediation in a non-production "
        "environment first.",
    ):
        story.append(Paragraph(f"- {line}", s["body"]))

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm,
                            bottomMargin=18 * mm, title=f"CloudSentry assessment - scan {scan.id}",
                            author="CloudSentry", subject="AWS security assessment")
    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buffer.getvalue()
