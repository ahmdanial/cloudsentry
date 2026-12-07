"""Generates figure-4-2-scan-sequence.svg (Figure 4.2: scan sequence diagram).

Run: backend\\.venv\\Scripts\\python.exe docs\\figures\\make_figure_4_2.py
The sequence follows backend/cloudsentry/api/app.py (POST /api/scans),
scanner.py (ScanService.execute / run_scan / _store), collectors/__init__.py
and cloudsentry-sme/src/ConnectPage.jsx (polling every POLL_MS = 1500 ms).
"""
from __future__ import annotations

from pathlib import Path
from xml.sax.saxutils import escape

W = 1010
ROW = 34
GUTTER = 58  # left column for phase tags
FONT = "Segoe UI, Arial, Helvetica, sans-serif"
MONO = "Consolas, 'Courier New', monospace"

PARTS = [  # key, title, subtitle
    ("ui", "Dashboard", "React (browser)"),
    ("api", "REST API", "FastAPI"),
    ("db", "SQLite", "database"),
    ("orch", "Scan", "orchestrator"),
    ("eng", "Rule engine", "checks"),
    ("col", "Collectors", "boto3"),
    ("aws", "AWS account", "STS + services"),
]
X0, DX = 125, 135
X = {k: X0 + i * DX for i, (k, _, _) in enumerate(PARTS)}
HEAD_TOP, HEAD_H = 20, 58

out: list[str] = []
later: list[str] = []      # drawn after lifelines (arrows, text)
bands: list[str] = []      # drawn first
y = HEAD_TOP + HEAD_H + 22
act_open: dict[str, list[float]] = {}
acts: list[tuple[str, float, float]] = []


def t(x, yy, s, size=14, anchor="middle", weight="normal", color="#1E293B", italic=False, mono=False, halo=None):
    style = f"font-size:{size}px;fill:{color};font-weight:{weight}"
    if italic:
        style += ";font-style:italic"
    if mono:
        style += f";font-family:{MONO}"
    if halo:
        style += f";paint-order:stroke;stroke:{halo};stroke-width:5px;stroke-linejoin:round"
    return f'<text x="{x}" y="{yy}" text-anchor="{anchor}" style="{style}">{s}</text>'


def label_markup(s: str) -> str:
    """`code` spans are set in monospace."""
    parts = s.split("`")
    res = []
    for i, p in enumerate(parts):
        p = escape(p)
        res.append(f'<tspan style="font-family:{MONO}">{p}</tspan>' if i % 2 else p)
    return "".join(res)


def active_at(p: str, yy: float) -> bool:
    if p in act_open and act_open[p] and act_open[p][-1] <= yy:
        return True
    return any(k == p and a <= yy <= b for k, a, b in acts)


def activate(p):
    act_open.setdefault(p, []).append(y - 10)


def deactivate(p):
    acts.append((p, act_open[p].pop(), y + 8))


def msg(a, b, label, kind="sync", sub=None, align="center"):
    """kind: sync (filled head), async (open head), reply (dashed, open head)."""
    global y
    y += ROW if sub is None else ROW + 12
    x1, x2 = X[a], X[b]
    d = 1 if x2 > x1 else -1
    if active_at(a, y):
        x1 += 6 * d
    x2_end = x2 - 6 * d if active_at(b, y) else x2
    dash = ' stroke-dasharray="7 5"' if kind == "reply" else ""
    marker = "filled" if kind == "sync" else "open"
    later.append(f'<line x1="{x1}" y1="{y}" x2="{x2_end - d * 1}" y2="{y}" stroke="#1E293B" stroke-width="1.6"{dash} marker-end="url(#{marker})"/>')
    cx, anchor = ((x1 + x2) / 2, "middle") if align == "center" else (max(x1, x2) + 20, "start")
    ly = (y - 7 if sub is None else y - 24) if align == "center" else (y + 5 if sub is None else y - 3)
    later.append(t(cx, ly, label_markup(label), anchor=anchor, halo="#FFFFFF"))
    if sub:
        later.append(t(cx, y - 7 if align == "center" else y + 14, label_markup(sub), size=12.5, anchor=anchor, color="#475569", italic=True, halo="#FFFFFF"))


def self_msg(p, label, sub=None):
    global y
    y += ROW - 6
    x = X[p] + (6 if active_at(p, y) else 0)
    h = 22
    later.append(f'<path d="M{x},{y} h34 v{h} h-{34 - 8}" fill="none" stroke="#1E293B" stroke-width="1.6" marker-end="url(#filled)"/>')
    later.append(t(x + 42, y + 8, label_markup(label), anchor="start", halo="#FFFFFF"))
    if sub:
        later.append(t(x + 42, y + 26, label_markup(sub), size=12.5, anchor="start", color="#475569", italic=True, halo="#FFFFFF"))
    y += h


def note(p, text_lines, width=None, dx=0):
    global y
    y += 14
    lines = text_lines if isinstance(text_lines, list) else [text_lines]
    w = width or 230
    h = 10 + 19 * len(lines)
    x = X[p] - w / 2 + dx
    later.append(f'<path d="M{x},{y} h{w - 10} l10,10 v{h - 10} h-{w} z" fill="#FEF9C3" stroke="#CA8A04" stroke-width="1.1"/>')
    for i, line in enumerate(lines):
        later.append(t(x + 10, y + 19 + 19 * i, label_markup(line), size=13, anchor="start", color="#422006"))
    y += h


frames: list[list] = []


def frame_start(kind, cond, left, right, pad_l=22, pad_r=22):
    global y
    y += 16
    frames.append([kind, cond, X[left] - pad_l, X[right] + pad_r, y])
    y += 22


def frame_else(cond):
    global y
    y += 14
    fr = frames[-1]
    later.append(f'<line x1="{fr[2]}" y1="{y}" x2="{fr[3]}" y2="{y}" stroke="#64748B" stroke-width="1.2" stroke-dasharray="6 4"/>')
    later.append(t(fr[2] + 10, y + 17, escape(cond), size=13, anchor="start", color="#334155", italic=True))
    y += 18


def frame_end():
    global y
    y += 14
    kind, cond, x1, x2, top = frames.pop()
    tag_w = 12 + 8 * len(kind)
    later.append(f'<rect x="{x1}" y="{top}" width="{x2 - x1}" height="{y - top}" fill="none" stroke="#64748B" stroke-width="1.2"/>')
    later.append(f'<path d="M{x1},{top} h{tag_w} v12 l-8,8 h-{tag_w - 8} z" fill="#E2E8F0" stroke="#64748B" stroke-width="1.2"/>')
    later.append(t(x1 + 6, top + 15, kind, size=13, anchor="start", weight="700", color="#0F172A"))
    later.append(t(x1 + tag_w + 8, top + 15, escape(cond), size=13, anchor="start", color="#334155", italic=True))


phase_top = None


def phase(num, title):
    global y, phase_top
    phase_end()
    y += 12
    phase_top = (y, num, title)


def phase_end():
    global y, phase_top
    if phase_top is None:
        return
    top, num, title = phase_top
    y += 16
    h = y - top
    fill = "#FFFFFF"
    bands.append(f'<rect x="20" y="{top}" width="{W - 30}" height="{h}" fill="{fill}" stroke="#CBD5E1" stroke-width="1"/>')
    bands.append(f'<rect x="20" y="{top}" width="{GUTTER - 22}" height="{h}" fill="#1E3A8A"/>')
    cx, cy = 20 + (GUTTER - 22) / 2, top + h / 2
    bands.append(
        f'<text x="0" y="0" text-anchor="middle" transform="translate({cx + 5} {cy}) rotate(-90)" '
        f'style="font-size:14px;font-weight:700;fill:#FFFFFF;letter-spacing:0.4px">{num} · {escape(title)}</text>'
    )
    phase_top = None


# ── the sequence ─────────────────────────────────────────────────────────────
phase(1, "Start")
msg("ui", "api", "`POST /api/scans`", sub="{account_id}; regions = account's saved regions")
activate("api")
msg("api", "db", "INSERT scan", sub="status = pending")
msg("api", "ui", "`202 Accepted` {scan_id}", kind="reply")
msg("api", "orch", "execute(scan_id)", kind="async", sub="FastAPI background task")
deactivate("api")
activate("orch")
msg("orch", "db", "UPDATE scan", sub="status = running")

phase(2, "Verify")
msg("orch", "aws", "`sts:GetCallerIdentity`", sub="boto3 session from the local profile")
msg("aws", "orch", "account ID, caller ARN", kind="reply")
frame_start("alt", "[account ≠ registered account, or AWS connection error]", "db", "orch", pad_l=60, pad_r=150)
msg("orch", "db", "UPDATE scan", sub="status = failed, failure_reason")
note("orch", "scan stops here", width=130, dx=80)
frame_end()

phase(3, "Collect")
msg("orch", "col", "collect_all(regions)")
activate("col")
frame_start("loop", "[global: IAM, S3, CloudTrail · then per region: EC2/VPC, RDS, KMS]", "orch", "aws", pad_l=60, pad_r=55)
msg("col", "orch", "progress", kind="async")
msg("orch", "db", "UPDATE scan", sub="progress 0–90 %, message")
msg("col", "aws", "Describe* / Get* / List*", sub="read-only guard")
msg("aws", "col", "configuration data or error", kind="reply")
self_msg("col", "store in snapshot", sub="or record CollectionError")
frame_end()
msg("col", "orch", "snapshot + collection errors", kind="reply")
deactivate("col")

phase(4, "Evaluate")
msg("orch", "eng", "evaluate(snapshot, catalogue)")
activate("eng")
self_msg("eng", "run every catalogued check", sub="dataset missing → ERROR")
msg("eng", "orch", "results + evidence:", kind="reply", sub="PASS / FAIL / ERROR / N/A", align="right")
deactivate("eng")

phase(5, "Score and store")
self_msg("orch", "apply contextual severity rules")
self_msg("orch", "count statuses, posture score")
msg("orch", "db", "INSERT results, scan errors")
msg("orch", "db", "UPDATE scan", sub="completed | partial (any ERROR); progress 100")
deactivate("orch")

phase(6, "Present")
frame_start("loop", "[every 1.5 s while pending / running]", "ui", "db", pad_l=40, pad_r=40)
msg("ui", "api", "`GET /api/scans/{id}`")
msg("api", "ui", "status, progress %, message", kind="reply")
frame_end()
msg("ui", "api", "GET results, summary, compliance, errors")
activate("api")
msg("api", "db", "SELECT stored results")
self_msg("api", "framework coverage computed", sub="from stored results")
msg("api", "ui", "dashboard data (JSON)", kind="reply")
deactivate("api")
frame_start("opt", "[user requests a report]", "ui", "db", pad_l=40, pad_r=40)
msg("ui", "api", "`GET …/report` or `…/report.pdf`")
msg("api", "ui", "HTML (Jinja2) or PDF (ReportLab) report", kind="reply")
frame_end()
phase_end()

# ── assemble ─────────────────────────────────────────────────────────────────
bottom = y + 18
H = bottom + 50
svg = [
    f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" font-family="{FONT}">',
    "<title>Figure 4.2: Scan sequence diagram</title>",
    "<defs>",
    '<marker id="filled" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto">'
    '<path d="M0,0 L10,5 L0,10 z" fill="#1E293B"/></marker>',
    '<marker id="open" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="9" markerHeight="9" orient="auto">'
    '<path d="M0,0 L10,5 L0,10" fill="none" stroke="#1E293B" stroke-width="1.5"/></marker>',
    "</defs>",
    f'<rect width="{W}" height="{H}" fill="#FFFFFF"/>',
    *bands,
]
for k, title, sub in PARTS:
    x = X[k]
    svg.append(f'<line x1="{x}" y1="{HEAD_TOP + HEAD_H}" x2="{x}" y2="{bottom}" stroke="#94A3B8" stroke-width="1.3" stroke-dasharray="5 5"/>')
for p, a, b in acts:
    svg.append(f'<rect x="{X[p] - 6}" y="{a}" width="12" height="{b - a}" fill="#DBEAFE" stroke="#2563EB" stroke-width="1.2"/>')
for k, title, sub in PARTS:
    x = X[k]
    fill, stroke = ("#FFF7ED", "#EA580C") if k == "aws" else ("#ECFDF5", "#059669") if k == "ui" else \
        ("#F5F3FF", "#7C3AED") if k == "db" else ("#EFF6FF", "#2563EB")
    svg.append(f'<rect x="{x - 60}" y="{HEAD_TOP}" width="120" height="{HEAD_H}" rx="8" fill="{fill}" stroke="{stroke}" stroke-width="1.6"/>')
    svg.append(t(x, HEAD_TOP + 25, escape(title), size=15.5, weight="700", color="#0F172A"))
    svg.append(t(x, HEAD_TOP + 45, escape(sub), size=13, color="#475569"))
svg += later
# legend
ly = bottom + 30
svg += [
    f'<line x1="120" y1="{ly}" x2="170" y2="{ly}" stroke="#1E293B" stroke-width="1.6" marker-end="url(#filled)"/>',
    t(180, ly + 5, "call", anchor="start"),
    f'<line x1="250" y1="{ly}" x2="300" y2="{ly}" stroke="#1E293B" stroke-width="1.6" marker-end="url(#open)"/>',
    t(310, ly + 5, "asynchronous", anchor="start"),
    f'<line x1="440" y1="{ly}" x2="490" y2="{ly}" stroke="#1E293B" stroke-width="1.6" stroke-dasharray="7 5" marker-end="url(#open)"/>',
    t(500, ly + 5, "reply", anchor="start"),
    f'<rect x="575" y="{ly - 9}" width="12" height="18" fill="#DBEAFE" stroke="#2563EB" stroke-width="1.2"/>',
    t(597, ly + 5, "active (processing)", anchor="start"),
]
svg.append("</svg>")

target = Path(__file__).with_name("figure-4-2-scan-sequence.svg")
target.write_text("\n".join(svg), encoding="utf-8")
print(target, W, H)
