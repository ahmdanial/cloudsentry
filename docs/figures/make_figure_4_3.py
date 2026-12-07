"""Generates figure-4-3-er-diagram.svg (Figure 4.3: database ER diagram).

Run: backend\\.venv\\Scripts\\python.exe docs\\figures\\make_figure_4_3.py
Tables, columns, types and keys follow backend/cloudsentry/db/models.py.
Check metadata is not stored in the database: check_result.check_id and
risk_acceptance.check_id refer to entries in catalogue/checks.yaml by value.
"""
from __future__ import annotations

from pathlib import Path
from xml.sax.saxutils import escape

W, H = 1030, 1110
FONT = "Segoe UI, Arial, Helvetica, sans-serif"
MONO = "Consolas, 'Courier New', monospace"
HEAD, ROWH, TW = 36, 23, 330

# name, type, keys ("PK", "FK", "UQ"), nullable
TABLES = {
    "aws_account": (40, 40, [
        ("id", "INTEGER", "PK", False),
        ("display_name", "VARCHAR(64)", "", False),
        ("aws_account_id", "VARCHAR(12)", "UQ", False),
        ("profile_name", "VARCHAR(128)", "UQ", False),
        ("default_regions", "JSON", "", False),
        ("created_at", "DATETIME", "", False),
    ]),
    "risk_acceptance": (660, 40, [
        ("id", "INTEGER", "PK", False),
        ("account_id", "INTEGER", "FK UQ", False),
        ("check_id", "VARCHAR(32)", "UQ", False),
        ("resource_id", "VARCHAR(2048)", "UQ", False),
        ("justification", "TEXT", "", False),
        ("accepted_by", "VARCHAR(128)", "", False),
        ("accepted_at", "DATETIME", "", False),
        ("expires_at", "DATETIME", "", True),
    ]),
    "scan": (40, 300, [
        ("id", "INTEGER", "PK", False),
        ("account_id", "INTEGER", "FK", False),
        ("status", "VARCHAR(16)", "", False),
        ("progress", "INTEGER", "", False),
        ("progress_message", "VARCHAR(128)", "", True),
        ("regions", "JSON", "", False),
        ("caller_arn", "VARCHAR(2048)", "", True),
        ("engine_version", "VARCHAR(32)", "", False),
        ("catalogue_version", "VARCHAR(32)", "", False),
        ("created_at", "DATETIME", "", False),
        ("started_at", "DATETIME", "", True),
        ("finished_at", "DATETIME", "", True),
        ("duration_ms", "INTEGER", "", True),
        ("posture_score", "FLOAT", "", True),
        ("count_pass", "INTEGER", "", False),
        ("count_fail", "INTEGER", "", False),
        ("count_error", "INTEGER", "", False),
        ("count_na", "INTEGER", "", False),
        ("failure_reason", "TEXT", "", True),
    ]),
    "check_result": (660, 330, [
        ("id", "INTEGER", "PK", False),
        ("scan_id", "INTEGER", "FK", False),
        ("check_id", "VARCHAR(32)", "", False),
        ("status", "VARCHAR(16)", "", False),
        ("severity", "VARCHAR(16)", "", True),
        ("severity_reason", "TEXT", "", True),
        ("region", "VARCHAR(32)", "", False),
        ("resource_type", "VARCHAR(64)", "", False),
        ("resource_id", "VARCHAR(2048)", "", False),
        ("message", "TEXT", "", False),
        ("evidence", "JSON", "", False),
        ("created_at", "DATETIME", "", False),
    ]),
    "scan_error": (660, 680, [
        ("id", "INTEGER", "PK", False),
        ("scan_id", "INTEGER", "FK", False),
        ("service", "VARCHAR(32)", "", False),
        ("region", "VARCHAR(32)", "", False),
        ("api_call", "VARCHAR(128)", "", False),
        ("error_code", "VARCHAR(128)", "", False),
        ("message", "TEXT", "", False),
    ]),
    "report": (40, 850, [
        ("id", "INTEGER", "PK", False),
        ("scan_id", "INTEGER", "FK", False),
        ("format", "VARCHAR(8)", "", False),
        ("file_name", "VARCHAR(255)", "", False),
        ("sha256", "VARCHAR(64)", "", False),
        ("generated_at", "DATETIME", "", False),
    ]),
}


def box(name):
    x, y, rows = TABLES[name]
    return x, y, TW, HEAD + ROWH * len(rows)


def row_y(name, col):
    x, y, rows = TABLES[name]
    i = [r[0] for r in rows].index(col)
    return y + HEAD + ROWH * i + ROWH / 2


def t(x, y, s, size=14, anchor="start", weight="normal", color="#1E293B", mono=False, italic=False):
    st = f"font-size:{size}px;fill:{color};font-weight:{weight}"
    if mono:
        st += f";font-family:{MONO}"
    if italic:
        st += ";font-style:italic"
    return f'<text x="{x}" y="{y}" text-anchor="{anchor}" style="{st}">{s}</text>'


svg: list[str] = []
lines: list[str] = []


def table(name):
    x, y, rows = TABLES[name]
    _, _, w, h = box(name)
    svg.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" fill="#FFFFFF" stroke="#1E3A8A" stroke-width="1.6"/>')
    svg.append(f'<path d="M{x},{y + HEAD} V{y + 6} a6,6 0 0 1 6,-6 H{x + w - 6} a6,6 0 0 1 6,6 V{y + HEAD} z" fill="#1E3A8A"/>')
    svg.append(t(x + w / 2, y + 24, escape(name), size=16, anchor="middle", weight="700", color="#FFFFFF", mono=True))
    for i, (col, typ, keys, nullable) in enumerate(rows):
        ry = y + HEAD + ROWH * i
        if i % 2:
            svg.append(f'<rect x="{x + 1}" y="{ry}" width="{w - 2}" height="{ROWH}" fill="#F1F5F9"/>')
        kx = x + 8
        for k in keys.split():
            fill, fg = {"PK": ("#FDE68A", "#713F12"), "FK": ("#BFDBFE", "#1E3A8A"), "UQ": ("#DDD6FE", "#4C1D95")}[k]
            svg.append(f'<rect x="{kx}" y="{ry + 4}" width="25" height="15" rx="3" fill="{fill}"/>')
            svg.append(t(kx + 12.5, ry + 16, k, size=10.5, anchor="middle", weight="700", color=fg))
            kx += 28
        weight = "700" if "PK" in keys else "normal"
        svg.append(t(x + 66, ry + 16.5, escape(col), size=14, weight=weight, mono=True))
        typ_s = escape(typ) + (' <tspan style="fill:#94A3B8">NULL</tspan>' if nullable else "")
        svg.append(t(x + w - 10, ry + 16.5, typ_s, size=12.5, anchor="end", color="#475569", mono=True))


def one(x, y, d):
    """'exactly one' bars near (x, y); d = unit vector pointing away from the entity."""
    dx, dy = d
    px, py = -dy, dx
    out = []
    for off in (10, 16):
        cx, cy = x + dx * off, y + dy * off
        out.append(f'<line x1="{cx + px * 8}" y1="{cy + py * 8}" x2="{cx - px * 8}" y2="{cy - py * 8}" stroke="#1E293B" stroke-width="1.6"/>')
    return out


def many_optional(x, y, d):
    """'zero or many' (circle + crow's foot) at entity edge (x, y); d points away from the entity."""
    dx, dy = d
    px, py = -dy, dx
    fx, fy = x + dx * 14, y + dy * 14
    out = [f'<line x1="{fx}" y1="{fy}" x2="{x + px * s * 9}" y2="{y + py * s * 9}" stroke="#1E293B" stroke-width="1.6"/>' for s in (-1, 0, 1)]
    cx, cy = x + dx * 21, y + dy * 21
    out.append(f'<circle cx="{cx}" cy="{cy}" r="5" fill="#FFFFFF" stroke="#1E293B" stroke-width="1.6"/>')
    return out


def rel(p1, p2, label, label_pos, d1, d2):
    """Straight relationship from parent edge p1 to child edge p2."""
    lines.append(f'<line x1="{p1[0]}" y1="{p1[1]}" x2="{p2[0]}" y2="{p2[1]}" stroke="#1E293B" stroke-width="1.6"/>')
    lines.extend(one(*p1, d1))
    lines.extend(many_optional(*p2, d2))
    lx, ly, anchor = label_pos
    lines.append(t(lx, ly, escape(label), size=14, anchor=anchor, color="#475569", italic=True))


for name in TABLES:
    table(name)

# aws_account 1 ── 0..N scan
ax, ay, aw, ah = box("aws_account")
sx, sy, sw, sh = box("scan")
rel((ax + 150, ay + ah), (sx + 150, sy), "has", (ax + 162, (ay + ah + sy) / 2 + 5, "start"), (0, 1), (0, -1))
# aws_account 1 ── 0..N risk_acceptance
rx, ry, rw, rh = box("risk_acceptance")
yy = row_y("risk_acceptance", "account_id")
rel((ax + aw, yy), (rx, yy), "accepts risk for", ((ax + aw + rx) / 2, yy - 9, "middle"), (1, 0), (-1, 0))
# scan 1 ── 0..N check_result
cx, cy, cw, ch = box("check_result")
yy = row_y("check_result", "scan_id")
rel((sx + sw, yy), (cx, yy), "produces", ((sx + sw + cx) / 2, yy - 9, "middle"), (1, 0), (-1, 0))
# scan 1 ── 0..N scan_error
ex, ey, ew, eh = box("scan_error")
yy = row_y("scan_error", "scan_id")
rel((sx + sw, yy), (ex, yy), "records", ((sx + sw + ex) / 2, yy - 9, "middle"), (1, 0), (-1, 0))
# scan 1 ── 0..N report
px_, py_, pw, ph = box("report")
rel((sx + 150, sy + sh), (px_ + 150, py_), "generates", (sx + 162, (sy + sh + py_) / 2 + 5, "start"), (0, 1), (0, -1))

# check catalogue (not a table): logical reference by check_id
kx, ky, kw, kh = 660, 925, 330, 92
lines.append(f'<rect x="{kx}" y="{ky}" width="{kw}" height="{kh}" rx="8" fill="#F8FAFC" stroke="#64748B" stroke-width="1.5" stroke-dasharray="7 5"/>')
lines.append(t(kx + kw / 2, ky + 26, "Check catalogue (not a table)", size=15.5, anchor="middle", weight="700"))
lines.append(t(kx + kw / 2, ky + 50, '<tspan style="font-family:' + MONO + '">checks.yaml</tspan> · <tspan style="font-family:'
               + MONO + '">frameworks.yaml</tspan>', size=14, anchor="middle", color="#334155"))
lines.append(t(kx + kw / 2, ky + 72, "referenced by check_id value, no foreign key", size=13, anchor="middle", color="#475569", italic=True))
trunk = kx + kw + 22
y_cr = row_y("check_result", "check_id")
y_ra = row_y("risk_acceptance", "check_id")
dash = 'stroke="#64748B" stroke-width="1.5" stroke-dasharray="7 5" fill="none"'
lines.append(f'<path d="M{kx + kw},{ky + kh / 2} H{trunk} V{y_ra} H{rx + rw + 2}" {dash} marker-end="url(#arr)"/>')
lines.append(f'<path d="M{trunk},{y_cr} H{cx + cw + 2}" {dash} marker-end="url(#arr)"/>')

# legend
ly = H - 38
leg = [
    f'<line x1="40" y1="{ly}" x2="110" y2="{ly}" stroke="#1E293B" stroke-width="1.6"/>',
    *one(40, ly, (1, 0)), *many_optional(110, ly, (-1, 0)),
    t(122, ly + 5, "one to zero-or-many (FK, cascade delete)"),
    f'<line x1="440" y1="{ly}" x2="490" y2="{ly}" {dash}/>',
    t(500, ly + 5, "logical reference"),
]
x0 = 640
for k, fill, fg, txt in (("PK", "#FDE68A", "#713F12", "primary"), ("FK", "#BFDBFE", "#1E3A8A", "foreign"),
                         ("UQ", "#DDD6FE", "#4C1D95", "unique (composite)")):
    leg.append(f'<rect x="{x0}" y="{ly - 8}" width="25" height="15" rx="3" fill="{fill}"/>')
    leg.append(t(x0 + 12.5, ly + 4, k, size=10.5, anchor="middle", weight="700", color=fg))
    leg.append(t(x0 + 31, ly + 5, txt, size=13))
    x0 += 31 + 8 * len(txt) + 18

doc = [
    f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" font-family="{FONT}">',
    "<title>Figure 4.3: Database ER diagram</title>",
    '<defs><marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto">'
    '<path d="M0,0 L10,5 L0,10" fill="none" stroke="#64748B" stroke-width="1.5"/></marker></defs>',
    f'<rect width="{W}" height="{H}" fill="#FFFFFF"/>',
    *lines[:0],
    *svg, *lines, *leg,
    "</svg>",
]
target = Path(__file__).with_name("figure-4-3-er-diagram.svg")
target.write_text("\n".join(doc), encoding="utf-8")
print(target, W, H)
