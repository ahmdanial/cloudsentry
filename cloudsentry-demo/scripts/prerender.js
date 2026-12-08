// Prerenders the data-driven parts of cloudsentry-demo/index.html as static HTML,
// so they work without JavaScript and cause no layout shift when scripts load.
//
//   node cloudsentry-demo/scripts/prerender.js
//
// Reads assets/catalogue.js (generated from cloudsentry/backend/cloudsentry/catalogue/ by
// cloudsentry-demo/scripts/build_demo_catalogue.py) and sample-scan.js (illustrative sample),
// and rewrites the blocks between <!-- prerender:NAME --> and
// <!-- /prerender:NAME --> in index.html. Run it after
// build_demo_catalogue.py, or after editing sample-scan.js.
"use strict";
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const DEMO = path.resolve(__dirname, "..");
const ASSETS = path.join(DEMO, "assets");
const PAGE = path.join(DEMO, "index.html");

const sandbox = { window: {} };
vm.createContext(sandbox);
for (const f of ["catalogue.js", "sample-scan.js"]) {
  vm.runInContext(fs.readFileSync(path.join(ASSETS, f), "utf8"), sandbox, { filename: f });
}
const CAT = sandbox.window.CS_CATALOGUE;
const S = sandbox.window.CS_SAMPLE;
if (!CAT || !S) throw new Error("catalogue.js or sample-scan.js did not load");

const FW = ["CIS_AWS_3.0.0", "NIST_CSF_2.0", "ISO27001_2022"];
const FW_SHORT = { "CIS_AWS_3.0.0": "CIS", "NIST_CSF_2.0": "NIST", "ISO27001_2022": "ISO" };
const FW_LABEL = { "CIS_AWS_3.0.0": "CIS AWS v3.0.0", "NIST_CSF_2.0": "NIST CSF 2.0", "ISO27001_2022": "ISO/IEC 27001:2022" };
const SEVS = ["Critical", "High", "Medium", "Low"];
const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const plural = (n, one, many) => n + " " + (n === 1 ? one : many || one + "s");

// ── Sample scan ──────────────────────────────────────────────────────────
const rows = S.results();
const score = S.score(rows);
const fails = rows.filter((r) => r.status === "FAIL");
const passes = rows.filter((r) => r.status === "PASS");
const errors = rows.filter((r) => r.status === "ERROR");
const AREAS = S.lanes.map((l) => l.id);
const STATUS_ORDER = { FAIL: 0, ERROR: 1, PASS: 2 };
const sortRows = (a, b) =>
  STATUS_ORDER[a.status] - STATUS_ORDER[b.status] || S.SEV_ORDER[a.severity] - S.SEV_ORDER[b.severity] || a.node.x - b.node.x;

function resultTag(r) {
  if (r.status === "FAIL") return `<span class="cs-sev" data-sev="${esc(r.severity)}">${esc(r.severity)}</span>`;
  if (r.status === "ERROR") return `<span class="cs-status" data-status="ERROR">Error</span>`;
  return `<span class="cs-status" data-status="PASS">Pass</span>`;
}

function controlsList(c) {
  return FW.map((fw) => {
    const ms = c.mappings.filter((m) => m.f === fw);
    const val = ms.length
      ? ms.map((m) => `<abbr title="${esc((CAT.controls[fw] || {})[m.c] || "")}">${esc(m.c)}</abbr>`).join(", ")
      : fw === "CIS_AWS_3.0.0" ? "No direct control (CloudSentry extension)" : "None";
    return `<div><dt>${FW_LABEL[fw]}</dt><dd>${val}</dd></div>`;
  }).join("");
}

function findingBody(r) {
  const c = r.check;
  let h = `<p class="f-where">${esc(r.node.name)} · ${esc(r.node.type)} · ${esc(S.regions[0])}</p>`;
  if (r.reason) h += `<p class="f-note${r.status === "ERROR" ? " is-error" : ""}">${esc(r.reason)}</p>`;
  h += `<h5>Why it matters</h5><p>${esc(c.rationale)}</p>`;
  if (r.status === "FAIL") {
    h += `<h5>How to fix it</h5><p>${esc(c.fix)}</p>`;
    if (c.cli) h += `<pre class="f-cli"><code>${esc(c.cli)}</code></pre><p class="f-small">Template only: replace the placeholders and review it before you run it.</p>`;
    h += `<p class="f-small">Advisory. CloudSentry never changes your account. You apply the fix, then rescan to confirm it.</p>`;
  }
  h += `<h5>Mapped controls</h5><dl class="f-controls">${controlsList(c)}</dl>`;
  h += `<p class="f-small">CIS mappings are direct. NIST and ISO mappings are supporting evidence. Technical indicators, not an audit.</p>`;
  if (c.refs && c.refs.length) {
    h += `<h5>AWS documentation</h5><ul class="f-refs">` +
      c.refs.map((u) => `<li><a href="${esc(u)}" rel="noopener noreferrer">${esc(u.replace(/^https:\/\//, ""))}</a></li>`).join("") + `</ul>`;
  }
  return h;
}

function findingItem(r) {
  const go = r.status === "FAIL" ? "Fix" : "Details";
  return `<li class="f" data-status="${r.status}" data-sev="${esc(r.severity)}" data-area="${esc(r.node.lane)}">` +
    `<details class="f-d"><summary class="f-s">` +
    `<span class="f-res">${resultTag(r)}</span>` +
    `<span class="f-title">${esc(r.check.title)}</span>` +
    `<span class="f-node">${esc(r.node.name)}</span>` +
    `<span class="f-id num">${esc(r.check.id)}</span>` +
    `<span class="f-go" aria-hidden="true">${go} <span class="arr">→</span></span>` +
    `</summary><div class="f-body" data-f-body>${findingBody(r)}</div></details></li>`;
}

const blocks = {};

blocks["sample-score"] =
  `<span class="score-val num" data-score="${Math.round(score)}" aria-hidden="true">${Math.round(score)}</span>` +
  `<span class="score-of" aria-hidden="true">/100</span><span class="cs-sr-only">${Math.round(score)} out of 100</span>`;

blocks["sample-errors"] = errors.length
  ? `${plural(errors.length, "check")} couldn’t be evaluated (AccessDenied). ${errors.length === 1 ? "It shows" : "They show"} as ERROR, never PASS, and the score covers only what was read.`
  : "Every check was evaluated.";

const resources = S.nodes.length;
blocks["sample-areas"] =
  `<table class="areas">` +
  `<caption>${plural(fails.length, "problem")} in ${plural(resources, "resource")}. ${passes.length} passed and ${errors.length} couldn’t be read.</caption>` +
  `<thead><tr><th scope="col">Area</th><th scope="col">Results</th><th scope="col" class="areas-n">Open</th></tr></thead><tbody>` +
  AREAS.map((area) => {
    const mine = rows.filter((r) => r.node.lane === area).sort(sortRows);
    const open = mine.filter((r) => r.status === "FAIL");
    const dots = mine.map((r) =>
      r.status === "FAIL" ? `<i data-sev="${esc(r.severity)}"></i>` : r.status === "ERROR" ? `<i class="e"></i>` : `<i class="p"></i>`).join("");
    const parts = SEVS.map((s) => [s, open.filter((r) => r.severity === s).length]).filter((p) => p[1]).map((p) => p[1] + " " + p[0]);
    const np = mine.filter((r) => r.status === "PASS").length, ne = mine.filter((r) => r.status === "ERROR").length;
    if (np) parts.push(np + " passed");
    if (ne) parts.push(plural(ne, "error"));
    return `<tr data-area="${esc(area)}"><th scope="row"><a class="areas-link" href="#f-${esc(area)}" data-area-link="${esc(area)}">${esc(area)}</a></th>` +
      `<td><span class="dots" aria-hidden="true">${dots}</span><span class="cs-sr-only">${parts.join(", ")}</span></td>` +
      `<td class="areas-n num">${open.length}</td></tr>`;
  }).join("") +
  `</tbody></table>`;

blocks["sample-findings"] = AREAS.map((area) => {
  const mine = rows.filter((r) => r.node.lane === area).sort(sortRows);
  return `<div class="f-group" id="f-${esc(area)}" data-group="${esc(area)}" tabindex="-1">` +
    `<h4 class="label f-area">${esc(area)} <span class="num">${mine.length}</span></h4>` +
    `<ul class="f-list">${mine.map(findingItem).join("")}</ul></div>`;
}).join("");

blocks["sample-total"] = String(rows.length);

// Hero panel: the sample scan narrowed down to what to fix first.
const crit = fails.filter((r) => r.severity === "Critical");
const first = fails.slice()
  .sort((a, b) => S.SEV_ORDER[a.severity] - S.SEV_ORDER[b.severity] || AREAS.indexOf(a.node.lane) - AREAS.indexOf(b.node.lane) || a.node.x - b.node.x)
  .slice(0, 3);
const share = (n) => String(+(n / rows.length).toFixed(3));
blocks["hero-proof"] =
  `<div class="proof-top"><p class="label" id="proof-title">Sample scan<span class="proof-tag">Illustrative</span></p>` +
  `<p class="proof-score"><span class="num" aria-hidden="true">${Math.round(score)}</span><span class="proof-of" aria-hidden="true">/100</span><span class="cs-sr-only">Posture score ${Math.round(score)} out of 100</span></p></div>` +
  `<ol class="proof-funnel" aria-label="From results to priorities">` +
  [[rows.length, "results"], [fails.length, "open"], [crit.length, "critical"]].map(([n, word]) =>
    `<li style="--w:${share(n)}"><span class="num">${n}</span><span class="small">${word}</span><i aria-hidden="true"></i></li>`).join("") +
  `</ol><h2 class="proof-h">Fix these ${first.length} first</h2><ol class="proof-list">` +
  first.map((r) =>
    `<li><a href="#f-${esc(r.node.lane)}" data-open-finding="${esc(r.check.id)}"><span class="cs-sev" data-sev="${esc(r.severity)}">${esc(r.severity)}</span>` +
    `<span class="proof-t">${esc(r.check.title)}</span><span class="num proof-id">${esc(r.check.id)}</span></a></li>`).join("") +
  `</ol><div class="proof-foot"><span class="small">Not a real account.</span><a href="#sample">Open the full sample <span aria-hidden="true">→</span></a></div>`;

// ── Frameworks trace ─────────────────────────────────────────────────────
const CHECK_AREAS = [];
CAT.checks.forEach((c) => { if (CHECK_AREAS.indexOf(c.category) < 0) CHECK_AREAS.push(c.category); });
function ctlCol(fw) {
  return `<ul class="tr-list">` + Object.keys(CAT.controls[fw]).map((id) => {
    const t = CAT.controls[fw][id] || "";
    return `<li><span class="tr" data-key="${fw}:${esc(id)}"><b class="num">${esc(id)}</b><span class="tr-t">${esc(t)}</span></span></li>`;
  }).join("") + `</ul>`;
}
function mapsText(c) {
  return FW.map((fw) => {
    const ms = c.mappings.filter((m) => m.f === fw);
    return ms.length ? FW_SHORT[fw] + " " + ms.map((m) => m.c).join(", ") : null;
  }).filter(Boolean).join(" · ");
}
blocks["fw-trace"] =
  `<div class="trace-col trace-cis"><h3 class="label">${FW_LABEL["CIS_AWS_3.0.0"]} <span class="num">${Object.keys(CAT.controls["CIS_AWS_3.0.0"]).length}</span></h3>${ctlCol("CIS_AWS_3.0.0")}</div>` +
  `<div class="trace-col trace-checks"><h3 class="label">CloudSentry checks <span class="num">${CAT.checks.length}</span></h3>` +
  CHECK_AREAS.map((area) =>
    `<h4 class="tr-area">${esc(area)}</h4><ul class="tr-list">` +
    CAT.checks.filter((c) => c.category === area).map((c) =>
      `<li><span class="tr tr-check" data-key="check:${esc(c.id)}" data-maps="${c.mappings.map((m) => m.f + ":" + m.c).join(" ")}">` +
      `<b class="num">${esc(c.id)}</b><span class="tr-t">${esc(c.title)}</span>` +
      `<span class="tr-maps">${esc(mapsText(c) || "No framework controls")}</span></span></li>`).join("") +
    `</ul>`).join("") + `</div>` +
  `<div class="trace-col trace-right">` +
  `<h3 class="label">${FW_LABEL["NIST_CSF_2.0"]} <span class="num">${Object.keys(CAT.controls["NIST_CSF_2.0"]).length}</span></h3>${ctlCol("NIST_CSF_2.0")}` +
  `<h3 class="label tr-gap">${FW_LABEL["ISO27001_2022"]} <span class="num">${Object.keys(CAT.controls["ISO27001_2022"]).length}</span></h3>${ctlCol("ISO27001_2022")}` +
  `</div>`;

const maps = CAT.checks.reduce((n, c) => n + c.mappings.length, 0);
const ctls = FW.reduce((n, fw) => n + Object.keys(CAT.controls[fw]).length, 0);
blocks["fw-summary"] = `${CAT.checks.length} checks · ${ctls} controls · ${maps} mappings`;
blocks["stat-checks"] = String(CAT.checks.length);
blocks["stat-maps"] = String(maps);
blocks["stat-controls"] = String(ctls);

// ── Write ────────────────────────────────────────────────────────────────
let html = fs.readFileSync(PAGE, "utf8");
const done = [];
for (const [name, body] of Object.entries(blocks)) {
  const re = new RegExp(`(<!-- prerender:${name} -->)[\\s\\S]*?(<!-- /prerender:${name} -->)`);
  if (!re.test(html)) continue;
  html = html.replace(re, (_, a, b) => a + body + b);
  done.push(name);
}
fs.writeFileSync(PAGE, html);
console.log(`score ${score} (shown ${Math.round(score)}) · ${rows.length} results · ${fails.length} open · wrote: ${done.join(", ") || "nothing"}`);
