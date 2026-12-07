// Sample scan: the "drag the beam" map, live score panel, findings list and
// remediation drawer. Loaded lazily by demo.js when the section nears the viewport.
// Data: sample-scan.js (illustrative) + catalogue.js (real catalogue).
(function () {
  "use strict";
  var S = window.CS_SAMPLE, CAT = window.CS_CATALOGUE;
  var root = document.getElementById("sample");
  if (!S || !CAT || !root) return;

  var reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
  var finePointer = matchMedia("(hover: hover) and (pointer: fine)").matches;
  var ROWS = S.results();
  var NODES = S.nodes;
  var LANE_Y = {};
  S.lanes.forEach(function (l) { LANE_Y[l.id] = l.y; });
  var FW_LABEL = { "CIS_AWS_3.0.0": "CIS AWS v3.0.0", "NIST_CSF_2.0": "NIST CSF 2.0", "ISO27001_2022": "ISO/IEC 27001:2022" };
  var FW_SHORT = { "CIS_AWS_3.0.0": "CIS", "NIST_CSF_2.0": "NIST", "ISO27001_2022": "ISO" };
  var SEVS = ["Critical", "High", "Medium", "Low"];

  var css = getComputedStyle(document.documentElement);
  function tok(name) { return css.getPropertyValue(name).trim(); }
  var COL = {
    ink0: tok("--ink-0"), ink2: tok("--ink-2"), line: tok("--line"), line2: tok("--line-2"),
    paper: tok("--paper"), paper2: tok("--paper-2"), paper3: tok("--paper-3"),
    a: tok("--beam-a"), b: tok("--beam-b"),
    Critical: tok("--sev-critical"), High: tok("--sev-high"), Medium: tok("--sev-medium"), Low: tok("--sev-low"),
    PASS: tok("--st-pass"), ERROR: tok("--st-error"),
  };
  var MONO = tok("--font-mono");

  // ── State ────────────────────────────────────────────────────────────────
  var state = { p: reduced ? 1 : 0, hover: null, focus: false, touched: reduced, pings: {} };
  var filters = { status: "FAIL", sev: "ALL", area: "ALL" };
  var scannedIds = {};

  function scannedRows() { return ROWS.filter(function (r) { return r.node.x <= state.p + 1e-6; }); }
  function isScanned(n) { return n.x <= state.p + 1e-6; }

  // ── Elements ─────────────────────────────────────────────────────────────
  var stage = root.querySelector("[data-beam-stage]");
  var fallback = root.querySelector("[data-beam-fallback]");
  var range = root.querySelector("#beam-range");
  var live = root.querySelector("[data-beam-live]");
  var list = root.querySelector("[data-findings]");
  var empty = root.querySelector("[data-findings-empty]");
  var countEl = root.querySelector("[data-findings-count]");
  var drawer = document.getElementById("drawer");

  // ── Canvas ───────────────────────────────────────────────────────────────
  var canvas = document.createElement("canvas");
  var ctx = canvas.getContext && canvas.getContext("2d");
  var W = 0, H = 0, DPR = 1, padL = 0, padR = 0, padT = 0, padB = 0;

  if (ctx) {
    canvas.setAttribute("aria-hidden", "true");
    canvas.className = "beam-canvas";
    stage.appendChild(canvas);
    fallback.hidden = true;
    stage.classList.add("is-live");
  }

  function layout() {
    var box = stage.getBoundingClientRect();
    W = Math.round(box.width);
    H = Math.round(W < 600 ? 380 : Math.min(560, Math.max(380, W * 0.46)));
    DPR = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = W * DPR; canvas.height = H * DPR;
    canvas.style.height = H + "px";
    padL = W < 600 ? 20 : 96; padR = W < 600 ? 20 : 40; padT = 52; padB = 36;
    draw();
  }
  function xOf(f) { return padL + f * (W - padL - padR); }
  function yOf(f) { return padT + f * (H - padT - padB) - (H - padT - padB) * 0.08; }

  function glyph(state, x, y, r) {
    ctx.beginPath();
    if (state === "Critical") { ctx.moveTo(x, y - r * 1.35); ctx.lineTo(x + r * 1.35, y); ctx.lineTo(x, y + r * 1.35); ctx.lineTo(x - r * 1.35, y); }
    else if (state === "High") { ctx.moveTo(x, y - r * 1.3); ctx.lineTo(x + r * 1.2, y + r * 0.9); ctx.lineTo(x - r * 1.2, y + r * 0.9); }
    else if (state === "Medium") { ctx.rect(x - r, y - r, r * 2, r * 2); }
    else ctx.arc(x, y, r, 0, Math.PI * 2);
    ctx.closePath();
  }

  function drawNode(n, now) {
    var x = xOf(n.x), y = yOf(LANE_Y[n.lane]), r = W < 600 ? 6 : 7;
    var scanned = isScanned(n);
    var st = scanned ? S.nodeState(n, ROWS) : null;
    var hovered = state.hover === n;

    // Ping when the beam first reads the node.
    var ping = state.pings[n.id];
    if (ping && !reduced) {
      var t = (now - ping) / 650;
      if (t < 1) {
        ctx.strokeStyle = st === "PASS" || st === "ERROR" ? COL[st] : COL[st] || COL.a;
        ctx.globalAlpha = 1 - t; ctx.lineWidth = 1;
        ctx.beginPath(); ctx.arc(x, y, r + 4 + t * 22, 0, Math.PI * 2); ctx.stroke();
        ctx.globalAlpha = 1;
      } else delete state.pings[n.id];
    }

    if (!scanned) {
      ctx.fillStyle = COL.ink0; ctx.strokeStyle = COL.paper3; ctx.lineWidth = 1;
      ctx.beginPath(); ctx.arc(x, y, r - 1.5, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
    } else if (st === "PASS") {
      ctx.fillStyle = COL.ink0; ctx.strokeStyle = COL.PASS; ctx.lineWidth = 1.5;
      ctx.beginPath(); ctx.arc(x, y, r, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
      ctx.beginPath(); ctx.moveTo(x - r * 0.45, y); ctx.lineTo(x - r * 0.1, y + r * 0.4); ctx.lineTo(x + r * 0.5, y - r * 0.4); ctx.stroke();
    } else if (st === "ERROR") {
      ctx.fillStyle = COL.ink0; ctx.strokeStyle = COL.ERROR; ctx.lineWidth = 1.5; ctx.setLineDash([3, 3]);
      ctx.beginPath(); ctx.arc(x, y, r + 1, 0, Math.PI * 2); ctx.fill(); ctx.stroke(); ctx.setLineDash([]);
      ctx.save(); ctx.beginPath(); ctx.arc(x, y, r, 0, Math.PI * 2); ctx.clip();
      ctx.lineWidth = 1; ctx.globalAlpha = 0.6;
      for (var k = -2; k <= 2; k++) { ctx.beginPath(); ctx.moveTo(x - r + k * 4, y + r); ctx.lineTo(x + r + k * 4, y - r); ctx.stroke(); }
      ctx.restore(); ctx.globalAlpha = 1;
    } else {
      ctx.fillStyle = COL[st]; glyph(st, x, y, r); ctx.fill();
    }

    if (hovered) {
      ctx.strokeStyle = COL.paper; ctx.lineWidth = 1;
      ctx.beginPath(); ctx.arc(x, y, r + 7, 0, Math.PI * 2); ctx.stroke();
    }

    if (W >= 600) {
      var label = n.short || n.name;
      ctx.font = "400 10px " + MONO; ctx.textAlign = "center"; ctx.textBaseline = "top";
      ctx.fillStyle = scanned && st !== "PASS" ? COL.paper2 : COL.paper3;
      ctx.fillText(label, x, y + r + 9);
    }
  }

  function draw(now) {
    if (!ctx) return;
    now = now || performance.now();
    ctx.setTransform(DPR, 0, 0, DPR, 0, 0);
    ctx.clearRect(0, 0, W, H);
    var bx = xOf(state.p);
    var top = padT - 20, bottom = H - padB + 8;

    // Scanned field: a faint wash behind the beam.
    var wash = ctx.createLinearGradient(padL, 0, bx, 0);
    wash.addColorStop(0, "rgba(0,212,255,0.015)"); wash.addColorStop(1, "rgba(0,212,255,0.06)");
    ctx.fillStyle = wash; ctx.fillRect(padL, top, Math.max(0, bx - padL), bottom - top);

    // Axis ticks, like a graticule.
    ctx.strokeStyle = COL.line; ctx.lineWidth = 1;
    ctx.font = "400 9px " + MONO; ctx.fillStyle = COL.paper3; ctx.textBaseline = "top"; ctx.textAlign = "center";
    for (var i = 0; i <= 20; i++) {
      var tx = Math.round(xOf(i / 20)) + 0.5, major = i % 5 === 0;
      ctx.beginPath(); ctx.moveTo(tx, bottom); ctx.lineTo(tx, bottom + (major ? 8 : 4)); ctx.stroke();
      if (major && W >= 600) ctx.fillText(String(i * 5).padStart(2, "0"), tx, bottom + 12);
    }

    // Lanes.
    ctx.textAlign = "left"; ctx.textBaseline = "middle";
    S.lanes.forEach(function (l) {
      var y = Math.round(yOf(l.y)) + 0.5;
      ctx.strokeStyle = COL.line2; ctx.beginPath(); ctx.moveTo(padL - (W < 600 ? 0 : 16), y); ctx.lineTo(W - padR + 16, y); ctx.stroke();
      ctx.font = "500 10px " + MONO; ctx.fillStyle = COL.paper2;
      if (W >= 600) ctx.fillText(l.label.toUpperCase(), 16, y);
      else { ctx.textBaseline = "bottom"; ctx.fillText(l.label.toUpperCase(), padL, y - 12); ctx.textBaseline = "middle"; }
    });

    // Relationships.
    ctx.strokeStyle = COL.line2; ctx.setLineDash([2, 4]);
    S.links.forEach(function (pair) {
      var a = find(pair[0]), b = find(pair[1]);
      var ax = xOf(a.x), ay = yOf(LANE_Y[a.lane]), bx2 = xOf(b.x), by = yOf(LANE_Y[b.lane]);
      ctx.beginPath(); ctx.moveTo(ax, ay); ctx.bezierCurveTo(ax, (ay + by) / 2, bx2, (ay + by) / 2, bx2, by); ctx.stroke();
    });
    ctx.setLineDash([]);

    NODES.forEach(function (n) { drawNode(n, now); });

    // Beam: a hairline with a wake on its left.
    var wake = ctx.createLinearGradient(bx - 48, 0, bx, 0);
    wake.addColorStop(0, "rgba(0,212,255,0)"); wake.addColorStop(1, "rgba(0,212,255,0.16)");
    ctx.fillStyle = wake; ctx.fillRect(bx - 48, top, 48, bottom - top);
    var g = ctx.createLinearGradient(0, top, 0, bottom);
    g.addColorStop(0, COL.a); g.addColorStop(1, COL.b);
    ctx.fillStyle = g; ctx.fillRect(Math.round(bx) - 1, top, 2, bottom - top);

    // Handle.
    var hw = 80, hh = 26, hx = Math.max(2, Math.min(W - hw - 2, bx - hw / 2)), hy = top - hh - 2;
    ctx.fillStyle = COL.paper; roundRect(hx, hy, hw, hh, 2); ctx.fill();
    ctx.fillStyle = COL.ink0; ctx.font = "600 10px " + MONO; ctx.textAlign = "center"; ctx.textBaseline = "middle";
    ctx.fillText(state.p >= 1 ? "◂ SCAN" : (state.p <= 0 ? "SCAN ▸" : "◂ SCAN ▸"), hx + hw / 2, hy + hh / 2 + 1);
    if (state.focus) { ctx.strokeStyle = COL.a; ctx.lineWidth = 2; roundRect(hx - 4, hy - 4, hw + 8, hh + 8, 4); ctx.stroke(); }

    if (Object.keys(state.pings).length) requestFrame();
  }

  function roundRect(x, y, w, h, r) {
    ctx.beginPath(); ctx.moveTo(x + r, y); ctx.arcTo(x + w, y, x + w, y + h, r); ctx.arcTo(x + w, y + h, x, y + h, r);
    ctx.arcTo(x, y + h, x, y, r); ctx.arcTo(x, y, x + w, y, r); ctx.closePath();
  }
  function find(id) { for (var i = 0; i < NODES.length; i++) if (NODES[i].id === id) return NODES[i]; return null; }

  var frameQueued = false;
  function requestFrame() {
    if (frameQueued) return;
    frameQueued = true;
    requestAnimationFrame(function (t) { frameQueued = false; draw(t); });
  }

  // ── Beam position ────────────────────────────────────────────────────────
  function setP(p, source) {
    p = Math.max(0, Math.min(1, p));
    var before = state.p;
    state.p = p;
    var now = performance.now(), newly = [];
    NODES.forEach(function (n) {
      var was = n.x <= before + 1e-6, is = isScanned(n);
      if (is && !was) { state.pings[n.id] = now; newly.push(n); }
    });
    range.value = String(Math.round(p * 1000));
    var sr = scannedRows();
    range.setAttribute("aria-valuetext", Math.round(p * 100) + "%: " + NODES.filter(isScanned).length + " of " + NODES.length + " resources read");
    updatePanel(sr);
    renderList();
    if (source === "key" && newly.length) {
      var n = newly[newly.length - 1];
      announce("Read " + n.name + ": " + describeNode(n) + ".");
    } else announce(summary(sr), true);
    requestFrame();
  }

  function describeNode(n) {
    var mine = ROWS.filter(function (r) { return r.node === n; });
    return mine.map(function (r) {
      return r.status === "FAIL" ? r.severity + " finding, " + r.check.title : r.status + ", " + r.check.title;
    }).join("; ");
  }
  function summary(sr) {
    var fails = sr.filter(function (r) { return r.status === "FAIL"; }).length;
    var sc = S.score(sr);
    return NODES.filter(isScanned).length + " of " + NODES.length + " resources read. " + fails + " failed checks. Score " + (sc == null ? "not available yet" : Math.round(sc)) + ".";
  }

  var liveTimer = null;
  function announce(text, debounce) {
    clearTimeout(liveTimer);
    if (!debounce) { live.textContent = text; return; }
    liveTimer = setTimeout(function () { live.textContent = text; }, 600);
  }

  // Keyboard: each arrow press moves the beam to just past the next resource.
  var stops = NODES.map(function (n) { return n.x; }).sort(function (a, b) { return a - b; });
  range.addEventListener("keydown", function (e) {
    var p = state.p, next = null;
    if (e.key === "ArrowRight" || e.key === "ArrowUp") next = stops.find(function (x) { return x > p + 1e-6; }) ?? 1;
    else if (e.key === "ArrowLeft" || e.key === "ArrowDown") {
      var prev = stops.filter(function (x) { return x <= p + 1e-6; });
      next = prev.length > 1 ? prev[prev.length - 2] : 0;
    } else if (e.key === "Home") next = 0;
    else if (e.key === "End") next = 1;
    else if (e.key === "PageUp") next = p + 0.25;
    else if (e.key === "PageDown") next = p - 0.25;
    if (next == null) return;
    e.preventDefault();
    touch();
    setP(next, "key");
  });
  range.addEventListener("input", function () { touch(); setP(Number(range.value) / 1000, "range"); });
  range.addEventListener("focus", function () { state.focus = range.matches(":focus-visible"); requestFrame(); });
  range.addEventListener("blur", function () { state.focus = false; requestFrame(); });

  function touch() {
    if (state.touched) return;
    state.touched = true;
    root.classList.add("is-touched");
  }

  // Pointer: drag anywhere on the map. Vertical swipes still scroll (touch-action: pan-y).
  var drag = null;
  function localX(e) { return e.clientX - stage.getBoundingClientRect().left; }
  function localY(e) { return e.clientY - stage.getBoundingClientRect().top; }
  function nodeAt(x, y) {
    var best = null, bestD = 22;
    NODES.forEach(function (n) {
      var d = Math.hypot(xOf(n.x) - x, yOf(LANE_Y[n.lane]) - y);
      if (d < bestD) { bestD = d; best = n; }
    });
    return best;
  }
  if (ctx) {
    stage.addEventListener("pointerdown", function (e) {
      if (e.button !== 0) return;
      drag = { x0: e.clientX, y0: e.clientY, moved: false, id: e.pointerId };
      if (e.pointerType === "mouse") { stage.setPointerCapture(e.pointerId); }
    });
    stage.addEventListener("pointermove", function (e) {
      var x = localX(e), y = localY(e);
      if (drag && (Math.abs(e.clientX - drag.x0) > 6 || drag.moved)) {
        if (!drag.moved && e.pointerType !== "mouse" && Math.abs(e.clientY - drag.y0) > Math.abs(e.clientX - drag.x0)) { drag = null; return; }
        if (!drag.moved) { drag.moved = true; try { stage.setPointerCapture(drag.id); } catch (err) { /* already released */ } stage.classList.add("is-dragging"); }
        touch();
        setP((x - padL) / (W - padL - padR), "drag");
      }
      if (e.pointerType === "mouse") {
        var n = nodeAt(x, y);
        if (n !== state.hover) { state.hover = n; requestFrame(); }
        stage.style.cursor = n ? "pointer" : "";
        lens(n);
      }
    });
    function end(e) {
      if (!drag) return;
      var wasDrag = drag.moved;
      drag = null;
      stage.classList.remove("is-dragging");
      if (wasDrag) return;
      var n = nodeAt(localX(e), localY(e));
      if (n && isScanned(n)) openForNode(n);
      else if (n) { touch(); setP(n.x, "key"); }
      else { touch(); setP((localX(e) - padL) / (W - padL - padR), "drag"); }
    }
    stage.addEventListener("pointerup", end);
    stage.addEventListener("pointercancel", function () { drag = null; stage.classList.remove("is-dragging"); });
    stage.addEventListener("pointerleave", function () { if (state.hover) { state.hover = null; requestFrame(); } lens(null); });
  }

  // The site-wide cursor lens shows what is under it.
  function lens(n) {
    var text = null;
    if (n) {
      text = isScanned(n)
        ? n.name + " · " + labelState(S.nodeState(n, ROWS))
        : n.name + " · not read yet";
    }
    document.dispatchEvent(new CustomEvent("cs-lens", { detail: text }));
  }
  function labelState(st) { return st === "PASS" ? "✓ pass" : st === "ERROR" ? "⊘ error" : st.toLowerCase(); }

  // Buttons.
  var sweepTween = null;
  root.querySelector("[data-beam-sweep]").addEventListener("click", function () {
    touch();
    if (reduced || !window.gsap) { setP(1, "button"); return; }
    if (sweepTween) sweepTween.kill();
    var o = { p: state.p >= 1 ? 0 : state.p };
    sweepTween = gsap.to(o, { p: 1, duration: 2.2 * (1 - o.p) + 0.2, ease: "none", onUpdate: function () { setP(o.p, "sweep"); } });
  });
  root.querySelector("[data-beam-reset]").addEventListener("click", function () {
    if (sweepTween) sweepTween.kill();
    touch();
    setP(0, "button");
  });

  // ── Panel ────────────────────────────────────────────────────────────────
  var scoreNum = root.querySelector("[data-score]");
  var needle = root.querySelector("[data-needle]");
  var arc = root.querySelector("[data-arc]");
  var readCount = root.querySelector("[data-read]");
  var errorNote = root.querySelector("[data-error-note]");
  var ARC_LEN = arc ? arc.getTotalLength() : 0;
  if (arc) { arc.style.strokeDasharray = ARC_LEN; }

  function updatePanel(sr) {
    var sc = S.score(sr);
    scoreNum.textContent = sc == null ? "—" : String(Math.round(sc));
    var f = sc == null ? 0 : sc / 100;
    needle.setAttribute("transform", "rotate(" + (-90 + f * 180) + " 100 100)");
    arc.style.strokeDashoffset = String(ARC_LEN * (1 - f));
    arc.style.stroke = sc == null ? COL.line2 : sc >= 70 ? COL.PASS : sc >= 45 ? COL.Medium : COL.Critical;
    readCount.textContent = NODES.filter(isScanned).length + " / " + NODES.length;

    var maxN = 6;
    SEVS.forEach(function (s) {
      var n = sr.filter(function (r) { return r.status === "FAIL" && r.severity === s; }).length;
      var row = root.querySelector('[data-count="' + s + '"]');
      row.querySelector("b").textContent = n;
      row.querySelector("i").style.transform = "scaleX(" + Math.min(1, n / maxN) + ")";
    });
    root.querySelector('[data-count="PASS"] b').textContent = sr.filter(function (r) { return r.status === "PASS"; }).length;
    var errs = sr.filter(function (r) { return r.status === "ERROR"; }).length;
    root.querySelector('[data-count="ERROR"] b').textContent = errs;
    errorNote.hidden = errs === 0;
  }

  // ── Findings list ────────────────────────────────────────────────────────
  root.querySelectorAll("[data-filter]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var kind = btn.getAttribute("data-filter"), value = btn.getAttribute("data-value");
      filters[kind] = value;
      root.querySelectorAll('[data-filter="' + kind + '"]').forEach(function (b) {
        b.setAttribute("aria-pressed", String(b === btn));
      });
      renderList();
    });
  });

  function renderList() {
    var sr = scannedRows();
    var rows = sr
      .filter(function (r) { return filters.status === "ALL" || r.status === filters.status; })
      .filter(function (r) { return filters.sev === "ALL" || r.severity === filters.sev; })
      .filter(function (r) { return filters.area === "ALL" || r.check.category === filters.area; })
      .sort(function (a, b) {
        var so = { FAIL: 0, ERROR: 1, PASS: 2 };
        return so[a.status] - so[b.status] || S.SEV_ORDER[a.severity] - S.SEV_ORDER[b.severity] || a.node.x - b.node.x;
      });
    var unread = ROWS.length - sr.length;
    countEl.textContent = rows.length + " shown" + (unread ? " · " + unread + (unread === 1 ? " result" : " results") + " not read yet" : "");
    empty.hidden = rows.length > 0;
    empty.textContent = sr.length === 0
      ? "Nothing read yet. Drag the beam across the map, or press Run full sweep."
      : "No results match these filters" + (unread ? " so far. The beam hasn't read " + unread + (unread === 1 ? " result" : " results") + " yet." : ".");
    var key = rows.map(function (r) { return r.key; }).join("|");
    if (list.getAttribute("data-key") === key) return;
    list.setAttribute("data-key", key);
    list.textContent = "";
    rows.forEach(function (r) {
      var li = document.createElement("li");
      var b = document.createElement("button");
      b.type = "button"; b.className = "finding"; b.setAttribute("data-key", r.key);
      if (!scannedIds[r.key]) { scannedIds[r.key] = true; if (state.touched && !reduced) li.className = "is-new"; }
      b.innerHTML =
        '<span class="cs-status" data-status="' + r.status + '">' + (r.status === "NOT_APPLICABLE" ? "N/A" : r.status) + "</span>" +
        '<span class="cs-sev" data-sev="' + r.severity + '"' + (r.status !== "FAIL" ? " data-dim" : "") + ">" + r.severity + "</span>" +
        '<span class="finding-title"></span>' +
        '<span class="finding-meta"></span>' +
        '<span class="finding-go" aria-hidden="true">→</span>';
      b.querySelector(".finding-title").textContent = r.check.title;
      b.querySelector(".finding-meta").textContent = r.check.category + " · " + r.node.name;
      b.addEventListener("click", function () { openDrawer(r, b); });
      li.appendChild(b);
      list.appendChild(li);
    });
  }

  // ── Drawer ───────────────────────────────────────────────────────────────
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }

  function openForNode(n) {
    var mine = ROWS.filter(function (r) { return r.node === n; })
      .sort(function (a, b) { return (a.status === "FAIL" ? 0 : 1) - (b.status === "FAIL" ? 0 : 1) || S.SEV_ORDER[a.severity] - S.SEV_ORDER[b.severity]; });
    openDrawer(mine[0], stage.querySelector("#beam-range") || range);
  }

  var opener = null;
  function openDrawer(r, from) {
    opener = from || document.activeElement;
    var c = r.check, body = drawer.querySelector("[data-drawer-body]");
    body.textContent = "";

    var tags = el("div", "drawer-tags");
    var st = el("span", "cs-status", r.status); st.setAttribute("data-status", r.status); tags.appendChild(st);
    var sv = el("span", "cs-sev", r.severity); sv.setAttribute("data-sev", r.severity); if (r.status !== "FAIL") sv.setAttribute("data-dim", ""); tags.appendChild(sv);
    tags.appendChild(el("span", "drawer-id", c.id));
    body.appendChild(tags);

    var h = el("h3", "drawer-title", c.title); h.id = "drawer-title"; body.appendChild(h);
    body.appendChild(el("p", "drawer-res", r.node.name + " · " + r.node.type + " · " + S.regions[0]));

    if (r.reason) body.appendChild(el("p", "drawer-note" + (r.status === "ERROR" ? " is-error" : ""), r.reason));

    body.appendChild(el("h4", null, "Why it matters"));
    body.appendChild(el("p", null, c.rationale));

    if (r.status === "FAIL") {
      body.appendChild(el("h4", null, "How to fix it"));
      body.appendChild(el("p", null, c.fix));
      if (c.cli) {
        var wrap = el("div", "drawer-cli");
        var pre = el("pre"); var code = el("code", null, c.cli); pre.appendChild(code); wrap.appendChild(pre);
        var copy = el("button", "btn btn-ghost btn-sm", "Copy CLI template"); copy.type = "button";
        copy.addEventListener("click", function () {
          var done = function () { copy.textContent = "Copied"; setTimeout(function () { copy.textContent = "Copy CLI template"; }, 1600); };
          if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(c.cli).then(done, function () { selectText(code); });
          else selectText(code);
        });
        wrap.appendChild(copy);
        body.appendChild(wrap);
        body.appendChild(el("p", "drawer-small", "Template only: replace the placeholders and review it before you run it."));
      }
      body.appendChild(el("p", "drawer-advisory", "Advisory. CloudSentry never changes your account. You apply the fix, then rescan to confirm it."));
    }

    body.appendChild(el("h4", null, "Mapped controls"));
    var groups = el("div", "drawer-controls");
    ["CIS_AWS_3.0.0", "NIST_CSF_2.0", "ISO27001_2022"].forEach(function (fw) {
      var ms = c.mappings.filter(function (m) { return m.f === fw; });
      var g = el("div", "drawer-fw");
      g.appendChild(el("span", "drawer-fw-name", FW_LABEL[fw]));
      if (!ms.length) g.appendChild(el("span", "chip chip-muted", fw === "CIS_AWS_3.0.0" ? "No direct control (CloudSentry extension)" : "None"));
      ms.forEach(function (m) {
        var chip = el("span", "chip", FW_SHORT[fw] + " " + m.c);
        chip.title = (CAT.controls[fw] && CAT.controls[fw][m.c]) || "";
        g.appendChild(chip);
      });
      groups.appendChild(g);
    });
    body.appendChild(groups);
    body.appendChild(el("p", "drawer-small", "CIS mappings are direct. NIST and ISO mappings are supporting evidence. These are technical indicators, not an audit."));

    if (c.refs && c.refs.length) {
      body.appendChild(el("h4", null, "AWS documentation"));
      c.refs.forEach(function (u) {
        var a = el("a", "drawer-link", u.replace(/^https:\/\//, "")); a.href = u; a.target = "_blank"; a.rel = "noopener noreferrer";
        body.appendChild(a);
      });
    }

    if (typeof drawer.showModal === "function") drawer.showModal(); else drawer.setAttribute("open", "");
    document.documentElement.classList.add("has-drawer");
    if (window.__csLenis) window.__csLenis.stop();
    drawer.querySelector("[data-drawer-close]").focus();
  }
  function selectText(node) {
    var sel = window.getSelection(), range2 = document.createRange();
    range2.selectNodeContents(node); sel.removeAllRanges(); sel.addRange(range2);
  }
  function closeDrawer() {
    if (drawer.open && typeof drawer.close === "function") drawer.close(); else drawer.removeAttribute("open");
  }
  drawer.addEventListener("close", function () {
    document.documentElement.classList.remove("has-drawer");
    if (window.__csLenis) window.__csLenis.start();
    if (opener && opener.focus && document.contains(opener)) opener.focus({ preventScroll: true });
  });
  drawer.querySelector("[data-drawer-close]").addEventListener("click", closeDrawer);
  drawer.addEventListener("click", function (e) { if (e.target === drawer) closeDrawer(); });

  // ── Start ────────────────────────────────────────────────────────────────
  if (ctx) {
    layout();
    if ("ResizeObserver" in window) new ResizeObserver(function () { if (Math.round(stage.getBoundingClientRect().width) !== W) layout(); }).observe(stage);
    else window.addEventListener("resize", layout);
    if (document.fonts) document.fonts.ready.then(function () { draw(); });
  } else {
    state.p = 1;
  }
  setP(state.p, "init");
  if (state.touched) root.classList.add("is-touched");
  root.classList.add("is-ready");
})();
