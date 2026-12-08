// CloudSentry landing page behaviour, "Calm clarity".
//
// Progressive enhancement only: the HTML is complete and usable without this
// file. With prefers-reduced-motion, or without GSAP, nothing pins, scrubs,
// smooth-scrolls or follows the cursor. Only transform and opacity animate,
// except stroke-dashoffset on the hero radar and the framework trace lines.
(function () {
  "use strict";
  var doc = document.documentElement;
  var reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
  var fine = matchMedia("(hover: hover) and (pointer: fine)").matches;
  var hasGsap = !!(window.gsap && window.ScrollTrigger);
  var motion = !reduced && hasGsap;
  function $(s, r) { return (r || document).querySelector(s); }
  function $$(s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); }

  if (motion) {
    gsap.registerPlugin(ScrollTrigger);
    ScrollTrigger.config({ ignoreMobileResize: true });
  }

  // ── Smooth scroll (motion only) ──────────────────────────────────────────
  var lenis = null;
  if (motion && window.Lenis) {
    lenis = new Lenis({ lerp: 0.1, autoRaf: false });
    lenis.on("scroll", ScrollTrigger.update);
    gsap.ticker.add(function (t) { lenis.raf(t * 1000); });
    gsap.ticker.lagSmoothing(0);
    window.__csLenis = lenis;
  }

  // In-page links: scroll, then move focus to the target for keyboard users.
  document.addEventListener("click", function (e) {
    var a = e.target.closest && e.target.closest('a[href^="#"]');
    if (!a || e.defaultPrevented) return;
    var id = a.getAttribute("href").slice(1);
    var target = id ? document.getElementById(id) : null;
    if (!target) return;
    e.preventDefault();
    closeMenu();
    if (lenis) lenis.scrollTo(target, { offset: id === "top" ? 0 : -80 });
    else target.scrollIntoView();
    if (history.replaceState) history.replaceState(null, "", "#" + id);
    if (!target.hasAttribute("tabindex") && !/^(A|BUTTON|INPUT|SUMMARY)$/.test(target.tagName)) target.setAttribute("tabindex", "-1");
    target.focus({ preventScroll: true });
  });

  // ── Nav: menu and current section ────────────────────────────────────────
  var nav = $("[data-nav]"), menu = $("[data-menu]");
  function closeMenu() { if (!nav) return; nav.classList.remove("is-open"); menu.setAttribute("aria-expanded", "false"); }
  if (menu) {
    menu.addEventListener("click", function () {
      var open = !nav.classList.contains("is-open");
      nav.classList.toggle("is-open", open);
      menu.setAttribute("aria-expanded", String(open));
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && nav.classList.contains("is-open")) { closeMenu(); menu.focus(); }
    });
  }
  if ("IntersectionObserver" in window) {
    var links = $$(".nav-links a[href^='#']"), inView = {};
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) { inView[en.target.id] = en.isIntersecting; });
      links.forEach(function (l) {
        if (inView[l.getAttribute("href").slice(1)]) l.setAttribute("aria-current", "true");
        else l.removeAttribute("aria-current");
      });
    }, { rootMargin: "-45% 0px -50% 0px" });
    links.forEach(function (l) { var s = document.getElementById(l.getAttribute("href").slice(1)); if (s) io.observe(s); });
  }

  // ── Hero: the radar mark leans gently towards the cursor ─────────────────
  // The line reveal, the radar drawing and its sweep are CSS (demo.css, "Hero intro").
  (function mark() {
    var el = $("[data-mark]"), hero = $(".hero");
    if (!el || !hero || reduced || !fine) return;
    var tx = 0, ty = 0, x = 0, y = 0, raf = 0, MAX = 18;
    function frame() {
      x += (tx - x) * 0.12; y += (ty - y) * 0.12;
      el.style.transform = "translate3d(" + x.toFixed(2) + "px," + y.toFixed(2) + "px,0) rotate(" + (x * 0.15).toFixed(2) + "deg)";
      raf = Math.abs(tx - x) + Math.abs(ty - y) > 0.05 ? requestAnimationFrame(frame) : 0;
    }
    function aim(nx, ny) { tx = nx * MAX; ty = ny * MAX; if (!raf) raf = requestAnimationFrame(frame); }
    hero.addEventListener("pointermove", function (e) {
      if (e.pointerType !== "mouse") return;
      var r = el.getBoundingClientRect(), cx = r.left + r.width / 2, cy = r.top + r.height / 2;
      var nx = Math.max(-1, Math.min(1, (e.clientX - cx) / (innerWidth / 2)));
      var ny = Math.max(-1, Math.min(1, (e.clientY - cy) / (innerHeight / 2)));
      aim(nx, ny);
    }, { passive: true });
    hero.addEventListener("pointerleave", function () { aim(0, 0); });
  })();

  // Pinned sequences run only with motion, on screens wide enough to pin.
  var mm = motion ? gsap.matchMedia() : null;
  var PIN = "(min-width: 768px) and (min-height: 560px)";

  // ── Section headlines rise in, line by line ──────────────────────────────
  if (motion) {
    $$(".sec-head").forEach(function (head) {
      gsap.from(head.children, {
        y: 24, opacity: 0, duration: 0.9, stagger: 0.08, ease: "power3.out",
        scrollTrigger: { trigger: head, start: "top 85%", once: true },
      });
    });
  }

  // ── 01 The gap: four sheets stack; each new one pushes the last back ────
  (function gap() {
    var section = $("[data-gap]");
    if (!section || !mm) return;
    mm.add(PIN, function () {
      var stage = $("[data-gap-stage]", section), items = $$(".gap-item", section);
      section.classList.add("is-pinned");
      var tl = gsap.timeline({
        defaults: { ease: "none" },
        scrollTrigger: { trigger: stage, start: "top 64px", end: "+=" + (items.length - 1) * 90 + "%", pin: true, scrub: 0.6, invalidateOnRefresh: true },
      });
      items.forEach(function (item, i) {
        if (!i) return;
        gsap.set(item, { yPercent: 100 });
        tl.to(item, { yPercent: 0, duration: 1 }, i - 1)
          // Fade the content, not the sheet: the sheet stays opaque so nothing shows through.
          .to($(".gap-inner", items[i - 1]), { scale: 0.94, opacity: 0.15, duration: 1 }, i - 1);
      });
      return function () {
        section.classList.remove("is-pinned");
        gsap.set(items.concat($$(".gap-inner", section)), { clearProps: "all" });
      };
    });
  })();

  // ── 02 How it works: one finding travels sideways through five steps ────
  (function how() {
    var section = $("[data-how]");
    if (!section || !mm) return;
    mm.add("(min-width: 1024px) and (min-height: 560px)", function () {
      var stage = $("[data-how-stage]", section), track = $("[data-how-track]", section), bar = $("[data-how-bar]", section);
      section.classList.add("is-pinned");
      function distance() { return Math.max(0, track.scrollWidth - stage.clientWidth); }
      var tl = gsap.timeline({
        defaults: { ease: "none" },
        scrollTrigger: { trigger: stage, start: "top 64px", end: function () { return "+=" + distance(); }, pin: true, scrub: 0.6, invalidateOnRefresh: true },
      });
      tl.to(track, { x: function () { return -distance(); } }, 0).to(bar, { scaleX: 1 }, 0);
      return function () { section.classList.remove("is-pinned"); gsap.set([track, bar], { clearProps: "all" }); };
    });
  })();

  // ── 04 Sample scan: score counter, filters, fix drawer ───────────────────
  (function sample() {
    var root = $("[data-sample]");
    if (!root) return;

    // Score: counts up from 0 once, the first time it comes into view.
    var val = $(".score-val", root);
    if (val && !reduced && "IntersectionObserver" in window) {
      var target = Number(val.getAttribute("data-score")), started = false;
      var rect = val.getBoundingClientRect();
      if (rect.top > innerHeight) {
        val.textContent = "0";
        var sio = new IntersectionObserver(function (en) {
          if (!en[0].isIntersecting || started) return;
          started = true; sio.disconnect();
          var t0 = performance.now(), dur = 1600;
          (function tick(now) {
            var p = Math.min(1, (now - t0) / dur), e = 1 - Math.pow(1 - p, 4);
            val.textContent = String(Math.round(target * e));
            if (p < 1) requestAnimationFrame(tick);
          })(t0);
        }, { threshold: 0.6 });
        sio.observe(val);
      }
    }

    // Filters.
    var items = $$(".f", root), groups = $$(".f-group", root);
    var count = $("[data-count]", root), empty = $("[data-empty]", root), total = items.length;
    var state = { status: "ALL", sev: "ALL", area: "ALL" };
    function apply() {
      var shown = 0;
      items.forEach(function (li) {
        var ok = (state.status === "ALL" || li.getAttribute("data-status") === state.status) &&
          (state.sev === "ALL" || (li.getAttribute("data-status") === "FAIL" && li.getAttribute("data-sev") === state.sev)) &&
          (state.area === "ALL" || li.getAttribute("data-area") === state.area);
        li.hidden = !ok; if (ok) shown++;
      });
      groups.forEach(function (g) { g.hidden = !$$(".f", g).some(function (li) { return !li.hidden; }); });
      count.textContent = shown === total ? total + " results" : shown + " of " + total + " results";
      empty.hidden = shown > 0;
      $$("[data-area-link]", root).forEach(function (a) {
        if (a.getAttribute("data-area-link") === state.area) a.setAttribute("aria-current", "true"); else a.removeAttribute("aria-current");
      });
      if (motion) ScrollTrigger.refresh();
    }
    function setFilter(kind, value) {
      state[kind] = value;
      $$('[data-filter="' + kind + '"]', root).forEach(function (b) { b.setAttribute("aria-pressed", String(b.getAttribute("data-value") === value)); });
      apply();
    }
    $$("[data-filter]", root).forEach(function (b) {
      b.addEventListener("click", function () { setFilter(b.getAttribute("data-filter"), b.getAttribute("data-value")); });
    });
    // Area rows in the summary table filter the list (and still link to it without JS).
    $$("[data-area-link]", root).forEach(function (a) {
      a.addEventListener("click", function (e) {
        e.preventDefault();
        var area = a.getAttribute("data-area-link");
        setFilter("area", state.area === area ? "ALL" : area);
        var list = $("[data-findings]", root);
        if (lenis) lenis.scrollTo(list, { offset: -80 }); else list.scrollIntoView();
        list.setAttribute("tabindex", "-1"); list.focus({ preventScroll: true });
      });
    });

    // Drawer: built from the finding's own content, so there is one source of truth.
    var drawer = $("[data-drawer]"), body = $("[data-drawer-body]"), opener = null;
    if (!drawer || typeof drawer.showModal !== "function") return; // old browsers: details expand in place
    function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
    function open(li, from) {
      opener = from;
      body.textContent = "";
      var tags = el("div", "drawer-tags");
      tags.innerHTML = $(".f-res", li).innerHTML;
      tags.appendChild(el("span", "f-id num", $(".f-id", li).textContent));
      body.appendChild(tags);
      var h = el("h2", "drawer-title", $(".f-title", li).textContent); h.id = "drawer-title"; body.appendChild(h);
      var clone = $("[data-f-body]", li).cloneNode(true);
      $$("h5", clone).forEach(function (h5) { var h3 = el("h3", null, h5.textContent); h5.replaceWith(h3); });
      $$("pre.f-cli", clone).forEach(function (pre) {
        var b = el("button", "btn btn-quiet btn-sm drawer-copy", "Copy CLI template"); b.type = "button";
        b.addEventListener("click", function () {
          var text = pre.textContent;
          function done() { b.textContent = "Copied"; setTimeout(function () { b.textContent = "Copy CLI template"; }, 1600); }
          if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(text).then(done, function () { select(pre); });
          else select(pre);
        });
        pre.after(b);
      });
      while (clone.firstChild) body.appendChild(clone.firstChild);
      drawer.showModal();
      $(".drawer-sheet", drawer).scrollTop = 0;
      if (lenis) lenis.stop();
      $("[data-drawer-close]", drawer).focus();
    }
    function select(node) { var s = getSelection(), r = document.createRange(); r.selectNodeContents(node); s.removeAllRanges(); s.addRange(r); }
    var closing = false;
    function close() {
      if (!drawer.open || closing) return;
      if (reduced) { drawer.close(); return; }
      closing = true; drawer.classList.add("is-closing");
      setTimeout(function () { drawer.classList.remove("is-closing"); closing = false; drawer.close(); }, 320);
    }
    drawer.addEventListener("cancel", function (e) { e.preventDefault(); close(); });
    drawer.addEventListener("close", function () {
      if (lenis) lenis.start();
      if (opener && document.contains(opener)) opener.focus({ preventScroll: true });
    });
    $("[data-drawer-close]", drawer).addEventListener("click", close);
    drawer.addEventListener("click", function (e) { if (e.target === drawer) close(); });
    $$(".f-s", root).forEach(function (s) {
      s.setAttribute("aria-haspopup", "dialog");
      s.addEventListener("click", function (e) { e.preventDefault(); open(s.closest(".f"), s); });
    });
  })();

  // ── 05 Frameworks: hovering or focusing a check draws lines to its controls
  (function trace() {
    var box = $("[data-trace]");
    if (!box || !matchMedia("(min-width: 1024px)").matches) return; // narrow screens list the controls inline
    var svg = $("[data-trace-lines]", box), readout = $("[data-trace-readout]", box);
    var NS = "http://www.w3.org/2000/svg";
    var SHORT = { "CIS_AWS_3.0.0": "CIS", "NIST_CSF_2.0": "NIST", "ISO27001_2022": "ISO" };
    var DEFAULT = readout.textContent + ". Hover or focus a check to trace its controls; select it to keep the trace.";
    readout.textContent = DEFAULT;

    // Upgrade the static rows to buttons (same classes, same size: no layout shift).
    var items = {};
    $$(".tr", box).forEach(function (span) {
      var b = document.createElement("button");
      b.type = "button"; b.className = span.className; b.setAttribute("aria-pressed", "false");
      Array.prototype.slice.call(span.attributes).forEach(function (a) { if (a.name !== "class") b.setAttribute(a.name, a.value); });
      while (span.firstChild) b.appendChild(span.firstChild);
      span.replaceWith(b);
      items[b.getAttribute("data-key")] = b;
    });
    var byCtl = {};
    Object.keys(items).forEach(function (k) {
      if (k.indexOf("check:") !== 0) return;
      (items[k].getAttribute("data-maps") || "").split(" ").filter(Boolean).forEach(function (c) { (byCtl[c] = byCtl[c] || []).push(k); });
    });
    function name(key) {
      if (key.indexOf("check:") === 0) return key.slice(6);
      var i = key.indexOf(":"); return SHORT[key.slice(0, i)] + " " + key.slice(i + 1);
    }
    function pairs(key) {
      if (key.indexOf("check:") === 0) return (items[key].getAttribute("data-maps") || "").split(" ").filter(Boolean).map(function (c) { return [key, c]; });
      return (byCtl[key] || []).map(function (k) { return [k, key]; });
    }
    function draw(list) {
      svg.textContent = "";
      var g = box.getBoundingClientRect();
      svg.setAttribute("viewBox", "0 0 " + g.width + " " + g.height);
      list.forEach(function (pr) {
        var a = items[pr[0]].querySelector("b").getBoundingClientRect(), row = items[pr[0]].getBoundingClientRect();
        var c = items[pr[1]].getBoundingClientRect();
        var left = c.left < row.left;
        var x1 = (left ? row.left - 8 : row.right + 8) - g.left, y1 = a.top + a.height / 2 - g.top;
        var x2 = (left ? c.right + 8 : c.left - 8) - g.left, y2 = c.top + c.height / 2 - g.top;
        var dx = (x2 - x1) * 0.55;
        var p = document.createElementNS(NS, "path");
        p.setAttribute("pathLength", "1");
        p.setAttribute("d", "M" + x1.toFixed(1) + " " + y1.toFixed(1) + "C" + (x1 + dx).toFixed(1) + " " + y1.toFixed(1) + " " + (x2 - dx).toFixed(1) + " " + y2.toFixed(1) + " " + x2.toFixed(1) + " " + y2.toFixed(1));
        if (reduced) p.style.strokeDashoffset = "0";
        svg.appendChild(p);
      });
      if (!reduced) requestAnimationFrame(function () { requestAnimationFrame(function () { $$("path", svg).forEach(function (p) { p.classList.add("is-drawn"); }); }); });
    }
    var current = null, pinned = null;
    function show(key) {
      if (key === current) return;
      current = key;
      $$(".tr.is-on", box).forEach(function (b) { b.classList.remove("is-on", "is-source"); });
      if (!key) { box.classList.remove("is-tracing"); svg.textContent = ""; readout.textContent = DEFAULT; return; }
      var list = pairs(key);
      box.classList.add("is-tracing");
      items[key].classList.add("is-on", "is-source");
      list.forEach(function (pr) { items[pr[0]].classList.add("is-on"); items[pr[1]].classList.add("is-on"); });
      draw(list);
      readout.textContent = "";
      var b = document.createElement("b");
      if (key.indexOf("check:") === 0) {
        b.textContent = name(key) + " " + $(".tr-t", items[key]).textContent;
        readout.appendChild(b);
        readout.appendChild(document.createTextNode(list.length ? " maps to " + list.map(function (pr) { return name(pr[1]); }).join(", ") + "." : " has no framework controls."));
      } else {
        b.textContent = name(key);
        readout.appendChild(b);
        readout.appendChild(document.createTextNode(" " + $(".tr-t", items[key]).textContent + ". Evidence from " + list.length + (list.length === 1 ? " check: " : " checks: ") + list.map(function (pr) { return name(pr[0]); }).join(", ") + "."));
      }
    }
    Object.keys(items).forEach(function (key) {
      var b = items[key];
      b.addEventListener("pointerenter", function () { if (!pinned) show(key); });
      b.addEventListener("pointerleave", function () { if (!pinned) show(null); });
      b.addEventListener("focus", function () { if (!pinned) show(key); });
      b.addEventListener("blur", function () { if (!pinned) show(null); });
      b.addEventListener("click", function () {
        if (pinned) items[pinned].setAttribute("aria-pressed", "false");
        pinned = pinned === key ? null : key;
        if (pinned) b.setAttribute("aria-pressed", "true");
        current = null; show(pinned || key);
      });
    });
    box.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && pinned) { items[pinned].setAttribute("aria-pressed", "false"); pinned = null; show(null); }
    });
    if ("ResizeObserver" in window) new ResizeObserver(function () { var k = current; current = null; show(k); }).observe(box);
  })();

  // ── Hero panel: "Fix these first" rows open that finding's fix drawer ────
  // Without JS (or if the finding isn't found) the link jumps to its area.
  $$("[data-open-finding]").forEach(function (a) {
    a.addEventListener("click", function (e) {
      var id = a.getAttribute("data-open-finding");
      var row = $$(".f").filter(function (li) { var el = $(".f-id", li); return el && el.textContent.trim() === id; })[0];
      var summary = row && $(".f-s", row);
      if (!summary) return;
      e.preventDefault();
      summary.click(); // the sample-scan code above turns this into the drawer
    });
  });

  // ── Get started: a copy button on each command ───────────────────────────
  if (navigator.clipboard) $$(".run-steps pre").forEach(function (pre) {
    var wrap = document.createElement("div"), b = document.createElement("button");
    wrap.className = "cmd";
    pre.parentNode.insertBefore(wrap, pre);
    wrap.appendChild(pre);
    b.type = "button"; b.className = "copy-btn"; b.textContent = "Copy";
    b.setAttribute("aria-label", "Copy command");
    wrap.appendChild(b);
    b.addEventListener("click", function () {
      navigator.clipboard.writeText(pre.textContent.trim()).then(function () {
        b.textContent = "Copied"; b.setAttribute("data-done", "");
        setTimeout(function () { b.textContent = "Copy"; b.removeAttribute("data-done"); }, 1600);
      });
    });
  });

  // ── Footer: the wordmark rises into place once ───────────────────────────
  if (motion) {
    var word = $("[data-wordmark] span");
    if (word) gsap.from(word, { yPercent: 70, opacity: 0, duration: 1.4, ease: "expo.out", scrollTrigger: { trigger: word, start: "top 98%", once: true } });
  }

  // Pins add height, so measure again once everything has loaded, then honour
  // a #hash the visitor arrived with (the browser jumped before pins existed).
  if (motion) addEventListener("load", function () {
    ScrollTrigger.refresh();
    var t = location.hash && document.getElementById(location.hash.slice(1));
    if (t && lenis) lenis.scrollTo(t, { offset: -80, immediate: true, force: true });
  });
})();
