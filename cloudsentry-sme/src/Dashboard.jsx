import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api } from "./api";
import { UI_DURATION, gsap, reducedMotion, scrollToTarget, useGSAP } from "./motion";
import { FRAMEWORK_SHORT, SEVERITIES, SEV_COLOR, SEV_ORDER, STATUS_LABEL, fmtDate, scoreBand, scoreColor } from "./theme";
import { ArcGauge, Badge, Brand, Button, Card, CountUp, Notice, ProgressBar, Reveal, ScanBeam, StatusText } from "./ui";

function useScanData(account, scan) {
  const [state, setState] = useState({ data: null, error: null });
  const [version, setVersion] = useState(0);

  useEffect(() => {
    let alive = true;
    Promise.all([
      api.summary(scan.id), api.results(scan.id), api.compliance(scan.id), api.checks(),
      api.errors(scan.id), api.scans(account.id), api.acceptances(account.id), api.comparison(scan.id),
    ]).then(([summary, results, compliance, checks, errors, history, acceptances, comparison]) => {
      if (!alive) return;
      setState({
        data: {
          summary, results, compliance, errors, history, acceptances, comparison,
          checks: Object.fromEntries(checks.map(c => [c.id, c])),
        },
        error: null,
      });
    }).catch(err => { if (alive) setState(s => ({ ...s, error: err.message })); });
    return () => { alive = false; };
  }, [account.id, scan.id, version]);

  const reload = useCallback(() => setVersion(v => v + 1), []);
  return { ...state, reload };
}

// ── Overview ─────────────────────────────────────────────────────────────────
function Trend({ history }) {
  const points = history.filter(s => s.posture_score != null && s.status !== "failed").slice(0, 12).reverse();
  const chart = useRef(null);
  useGSAP(() => {
    if (!chart.current || reducedMotion()) return;
    gsap.fromTo("[data-line]", { strokeDashoffset: 1 }, { strokeDashoffset: 0, duration: UI_DURATION, ease: "power2.out" });
  }, { scope: chart });
  if (points.length < 2) {
    return <p className="muted small">Run more scans to see how the score changes over time.</p>;
  }
  const w = 320, h = 72, pad = 6;
  const x = i => pad + (i * (w - 2 * pad)) / (points.length - 1);
  const y = v => h - pad - (v / 100) * (h - 2 * pad);
  const path = points.map((s, i) => `${i ? "L" : "M"}${x(i).toFixed(1)},${y(s.posture_score).toFixed(1)}`).join(" ");
  const first = points[0].posture_score, last = points[points.length - 1].posture_score;
  return (
    <svg ref={chart} className="trend" viewBox={`0 0 ${w} ${h}`} width="100%" height={h} role="img"
      aria-label={`Posture score over the last ${points.length} scans, from ${first} to ${last}`}>
      {[25, 50, 75].map(v => <line key={v} className="trend-grid" x1={pad} x2={w - pad} y1={y(v)} y2={y(v)} />)}
      <path data-line className="trend-line" d={path} pathLength={1} strokeDasharray={1} strokeDashoffset={0} />
      {points.map((s, i) => (
        <circle key={s.id} className="trend-point" cx={x(i)} cy={y(s.posture_score)} r={3} style={{ fill: scoreColor(s.posture_score) }}>
          <title>{`Scan ${s.id} · ${fmtDate(s.finished_at)} · ${s.posture_score}`}</title>
        </circle>
      ))}
    </svg>
  );
}

// What changed since the account's previous finished scan. "Fixed" means the check now
// PASSES; findings that are now ERROR or no longer reported are listed apart, never as fixed.
function Delta({ value, unit = "" }) {
  if (value == null) return <span className="delta">–</span>;
  if (value === 0) return <span className="delta">no change</span>;
  const up = value > 0;
  return (
    <span className="delta" data-dir={up ? "up" : "down"}>
      <span aria-hidden="true">{up ? "▲" : "▼"}</span> {up ? "+" : "−"}{Math.abs(value)}{unit}
    </span>
  );
}

const SINCE_LIMIT = 8;

function ChangeList({ title, items, empty, onOpen }) {
  return (
    <div className="since-col">
      <h3 className="eyebrow">{title} <span className="since-n">{items.length}</span></h3>
      {items.length === 0 && <p className="muted small">{empty}</p>}
      <div className="priority-list">
        {items.slice(0, SINCE_LIMIT).map(i => {
          const body = (
            <>
              <Badge sev={i.severity} dim={!onOpen} />
              <span className="row-main">
                <span className="row-title">{i.title}</span>
                <span className="row-sub mono">{i.resource_id} · {i.region}</span>
              </span>
            </>
          );
          const key = `${i.check_id}|${i.region}|${i.resource_id}`;
          return onOpen && i.result_id
            ? <button type="button" key={key} className="row-btn" onClick={() => onOpen(i.result_id)}>{body}
                <span className="row-go">Details <span aria-hidden="true">→</span></span></button>
            : <div key={key} className="row-btn row-static">{body}</div>;
        })}
      </div>
      {items.length > SINCE_LIMIT && <p className="fine">and {items.length - SINCE_LIMIT} more</p>}
    </div>
  );
}

function SinceLastScan({ comparison, onShowFindings }) {
  if (!comparison) return null;
  const { previous, counts, posture_change: postureChange, frameworks, caveats } = comparison;
  if (!previous) {
    return (
      <Card as="section" aria-labelledby="since-h">
        <h2 className="card-title" id="since-h">Since last scan</h2>
        <p className="muted small">
          This is the first finished scan of this account. After you fix issues in AWS, scan again to see what was fixed and what is new.
        </p>
      </Card>
    );
  }
  const other = [...comparison.not_rechecked, ...comparison.no_longer_reported];
  return (
    <Card as="section" aria-labelledby="since-h" className="since">
      <div className="since-head">
        <h2 className="card-title" id="since-h">Since last scan</h2>
        <p className="mono-meta">Compared with scan #{previous.id} · {fmtDate(previous.finished_at)}</p>
      </div>
      <dl className="since-stats">
        <div><dt>Posture score</dt><dd><Delta value={postureChange} /></dd></div>
        {frameworks.map(f => (
          <div key={f.framework}><dt>{FRAMEWORK_SHORT[f.framework] ?? f.label}</dt><dd><Delta value={f.change} unit="%" /></dd></div>
        ))}
        <div><dt>New issues</dt><dd data-tone={counts.new ? "bad" : undefined}>{counts.new}</dd></div>
        <div><dt>Fixed</dt><dd data-tone={counts.fixed ? "good" : undefined}>{counts.fixed}</dd></div>
        <div><dt>Still failing</dt><dd>{counts.still_failing}</dd></div>
      </dl>
      {caveats.map(c => <Notice key={c} tone="warn">{c}</Notice>)}
      <div className="since-cols">
        <ChangeList title="New issues" items={comparison.new} empty="No new failed checks." onOpen={id => onShowFindings(null, id)} />
        <ChangeList title="Fixed (now passing)" items={comparison.fixed} empty="Nothing fixed since the previous scan." />
      </div>
      {other.length > 0 && (
        <div className="since-other">
          <ChangeList title="Not counted as fixed" items={other}
            empty="" />
          <p className="fine">
            These failed before but now could not be evaluated (ERROR) or are no longer reported (resource removed, or its region was not scanned).
            CloudSentry does not count them as fixed.
          </p>
        </div>
      )}
    </Card>
  );
}

function Overview({ data, onShowFindings, onShowErrors, severityOf }) {
  const { summary, results, history } = data;
  const open = summary.open_findings_by_severity;
  const priority = results
    .filter(r => r.status === "FAIL" && !r.accepted)
    .sort((a, b) => SEV_ORDER[severityOf(a)] - SEV_ORDER[severityOf(b)])
    .slice(0, 6);
  const evaluated = summary.counts.PASS + summary.counts.FAIL;

  return (
    <>
      {summary.counts.ERROR > 0 && (
        <Notice tone="error" className="notice-row">
          <span className="cs-status" data-status="ERROR" aria-hidden="true">ERROR</span>
          <p><b>{summary.counts.ERROR} check result{summary.counts.ERROR > 1 ? "s" : ""} could not be evaluated.</b> They are not
            counted as passed, and the score leaves them out, so this score covers only part of the account.</p>
          <Button onClick={onShowErrors}>View scan errors</Button>
        </Notice>
      )}
      {open.Critical > 0 && (
        <Notice tone="danger" className="notice-row">
          <Badge sev="Critical" />
          <p><b>{open.Critical} critical issue{open.Critical > 1 ? "s" : ""} to act on first.</b></p>
          <Button variant="danger" onClick={() => onShowFindings("Critical")}>View critical</Button>
        </Notice>
      )}

      <section className="ov-top" aria-label="Score and open findings">
        <Card className="ov-score">
          <h2 className="card-title">Posture score</h2>
          <ArcGauge value={summary.posture_score} size={260} />
          {summary.accepted_findings > 0 && (
            <p className="muted small center">
              {summary.adjusted_posture_score} excluding {summary.accepted_findings} risk-accepted finding{summary.accepted_findings > 1 ? "s" : ""}
            </p>
          )}
          <p className="fine center">Weighted by severity. ERROR and N/A results are left out.</p>
          <div className="ov-trend">
            <h3 className="eyebrow">Trend</h3>
            <Trend history={history} />
          </div>
        </Card>

        <div className="ov-side">
          <Reveal className="stat-grid">
            {SEVERITIES.map(s => (
              <button key={s} type="button" className="stat stat-sev" data-sev={s} data-zero={open[s] ? undefined : ""}
                onClick={() => onShowFindings(s)} aria-label={`${open[s]} open ${s} findings. Show them.`}>
                <span className="stat-label"><Badge sev={s} dim={!open[s]} /></span>
                <span className="stat-value"><CountUp value={open[s]} /></span>
                <span className="stat-unit">open</span>
              </button>
            ))}
            <div className="stat">
              <span className="stat-label eyebrow">Checks passed</span>
              <span className="stat-value" style={{ color: "var(--st-pass)" }}><CountUp value={summary.counts.PASS} /></span>
              <span className="stat-unit">of {evaluated} evaluated</span>
            </div>
            <div className="stat" data-error={summary.counts.ERROR ? "" : undefined}>
              <span className="stat-label eyebrow">Not evaluated</span>
              <span className="stat-value"><CountUp value={summary.counts.ERROR} /></span>
              <span className="stat-unit">ERROR results</span>
            </div>
          </Reveal>

          <Card>
            <h2 className="card-title">Results by area</h2>
            <ul className="cat-list">
              {Object.entries(summary.by_category).map(([cat, c]) => {
                const total = c.PASS + c.FAIL;
                const pct = total ? Math.round((c.PASS / total) * 100) : null;
                return (
                  <li key={cat}>
                    <div className="cat-head">
                      <span className="cat-name">{cat}</span>
                      <span className="cat-meta">
                        {c.PASS}/{total} passed
                        {c.ERROR ? <> · <span className="cs-status" data-status="ERROR">{c.ERROR}</span></> : null}
                      </span>
                      <span className="cat-pct" style={{ color: scoreColor(pct) }}>{pct == null ? "–" : `${pct}%`}</span>
                    </div>
                    <ProgressBar value={pct ?? 0} color={scoreColor(pct)} label={`${cat}: ${pct ?? 0}% of evaluated checks passed`} />
                  </li>
                );
              })}
            </ul>
          </Card>
        </div>
      </section>

      <SinceLastScan comparison={data.comparison} onShowFindings={onShowFindings} />

      <Card as="section" aria-labelledby="priority-h">
        <h2 className="card-title" id="priority-h">Act on these first</h2>
        {priority.length === 0 && <p className="ok">No open failed checks.</p>}
        <Reveal onScroll className="priority-list">
          {priority.map(r => (
            <button type="button" key={r.id} className="row-btn priority" data-sev={severityOf(r)} onClick={() => onShowFindings(null, r.id)}>
              <Badge sev={severityOf(r)} />
              <span className="row-main">
                <span className="row-title">{r.title}</span>
                <span className="row-sub">{r.message}</span>
              </span>
              <span className="row-go">How to fix <span aria-hidden="true">→</span></span>
            </button>
          ))}
        </Reveal>
      </Card>
    </>
  );
}

// ── Findings ─────────────────────────────────────────────────────────────────
function AcceptRiskForm({ account, result, onDone, onCancel }) {
  const [form, setForm] = useState({ justification: "", accepted_by: "", expires_at: "" });
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    try {
      await api.acceptRisk({
        account_id: account.id, check_id: result.check_id, resource_id: result.resource_id,
        justification: form.justification, accepted_by: form.accepted_by,
        expires_at: form.expires_at ? new Date(`${form.expires_at}T23:59:59Z`).toISOString() : null,
      });
      onDone();
    } catch (err) {
      setError(err.message);
      setBusy(false);
    }
  };
  const id = `accept-${result.id}`;
  return (
    <form onSubmit={submit} className="accept-form" aria-labelledby={`${id}-h`}>
      <h4 id={`${id}-h`} className="eyebrow">Accept this risk</h4>
      <p className="small muted">
        Accepting a risk records a business decision. The finding stays FAIL for compliance and is only left out of the adjusted score.
      </p>
      <label className="field">
        <span className="field-label">Justification <span className="muted">(at least 10 characters)</span></span>
        <textarea required minLength={10} maxLength={2000} className="input" rows={3}
          value={form.justification} onChange={e => setForm({ ...form, justification: e.target.value })} />
      </label>
      <div className="accept-row">
        <label className="field">
          <span className="field-label">Accepted by</span>
          <input required maxLength={128} className="input" value={form.accepted_by} autoComplete="name"
            onChange={e => setForm({ ...form, accepted_by: e.target.value })} />
        </label>
        <label className="field">
          <span className="field-label">Expires <span className="muted">(optional)</span></span>
          <input type="date" className="input" value={form.expires_at} onChange={e => setForm({ ...form, expires_at: e.target.value })} />
        </label>
        <div className="accept-actions">
          <Button type="submit" variant="primary" disabled={busy}>{busy ? "Saving…" : "Accept risk"}</Button>
          <Button onClick={onCancel}>Cancel</Button>
        </div>
      </div>
      {error && <p className="form-error" role="alert">{error}</p>}
    </form>
  );
}

function FindingDetail({ result, check, account, acceptance, onChanged }) {
  const [accepting, setAccepting] = useState(false);
  const [copied, setCopied] = useState(false);
  const root = useRef(null);
  useGSAP(() => {
    if (reducedMotion()) return;
    gsap.from(root.current, { height: 0, autoAlpha: 0, duration: UI_DURATION, ease: "power2.out", clearProps: "height,visibility,opacity" });
  }, { scope: root });
  const revoke = async () => {
    await api.revokeRisk(acceptance.id);
    onChanged();
  };
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(check.remediation_cli);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch { /* clipboard blocked: the text is still selectable */ }
  };
  return (
    <div ref={root} className="detail-wrap" id={`finding-detail-${result.id}`}>
      <div className="detail">
        <div className="detail-col">
          <h4 className="eyebrow">Result</h4>
          <p>{result.message}</p>
          <p className="mono-meta">{result.resource_type} · {result.resource_id} · {result.region}</p>
          {result.status === "ERROR" && (
            <Notice tone="error">This check could not be evaluated, so it is reported as ERROR, not PASS, and left out of the score.</Notice>
          )}
          {result.severity_reason && (
            <p className="sev-note">Severity adjusted from {check?.severity}: {result.severity_reason}</p>
          )}
          {check && (
            <>
              <h4 className="eyebrow">Why it matters</h4>
              <p>{check.rationale}</p>
            </>
          )}
        </div>
        {check && result.status === "FAIL" && (
          <div className="detail-col fix">
            <h4 className="eyebrow">How to fix it</h4>
            <p>{check.remediation_text}</p>
            {check.remediation_cli && (
              <div className="cli">
                <pre><code>{check.remediation_cli}</code></pre>
                <Button size="sm" onClick={copy} aria-label="Copy CLI command">{copied ? "Copied" : "Copy"}</Button>
                <span className="cs-sr-only" aria-live="polite">{copied ? "Command copied" : ""}</span>
              </div>
            )}
            <p className="fine">Advisory only. CloudSentry is read-only and never changes your account.</p>
            {check.references.length > 0 && (
              <ul className="refs">
                {check.references.map(ref => (
                  <li key={ref}><a href={ref} target="_blank" rel="noreferrer noopener">{ref}<span className="cs-sr-only"> (opens in a new tab)</span></a></li>
                ))}
              </ul>
            )}
          </div>
        )}
        <div className="detail-full chips">
          <span className="chip chip-id">{result.check_id}</span>
          {check?.mappings.map(m => (
            <span key={`${m.framework}-${m.control_id}`} className="chip" title={m.control_title}>
              {FRAMEWORK_SHORT[m.framework]} {m.control_id}
            </span>
          ))}
          {check?.cis_extension && <span className="fine">CloudSentry extension (no direct CIS control)</span>}
        </div>
        <details className="detail-full evidence">
          <summary>Evidence evaluated</summary>
          <pre>{JSON.stringify(result.evidence, null, 2)}</pre>
        </details>
        {result.status === "FAIL" && (
          <div className="detail-full">
            {acceptance ? (
              <div className="accepted">
                <p>Risk accepted by <b>{acceptance.accepted_by}</b> on {fmtDate(acceptance.accepted_at)}
                  {acceptance.expires_at ? `, expires ${fmtDate(acceptance.expires_at)}` : ""}: “{acceptance.justification}”</p>
                <Button onClick={revoke}>Revoke</Button>
              </div>
            ) : accepting ? (
              <AcceptRiskForm account={account} result={result} onCancel={() => setAccepting(false)}
                onDone={() => { setAccepting(false); onChanged(); }} />
            ) : (
              <Button onClick={() => setAccepting(true)}>Accept risk…</Button>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

function FilterGroup({ label, options, value, onChange, render }) {
  return (
    <div className="filter-group" role="group" aria-label={label}>
      <span className="filter-label" aria-hidden="true">{label}</span>
      {options.map(o => (
        <button key={o} type="button" className="pill" aria-pressed={value === o} onClick={() => onChange(o)}>
          {render ? render(o) : o}
        </button>
      ))}
    </div>
  );
}

function Findings({ data, account, severityOf, filters, setFilters, expanded, setExpanded, reload }) {
  const { results, checks, acceptances } = data;
  // Arriving from a priority finding: bring its expanded row into view.
  const arrivedAt = useRef(expanded);
  useGSAP(() => {
    if (arrivedAt.current == null) return;
    gsap.delayedCall(reducedMotion() ? 0 : 0.2, () => {
      const row = document.getElementById(`finding-${arrivedAt.current}`);
      if (row) {
        scrollToTarget(row, { offset: -72 });
        row.querySelector(".finding-head")?.focus({ preventScroll: true });
      }
    });
  });
  const acceptanceFor = (r) => acceptances.find(a => a.check_id === r.check_id && a.resource_id === r.resource_id);
  const categories = [...new Set(Object.values(checks).map(c => c.category))];

  const rows = useMemo(() => {
    const q = filters.q.trim().toLowerCase();
    return results
      .filter(r => filters.status === "ALL" || r.status === filters.status)
      .filter(r => filters.sev === "ALL" || severityOf(r) === filters.sev)
      .filter(r => filters.cat === "ALL" || r.category === filters.cat)
      .filter(r => {
        if (!q) return true;
        const controls = (checks[r.check_id]?.mappings || []).map(m => `${FRAMEWORK_SHORT[m.framework]} ${m.control_id}`).join(" ");
        return `${r.title} ${r.message} ${r.resource_id} ${r.check_id} ${r.region} ${controls}`.toLowerCase().includes(q);
      })
      .sort((a, b) => SEV_ORDER[severityOf(a)] - SEV_ORDER[severityOf(b)] || a.check_id.localeCompare(b.check_id));
  }, [results, checks, filters, severityOf]);

  const filtered = filters.status !== "ALL" || filters.sev !== "ALL" || filters.cat !== "ALL" || filters.q;

  return (
    <>
      <div className="filters">
        <label className="search">
          <span className="cs-sr-only">Search findings</span>
          <svg viewBox="0 0 16 16" aria-hidden="true"><circle cx="7" cy="7" r="5" /><path d="M11 11l3.5 3.5" /></svg>
          <input type="search" className="input" value={filters.q} onChange={e => setFilters({ ...filters, q: e.target.value })}
            placeholder="Search resource, region, CIS 2.1.4…" />
        </label>
        <FilterGroup label="Status" options={["ALL", "FAIL", "PASS", "ERROR", "NOT_APPLICABLE"]} value={filters.status}
          onChange={s => setFilters({ ...filters, status: s })}
          render={s => s === "ALL" ? "All" : <span className="cs-status" data-status={s}>{STATUS_LABEL[s]}</span>} />
        <FilterGroup label="Severity" options={["ALL", ...SEVERITIES]} value={filters.sev}
          onChange={s => setFilters({ ...filters, sev: s })}
          render={s => s === "ALL" ? "All" : <Badge sev={s} />} />
        <FilterGroup label="Area" options={["ALL", ...categories]} value={filters.cat}
          onChange={c => setFilters({ ...filters, cat: c })} render={c => c === "ALL" ? "All" : c} />
        <p className="filter-count" role="status">
          {rows.length} result{rows.length !== 1 ? "s" : ""}
          {filtered && <> · <button type="button" className="link-btn" onClick={() => setFilters({ status: "ALL", sev: "ALL", cat: "ALL", q: "" })}>Clear filters</button></>}
        </p>
      </div>

      {rows.length === 0 && (
        <div className="empty">
          <p className="empty-title">No results match these filters.</p>
          <p className="muted small">
            {filters.status === "FAIL" && !filters.q && filters.sev === "ALL" && filters.cat === "ALL"
              ? "Nothing failed in this scan. Check the ERROR count on the overview: unevaluated checks are not passes."
              : "Try another status, severity or area, or clear the search."}
          </p>
        </div>
      )}

      <Reveal limit={12} stagger={0.016} className="finding-list">
        {rows.map(r => {
          const open = expanded === r.id;
          const sev = severityOf(r);
          return (
            <article key={r.id} id={`finding-${r.id}`} className="finding" data-open={open ? "" : undefined}
              data-status={r.status} data-accepted={r.accepted ? "" : undefined}
              style={{ "--edge": r.status === "FAIL" ? SEV_COLOR[sev] : "var(--line-2)" }}>
              <h3 className="finding-h">
                <button type="button" className="finding-head" aria-expanded={open} aria-controls={open ? `finding-detail-${r.id}` : undefined}
                  onClick={() => setExpanded(open ? null : r.id)}>
                  <StatusText status={r.status} />
                  <Badge sev={sev} dim={r.status !== "FAIL"} />
                  <span className="row-main">
                    <span className="row-title">
                      {r.title}{r.accepted && <span className="tag-accepted">risk accepted</span>}
                    </span>
                    <span className="row-sub mono">{r.category} · {r.region} · {r.resource_id}</span>
                  </span>
                  <svg className="chev" viewBox="0 0 12 12" aria-hidden="true"><path d="M2 4l4 4 4-4" /></svg>
                </button>
              </h3>
              {open && <FindingDetail result={r} check={checks[r.check_id]} account={account} acceptance={acceptanceFor(r)} onChanged={reload} />}
            </article>
          );
        })}
      </Reveal>
    </>
  );
}

// ── Compliance ───────────────────────────────────────────────────────────────
function Compliance({ data }) {
  const { compliance } = data;
  const [active, setActive] = useState(compliance.frameworks[0]?.framework);
  const fw = compliance.frameworks.find(f => f.framework === active);
  return (
    <>
      <Notice tone="warn"><p><b>Technical indicators, not an audit.</b> {compliance.disclaimer}</p></Notice>
      <div className="fw-tiles" role="group" aria-label="Framework">
        {compliance.frameworks.map(f => {
          // Computed by the backend so the dashboard, HTML report and PDF always agree.
          const pct = f.score_percent;
          return (
            <button key={f.framework} type="button" className="fw-tile" aria-pressed={active === f.framework} onClick={() => setActive(f.framework)}>
              <span className="fw-name">{f.label}</span>
              <span className="fw-pct" style={{ color: scoreColor(pct) }}>
                <CountUp value={pct ?? "–"} suffix={pct == null ? "" : "%"} />
              </span>
              <ProgressBar value={pct ?? 0} color={scoreColor(pct)} label={`${f.label}: ${pct ?? 0}% of assessed controls passed`} />
              <span className="fine">of assessed controls passed</span>
              <span className="fw-states">
                {Object.entries(f.summary).filter(([, n]) => n > 0).map(([s, n]) => (
                  <span key={s} className="ctl" data-control={s}>{s} <b>{n}</b></span>
                ))}
              </span>
            </button>
          );
        })}
      </div>

      {fw && (
        <Card className="flush" as="section" aria-labelledby="fw-table-h">
          <h2 className="card-title pad" id="fw-table-h">{fw.label}: control mapping</h2>
          <div className="table-scroll" tabIndex={0} role="region" aria-labelledby="fw-table-h">
            <table className="table">
              <thead>
                <tr><th scope="col">Control</th><th scope="col">Title</th><th scope="col">Status</th><th scope="col">CloudSentry checks</th></tr>
              </thead>
              <tbody>
                {fw.controls.map(c => (
                  <tr key={c.control_id}>
                    <td className="mono nowrap">{c.control_id}</td>
                    <td>{c.title}</td>
                    <td className="nowrap"><span className="ctl" data-control={c.status}>{c.status}</span></td>
                    <td className="mono small muted">
                      {c.checks.length ? c.checks.map(ch => `${ch.check_id} (${STATUS_LABEL[ch.status] || ch.status})`).join(", ") : "–"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </>
  );
}

// ── Errors ───────────────────────────────────────────────────────────────────
function Errors({ data }) {
  if (data.errors.length === 0) {
    return (
      <div className="empty">
        <p className="empty-title"><span className="cs-status" data-status="PASS">PASS</span> Every AWS API call this scan needed succeeded.</p>
        <p className="muted small">No checks were left unevaluated.</p>
      </div>
    );
  }
  return (
    <>
      <Notice tone="error">
        <p>These API calls failed during collection, so the affected checks are reported as <span className="cs-status" data-status="ERROR">ERROR</span>, not PASS, and left out of the score.</p>
      </Notice>
      <Card className="flush" as="section" aria-labelledby="err-h">
        <h2 className="card-title pad" id="err-h">Failed API calls</h2>
        <div className="table-scroll" tabIndex={0} role="region" aria-labelledby="err-h">
          <table className="table">
            <thead>
              <tr><th scope="col">API call</th><th scope="col">Region</th><th scope="col">Cause</th><th scope="col">What to do</th><th scope="col">AWS error</th></tr>
            </thead>
            <tbody>
              {data.errors.map((e, i) => (
                <tr key={i}>
                  <td className="mono">{e.api_call}</td>
                  <td className="nowrap">{e.region}</td>
                  <td><span className="cs-status" data-status="ERROR">{e.cause}</span></td>
                  <td className="wide">{e.guidance}</td>
                  <td className="wide muted small">{e.error_code}: {e.message}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </>
  );
}

// ── Page ─────────────────────────────────────────────────────────────────────
// WAI-ARIA tabs: arrow keys, Home and End move between tabs; one indicator
// slides between them and follows label width changes.
function Tabs({ tabs, active, onChange }) {
  const bar = useRef(null);
  const line = useRef(null);
  const placed = useRef(false);
  const labels = tabs.map(t => t.label).join("|");

  useGSAP(() => {
    const place = (animate) => {
      const tab = bar.current?.querySelector('[aria-selected="true"]');
      if (!tab) return;
      const to = { x: tab.offsetLeft, width: tab.offsetWidth };
      if (animate && !reducedMotion()) gsap.to(line.current, { ...to, duration: 0.22, ease: "power3.out", overwrite: true });
      else gsap.set(line.current, { ...to, overwrite: true });
    };
    place(placed.current);
    placed.current = true;
    const observer = new ResizeObserver(() => place(false));
    observer.observe(bar.current);
    document.fonts?.ready.then(() => place(false));
    return () => observer.disconnect();
  }, { scope: bar, dependencies: [active, labels] });

  const onKeyDown = (e) => {
    const i = tabs.findIndex(t => t.id === active);
    const next = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[e.key];
    if (next == null) return;
    e.preventDefault();
    const t = tabs[(next + tabs.length) % tabs.length];
    onChange(t.id);
    bar.current.querySelector(`#tab-${t.id}`)?.focus();
  };

  return (
    <div ref={bar} className="tabs" role="tablist" aria-label="Scan views" onKeyDown={onKeyDown}>
      {tabs.map(t => (
        <button key={t.id} id={`tab-${t.id}`} type="button" role="tab" className="tab"
          aria-selected={active === t.id} aria-controls={`panel-${t.id}`} tabIndex={active === t.id ? 0 : -1}
          onClick={() => onChange(t.id)}>
          {t.label}{t.count != null && <span className="tab-count" data-kind={t.kind}>{t.count}</span>}
        </button>
      ))}
      <i ref={line} className="tabs-line" aria-hidden="true" />
    </div>
  );
}

function LoadingState() {
  return (
    <div className="state-loading" role="status">
      <ScanBeam />
      <p>Loading scan results…</p>
    </div>
  );
}

export default function Dashboard({ account, scan, onBack }) {
  const { data, error, reload } = useScanData(account, scan);
  const [tab, setTab] = useState("overview");
  const [filters, setFilters] = useState({ status: "FAIL", sev: "ALL", cat: "ALL", q: "" });
  const [expanded, setExpanded] = useState(null);
  const [report, setReport] = useState({ busy: false, error: null });

  const severityOf = useCallback(
    (r) => r.severity || data?.checks[r.check_id]?.severity || "Low",
    [data],
  );

  // Fetch first so an error (for example, a stopped backend) is shown instead of a broken download.
  const downloadPdf = async () => {
    setReport({ busy: true, error: null });
    try {
      const blob = await api.pdfReport(scan.id);
      const url = URL.createObjectURL(blob);
      const link = Object.assign(document.createElement("a"), { href: url, download: `cloudsentry-scan-${scan.id}.pdf` });
      document.body.append(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      setReport({ busy: false, error: null });
    } catch (err) {
      setReport({ busy: false, error: err.message });
    }
  };

  const showFindings = (sev, resultId) => {
    setFilters({ status: "FAIL", sev: sev || "ALL", cat: "ALL", q: "" });
    setExpanded(resultId ?? null);
    setTab("findings");
    scrollToTarget(0, { immediate: true });
  };

  const tabs = [
    { id: "overview", label: "Overview" },
    { id: "findings", label: "Findings", count: data ? data.summary.counts.FAIL : null, kind: "fail" },
    { id: "compliance", label: "Compliance" },
    { id: "errors", label: "Scan errors", count: data?.errors.length ? data.errors.length : null, kind: "error" },
  ];
  const score = data?.summary.posture_score;

  return (
    <div className="app">
      <a className="skip" href="#main">Skip to content</a>
      <header className="topbar">
        <div className="wrap topbar-in">
          <Brand />
          <dl className="scan-meta">
            <div><dt>Account</dt><dd><b>{account.display_name}</b> <span className="mono">{account.aws_account_id}</span></dd></div>
            <div><dt>Scan</dt><dd className="mono">#{scan.id} · {fmtDate(scan.finished_at)}</dd></div>
            {scan.status === "partial" && <div><dt className="cs-sr-only">Status</dt><dd><span className="cs-status" data-status="ERROR">partial</span></dd></div>}
          </dl>
          <div className="topbar-actions">
            <a href={api.reportPreviewUrl(scan.id)} target="_blank" rel="noopener noreferrer" className="btn btn-ghost">
              HTML report<span className="cs-sr-only"> (opens in a new tab)</span>
            </a>
            <Button variant="primary" onClick={downloadPdf} disabled={report.busy} aria-busy={report.busy}>
              {report.busy ? "Generating PDF…" : "Download PDF report"}
            </Button>
            <Button onClick={onBack}><span aria-hidden="true">←</span> Accounts</Button>
          </div>
        </div>
      </header>
      <div className="tabbar">
        <div className="scoreline" data-band={scoreBand(score)} aria-hidden="true">
          <i style={{ transform: `scaleX(${(score ?? 0) / 100})` }} />
        </div>
        <nav className="wrap tabs-wrap" aria-label="Scan">
          <Tabs tabs={tabs} active={tab} onChange={setTab} />
        </nav>
      </div>

      <main id="main" className="wrap main" tabIndex={-1}>
        {report.error && <Notice tone="danger" role="alert"><p>Report could not be generated: {report.error}</p></Notice>}
        {error && (
          <Notice tone="danger" role="alert" className="notice-row">
            <p><b>Scan results could not be loaded.</b> {error}</p>
            <Button onClick={reload}>Retry</Button>
          </Notice>
        )}
        {!data && !error && <LoadingState />}
        {data && (
          <div id={`panel-${tab}`} role="tabpanel" aria-labelledby={`tab-${tab}`} className="panel" key={tab}>
            {tab === "overview" && (
              <Overview data={data} severityOf={severityOf} onShowFindings={showFindings} onShowErrors={() => setTab("errors")} />
            )}
            {tab === "findings" && (
              <Findings data={data} account={account} severityOf={severityOf} filters={filters} setFilters={setFilters}
                expanded={expanded} setExpanded={setExpanded} reload={reload} />
            )}
            {tab === "compliance" && <Compliance data={data} />}
            {tab === "errors" && <Errors data={data} />}
          </div>
        )}
      </main>
    </div>
  );
}
