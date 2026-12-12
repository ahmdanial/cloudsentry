import { useId, useRef } from "react";
import { UI_DURATION, gsap, reducedMotion, useCountUp, useGSAP } from "./motion";
import { STATUS_LABEL, scoreBand, scoreColor } from "./theme";

// Severity: glyph + word + colour (styles in styles/tokens.css).
export function Badge({ sev, dim = false }) {
  if (!sev) return null;
  return <span className="cs-sev" data-sev={sev} data-dim={dim ? "" : undefined}>{sev}</span>;
}

// Result status: PASS ✓, FAIL ✕, ERROR ⊘ (hatched), N/A –.
export function StatusText({ status }) {
  return <span className="cs-status" data-status={status}>{STATUS_LABEL[status] || status}</span>;
}

// Staggers its direct children in on mount. Pass `onScroll` to wait until the
// block reaches the viewport. Inline opacity is left at its final value, because
// some children (risk-accepted findings) set their own opacity.
export function Reveal({ children, style, className, as = "div", y = 6, stagger = 0.02, duration = 0.24, delay = 0, limit = 24, onScroll = false }) {
  const ref = useRef(null);
  useGSAP(() => {
    if (reducedMotion()) return;
    const items = gsap.utils.toArray(ref.current.children).slice(0, limit);
    if (items.length === 0) return;
    gsap.from(items, {
      y, autoAlpha: 0, duration, stagger, delay, ease: "power2.out", clearProps: "transform",
      ...(onScroll ? { scrollTrigger: { trigger: ref.current, start: "top 98%", once: true } } : {}),
    });
  }, { scope: ref });
  const Tag = as;
  return <Tag ref={ref} style={style} className={className}>{children}</Tag>;
}

export function CountUp({ value, suffix = "" }) {
  const ref = useRef(null);
  useCountUp(ref, value, { suffix });
  return <span ref={ref} />;
}

// Half-circle instrument gauge with a needle.
export function ArcGauge({ value, size = 220, label }) {
  const shown = value == null ? 0 : Math.max(0, Math.min(100, value));
  const arcLen = Math.PI * 84;
  const arc = useRef(null);
  const needle = useRef(null);
  const number = useRef(null);

  useCountUp(number, value == null ? "–" : Math.round(value));
  useGSAP(() => {
    const to = { offset: arcLen * (1 - shown / 100), angle: -90 + (shown / 100) * 180 };
    if (reducedMotion()) {
      gsap.set(arc.current, { strokeDashoffset: to.offset });
      gsap.set(needle.current, { rotation: to.angle, svgOrigin: "100 100" });
      return;
    }
    gsap.fromTo(arc.current, { strokeDashoffset: arcLen }, { strokeDashoffset: to.offset, duration: UI_DURATION, ease: "power2.out" });
    gsap.fromTo(needle.current, { rotation: -90, svgOrigin: "100 100" }, { rotation: to.angle, svgOrigin: "100 100", duration: UI_DURATION, ease: "power2.out" });
  }, { dependencies: [shown, arcLen], revertOnUpdate: true });

  return (
    <div className="gauge" data-band={scoreBand(value)} style={{ maxWidth: size }}>
      <svg viewBox="0 0 200 112" role="img" aria-label={`Posture score ${value ?? "not available"} out of 100`}>
        <path className="gauge-track" d="M16 100A84 84 0 0 1 184 100" />
        <path ref={arc} className="gauge-arc" d="M16 100A84 84 0 0 1 184 100" strokeDasharray={arcLen} strokeDashoffset={arcLen * (1 - shown / 100)}
          style={{ stroke: scoreColor(value), opacity: value == null ? 0 : 1 }} />
        <g className="gauge-ticks"><path d="M16 100h10M174 100h10M100 16v10M40.6 40.6l7 7M159.4 40.6l-7 7" /></g>
        <line ref={needle} className="gauge-needle" x1="100" y1="100" x2="100" y2="30" opacity={value == null ? 0 : 1} />
        <circle className="gauge-pivot" cx="100" cy="100" r="4" />
      </svg>
      <div className="gauge-value" aria-hidden="true"><b ref={number} /><span>/100</span></div>
      {label && <div className="gauge-label">{label}</div>}
    </div>
  );
}

export function ProgressBar({ value, color, label, indeterminate = false }) {
  const pct = Math.max(0, Math.min(100, value));
  const fill = useRef(null);
  const previous = useRef(0);
  useGSAP(() => {
    if (reducedMotion() || indeterminate) return;
    gsap.fromTo(fill.current, { scaleX: previous.current / 100 }, {
      scaleX: pct / 100, duration: UI_DURATION, ease: "power2.out",
      onComplete: () => { previous.current = pct; },
    });
  }, { dependencies: [pct, indeterminate], revertOnUpdate: true });
  return (
    <div className="bar" role="progressbar" aria-valuenow={Math.round(pct)} aria-valuemin={0} aria-valuemax={100} aria-label={label}>
      <i ref={fill} style={{ transform: `scaleX(${pct / 100})`, background: color }} />
    </div>
  );
}

export function Card({ children, className = "", as = "div", ...rest }) {
  const Tag = as;
  return <Tag className={`card ${className}`} {...rest}>{children}</Tag>;
}

export function Button({ children, onClick, disabled, variant = "ghost", size, className = "", type = "button", ...rest }) {
  return (
    <button type={type} onClick={onClick} disabled={disabled}
      className={`btn btn-${variant}${size ? ` btn-${size}` : ""} ${className}`} {...rest}>{children}</button>
  );
}

// tone: info | danger | warn | error (hatched, for checks that returned ERROR)
export function Notice({ children, tone = "info", className = "", role }) {
  return <div className={`notice notice-${tone} ${className}`} role={role}>{children}</div>;
}

export function Field({ label, children, hint }) {
  return (
    <label className="field">
      <span className="field-label">{label}</span>
      {children}
      {hint && <span className="field-hint">{hint}</span>}
    </label>
  );
}

// A beam sweeping four lanes: the scan-in-progress and loading indicator.
// The real progress is always shown next to it as a bar and a message.
export function ScanBeam({ compact = false }) {
  const nodes = [[22, 18], [52, 18], [78, 18], [34, 38], [64, 38], [18, 58], [46, 58], [86, 58], [30, 78], [70, 78]];
  return (
    <svg className={`scanbeam${compact ? " is-compact" : ""}`} viewBox="0 0 100 92" aria-hidden="true">
      {[18, 38, 58, 78].map(y => <line key={y} x1="4" x2="96" y1={y} y2={y} className="scanbeam-lane" />)}
      {nodes.map(([x, y]) => <circle key={`${x}-${y}`} cx={x} cy={y} r="2.6" className="scanbeam-node" style={{ "--x": x }} />)}
      <rect className="scanbeam-beam" x="0" y="4" width="1.2" height="84" />
    </svg>
  );
}

// Cloud with a padlock: the CloudSentry mark (the landing page has it as branding/cloudsentry-mark.svg).
const LOCK_BODY = { x: 208, y: 283, width: 84, height: 59, rx: 9 };
const LOCK_SHACKLE = "M232 290 V268 A18 18 0 0 1 268 268 V290";

export function Logo({ size = 40 }) {
  const uid = useId().replace(/[^a-zA-Z0-9_-]/g, "");
  const grad = `lg${uid}`, mask = `lm${uid}`;
  return (
    <svg width={size} height={size} viewBox="112 111 280 280" aria-hidden="true">
      <defs>
        <linearGradient id={grad} x1="125" y1="160" x2="380" y2="342" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#00d4ff" />
          <stop offset="100%" stopColor="#7c3aed" />
        </linearGradient>
        <mask id={mask} maskUnits="userSpaceOnUse" x="0" y="0" width="500" height="500">
          <rect width="500" height="500" fill="#fff" />
          <rect {...LOCK_BODY} fill="#000" stroke="#000" strokeWidth={26} />
          <path d={LOCK_SHACKLE} fill="none" stroke="#000" strokeWidth={38} strokeLinecap="round" />
        </mask>
      </defs>
      <g fill={`url(#${grad})`} mask={`url(#${mask})`}>
        <circle cx={165} cy={275} r={40} />
        <circle cx={245} cy={228} r={68} />
        <circle cx={330} cy={265} r={50} />
        <rect x={165} y={240} width={165} height={75} />
      </g>
      <rect {...LOCK_BODY} fill={`url(#${grad})`} />
      <path d={LOCK_SHACKLE} fill="none" stroke={`url(#${grad})`} strokeWidth={12} />
    </svg>
  );
}

export function Brand({ size = 28 }) {
  return (
    <span className="brand">
      <Logo size={size} />
      <span className="brand-word">CloudSentry</span><span className="brand-tag">SME</span>
    </span>
  );
}
