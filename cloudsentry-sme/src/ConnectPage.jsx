import { useEffect, useState } from "react";
import { api, FINISHED } from "./api";
import { fmtDate, scoreColor } from "./theme";
import { Brand, Button, Card, Field, Notice, ProgressBar, Reveal, ScanBeam } from "./ui";

const SUGGESTED_REGIONS = ["ap-southeast-1", "ap-southeast-5", "us-east-1", "eu-west-1"];
const POLL_MS = 1500;

function RegionPicker({ value, onChange, available }) {
  const [draft, setDraft] = useState("");
  const add = (r) => {
    const region = r.trim();
    if (region && available.includes(region) && !value.includes(region)) onChange([...value, region]);
    setDraft("");
  };
  const suggested = SUGGESTED_REGIONS.filter(r => available.includes(r) && !value.includes(r));
  return (
    <div className="regions">
      <ul className="region-chips" aria-label="Selected regions">
        {value.map(r => (
          <li key={r} className="region-chip">
            {r}
            <button type="button" aria-label={`Remove ${r}`} onClick={() => onChange(value.filter(x => x !== r))}>×</button>
          </li>
        ))}
        {value.length === 0 && <li className="muted small">No regions selected</li>}
      </ul>
      <div className="region-add">
        <input list="aws-regions" className="input mono" value={draft} placeholder="e.g. ap-southeast-1" aria-label="Add a region"
          onChange={e => setDraft(e.target.value)}
          onKeyDown={e => { if (e.key === "Enter") { e.preventDefault(); add(draft); } }} />
        <Button onClick={() => add(draft)} disabled={!available.includes(draft.trim())}>Add</Button>
      </div>
      <datalist id="aws-regions">{available.map(r => <option key={r} value={r} />)}</datalist>
      {suggested.length > 0 && (
        <div className="region-suggest">
          <span className="fine">Suggested</span>
          {suggested.map(r => (
            <button key={r} type="button" className="pill pill-dashed" onClick={() => add(r)}>+ {r}</button>
          ))}
        </div>
      )}
    </div>
  );
}

function AddAccountForm({ profiles, regions, onCreated, onCancel }) {
  const [form, setForm] = useState({ display_name: "", profile_name: profiles[0] || "", default_regions: ["ap-southeast-1"].filter(r => regions.includes(r)) });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      onCreated(await api.createAccount(form));
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  if (profiles.length === 0) {
    return (
      <div className="empty empty-left">
        <p className="empty-title">No AWS profiles were found on this computer.</p>
        <p className="muted">Create one that uses a read-only role (<code>SecurityAudit</code> + <code>ViewOnlyAccess</code>), then reload this page:</p>
        <pre className="code-block"><code>aws configure sso --profile cloudsentry</code></pre>
      </div>
    );
  }

  return (
    <form onSubmit={submit} className="form">
      <Field label="Account name">
        <input required maxLength={64} className="input" value={form.display_name} placeholder="My SME Business"
          onChange={e => setForm({ ...form, display_name: e.target.value })} />
      </Field>
      <Field label="AWS profile" hint="Read from your local AWS configuration (~/.aws). CloudSentry never sees your keys.">
        <select className="input mono" value={form.profile_name} onChange={e => setForm({ ...form, profile_name: e.target.value })}>
          {profiles.map(p => <option key={p} value={p}>{p}</option>)}
        </select>
      </Field>
      <fieldset className="field">
        <legend className="field-label">Regions to scan</legend>
        <RegionPicker value={form.default_regions} available={regions}
          onChange={default_regions => setForm({ ...form, default_regions })} />
      </fieldset>
      {error && <Notice tone="danger" role="alert"><p>{error}</p></Notice>}
      <div className="form-actions">
        <Button type="submit" variant="primary" className="grow" aria-busy={busy}
          disabled={busy || !form.display_name || form.default_regions.length === 0}>
          {busy ? "Verifying identity…" : "Verify and add account"}
        </Button>
        {onCancel && <Button onClick={onCancel}>Cancel</Button>}
      </div>
    </form>
  );
}

function ScanProgress({ scan }) {
  return (
    <div className="scan-progress">
      <ScanBeam />
      <h2 className="sp-title">Scanning AWS account</h2>
      <p className="sp-msg" role="status" aria-live="polite">
        {scan.progress_message || (scan.status === "pending" ? "Waiting to start…" : "Starting…")}
      </p>
      <ProgressBar value={scan.progress} label="Scan progress" />
      <p className="sp-meta mono">
        <span>{scan.progress}%</span><span>regions {scan.regions.join(", ")}</span><span>read-only API calls only</span>
      </p>
    </div>
  );
}

function AccountRow({ account, onScan, onOpen, onDelete, busy }) {
  const [latest, setLatest] = useState(undefined);
  useEffect(() => {
    let alive = true;
    api.scans(account.id).then(scans => { if (alive) setLatest(scans.find(s => FINISHED.has(s.status)) || null); })
      .catch(() => { if (alive) setLatest(null); });
    return () => { alive = false; };
  }, [account.id]);

  return (
    <li className="account">
      <div className="account-main">
        <h3 className="account-name">{account.display_name}</h3>
        <p className="mono-meta">{account.aws_account_id} · profile {account.profile_name} · {account.default_regions.join(", ")}</p>
        {latest === undefined && <p className="fine">Checking last scan…</p>}
        {latest === null && <p className="fine">Not scanned yet</p>}
        {latest && (
          <p className="fine">
            Last scan {fmtDate(latest.finished_at)} ·{" "}
            {latest.status === "failed"
              ? <span className="cs-status" data-status="FAIL">scan failed</span>
              : <span className="nowrap">score <b className="mono" style={{ color: scoreColor(latest.posture_score) }}>{latest.posture_score ?? "n/a"}</b></span>}
            {latest.status === "partial" && <> · <span className="cs-status" data-status="ERROR">partial</span></>}
          </p>
        )}
      </div>
      <div className="account-actions">
        {latest && latest.status !== "failed" && <Button onClick={() => onOpen(account, latest)} disabled={busy}>View results</Button>}
        <Button variant="primary" onClick={() => onScan(account)} disabled={busy}>Scan now</Button>
        <Button variant="danger" size="icon" onClick={() => onDelete(account)} disabled={busy}
          aria-label={`Remove ${account.display_name}`} title="Remove account">
          <svg viewBox="0 0 12 12" aria-hidden="true"><path d="M2.5 2.5l7 7M9.5 2.5l-7 7" /></svg>
        </Button>
      </div>
    </li>
  );
}

export default function ConnectPage({ onOpenScan }) {
  const [init, setInit] = useState({ loading: true, error: null, profiles: [], regions: [], accounts: [] });
  const [adding, setAdding] = useState(false);
  const [scan, setScan] = useState(null);
  const [scanAccount, setScanAccount] = useState(null);
  const [error, setError] = useState(null);

  const load = async () => {
    try {
      const [, profiles, regions, accounts] = await Promise.all([api.health(), api.profiles(), api.regions(), api.accounts()]);
      setInit({ loading: false, error: null, profiles, regions, accounts });
      setAdding(accounts.length === 0);
    } catch (err) {
      setInit(s => ({ ...s, loading: false, error: err.message }));
    }
  };

  useEffect(() => { load(); }, []);

  // Poll the running scan until it finishes.
  useEffect(() => {
    if (!scan || FINISHED.has(scan.status)) return undefined;
    const timer = setTimeout(async () => {
      try {
        const next = await api.scan(scan.id);
        if (next.status === "completed" || next.status === "partial") onOpenScan(scanAccount, next);
        else setScan(next);
      } catch (err) {
        setError(err.message);
        setScan(null);
      }
    }, POLL_MS);
    return () => clearTimeout(timer);
  }, [scan, scanAccount, onOpenScan]);

  const startScan = async (account) => {
    setError(null);
    try {
      setScanAccount(account);
      setScan(await api.startScan(account.id));
    } catch (err) {
      setError(err.message);
    }
  };

  const removeAccount = async (account) => {
    if (!window.confirm(`Remove "${account.display_name}" and all of its stored scan results from CloudSentry? Nothing in AWS is changed.`)) return;
    try {
      await api.deleteAccount(account.id);
      await load();
    } catch (err) {
      setError(err.message);
    }
  };

  const running = scan && !FINISHED.has(scan.status);

  return (
    <div className="app connect">
      <main className="connect-in" id="main">
        <header className="connect-head">
          <Brand size={36} />
          <h1 className="connect-title">Read-only security checks for your AWS account.</h1>
          <p className="muted">32 checks across IAM, S3, EC2, CloudTrail, RDS and KMS, each mapped to CIS, NIST CSF and ISO 27001 controls.</p>
          <p className="fine">
            Mapped to CIS AWS Foundations v3.0.0 · NIST CSF 2.0 · ISO/IEC 27001:2022. Technical indicators, not an audit or certification.
          </p>
        </header>

        <Card className="connect-card">
          {/* First and always shown, so it never moves when the content below loads. */}
          <aside className="trust" aria-label="How CloudSentry connects">
            <p>CloudSentry connects through a <b>named AWS profile</b> on this computer. Access keys are never typed
              into or stored by this app. Use a role with only <code>SecurityAudit</code> and <code>ViewOnlyAccess</code>;
              CloudSentry also blocks any API call that is not read-only and never changes your account.</p>
          </aside>
          {init.loading && (
            <div className="state-loading" role="status">
              <ScanBeam compact />
              <p>Connecting to the CloudSentry backend…</p>
            </div>
          )}

          {!init.loading && init.error && (
            <div className="state-error" role="alert">
              <p className="empty-title">The CloudSentry backend is not reachable.</p>
              <p className="muted small">{init.error}</p>
              <p className="small">From the <code>backend</code> folder, run:</p>
              <pre className="code-block"><code>.venv\Scripts\python.exe -m cloudsentry</code></pre>
              <Button onClick={() => { setInit(s => ({ ...s, loading: true })); load(); }}>Retry</Button>
            </div>
          )}

          {!init.loading && !init.error && running && <ScanProgress scan={scan} />}

          {!init.loading && !init.error && !running && (
            <>
              {scan?.status === "failed" && (
                <Notice tone="danger" role="alert"><p><b>Scan failed:</b> {scan.failure_reason}</p></Notice>
              )}
              {error && <Notice tone="danger" role="alert"><p>{error}</p></Notice>}

              {init.accounts.length > 0 && !adding && (
                <section aria-labelledby="accounts-h">
                  <h2 className="card-title" id="accounts-h">AWS accounts</h2>
                  <Reveal as="ul" className="accounts">
                    {init.accounts.map(a => (
                      <AccountRow key={a.id} account={a} busy={Boolean(running)}
                        onScan={startScan} onOpen={onOpenScan} onDelete={removeAccount} />
                    ))}
                  </Reveal>
                  <Button onClick={() => setAdding(true)}>+ Add another account</Button>
                </section>
              )}

              {adding && (
                <section aria-labelledby="add-h">
                  <h2 className="card-title" id="add-h">Connect an AWS account</h2>
                  <AddAccountForm profiles={init.profiles} regions={init.regions}
                    onCancel={init.accounts.length ? () => setAdding(false) : null}
                    onCreated={async (account) => { setAdding(false); await load(); setAdding(false); startScan(account); }} />
                </section>
              )}

            </>
          )}

        </Card>
      </main>
    </div>
  );
}
