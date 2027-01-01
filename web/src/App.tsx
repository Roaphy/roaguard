import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  api,
  copyText,
  ApiError,
  type AllowlistView,
  type FindingView,
  type ReportView,
  type ScanView,
  type TargetView,
} from './api';
import {
  IconCopy,
  IconDownload,
  IconGrid,
  IconList,
  IconLock,
  IconScan,
  IconShield,
  IconTarget,
} from './icons';

type View = 'dashboard' | 'targets' | 'scans' | 'findings';

const DOMAINS_FALLBACK = ['tls', 'authentication', 'privileges', 'encryption'];

function errText(e: unknown): string {
  if (e instanceof ApiError) return e.message;
  if (e instanceof Error) return e.message;
  return String(e);
}

function severityRank(s: string): number {
  switch (s) {
    case 'critical':
      return 5;
    case 'high':
      return 4;
    case 'medium':
      return 3;
    case 'low':
      return 2;
    default:
      return 1;
  }
}

function statusPill(status: string) {
  return <span className={`pill st-${status}`}>{status}</span>;
}

/* ---------------- Auth gate ---------------- */

function AuthGate({ setupRequired, onAuthed }: { setupRequired: boolean; onAuthed: () => void }) {
  const [token, setToken] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function submit(ev: React.FormEvent) {
    ev.preventDefault();
    setBusy(true);
    setError('');
    try {
      if (setupRequired) {
        await api.setup(token.trim(), password);
      } else {
        await api.login('admin', password);
      }
      onAuthed();
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth-wrap">
      <div className="auth-card">
        <div className="row">
          <IconShield width={26} height={26} />
          <h1>RoaGuard Console</h1>
        </div>
        <p className="muted small">
          {setupRequired
            ? 'First-run setup: paste the one-time setup token printed by `roaguard serve` to stderr, then choose the admin password.'
            : 'Local single-admin console for the roaguard serve API. Credentials stay on this machine.'}
        </p>
        <form onSubmit={submit}>
          {setupRequired && (
            <label>
              Setup token
              <input value={token} onChange={(e) => setToken(e.target.value)} autoComplete="one-time-code" required />
            </label>
          )}
          <label>
            {setupRequired ? 'Admin password' : 'Password'}
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete={setupRequired ? 'new-password' : 'current-password'}
              required
            />
          </label>
          {error && <div className="error-text small">{error}</div>}
          <button className="btn btn-primary" disabled={busy} type="submit">
            <IconLock /> {busy ? 'Working…' : setupRequired ? 'Complete setup' : 'Log in'}
          </button>
        </form>
      </div>
    </div>
  );
}

/* ---------------- GRANT viewer ---------------- */

function GrantsViewer() {
  const [engine, setEngine] = useState('mysql');
  const [mode, setMode] = useState('default');
  const [script, setScript] = useState('');
  const [error, setError] = useState('');
  const [copied, setCopied] = useState(false);

  const load = useCallback(async () => {
    setError('');
    try {
      setScript(await api.grants(engine, mode));
    } catch (e) {
      setError(errText(e));
    }
  }, [engine, mode]);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="panel">
      <h3 style={{ marginTop: 0 }}>Least-privilege GRANT script (embedded, read-only)</h3>
      <div className="form-row">
        <label>
          Engine
          <select value={engine} onChange={(e) => setEngine(e.target.value)}>
            <option value="mysql">MySQL</option>
            <option value="percona">Percona</option>
            <option value="pxc">PXC</option>
            <option value="postgresql">PostgreSQL</option>
          </select>
        </label>
        <label>
          Mode
          <select value={mode} onChange={(e) => setMode(e.target.value)}>
            <option value="default">default (zero-DDL)</option>
            <option value="full">full (opt-in Mode B)</option>
          </select>
        </label>
        <button
          className="btn"
          onClick={async () => {
            setCopied(await copyText(script));
          }}
        >
          <IconCopy /> {copied ? 'Copied' : 'Copy SQL'}
        </button>
      </div>
      {error && <p className="error-text small">{error}</p>}
      <pre className="code">{script || 'Loading…'}</pre>
    </div>
  );
}

/* ---------------- Targets ---------------- */

function TargetsView({ notify }: { notify: (msg: string) => void }) {
  const [targets, setTargets] = useState<TargetView[]>([]);
  const [allowlist, setAllowlist] = useState<AllowlistView | null>(null);
  const [error, setError] = useState('');
  const [form, setForm] = useState({
    name: '',
    engine: 'mysql',
    flavor: '',
    host: '',
    port: 3306,
    database: '',
    username: '',
  });
  const [credTarget, setCredTarget] = useState('');
  const [credUser, setCredUser] = useState('');
  const [credPass, setCredPass] = useState('');


  const refresh = useCallback(async () => {
    try {
      const [t, a] = await Promise.all([api.listTargets(), api.allowlist()]);
      setTargets(t);
      setAllowlist(a);
      setError('');
    } catch (e) {
      setError(errText(e));
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  async function create(ev: React.FormEvent) {
    ev.preventDefault();
    try {
      await api.createTarget({ ...form, mode: 'default', port: Number(form.port) });
      notify(`Target ${form.name} created`);
      await refresh();
    } catch (e) {
      setError(errText(e));
    }
  }

  async function setCred(ev: React.FormEvent) {
    ev.preventDefault();
    try {
      await api.setCredential(credTarget, credPass, credUser || undefined);
      setCredPass('');
      notify('Credential stored (write-only; it is never returned)');
      await refresh();
    } catch (e) {
      setError(errText(e));
    }
  }

  return (
    <div className="grid">
      <div>
        <h2>Targets</h2>
        <p className="muted small">Database targets in the local console inventory. Passwords are write-only and encrypted at rest.</p>
      </div>
      {allowlist && (
        <div className="banner">
          <IconShield />
          <div>
            <strong>Read-only allowlist boundary</strong>{' '}
            <span className="muted">
              {allowlist.summary}. Managed on disk in <code>allowlist.yaml</code> — the console cannot edit CIDRs, hosts,
              or ports, and every save/scan is re-checked against it.
            </span>
            <div className="small muted">
              CIDRs: {allowlist.allowed_cidrs.join(', ') || '—'} · Hosts: {allowlist.allowed_hosts.join(', ') || '—'} ·
              Ports: {allowlist.allowed_ports.join(', ')}
            </div>
          </div>
        </div>
      )}
      {error && <p className="error-text small">{error}</p>}
      <div className="panel">
        <table>
          <thead>
            <tr>
              <th>Name</th>
              <th>Engine</th>
              <th>Host:port</th>
              <th>User</th>
              <th>Credential</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {targets.map((t) => (
              <tr key={t.name}>
                <td>{t.name}</td>
                <td>
                  {t.engine}
                  {t.flavor ? ` (${t.flavor})` : ''}
                </td>
                <td>
                  {t.host}:{t.port}
                  {t.database ? ` / ${t.database}` : ''}
                </td>
                <td>{t.username || '—'}</td>
                <td>
                  <span className="pill">
                    {t.credential.configured ? `${t.credential.mode}${t.credential.ref ? ': ' + t.credential.ref : ''}` : 'none'}
                  </span>
                </td>
                <td>
                  <button
                    className="btn btn-danger"
                    onClick={async () => {
                      try {
                        await api.deleteTarget(t.name);
                        notify(`Target ${t.name} deleted`);
                        await refresh();
                      } catch (e) {
                        setError(errText(e));
                      }
                    }}
                  >
                    Delete
                  </button>
                </td>
              </tr>
            ))}
            {targets.length === 0 && (
              <tr>
                <td colSpan={6} className="muted">
                  No targets yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      <div className="panel">
        <h3 style={{ marginTop: 0 }}>Add target</h3>
        <form className="form-row" onSubmit={create}>
          <label>Name<input required value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></label>
          <label>
            Engine
            <select value={form.engine} onChange={(e) => setForm({ ...form, engine: e.target.value })}>
              <option value="mysql">mysql</option>
              <option value="postgresql">postgresql</option>
            </select>
          </label>
          <label>
            Flavor
            <select value={form.flavor} onChange={(e) => setForm({ ...form, flavor: e.target.value })}>
              <option value="">(default)</option>
              <option value="mysql">mysql</option>
              <option value="percona">percona</option>
              <option value="pxc">pxc</option>
              <option value="postgresql">postgresql</option>
            </select>
          </label>
          <label>Host<input required value={form.host} onChange={(e) => setForm({ ...form, host: e.target.value })} /></label>
          <label>Port<input type="number" required value={form.port} onChange={(e) => setForm({ ...form, port: Number(e.target.value) })} /></label>
          <label>Database<input value={form.database} onChange={(e) => setForm({ ...form, database: e.target.value })} /></label>
          <label>Username<input value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} /></label>
          <button className="btn btn-primary" type="submit">Add target</button>
        </form>
      </div>

      <div className="panel">
        <h3 style={{ marginTop: 0 }}>Set stored credential (write-only)</h3>
        <p className="small muted">
          Encrypted with AES-256-GCM outside SQLite when a server key is configured. The console never reads it back.
        </p>
        <form className="form-row" onSubmit={setCred}>
          <label>
            Target
            <select required value={credTarget} onChange={(e) => setCredTarget(e.target.value)}>
              <option value="">Select…</option>
              {targets.map((t) => (
                <option key={t.name} value={t.name}>{t.name}</option>
              ))}
            </select>
          </label>
          <label>Username<input value={credUser} onChange={(e) => setCredUser(e.target.value)} placeholder="defaults to target username" /></label>
          <label>Password<input type="password" required value={credPass} onChange={(e) => setCredPass(e.target.value)} autoComplete="new-password" /></label>
          <button className="btn btn-primary" type="submit">Store credential</button>
        </form>
      </div>

      <GrantsViewer />
    </div>
  );
}

/* ---------------- Scans ---------------- */

interface ScanEventLine {
  seq: number;
  type: string;
  target?: string;
  check_id?: string;
  status?: string;
  time?: string;
}

function ScansView({ notify }: { notify: (m: string) => void }) {
  const [targets, setTargets] = useState<TargetView[]>([]);
  const [scans, setScans] = useState<ScanView[]>([]);
  const [selected, setSelected] = useState<Record<string, boolean>>({});
  const [activeID, setActiveID] = useState('');
  const [events, setEvents] = useState<ScanEventLine[]>([]);
  const [error, setError] = useState('');
  const sourceRef = useRef<EventSource | null>(null);

  const refresh = useCallback(async () => {
    try {
      const [t, s] = await Promise.all([api.listTargets(), api.listScans()]);
      setTargets(t);
      setScans(s);
    } catch (e) {
      setError(errText(e));
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    return () => {
      sourceRef.current?.close();
    };
  }, []);

  function watchScan(id: string) {
    sourceRef.current?.close();
    setActiveID(id);
    setEvents([]);
    const src = new EventSource(`/api/v1/scans/${encodeURIComponent(id)}/events`, { withCredentials: true });
    sourceRef.current = src;
    const on = (type: string) => (ev: MessageEvent) => {
      try {
        const data = JSON.parse(String(ev.data)) as ScanEventLine;
        setEvents((prev) => [...prev.slice(-299), { ...data, type: data.type || type }]);
        if (type === 'scan.completed' || type === 'scan.error') {
          src.close();
          void refresh();
        }
      } catch {
        /* ignore malformed frames */
      }
    };
    for (const t of ['scan.started', 'target.started', 'target.progress', 'target.completed', 'scan.completed', 'scan.error']) {
      src.addEventListener(t, on(t));
    }
    src.onerror = () => {
      // EventSource auto-reconnects with Last-Event-ID; nothing to do here.
    };
  }

  async function start() {
    const chosen = Object.keys(selected).filter((k) => selected[k]);
    if (chosen.length === 0) {
      setError('Select at least one target.');
      return;
    }
    try {
      const job = await api.startScan(chosen);
      notify(`Scan ${job.scan_id} started`);
      watchScan(job.scan_id);
      await refresh();
    } catch (e) {
      setError(errText(e));
    }
  }

  return (
    <div className="grid">
      <div>
        <h2>Scans</h2>
        <p className="muted small">Launch read-only scans and watch live per-check progress over SSE.</p>
      </div>
      {error && <p className="error-text small">{error}</p>}
      <div className="panel">
        <h3 style={{ marginTop: 0 }}>Launch scan</h3>
        <div className="row">
          {targets.map((t) => (
            <label key={t.name} className="row small">
              <input
                type="checkbox"
                checked={!!selected[t.name]}
                onChange={(e) => setSelected({ ...selected, [t.name]: e.target.checked })}
              />
              {t.name}
            </label>
          ))}
          {targets.length === 0 && <span className="muted small">No targets — add one on the Targets screen.</span>}
          <button className="btn btn-primary" onClick={start} disabled={targets.length === 0}>
            <IconScan /> Start scan
          </button>
        </div>
      </div>

      <div className="panel">
        <h3 style={{ marginTop: 0 }}>Live stream {activeID ? `· ${activeID}` : ''}</h3>
        {events.length === 0 ? (
          <p className="muted small">No stream yet. Start a scan or pick a running scan below.</p>
        ) : (
          <div className="timeline">
            {events.map((e) => (
              <div className="ev" key={e.seq}>
                <span className="pill">{e.type}</span>
                {e.target && <span>{e.target}</span>}
                {e.check_id && <span className="muted">{e.check_id}</span>}
                {e.status && statusPill(e.status)}
                <span className="muted small grow" />
                <span className="muted small">#{e.seq}</span>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="panel">
        <h3 style={{ marginTop: 0 }}>Scan history</h3>
        <table>
          <thead>
            <tr>
              <th>Scan</th>
              <th>Status</th>
              <th>Targets</th>
              <th>Started</th>
              <th>Findings</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {scans.map((s) => (
              <tr key={s.scan_id}>
                <td>{s.scan_id}</td>
                <td>{statusPill(s.status === 'completed' ? 'PASS' : s.status === 'running' ? 'SKIPPED' : 'ERROR')}<span className="muted small"> {s.status}</span></td>
                <td>{s.targets.join(', ')}</td>
                <td>{s.started_at ? new Date(s.started_at).toLocaleString() : '—'}</td>
                <td>{s.findings ?? s.counts ? Object.values(s.counts ?? {}).reduce((a, b) => a + b, 0) : '—'}</td>
                <td>
                  <button className="btn" onClick={() => watchScan(s.scan_id)}>Watch</button>
                </td>
              </tr>
            ))}
            {scans.length === 0 && (
              <tr>
                <td colSpan={6} className="muted">No scans yet.</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/* ---------------- Dashboard + risk map ---------------- */

function latestCompleted(scans: ScanView[]): ScanView | undefined {
  return scans.find((s) => s.status === 'completed') ?? scans[0];
}

const STATUS_ORDER: Record<string, number> = { FAIL: 4, ERROR: 3, MANUAL: 2, SKIPPED: 1, PASS: 0 };

function DashboardView({ go }: { go: (v: View) => void }) {
  const [scans, setScans] = useState<ScanView[]>([]);
  const [report, setReport] = useState<ReportView | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    (async () => {
      try {
        const s = await api.listScans();
        setScans(s);
        const latest = latestCompleted(s);
        if (latest) setReport(await api.reportJSON(latest.scan_id));
      } catch (e) {
        setError(errText(e));
      }
    })();
  }, []);

  const latest = latestCompleted(scans);
  const counts = latest?.counts ?? { pass: 0, fail: 0, manual: 0, skipped: 0, error: 0 };

  const risk = useMemo(() => {
    const domains = new Set<string>(DOMAINS_FALLBACK);
    const cells = new Map<string, FindingView>();
    const targetNames = new Set<string>();
    for (const f of report?.findings ?? []) {
      domains.add(f.domain);
      targetNames.add(f.target);
      const key = `${f.target}|${f.domain}`;
      const cur = cells.get(key);
      if (!cur || STATUS_ORDER[f.status] > STATUS_ORDER[cur.status] || severityRank(f.severity) > severityRank(cur.severity)) {
        cells.set(key, f);
      }
    }
    for (const t of report?.targets ?? []) targetNames.add(t.name);
    return { domains: [...domains].sort(), targets: [...targetNames].sort(), cells };
  }, [report]);

  return (
    <div className="grid">
      <div>
        <h2>Posture dashboard</h2>
        <p className="muted small">
          {latest ? `Latest completed scan ${latest.scan_id}` : 'No scans yet — launch one from the Scans screen.'}
        </p>
      </div>
      {error && <p className="error-text small">{error}</p>}
      <div className="grid cards">
        {(
          [
            ['PASS', counts.pass],
            ['FAIL', counts.fail],
            ['MANUAL', counts.manual],
            ['SKIPPED', counts.skipped],
            ['ERROR', counts.error],
          ] as const
        ).map(([label, n]) => (
          <div className="stat-card" key={label}>
            <div className="n">{n}</div>
            <div className="label">{label}</div>
            <div style={{ marginTop: 6 }}>{statusPill(label)}</div>
          </div>
        ))}
      </div>

      <div className="panel">
        <h3 style={{ marginTop: 0 }}>Target × domain risk map</h3>
        <p className="muted small">Worst status per target and audit domain for the latest scan. The table is the accessible equivalent of the color grid.</p>
        {risk.targets.length === 0 ? (
          <p className="muted small">No findings to map yet.</p>
        ) : (
          <table className="risk-table">
            <thead>
              <tr>
                <th>Target</th>
                {risk.domains.map((d) => (
                  <th key={d} className="cell">{d}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {risk.targets.map((tn) => (
                <tr key={tn}>
                  <td>{tn}</td>
                  {risk.domains.map((d) => {
                    const f = risk.cells.get(`${tn}|${d}`);
                    if (!f) return <td key={d} className="cell cell-none">—</td>;
                    return (
                      <td key={d} className={`cell cell-${f.status.toLowerCase()}`}>
                        {f.status}
                        <div className="small muted">{f.severity}</div>
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="panel">
        <h3 style={{ marginTop: 0 }}>Recent scans</h3>
        <table>
          <thead>
            <tr><th>Scan</th><th>Status</th><th>Targets</th><th>Started</th></tr>
          </thead>
          <tbody>
            {scans.slice(0, 8).map((s) => (
              <tr key={s.scan_id}>
                <td>{s.scan_id}</td>
                <td>{s.status}</td>
                <td>{s.targets.join(', ')}</td>
                <td>{s.started_at ? new Date(s.started_at).toLocaleString() : '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <div className="row" style={{ marginTop: 10 }}>
          <button className="btn" onClick={() => go('scans')}><IconScan /> Open scans</button>
          <button className="btn" onClick={() => go('findings')}><IconList /> Findings workbench</button>
        </div>
      </div>
    </div>
  );
}

/* ---------------- Findings workbench ---------------- */

function FindingsView({ notify }: { notify: (m: string) => void }) {
  const [scans, setScans] = useState<ScanView[]>([]);
  const [scanID, setScanID] = useState('');
  const [report, setReport] = useState<ReportView | null>(null);
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [domain, setDomain] = useState('');
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState<FindingView | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    (async () => {
      try {
        const s = await api.listScans();
        setScans(s);
        const latest = latestCompleted(s);
        if (latest) setScanID(latest.scan_id);
      } catch (e) {
        setError(errText(e));
      }
    })();
  }, []);

  useEffect(() => {
    if (!scanID) return;
    (async () => {
      try {
        setReport(await api.reportJSON(scanID));
        setSelected(null);
        setError('');
      } catch (e) {
        setError(errText(e));
      }
    })();
  }, [scanID]);

  const findings = useMemo(() => {
    const all = report?.findings ?? [];
    return all.filter(
      (f) =>
        (!severity || f.severity === severity) &&
        (!status || f.status === status) &&
        (!domain || f.domain === domain) &&
        (!query ||
          `${f.check_id} ${f.target} ${f.title} ${f.reason ?? ''}`.toLowerCase().includes(query.toLowerCase())),
    );
  }, [report, severity, status, domain, query]);

  const domains = useMemo(
    () => [...new Set((report?.findings ?? []).map((f) => f.domain))].sort(),
    [report],
  );

  return (
    <div className="grid">
      <div>
        <h2>Findings &amp; remediation</h2>
        <p className="muted small">Redacted evidence only, rendered as text. Copy remediation SQL/commands straight into your change process.</p>
      </div>
      {error && <p className="error-text small">{error}</p>}
      <div className="panel">
        <div className="form-row">
          <label>
            Scan
            <select value={scanID} onChange={(e) => setScanID(e.target.value)}>
              {scans.map((s) => (
                <option key={s.scan_id} value={s.scan_id}>
                  {s.scan_id} ({s.status})
                </option>
              ))}
            </select>
          </label>
          <label>
            Severity
            <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
              <option value="">any</option>
              <option value="critical">critical</option>
              <option value="high">high</option>
              <option value="medium">medium</option>
              <option value="low">low</option>
              <option value="info">info</option>
            </select>
          </label>
          <label>
            Status
            <select value={status} onChange={(e) => setStatus(e.target.value)}>
              <option value="">any</option>
              <option value="PASS">PASS</option>
              <option value="FAIL">FAIL</option>
              <option value="MANUAL">MANUAL</option>
              <option value="SKIPPED">SKIPPED</option>
              <option value="ERROR">ERROR</option>
            </select>
          </label>
          <label>
            Domain
            <select value={domain} onChange={(e) => setDomain(e.target.value)}>
              <option value="">any</option>
              {domains.map((d) => (
                <option key={d} value={d}>{d}</option>
              ))}
            </select>
          </label>
          <label>
            Search
            <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="check, target, title…" />
          </label>
        </div>
        <div className="row" style={{ marginTop: 12 }}>
          <span className="muted small">{findings.length} finding(s)</span>
          <span className="grow" />
          {(['html', 'json', 'sarif'] as const).map((f) => (
            <button
              key={f}
              className="btn"
              disabled={!scanID}
              onClick={async () => {
                try {
                  await api.downloadReport(scanID, f);
                  notify(`${f.toUpperCase()} report downloaded`);
                } catch (e) {
                  setError(errText(e));
                }
              }}
            >
              <IconDownload /> {f.toUpperCase()}
            </button>
          ))}
        </div>
      </div>

      <div className="panel">
        <table>
          <thead>
            <tr>
              <th>Status</th>
              <th>Severity</th>
              <th>Check</th>
              <th>Target</th>
              <th>Domain</th>
              <th>Title</th>
            </tr>
          </thead>
          <tbody>
            {findings.map((f, i) => (
              <tr key={`${f.check_id}-${f.target}-${i}`} onClick={() => setSelected(f)} style={{ cursor: 'pointer' }}>
                <td>{statusPill(f.status)}</td>
                <td className={`sev-${f.severity}`}>{f.severity}</td>
                <td>{f.check_id}</td>
                <td>{f.target}</td>
                <td>{f.domain}</td>
                <td>{f.title}</td>
              </tr>
            ))}
            {findings.length === 0 && (
              <tr>
                <td colSpan={6} className="muted">No findings match the filters.</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {selected && (
        <div className="drawer" role="region" aria-label="Finding detail">
          <div className="row">
            <strong>{selected.check_id}</strong>
            {statusPill(selected.status)}
            <span className={`sev-${selected.severity}`}>{selected.severity}</span>
            <span className="muted">
              {selected.target} · {selected.domain} · {selected.title}
            </span>
            <span className="grow" />
            <button className="btn" onClick={() => setSelected(null)}>Close</button>
          </div>
          {selected.reason && <div>{selected.reason}</div>}
          {selected.error_class && <div className="small muted">error_class: {selected.error_class}</div>}
          <div>
            <div className="row">
              <strong>Remediation</strong>
              <button
                className="btn"
                onClick={async () => {
                  notify((await copyText(selected.remediation)) ? 'Remediation copied' : 'Copy failed');
                }}
              >
                <IconCopy /> Copy
              </button>
            </div>
            <pre className="code">{selected.remediation}</pre>
          </div>
          {selected.redacted_evidence && selected.redacted_evidence.length > 0 && (
            <div>
              <strong>Redacted evidence</strong>
              <pre className="code">{JSON.stringify(selected.redacted_evidence, null, 2)}</pre>
            </div>
          )}
          {selected.references && selected.references.length > 0 && (
            <div className="small">
              References:{' '}
              {selected.references.map((r, i) => (
                <span key={i}>
                  <a href={r} target="_blank" rel="noopener noreferrer">{r}</a>{' '}
                </span>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

/* ---------------- Shell ---------------- */

export default function App() {
  const [view, setView] = useState<View>('dashboard');
  const [authed, setAuthed] = useState<boolean | null>(null);
  const [setupRequired, setSetupRequired] = useState(false);
  const [toast, setToast] = useState('');

  const notify = useCallback((msg: string) => {
    setToast(msg);
    window.setTimeout(() => setToast(''), 3500);
  }, []);

  const boot = useCallback(async () => {
    try {
      const st = await api.status();
      setSetupRequired(st.setup_required);
      if (st.authenticated) {
        try {
          await api.session();
        } catch {
          /* cookie may be stale; session endpoint failure is non-fatal here */
        }
        setAuthed(true);
      } else {
        setAuthed(false);
      }
    } catch {
      setAuthed(false);
    }
  }, []);

  useEffect(() => {
    void boot();
  }, [boot]);

  if (authed === null) {
    return (
      <div className="auth-wrap">
        <p className="muted">Connecting to roaguard serve…</p>
      </div>
    );
  }

  if (!authed) {
    return <AuthGate setupRequired={setupRequired} onAuthed={() => setAuthed(true)} />;
  }

  const nav: Array<{ id: View; label: string; icon: React.ReactNode }> = [
    { id: 'dashboard', label: 'Dashboard', icon: <IconGrid /> },
    { id: 'targets', label: 'Targets', icon: <IconTarget /> },
    { id: 'scans', label: 'Scans', icon: <IconScan /> },
    { id: 'findings', label: 'Findings', icon: <IconList /> },
  ];

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <IconShield width={20} height={20} /> RoaGuard
        </div>
        {nav.map((n) => (
          <button key={n.id} className={`nav-btn ${view === n.id ? 'active' : ''}`} onClick={() => setView(n.id)}>
            {n.icon}
            {n.label}
          </button>
        ))}
        <div className="spacer" />
        <button
          className="nav-btn"
          onClick={async () => {
            try {
              await api.logout();
            } catch {
              /* session may already be gone */
            }
            setAuthed(false);
          }}
        >
          <IconLock /> Log out
        </button>
        <p className="small muted" style={{ padding: '0 8px' }}>
          Read-only console · allowlist managed on disk
        </p>
      </aside>
      <main className="main">
        {view === 'dashboard' && <DashboardView go={setView} />}
        {view === 'targets' && <TargetsView notify={notify} />}
        {view === 'scans' && <ScansView notify={notify} />}
        {view === 'findings' && <FindingsView notify={notify} />}
      </main>
      {toast && (
        <div
          className="panel"
          style={{ position: 'fixed', right: 18, bottom: 18, zIndex: 50, borderColor: 'var(--pass)' }}
          role="status"
        >
          {toast}
        </div>
      )}
    </div>
  );
}
