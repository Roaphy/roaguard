import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { api, type AllowlistView, type TargetView } from './api';
import GrantsViewer from './GrantsViewer';
import { AllowlistBanner, ErrorAlert, errorText } from './ui';
import {
  IconDatabase,
  IconLock,
  IconPlus,
  IconRefresh,
  IconTrash,
} from './icons';

interface TargetForm {
  name: string;
  engine: 'mysql' | 'postgresql';
  flavor: string;
  host: string;
  port: string;
  database: string;
  username: string;
  password: string;
  insecureSkipVerify: boolean;
}

const EMPTY_FORM: TargetForm = {
  name: '',
  engine: 'mysql',
  flavor: '',
  host: '',
  port: '3306',
  database: '',
  username: '',
  password: '',
  insecureSkipVerify: false,
};

export default function TargetsView({ notify }: { notify: (message: string) => void }) {
  const [targets, setTargets] = useState<TargetView[]>([]);
  const [allowlist, setAllowlist] = useState<AllowlistView | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [form, setForm] = useState<TargetForm>(EMPTY_FORM);
  const [busy, setBusy] = useState(false);
  const [credTarget, setCredTarget] = useState('');
  const [credUser, setCredUser] = useState('');
  const [credPass, setCredPass] = useState('');
  const [credBusy, setCredBusy] = useState(false);

  const refresh = useCallback(async () => {
    const [nextTargets, nextAllowlist] = await Promise.all([api.listTargets(), api.allowlist()]);
    setTargets(nextTargets);
    setAllowlist(nextAllowlist);
  }, []);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const [nextTargets, nextAllowlist] = await Promise.all([api.listTargets(), api.allowlist()]);
        if (cancelled) return;
        setTargets(nextTargets);
        setAllowlist(nextAllowlist);
      } catch (err) {
        if (!cancelled) setError(errorText(err));
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  function onEngineChange(engine: TargetForm['engine']) {
    setForm((prev) => {
      const port =
        engine === 'postgresql' && (prev.port === '' || prev.port === '3306')
          ? '5432'
          : engine === 'mysql' && prev.port === '5432'
            ? '3306'
            : prev.port;
      return { ...prev, engine, flavor: '', port };
    });
  }

  async function create(ev: FormEvent) {
    ev.preventDefault();
    setError('');
    const name = form.name.trim();
    const host = form.host.trim();
    const port = Number(form.port);
    if (!name) {
      setError('Target name is required.');
      return;
    }
    if (!host) {
      setError('Host is required.');
      return;
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      setError('Port must be an integer between 1 and 65535.');
      return;
    }
    if (form.password && !form.username.trim()) {
      setError('Set a username before adding an initial password.');
      return;
    }
    const payload: Record<string, unknown> = {
      name,
      engine: form.engine,
      flavor: form.flavor,
      host,
      port,
      mode: 'default',
      username: form.username.trim(),
      tls: { insecure_skip_verify: form.insecureSkipVerify },
    };
    if (form.database.trim()) payload.database = form.database.trim();
    if (form.password) payload.password = form.password;
    setBusy(true);
    try {
      await api.createTarget(payload);
      setForm(EMPTY_FORM);
      notify(`Target ${name} created`);
      await refresh();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  async function saveCredential(ev: FormEvent) {
    ev.preventDefault();
    setError('');
    if (!credTarget) {
      setError('Choose a target before storing a credential.');
      return;
    }
    if (!credPass) {
      setError('Enter the write-only password to store.');
      return;
    }
    setCredBusy(true);
    try {
      await api.setCredential(credTarget, credPass, credUser.trim() || undefined);
      setCredPass('');
      notify('Credential stored (write-only; it is never returned)');
      await refresh();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setCredBusy(false);
    }
  }

  async function removeTarget(name: string) {
    if (!window.confirm(`Delete target "${name}" and its stored credential?`)) return;
    try {
      await api.deleteTarget(name);
      notify(`Target ${name} deleted`);
      if (credTarget === name) setCredTarget('');
      await refresh();
    } catch (err) {
      setError(errorText(err));
    }
  }

  const flavorOptions =
    form.engine === 'mysql' ? ['', 'mysql', 'percona', 'pxc'] : ['', 'postgresql'];

  return (
    <div className="page">
      <header className="page-head">
        <div>
          <span className="eyebrow">Inventory</span>
          <h2>Targets</h2>
          <p className="subtitle">
            Register database endpoints inside the admin-owned scope. Passwords are write-only and encrypted at rest.
          </p>
        </div>
        <div className="head-actions">
          <button type="button" className="btn btn-subtle" onClick={() => void refresh().catch((err) => setError(errorText(err)))}>
            <IconRefresh /> Refresh
          </button>
        </div>
      </header>

      {allowlist && <AllowlistBanner allowlist={allowlist} />}
      {error && <ErrorAlert message={error} />}

      <section className="panel">
        <div className="panel-head">
          <div>
            <span className="eyebrow">Registered endpoints</span>
            <h3>Target inventory</h3>
          </div>
          <span className="tag tag-neutral mono">{targets.length} target(s)</span>
        </div>
        {loading ? (
          <div className="empty-state">Loading targets…</div>
        ) : targets.length === 0 ? (
          <div className="empty-state">
            <IconDatabase width={22} height={22} />
            <strong>No targets registered</strong>
            <span>Use the onboarding form below to add an allowlisted MySQL or PostgreSQL target.</span>
          </div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Engine</th>
                  <th>Endpoint</th>
                  <th>Database</th>
                  <th>Username</th>
                  <th>Credential</th>
                  <th className="cell-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {targets.map((target) => (
                  <tr key={target.name}>
                    <td className="mono cell-nowrap">{target.name}</td>
                    <td>
                      <span className="tag tag-neutral">{target.engine}</span>
                      {target.flavor && <span className="tag tag-muted">{target.flavor}</span>}
                    </td>
                    <td className="mono cell-nowrap">
                      {target.host}:{target.port}
                    </td>
                    <td className="mono">{target.database || '—'}</td>
                    <td className="mono">{target.username || '—'}</td>
                    <td>
                      <span className={`tag ${target.credential.configured ? 'tag-configured' : 'tag-muted'}`}>
                        {target.credential.configured ? (
                          <>
                            <IconLock width={12} height={12} /> {target.credential.mode}
                          </>
                        ) : (
                          'none'
                        )}
                      </span>
                      {target.credential.ref && <span className="cell-sub mono">{target.credential.ref}</span>}
                    </td>
                    <td className="cell-right">
                      <button
                        type="button"
                        className="btn btn-subtle btn-sm"
                        onClick={() => void removeTarget(target.name)}
                        aria-label={`Delete target ${target.name}`}
                      >
                        <IconTrash /> Remove
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <div className="onboard-grid">
        <section className="panel">
          <div className="panel-head">
            <div>
              <span className="eyebrow">Onboarding</span>
              <h3>Add target</h3>
              <p className="panel-sub">
                Endpoint must fall inside the read-only allowlist. Add an initial credential now or attach one later.
              </p>
            </div>
            <span className="tag tag-neutral">Read-only scan</span>
          </div>
          <form className="form-grid" onSubmit={create}>
            <label className="field">
              <span>Target name</span>
              <input
                required
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
                placeholder="percona-prod-01"
                autoComplete="off"
              />
            </label>
            <label className="field">
              <span>Engine</span>
              <select
                value={form.engine}
                onChange={(e) => onEngineChange(e.target.value as TargetForm['engine'])}
              >
                <option value="mysql">mysql</option>
                <option value="postgresql">postgresql</option>
              </select>
            </label>
            <label className="field">
              <span>Flavor</span>
              <select value={form.flavor} onChange={(e) => setForm({ ...form, flavor: e.target.value })}>
                {flavorOptions.map((option) => (
                  <option key={option} value={option}>
                    {option || '(default)'}
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              <span>Host</span>
              <input
                required
                value={form.host}
                onChange={(e) => setForm({ ...form, host: e.target.value })}
                placeholder="127.0.0.1 or db.internal"
                autoComplete="off"
              />
            </label>
            <label className="field">
              <span>Port</span>
              <input
                type="number"
                min={1}
                max={65535}
                required
                value={form.port}
                onChange={(e) => setForm({ ...form, port: e.target.value })}
              />
            </label>
            <label className="field">
              <span>Database</span>
              <input
                value={form.database}
                onChange={(e) => setForm({ ...form, database: e.target.value })}
                placeholder={form.engine === 'postgresql' ? 'postgres' : 'optional'}
                autoComplete="off"
              />
            </label>
            <label className="field">
              <span>Username</span>
              <input
                value={form.username}
                onChange={(e) => setForm({ ...form, username: e.target.value })}
                placeholder="roaguard_scan"
                autoComplete="off"
              />
            </label>
            <label className="field">
              <span>Initial password (write-only)</span>
              <input
                type="password"
                value={form.password}
                onChange={(e) => setForm({ ...form, password: e.target.value })}
                placeholder="Optional encrypted credential"
                autoComplete="new-password"
              />
            </label>
            <div className="field field-span">
              <span className="field-label">Transport</span>
              <label className="checkbox-field">
                <input
                  type="checkbox"
                  checked={form.insecureSkipVerify}
                  onChange={(e) => setForm({ ...form, insecureSkipVerify: e.target.checked })}
                />
                <span>
                  Skip TLS certificate verification
                  <span className="field-help">Only for lab or self-signed targets. Prefer a trusted CA.</span>
                </span>
              </label>
            </div>
            <div className="form-actions field-span">
              <button className="btn btn-primary" type="submit" disabled={busy}>
                <IconPlus />
                <span>{busy ? 'Adding…' : 'Add target'}</span>
              </button>
            </div>
          </form>
        </section>

        <section className="panel">
          <div className="panel-head">
            <div>
              <span className="eyebrow">Write-only vault</span>
              <h3>Store credential</h3>
              <p className="panel-sub">
                Plaintext is sent once over this session and stored as AES-256-GCM ciphertext. The API never returns it.
              </p>
            </div>
            <span className="tag tag-neutral">Encrypted</span>
          </div>
          <form className="form-grid form-grid-single" onSubmit={saveCredential}>
            <label className="field">
              <span>Target</span>
              <select required value={credTarget} onChange={(e) => setCredTarget(e.target.value)}>
                <option value="">Select a target…</option>
                {targets.map((target) => (
                  <option key={target.name} value={target.name}>
                    {target.name}
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              <span>Username</span>
              <input
                value={credUser}
                onChange={(e) => setCredUser(e.target.value)}
                placeholder="Defaults to target username"
                autoComplete="off"
              />
            </label>
            <label className="field">
              <span>Password</span>
              <input
                type="password"
                required
                value={credPass}
                onChange={(e) => setCredPass(e.target.value)}
                placeholder="Write-only credential"
                autoComplete="new-password"
              />
            </label>
            <div className="form-actions">
              <button className="btn btn-primary" type="submit" disabled={credBusy || targets.length === 0}>
                <IconLock />
                <span>{credBusy ? 'Storing…' : 'Store credential'}</span>
              </button>
            </div>
          </form>
        </section>
      </div>

      <GrantsViewer />
    </div>
  );
}
