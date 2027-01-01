import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import { api, type AllowlistView, type EngineMeta, type TargetView } from './api';
import GrantsViewer from './GrantsViewer';
import { AllowlistBanner, ErrorAlert, WarningBanner, errorText } from './ui';
import {
  IconDatabase,
  IconLock,
  IconPlus,
  IconRefresh,
  IconTrash,
} from './icons';

interface TargetForm {
  name: string;
  engine: string;
  flavor: string;
  host: string;
  port: string;
  database: string;
  username: string;
  password: string;
  mode: 'default' | 'full';
  insecureSkipVerify: boolean;
}

const EMPTY_FORM: TargetForm = {
  name: '',
  engine: '',
  flavor: '',
  host: '',
  port: '',
  database: '',
  username: '',
  password: '',
  mode: 'default',
  insecureSkipVerify: false,
};

function engineMetaFor(engines: EngineMeta[], engine: string): EngineMeta | undefined {
  return engines.find((item) => item.engine === engine);
}

export default function TargetsView({ notify }: { notify: (message: string) => void }) {
  const [targets, setTargets] = useState<TargetView[]>([]);
  const [engines, setEngines] = useState<EngineMeta[]>([]);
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
    const [nextTargets, nextAllowlist, nextMeta] = await Promise.all([
      api.listTargets(),
      api.allowlist(),
      api.enginesMeta(),
    ]);
    setTargets(nextTargets);
    setAllowlist(nextAllowlist);
    setEngines(nextMeta.engines);
    return nextMeta.engines;
  }, []);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const [nextTargets, nextAllowlist, nextMeta] = await Promise.all([
          api.listTargets(),
          api.allowlist(),
          api.enginesMeta(),
        ]);
        if (cancelled) return;
        setTargets(nextTargets);
        setAllowlist(nextAllowlist);
        setEngines(nextMeta.engines);
        setForm((prev) => {
          if (nextMeta.engines.length === 0) return prev;
          if (prev.engine && nextMeta.engines.some((item) => item.engine === prev.engine)) {
            return prev;
          }
          const first = nextMeta.engines[0];
          return {
            ...prev,
            engine: first.engine,
            port: String(first.default_port ?? 3306),
          };
        });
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

  function onEngineChange(engine: string) {
    setForm((prev) => {
      const prevDefault = String(engineMetaFor(engines, prev.engine)?.default_port ?? '');
      const nextDefault = String(engineMetaFor(engines, engine)?.default_port ?? 3306);
      const port = prev.port === '' || prev.port === prevDefault ? nextDefault : prev.port;
      return { ...prev, engine, flavor: '', port };
    });
  }

  async function create(ev: FormEvent) {
    ev.preventDefault();
    setError('');
    const name = form.name.trim();
    const host = form.host.trim();
    const port = Number(form.port);
    if (!form.engine) {
      setError('Choose a scan engine from the engine metadata.');
      return;
    }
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
      mode: form.mode,
      username: form.username.trim(),
      tls: { insecure_skip_verify: form.insecureSkipVerify },
    };
    if (form.database.trim()) payload.database = form.database.trim();
    if (form.password) payload.password = form.password;
    setBusy(true);
    try {
      await api.createTarget(payload);
      const nextEngines = await refresh();
      const selected = engineMetaFor(nextEngines, form.engine);
      setForm({
        ...EMPTY_FORM,
        engine: form.engine,
        port: String(selected?.default_port ?? 3306),
      });
      notify(`Target ${name} created`);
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

  const selectedMeta = engineMetaFor(engines, form.engine);
  const flavorOptions = ['', ...(selectedMeta?.flavors ?? [])].filter(
    (value, index, list) => list.indexOf(value) === index,
  );
  const warnings = useMemo(() => {
    const unique = new Set<string>();
    for (const target of targets) {
      if (target.mode !== 'full') continue;
      const warning = engineMetaFor(engines, target.engine)?.read_write_credential_warning;
      if (warning) unique.add(warning);
    }
    return [...unique];
  }, [targets, engines]);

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
      {warnings.map((message) => (
        <WarningBanner key={message} message={message} />
      ))}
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
            <span>Use the onboarding form below to add an allowlisted target.</span>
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
                {targets.map((target) => {
                  const meta = engineMetaFor(engines, target.engine);
                  const fullWarning =
                    target.mode === 'full' ? (meta?.read_write_credential_warning ?? '') : '';
                  return (
                    <tr key={target.name}>
                      <td className="mono cell-nowrap">{target.name}</td>
                      <td>
                        <div className="tag-row">
                          <span className="tag tag-neutral">{target.engine}</span>
                          {target.flavor && <span className="tag tag-muted">{target.flavor}</span>}
                          <span className="tag tag-muted">{target.mode}</span>
                          {fullWarning && (
                            <span className="tag tag-warning" title={fullWarning}>
                              read-write credential
                            </span>
                          )}
                        </div>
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
                  );
                })}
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
              <select value={form.engine} onChange={(e) => onEngineChange(e.target.value)}>
                {engines.length === 0 && <option value="">Loading engines…</option>}
                {engines.map((item) => (
                  <option key={item.engine} value={item.engine}>
                    {item.engine}
                  </option>
                ))}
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
              <span>Scan mode</span>
              <select
                value={form.mode}
                onChange={(e) => setForm({ ...form, mode: e.target.value as TargetForm['mode'] })}
              >
                <option value="default">default · zero-DDL</option>
                <option value="full">full · opt-in Mode B</option>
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
            {form.mode === 'full' && selectedMeta?.read_write_credential_warning && (
              <div className="field-span">
                <WarningBanner message={selectedMeta.read_write_credential_warning} />
              </div>
            )}
            <div className="form-actions field-span">
              <button className="btn btn-primary" type="submit" disabled={busy || engines.length === 0}>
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
