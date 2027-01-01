import { useEffect, useState } from 'react';
import { api, type EngineMeta } from './api';
import { CopyButton, ErrorAlert, WarningBanner, errorText } from './ui';
import { IconTerminal } from './icons';

const ENGINE_LABELS: Record<string, string> = {
  mysql: 'MySQL',
  postgresql: 'PostgreSQL',
  mariadb: 'MariaDB',
  proxysql: 'ProxySQL',
};

const MODE_LABELS: Record<string, string> = {
  default: 'default · zero-DDL',
  full: 'full · opt-in Mode B',
};

export default function GrantsViewer() {
  const [engines, setEngines] = useState<EngineMeta[]>([]);
  const [engine, setEngine] = useState('');
  const [mode, setMode] = useState('default');
  const [script, setScript] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    let cancelled = false;
    api
      .enginesMeta()
      .then((meta) => {
        if (cancelled) return;
        setEngines(meta.engines);
        const first = meta.engines[0];
        if (first) {
          setEngine(first.engine);
          setMode(first.grant_modes[0] ?? 'default');
        }
      })
      .catch((err) => {
        if (cancelled) return;
        setError(errorText(err));
        setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    const meta = engines.find((item) => item.engine === engine);
    if (!meta || !meta.grant_modes.includes(mode)) return;
    let cancelled = false;
    setLoading(true);
    setError('');
    api
      .grants(engine, mode)
      .then((text) => {
        if (!cancelled) setScript(text);
      })
      .catch((err) => {
        if (!cancelled) {
          setScript('');
          setError(errorText(err));
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [engine, mode, engines]);

  const selectedMeta = engines.find((item) => item.engine === engine);
  const modeOptions = selectedMeta?.grant_modes ?? [];
  const lines = script ? script.split('\n').length : 0;

  function selectEngine(next: string) {
    setEngine(next);
    const meta = engines.find((item) => item.engine === next);
    if (meta && !meta.grant_modes.includes(mode)) {
      setMode(meta.grant_modes[0] ?? 'default');
    }
  }

  return (
    <section className="panel grants-panel">
      <div className="panel-head">
        <div>
          <span className="eyebrow">Least privilege</span>
          <h3>
            <IconTerminal /> Embedded GRANT script
          </h3>
          <p className="panel-sub">
            Read-only SQL generated from the embedded scripts. Choose the engine and scan mode, then copy into your
            provisioning process.
          </p>
        </div>
        <span className="tag tag-neutral">Embedded · read-only</span>
      </div>
      <div className="grants-toolbar">
        <label className="field field-inline">
          <span>Engine</span>
          <select value={engine} onChange={(e) => selectEngine(e.target.value)} disabled={engines.length === 0}>
            {engines.length === 0 && <option value="">Loading engines…</option>}
            {engines.map((item) => (
              <option key={item.engine} value={item.engine}>
                {ENGINE_LABELS[item.engine] ?? item.engine}
              </option>
            ))}
          </select>
        </label>
        <label className="field field-inline">
          <span>Mode</span>
          <select value={mode} onChange={(e) => setMode(e.target.value)} disabled={modeOptions.length === 0}>
            {modeOptions.map((option) => (
              <option key={option} value={option}>
                {MODE_LABELS[option] ?? option}
              </option>
            ))}
          </select>
        </label>
        <span className="grants-meta mono">
          {loading ? 'loading…' : `${lines} lines · ${script.length.toLocaleString()} chars`}
        </span>
        <CopyButton
          key={`${engine}-${mode}-${script.length}`}
          text={script}
          label="Copy SQL"
          disabled={loading || !script}
        />
      </div>
      {error && <ErrorAlert message={error} />}
      {selectedMeta?.read_write_credential_warning && mode === 'full' && (
        <WarningBanner message={selectedMeta.read_write_credential_warning} />
      )}
      <div className="code-frame">
        <div className="code-frame-bar">
          <span className="mono">{engine || 'engine'} / {mode}</span>
          <span className="mono muted">read-only</span>
        </div>
        <pre className="code code-sql" tabIndex={0} aria-busy={loading}>
          <code>{loading ? 'Loading embedded GRANT script…' : script || 'No script available.'}</code>
        </pre>
      </div>
    </section>
  );
}
