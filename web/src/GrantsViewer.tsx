import { useEffect, useState } from 'react';
import { api } from './api';
import { CopyButton, ErrorAlert, errorText } from './ui';
import { IconTerminal } from './icons';

const ENGINES = [
  { value: 'mysql', label: 'MySQL' },
  { value: 'percona', label: 'Percona Server' },
  { value: 'pxc', label: 'Percona XtraDB Cluster' },
  { value: 'postgresql', label: 'PostgreSQL' },
];

export default function GrantsViewer() {
  const [engine, setEngine] = useState('mysql');
  const [mode, setMode] = useState('default');
  const [script, setScript] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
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
  }, [engine, mode]);

  const lines = script ? script.split('\n').length : 0;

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
          <select value={engine} onChange={(e) => setEngine(e.target.value)}>
            {ENGINES.map((item) => (
              <option key={item.value} value={item.value}>
                {item.label}
              </option>
            ))}
          </select>
        </label>
        <label className="field field-inline">
          <span>Mode</span>
          <select value={mode} onChange={(e) => setMode(e.target.value)}>
            <option value="default">default · zero-DDL</option>
            <option value="full">full · opt-in Mode B</option>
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
      <div className="code-frame">
        <div className="code-frame-bar">
          <span className="mono">{engine} / {mode}</span>
          <span className="mono muted">read-only</span>
        </div>
        <pre className="code code-sql" tabIndex={0} aria-busy={loading}>
          <code>{loading ? 'Loading embedded GRANT script…' : script || 'No script available.'}</code>
        </pre>
      </div>
    </section>
  );
}
