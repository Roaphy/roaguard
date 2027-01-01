import { useEffect, useMemo, useState } from 'react';
import { api, type FindingView, type ReportView, type ScanView } from './api';
import {
  type FindingsPreset,
  countStatuses,
  latestCompleted,
  safeHttpsUrl,
} from './stats';
import {
  CopyButton,
  ErrorAlert,
  SeverityBadge,
  StatusPill,
  errorText,
} from './ui';
import {
  IconDownload,
  IconExternalLink,
  IconFilter,
  IconList,
  IconSearch,
  IconX,
} from './icons';

export default function FindingsView({
  notify,
  preset,
  onPresetHandled,
}: {
  notify: (message: string) => void;
  preset: FindingsPreset | null;
  onPresetHandled: () => void;
}) {
  const [scans, setScans] = useState<ScanView[]>([]);
  const [scanID, setScanID] = useState(preset?.scanId ?? '');
  const [report, setReport] = useState<ReportView | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [domain, setDomain] = useState('');
  const [target, setTarget] = useState('');
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState<FindingView | null>(null);

  useEffect(() => {
    let cancelled = false;
    api
      .listScans()
      .then((nextScans) => {
        if (cancelled) return;
        setScans(nextScans);
        const latest = latestCompleted(nextScans);
        if (latest) setScanID((prev) => prev || latest.scan_id);
      })
      .catch((err) => {
        if (!cancelled) setError(errorText(err));
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (!preset) return;
    if (preset.scanId) setScanID(preset.scanId);
    setSeverity(preset.severity ?? '');
    setStatus(preset.status ?? '');
    setDomain(preset.domain ?? '');
    setTarget(preset.target ?? '');
    onPresetHandled();
  }, [preset, onPresetHandled]);

  useEffect(() => {
    if (!scanID) {
      setReport(null);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError('');
    api
      .reportJSON(scanID)
      .then((nextReport) => {
        if (cancelled) return;
        setReport(nextReport);
        setSelected(null);
      })
      .catch((err) => {
        if (!cancelled) {
          setReport(null);
          setError(errorText(err));
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [scanID]);

  useEffect(() => {
    if (!selected) return;
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') setSelected(null);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [selected]);

  const allFindings = report?.findings ?? [];
  const domains = useMemo(
    () => [...new Set(allFindings.map((finding) => finding.domain))].sort(),
    [allFindings],
  );
  const targetNames = useMemo(() => {
    const names = new Set<string>(allFindings.map((finding) => finding.target));
    for (const item of report?.targets ?? []) names.add(item.name);
    return [...names].sort();
  }, [allFindings, report]);

  const findings = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return allFindings.filter((finding) => {
      if (severity && finding.severity.toLowerCase() !== severity) return false;
      if (status && finding.status.toUpperCase() !== status) return false;
      if (domain && finding.domain !== domain) return false;
      if (target && finding.target !== target) return false;
      if (needle) {
        const haystack = `${finding.check_id} ${finding.target} ${finding.title} ${finding.domain} ${finding.reason ?? ''} ${finding.remediation}`.toLowerCase();
        if (!haystack.includes(needle)) return false;
      }
      return true;
    });
  }, [allFindings, severity, status, domain, target, query]);

  const counts = useMemo(() => countStatuses(allFindings), [allFindings]);
  const hasFilters = Boolean(severity || status || domain || target || query);

  function clearFilters() {
    setSeverity('');
    setStatus('');
    setDomain('');
    setTarget('');
    setQuery('');
  }

  async function download(format: 'html' | 'json' | 'sarif') {
    if (!scanID) return;
    try {
      await api.downloadReport(scanID, format);
      notify(`${format.toUpperCase()} report downloaded`);
    } catch (err) {
      setError(errorText(err));
    }
  }

  return (
    <>
      <div className="page">
        <header className="page-head">
          <div>
            <span className="eyebrow">Analysis</span>
            <h2>Findings &amp; remediation</h2>
            <p className="subtitle">
              Inspect redacted evidence, rationale, validated references, and copyable remediation without losing your
              table position.
            </p>
          </div>
          <div className="head-actions">
            <button type="button" className="btn btn-subtle" onClick={() => void download('html')} disabled={!scanID}>
              <IconDownload /> HTML
            </button>
            <button type="button" className="btn btn-subtle" onClick={() => void download('json')} disabled={!scanID}>
              <IconDownload /> JSON
            </button>
            <button type="button" className="btn btn-subtle" onClick={() => void download('sarif')} disabled={!scanID}>
              <IconDownload /> SARIF
            </button>
          </div>
        </header>

        {error && <ErrorAlert message={error} />}

        <section className="panel filters-panel">
          <div className="filter-grid">
            <label className="field field-scan">
              <span>Scan</span>
              <select value={scanID} onChange={(e) => setScanID(e.target.value)}>
                {scans.length === 0 && <option value="">No scans</option>}
                {scans.map((scan) => (
                  <option key={scan.scan_id} value={scan.scan_id}>
                    {scan.scan_id} ({scan.status})
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              <span>Severity</span>
              <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
                <option value="">Any</option>
                <option value="critical">critical</option>
                <option value="high">high</option>
                <option value="medium">medium</option>
                <option value="low">low</option>
                <option value="info">info</option>
              </select>
            </label>
            <label className="field">
              <span>Status</span>
              <select value={status} onChange={(e) => setStatus(e.target.value)}>
                <option value="">Any</option>
                <option value="FAIL">FAIL</option>
                <option value="MANUAL">MANUAL</option>
                <option value="PASS">PASS</option>
                <option value="SKIPPED">SKIPPED</option>
                <option value="ERROR">ERROR</option>
              </select>
            </label>
            <label className="field">
              <span>Domain</span>
              <select value={domain} onChange={(e) => setDomain(e.target.value)}>
                <option value="">Any</option>
                {domains.map((item) => (
                  <option key={item} value={item}>
                    {item}
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              <span>Target</span>
              <select value={target} onChange={(e) => setTarget(e.target.value)}>
                <option value="">Any</option>
                {targetNames.map((item) => (
                  <option key={item} value={item}>
                    {item}
                  </option>
                ))}
              </select>
            </label>
            <label className="field field-search">
              <span>Search</span>
              <span className="input-icon">
                <IconSearch />
                <input
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="check, target, title, reason…"
                />
              </span>
            </label>
          </div>
          <div className="result-bar">
            <div className="result-count">
              <IconFilter />
              <span>
                <strong>{findings.length}</strong> of <strong>{allFindings.length}</strong> findings
              </span>
              {hasFilters && (
                <button type="button" className="btn btn-subtle btn-sm" onClick={clearFilters}>
                  Clear filters
                </button>
              )}
              {allFindings.length > 0 && (
                <span className="result-summary">
                  <StatusPill status="FAIL" /> {counts.fail}
                  <StatusPill status="MANUAL" /> {counts.manual}
                  <StatusPill status="PASS" /> {counts.pass}
                </span>
              )}
            </div>
            {loading && <span className="mono muted small">Loading report…</span>}
          </div>
        </section>

        <section className="panel table-panel">
          {allFindings.length === 0 && !loading ? (
            <div className="empty-state">
              <IconList width={22} height={22} />
              <strong>No findings in this report</strong>
              <span>Choose another scan or run a scan from the Scans view.</span>
            </div>
          ) : (
            <div className="table-wrap">
              <table className="data-table findings-table">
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
                  {findings.map((finding, index) => (
                    <tr
                      key={`${finding.check_id}-${finding.target}-${index}`}
                      className="clickable-row"
                      tabIndex={0}
                      onClick={() => setSelected(finding)}
                      onKeyDown={(ev) => {
                        if (ev.key === 'Enter' || ev.key === ' ') {
                          ev.preventDefault();
                          setSelected(finding);
                        }
                      }}
                    >
                      <td>
                        <StatusPill status={finding.status} />
                      </td>
                      <td>
                        <SeverityBadge severity={finding.severity} />
                      </td>
                      <td className="mono check-cell">{finding.check_id}</td>
                      <td className="mono cell-nowrap">{finding.target}</td>
                      <td>
                        <span className="tag tag-neutral">{finding.domain}</span>
                      </td>
                      <td>
                        <div className="finding-title">{finding.title}</div>
                        {finding.reason && <div className="finding-reason">{finding.reason}</div>}
                      </td>
                    </tr>
                  ))}
                  {findings.length === 0 && (
                    <tr>
                      <td colSpan={6}>
                        <div className="empty-line">No findings match these filters.</div>
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>

      {selected && (
        <div
          className="drawer-backdrop"
          onMouseDown={(ev) => {
            if (ev.target === ev.currentTarget) setSelected(null);
          }}
        >
          <aside className="drawer-panel" role="dialog" aria-modal="true" aria-labelledby="finding-drawer-title">
            <header className="drawer-header">
              <div className="drawer-heading">
                <span className="eyebrow mono">{selected.check_id}</span>
                <h3 id="finding-drawer-title">{selected.title}</h3>
                <div className="drawer-badges">
                  <StatusPill status={selected.status} />
                  <SeverityBadge severity={selected.severity} />
                  <span className="tag tag-neutral">{selected.domain}</span>
                  <span className="tag tag-neutral mono">{selected.target}</span>
                </div>
                {selected.advisory_label && <span className="tag tag-advisory">{selected.advisory_label}</span>}
              </div>
              <button
                type="button"
                className="icon-btn"
                onClick={() => setSelected(null)}
                aria-label="Close finding detail"
                autoFocus
              >
                <IconX />
              </button>
            </header>

            <div className="drawer-body">
              <section className="detail-block">
                <h4>Rationale</h4>
                {selected.reason ? (
                  <p className="rationale">{selected.reason}</p>
                ) : (
                  <p className="muted">No additional rationale was recorded for this finding.</p>
                )}
                <div className="detail-meta">
                  <span>Kind: <code className="mono">{selected.kind}</code></span>
                  {selected.error_class && (
                    <span>Error class: <code className="mono">{selected.error_class}</code></span>
                  )}
                </div>
              </section>

              <section className="detail-block">
                <div className="detail-head">
                  <h4>Remediation</h4>
                  <CopyButton text={selected.remediation} label="Copy remediation" />
                </div>
                <pre className="code code-sql remediation-code" tabIndex={0}>
                  <code>{selected.remediation || 'No remediation text recorded.'}</code>
                </pre>
              </section>

              {selected.redacted_evidence && selected.redacted_evidence.length > 0 && (
                <section className="detail-block">
                  <div className="detail-head">
                    <h4>Redacted evidence</h4>
                    <span className="tag tag-neutral">Layer-2 redacted</span>
                  </div>
                  <pre className="code evidence-code" tabIndex={0}>
                    <code>{JSON.stringify(selected.redacted_evidence, null, 2)}</code>
                  </pre>
                </section>
              )}

              {selected.references && selected.references.length > 0 && (
                <section className="detail-block">
                  <h4>References</h4>
                  <div className="references-list">
                    {selected.references.map((ref, index) => {
                      const href = safeHttpsUrl(ref);
                      return href ? (
                        <a
                          key={`${ref}-${index}`}
                          className="ref-link"
                          href={href}
                          target="_blank"
                          rel="noopener noreferrer"
                        >
                          <IconExternalLink />
                          <span>{ref}</span>
                        </a>
                      ) : (
                        <span key={`${ref}-${index}`} className="ref-text mono">
                          {ref}
                        </span>
                      );
                    })}
                  </div>
                </section>
              )}

              {selected.benchmark_ref && selected.benchmark_ref.length > 0 && (
                <section className="detail-block">
                  <h4>Benchmark references</h4>
                  <div className="benchmark-list">
                    {selected.benchmark_ref.map((item) => (
                      <span key={item} className="chip mono">
                        {item}
                      </span>
                    ))}
                  </div>
                </section>
              )}
            </div>
          </aside>
        </div>
      )}
    </>
  );
}
