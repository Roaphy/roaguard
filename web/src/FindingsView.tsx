import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  api,
  type FindingView,
  type ReportView,
  type ScanView,
  type TargetView,
  type WaiverView,
} from './api';
import {
  type FindingsPreset,
  countStatuses,
  formatDate,
  latestCompleted,
  safeHttpsUrl,
} from './stats';
import {
  CopyButton,
  ErrorAlert,
  SeverityBadge,
  StatusPill,
  WarningBanner,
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

interface WaiverFormState {
  target: string;
  checkId: string;
  owner: string;
  reason: string;
  expiresAt: string;
}

const EMPTY_WAIVER_FORM: WaiverFormState = {
  target: '',
  checkId: '',
  owner: '',
  reason: '',
  expiresAt: '',
};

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
  const [waivers, setWaivers] = useState<WaiverView[]>([]);
  const [registeredTargets, setRegisteredTargets] = useState<TargetView[]>([]);
  const [waiverForm, setWaiverForm] = useState<WaiverFormState>(EMPTY_WAIVER_FORM);
  const [waiverBusy, setWaiverBusy] = useState(false);
  const [waiverError, setWaiverError] = useState('');
  const [reportReload, setReportReload] = useState(0);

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
    let cancelled = false;
    Promise.all([api.listTargets(), api.waivers()])
      .then(([nextTargets, nextWaivers]) => {
        if (cancelled) return;
        setRegisteredTargets(nextTargets);
        setWaivers(nextWaivers);
      })
      .catch((err) => {
        if (!cancelled) setWaiverError(errorText(err));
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
  }, [scanID, reportReload]);

  useEffect(() => {
    if (!selected) return;
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') setSelected(null);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [selected]);

  const allFindings = useMemo(() => report?.findings ?? [], [report]);
  const domains = useMemo(
    () => [...new Set(allFindings.map((finding) => finding.domain))].sort(),
    [allFindings],
  );
  const targetNames = useMemo(() => {
    const names = new Set<string>(allFindings.map((finding) => finding.target));
    for (const item of report?.targets ?? []) names.add(item.name);
    return [...names].sort();
  }, [allFindings, report]);
  const waiverTargets = useMemo(() => {
    const names = new Set<string>(targetNames);
    for (const item of registeredTargets) names.add(item.name);
    return [...names].sort();
  }, [registeredTargets, targetNames]);
  const checkIDs = useMemo(
    () => [...new Set(allFindings.map((finding) => finding.check_id))].sort(),
    [allFindings],
  );

  const findings = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return allFindings.filter((finding) => {
      if (severity && finding.severity.toLowerCase() !== severity) return false;
      if (status && finding.status.toUpperCase() !== status) return false;
      if (domain && finding.domain !== domain) return false;
      if (target && finding.target !== target) return false;
      if (needle) {
        const haystack =
          `${finding.check_id} ${finding.target} ${finding.title} ${finding.domain} ${finding.reason ?? ''} ${finding.remediation} ${finding.waiver?.owner ?? ''} ${finding.waiver?.reason ?? ''}`.toLowerCase();
        if (!haystack.includes(needle)) return false;
      }
      return true;
    });
  }, [allFindings, severity, status, domain, target, query]);

  const counts = useMemo(() => countStatuses(allFindings), [allFindings]);
  const hasFilters = Boolean(severity || status || domain || target || query);

  const reloadWaivers = useCallback(async () => {
    setWaivers(await api.waivers());
  }, []);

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

  function prefillWaiver(finding: FindingView) {
    setWaiverForm({
      target: finding.target,
      checkId: finding.check_id,
      owner: '',
      reason: '',
      expiresAt: '',
    });
    setSelected(null);
    window.setTimeout(() => {
      document.getElementById('waivers-panel')?.scrollIntoView({ block: 'start', behavior: 'smooth' });
    }, 0);
  }

  async function createWaiver(ev: FormEvent) {
    ev.preventDefault();
    setWaiverError('');
    const targetName = waiverForm.target.trim();
    const checkID = waiverForm.checkId.trim();
    const owner = waiverForm.owner.trim();
    const reason = waiverForm.reason.trim();
    const expiresAt = waiverForm.expiresAt.trim();
    if (!targetName || !checkID || !owner || !reason || !expiresAt) {
      setWaiverError('Target, check ID, owner, reason, and expiry date are required.');
      return;
    }
    setWaiverBusy(true);
    try {
      await api.createWaiver({
        target: targetName,
        check_id: checkID,
        owner,
        reason,
        expires_at: expiresAt,
      });
      setWaiverForm(EMPTY_WAIVER_FORM);
      notify('Waiver created (audited)');
      await reloadWaivers();
      setSelected(null);
      setReportReload((value) => value + 1);
    } catch (err) {
      setWaiverError(errorText(err));
    } finally {
      setWaiverBusy(false);
    }
  }

  async function revokeWaiver(waiver: WaiverView) {
    if (!window.confirm(`Revoke waiver for ${waiver.target} / ${waiver.check_id}? The finding returns to FAIL.`)) return;
    setWaiverError('');
    try {
      await api.deleteWaiver(waiver.id);
      notify('Waiver revoked (audited)');
      await reloadWaivers();
      setSelected(null);
      setReportReload((value) => value + 1);
    } catch (err) {
      setWaiverError(errorText(err));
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
        {report?.read_write_credential_warning && (
          <WarningBanner message={report.read_write_credential_warning} />
        )}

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
                <option value="WAIVED">WAIVED</option>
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
                  <StatusPill status="WAIVED" /> {counts.waived}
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
                        {finding.waiver && (
                          <div className="finding-waiver">
                            WAIVED by {finding.waiver.owner} until {formatDate(finding.waiver.expires_at)}:{' '}
                            {finding.waiver.reason}
                          </div>
                        )}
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

        <section className="panel waivers-panel" id="waivers-panel">
          <div className="panel-head">
            <div>
              <span className="eyebrow">Governance</span>
              <h3>Finding waivers</h3>
              <p className="panel-sub">
                Waivers accept a FAIL finding for a fixed period. They are audited and stay visible as WAIVED; expired
                waivers evaluate as FAIL again.
              </p>
            </div>
            <span className="tag tag-neutral mono">{waivers.length} waiver(s)</span>
          </div>
          {waiverError && <ErrorAlert message={waiverError} />}
          <form className="form-grid waiver-form" onSubmit={createWaiver}>
            <label className="field">
              <span>Target</span>
              <select
                required
                value={waiverForm.target}
                onChange={(e) => setWaiverForm({ ...waiverForm, target: e.target.value })}
              >
                <option value="">Select a target…</option>
                {waiverTargets.map((name) => (
                  <option key={name} value={name}>
                    {name}
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              <span>Check ID</span>
              <input
                required
                list="waiver-check-ids"
                value={waiverForm.checkId}
                onChange={(e) => setWaiverForm({ ...waiverForm, checkId: e.target.value })}
                placeholder="RG-MY-TLS-001"
                autoComplete="off"
              />
              <datalist id="waiver-check-ids">
                {checkIDs.map((id) => (
                  <option key={id} value={id} />
                ))}
              </datalist>
            </label>
            <label className="field">
              <span>Owner</span>
              <input
                required
                value={waiverForm.owner}
                onChange={(e) => setWaiverForm({ ...waiverForm, owner: e.target.value })}
                placeholder="team or person accountable"
                autoComplete="off"
              />
            </label>
            <label className="field">
              <span>Expiry date (required)</span>
              <input
                type="date"
                required
                min={new Date().toISOString().slice(0, 10)}
                value={waiverForm.expiresAt}
                onChange={(e) => setWaiverForm({ ...waiverForm, expiresAt: e.target.value })}
              />
            </label>
            <label className="field field-span">
              <span>Reason</span>
              <input
                required
                value={waiverForm.reason}
                onChange={(e) => setWaiverForm({ ...waiverForm, reason: e.target.value })}
                placeholder="Why this FAIL is accepted temporarily"
                autoComplete="off"
              />
            </label>
            <div className="form-actions field-span">
              <button className="btn btn-primary" type="submit" disabled={waiverBusy}>
                <span>{waiverBusy ? 'Creating…' : 'Create waiver'}</span>
              </button>
              <span className="muted small">Waivers are audited; expired waivers evaluate as FAIL again.</span>
            </div>
          </form>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Status</th>
                  <th>Target</th>
                  <th>Check</th>
                  <th>Owner</th>
                  <th>Reason</th>
                  <th>Expires</th>
                  <th className="cell-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {waivers.map((waiver) => (
                  <tr key={waiver.id}>
                    <td>
                      {waiver.active ? (
                        <span className="tag tag-configured">active</span>
                      ) : (
                        <span className="tag tag-warning">expired</span>
                      )}
                    </td>
                    <td className="mono cell-nowrap">{waiver.target}</td>
                    <td className="mono check-cell">{waiver.check_id}</td>
                    <td>{waiver.owner}</td>
                    <td>{waiver.reason}</td>
                    <td className="cell-nowrap">{formatDate(waiver.expires_at)}</td>
                    <td className="cell-right">
                      <button
                        type="button"
                        className="btn btn-subtle btn-sm"
                        onClick={() => void revokeWaiver(waiver)}
                      >
                        Revoke
                      </button>
                    </td>
                  </tr>
                ))}
                {waivers.length === 0 && (
                  <tr>
                    <td colSpan={7}>
                      <div className="empty-line">No waivers recorded yet.</div>
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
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
              {selected.waiver && (
                <section className="detail-block">
                  <h4>Waiver</h4>
                  <div className="detail-meta">
                    <span>
                      Owner: <code className="mono">{selected.waiver.owner}</code>
                    </span>
                    <span>
                      Expires: <code className="mono">{formatDate(selected.waiver.expires_at)}</code>
                    </span>
                  </div>
                  <p className="rationale">{selected.waiver.reason}</p>
                  <p className="muted small">The finding stays visible as WAIVED and returns to FAIL when it expires.</p>
                </section>
              )}

              {selected.status.toUpperCase() === 'FAIL' && (
                <section className="detail-block">
                  <button
                    type="button"
                    className="btn btn-subtle btn-sm"
                    onClick={() => prefillWaiver(selected)}
                  >
                    Waive this finding…
                  </button>
                  <p className="muted small">
                    Creates an audited, expiring waiver for this target and check ID. Owner, reason, and expiry date
                    are required.
                  </p>
                </section>
              )}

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
