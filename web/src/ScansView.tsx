import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { api, type ScanView, type TargetView } from './api';
import { type FindingsPreset, formatDate, latestCompleted, shortDigest } from './stats';
import { ErrorAlert, StatusPill, errorText } from './ui';
import {
  IconActivity,
  IconAlertTriangle,
  IconCheck,
  IconList,
  IconRefresh,
  IconScan,
} from './icons';

interface ScanEvent {
  seq: number;
  type: string;
  scan_id?: string;
  target?: string;
  check_id?: string;
  status?: string;
  data?: Record<string, unknown>;
  time?: string;
}

interface ScanSummary {
  targets?: number;
  findings?: number;
  pass?: number;
  fail?: number;
  manual?: number;
  skipped?: number;
  error?: number;
  digest?: string;
}

const EVENT_TYPES = [
  'scan.started',
  'target.started',
  'target.progress',
  'target.completed',
  'scan.completed',
  'scan.error',
] as const;

function eventLabel(type: string): string {
  switch (type) {
    case 'scan.started':
      return 'Scan started';
    case 'target.started':
      return 'Target started';
    case 'target.progress':
      return 'Check complete';
    case 'target.completed':
      return 'Target complete';
    case 'scan.completed':
      return 'Scan complete';
    case 'scan.error':
      return 'Scan error';
    default:
      return type;
  }
}

function numberField(data: Record<string, unknown> | undefined, key: string): number | undefined {
  const value = data?.[key];
  return typeof value === 'number' ? value : undefined;
}

function stringField(data: Record<string, unknown> | undefined, key: string): string | undefined {
  const value = data?.[key];
  return typeof value === 'string' ? value : undefined;
}

export default function ScansView({
  notify,
  openFindings,
}: {
  notify: (message: string) => void;
  openFindings: (preset?: FindingsPreset) => void;
}) {
  const [targets, setTargets] = useState<TargetView[]>([]);
  const [scans, setScans] = useState<ScanView[]>([]);
  const [selected, setSelected] = useState<Record<string, boolean>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [activeID, setActiveID] = useState('');
  const [activeTargets, setActiveTargets] = useState<string[]>([]);
  const [activeStatus, setActiveStatus] = useState<'idle' | 'running' | 'completed' | 'error'>('idle');
  const [events, setEvents] = useState<ScanEvent[]>([]);
  const [summary, setSummary] = useState<ScanSummary | null>(null);
  const [expectedByTarget, setExpectedByTarget] = useState<Record<string, number>>({});
  const sourceRef = useRef<EventSource | null>(null);
  const timelineRef = useRef<HTMLDivElement | null>(null);

  const refresh = useCallback(async () => {
    const [nextTargets, nextScans] = await Promise.all([api.listTargets(), api.listScans()]);
    // A recently finished in-memory job omits counts until it ages out; derive
    // them from the stored report so history rows never show a blank count.
    const missing = nextScans.filter(
      (scan) => scan.status === 'completed' && scan.findings === undefined && !scan.counts,
    );
    const hydrated = new Map<string, number>();
    await Promise.all(
      missing.map(async (scan) => {
        try {
          const report = await api.reportJSON(scan.scan_id);
          hydrated.set(scan.scan_id, report.findings.length);
        } catch {
          /* the history count hint is optional */
        }
      }),
    );
    const scansWithCounts = nextScans.map((scan) => {
      const count = hydrated.get(scan.scan_id);
      return count === undefined ? scan : { ...scan, findings: count };
    });
    setTargets(nextTargets);
    setScans(scansWithCounts);
    return scansWithCounts;
  }, []);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const nextScans = await refresh();
        if (cancelled) return;
        const latest = latestCompleted(nextScans);
        if (latest?.status === 'completed') {
          try {
            const report = await api.reportJSON(latest.scan_id);
            if (cancelled) return;
            const counts: Record<string, number> = {};
            for (const finding of report.findings) {
              counts[finding.target] = (counts[finding.target] ?? 0) + 1;
            }
            setExpectedByTarget(counts);
          } catch {
            /* expected-count hint is optional */
          }
        }
      } catch (err) {
        if (!cancelled) setError(errorText(err));
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [refresh]);

  useEffect(() => {
    return () => {
      sourceRef.current?.close();
    };
  }, []);

  useEffect(() => {
    const element = timelineRef.current;
    if (element) element.scrollTop = element.scrollHeight;
  }, [events.length]);

  const watchScan = useCallback(
    (id: string, targetNames: string[]) => {
      sourceRef.current?.close();
      setActiveID(id);
      setActiveTargets(targetNames);
      setActiveStatus('running');
      setEvents([]);
      setSummary(null);
      setError('');

      const source = new EventSource(`/api/v1/scans/${encodeURIComponent(id)}/events`, {
        withCredentials: true,
      });
      sourceRef.current = source;

      const onEvent = (fallbackType: string) => (raw: MessageEvent) => {
        try {
          const parsed = JSON.parse(String(raw.data)) as ScanEvent;
          const item: ScanEvent = { ...parsed, type: parsed.type || fallbackType };
          setEvents((prev) => [...prev.slice(-499), item]);
          if (item.type === 'scan.completed') {
            const data = item.data ?? {};
            setSummary({
              targets: numberField(data, 'targets'),
              findings: numberField(data, 'findings'),
              pass: numberField(data, 'pass'),
              fail: numberField(data, 'fail'),
              manual: numberField(data, 'manual'),
              skipped: numberField(data, 'skipped'),
              error: numberField(data, 'error'),
              digest: stringField(data, 'digest'),
            });
            setActiveStatus('completed');
            source.close();
            void refresh().catch(() => undefined);
          }
          if (item.type === 'scan.error') {
            const message = stringField(item.data, 'message') ?? 'scan error';
            setError(message);
            void api
              .getScan(id)
              .then((job) => {
                if (job.status === 'error' || job.status === 'aborted') {
                  setActiveStatus('error');
                  source.close();
                  void refresh().catch(() => undefined);
                }
              })
              .catch(() => undefined);
          }
        } catch {
          /* ignore malformed SSE frames */
        }
      };

      for (const type of EVENT_TYPES) {
        source.addEventListener(type, onEvent(type));
      }
      source.onerror = () => {
        void api
          .getScan(id)
          .then((job) => {
            if (job.status === 'error' || job.status === 'aborted') {
              setActiveStatus('error');
              source.close();
              void refresh().catch(() => undefined);
            } else if (job.status === 'completed') {
              source.close();
              void refresh().catch(() => undefined);
            }
          })
          .catch(() => undefined);
      };
    },
    [refresh],
  );

  async function startScan() {
    const chosen = Object.keys(selected).filter((name) => selected[name]);
    if (chosen.length === 0) {
      setError('Select at least one target to scan.');
      return;
    }
    setError('');
    setBusy(true);
    try {
      const job = await api.startScan(chosen);
      notify(`Started ${job.scan_id}`);
      watchScan(job.scan_id, job.targets);
      await refresh();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  const observedChecks = useMemo(
    () => events.filter((event) => event.type === 'target.progress' && event.check_id).length,
    [events],
  );
  const completedTargets = useMemo(
    () =>
      new Set(events.filter((event) => event.type === 'target.completed' && event.target).map((event) => event.target))
        .size,
    [events],
  );
  const expectedKnown = useMemo(
    () => activeTargets.length > 0 && activeTargets.every((name) => (expectedByTarget[name] ?? 0) > 0),
    [activeTargets, expectedByTarget],
  );
  const expectedTotal = useMemo(
    () => activeTargets.reduce((sum, name) => sum + (expectedByTarget[name] ?? 0), 0),
    [activeTargets, expectedByTarget],
  );
  const completed = activeStatus === 'completed';
  const progress = completed
    ? 100
    : expectedKnown && expectedTotal > 0
      ? Math.min(96, Math.round((observedChecks / expectedTotal) * 100))
      : activeTargets.length > 0
        ? Math.min(96, Math.round((completedTargets / activeTargets.length) * 100))
        : 0;
  const progressNote = completed
    ? 'Scan complete'
    : expectedKnown && expectedTotal > 0
      ? `${observedChecks} / ${expectedTotal} checks`
      : `${completedTargets} / ${activeTargets.length || 0} targets`;

  const summaryMetrics = summary
    ? [
        ['PASS', summary.pass ?? 0] as const,
        ['FAIL', summary.fail ?? 0] as const,
        ['MANUAL', summary.manual ?? 0] as const,
        ['SKIPPED', summary.skipped ?? 0] as const,
        ['ERROR', summary.error ?? 0] as const,
      ]
    : [];

  return (
    <div className="page">
      <header className="page-head">
        <div>
          <span className="eyebrow">Inventory</span>
          <h2>Scans</h2>
          <p className="subtitle">
            Launch read-only scans with bounded target concurrency and follow per-check SSE progress live.
          </p>
        </div>
        <div className="head-actions">
          <button
            type="button"
            className="btn btn-subtle"
            onClick={() => void refresh().catch((err) => setError(errorText(err)))}
          >
            <IconRefresh /> Refresh
          </button>
        </div>
      </header>

      {error && <ErrorAlert message={error} />}

      <section className="panel launch-panel">
        <div className="panel-head">
          <div>
            <span className="eyebrow">Launch</span>
            <h3>Start a scan</h3>
            <p className="panel-sub">Each selected target is checked against the read-only allowlist again before dialing.</p>
          </div>
          <div className="head-actions">
            <button
              type="button"
              className="btn btn-subtle btn-sm"
              onClick={() => {
                const next: Record<string, boolean> = {};
                for (const target of targets) next[target.name] = true;
                setSelected(next);
              }}
              disabled={targets.length === 0}
            >
              Select all
            </button>
            <button
              type="button"
              className="btn btn-subtle btn-sm"
              onClick={() => setSelected({})}
              disabled={targets.length === 0}
            >
              Clear
            </button>
          </div>
        </div>
        {targets.length === 0 ? (
          <div className="empty-state compact">
            <span>No targets registered yet — add one on the Targets screen.</span>
          </div>
        ) : (
          <div className="target-picker">
            {targets.map((target) => {
              const checked = Boolean(selected[target.name]);
              return (
                <label key={target.name} className={`pick-card ${checked ? 'is-selected' : ''}`}>
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={(e) => setSelected((prev) => ({ ...prev, [target.name]: e.target.checked }))}
                  />
                  <span className="pick-main">
                    <span className="mono pick-name">{target.name}</span>
                    <span className="pick-sub">
                      {target.engine}
                      {target.flavor ? ` · ${target.flavor}` : ''} · {target.host}:{target.port}
                    </span>
                  </span>
                  <span className="tag tag-neutral">
                    {target.credential.configured ? target.credential.mode : 'no credential'}
                  </span>
                </label>
              );
            })}
          </div>
        )}
        <div className="form-actions">
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => void startScan()}
            disabled={busy || targets.length === 0}
          >
            <IconScan />
            <span>{busy ? 'Starting…' : 'Start scan'}</span>
          </button>
          {Object.values(selected).filter(Boolean).length > 0 && (
            <span className="muted small">{Object.values(selected).filter(Boolean).length} target(s) selected</span>
          )}
        </div>
      </section>

      <section className="panel live-panel">
        <div className="panel-head">
          <div>
            <span className="eyebrow">Live stream</span>
            <h3>{activeID ? 'Scan progress' : 'No active scan'}</h3>
            <p className="panel-sub">
              {activeID ? (
                <>
                  <code className="mono">{activeID}</code>
                  {activeTargets.length > 0 && ` · ${activeTargets.join(', ')}`}
                </>
              ) : (
                'Start a scan or select a running scan below to follow per-check SSE progress.'
              )}
            </p>
          </div>
          {activeID && (
            <span className={`tag tag-neutral scan-state-${activeStatus}`}>
              {activeStatus === 'running' ? (
                <>
                  <IconActivity /> running
                </>
              ) : activeStatus === 'completed' ? (
                <>
                  <IconCheck /> completed
                </>
              ) : activeStatus === 'error' ? (
                <>
                  <IconAlertTriangle /> error
                </>
              ) : (
                activeStatus
              )}
            </span>
          )}
        </div>

        {activeID && (
          <>
            <div className="progress-block">
              <div className="progress-head">
                <span>{progressNote}</span>
                <span className="mono">{progress}%</span>
              </div>
              <progress className="scan-progress" max={100} value={progress} aria-label="Scan progress" />
            </div>

            {summary && (
              <div className="scan-summary">
                <div className="summary-title">
                  <span className="summary-check">
                    <IconCheck />
                  </span>
                  <div>
                    <strong>Scan complete</strong>
                    <span className="muted small">
                      {summary.findings ?? 0} findings across {summary.targets ?? activeTargets.length} target(s)
                    </span>
                  </div>
                  {summary.digest && (
                    <span className="scan-digest mono" title={summary.digest}>
                      digest {shortDigest(summary.digest)}
                    </span>
                  )}
                </div>
                <div className="summary-metrics">
                  {summaryMetrics.map(([label, value]) => (
                    <div className="summary-metric" key={label}>
                      <StatusPill status={label} />
                      <strong>{value}</strong>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div className="timeline" ref={timelineRef} aria-live="polite">
              {events.length === 0 ? (
                <div className="empty-line">Waiting for scan events…</div>
              ) : (
                events.map((event) => (
                  <div className={`timeline-row ev-${event.type.replace(/\./g, '-')}`} key={`${event.seq}-${event.type}`}>
                    <span className="ev-seq mono">#{event.seq}</span>
                    <span className={`ev-dot ev-dot-${event.type.replace(/\./g, '-')}`} />
                    <span className="ev-label">{eventLabel(event.type)}</span>
                    {event.target && <span className="mono ev-target">{event.target}</span>}
                    {event.check_id && <span className="mono ev-check">{event.check_id}</span>}
                    {event.status && <StatusPill status={event.status} />}
                  </div>
                ))
              )}
            </div>
          </>
        )}
      </section>

      <section className="panel">
        <div className="panel-head">
          <div>
            <span className="eyebrow">History</span>
            <h3>Stored scans</h3>
          </div>
          <button
            type="button"
            className="btn btn-subtle btn-sm"
            onClick={() => void refresh().catch((err) => setError(errorText(err)))}
          >
            <IconRefresh /> Refresh
          </button>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Scan</th>
                <th>Status</th>
                <th>Targets</th>
                <th>Findings</th>
                <th>Started</th>
                <th className="cell-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {scans.map((scan) => (
                <tr key={scan.scan_id}>
                  <td className="mono cell-nowrap">{scan.scan_id}</td>
                  <td>
                    <span className="tag tag-neutral">{scan.status}</span>
                  </td>
                  <td>
                    <div className="tag-row">
                      {scan.targets.map((name) => (
                        <span key={name} className="tag tag-muted mono">
                          {name}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td>{scan.findings ?? '—'}</td>
                  <td className="cell-nowrap">{formatDate(scan.started_at)}</td>
                  <td className="cell-right">
                    <div className="row-actions">
                      {scan.status === 'completed' && (
                        <button
                          type="button"
                          className="btn btn-subtle btn-sm"
                          onClick={() => openFindings({ scanId: scan.scan_id })}
                        >
                          <IconList /> Findings
                        </button>
                      )}
                      {scan.status === 'running' && (
                        <button
                          type="button"
                          className="btn btn-subtle btn-sm"
                          onClick={() => watchScan(scan.scan_id, scan.targets)}
                        >
                          <IconActivity /> Watch
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
              {scans.length === 0 && (
                <tr>
                  <td colSpan={6}>
                    <div className="empty-line">No scans recorded yet.</div>
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
