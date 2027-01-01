import { useEffect, useMemo, useState } from 'react';
import { api, type FindingView, type ReportView, type ScanView } from './api';
import {
  type FindingsPreset,
  countSeverities,
  countStatuses,
  formatDate,
  latestCompleted,
  severityRank,
  shortDigest,
  statusRank,
  totalStatusCounts,
} from './stats';
import { ErrorAlert, Ring, SeverityBadge, StatusPill, WarningBanner, errorText } from './ui';
import {
  IconArrowRight,
  IconChevronRight,
  IconList,
  IconScan,
  IconShield,
} from './icons';

type View = 'dashboard' | 'targets' | 'scans' | 'findings';

interface RiskCell {
  worst: FindingView;
  findings: FindingView[];
}

const STATUS_KEYS = ['PASS', 'FAIL', 'WAIVED', 'MANUAL', 'SKIPPED', 'ERROR'] as const;
const SEVERITY_KEYS = [
  { key: 'critical', label: 'Critical' },
  { key: 'high', label: 'High' },
  { key: 'medium', label: 'Medium' },
  { key: 'low', label: 'Low' },
  { key: 'info', label: 'Info' },
] as const;

function passRateTone(rate: number): string {
  if (rate >= 70) return 'pass';
  if (rate >= 40) return 'manual';
  return 'fail';
}

export default function DashboardView({
  go,
  openFindings,
}: {
  go: (view: View) => void;
  openFindings: (preset?: FindingsPreset) => void;
}) {
  const [scans, setScans] = useState<ScanView[]>([]);
  const [report, setReport] = useState<ReportView | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [selectedCell, setSelectedCell] = useState<{ target: string; domain: string } | null>(null);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        setLoading(true);
        const nextScans = await api.listScans();
        if (cancelled) return;
        setScans(nextScans);
        const latest = latestCompleted(nextScans);
        if (latest) {
          const nextReport = await api.reportJSON(latest.scan_id);
          if (!cancelled) setReport(nextReport);
        }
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

  const latest = latestCompleted(scans);
  const findings = useMemo(() => report?.findings ?? [], [report]);
  const counts = useMemo(() => countStatuses(findings), [findings]);
  const severities = useMemo(() => countSeverities(findings), [findings]);
  const total = findings.length;
  const passRate = total > 0 ? Math.round((counts.pass / total) * 100) : 0;

  const risk = useMemo(() => {
    const domains = [...new Set(findings.map((finding) => finding.domain))].sort();
    const targetNames = new Set<string>();
    for (const finding of findings) targetNames.add(finding.target);
    for (const item of report?.targets ?? []) targetNames.add(item.name);
    const targets = [...targetNames].sort();
    const cells = new Map<string, RiskCell>();
    for (const finding of findings) {
      const key = `${finding.target}\u0000${finding.domain}`;
      const current = cells.get(key);
      if (!current) {
        cells.set(key, { worst: finding, findings: [finding] });
        continue;
      }
      current.findings.push(finding);
      const statusDelta = statusRank(finding.status) - statusRank(current.worst.status);
      if (statusDelta > 0 || (statusDelta === 0 && severityRank(finding.severity) > severityRank(current.worst.severity))) {
        current.worst = finding;
      }
    }
    return { domains, targets, cells };
  }, [findings, report]);

  const chosenCell = selectedCell
    ? risk.cells.get(`${selectedCell.target}\u0000${selectedCell.domain}`)
    : undefined;

  return (
    <div className="page">
      <header className="page-head">
        <div>
          <span className="eyebrow">Overview</span>
          <h2>Posture dashboard</h2>
          <p className="subtitle">
            {latest ? (
              <>
                Latest completed scan <code className="mono">{latest.scan_id}</code>
              </>
            ) : (
              'No completed scans yet — launch one from the Scans view.'
            )}
          </p>
        </div>
        <div className="head-actions">
          <button type="button" className="btn btn-subtle" onClick={() => go('scans')}>
            <IconScan /> Scans
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => openFindings(latest ? { scanId: latest.scan_id } : undefined)}
            disabled={!latest}
          >
            <IconList /> Findings workbench
          </button>
        </div>
      </header>

      {error && <ErrorAlert message={error} />}
      {report?.read_write_credential_warning && <WarningBanner message={report.read_write_credential_warning} />}

      {loading ? (
        <div className="panel empty-state">Loading posture from the stored report…</div>
      ) : !latest ? (
        <div className="panel empty-state">
          <IconShield width={24} height={24} />
          <strong>No scan data yet</strong>
          <span>Register a target, run a read-only scan, then return here for the posture overview.</span>
          <button type="button" className="btn btn-primary" onClick={() => go('scans')}>
            Open scans <IconArrowRight />
          </button>
        </div>
      ) : (
        <>
          <div className="posture-grid">
            <section className="panel rings-panel">
              <div className="panel-head">
                <div>
                  <span className="eyebrow">Health</span>
                  <h3>Pass rate &amp; severity mix</h3>
                </div>
                <span className="tag tag-neutral mono">{total} findings</span>
              </div>
              <div className="rings-layout">
                <div className="pass-ring-wrap">
                  <Ring
                    size="lg"
                    percent={passRate}
                    tone={passRateTone(passRate)}
                    center={
                      <>
                        <strong>{passRate}%</strong>
                        <span>pass rate</span>
                      </>
                    }
                    ariaLabel={`Pass rate ${passRate}%`}
                  />
                  <p className="ring-note">
                    {counts.pass} pass · {counts.fail} fail · {counts.waived} waived · {counts.manual} manual across {total}
                    findings.
                  </p>
                </div>
                <div className="severity-rings">
                  {SEVERITY_KEYS.map(({ key, label }) => {
                    const count = severities[key] ?? 0;
                    const share = total > 0 ? Math.round((count / total) * 100) : 0;
                    return (
                      <Ring
                        key={key}
                        size="sm"
                        percent={share}
                        tone={key}
                        center={<strong>{count}</strong>}
                        caption={label}
                        ariaLabel={`${label}: ${count} findings (${share}%)`}
                      />
                    );
                  })}
                </div>
              </div>
            </section>

            <section className="panel metrics-panel">
              <div className="panel-head">
                <div>
                  <span className="eyebrow">Findings</span>
                  <h3>Status breakdown</h3>
                </div>
                <button
                  type="button"
                  className="btn btn-subtle btn-sm"
                  onClick={() => openFindings({ scanId: latest.scan_id })}
                >
                  Open workbench <IconArrowRight />
                </button>
              </div>
              <div className="metric-grid">
                {STATUS_KEYS.map((key) => {
                  const count =
                    key === 'PASS'
                      ? counts.pass
                      : key === 'FAIL'
                        ? counts.fail
                        : key === 'WAIVED'
                          ? counts.waived
                          : key === 'MANUAL'
                            ? counts.manual
                            : key === 'SKIPPED'
                              ? counts.skipped
                              : counts.error;
                  const share = total > 0 ? Math.round((count / total) * 100) : 0;
                  return (
                    <button
                      key={key}
                      type="button"
                      className={`metric-card metric-${key.toLowerCase()}`}
                      onClick={() => openFindings({ scanId: latest.scan_id, status: key })}
                      aria-label={`View ${count} ${key} findings`}
                    >
                      <StatusPill status={key} />
                      <strong className="metric-value">{count}</strong>
                      <span className="metric-share">{share}% of findings</span>
                    </button>
                  );
                })}
              </div>
              <div className="scan-foot">
                <span className="mono scan-id">{latest.scan_id}</span>
                <span>Targets: {latest.targets.join(', ')}</span>
                {latest.finished_at && <span>Completed {formatDate(latest.finished_at)}</span>}
                {report?.scan_digest_sha256 && (
                  <span className="mono" title={report.scan_digest_sha256}>
                    digest {shortDigest(report.scan_digest_sha256)}
                  </span>
                )}
              </div>
            </section>
          </div>

          <section className="panel heatmap-panel">
            <div className="panel-head">
              <div>
                <span className="eyebrow">Risk map</span>
                <h3>Target × audit domain</h3>
                <p className="panel-sub">
                  Worst status per target and audit domain. Select a cell to inspect the worst finding and open the
                  filtered workbench.
                </p>
              </div>
              <div className="heat-legend" aria-label="Heatmap legend">
                {(['FAIL', 'MANUAL', 'WAIVED', 'ERROR', 'SKIPPED', 'PASS'] as const).map((status) => (
                  <span className="heat-legend-item" key={status}>
                    <span className={`heat-swatch heat-${status.toLowerCase()}`} />
                    {status}
                  </span>
                ))}
              </div>
            </div>

            {risk.targets.length === 0 || risk.domains.length === 0 ? (
              <div className="empty-state">No findings to map for this scan.</div>
            ) : (
              <>
                <div className="heatmap-scroll" role="region" aria-label="Target by audit domain risk heatmap" tabIndex={0}>
                  <table className="heatmap">
                    <thead>
                      <tr>
                        <th className="heat-corner">Target</th>
                        {risk.domains.map((domain) => (
                          <th key={domain} scope="col" className="heat-col">
                            {domain}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {risk.targets.map((targetName) => (
                        <tr key={targetName}>
                          <th scope="row" className="heat-row-head">
                            <span className="mono">{targetName}</span>
                          </th>
                          {risk.domains.map((domain) => {
                            const cell = risk.cells.get(`${targetName}\u0000${domain}`);
                            if (!cell) {
                              return (
                                <td key={domain} className="heat-cell-wrap">
                                  <span className="heat-empty" aria-label={`${targetName} ${domain}: no findings`}>
                                    —
                                  </span>
                                </td>
                              );
                            }
                            const isSelected =
                              selectedCell?.target === targetName && selectedCell?.domain === domain;
                            return (
                              <td key={domain} className="heat-cell-wrap">
                                <button
                                  type="button"
                                  className={`heat-cell heat-${cell.worst.status.toLowerCase()} ${
                                    isSelected ? 'is-selected' : ''
                                  }`}
                                  onClick={() =>
                                    setSelectedCell(isSelected ? null : { target: targetName, domain })
                                  }
                                  aria-pressed={isSelected}
                                  aria-label={`${targetName}, ${domain}: ${cell.worst.status} ${cell.worst.severity}, ${cell.findings.length} findings`}
                                >
                                  <span className="heat-status">{cell.worst.status}</span>
                                  <span className="heat-sev">{cell.worst.severity}</span>
                                  {cell.findings.length > 1 && (
                                    <span className="heat-count">{cell.findings.length}</span>
                                  )}
                                </button>
                              </td>
                            );
                          })}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                {selectedCell && chosenCell && (
                  <div className="cell-detail">
                    <div className="cell-detail-main">
                      <span className="eyebrow">Selected cell</span>
                      <strong className="mono">
                        {selectedCell.target} · {selectedCell.domain}
                      </strong>
                      <div className="cell-detail-badges">
                        <StatusPill status={chosenCell.worst.status} />
                        <SeverityBadge severity={chosenCell.worst.severity} />
                        <span className="tag tag-neutral">{chosenCell.findings.length} findings</span>
                      </div>
                      <p>
                        <code className="mono">{chosenCell.worst.check_id}</code> · {chosenCell.worst.title}
                      </p>
                    </div>
                    <button
                      type="button"
                      className="btn btn-primary"
                      onClick={() =>
                        openFindings({
                          scanId: latest.scan_id,
                          target: selectedCell.target,
                          domain: selectedCell.domain,
                        })
                      }
                    >
                      Inspect findings <IconArrowRight />
                    </button>
                  </div>
                )}
              </>
            )}
          </section>

          <section className="panel recent-panel">
            <div className="panel-head">
              <div>
                <span className="eyebrow">History</span>
                <h3>Recent scans</h3>
              </div>
              <button type="button" className="btn btn-subtle btn-sm" onClick={() => go('scans')}>
                All scans <IconChevronRight />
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
                  {scans.slice(0, 8).map((scan) => {
                    const findingsCount =
                      scan.scan_id === latest.scan_id && report
                        ? report.findings.length
                        : (scan.findings ?? (scan.counts ? totalStatusCounts(scan.counts) : undefined));
                    return (
                      <tr key={scan.scan_id}>
                        <td className="mono cell-nowrap">{scan.scan_id}</td>
                        <td>
                          <span className="tag tag-neutral">{scan.status}</span>
                        </td>
                        <td>
                          <div className="tag-row">
                            {scan.targets.map((name) => (
                              <span className="tag tag-muted mono" key={name}>
                                {name}
                              </span>
                            ))}
                          </div>
                        </td>
                        <td>{findingsCount ?? '—'}</td>
                        <td className="cell-nowrap">{formatDate(scan.started_at)}</td>
                        <td className="cell-right">
                          {scan.status === 'completed' && (
                            <button
                              type="button"
                              className="btn btn-subtle btn-sm"
                              onClick={() => openFindings({ scanId: scan.scan_id })}
                            >
                              <IconList /> Findings
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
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
        </>
      )}
    </div>
  );
}
