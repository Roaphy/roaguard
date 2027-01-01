import type { FindingView, ScanView } from './api';

export interface FindingsPreset {
  scanId?: string;
  target?: string;
  domain?: string;
  status?: string;
  severity?: string;
}

export interface StatusCounts {
  pass: number;
  fail: number;
  waived: number;
  manual: number;
  skipped: number;
  error: number;
}

export function emptyStatusCounts(): StatusCounts {
  return { pass: 0, fail: 0, waived: 0, manual: 0, skipped: 0, error: 0 };
}

export function countStatuses(findings: FindingView[]): StatusCounts {
  const counts = emptyStatusCounts();
  for (const finding of findings) {
    switch (finding.status.toUpperCase()) {
      case 'PASS':
        counts.pass += 1;
        break;
      case 'FAIL':
        counts.fail += 1;
        break;
      case 'WAIVED':
        counts.waived += 1;
        break;
      case 'MANUAL':
        counts.manual += 1;
        break;
      case 'SKIPPED':
        counts.skipped += 1;
        break;
      case 'ERROR':
      default:
        counts.error += 1;
        break;
    }
  }
  return counts;
}

export function totalStatusCounts(counts: StatusCounts): number {
  return counts.pass + counts.fail + counts.waived + counts.manual + counts.skipped + counts.error;
}

export function countSeverities(findings: FindingView[]): Record<string, number> {
  const counts: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const finding of findings) {
    const sev = finding.severity.toLowerCase();
    counts[sev] = (counts[sev] ?? 0) + 1;
  }
  return counts;
}

export function latestCompleted(scans: ScanView[]): ScanView | undefined {
  const completed = scans.filter((scan) => scan.status === 'completed');
  const pool = completed.length > 0 ? completed : scans;
  return [...pool].sort((a, b) => Date.parse(b.started_at) - Date.parse(a.started_at))[0];
}

export const STATUS_ORDER: Record<string, number> = {
  FAIL: 6,
  ERROR: 5,
  MANUAL: 4,
  WAIVED: 3,
  SKIPPED: 2,
  PASS: 1,
};

export function statusRank(status: string): number {
  return STATUS_ORDER[status.toUpperCase()] ?? 0;
}

export function severityRank(severity: string): number {
  switch (severity.toLowerCase()) {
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

export function safeHttpsUrl(raw: string): string | null {
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'https:' ? parsed.href : null;
  } catch {
    return null;
  }
}

export function formatDate(iso?: string): string {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString();
}

export function shortDigest(digest?: string): string {
  if (!digest) return '—';
  if (digest.length <= 20) return digest;
  return `${digest.slice(0, 12)}…${digest.slice(-6)}`;
}
