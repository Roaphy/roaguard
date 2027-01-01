// Same-origin API client for the M5a Go server.
//
// Auth model: the session cookie is set by POST /auth/login (browser sends
// it automatically, same-origin); mutating requests carry X-CSRF-Token from
// memory only — never localStorage, never query strings. No token of any
// kind is placed in a URL.

export interface AuthStatus {
  setup_required: boolean;
  authenticated: boolean;
  username?: string;
}

export interface CredentialView {
  configured: boolean;
  mode: string;
  ref?: string;
}

export interface TargetView {
  name: string;
  engine: string;
  flavor?: string;
  host: string;
  port: number;
  database?: string;
  mode: string;
  username?: string;
  tls: {
    verify?: boolean;
    ca_file?: string;
    client_cert_file?: string;
    client_key_file?: string;
    insecure_skip_verify?: boolean;
  };
  labels?: Record<string, string>;
  param_overrides?: Record<string, unknown>;
  credential: CredentialView;
}

export interface AllowlistView {
  schema_version: number;
  allowed_cidrs: string[];
  allowed_hosts: string[];
  allowed_ports: number[];
  allow_loopback: boolean;
  allow_private_rfc1918: boolean;
  summary: string;
}

export interface ScanCounts {
  pass: number;
  fail: number;
  waived: number;
  manual: number;
  skipped: number;
  error: number;
}

export interface ScanView {
  scan_id: string;
  status: string;
  targets: string[];
  started_at: string;
  finished_at?: string;
  roaguard_version?: string;
  findings?: number;
  counts?: ScanCounts;
  scan_digest_sha256?: string;
  read_write_credential_warning?: string;
}

export interface WaiverAnnotation {
  id?: string;
  owner: string;
  reason: string;
  expires_at: string;
}

export interface WaiverView {
  id: string;
  target: string;
  check_id: string;
  owner: string;
  reason: string;
  expires_at: string;
  created_at: string;
  created_by?: string;
  active: boolean;
}

export interface WaiverInput {
  target: string;
  check_id: string;
  owner: string;
  reason: string;
  expires_at: string;
}

export interface EngineMeta {
  engine: string;
  flavors: string[];
  default_port?: number;
  grant_modes: string[];
  grant_path: string;
  read_write_credential_warning?: string;
}

export interface FindingView {
  check_id: string;
  target: string;
  title: string;
  severity: string;
  domain: string;
  kind: string;
  status: string;
  reason?: string;
  error_class?: string;
  advisory_label?: string;
  redacted_evidence?: Array<Record<string, unknown>>;
  remediation: string;
  references?: string[];
  benchmark_ref?: string[];
  waiver?: WaiverAnnotation;
}

export interface ReportTarget {
  name: string;
  engine: string;
  flavor?: string;
  mode?: string;
  version?: string;
  role?: string;
  tls_verified?: boolean;
}

export interface ReportView {
  schema_version?: number;
  roaguard_version?: string;
  scan_id: string;
  started_at?: string;
  finished_at?: string;
  tls_verification_disabled?: boolean;
  read_write_credential_warning?: string;
  scan_digest_sha256?: string;
  targets: ReportTarget[];
  findings: FindingView[];
}

export class ApiError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

let csrfToken = '';

export function setCSRF(token: string): void {
  csrfToken = token;
}

export function getCSRF(): string {
  return csrfToken;
}

async function rawRequest(method: string, path: string, body?: unknown): Promise<{ status: number; parsed: unknown }> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (method !== 'GET' && csrfToken) headers['X-CSRF-Token'] = csrfToken;
  const resp = await fetch(path, {
    method,
    headers,
    credentials: 'same-origin',
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await resp.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = null;
    }
  }
  return { status: resp.status, parsed };
}

function errorOf(parsed: unknown): { code?: string; message?: string } | undefined {
  return (parsed as { error?: { code?: string; message?: string } } | null)?.error;
}

// Refresh the memory-only CSRF token from the session endpoint. This is the
// page-reload bootstrap: the session cookie survives reloads, the token in
// JS memory does not, so App boot (and any csrf_failed self-heal) re-fetches
// it here. Same-origin only; the API sends no CORS headers.
async function refreshCSRF(): Promise<boolean> {
  const { status, parsed } = await rawRequest('GET', '/api/v1/auth/session');
  if (status !== 200) return false;
  const token = (parsed as { csrf_token?: string } | null)?.csrf_token;
  if (!token) return false;
  csrfToken = token;
  return true;
}

async function request<T>(method: string, path: string, body?: unknown, retried = false): Promise<T> {
  const { status, parsed } = await rawRequest(method, path, body);
  if (status >= 200 && status < 300) return parsed as T;
  const err = errorOf(parsed);
  // Self-heal a stale/missing CSRF token (e.g. after reload or token
  // rotation) by re-bootstrapping from the session endpoint and retrying
  // the mutation exactly once.
  if (!retried && status === 403 && err?.code === 'csrf_failed' && path !== '/api/v1/auth/session') {
    if (await refreshCSRF()) {
      return request<T>(method, path, body, true);
    }
  }
  throw new ApiError(status, err?.code ?? 'error', err?.message ?? `request failed (${status})`);
}

export const api = {
  status: () => request<AuthStatus>('GET', '/api/v1/auth/status'),
  setup: (setupToken: string, password: string) =>
    request<{ username: string }>('POST', '/api/v1/auth/setup', { setup_token: setupToken, password }),
  login: async (username: string, password: string) => {
    const out = await request<{ username: string; csrf_token: string }>('POST', '/api/v1/auth/login', {
      username,
      password,
    });
    setCSRF(out.csrf_token);
    return out;
  },
  session: async () => {
    const out = await request<{ username: string; csrf_token?: string }>('GET', '/api/v1/auth/session');
    if (out.csrf_token) setCSRF(out.csrf_token);
    return out;
  },
  logout: () => request<void>('POST', '/api/v1/auth/logout', {}),
  allowlist: () => request<AllowlistView>('GET', '/api/v1/allowlist'),
  listTargets: () => request<TargetView[]>('GET', '/api/v1/targets'),
  createTarget: (target: unknown) => request<TargetView>('POST', '/api/v1/targets', target),
  setCredential: (name: string, password: string, username?: string) =>
    request<{ configured: boolean; mode: string }>(
      'PUT',
      `/api/v1/targets/${encodeURIComponent(name)}/credential`,
      { password, username },
    ),
  deleteTarget: (name: string) => request<void>('DELETE', `/api/v1/targets/${encodeURIComponent(name)}`),
  listScans: () => request<ScanView[]>('GET', '/api/v1/scans'),
  enginesMeta: () => request<{ engines: EngineMeta[] }>('GET', '/api/v1/meta/engines'),
  waivers: () => request<WaiverView[]>('GET', '/api/v1/waivers'),
  createWaiver: (input: WaiverInput) => request<WaiverView>('POST', '/api/v1/waivers', input),
  deleteWaiver: (id: string) => request<void>('DELETE', `/api/v1/waivers/${encodeURIComponent(id)}`),
  getScan: (id: string) => request<ScanView>('GET', `/api/v1/scans/${encodeURIComponent(id)}`),
  startScan: (targets: string[]) =>
    request<ScanView>('POST', '/api/v1/scans', { targets }),
  grants: async (engine: string, mode: string): Promise<string> => {
    const resp = await fetch(`/api/v1/grants/${encodeURIComponent(engine)}?mode=${encodeURIComponent(mode)}`, {
      credentials: 'same-origin',
    });
    if (!resp.ok) throw new ApiError(resp.status, 'error', `grants request failed (${resp.status})`);
    return resp.text();
  },
  // Findings are read through the stored JSON report (the M5a API has no
  // separate findings endpoint), rendered server-side with redaction.
  reportJSON: async (scanID: string): Promise<ReportView> => {
    const resp = await fetch(`/api/v1/scans/${encodeURIComponent(scanID)}/report?format=json`, {
      credentials: 'same-origin',
    });
    if (!resp.ok) throw new ApiError(resp.status, 'error', `report request failed (${resp.status})`);
    return (await resp.json()) as ReportView;
  },
  downloadReport: async (scanID: string, format: 'html' | 'json' | 'sarif'): Promise<void> => {
    const resp = await fetch(`/api/v1/scans/${encodeURIComponent(scanID)}/report?format=${format}`, {
      credentials: 'same-origin',
    });
    if (!resp.ok) throw new ApiError(resp.status, 'error', `download failed (${resp.status})`);
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    const ext = format === 'sarif' ? 'sarif.json' : format;
    a.href = url;
    a.download = `roaguard-${scanID}.${ext}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },
};

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.className = 'clipboard-fallback';
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch {
      ok = false;
    }
    ta.remove();
    return ok;
  }
}
