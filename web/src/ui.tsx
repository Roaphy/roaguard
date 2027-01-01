import { useEffect, useRef, useState, type ReactNode } from 'react';
import { ApiError, copyText, type AllowlistView } from './api';
import {
  IconAlertTriangle,
  IconCheck,
  IconCopy,
  IconLock,
} from './icons';

export function errorText(err: unknown): string {
  if (err instanceof ApiError) return err.message;
  if (err instanceof Error) return err.message;
  return String(err);
}

export function StatusPill({ status }: { status: string }) {
  const normalized = status.toUpperCase();
  return <span className={`pill st-${normalized}`}>{normalized}</span>;
}

export function SeverityBadge({ severity }: { severity: string }) {
  const normalized = severity.toLowerCase();
  return <span className={`sev-badge sev-${normalized}`}>{normalized}</span>;
}

export function ErrorAlert({ message }: { message: string }) {
  if (!message) return null;
  return (
    <div className="alert alert-error" role="alert">
      <IconAlertTriangle />
      <span>{message}</span>
    </div>
  );
}

export function WarningBanner({ message }: { message?: string }) {
  if (!message) return null;
  return (
    <div className="alert alert-warning" role="note">
      <IconAlertTriangle />
      <span>{message}</span>
    </div>
  );
}

export function Notice({ children }: { children: ReactNode }) {
  return (
    <div className="alert alert-notice" role="status">
      <IconLock />
      <span>{children}</span>
    </div>
  );
}

export function CopyButton({
  text,
  label = 'Copy',
  className = '',
  disabled = false,
}: {
  text: string;
  label?: string;
  className?: string;
  disabled?: boolean;
}) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle');
  const timer = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timer.current !== null) window.clearTimeout(timer.current);
    };
  }, []);

  async function handleCopy() {
    const ok = await copyText(text);
    setState(ok ? 'copied' : 'failed');
    if (timer.current !== null) window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setState('idle'), 1800);
  }

  return (
    <button
      type="button"
      className={`btn btn-subtle copy-btn ${state === 'copied' ? 'is-copied' : ''} ${className}`}
      onClick={handleCopy}
      disabled={disabled || !text}
      aria-live="polite"
    >
      {state === 'copied' ? <IconCheck /> : state === 'failed' ? <IconAlertTriangle /> : <IconCopy />}
      <span>{state === 'copied' ? 'Copied' : state === 'failed' ? 'Copy failed' : label}</span>
    </button>
  );
}

export function Ring({
  percent,
  tone = 'neutral',
  size = 'lg',
  center,
  caption,
  ariaLabel,
}: {
  percent: number;
  tone?: string;
  size?: 'lg' | 'sm';
  center: ReactNode;
  caption?: string;
  ariaLabel: string;
}) {
  const pct = Math.max(0, Math.min(100, percent));
  return (
    <div className={`ring ring-${size} tone-${tone}`}>
      <svg viewBox="0 0 120 120" role="img" aria-label={ariaLabel}>
        <circle className="ring-track" cx="60" cy="60" r="52" pathLength={100} />
        <circle
          className="ring-value"
          cx="60"
          cy="60"
          r="52"
          pathLength={100}
          strokeDasharray={`${pct} ${100 - pct}`}
        />
      </svg>
      <div className="ring-center">
        {center}
        {caption && <span className="ring-caption">{caption}</span>}
      </div>
    </div>
  );
}

export function AllowlistBanner({ allowlist }: { allowlist: AllowlistView }) {
  const cidrs = allowlist.allowed_cidrs.length > 0 ? allowlist.allowed_cidrs : ['none'];
  const hosts = allowlist.allowed_hosts.length > 0 ? allowlist.allowed_hosts : ['none'];
  const ports = allowlist.allowed_ports.length > 0 ? allowlist.allowed_ports.map(String) : ['none'];
  return (
    <section className="scope-banner" aria-label="Read-only allowlist boundary">
      <div className="scope-icon">
        <IconLock width={18} height={18} />
      </div>
      <div className="scope-body">
        <div className="scope-title-row">
          <span className="eyebrow">Scope boundary</span>
          <span className="tag tag-neutral">Read-only</span>
        </div>
        <strong>allowlist.yaml is managed on disk</strong>
        <p>
          The console cannot add, edit, or loosen allowed CIDRs, hosts, or ports. Every target save and scan launch is
          re-checked against this allowlist, and the SHA-256/digest path cannot bypass hard-deny ranges.
        </p>
        <div className="scope-chips">
          <span className="scope-kicker">CIDRs</span>
          {cidrs.map((cidr) => (
            <code className="chip mono" key={cidr}>{cidr}</code>
          ))}
          <span className="scope-kicker">Hosts</span>
          {hosts.map((host) => (
            <code className="chip mono" key={host}>{host}</code>
          ))}
          <span className="scope-kicker">Ports</span>
          {ports.map((port) => (
            <code className="chip mono" key={port}>{port}</code>
          ))}
          <span className="scope-kicker">Flags</span>
          <code className="chip mono">loopback={String(allowlist.allow_loopback)}</code>
          <code className="chip mono">private={String(allowlist.allow_private_rfc1918)}</code>
        </div>
      </div>
    </section>
  );
}
