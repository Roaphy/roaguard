import { useState, type FormEvent } from 'react';
import { api } from './api';
import { ErrorAlert, errorText } from './ui';
import { IconArrowRight, IconLock } from './icons';

export default function AuthGate({
  setupRequired,
  onAuthed,
}: {
  setupRequired: boolean;
  onAuthed: (username: string) => void;
}) {
  const [token, setToken] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function submit(ev: FormEvent) {
    ev.preventDefault();
    setError('');
    if (setupRequired && token.trim() === '') {
      setError('Paste the one-time setup token printed by roaguard serve.');
      return;
    }
    if (password.length < 8) {
      setError('Use an admin password with at least 8 characters.');
      return;
    }
    setBusy(true);
    try {
      if (setupRequired) {
        await api.setup(token.trim(), password);
      }
      const login = await api.login('admin', password);
      onAuthed(login.username || 'admin');
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="auth-screen">
      <section className="auth-card">
        <div className="auth-brand">
          <span className="brand-mark brand-mark-lg">
            <img src="/favicon.svg" alt="" className="brand-icon" />
          </span>
          <div>
            <span className="eyebrow">RoaGuard · Security Ops</span>
            <h1>{setupRequired ? 'Claim this console' : 'Sign in to the console'}</h1>
          </div>
        </div>
        <p className="auth-lede">
          {setupRequired
            ? 'First-run setup. Paste the one-time token printed to roaguard serve stderr, then choose the local admin password.'
            : 'Local single-admin console for the roaguard serve API. Credentials stay on this machine.'}
        </p>
        <form className="auth-form" onSubmit={submit}>
          <input
            type="text"
            name="username"
            value="admin"
            autoComplete="username"
            readOnly
            tabIndex={-1}
            aria-hidden="true"
            className="sr-only"
          />
          {setupRequired && (
            <label className="field">
              <span>One-time setup token</span>
              <input
                value={token}
                onChange={(e) => setToken(e.target.value)}
                autoComplete="one-time-code"
                placeholder="Paste setup token"
                autoFocus
                required
              />
            </label>
          )}
          <label className="field">
            <span>{setupRequired ? 'Admin password' : 'Password'}</span>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete={setupRequired ? 'new-password' : 'current-password'}
              placeholder={setupRequired ? 'At least 8 characters' : 'Local admin password'}
              autoFocus={!setupRequired}
              required
            />
          </label>
          {error && <ErrorAlert message={error} />}
          <button className="btn btn-primary btn-block" disabled={busy} type="submit">
            {busy ? (
              'Working…'
            ) : (
              <>
                <IconLock />
                <span>{setupRequired ? 'Complete setup & sign in' : 'Sign in'}</span>
                <IconArrowRight />
              </>
            )}
          </button>
        </form>
        <div className="auth-foot">
          <span className="tag tag-neutral">Loopback-first</span>
          <span className="tag tag-neutral">Strict CSP</span>
          <span className="tag tag-neutral">HttpOnly session</span>
        </div>
      </section>
    </main>
  );
}
