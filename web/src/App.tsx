import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react';
import { api, setCSRF } from './api';
import type { FindingsPreset } from './stats';
import AuthGate from './AuthGate';
import DashboardView from './DashboardView';
import FindingsView from './FindingsView';
import ScansView from './ScansView';
import TargetsView from './TargetsView';
import {
  IconCheck,
  IconGrid,
  IconList,
  IconLock,
  IconLogOut,
  IconScan,
  IconTarget,
} from './icons';

type View = 'dashboard' | 'targets' | 'scans' | 'findings';

const NAV_GROUPS: Array<{
  label: string;
  items: Array<{ id: View; label: string; icon: ReactNode }>;
}> = [
  {
    label: 'Overview',
    items: [{ id: 'dashboard', label: 'Dashboard', icon: <IconGrid /> }],
  },
  {
    label: 'Operate',
    items: [
      { id: 'targets', label: 'Targets', icon: <IconTarget /> },
      { id: 'scans', label: 'Scans', icon: <IconScan /> },
    ],
  },
  {
    label: 'Analyze',
    items: [{ id: 'findings', label: 'Findings', icon: <IconList /> }],
  },
];

export default function App() {
  const [booting, setBooting] = useState(true);
  const [authed, setAuthed] = useState(false);
  const [setupRequired, setSetupRequired] = useState(false);
  const [username, setUsername] = useState('');
  const [view, setView] = useState<View>('dashboard');
  const [preset, setPreset] = useState<FindingsPreset | null>(null);
  const [toast, setToast] = useState('');
  const toastTimer = useRef<number | null>(null);

  const boot = useCallback(async () => {
    try {
      const status = await api.status();
      setSetupRequired(status.setup_required);
      if (status.authenticated) {
        try {
          const session = await api.session();
          setUsername(session.username || status.username || 'admin');
          setAuthed(true);
        } catch {
          setCSRF('');
          setAuthed(false);
        }
      } else {
        setAuthed(false);
      }
    } catch {
      setAuthed(false);
    } finally {
      setBooting(false);
    }
  }, []);

  useEffect(() => {
    void boot();
  }, [boot]);

  useEffect(() => {
    return () => {
      if (toastTimer.current !== null) window.clearTimeout(toastTimer.current);
    };
  }, []);

  const notify = useCallback((message: string) => {
    setToast(message);
    if (toastTimer.current !== null) window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToast(''), 3200);
  }, []);

  const go = useCallback((next: View) => {
    setPreset(null);
    setView(next);
  }, []);

  const openFindings = useCallback((next?: FindingsPreset) => {
    setPreset(next ?? null);
    setView('findings');
  }, []);

  const handlePresetHandled = useCallback(() => setPreset(null), []);

  async function logout() {
    try {
      await api.logout();
    } catch {
      /* the session may already be expired; clear local state regardless */
    }
    setCSRF('');
    setAuthed(false);
    setUsername('');
    setView('dashboard');
    setPreset(null);
  }

  if (booting) {
    return (
      <main className="boot-screen">
        <section className="boot-card">
          <span className="brand-mark brand-mark-lg">
            <img src="/favicon.svg" alt="" className="brand-icon" />
          </span>
          <span className="eyebrow">RoaGuard · Security Ops</span>
          <strong>Loading console…</strong>
        </section>
      </main>
    );
  }

  if (!authed) {
    return (
      <AuthGate
        setupRequired={setupRequired}
        onAuthed={(name) => {
          setUsername(name);
          setSetupRequired(false);
          setAuthed(true);
          setView('dashboard');
        }}
      />
    );
  }

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <span className="brand-mark">
            <img src="/favicon.svg" alt="" className="brand-icon" />
          </span>
          <div className="brand-copy">
            <strong>RoaGuard</strong>
            <span>Security Ops Console</span>
          </div>
        </div>

        <nav className="nav" aria-label="Primary navigation">
          {NAV_GROUPS.map((group) => (
            <div className="nav-group" key={group.label}>
              <span className="nav-label">{group.label}</span>
              {group.items.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  className={`nav-btn ${view === item.id ? 'is-active' : ''}`}
                  onClick={() => go(item.id)}
                  aria-current={view === item.id ? 'page' : undefined}
                >
                  <span className="nav-icon">{item.icon}</span>
                  <span>{item.label}</span>
                </button>
              ))}
            </div>
          ))}
        </nav>

        <div className="sidebar-spacer" />

        <div className="sidebar-scope">
          <span className="eyebrow">
            <IconLock width={12} height={12} /> Read-only boundary
          </span>
          <p>Target scope is owned by allowlist.yaml on disk. The console cannot widen it.</p>
        </div>

        <div className="sidebar-user">
          <span className="user-avatar" aria-hidden="true">
            {username.slice(0, 1).toUpperCase() || 'A'}
          </span>
          <div className="user-copy">
            <strong>{username || 'admin'}</strong>
            <span>Local admin</span>
          </div>
          <button type="button" className="icon-btn" onClick={() => void logout()} aria-label="Sign out" title="Sign out">
            <IconLogOut />
          </button>
        </div>
      </aside>

      <main className="main">
        <div className="main-inner">
          {view === 'dashboard' && <DashboardView go={go} openFindings={openFindings} />}
          {view === 'targets' && <TargetsView notify={notify} />}
          {view === 'scans' && <ScansView notify={notify} openFindings={openFindings} />}
          {view === 'findings' && (
            <FindingsView notify={notify} preset={preset} onPresetHandled={handlePresetHandled} />
          )}
        </div>
      </main>

      {toast && (
        <div className="toast" role="status" aria-live="polite">
          <IconCheck />
          <span>{toast}</span>
        </div>
      )}
    </div>
  );
}
