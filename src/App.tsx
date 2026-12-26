import { useEffect, useRef, useState, type ChangeEvent } from 'react';
import {
  AlertTriangle,
  Bell,
  ExternalLink,
  FolderOpen,
  KeyRound,
  Lock,
  Megaphone,
  Play,
  Plus,
  RotateCw,
  Search,
  Server,
  Settings,
  ShieldCheck,
  Square,
  Trash2,
  Volume2,
  VolumeX,
} from 'lucide-react';
import { apiFetch, formatBytes, formatUptime } from './api';
import { AmbientBackdrop } from './components/AmbientBackdrop';
import { AuthGate } from './components/AuthGate';
import { BotDetail, type DetailTab } from './components/BotDetail';
import { BrandMark } from './components/BrandMark';
import { CommandPalette } from './components/CommandPalette';
import { CreateBotModal } from './components/CreateBotModal';
import { CrystalGlassButton } from './components/CrystalGlassButton';
import { FileManager } from './components/FileManager';
import { LogConsole } from './components/LogConsole';
import { VCodesPanel } from './components/VCodesPanel';
import type { ActivityItem, AuthStatus, Bot, SessionUser, ToastMessage } from './types';
import { audioEngine } from './utils/audioEngine';
import {
  readSafeStorage,
  sanitizeMediaUrl,
  sanitizeUiErrorMessage,
  writeSafeStorage,
} from './utils/security';

type MainView = 'overview' | 'bots' | 'files' | 'logs' | 'admin' | 'detail';

export default function App() {
  const [view, setView] = useState<MainView>('overview');
  const [detailTab, setDetailTab] = useState<DetailTab>('console');

  const [authStatus, setAuthStatus] = useState<AuthStatus | null>(null);
  const [authChecking, setAuthChecking] = useState(true);
  const [currentUser, setCurrentUser] = useState<SessionUser | null>(null);
  const [sessionNotice, setSessionNotice] = useState('');
  const [banner, setBanner] = useState<{ announcement: string; announcementLevel: 'info' | 'warn' | 'critical' }>({
    announcement: '',
    announcementLevel: 'info',
  });

  const [bots, setBots] = useState<Bot[]>([]);
  const [loadingBots, setLoadingBots] = useState(false);
  const [activity, setActivity] = useState<ActivityItem[]>([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const [selectedBotId, setSelectedBotId] = useState<string | null>(null);
  const [activeToolBotId, setActiveToolBotId] = useState<string | null>(null);

  // Bots list search & status filter
  const [botSearch, setBotSearch] = useState('');
  const [botFilter, setBotFilter] = useState<'all' | 'running' | 'stopped' | 'crashed'>('all');
  const [confirmDeleteBot, setConfirmDeleteBot] = useState<Bot | null>(null);

  // Audio & BrandMark preferences
  const [muted, setMuted] = useState(false);
  const [volume, setVolume] = useState(55);
  const [customTrackUrl, setCustomTrackUrl] = useState(() =>
    readSafeStorage('spyhosting_track_url', '', (v) => (typeof v === 'string' ? sanitizeMediaUrl(v) : ''))
  );
  const [customLogoUrl, setCustomLogoUrl] = useState(() =>
    readSafeStorage('spyhosting_logo_url', '', (v) => (typeof v === 'string' ? sanitizeMediaUrl(v) : ''))
  );

  // Popovers & modals
  const [showSettings, setShowSettings] = useState(false);
  const [showMailbox, setShowMailbox] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [showDeploy, setShowDeploy] = useState(false);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const lastActivityIdRef = useRef<number>(0);

  function pushToast(text: string, tone: 'info' | 'ok' | 'err' = 'info') {
    const id = Date.now() + Math.floor(Math.random() * 1000);
    setToasts((prev) => [...prev.slice(-3), { id, text, tone }]);
    window.setTimeout(() => setToasts((prev) => prev.filter((t) => t.id !== id)), 3600);
  }

  useEffect(() => {
    let active = true;
    async function bootstrap() {
      try {
        const status = await apiFetch<AuthStatus>('/api/auth/status');
        if (!active) return;
        setAuthStatus(status);
        setBanner({
          announcement: status.announcement || '',
          announcementLevel: status.announcementLevel || 'info',
        });
      } catch {
        // ignore
      }
      // Restore persistent session across page refreshes & browser restarts (cookie or localStorage)
      try {
        const me = await apiFetch<{ user: SessionUser }>('/api/auth/me');
        if (!active) return;
        setCurrentUser(me.user);
      } catch (err) {
        if (!active) return;
        const msg = sanitizeUiErrorMessage(err);
        if (/banned|expired|terminated|disabled/i.test(msg)) {
          setSessionNotice(msg);
        }
      } finally {
        if (active) setAuthChecking(false);
      }
    }
    void bootstrap();
    return () => { active = false; };
  }, []);

  useEffect(() => {
    audioEngine.setVolume(volume / 100);
  }, [volume]);

  useEffect(() => {
    audioEngine.setMuted(muted);
  }, [muted]);

  useEffect(() => {
    audioEngine.setCustomTrack(customTrackUrl);
    writeSafeStorage('spyhosting_track_url', customTrackUrl);
  }, [customTrackUrl]);

  useEffect(() => {
    audioEngine.setSuppressed(!currentUser);
  }, [currentUser]);

  // Global Ctrl+K & Escape shortcuts
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if (currentUser) setPaletteOpen((o) => !o);
      } else if (e.key === 'Escape') {
        setPaletteOpen(false);
        setShowDeploy(false);
        setShowSettings(false);
        setShowMailbox(false);
        setConfirmDeleteBot(null);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [currentUser]);

  async function refreshAll(showSkeleton = false) {
    if (!currentUser) return;
    if (showSkeleton) setLoadingBots(true);
    try {
      const [meData, bData, aData, bannerData] = await Promise.all([
        apiFetch<{ user: SessionUser }>('/api/auth/me'),
        apiFetch<{ bots: Bot[] }>('/api/bots'),
        apiFetch<{ activity: ActivityItem[] }>('/api/activity'),
        apiFetch<{ announcement: string; announcementLevel: 'info' | 'warn' | 'critical' }>('/api/system/banner'),
      ]);
      setCurrentUser(meData.user);
      setBots(bData.bots);
      setBanner({
        announcement: bannerData.announcement || '',
        announcementLevel: bannerData.announcementLevel || 'info',
      });
      const latestId = aData.activity[0]?.id ?? 0;
      if (lastActivityIdRef.current > 0 && latestId > lastActivityIdRef.current) {
        setUnreadCount((c) => c + 1);
        audioEngine.playNotificationChimeSfx();
      }
      lastActivityIdRef.current = latestId;
      setActivity(aData.activity);
    } catch (err) {
      const msg = sanitizeUiErrorMessage(err);
      if (msg && msg !== 'Authentication required' && msg !== 'Authentication required.' && msg !== 'Invalid or expired session') {
        setSessionNotice(msg);
      }
      setCurrentUser(null);
      setBots([]);
      setActivity([]);
      setSelectedBotId(null);
      setActiveToolBotId(null);
      setView('overview');
    } finally {
      if (showSkeleton) setLoadingBots(false);
    }
  }

  useEffect(() => {
    if (!currentUser?.id) return;
    void refreshAll(true);
    const timer = window.setInterval(() => void refreshAll(false), 3000);
    return () => window.clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [currentUser?.id]);

  function handleBotCreated(created: Bot) {
    setBots((prev) => [created, ...prev]);
    setSelectedBotId(created.id);
    setActiveToolBotId(created.id);
    setDetailTab('console');
    setView('detail');
    setShowDeploy(false);
    audioEngine.playActionChimeSfx();
    pushToast(`Created isolated bot ${created.name}`, 'ok');
  }

  async function handleQuickAction(botId: string, action: 'start' | 'stop' | 'restart') {
    try {
      const updated = await apiFetch<Bot>(`/api/bots/${botId}/${action}`, { method: 'POST' });
      setBots((prev) => prev.map((b) => (b.id === updated.id ? updated : b)));
      audioEngine.playActionChimeSfx();
      pushToast(`${updated.name}: ${action} complete`, 'ok');
    } catch (err) {
      pushToast(sanitizeUiErrorMessage(err), 'err');
    }
  }

  async function handleDeleteBotConfirmed(bot: Bot) {
    try {
      await apiFetch(`/api/bots/${bot.id}`, { method: 'DELETE' });
      setBots((prev) => prev.filter((b) => b.id !== bot.id));
      if (selectedBotId === bot.id) setSelectedBotId(null);
      if (activeToolBotId === bot.id) setActiveToolBotId(null);
      setConfirmDeleteBot(null);
      if (view === 'detail') setView('bots');
      pushToast(`Deleted ${bot.name}`, 'ok');
    } catch (err) {
      pushToast(sanitizeUiErrorMessage(err), 'err');
    }
  }

  function handleLogoUpload(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 2 * 1024 * 1024) {
      pushToast('Logo must be under 2 MB (PNG/JPEG/WEBP/GIF).', 'err');
      return;
    }
    if (!/^image\/(png|jpeg|webp|gif)$/i.test(file.type)) {
      pushToast('Only PNG, JPEG, WEBP, or GIF images are allowed.', 'err');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const safe = sanitizeMediaUrl(String(reader.result || ''));
      if (safe) {
        setCustomLogoUrl(safe);
        writeSafeStorage('spyhosting_logo_url', safe);
        pushToast('Custom BrandMark updated.', 'ok');
      }
    };
    reader.readAsDataURL(file);
  }

  async function handleLogout() {
    try {
      await apiFetch('/api/auth/logout', { method: 'POST' });
    } catch {
      // ignore network errors on logout
    }
    setCurrentUser(null);
    setSessionNotice('');
    setBots([]);
    setActivity([]);
    setSelectedBotId(null);
    setActiveToolBotId(null);
    setShowSettings(false);
    setShowMailbox(false);
    setView('overview');
  }

  function openBot(botId: string, tab: DetailTab = 'console') {
    setSelectedBotId(botId);
    setActiveToolBotId(botId);
    setDetailTab(tab);
    setView('detail');
  }

  const isAdmin = currentUser?.role === 'admin';
  const userLimits = currentUser?.role === 'vuser' ? (currentUser.limits ?? null) : null;
  const atBotLimit = Boolean(userLimits && bots.length >= userLimits.maxBots);
  const expiresAtDate =
    currentUser?.role === 'vuser' && currentUser.expiresAt
      ? new Date(currentUser.expiresAt)
      : null;
  const expiryDaysLeft =
    expiresAtDate && !Number.isNaN(expiresAtDate.getTime())
      ? Math.max(0, Math.ceil((expiresAtDate.getTime() - Date.now()) / 86400000))
      : null;

  function openDeploy() {
    if (atBotLimit && userLimits) {
      pushToast(`Bot limit reached (${bots.length}/${userLimits.maxBots}).`, 'err');
      return;
    }
    setShowDeploy(true);
  }

  const runningCount = bots.filter((b) => b.status === 'running').length;
  const stoppedCount = bots.length - runningCount;
  const crashedCount = bots.filter((b) => b.status === 'crashed' || b.crashLoop).length;
  const uptimePct = bots.length ? Math.round((runningCount / bots.length) * 100) : 0;
  const selectedBot = bots.find((b) => b.id === selectedBotId) || null;
  const activeToolBot =
    bots.find((b) => b.id === activeToolBotId) ||
    bots.find((b) => b.status === 'running') ||
    bots[0] ||
    null;

  const filteredBots = bots.filter((b) => {
    const q = botSearch.trim().toLowerCase();
    if (
      q &&
      !b.name.toLowerCase().includes(q) &&
      !b.entrypoint.toLowerCase().includes(q) &&
      !b.ownerName.toLowerCase().includes(q)
    ) {
      return false;
    }
    if (botFilter === 'running') return b.status === 'running';
    if (botFilter === 'stopped') return b.status === 'stopped';
    if (botFilter === 'crashed') return b.status === 'crashed' || b.crashLoop;
    return true;
  });

  const botSelector = activeToolBot ? (
    <select
      value={activeToolBot.id}
      onChange={(e) => setActiveToolBotId(e.target.value)}
      aria-label="Select bot workspace"
      className="crystal-input rounded-xl px-2.5 py-1 font-mono text-xs font-medium text-[#0F172A]"
    >
      {bots.map((b) => (
        <option key={b.id} value={b.id}>
          {b.name} ({b.crashLoop ? 'crash loop' : b.status})
        </option>
      ))}
    </select>
  ) : null;

  const navItems: Array<[MainView, string]> = [
    ['overview', 'Home'],
    ['bots', 'Bots'],
    ['files', 'Files'],
    ['logs', 'Logs'],
    ...(isAdmin ? ([['admin', 'Admin']] as Array<[MainView, string]>) : []),
  ];

  // Unauthenticated view: clean frosted crystal-glass Sign In with SpyHosting logo
  if (!currentUser) {
    return (
      <div className="relative min-h-screen text-[#0F172A]">
        <AmbientBackdrop />
        <div className="relative z-10 px-4">
          {authStatus && !authChecking ? (
            <AuthGate
              authStatus={authStatus}
              customLogoUrl={customLogoUrl}
              sessionNotice={sessionNotice}
              onAuthenticated={(user) => {
                setSessionNotice('');
                setCurrentUser(user);
                if (user.role === 'admin') {
                  setAuthStatus({ ...authStatus, configured: true });
                }
                setView('overview');
              }}
            />
          ) : (
            <div className="flex min-h-screen items-center justify-center">
              <div className="skeleton h-64 w-full max-w-md rounded-3xl" />
            </div>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="relative flex min-h-screen flex-col text-[#0F172A]">
      <AmbientBackdrop />

      {/* Sticky 3-Zone Frosted Crystal Header */}
      <header className="sticky top-0 z-30 h-14 border-b border-white/85 bg-white/80 backdrop-blur-[5px]">
        <div className="mx-auto flex h-full max-w-[1200px] items-center justify-between gap-4 px-4 sm:px-6">
          {/* Zone 1: BrandMark + wordmark + quick Bot Switcher */}
          <div className="flex items-center gap-3 min-w-0 shrink-0">
            <button
              type="button"
              onClick={() => setView('overview')}
              className="flex items-center gap-2.5 whitespace-nowrap shrink-0"
            >
              <BrandMark size="sm" customLogoUrl={customLogoUrl} />
              <span className="font-display text-lg font-bold tracking-tight text-[#0F172A]">
                SpyHosting
              </span>
            </button>
            {bots.length > 0 && (
              <select
                value={view === 'detail' && selectedBotId ? selectedBotId : ''}
                onChange={(e) => {
                  const id = e.target.value;
                  if (id) openBot(id, 'console');
                }}
                aria-label="Quick jump to bot"
                className="hidden lg:block crystal-input max-w-[180px] rounded-xl px-2.5 py-1 font-mono text-[11px] font-medium text-[#0F172A]"
              >
                <option value="">Switch bot...</option>
                {bots.map((b) => (
                  <option key={b.id} value={b.id}>
                    {b.name} · {b.runtime === 'node' ? `Node ${b.runtimeVersion}` : `Py ${b.runtimeVersion}`}
                  </option>
                ))}
              </select>
            )}
          </div>

          {/* Zone 2: Clean 5-link section navigation (desktop) */}
          <nav className="hidden items-center gap-1 md:flex">
            {navItems.map(([id, label]) => {
              const active = view === id || (id === 'bots' && view === 'detail');
              return (
                <CrystalGlassButton
                  key={id}
                  variant="tab"
                  active={active}
                  onClick={() => setView(id)}
                  className="min-h-[38px] rounded-xl px-3.5 py-1.5 text-xs"
                >
                  {label}
                </CrystalGlassButton>
              );
            })}
          </nav>

          {/* Zone 3: Ctrl+K + Alerts + Settings */}
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              className="hidden sm:inline-flex items-center rounded-xl border border-slate-300/70 bg-white/75 px-2.5 py-1.5 font-mono text-[11px] font-medium text-[#475569] hover:text-[#0F172A] whitespace-nowrap shrink-0"
            >
              Ctrl+K
            </button>

            <button
              type="button"
              onClick={() => {
                setShowMailbox((s) => !s);
                setShowSettings(false);
                setUnreadCount(0);
              }}
              className="relative flex h-10 w-10 items-center justify-center rounded-2xl border border-white/80 bg-white/70 text-[#1E293B] hover:bg-white/95"
              aria-label="Recent alerts"
            >
              <Bell className="h-4 w-4" />
              {unreadCount > 0 && (
                <span className="absolute right-1.5 top-1.5 flex h-4 min-w-[16px] items-center justify-center rounded-full bg-[#0284C7] px-1 font-mono text-[10px] font-semibold text-white">
                  {unreadCount}
                </span>
              )}
            </button>

            <button
              type="button"
              onClick={() => {
                setShowSettings((s) => !s);
                setShowMailbox(false);
              }}
              className="flex h-10 w-10 items-center justify-center rounded-2xl border border-white/80 bg-white/70 text-[#1E293B] hover:bg-white/95"
              aria-label="Settings"
            >
              <Settings className="h-4 w-4" />
            </button>
          </div>
        </div>
      </header>

      {/* Global Announcement Banner (Admin controlled) */}
      {banner.announcement && (
        <div
          className={`relative z-20 border-b px-4 py-2 text-center text-xs font-medium ${
            banner.announcementLevel === 'critical'
              ? 'border-rose-200 bg-rose-50 text-rose-800'
              : banner.announcementLevel === 'warn'
                ? 'border-amber-200 bg-amber-50 text-amber-800'
                : 'border-sky-200 bg-sky-50 text-[#0284C7]'
          }`}
        >
          <span className="inline-flex items-center gap-2">
            <Megaphone className="h-3.5 w-3.5 shrink-0" />
            {banner.announcement}
          </span>
        </div>
      )}

      {/* Main Content Container */}
      <main className="relative z-10 mx-auto w-full max-w-[1200px] flex-1 px-4 py-6 pb-24 sm:px-6 md:pb-10">
        {/* HOME SECTION: Focused strictly on essentials */}
        {view === 'overview' && (
          <div className="space-y-6">
            <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
              <div>
                <h1 className="font-display text-3xl font-extrabold tracking-tight text-[#0F172A]">
                  Home
                </h1>
                <p className="mt-1 text-sm text-[#475569] tabular-nums">
                  {runningCount} running · {stoppedCount} stopped · {bots.length} total bots
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <CrystalGlassButton variant="secondary" onClick={() => setView('files')}>
                  <FolderOpen className="h-4 w-4 text-[#0284C7]" />
                  File Manager
                </CrystalGlassButton>
                <CrystalGlassButton
                  variant={atBotLimit ? 'secondary' : 'primary'}
                  disabled={atBotLimit}
                  onClick={openDeploy}
                  title={
                    atBotLimit && userLimits
                      ? `Bot limit reached (${bots.length}/${userLimits.maxBots})`
                      : 'Add a new bot workspace'
                  }
                >
                  {atBotLimit ? <Lock className="h-4 w-4" /> : <Plus className="h-4 w-4" />}
                  {atBotLimit && userLimits
                    ? `Limit Reached (${bots.length}/${userLimits.maxBots})`
                    : 'Add New Bot'}
                </CrystalGlassButton>
              </div>
            </div>

            {/* V-Code user quota & expiry banner */}
            {userLimits && (
              <div
                className={`crystal-glass flex flex-wrap items-center justify-between gap-3 rounded-2xl px-4 py-3 text-xs ${
                  expiryDaysLeft !== null && expiryDaysLeft <= 3
                    ? 'border border-amber-300/80 bg-amber-50/70'
                    : ''
                }`}
              >
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11px] text-[#1E293B] tabular-nums">
                  <span className="inline-flex items-center gap-1.5 font-sans font-semibold text-[#0F172A]">
                    {expiryDaysLeft !== null && expiryDaysLeft <= 3 ? (
                      <AlertTriangle className="h-3.5 w-3.5 text-amber-600" />
                    ) : (
                      <KeyRound className="h-3.5 w-3.5 text-[#0284C7]" />
                    )}
                    {currentUser.displayName}
                  </span>
                  <span>
                    Bots: <strong>{bots.length}</strong> / {userLimits.maxBots}
                  </span>
                  <span>Max RAM: {userLimits.maxRamMb} MB</span>
                  <span>Max CPU: {userLimits.maxCpuPercent}%</span>
                  <span>Max Disk: {userLimits.maxDiskMb} MB</span>
                </div>
                <div
                  className={`font-mono text-[11px] font-semibold tabular-nums ${
                    expiryDaysLeft !== null && expiryDaysLeft <= 3
                      ? 'text-amber-700'
                      : 'text-[#475569]'
                  }`}
                >
                  {expiresAtDate && expiryDaysLeft !== null
                    ? `Expires ${expiresAtDate.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' })} (${expiryDaysLeft}d left)`
                    : 'Expires: Never (Unlimited)'}
                </div>
              </div>
            )}

            {/* 4 Key Metrics */}
            <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
              <div className="crystal-glass rounded-3xl p-5">
                <div className="text-xs font-medium text-[#475569]">Total bots</div>
                <div className="mt-1 font-mono text-3xl font-bold text-[#0F172A] tabular-nums">{bots.length}</div>
              </div>
              <div className="crystal-glass rounded-3xl p-5">
                <div className="text-xs font-medium text-[#475569]">Running</div>
                <div className="mt-1 font-mono text-3xl font-bold text-emerald-700 tabular-nums">{runningCount}</div>
              </div>
              <div className="crystal-glass rounded-3xl p-5">
                <div className="text-xs font-medium text-[#475569]">Crashed</div>
                <div className="mt-1 font-mono text-3xl font-bold text-rose-700 tabular-nums">{crashedCount}</div>
              </div>
              <div className="crystal-glass rounded-3xl p-5">
                <div className="text-xs font-medium text-[#475569]">Active rate</div>
                <div className="mt-1 font-mono text-3xl font-bold text-[#0284C7] tabular-nums">{uptimePct}%</div>
              </div>
            </div>

            {/* Your Bots (compact cards with direct controls) */}
            {loadingBots ? (
              <div className="grid gap-4 md:grid-cols-2">
                {[1, 2].map((i) => <div key={i} className="skeleton h-40 rounded-3xl" />)}
              </div>
            ) : bots.length === 0 ? (
              <div className="crystal-glass flex flex-col items-center rounded-3xl px-6 py-14 text-center">
                <div className="flex h-12 w-12 items-center justify-center rounded-2xl border border-slate-200 bg-white/90 text-[#0284C7] shadow-sm">
                  <Server className="h-5 w-5" />
                </div>
                <h2 className="mt-4 font-display text-base font-bold text-[#0F172A]">No bots deployed yet</h2>
                <p className="mt-1 max-w-sm text-xs text-[#475569]">
                  Add your first isolated Python or Node.js bot workspace to get started.
                </p>
                <div className="mt-5">
                  <CrystalGlassButton
                    variant={atBotLimit ? 'secondary' : 'primary'}
                    disabled={atBotLimit}
                    onClick={openDeploy}
                  >
                    {atBotLimit ? <Lock className="h-4 w-4" /> : <Plus className="h-4 w-4" />}
                    {atBotLimit ? 'Bot limit reached' : 'Add New Bot'}
                  </CrystalGlassButton>
                </div>
              </div>
            ) : (
              <div className="grid gap-4 md:grid-cols-2">
                {bots.map((bot) => (
                  <div
                    key={bot.id}
                    className="crystal-glass flex flex-col gap-4 rounded-3xl p-5 transition-all duration-150 hover:bg-white/75"
                  >
                    <div className="flex items-start justify-between gap-3">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <button
                            type="button"
                            onClick={() => openBot(bot.id, 'console')}
                            className="truncate text-left font-mono text-sm font-semibold text-[#0F172A] hover:text-[#0284C7]"
                          >
                            {bot.name}
                          </button>
                          <span className="rounded-md border border-sky-200 bg-sky-50 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#0284C7] whitespace-nowrap">
                            {bot.runtime === 'node' ? `Node.js ${bot.runtimeVersion}` : `Python ${bot.runtimeVersion}`}
                          </span>
                          {isAdmin && bot.ownerId !== 'admin' && (
                            <span className="rounded-md border border-indigo-200 bg-indigo-50 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-indigo-700 whitespace-nowrap">
                              {bot.ownerName}
                            </span>
                          )}
                        </div>
                        <div className="mt-0.5 font-mono text-[11px] text-[#64748B] tabular-nums">
                          ID: {bot.id.slice(0, 8)}
                          {bot.primaryPort ? ` · Port ${bot.primaryPort}` : ''}
                        </div>
                      </div>
                      <span
                        className={`text-xs font-semibold whitespace-nowrap shrink-0 ${
                          bot.crashLoop
                            ? 'text-rose-700'
                            : bot.status === 'running'
                              ? 'text-emerald-700'
                              : bot.status === 'crashed'
                                ? 'text-amber-700'
                                : 'text-[#475569]'
                        }`}
                      >
                        {bot.crashLoop ? 'Crash loop' : bot.status.charAt(0).toUpperCase() + bot.status.slice(1)}
                      </span>
                    </div>

                    {bot.resourceAlerts && bot.resourceAlerts.length > 0 && (
                      <div className="space-y-1">
                        {bot.resourceAlerts.slice(0, 2).map((al, idx) => (
                          <div
                            key={`${al.kind}-${idx}`}
                            className={`flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-[11px] font-medium ${
                              al.severity === 'critical'
                                ? 'border-rose-200 bg-rose-50 text-rose-700'
                                : 'border-amber-200 bg-amber-50 text-amber-800'
                            }`}
                          >
                            <AlertTriangle className="h-3 w-3 shrink-0" />
                            <span className="truncate">{al.message}</span>
                          </div>
                        ))}
                      </div>
                    )}

                    <div className="grid grid-cols-4 gap-2 border-t border-slate-200/70 pt-3 font-mono text-xs text-[#0F172A] tabular-nums">
                      <div>
                        <div className="font-sans text-[11px] font-medium text-[#64748B]">CPU</div>
                        {bot.cpuPercent.toFixed(1)}%
                      </div>
                      <div>
                        <div className="font-sans text-[11px] font-medium text-[#64748B]">RAM</div>
                        {Math.round(bot.ramMb)} MB
                      </div>
                      <div>
                        <div className="font-sans text-[11px] font-medium text-[#64748B]">Uptime</div>
                        {formatUptime(bot.uptimeSeconds)}
                      </div>
                      <div>
                        <div className="font-sans text-[11px] font-medium text-[#64748B]">Restarts</div>
                        {bot.restartCount}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200/70 pt-3">
                      <div className="flex items-center gap-1.5">
                        {bot.status === 'running' ? (
                          <>
                            <button
                              type="button"
                              onClick={() => void handleQuickAction(bot.id, 'restart')}
                              className="inline-flex items-center gap-1 rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 text-[11px] font-semibold text-[#1E293B] hover:bg-slate-50"
                            >
                              <RotateCw className="h-3 w-3 text-[#0284C7]" /> Restart
                            </button>
                            <button
                              type="button"
                              onClick={() => void handleQuickAction(bot.id, 'stop')}
                              className="inline-flex items-center gap-1 rounded-xl border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-[11px] font-semibold text-rose-700 hover:bg-rose-100"
                            >
                              <Square className="h-3 w-3" /> Stop
                            </button>
                          </>
                        ) : (
                          <button
                            type="button"
                            onClick={() => void handleQuickAction(bot.id, 'start')}
                            className="inline-flex items-center gap-1 rounded-xl border border-emerald-200 bg-emerald-50 px-2.5 py-1.5 text-[11px] font-semibold text-emerald-700 hover:bg-emerald-100"
                          >
                            <Play className="h-3 w-3" /> Start
                          </button>
                        )}
                      </div>

                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => { setActiveToolBotId(bot.id); setView('files'); }}
                          className="inline-flex items-center gap-1 rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 text-[11px] font-semibold text-[#475569] hover:text-[#0F172A]"
                        >
                          <FolderOpen className="h-3 w-3" /> Files
                        </button>
                        <button
                          type="button"
                          onClick={() => openBot(bot.id, 'console')}
                          className="inline-flex items-center gap-1 rounded-xl border border-sky-200 bg-sky-50 px-2.5 py-1.5 text-[11px] font-semibold text-[#0284C7] hover:bg-sky-100"
                        >
                          Manage
                        </button>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}

            {/* Compact Live Logs box right on Home */}
            {activeToolBot && (
              <LogConsole
                botId={activeToolBot.id}
                botName={activeToolBot.name}
                title="Live Logs"
                heightClass="h-[320px]"
                onToast={pushToast}
                headerControls={
                  <div className="flex items-center gap-2">
                    {botSelector}
                    <button
                      type="button"
                      onClick={() => setView('logs')}
                      className="inline-flex items-center gap-1 rounded-xl border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-semibold text-[#0284C7] hover:bg-sky-50 whitespace-nowrap shrink-0"
                    >
                      <ExternalLink className="h-3 w-3" />
                      Full view
                    </button>
                  </div>
                }
              />
            )}
          </div>
        )}

        {/* BOTS SECTION: Full management directory */}
        {view === 'bots' && (
          <div className="space-y-5">
            <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
              <div>
                <h1 className="font-display text-3xl font-extrabold tracking-tight text-[#0F172A]">Bots</h1>
                <p className="mt-1 text-sm text-[#475569] tabular-nums">
                  Manage lifecycles, limits, files, and delete workspaces
                </p>
              </div>
              <CrystalGlassButton
                variant={atBotLimit ? 'secondary' : 'primary'}
                disabled={atBotLimit}
                onClick={openDeploy}
                title={
                  atBotLimit && userLimits
                    ? `Bot limit reached (${bots.length}/${userLimits.maxBots})`
                    : 'Add a new bot workspace'
                }
              >
                {atBotLimit ? <Lock className="h-4 w-4" /> : <Plus className="h-4 w-4" />}
                {atBotLimit && userLimits
                  ? `Limit Reached (${bots.length}/${userLimits.maxBots})`
                  : 'Add New Bot'}
              </CrystalGlassButton>
            </div>

            <div className="crystal-glass flex flex-wrap items-center justify-between gap-3 rounded-3xl p-4">
              <div className="relative flex-1 min-w-[200px]">
                <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#64748B]" />
                <input
                  value={botSearch}
                  onChange={(e) => setBotSearch(e.target.value)}
                  placeholder="Search bots by name, owner, or entrypoint..."
                  className="crystal-input w-full rounded-xl py-2 pl-9 pr-3 text-xs text-[#0F172A]"
                />
              </div>
              <div className="flex items-center gap-1 rounded-xl border border-slate-200 bg-slate-100/90 p-0.5">
                {(['all', 'running', 'stopped', 'crashed'] as const).map((f) => (
                  <button
                    key={f}
                    type="button"
                    onClick={() => setBotFilter(f)}
                    className={`rounded-lg px-3 py-1.5 text-xs font-semibold capitalize transition-colors ${
                      botFilter === f ? 'bg-white text-[#0284C7] shadow-sm' : 'text-[#475569] hover:text-[#0F172A]'
                    }`}
                  >
                    {f}
                  </button>
                ))}
              </div>
            </div>

            <div className="crystal-glass overflow-x-auto rounded-3xl">
              <table className="w-full min-w-[680px] text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200/80 bg-white/60 text-[11px] font-semibold text-[#64748B]">
                    <th className="px-5 py-3">Workspace</th>
                    <th className="px-3 py-3">Status</th>
                    <th className="px-3 py-3">Entrypoint</th>
                    <th className="px-3 py-3">CPU / RAM</th>
                    <th className="px-3 py-3">Disk</th>
                    <th className="px-5 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/60 bg-slate-50/75">
                  {filteredBots.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-6 py-10 text-center text-xs text-[#475569]">
                        No bots match your current filter.
                      </td>
                    </tr>
                  ) : (
                    filteredBots.map((bot) => (
                      <tr key={bot.id} className="hover:bg-sky-50/60 transition-colors">
                        <td className="px-5 py-3">
                          <div className="flex flex-wrap items-center gap-2">
                            <button
                              type="button"
                              onClick={() => openBot(bot.id, 'console')}
                              className="font-mono text-xs font-semibold text-[#0F172A] hover:text-[#0284C7]"
                            >
                              {bot.name}
                            </button>
                            <span className="rounded-md border border-sky-200 bg-sky-50 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#0284C7]">
                              {bot.runtime === 'node' ? `Node ${bot.runtimeVersion}` : `Py ${bot.runtimeVersion}`}
                            </span>
                            {isAdmin && bot.ownerId !== 'admin' && (
                              <span className="rounded-md border border-indigo-200 bg-indigo-50 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-indigo-700">
                                {bot.ownerName}
                              </span>
                            )}
                          </div>
                          <div className="mt-0.5 font-mono text-[10px] text-[#64748B] tabular-nums">
                            {bot.id.slice(0, 8)}
                          </div>
                        </td>
                        <td className="px-3 py-3">
                          <span
                            className={`text-xs font-semibold ${
                              bot.crashLoop
                                ? 'text-rose-700'
                                : bot.status === 'running'
                                  ? 'text-emerald-700'
                                  : bot.status === 'crashed'
                                    ? 'text-amber-700'
                                    : 'text-[#475569]'
                            }`}
                          >
                            {bot.crashLoop ? 'Crash loop' : bot.status.charAt(0).toUpperCase() + bot.status.slice(1)}
                          </span>
                        </td>
                        <td className="px-3 py-3 font-mono text-[#475569]">{bot.entrypoint}</td>
                        <td className="px-3 py-3 font-mono text-[#0F172A] tabular-nums">
                          {bot.cpuPercent.toFixed(1)}% · {Math.round(bot.ramMb)} MB
                        </td>
                        <td className="px-3 py-3 font-mono text-[#475569] tabular-nums">
                          {formatBytes(bot.diskBytes)}
                        </td>
                        <td className="px-5 py-3">
                          <div className="flex items-center justify-end gap-1.5">
                            {bot.status === 'running' ? (
                              <button
                                type="button"
                                onClick={() => void handleQuickAction(bot.id, 'stop')}
                                className="rounded-lg border border-slate-200 bg-white px-2 py-1 text-[11px] font-semibold text-[#1E293B] hover:bg-slate-50"
                              >
                                Stop
                              </button>
                            ) : (
                              <button
                                type="button"
                                onClick={() => void handleQuickAction(bot.id, 'start')}
                                className="rounded-lg border border-emerald-200 bg-emerald-50 px-2 py-1 text-[11px] font-semibold text-emerald-700 hover:bg-emerald-100"
                              >
                                Start
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={() => { setActiveToolBotId(bot.id); setView('files'); }}
                              className="rounded-lg border border-slate-200 bg-white px-2 py-1 text-[11px] font-semibold text-[#1E293B] hover:bg-slate-50"
                            >
                              Files
                            </button>
                            <button
                              type="button"
                              onClick={() => openBot(bot.id, 'console')}
                              className="rounded-lg border border-sky-200 bg-sky-50 px-2 py-1 text-[11px] font-semibold text-[#0284C7] hover:bg-sky-100"
                            >
                              Console
                            </button>
                            <button
                              type="button"
                              onClick={() => setConfirmDeleteBot(bot)}
                              className="rounded-lg p-1.5 text-[#475569] hover:bg-rose-50 hover:text-rose-700"
                              aria-label={`Delete ${bot.name}`}
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* FILES SECTION: Dedicated bot-hosting.net-style File Manager */}
        {view === 'files' && (
          <div className="space-y-5">
            <div>
              <h1 className="font-display text-3xl font-extrabold tracking-tight text-[#0F172A]">File Manager</h1>
              <p className="mt-1 text-sm text-[#475569]">
                Upload, extract archives, edit scripts, rename, organize folders, and delete files across your bots.
              </p>
            </div>
            {activeToolBot ? (
              <FileManager
                botId={activeToolBot.id}
                botName={activeToolBot.name}
                headerControls={botSelector}
                onToast={pushToast}
                onDiskChange={(bytes) =>
                  setBots((prev) => prev.map((b) => (b.id === activeToolBot.id ? { ...b, diskBytes: bytes } : b)))
                }
              />
            ) : (
              <div className="crystal-glass flex flex-col items-center gap-3 rounded-3xl p-10 text-center text-sm text-[#475569]">
                <p>No bot workspaces yet. Add a new bot to manage its files.</p>
                <CrystalGlassButton
                  variant={atBotLimit ? 'secondary' : 'primary'}
                  disabled={atBotLimit}
                  onClick={openDeploy}
                >
                  {atBotLimit ? <Lock className="h-4 w-4" /> : <Plus className="h-4 w-4" />}
                  {atBotLimit ? 'Bot limit reached' : 'Add New Bot'}
                </CrystalGlassButton>
              </div>
            )}
          </div>
        )}

        {/* LOGS SECTION: Dedicated full-height Live Logs Console */}
        {view === 'logs' && (
          <div className="space-y-5">
            <div>
              <h1 className="font-display text-3xl font-extrabold tracking-tight text-[#0F172A]">Live Logs</h1>
              <p className="mt-1 text-sm text-[#475569]">
                Real-time WebSocket log stream with search, level filtering, pause, copy, and download.
              </p>
            </div>
            {activeToolBot ? (
              <LogConsole
                botId={activeToolBot.id}
                botName={activeToolBot.name}
                bot={activeToolBot}
                showStdin
                title="Live Console"
                heightClass="h-[calc(100vh-280px)] min-h-[420px]"
                onToast={pushToast}
                headerControls={
                  <div className="flex items-center gap-2">
                    {botSelector}
                    <button
                      type="button"
                      onClick={() => openBot(activeToolBot.id, 'console')}
                      className="inline-flex items-center gap-1 rounded-xl border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-semibold text-[#0284C7] hover:bg-sky-50 whitespace-nowrap shrink-0"
                    >
                      <ExternalLink className="h-3 w-3" />
                      Bot controls
                    </button>
                  </div>
                }
              />
            ) : (
              <div className="crystal-glass flex flex-col items-center gap-3 rounded-3xl p-10 text-center text-sm text-[#475569]">
                <p>No bot workspaces yet. Add a new bot to stream its live logs.</p>
                <CrystalGlassButton
                  variant={atBotLimit ? 'secondary' : 'primary'}
                  disabled={atBotLimit}
                  onClick={openDeploy}
                >
                  {atBotLimit ? <Lock className="h-4 w-4" /> : <Plus className="h-4 w-4" />}
                  {atBotLimit ? 'Bot limit reached' : 'Add New Bot'}
                </CrystalGlassButton>
              </div>
            )}
          </div>
        )}

        {/* ADMIN SECTION: V-Code Access Manager (Admin only) */}
        {view === 'admin' && isAdmin && (
          <VCodesPanel onToast={pushToast} onChanged={() => void refreshAll(false)} />
        )}

        {/* BOT DETAIL WORKSPACE */}
        {view === 'detail' && selectedBot && (
          <BotDetail
            bot={selectedBot}
            initialTab={detailTab}
            onTabChange={setDetailTab}
            onBack={() => setView('bots')}
            onBotUpdated={(updated) => setBots((prev) => prev.map((b) => (b.id === updated.id ? updated : b)))}
            onBotDeleted={(id) => {
              setBots((prev) => prev.filter((b) => b.id !== id));
              setSelectedBotId(null);
              setView('bots');
              pushToast('Bot deleted.', 'ok');
            }}
            onToast={pushToast}
          />
        )}
      </main>

      {/* Mobile Bottom Nav (<768px) */}
      <nav className="fixed inset-x-0 bottom-0 z-30 flex h-16 items-center justify-around border-t border-white/85 bg-white/90 backdrop-blur-[6px] md:hidden">
        {navItems.map(([id, label]) => (
          <button
            key={id}
            type="button"
            onClick={() => setView(id)}
            className={`px-3 py-2 text-xs font-semibold ${
              view === id || (id === 'bots' && view === 'detail') ? 'text-[#0284C7]' : 'text-[#475569]'
            }`}
          >
            {label}
          </button>
        ))}
      </nav>

      {/* Recent Alerts Popover */}
      {showMailbox && (
        <div
          className="fixed inset-0 z-50 bg-slate-900/20"
          onClick={() => setShowMailbox(false)}
        >
          <div
            className="absolute right-4 top-16 w-[360px] max-w-[calc(100vw-2rem)] rounded-3xl border border-slate-200 bg-white p-5 shadow-[0_24px_64px_-12px_rgba(15,23,42,0.28)]"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-slate-200 pb-3">
              <div>
                <h2 className="font-display text-sm font-bold text-[#0F172A]">System Alerts</h2>
                <p className="text-[10px] text-[#64748B]">Critical RAM, disk, CPU, crash, cleanup &amp; expiry warnings</p>
              </div>
              <div className="flex items-center gap-2">
                {activity.length > 0 && (
                  <button
                    type="button"
                    onClick={async () => {
                      try {
                        await apiFetch('/api/activity/clear', { method: 'POST' });
                        setActivity([]);
                        setUnreadCount(0);
                      } catch (err) {
                        pushToast(sanitizeUiErrorMessage(err), 'err');
                      }
                    }}
                    className="rounded-lg border border-slate-200 bg-slate-50 px-2 py-1 text-[10px] font-semibold text-[#475569] hover:text-[#0F172A]"
                  >
                    Clear
                  </button>
                )}
                <button type="button" onClick={() => setShowMailbox(false)} className="text-xs font-medium text-[#475569] hover:text-[#0F172A]">
                  Close
                </button>
              </div>
            </div>
            <div className="mt-3 max-h-80 space-y-2 overflow-y-auto font-mono text-[11px]">
              {activity.length === 0 ? (
                <p className="py-5 text-center font-sans text-xs text-[#64748B]">
                  No active system alerts. Critical RAM, disk, CPU, crash, expiry, and cleanup notices appear here.
                </p>
              ) : (
                activity.slice(0, 15).map((a) => (
                  <div
                    key={a.id}
                    className={`rounded-xl border p-2.5 ${
                      a.level === 'ERROR'
                        ? 'border-rose-200 bg-rose-50/70'
                        : a.level === 'WARN'
                          ? 'border-amber-200 bg-amber-50/70'
                          : 'border-sky-200/80 bg-sky-50/50'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex min-w-0 items-center gap-1.5">
                        <span
                          className={`rounded px-1.5 py-0.5 text-[9px] font-bold uppercase ${
                            a.level === 'ERROR'
                              ? 'bg-rose-600 text-white'
                              : a.level === 'WARN'
                                ? 'bg-amber-500 text-white'
                                : 'bg-[#0284C7] text-white'
                          }`}
                        >
                          {a.category || a.level}
                        </span>
                        <span className="truncate font-semibold text-[#0F172A]">{a.botName}</span>
                      </div>
                      <span className="shrink-0 text-[10px] text-[#64748B] tabular-nums">{a.createdAt}</span>
                    </div>
                    <div className="mt-1 font-sans text-xs text-[#1E293B]">{a.message}</div>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {/* Clean Settings Popover (no video controls) */}
      {showSettings && (
        <div
          className="fixed inset-0 z-50 bg-slate-900/20"
          onClick={() => setShowSettings(false)}
        >
          <div
            className="absolute right-4 top-16 w-[320px] max-w-[calc(100vw-2rem)] rounded-3xl border border-slate-200 bg-white p-5 shadow-[0_24px_64px_-12px_rgba(15,23,42,0.28)]"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-slate-200 pb-3">
              <div>
                <h2 className="font-display text-sm font-bold text-[#0F172A]">Settings</h2>
                <p className="font-mono text-[11px] text-[#475569]">
                  {currentUser.email || currentUser.displayName}
                </p>
                <div className="mt-1 flex items-center gap-1.5">
                  <span
                    className={`inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                      isAdmin
                        ? 'border border-sky-200 bg-sky-50 text-[#0284C7]'
                        : 'border border-indigo-200 bg-indigo-50 text-indigo-700'
                    }`}
                  >
                    {isAdmin ? <ShieldCheck className="h-3 w-3" /> : <KeyRound className="h-3 w-3" />}
                    {isAdmin ? 'Administrator' : 'V-Code User'}
                  </span>
                  {!isAdmin && expiresAtDate && (
                    <span className="font-mono text-[10px] text-[#64748B] tabular-nums">
                      Exp {expiresAtDate.toLocaleDateString()}
                    </span>
                  )}
                </div>
              </div>
              <button type="button" onClick={() => setShowSettings(false)} className="text-xs text-[#475569]">
                Close
              </button>
            </div>

            <div className="mt-4 space-y-4 text-xs text-[#1E293B]">
              <div className="space-y-2 rounded-2xl bg-slate-50 p-3.5">
                <div className="flex items-center justify-between">
                  <span className="font-semibold">Audio & UI SFX</span>
                  <button
                    type="button"
                    onClick={() => setMuted((m) => !m)}
                    className="inline-flex items-center gap-1 rounded-xl border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-semibold text-[#0F172A]"
                  >
                    {muted ? <VolumeX className="h-3.5 w-3.5 text-rose-600" /> : <Volume2 className="h-3.5 w-3.5 text-[#0284C7]" />}
                    {muted ? 'Muted' : 'On'}
                  </button>
                </div>
                <div className="flex items-center gap-2">
                  <input
                    type="range"
                    min={0}
                    max={100}
                    value={volume}
                    onChange={(e) => setVolume(Number(e.target.value))}
                    className="flex-1 accent-[#0284C7]"
                  />
                  <span className="w-9 text-right font-mono tabular-nums">{volume}%</span>
                </div>
                <input
                  value={customTrackUrl}
                  onChange={(e) => setCustomTrackUrl(e.target.value)}
                  placeholder="Optional theme MP3 URL"
                  className="w-full rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-[11px]"
                />
              </div>

              <label className="flex cursor-pointer items-center justify-center rounded-2xl border border-dashed border-slate-300 bg-slate-50 px-3 py-2 text-[11px] font-semibold text-[#1E293B] hover:border-[#0284C7]">
                Upload custom logo (max 2MB)
                <input type="file" accept="image/png,image/jpeg,image/webp,image/gif" onChange={handleLogoUpload} className="hidden" />
              </label>

              <button
                type="button"
                onClick={handleLogout}
                className="w-full rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 text-xs font-semibold text-rose-700 hover:bg-rose-100"
              >
                Sign out
              </button>
            </div>
          </div>
        </div>
      )}

      <CreateBotModal
        open={showDeploy && !atBotLimit}
        user={currentUser}
        onClose={() => setShowDeploy(false)}
        onCreated={handleBotCreated}
      />

      {/* Confirm Delete Bot Modal */}
      {confirmDeleteBot && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/25 p-4 backdrop-blur-[2px]"
          onClick={() => setConfirmDeleteBot(null)}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-md rounded-3xl border border-slate-200 bg-white p-6 shadow-[0_24px_64px_-12px_rgba(15,23,42,0.25)]"
          >
            <h3 className="font-display text-base font-bold text-[#0F172A]">
              Delete {confirmDeleteBot.name}?
            </h3>
            <p className="mt-1.5 text-xs text-[#475569]">
              This permanently removes the bot workspace, all files, environment secrets, and logs.
            </p>
            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setConfirmDeleteBot(null)}
                className="rounded-xl border border-slate-200 bg-white px-4 py-2 text-xs font-semibold text-[#475569] hover:text-[#0F172A]"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => void handleDeleteBotConfirmed(confirmDeleteBot)}
                className="rounded-xl bg-rose-600 px-4 py-2 text-xs font-semibold text-white hover:bg-rose-700"
              >
                Delete workspace
              </button>
            </div>
          </div>
        </div>
      )}

      <CommandPalette
        open={paletteOpen}
        bots={bots}
        isAdmin={isAdmin}
        canCreateBot={!atBotLimit}
        onClose={() => setPaletteOpen(false)}
        onSelectBot={openBot}
        onBotAction={(id, action) => void handleQuickAction(id, action)}
        onNavigate={(v) => setView(v)}
        onOpenDeploy={openDeploy}
      />

      {/* Bottom-right Toast Stack */}
      <div className="fixed bottom-20 right-4 z-50 flex max-w-xs flex-col gap-2 md:bottom-5">
        {toasts.map((t) => (
          <div
            key={t.id}
            className={`rounded-2xl border px-4 py-2.5 text-xs font-medium shadow-[0_14px_36px_-12px_rgba(15,23,42,0.22)] ${
              t.tone === 'ok'
                ? 'border-emerald-300 bg-white/95 text-emerald-800'
                : t.tone === 'err'
                  ? 'border-rose-300 bg-white/95 text-rose-700'
                  : 'border-slate-200 bg-white/95 text-[#0F172A]'
            }`}
          >
            {t.text}
          </div>
        ))}
      </div>
    </div>
  );
}
