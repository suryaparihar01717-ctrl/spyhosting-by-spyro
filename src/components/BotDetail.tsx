import { useEffect, useState, type FormEvent } from 'react';
import {
  Activity,
  Archive,
  ArrowLeft,
  Check,
  Clock,
  Copy,
  Download,
  Eye,
  EyeOff,
  FolderOpen,
  KeyRound,
  Layers,
  Network,
  Package,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  RotateCw,
  Save,
  Settings,
  ShieldAlert,
  Skull,
  Sparkles,
  Square,
  Terminal,
  Trash2,
  Zap,
} from 'lucide-react';
import { apiFetch, formatBytes, formatUptime } from '../api';
import type {
  AuditEntry,
  BackupItem,
  Bot,
  BotEnvItem,
  BotRuntime,
  InstallSummary,
  PortAllocation,
  ScheduleAction,
  ScheduleItem,
} from '../types';
import { audioEngine } from '../utils/audioEngine';
import { CrystalGlassButton } from './CrystalGlassButton';
import { FileManager } from './FileManager';
import { LogConsole } from './LogConsole';

export type DetailTab =
  | 'console'
  | 'files'
  | 'startup'
  | 'settings'
  | 'backups'
  | 'network'
  | 'schedules'
  | 'activity';

interface BotDetailProps {
  bot: Bot;
  initialTab?: DetailTab;
  onTabChange?: (tab: DetailTab) => void;
  onBack: () => void;
  onBotUpdated: (bot: Bot) => void;
  onBotDeleted: (id: string) => void;
  onToast: (text: string, tone?: 'info' | 'ok' | 'err') => void;
}

const TABS: Array<{ id: DetailTab; label: string; Icon: typeof Terminal }> = [
  { id: 'console', label: 'Console', Icon: Terminal },
  { id: 'files', label: 'Files', Icon: FolderOpen },
  { id: 'startup', label: 'Startup', Icon: Zap },
  { id: 'settings', label: 'Settings', Icon: Settings },
  { id: 'backups', label: 'Backups', Icon: Archive },
  { id: 'network', label: 'Network', Icon: Network },
  { id: 'schedules', label: 'Schedules', Icon: Clock },
  { id: 'activity', label: 'Activity', Icon: Activity },
];

const RUNTIME_VERSIONS: Record<BotRuntime, string[]> = {
  python: ['3.12', '3.11', '3.10'],
  node: ['22', '20', '18'],
};

export function BotDetail({
  bot,
  initialTab = 'console',
  onTabChange,
  onBack,
  onBotUpdated,
  onBotDeleted,
  onToast,
}: BotDetailProps) {
  const [tab, setTab] = useState<DetailTab>(initialTab);
  const [busyAction, setBusyAction] = useState<string | null>(null);

  // Startup & Env Vars state
  const [envItems, setEnvItems] = useState<BotEnvItem[]>([]);
  const [revealed, setRevealed] = useState<Record<string, string>>({});
  const [envKey, setEnvKey] = useState('');
  const [envValue, setEnvValue] = useState('');
  const [pkgName, setPkgName] = useState('');
  const [installingPkg, setInstallingPkg] = useState(false);
  const [reqStatus, setReqStatus] = useState<{
    exists: boolean;
    sizeBytes: number;
    lineCount: number;
    path: string;
  } | null>(null);
  const [generatingReq, setGeneratingReq] = useState(false);

  const [startupRuntime, setStartupRuntime] = useState<BotRuntime>(bot.runtime);
  const [startupVersion, setStartupVersion] = useState(bot.runtimeVersion);
  const [startupEntry, setStartupEntry] = useState(bot.entrypoint);
  const [startupCmd, setStartupCmd] = useState(bot.startCommand);
  const [startupAutoInstall, setStartupAutoInstall] = useState(bot.autoInstall);

  // Settings state
  const [cfgName, setCfgName] = useState(bot.name);
  const [cfgDesc, setCfgDesc] = useState(bot.description);
  const [cfgCpu, setCfgCpu] = useState(bot.cpuLimit);
  const [cfgRam, setCfgRam] = useState(bot.ramLimit);
  const [cfgDisk, setCfgDisk] = useState(bot.diskLimitMb);
  const [cfgAutoRestart, setCfgAutoRestart] = useState(bot.autoRestart);
  const [cfgMaxRestarts, setCfgMaxRestarts] = useState(bot.maxRestarts);
  const [cfgStartOnBoot, setCfgStartOnBoot] = useState(bot.startOnBoot);

  const [sftpRevealedPass, setSftpRevealedPass] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [showReinstallModal, setShowReinstallModal] = useState(false);
  const [showDeleteModal, setShowDeleteModal] = useState(false);
  const [deleteTypedName, setDeleteTypedName] = useState('');

  // Backups state
  const [backups, setBackups] = useState<BackupItem[]>([]);
  const [backupName, setBackupName] = useState('');
  const [creatingBackup, setCreatingBackup] = useState(false);

  // Network / Ports state
  const [ports, setPorts] = useState<PortAllocation[]>([]);
  const [newInternalPort, setNewInternalPort] = useState('3000');
  const [newExternalPort, setNewExternalPort] = useState('');
  const [newProtocol, setNewProtocol] = useState<'HTTP' | 'TCP' | 'WS'>('HTTP');
  const [newSubdomain, setNewSubdomain] = useState('');

  // Schedules state
  const [schedules, setSchedules] = useState<ScheduleItem[]>([]);
  const [schedName, setSchedName] = useState('');
  const [schedAction, setSchedAction] = useState<ScheduleAction>('restart');
  const [schedCron, setSchedCron] = useState('0 4 * * *');
  const [schedCmd, setSchedCmd] = useState('');

  // Activity / Audit Trail state
  const [audit, setAudit] = useState<AuditEntry[]>([]);

  useEffect(() => {
    setTab(initialTab);
  }, [initialTab]);

  useEffect(() => {
    setStartupRuntime(bot.runtime);
    setStartupVersion(bot.runtimeVersion);
    setStartupEntry(bot.entrypoint);
    setStartupCmd(bot.startCommand);
    setStartupAutoInstall(bot.autoInstall);

    setCfgName(bot.name);
    setCfgDesc(bot.description);
    setCfgCpu(bot.cpuLimit);
    setCfgRam(bot.ramLimit);
    setCfgDisk(bot.diskLimitMb);
    setCfgAutoRestart(bot.autoRestart);
    setCfgMaxRestarts(bot.maxRestarts);
    setCfgStartOnBoot(bot.startOnBoot);
    setSftpRevealedPass(null);
    setDeleteTypedName('');
  }, [bot.id]);

  function switchTab(next: DetailTab) {
    setTab(next);
    onTabChange?.(next);
  }

  async function refreshEnv() {
    try {
      const data = await apiFetch<{ items?: BotEnvItem[]; env?: BotEnvItem[] }>(`/api/bots/${bot.id}/env`);
      setEnvItems(data.items ?? data.env ?? []);
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function refreshReqStatus() {
    try {
      const data = await apiFetch<{ exists: boolean; sizeBytes: number; lineCount: number; path: string }>(
        `/api/bots/${bot.id}/requirements/status`
      );
      setReqStatus(data);
    } catch {
      // ignore
    }
  }

  async function refreshBackups() {
    try {
      const data = await apiFetch<{ backups: BackupItem[] }>(`/api/bots/${bot.id}/backups`);
      setBackups(data.backups);
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function refreshPorts() {
    try {
      const data = await apiFetch<{ ports: PortAllocation[] }>(`/api/bots/${bot.id}/ports`);
      setPorts(data.ports);
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function refreshSchedules() {
    try {
      const data = await apiFetch<{ schedules: ScheduleItem[] }>(`/api/bots/${bot.id}/schedules`);
      setSchedules(data.schedules);
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function refreshAudit() {
    try {
      const data = await apiFetch<{ audit: AuditEntry[] }>(`/api/bots/${bot.id}/activity`);
      setAudit(data.audit);
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  useEffect(() => {
    if (tab === 'startup') {
      void refreshEnv();
      void refreshReqStatus();
    } else if (tab === 'backups') void refreshBackups();
    else if (tab === 'network') void refreshPorts();
    else if (tab === 'schedules') void refreshSchedules();
    else if (tab === 'activity') void refreshAudit();
  }, [tab, bot.id]);

  async function runAction(action: 'start' | 'stop' | 'restart' | 'kill' | 'simulate-crash') {
    setBusyAction(action);
    try {
      const updated = await apiFetch<Bot>(`/api/bots/${bot.id}/${action}`, { method: 'POST' });
      onBotUpdated(updated);
      audioEngine.playActionChimeSfx();
      onToast(`${bot.name}: ${action.replace('-', ' ')} complete`, 'ok');
    } catch (err) {
      onToast((err as Error).message, 'err');
    } finally {
      setBusyAction(null);
    }
  }

  async function copyText(key: string, text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(key);
      window.setTimeout(() => setCopiedId(null), 1500);
    } catch {
      onToast('Clipboard unavailable.', 'err');
    }
  }

  async function handleSaveStartup(e: FormEvent) {
    e.preventDefault();
    try {
      const updated = await apiFetch<Bot>(`/api/bots/${bot.id}`, {
        method: 'PATCH',
        body: JSON.stringify({
          runtime: startupRuntime,
          runtimeVersion: startupVersion,
          entrypoint: startupEntry.trim(),
          startCommand: startupCmd.trim(),
          autoInstall: startupAutoInstall,
        }),
      });
      onBotUpdated(updated);
      onToast('Startup configuration saved.', 'ok');
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function handleInstallPackage(e: FormEvent) {
    e.preventDefault();
    if (!pkgName.trim()) return;
    setInstallingPkg(true);
    try {
      const res = await apiFetch<{ ok: boolean; summary?: InstallSummary; bot?: Bot }>(
        `/api/bots/${bot.id}/packages/install`,
        {
          method: 'POST',
          body: JSON.stringify({ packageName: pkgName.trim() }),
        }
      );
      if (res.bot) onBotUpdated(res.bot);
      await refreshReqStatus();
      onToast(res.summary?.badge || `Installed ${pkgName.trim()} into ${bot.name}.`, 'ok');
      setPkgName('');
    } catch (err) {
      onToast((err as Error).message, 'err');
    } finally {
      setInstallingPkg(false);
    }
  }

  async function triggerRequirementsDownload() {
    const res = await fetch(`/api/bots/${bot.id}/requirements/download`, {
      credentials: 'include',
    });
    if (!res.ok) throw new Error('Download failed.');
    const url = URL.createObjectURL(await res.blob());
    const a = document.createElement('a');
    a.href = url;
    a.download = `${bot.name}-requirements.txt`;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function handleDownloadRequirements() {
    try {
      await triggerRequirementsDownload();
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function handleGenerateAndDownloadRequirements() {
    setGeneratingReq(true);
    try {
      const gen = await apiFetch<{ content: string; count: number }>(
        `/api/bots/${bot.id}/requirements/generate`,
        { method: 'POST', body: JSON.stringify({ save: true }) }
      );
      await refreshReqStatus();
      if (gen.count === 0) {
        onToast('Generated requirements.txt (0 packages detected yet).', 'info');
      } else {
        onToast(`Generated requirements.txt with ${gen.count} package(s).`, 'ok');
        await triggerRequirementsDownload();
      }
    } catch (err) {
      onToast((err as Error).message, 'err');
    } finally {
      setGeneratingReq(false);
    }
  }

  async function handleAddEnv(e: FormEvent) {
    e.preventDefault();
    try {
      await apiFetch(`/api/bots/${bot.id}/env`, {
        method: 'POST',
        body: JSON.stringify({ key: envKey.trim(), value: envValue }),
      });
      setEnvKey('');
      setEnvValue('');
      await refreshEnv();
      onToast('Environment variable saved.', 'ok');
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function toggleRevealEnv(key: string) {
    if (revealed[key]) {
      setRevealed((prev) => {
        const next = { ...prev };
        delete next[key];
        return next;
      });
      return;
    }
    try {
      const res = await apiFetch<{ value: string }>(`/api/bots/${bot.id}/env/${encodeURIComponent(key)}/reveal`);
      setRevealed((prev) => ({ ...prev, [key]: res.value }));
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function handleDeleteEnv(key: string) {
    try {
      await apiFetch(`/api/bots/${bot.id}/env/${encodeURIComponent(key)}`, { method: 'DELETE' });
      setRevealed((prev) => {
        const next = { ...prev };
        delete next[key];
        return next;
      });
      await refreshEnv();
      onToast(`Removed ${key}.`, 'ok');
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function handleSaveSettings(e: FormEvent) {
    e.preventDefault();
    try {
      const updated = await apiFetch<Bot>(`/api/bots/${bot.id}`, {
        method: 'PATCH',
        body: JSON.stringify({
          name: cfgName.trim(),
          description: cfgDesc.trim(),
          cpuLimit: cfgCpu,
          ramLimit: cfgRam,
          diskLimitMb: cfgDisk,
          autoRestart: cfgAutoRestart,
          maxRestarts: cfgMaxRestarts,
          startOnBoot: cfgStartOnBoot,
        }),
      });
      onBotUpdated(updated);
      onToast('Bot settings saved.', 'ok');
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function handleResetSftpPassword() {
    try {
      const res = await apiFetch<{ password: string; passwordMasked: string }>(`/api/bots/${bot.id}/sftp/reset`, {
        method: 'POST',
      });
      setSftpRevealedPass(res.password);
      onBotUpdated({
        ...bot,
        sftp: { ...bot.sftp, passwordMasked: res.passwordMasked },
      });
      onToast('SFTP password rotated.', 'ok');
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function handleReinstallConfirm() {
    try {
      const updated = await apiFetch<Bot>(`/api/bots/${bot.id}/reinstall`, { method: 'POST' });
      onBotUpdated(updated);
      setShowReinstallModal(false);
      onToast('Isolated environment reinstalled (files preserved).', 'ok');
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function handleDeleteConfirm() {
    if (deleteTypedName.trim() !== bot.name) return;
    try {
      await apiFetch(`/api/bots/${bot.id}`, { method: 'DELETE' });
      setShowDeleteModal(false);
      onBotDeleted(bot.id);
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function handleCreateBackup(e: FormEvent) {
    e.preventDefault();
    setCreatingBackup(true);
    try {
      await apiFetch(`/api/bots/${bot.id}/backups`, {
        method: 'POST',
        body: JSON.stringify({ name: backupName.trim() || undefined }),
      });
      setBackupName('');
      await refreshBackups();
      onToast('Backup snapshot created.', 'ok');
    } catch (err) {
      onToast((err as Error).message, 'err');
    } finally {
      setCreatingBackup(false);
    }
  }

  async function handleVerifyBackup(item: BackupItem) {
    try {
      const res = await apiFetch<{ ok: boolean; entries: number; sha256?: string }>(
        `/api/bots/${bot.id}/backups/${item.id}/verify`,
        { method: 'POST' }
      );
      onToast(
        `Integrity OK: ${res.entries} file(s) verified${res.sha256 ? ` (${res.sha256.slice(0, 10)}...)` : ''}`,
        'ok'
      );
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function handleRestoreBackup(item: BackupItem) {
    try {
      const res = await apiFetch<{ restored: string; entries?: number }>(
        `/api/bots/${bot.id}/backups/${item.id}/restore`,
        { method: 'POST' }
      );
      onToast(`Verified & restored ${res.entries ?? ''} file(s) from ${item.name}`, 'ok');
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function handleDownloadBackup(item: BackupItem) {
    try {
      const res = await fetch(`/api/bots/${bot.id}/backups/${item.id}/download`, {
        credentials: 'include',
      });
      if (!res.ok) throw new Error('Download failed.');
      const url = URL.createObjectURL(await res.blob());
      const a = document.createElement('a');
      a.href = url;
      a.download = item.name;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function handleDeleteBackup(item: BackupItem) {
    try {
      await apiFetch(`/api/bots/${bot.id}/backups/${item.id}`, { method: 'DELETE' });
      await refreshBackups();
      onToast(`Deleted ${item.name}`, 'ok');
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function handleAllocatePort(e: FormEvent) {
    e.preventDefault();
    try {
      await apiFetch(`/api/bots/${bot.id}/ports`, {
        method: 'POST',
        body: JSON.stringify({
          internal: Number(newInternalPort),
          external: newExternalPort ? Number(newExternalPort) : Number(newInternalPort),
          protocol: newProtocol,
          subdomain: newSubdomain.trim(),
        }),
      });
      setNewExternalPort('');
      setNewSubdomain('');
      await refreshPorts();
      onToast('Port allocated.', 'ok');
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function handleSetPrimaryPort(portId: number) {
    try {
      await apiFetch(`/api/bots/${bot.id}/ports/${portId}`, {
        method: 'PATCH',
        body: JSON.stringify({ primary: true }),
      });
      await refreshPorts();
      onToast('Updated primary port.', 'ok');
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function handleDeletePort(portId: number) {
    try {
      await apiFetch(`/api/bots/${bot.id}/ports/${portId}`, { method: 'DELETE' });
      await refreshPorts();
      onToast('Port allocation removed.', 'ok');
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function handleCreateSchedule(e: FormEvent) {
    e.preventDefault();
    try {
      await apiFetch(`/api/bots/${bot.id}/schedules`, {
        method: 'POST',
        body: JSON.stringify({
          name: schedName.trim() || `${schedAction} task`,
          action: schedAction,
          cron: schedCron.trim(),
          command: schedCmd.trim(),
        }),
      });
      setSchedName('');
      setSchedCmd('');
      await refreshSchedules();
      onToast('Schedule added.', 'ok');
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function handleToggleSchedule(item: ScheduleItem) {
    try {
      await apiFetch(`/api/bots/${bot.id}/schedules/${item.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled: !item.enabled }),
      });
      await refreshSchedules();
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function handleRunScheduleNow(item: ScheduleItem) {
    try {
      const res = await apiFetch<{ schedule: ScheduleItem; bot: Bot }>(
        `/api/bots/${bot.id}/schedules/${item.id}/run`,
        { method: 'POST' }
      );
      onBotUpdated(res.bot);
      await refreshSchedules();
      onToast(`Executed "${item.name}".`, 'ok');
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function handleDeleteSchedule(id: number) {
    try {
      await apiFetch(`/api/bots/${bot.id}/schedules/${id}`, { method: 'DELETE' });
      await refreshSchedules();
      onToast('Schedule removed.', 'ok');
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  const runtimeLabel = bot.runtime === 'node' ? `Node.js ${bot.runtimeVersion}` : `Python ${bot.runtimeVersion}`;
  const statusColor = bot.crashLoop
    ? 'text-rose-700'
    : bot.status === 'running'
      ? 'text-emerald-700'
      : bot.status === 'crashed'
        ? 'text-amber-700'
        : 'text-[#475569]';
  const statusLabel = bot.crashLoop
    ? 'Crash loop'
    : bot.status.charAt(0).toUpperCase() + bot.status.slice(1);

  return (
    <div className="space-y-5">
      {/* Unified Bot Header & Power Control Bar */}
      <div className="crystal-glass rounded-3xl p-4 sm:p-5">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex min-w-0 flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={onBack}
              className="inline-flex h-9 w-9 items-center justify-center rounded-xl border border-slate-200 bg-white text-[#1E293B] hover:bg-slate-50 shrink-0"
              aria-label="Back to bots"
            >
              <ArrowLeft className="h-4 w-4" />
            </button>

            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2.5">
                <h1 className="truncate font-display text-xl font-bold text-[#0F172A]">{bot.name}</h1>
                <span className="rounded-lg border border-sky-200 bg-sky-50 px-2 py-0.5 font-mono text-[11px] font-semibold text-[#0284C7]">
                  {runtimeLabel}
                </span>
                <span className={`text-xs font-semibold ${statusColor}`}>{statusLabel}</span>
              </div>
              <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] text-[#64748B] tabular-nums">
                <span>ID: {bot.id.slice(0, 8)}</span>
                <span>·</span>
                <span>Uptime: {formatUptime(bot.uptimeSeconds)}</span>
                {bot.primaryPort && (
                  <>
                    <span>·</span>
                    <span>Port: {bot.primaryPort}</span>
                  </>
                )}
                <span>·</span>
                <span>{bot.workspacePath}</span>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 shrink-0">
            <button
              type="button"
              disabled={busyAction !== null}
              onClick={() => void runAction('start')}
              className="inline-flex items-center gap-1 rounded-xl border border-emerald-200 bg-emerald-50 px-3 py-1.5 text-xs font-semibold text-emerald-700 hover:bg-emerald-100 disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" /> Start
            </button>
            <button
              type="button"
              disabled={busyAction !== null}
              onClick={() => void runAction('restart')}
              className="inline-flex items-center gap-1 rounded-xl border border-sky-200 bg-sky-50 px-3 py-1.5 text-xs font-semibold text-[#0284C7] hover:bg-sky-100 disabled:opacity-50"
            >
              <RotateCw className="h-3.5 w-3.5" /> Restart
            </button>
            <button
              type="button"
              disabled={busyAction !== null}
              onClick={() => void runAction('stop')}
              className="inline-flex items-center gap-1 rounded-xl border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-[#1E293B] hover:bg-slate-50 disabled:opacity-50"
            >
              <Square className="h-3.5 w-3.5" /> Stop
            </button>
            <button
              type="button"
              disabled={busyAction !== null}
              onClick={() => void runAction('kill')}
              className="inline-flex items-center gap-1 rounded-xl border border-rose-200 bg-rose-50 px-3 py-1.5 text-xs font-semibold text-rose-700 hover:bg-rose-100 disabled:opacity-50"
            >
              <Skull className="h-3.5 w-3.5" /> Kill
            </button>
          </div>
        </div>

        {/* Live Resource Alerts, OOM warnings & Last Exit Reason */}
        {((bot.resourceAlerts && bot.resourceAlerts.length > 0) ||
          (bot.lastExitReason && bot.status !== 'running' && bot.lastExitCode !== 0)) && (
          <div className="mt-3 space-y-1.5">
            {bot.lastExitReason && bot.status !== 'running' && bot.lastExitCode !== 0 && (
              <div className="flex items-center gap-2 rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700">
                <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-rose-600" />
                <span className="font-mono">{bot.lastExitReason}</span>
              </div>
            )}
            {bot.resourceAlerts?.map((al, i) => (
              <div
                key={`${al.kind}-${i}`}
                className={`flex items-center gap-2 rounded-xl border px-3 py-1.5 text-xs ${
                  al.severity === 'critical'
                    ? 'border-rose-200 bg-rose-50 text-rose-700'
                    : 'border-amber-200 bg-amber-50 text-amber-800'
                }`}
              >
                <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
                <span>{al.message}</span>
              </div>
            ))}
          </div>
        )}

        {/* 8-Tab Navigation Strip */}
        <div className="mt-4 flex gap-1 overflow-x-auto border-t border-slate-200/80 pt-3">
          {TABS.map(({ id, label, Icon }) => {
            const active = tab === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => switchTab(id)}
                className={`inline-flex items-center gap-1.5 rounded-xl px-3 py-1.5 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 ${
                  active
                    ? 'bg-gradient-to-r from-[#0284C7] to-[#4F46E5] text-white shadow-sm'
                    : 'text-[#475569] hover:bg-white/90 hover:text-[#0F172A]'
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                {label}
              </button>
            );
          })}
        </div>
      </div>

      {/* TAB 1: CONSOLE */}
      {tab === 'console' && (
        <LogConsole
          botId={bot.id}
          botName={bot.name}
          bot={bot}
          title="Interactive Console"
          heightClass="h-[460px]"
          showStdin
          onToast={onToast}
        />
      )}

      {/* TAB 2: FILES */}
      {tab === 'files' && (
        <FileManager
          botId={bot.id}
          botName={bot.name}
          onToast={onToast}
          onDiskChange={(bytes) => onBotUpdated({ ...bot, diskBytes: bytes })}
          onBotUpdated={onBotUpdated}
        />
      )}

      {/* TAB 3: STARTUP (Runtime, Start Command, Quick Package Installer, Env Vars) */}
      {tab === 'startup' && (
        <div className="grid gap-5 lg:grid-cols-2">
          <div className="space-y-5">
            <form onSubmit={(e) => void handleSaveStartup(e)} className="crystal-glass rounded-3xl p-5 space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="font-display text-base font-bold text-[#0F172A]">Startup & Runtime</h2>
                <button
                  type="submit"
                  className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-[#0284C7] to-[#4F46E5] px-3.5 py-1.5 text-xs font-semibold text-white hover:opacity-95"
                >
                  <Save className="h-3.5 w-3.5" /> Save
                </button>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-semibold text-[#475569]">Runtime</label>
                  <select
                    value={startupRuntime}
                    onChange={(e) => {
                      const rt = e.target.value as BotRuntime;
                      setStartupRuntime(rt);
                      setStartupVersion(RUNTIME_VERSIONS[rt][0]);
                    }}
                    className="crystal-input mt-1 w-full rounded-xl px-3 py-2 font-mono text-xs"
                  >
                    <option value="python">Python</option>
                    <option value="node">Node.js</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-semibold text-[#475569]">Version</label>
                  <select
                    value={startupVersion}
                    onChange={(e) => setStartupVersion(e.target.value)}
                    className="crystal-input mt-1 w-full rounded-xl px-3 py-2 font-mono text-xs"
                  >
                    {RUNTIME_VERSIONS[startupRuntime].map((v) => (
                      <option key={v} value={v}>
                        {startupRuntime === 'node' ? `Node.js ${v}` : `Python ${v}`}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-xs font-semibold text-[#475569]">Entrypoint File</label>
                <input
                  value={startupEntry}
                  onChange={(e) => setStartupEntry(e.target.value)}
                  className="crystal-input mt-1 w-full rounded-xl px-3 py-2 font-mono text-xs"
                />
              </div>

              <div>
                <label className="block text-xs font-semibold text-[#475569]">Custom Start Command</label>
                <input
                  value={startupCmd}
                  onChange={(e) => setStartupCmd(e.target.value)}
                  className="crystal-input mt-1 w-full rounded-xl px-3 py-2 font-mono text-xs"
                />
              </div>

              <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-[#1E293B]">
                <input
                  type="checkbox"
                  checked={startupAutoInstall}
                  onChange={(e) => setStartupAutoInstall(e.target.checked)}
                  className="h-4 w-4 rounded accent-[#0284C7]"
                />
                Auto-install dependencies on startup
              </label>
            </form>

            <form onSubmit={(e) => void handleInstallPackage(e)} className="crystal-glass rounded-3xl p-5 space-y-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Package className="h-4 w-4 text-[#0284C7]" />
                  <h2 className="font-display text-base font-bold text-[#0F172A]">
                    Quick Package Installer ({bot.runtime === 'node' ? 'npm' : 'pip'})
                  </h2>
                </div>
                <span className="inline-flex items-center gap-1 rounded-md border border-sky-200 bg-sky-50 px-2 py-0.5 font-mono text-[10px] font-semibold text-[#0284C7]">
                  <Layers className="h-3 w-3" /> Shared Pool Cache
                </span>
              </div>
              <p className="text-xs text-[#475569]">
                Reuses matching package versions from the shared server pool while keeping this bot&apos;s workspace isolated.
              </p>
              <div className="flex gap-2">
                <input
                  value={pkgName}
                  onChange={(e) => setPkgName(e.target.value)}
                  placeholder={bot.runtime === 'node' ? 'axios@latest' : 'discord.py==2.4.0'}
                  className="crystal-input flex-1 rounded-xl px-3 py-2 font-mono text-xs"
                />
                <CrystalGlassButton type="submit" variant="primary" disabled={installingPkg || !pkgName.trim()}>
                  {installingPkg ? 'Installing...' : 'Install'}
                </CrystalGlassButton>
              </div>

              {bot.lastInstallSummary && (
                <div className="flex items-center gap-2 rounded-xl border border-emerald-200 bg-emerald-50/85 px-3 py-2 text-[11px] font-medium text-emerald-800">
                  <Layers className="h-3.5 w-3.5 shrink-0 text-emerald-600" />
                  <span>{bot.lastInstallSummary.badge}</span>
                </div>
              )}

              {/* requirements.txt Export & Generation */}
              <div className="border-t border-slate-200/80 pt-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="text-xs font-semibold text-[#0F172A]">requirements.txt Export</div>
                    <div className="font-mono text-[10px] text-[#64748B] tabular-nums">
                      {reqStatus?.exists
                        ? `${reqStatus.lineCount} package(s) · ${formatBytes(reqStatus.sizeBytes)}`
                        : 'Not generated yet'}
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {reqStatus?.exists && (
                      <button
                        type="button"
                        onClick={() => void handleDownloadRequirements()}
                        className="inline-flex items-center gap-1 rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 text-[11px] font-semibold text-[#1E293B] hover:bg-slate-50"
                      >
                        <Download className="h-3.5 w-3.5 text-[#0284C7]" />
                        Download requirements.txt
                      </button>
                    )}
                    <button
                      type="button"
                      disabled={generatingReq}
                      onClick={() => void handleGenerateAndDownloadRequirements()}
                      className="inline-flex items-center gap-1 rounded-xl border border-sky-200 bg-sky-50 px-2.5 py-1.5 text-[11px] font-semibold text-[#0284C7] hover:bg-sky-100 disabled:opacity-50"
                    >
                      <Sparkles className="h-3.5 w-3.5" />
                      {generatingReq ? 'Generating...' : 'Generate & Download'}
                    </button>
                  </div>
                </div>
              </div>
            </form>
          </div>

          {/* Environment Variables */}
          <div className="crystal-glass rounded-3xl p-5 space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="font-display text-base font-bold text-[#0F172A]">Environment Variables</h2>
                <p className="text-xs text-[#475569]">Masked by default and scoped strictly to {bot.name}.</p>
              </div>
              <span className="font-mono text-xs font-semibold text-[#64748B] tabular-nums">
                {envItems.length} keys
              </span>
            </div>

            <form onSubmit={(e) => void handleAddEnv(e)} className="grid gap-2 sm:grid-cols-[1fr_1fr_auto]">
              <input
                required
                value={envKey}
                onChange={(e) => setEnvKey(e.target.value.toUpperCase())}
                placeholder="DISCORD_TOKEN"
                className="crystal-input rounded-xl px-3 py-2 font-mono text-xs"
              />
              <input
                required
                value={envValue}
                onChange={(e) => setEnvValue(e.target.value)}
                placeholder="secret-value"
                type="password"
                className="crystal-input rounded-xl px-3 py-2 font-mono text-xs"
              />
              <button
                type="submit"
                className="inline-flex items-center justify-center gap-1 rounded-xl bg-gradient-to-r from-[#0284C7] to-[#4F46E5] px-3.5 py-2 text-xs font-semibold text-white hover:opacity-95"
              >
                <Plus className="h-3.5 w-3.5" /> Add
              </button>
            </form>

            <div className="divide-y divide-slate-200/70 rounded-2xl border border-slate-200/80 bg-slate-50/80">
              {envItems.length === 0 ? (
                <div className="px-4 py-8 text-center text-xs text-[#475569]">
                  No environment variables configured yet.
                </div>
              ) : (
                envItems.map((item) => (
                  <div key={item.key} className="flex items-center justify-between gap-3 px-4 py-2.5 text-xs">
                    <div className="min-w-0">
                      <div className="font-mono font-semibold text-[#0F172A]">{item.key}</div>
                      <div className="truncate font-mono text-[11px] text-[#64748B]">
                        {revealed[item.key] ?? item.maskedValue}
                      </div>
                    </div>
                    <div className="flex items-center gap-1 shrink-0">
                      <button
                        type="button"
                        onClick={() => void toggleRevealEnv(item.key)}
                        className="rounded-lg p-1.5 text-[#475569] hover:bg-white hover:text-[#0284C7]"
                        aria-label={`Toggle reveal ${item.key}`}
                      >
                        {revealed[item.key] ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleDeleteEnv(item.key)}
                        className="rounded-lg p-1.5 text-[#475569] hover:bg-rose-50 hover:text-rose-700"
                        aria-label={`Delete ${item.key}`}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: SETTINGS */}
      {tab === 'settings' && (
        <div className="grid gap-5 lg:grid-cols-2">
          <form onSubmit={(e) => void handleSaveSettings(e)} className="crystal-glass rounded-3xl p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="font-display text-base font-bold text-[#0F172A]">Workspace & Limits</h2>
              <CrystalGlassButton type="submit" variant="primary">
                <Save className="h-3.5 w-3.5" /> Save Changes
              </CrystalGlassButton>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label className="block text-xs font-semibold text-[#475569]">Display Name</label>
                <input
                  required
                  value={cfgName}
                  onChange={(e) => setCfgName(e.target.value)}
                  className="crystal-input mt-1 w-full rounded-xl px-3 py-2 font-mono text-xs"
                />
              </div>
              <div>
                <label className="block text-xs font-semibold text-[#475569]">Description</label>
                <input
                  value={cfgDesc}
                  onChange={(e) => setCfgDesc(e.target.value)}
                  className="crystal-input mt-1 w-full rounded-xl px-3 py-2 text-xs"
                />
              </div>
            </div>

            <div className="grid grid-cols-3 gap-3">
              <div>
                <label className="block text-xs font-semibold text-[#475569]">CPU (%)</label>
                <input
                  type="number"
                  value={cfgCpu}
                  onChange={(e) => setCfgCpu(Number(e.target.value))}
                  className="crystal-input mt-1 w-full rounded-xl px-3 py-2 font-mono text-xs tabular-nums"
                />
              </div>
              <div>
                <label className="block text-xs font-semibold text-[#475569]">RAM (MB)</label>
                <input
                  type="number"
                  value={cfgRam}
                  onChange={(e) => setCfgRam(Number(e.target.value))}
                  className="crystal-input mt-1 w-full rounded-xl px-3 py-2 font-mono text-xs tabular-nums"
                />
              </div>
              <div>
                <label className="block text-xs font-semibold text-[#475569]">Disk (MB)</label>
                <input
                  type="number"
                  value={cfgDisk}
                  onChange={(e) => setCfgDisk(Number(e.target.value))}
                  className="crystal-input mt-1 w-full rounded-xl px-3 py-2 font-mono text-xs tabular-nums"
                />
              </div>
            </div>

            <div className="grid gap-3 sm:grid-cols-2 items-end">
              <div>
                <label className="block text-xs font-semibold text-[#475569]">Max Auto-Restarts</label>
                <input
                  type="number"
                  value={cfgMaxRestarts}
                  onChange={(e) => setCfgMaxRestarts(Number(e.target.value))}
                  className="crystal-input mt-1 w-full rounded-xl px-3 py-2 font-mono text-xs tabular-nums"
                />
              </div>
              <div className="flex flex-col gap-2 pb-1 text-xs text-[#1E293B]">
                <label className="inline-flex cursor-pointer items-center gap-2">
                  <input
                    type="checkbox"
                    checked={cfgAutoRestart}
                    onChange={(e) => setCfgAutoRestart(e.target.checked)}
                    className="h-4 w-4 rounded accent-[#0284C7]"
                  />
                  Auto-restart on crash
                </label>
                <label className="inline-flex cursor-pointer items-center gap-2">
                  <input
                    type="checkbox"
                    checked={cfgStartOnBoot}
                    onChange={(e) => setCfgStartOnBoot(e.target.checked)}
                    className="h-4 w-4 rounded accent-[#0284C7]"
                  />
                  Start on server boot
                </label>
              </div>
            </div>

            <div className="rounded-2xl border border-slate-200/80 bg-slate-50/80 p-3.5 font-mono text-[11px] text-[#475569] space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span>Bot ID:</span>
                <span className="truncate text-[#0F172A]">{bot.id}</span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span>Container ID:</span>
                <span className="text-[#0F172A]">{bot.containerId}</span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span>Workspace Path:</span>
                <span className="truncate text-[#0F172A]">{bot.workspacePath}</span>
              </div>
            </div>
          </form>

          <div className="space-y-5">
            {/* SFTP Credentials */}
            <div className="crystal-glass rounded-3xl p-5 space-y-3.5">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <KeyRound className="h-4 w-4 text-[#0284C7]" />
                  <h2 className="font-display text-base font-bold text-[#0F172A]">SFTP Access</h2>
                </div>
                <button
                  type="button"
                  onClick={() => void handleResetSftpPassword()}
                  className="inline-flex items-center gap-1 rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 text-[11px] font-semibold text-[#1E293B] hover:bg-slate-50"
                >
                  <RefreshCw className="h-3 w-3" /> Reset Password
                </button>
              </div>

              <div className="grid gap-2.5 rounded-2xl border border-slate-200/80 bg-slate-50/80 p-3.5 font-mono text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[#64748B]">Host</span>
                  <span className="text-[#0F172A]">{bot.sftp.host}:{bot.sftp.port}</span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[#64748B]">Username</span>
                  <button
                    type="button"
                    onClick={() => void copyText('sftp-user', bot.sftp.username)}
                    className="inline-flex items-center gap-1 text-[#0284C7] hover:underline"
                  >
                    {bot.sftp.username}
                    {copiedId === 'sftp-user' ? <Check className="h-3 w-3 text-emerald-600" /> : <Copy className="h-3 w-3" />}
                  </button>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[#64748B]">Password</span>
                  <span className="text-[#0F172A]">
                    {sftpRevealedPass ? (
                      <button
                        type="button"
                        onClick={() => void copyText('sftp-pass', sftpRevealedPass)}
                        className="inline-flex items-center gap-1 font-semibold text-emerald-700"
                      >
                        {sftpRevealedPass}
                        {copiedId === 'sftp-pass' ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                      </button>
                    ) : (
                      bot.sftp.passwordMasked
                    )}
                  </span>
                </div>
              </div>
              {sftpRevealedPass && (
                <p className="text-[11px] font-medium text-emerald-700">
                  Copy your new SFTP password now — it will be masked again once you leave this tab.
                </p>
              )}
            </div>

            {/* Danger Zone */}
            <div className="crystal-glass rounded-3xl border border-rose-200/80 p-5 space-y-3">
              <div className="flex items-center gap-2 text-rose-700">
                <ShieldAlert className="h-4 w-4" />
                <h2 className="font-display text-base font-bold">Danger Zone</h2>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200 bg-white/80 p-3.5">
                <div>
                  <div className="text-xs font-semibold text-[#0F172A]">Reinstall Environment</div>
                  <div className="text-[11px] text-[#64748B]">Rebuilds isolated dependencies without deleting bot files.</div>
                </div>
                <button
                  type="button"
                  onClick={() => setShowReinstallModal(true)}
                  className="rounded-xl border border-amber-300 bg-amber-50 px-3 py-1.5 text-xs font-semibold text-amber-800 hover:bg-amber-100"
                >
                  Reinstall
                </button>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-rose-200 bg-rose-50/70 p-3.5">
                <div>
                  <div className="text-xs font-semibold text-rose-800">Delete Bot Permanently</div>
                  <div className="text-[11px] text-rose-700/85">Removes workspace, secrets, ports, and all backups.</div>
                </div>
                <button
                  type="button"
                  onClick={() => { setDeleteTypedName(''); setShowDeleteModal(true); }}
                  className="rounded-xl bg-rose-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-rose-700"
                >
                  Delete Bot
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 5: BACKUPS */}
      {tab === 'backups' && (
        <div className="crystal-glass rounded-3xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="font-display text-base font-bold text-[#0F172A]">Backups & Snapshots</h2>
              <p className="text-xs text-[#475569]">Create compressed .zip snapshots of this isolated workspace anytime.</p>
            </div>
            <form onSubmit={(e) => void handleCreateBackup(e)} className="flex items-center gap-2">
              <input
                value={backupName}
                onChange={(e) => setBackupName(e.target.value)}
                placeholder="Optional label (e.g. pre-update)"
                className="crystal-input rounded-xl px-3 py-1.5 text-xs"
              />
              <CrystalGlassButton type="submit" variant="primary" disabled={creatingBackup}>
                <Archive className="h-3.5 w-3.5" />
                {creatingBackup ? 'Creating...' : 'Create Backup'}
              </CrystalGlassButton>
            </form>
          </div>

          <div className="overflow-x-auto rounded-2xl border border-slate-200/80 bg-slate-50/80">
            <table className="w-full min-w-[560px] text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200/80 bg-white/60 text-[11px] font-semibold text-[#64748B]">
                  <th className="px-4 py-2.5">Archive Name</th>
                  <th className="px-3 py-2.5">Size</th>
                  <th className="px-3 py-2.5">Created</th>
                  <th className="px-3 py-2.5">Status</th>
                  <th className="px-4 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/60">
                {backups.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-10 text-center text-[#475569]">
                      No backups created yet for this bot.
                    </td>
                  </tr>
                ) : (
                  backups.map((b) => (
                    <tr key={b.id} className="hover:bg-sky-50/55">
                      <td className="px-4 py-2.5">
                        <div className="font-mono font-medium text-[#0F172A]">{b.name}</div>
                        {b.sha256 && (
                          <div className="font-mono text-[10px] text-[#64748B]">
                            sha256:{b.sha256.slice(0, 12)} · {b.fileCount ?? 0} files
                          </div>
                        )}
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[#475569] tabular-nums">{formatBytes(b.sizeBytes)}</td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-[#64748B] tabular-nums">{b.createdAt}</td>
                      <td className="px-3 py-2.5 font-semibold text-emerald-700 capitalize">{b.status}</td>
                      <td className="px-4 py-2.5">
                        <div className="flex items-center justify-end gap-1.5">
                          <button
                            type="button"
                            onClick={() => void handleVerifyBackup(b)}
                            className="inline-flex items-center gap-1 rounded-lg border border-emerald-200 bg-emerald-50 px-2.5 py-1 text-[11px] font-semibold text-emerald-700 hover:bg-emerald-100"
                          >
                            <Check className="h-3 w-3" /> Verify
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleRestoreBackup(b)}
                            className="inline-flex items-center gap-1 rounded-lg border border-sky-200 bg-sky-50 px-2.5 py-1 text-[11px] font-semibold text-[#0284C7] hover:bg-sky-100"
                          >
                            <RotateCcw className="h-3 w-3" /> Restore
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleDownloadBackup(b)}
                            className="rounded-lg p-1.5 text-[#475569] hover:bg-white hover:text-[#0F172A]"
                            aria-label={`Download ${b.name}`}
                          >
                            <Download className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleDeleteBackup(b)}
                            className="rounded-lg p-1.5 text-[#475569] hover:bg-rose-50 hover:text-rose-700"
                            aria-label={`Delete ${b.name}`}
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

      {/* TAB 6: NETWORK / PORTS */}
      {tab === 'network' && (
        <div className="crystal-glass rounded-3xl p-5 space-y-4">
          <div>
            <h2 className="font-display text-base font-bold text-[#0F172A]">Network & Port Allocations</h2>
            <p className="text-xs text-[#475569]">Collision-checked ports and optional reverse proxy subdomains isolated per bot.</p>
          </div>

          <form onSubmit={(e) => void handleAllocatePort(e)} className="grid gap-2.5 sm:grid-cols-[1fr_1fr_110px_1.5fr_auto]">
            <input
              required
              type="number"
              min={1024}
              max={65535}
              value={newInternalPort}
              onChange={(e) => setNewInternalPort(e.target.value)}
              placeholder="Internal (3000)"
              className="crystal-input rounded-xl px-3 py-2 font-mono text-xs tabular-nums"
            />
            <input
              type="number"
              min={1024}
              max={65535}
              value={newExternalPort}
              onChange={(e) => setNewExternalPort(e.target.value)}
              placeholder="External (auto)"
              className="crystal-input rounded-xl px-3 py-2 font-mono text-xs tabular-nums"
            />
            <select
              value={newProtocol}
              onChange={(e) => setNewProtocol(e.target.value as 'HTTP' | 'TCP' | 'WS')}
              className="crystal-input rounded-xl px-2.5 py-2 font-mono text-xs"
            >
              <option value="HTTP">HTTP</option>
              <option value="WS">WS</option>
              <option value="TCP">TCP</option>
            </select>
            <input
              value={newSubdomain}
              onChange={(e) => setNewSubdomain(e.target.value)}
              placeholder="Subdomain (e.g. bot.example.com)"
              className="crystal-input rounded-xl px-3 py-2 font-mono text-xs"
            />
            <CrystalGlassButton type="submit" variant="primary">
              <Plus className="h-3.5 w-3.5" /> Allocate
            </CrystalGlassButton>
          </form>

          <div className="overflow-x-auto rounded-2xl border border-slate-200/80 bg-slate-50/80">
            <table className="w-full min-w-[540px] text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200/80 bg-white/60 text-[11px] font-semibold text-[#64748B]">
                  <th className="px-4 py-2.5">External</th>
                  <th className="px-3 py-2.5">Internal</th>
                  <th className="px-3 py-2.5">Protocol</th>
                  <th className="px-3 py-2.5">Subdomain</th>
                  <th className="px-4 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/60">
                {ports.map((p) => (
                  <tr key={p.id} className="hover:bg-sky-50/55">
                    <td className="px-4 py-2.5 font-mono font-semibold text-[#0F172A] tabular-nums">
                      {p.external}
                      {p.primary && (
                        <span className="ml-2 text-[10px] font-sans font-semibold text-[#0284C7]">Primary</span>
                      )}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[#475569] tabular-nums">{p.internal}</td>
                    <td className="px-3 py-2.5 font-mono text-[#475569]">{p.protocol}</td>
                    <td className="px-3 py-2.5 font-mono text-[#475569]">{p.subdomain || '—'}</td>
                    <td className="px-4 py-2.5">
                      <div className="flex items-center justify-end gap-1.5">
                        {!p.primary && (
                          <button
                            type="button"
                            onClick={() => void handleSetPrimaryPort(p.id)}
                            className="rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-semibold text-[#1E293B] hover:bg-slate-50"
                          >
                            Make Primary
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => void handleDeletePort(p.id)}
                          className="rounded-lg p-1.5 text-[#475569] hover:bg-rose-50 hover:text-rose-700"
                          aria-label={`Remove port ${p.external}`}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 7: SCHEDULES / CRON TASKS */}
      {tab === 'schedules' && (
        <div className="crystal-glass rounded-3xl p-5 space-y-4">
          <div>
            <h2 className="font-display text-base font-bold text-[#0F172A]">Scheduled Tasks (Cron)</h2>
            <p className="text-xs text-[#475569]">Automate restarts, backups, power actions, or custom console commands.</p>
          </div>

          <form onSubmit={(e) => void handleCreateSchedule(e)} className="grid gap-2.5 sm:grid-cols-[1.2fr_130px_1fr_1.2fr_auto]">
            <input
              required
              value={schedName}
              onChange={(e) => setSchedName(e.target.value)}
              placeholder="Nightly restart"
              className="crystal-input rounded-xl px-3 py-2 text-xs"
            />
            <select
              value={schedAction}
              onChange={(e) => setSchedAction(e.target.value as ScheduleAction)}
              className="crystal-input rounded-xl px-2.5 py-2 text-xs"
            >
              <option value="restart">Restart</option>
              <option value="start">Start</option>
              <option value="stop">Stop</option>
              <option value="backup">Backup</option>
              <option value="command">Command</option>
            </select>
            <input
              required
              value={schedCron}
              onChange={(e) => setSchedCron(e.target.value)}
              placeholder="0 4 * * *"
              className="crystal-input rounded-xl px-3 py-2 font-mono text-xs"
            />
            <input
              value={schedCmd}
              onChange={(e) => setSchedCmd(e.target.value)}
              disabled={schedAction !== 'command'}
              placeholder="Command (optional)"
              className="crystal-input rounded-xl px-3 py-2 font-mono text-xs disabled:opacity-50"
            />
            <CrystalGlassButton type="submit" variant="primary">
              <Plus className="h-3.5 w-3.5" /> Add Task
            </CrystalGlassButton>
          </form>

          <div className="overflow-x-auto rounded-2xl border border-slate-200/80 bg-slate-50/80">
            <table className="w-full min-w-[600px] text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200/80 bg-white/60 text-[11px] font-semibold text-[#64748B]">
                  <th className="px-4 py-2.5">Task Name</th>
                  <th className="px-3 py-2.5">Action</th>
                  <th className="px-3 py-2.5">Cron</th>
                  <th className="px-3 py-2.5">Last Run</th>
                  <th className="px-4 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/60">
                {schedules.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-10 text-center text-[#475569]">
                      No scheduled tasks configured yet.
                    </td>
                  </tr>
                ) : (
                  schedules.map((s) => (
                    <tr key={s.id} className="hover:bg-sky-50/55">
                      <td className="px-4 py-2.5 font-medium text-[#0F172A]">{s.name}</td>
                      <td className="px-3 py-2.5 font-mono text-[#0284C7] uppercase text-[11px]">{s.action}</td>
                      <td className="px-3 py-2.5 font-mono text-[#475569]">{s.cron}</td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-[#64748B] tabular-nums">
                        {s.lastRunAt || 'Never'}
                      </td>
                      <td className="px-4 py-2.5">
                        <div className="flex items-center justify-end gap-1.5">
                          <button
                            type="button"
                            onClick={() => void handleToggleSchedule(s)}
                            className={`rounded-lg border px-2 py-1 text-[11px] font-semibold ${
                              s.enabled
                                ? 'border-emerald-200 bg-emerald-50 text-emerald-700'
                                : 'border-slate-200 bg-white text-[#64748B]'
                            }`}
                          >
                            {s.enabled ? 'Enabled' : 'Paused'}
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleRunScheduleNow(s)}
                            className="inline-flex items-center gap-1 rounded-lg border border-sky-200 bg-sky-50 px-2.5 py-1 text-[11px] font-semibold text-[#0284C7] hover:bg-sky-100"
                          >
                            <Play className="h-3 w-3" /> Run Now
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleDeleteSchedule(s.id)}
                            className="rounded-lg p-1.5 text-[#475569] hover:bg-rose-50 hover:text-rose-700"
                            aria-label={`Delete schedule ${s.name}`}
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

      {/* TAB 8: ACTIVITY / AUDIT TRAIL */}
      {tab === 'activity' && (
        <div className="crystal-glass rounded-3xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="font-display text-base font-bold text-[#0F172A]">Activity Audit Trail</h2>
              <p className="text-xs text-[#475569]">Per-bot operational events. Secret values are never recorded here.</p>
            </div>
            <button
              type="button"
              onClick={() => void refreshAudit()}
              className="inline-flex items-center gap-1 rounded-xl border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-[#1E293B] hover:bg-slate-50"
            >
              <RefreshCw className="h-3.5 w-3.5" /> Refresh
            </button>
          </div>

          <div className="overflow-x-auto rounded-2xl border border-slate-200/80 bg-slate-50/80">
            <table className="w-full min-w-[540px] text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200/80 bg-white/60 text-[11px] font-semibold text-[#64748B]">
                  <th className="px-4 py-2.5">Timestamp</th>
                  <th className="px-3 py-2.5">Actor</th>
                  <th className="px-3 py-2.5">Action</th>
                  <th className="px-4 py-2.5">Detail</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/60">
                {audit.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="px-4 py-10 text-center text-[#475569]">
                      No audit events logged yet.
                    </td>
                  </tr>
                ) : (
                  audit.map((entry) => (
                    <tr key={entry.id} className="hover:bg-sky-50/55">
                      <td className="px-4 py-2.5 font-mono text-[11px] text-[#64748B] tabular-nums whitespace-nowrap">
                        {entry.createdAt}
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[#475569]">{entry.actor}</td>
                      <td className="px-3 py-2.5 font-mono text-[11px] font-semibold text-[#0284C7]">{entry.action}</td>
                      <td className="px-4 py-2.5 text-[#0F172A]">{entry.detail}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Reinstall Environment Confirmation Modal */}
      {showReinstallModal && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/30 p-4 backdrop-blur-[2px]"
          onClick={() => setShowReinstallModal(false)}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-md rounded-3xl border border-slate-200 bg-white p-6 shadow-[0_24px_64px_-12px_rgba(15,23,42,0.25)]"
          >
            <h3 className="font-display text-base font-bold text-[#0F172A]">Reinstall {bot.name} environment?</h3>
            <p className="mt-1.5 text-xs text-[#475569]">
              This stops the bot, wipes its isolated {bot.runtime === 'node' ? 'node_modules' : '.venv'}, and rebuilds dependencies cleanly. Your source files and .env variables are preserved.
            </p>
            <div className="mt-5 flex justify-end gap-2">
              <CrystalGlassButton variant="secondary" onClick={() => setShowReinstallModal(false)}>
                Cancel
              </CrystalGlassButton>
              <button
                type="button"
                onClick={() => void handleReinstallConfirm()}
                className="rounded-xl bg-amber-600 px-4 py-2 text-xs font-semibold text-white hover:bg-amber-700"
              >
                Reinstall Environment
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Typed-Name Delete Bot Confirmation Modal */}
      {showDeleteModal && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/30 p-4 backdrop-blur-[2px]"
          onClick={() => setShowDeleteModal(false)}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-md rounded-3xl border border-slate-200 bg-white p-6 shadow-[0_24px_64px_-12px_rgba(15,23,42,0.25)]"
          >
            <h3 className="font-display text-base font-bold text-[#0F172A]">Permanently delete {bot.name}?</h3>
            <p className="mt-1.5 text-xs text-[#475569]">
              This removes the isolated workspace, all files, backups, ports, and environment secrets. Type <strong className="font-mono text-[#0F172A]">{bot.name}</strong> below to confirm.
            </p>
            <input
              autoFocus
              value={deleteTypedName}
              onChange={(e) => setDeleteTypedName(e.target.value)}
              placeholder={bot.name}
              className="crystal-input mt-4 w-full rounded-xl px-3.5 py-2 font-mono text-xs text-[#0F172A]"
            />
            <div className="mt-5 flex justify-end gap-2">
              <CrystalGlassButton variant="secondary" onClick={() => setShowDeleteModal(false)}>
                Cancel
              </CrystalGlassButton>
              <button
                type="button"
                disabled={deleteTypedName.trim() !== bot.name}
                onClick={() => void handleDeleteConfirm()}
                className="rounded-xl bg-rose-600 px-4 py-2 text-xs font-semibold text-white hover:bg-rose-700 disabled:opacity-45"
              >
                Delete Forever
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
