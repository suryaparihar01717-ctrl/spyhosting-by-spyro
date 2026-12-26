import { useEffect, useState, type FormEvent } from 'react';
import {
  Activity,
  Ban,
  Check,
  Copy,
  Edit3,
  Eye,
  EyeOff,
  KeyRound,
  LogOut,
  Megaphone,
  MonitorSmartphone,
  Plus,
  Power,
  RefreshCw,
  ScrollText,
  Search,
  Shield,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Sparkles,
  Trash2,
  X,
} from 'lucide-react';
import { apiFetch } from '../api';
import type {
  ActiveSessionItem,
  Admin2FaConfig,
  IpBanItem,
  SecurityAuditEntry,
  SystemSettings,
  VCodeItem,
} from '../types';
import { sanitizeUiErrorMessage } from '../utils/security';
import { CrystalGlassButton } from './CrystalGlassButton';

interface VCodesPanelProps {
  onToast: (text: string, tone?: 'info' | 'ok' | 'err') => void;
  onChanged?: () => void;
}

type AdminTab = 'vcodes' | 'sessions' | 'security' | 'audit';

function generateClientCode(): string {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const buf = new Uint8Array(12);
  crypto.getRandomValues(buf);
  const seg = (start: number) =>
    Array.from(buf.slice(start, start + 4), (b) => chars[b % chars.length]).join('');
  return `SPY-${seg(0)}-${seg(4)}-${seg(8)}`;
}

function formatExpiryPreview(daysStr: string): string {
  const d = Number(daysStr);
  if (!daysStr || d <= 0 || Number.isNaN(d)) return 'Never (Unlimited)';
  const dt = new Date(Date.now() + d * 86400 * 1000);
  return dt.toLocaleString(undefined, { month: 'short', day: 'numeric', year: 'numeric', hour: '2-digit', minute: '2-digit' });
}

function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return 'Never';
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return iso;
  return dt.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

export function VCodesPanel({ onToast, onChanged }: VCodesPanelProps) {
  const [tab, setTab] = useState<AdminTab>('vcodes');

  // V-Codes state
  const [items, setItems] = useState<VCodeItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [revealed, setRevealed] = useState<Record<string, string>>({});
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [lastCreated, setLastCreated] = useState<{ vname: string; code: string } | null>(null);

  // Create form state
  const [vname, setVname] = useState('');
  const [vcode, setVcode] = useState('');
  const [preset, setPreset] = useState<'7' | '30' | '90' | '0' | 'custom'>('30');
  const [customDays, setCustomDays] = useState('14');
  const [maxBots, setMaxBots] = useState('2');
  const [maxRamMb, setMaxRamMb] = useState('512');
  const [maxCpuPercent, setMaxCpuPercent] = useState('100');
  const [maxDiskMb, setMaxDiskMb] = useState('1024');
  const [note, setNote] = useState('');
  const [autoStopOnExpiry, setAutoStopOnExpiry] = useState(true);
  const [creating, setCreating] = useState(false);

  // Edit modal
  const [editing, setEditing] = useState<VCodeItem | null>(null);
  const [editMaxBots, setEditMaxBots] = useState('1');
  const [editMaxRam, setEditMaxRam] = useState('512');
  const [editMaxCpu, setEditMaxCpu] = useState('100');
  const [editMaxDisk, setEditMaxDisk] = useState('1024');
  const [editNote, setEditNote] = useState('');
  const [editExtendDays, setEditExtendDays] = useState('');
  const [editUnlimited, setEditUnlimited] = useState(false);
  const [editAutoStop, setEditAutoStop] = useState(true);

  // Ban modal
  const [banning, setBanning] = useState<VCodeItem | null>(null);
  const [banReason, setBanReason] = useState('');
  const [banUnit, setBanUnit] = useState<'permanent' | 'hours' | 'days'>('permanent');
  const [banValue, setBanValue] = useState('24');
  const [banStopBots, setBanStopBots] = useState(true);

  // Delete modal
  const [deleting, setDeleting] = useState<VCodeItem | null>(null);
  const [deleteUserBots, setDeleteUserBots] = useState(false);

  // Active Sessions state
  const [sessions, setSessions] = useState<ActiveSessionItem[]>([]);
  const [confirmKillAll, setConfirmKillAll] = useState(false);

  // Security & Maintenance state
  const [settings, setSettings] = useState<SystemSettings>({
    maintenanceMode: false,
    maintenanceMessage: '',
    announcement: '',
    announcementLevel: 'info',
    ipBanEnabled: true,
    autoCleanupEnabled: true,
    cleanupIntervalHours: 6,
    backupRetentionDays: 14,
    lastCleanupAt: null,
    lastCleanupSummary: null,
  });
  const [cleaningNow, setCleaningNow] = useState(false);
  const [ipBans, setIpBans] = useState<IpBanItem[]>([]);
  const [newBanIp, setNewBanIp] = useState('');
  const [newBanIpReason, setNewBanIpReason] = useState('');
  const [newBanIpHours, setNewBanIpHours] = useState('0');
  const [savingSettings, setSavingSettings] = useState(false);

  // Admin 2FA / Security PIN state
  const [twoFa, setTwoFa] = useState<Admin2FaConfig>({
    enabled: false,
    method: 'pin',
    hasTotpSecret: false,
    hasPin: false,
  });
  const [twoFaMode, setTwoFaMode] = useState<'pin' | 'totp'>('pin');
  const [newPin, setNewPin] = useState('');
  const [totpSetup, setTotpSetup] = useState<{ secret: string; otpauthUri: string } | null>(null);
  const [totpVerifyCode, setTotpVerifyCode] = useState('');
  const [saving2Fa, setSaving2Fa] = useState(false);

  // Audit log state
  const [auditLogs, setAuditLogs] = useState<SecurityAuditEntry[]>([]);
  const [auditFilter, setAuditFilter] = useState('all');
  const [auditSearch, setAuditSearch] = useState('');

  async function loadVCodes() {
    setLoading(true);
    try {
      const data = await apiFetch<{ vcodes: VCodeItem[] }>('/api/admin/vcodes');
      setItems(data.vcodes);
    } catch (err) {
      onToast(sanitizeUiErrorMessage(err), 'err');
    } finally {
      setLoading(false);
    }
  }

  async function loadSessions() {
    try {
      const data = await apiFetch<{ sessions: ActiveSessionItem[] }>('/api/admin/sessions');
      setSessions(data.sessions);
    } catch (err) {
      onToast(sanitizeUiErrorMessage(err), 'err');
    }
  }

  async function loadSecurity() {
    try {
      const [sData, ipData, tfaData] = await Promise.all([
        apiFetch<{ settings: SystemSettings }>('/api/admin/settings'),
        apiFetch<{ ipBans: IpBanItem[] }>('/api/admin/ip-bans'),
        apiFetch<Admin2FaConfig>('/api/admin/2fa'),
      ]);
      setSettings(sData.settings);
      setIpBans(ipData.ipBans);
      setTwoFa(tfaData);
      setTwoFaMode(tfaData.method || 'pin');
    } catch (err) {
      onToast(sanitizeUiErrorMessage(err), 'err');
    }
  }

  async function loadAudit() {
    try {
      const params = new URLSearchParams();
      if (auditFilter !== 'all') params.set('type', auditFilter);
      if (auditSearch.trim()) params.set('q', auditSearch.trim());
      const data = await apiFetch<{ audit: SecurityAuditEntry[] }>(`/api/admin/audit?${params.toString()}`);
      setAuditLogs(data.audit);
    } catch (err) {
      onToast(sanitizeUiErrorMessage(err), 'err');
    }
  }

  useEffect(() => {
    void loadVCodes();
    void loadSessions();
    void loadSecurity();
    void loadAudit();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (tab === 'audit') void loadAudit();
    if (tab === 'sessions') void loadSessions();
    if (tab === 'security') void loadSecurity();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab, auditFilter]);

  const effectiveDays = preset === 'custom' ? customDays : preset;

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    if (!vname.trim()) return;
    setCreating(true);
    try {
      const res = await apiFetch<{ item: VCodeItem; plainCode: string }>('/api/admin/vcodes', {
        method: 'POST',
        body: JSON.stringify({
          vname: vname.trim(),
          vcode: vcode.trim() || undefined,
          validityDays: effectiveDays === '0' ? null : Number(effectiveDays),
          maxBots: Number(maxBots),
          maxRamMb: Number(maxRamMb),
          maxCpuPercent: Number(maxCpuPercent),
          maxDiskMb: Number(maxDiskMb),
          note: note.trim(),
          autoStopOnExpiry,
        }),
      });
      setItems((prev) => [res.item, ...prev]);
      setLastCreated({ vname: res.item.vname, code: res.plainCode });
      setRevealed((prev) => ({ ...prev, [res.item.id]: res.plainCode }));
      setVname('');
      setVcode('');
      setNote('');
      onToast(`Created V-Code for ${res.item.vname}`, 'ok');
      onChanged?.();
    } catch (err) {
      onToast(sanitizeUiErrorMessage(err), 'err');
    } finally {
      setCreating(false);
    }
  }

  async function handleRevealToggle(id: string) {
    if (revealed[id]) {
      setRevealed((prev) => {
        const next = { ...prev };
        delete next[id];
        return next;
      });
      return;
    }
    try {
      const res = await apiFetch<{ vcode: string }>(`/api/admin/vcodes/${id}/reveal`, { method: 'POST' });
      setRevealed((prev) => ({ ...prev, [id]: res.vcode }));
    } catch (err) {
      onToast(sanitizeUiErrorMessage(err), 'err');
    }
  }

  async function handleCopy(text: string, idKey: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(idKey);
      onToast('Copied to clipboard.', 'ok');
      window.setTimeout(() => setCopiedId((curr) => (curr === idKey ? null : curr)), 1800);
    } catch {
      onToast('Could not copy automatically.', 'err');
    }
  }

  async function handleCopyRowCode(id: string) {
    try {
      const code =
        revealed[id] ||
        (await apiFetch<{ vcode: string }>(`/api/admin/vcodes/${id}/reveal`, { method: 'POST' })).vcode;
      await handleCopy(code, id);
    } catch (err) {
      onToast(sanitizeUiErrorMessage(err), 'err');
    }
  }

  async function handleToggleEnabled(item: VCodeItem) {
    try {
      const res = await apiFetch<{ item: VCodeItem }>(`/api/admin/vcodes/${item.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled: !item.enabled }),
      });
      setItems((prev) => prev.map((it) => (it.id === item.id ? res.item : it)));
      onToast(`${item.vname} ${res.item.enabled ? 'enabled' : 'disabled'}.`, 'ok');
      void loadSessions();
      onChanged?.();
    } catch (err) {
      onToast(sanitizeUiErrorMessage(err), 'err');
    }
  }

  async function handleSaveEdit(e: FormEvent) {
    e.preventDefault();
    if (!editing) return;
    try {
      const body: Record<string, unknown> = {
        maxBots: Number(editMaxBots),
        maxRamMb: Number(editMaxRam),
        maxCpuPercent: Number(editMaxCpu),
        maxDiskMb: Number(editMaxDisk),
        note: editNote.trim(),
        autoStopOnExpiry: editAutoStop,
      };
      if (editUnlimited) body.setUnlimited = true;
      else if (editExtendDays && Number(editExtendDays) > 0) body.extendDays = Number(editExtendDays);
      const res = await apiFetch<{ item: VCodeItem }>(`/api/admin/vcodes/${editing.id}`, {
        method: 'PATCH',
        body: JSON.stringify(body),
      });
      setItems((prev) => prev.map((it) => (it.id === editing.id ? res.item : it)));
      setEditing(null);
      onToast(`Updated limits for ${res.item.vname}`, 'ok');
      onChanged?.();
    } catch (err) {
      onToast(sanitizeUiErrorMessage(err), 'err');
    }
  }

  async function handleConfirmBan(e: FormEvent) {
    e.preventDefault();
    if (!banning) return;
    try {
      const res = await apiFetch<{ item: VCodeItem; killedSessions: number; stoppedBots: number }>(
        `/api/admin/vcodes/${banning.id}/ban`,
        {
          method: 'POST',
          body: JSON.stringify({
            reason: banReason.trim(),
            durationUnit: banUnit,
            durationValue: banUnit === 'permanent' ? 0 : Number(banValue),
            stopBots: banStopBots,
          }),
        }
      );
      setItems((prev) => prev.map((it) => (it.id === banning.id ? res.item : it)));
      onToast(
        `Banned ${banning.vname} (${res.killedSessions} session(s) killed, ${res.stoppedBots} bot(s) stopped).`,
        'ok'
      );
      setBanning(null);
      setBanReason('');
      void loadSessions();
      void loadAudit();
      onChanged?.();
    } catch (err) {
      onToast(sanitizeUiErrorMessage(err), 'err');
    }
  }

  async function handleUnban(item: VCodeItem) {
    try {
      const res = await apiFetch<{ item: VCodeItem }>(`/api/admin/vcodes/${item.id}/unban`, { method: 'POST' });
      setItems((prev) => prev.map((it) => (it.id === item.id ? res.item : it)));
      onToast(`Unbanned ${item.vname}.`, 'ok');
      void loadAudit();
    } catch (err) {
      onToast(sanitizeUiErrorMessage(err), 'err');
    }
  }

  async function handleDeleteConfirmed() {
    if (!deleting) return;
    try {
      await apiFetch(`/api/admin/vcodes/${deleting.id}?deleteBots=${deleteUserBots}`, { method: 'DELETE' });
      setItems((prev) => prev.filter((it) => it.id !== deleting.id));
      onToast(`Deleted ${deleting.vname}`, 'ok');
      setDeleting(null);
      setDeleteUserBots(false);
      void loadSessions();
      void loadAudit();
      onChanged?.();
    } catch (err) {
      onToast(sanitizeUiErrorMessage(err), 'err');
    }
  }

  async function handleTerminateSession(sid: string) {
    try {
      await apiFetch(`/api/admin/sessions/${sid}`, { method: 'DELETE' });
      setSessions((prev) => prev.filter((s) => s.id !== sid));
      onToast('Session terminated immediately.', 'ok');
      void loadVCodes();
      void loadAudit();
    } catch (err) {
      onToast(sanitizeUiErrorMessage(err), 'err');
    }
  }

  async function handleTerminateUserSessions(userId: string, label: string) {
    try {
      const res = await apiFetch<{ terminated: number }>(`/api/admin/sessions/terminate-user/${userId}`, {
        method: 'POST',
      });
      onToast(`Terminated ${res.terminated} session(s) for ${label}.`, 'ok');
      void loadSessions();
      void loadVCodes();
      void loadAudit();
    } catch (err) {
      onToast(sanitizeUiErrorMessage(err), 'err');
    }
  }

  async function handleTerminateAllVUsers() {
    try {
      const res = await apiFetch<{ terminated: number }>('/api/admin/sessions/terminate-all', {
        method: 'POST',
        body: JSON.stringify({ includeAdmins: false }),
      });
      setConfirmKillAll(false);
      onToast(`Terminated ${res.terminated} V-Code session(s).`, 'ok');
      void loadSessions();
      void loadVCodes();
      void loadAudit();
    } catch (err) {
      onToast(sanitizeUiErrorMessage(err), 'err');
    }
  }

  async function handleSaveSettings(patch: Partial<SystemSettings>) {
    setSavingSettings(true);
    try {
      const res = await apiFetch<{ settings: SystemSettings }>('/api/admin/settings', {
        method: 'PATCH',
        body: JSON.stringify(patch),
      });
      setSettings(res.settings);
      onToast('System settings updated.', 'ok');
      void loadAudit();
      onChanged?.();
    } catch (err) {
      onToast(sanitizeUiErrorMessage(err), 'err');
    } finally {
      setSavingSettings(false);
    }
  }

  async function handleRunCleanup() {
    setCleaningNow(true);
    try {
      const res = await apiFetch<{ freedBytes: number; deletedCount: number; summary: string; settings: SystemSettings }>(
        '/api/admin/cleanup/run',
        { method: 'POST' }
      );
      setSettings(res.settings);
      onToast(res.summary, 'ok');
      void loadAudit();
      onChanged?.();
    } catch (err) {
      onToast(sanitizeUiErrorMessage(err), 'err');
    } finally {
      setCleaningNow(false);
    }
  }

  async function handleGenerateTotp() {
    setSaving2Fa(true);
    try {
      const data = await apiFetch<{ secret: string; otpauthUri: string }>('/api/admin/2fa/totp/setup', {
        method: 'POST',
      });
      setTotpSetup(data);
      setTotpVerifyCode('');
    } catch (err) {
      onToast(sanitizeUiErrorMessage(err), 'err');
    } finally {
      setSaving2Fa(false);
    }
  }

  async function handleEnable2Fa(e: FormEvent) {
    e.preventDefault();
    setSaving2Fa(true);
    try {
      const body =
        twoFaMode === 'pin'
          ? { method: 'pin', pin: newPin.trim() }
          : { method: 'totp', secret: totpSetup?.secret, code: totpVerifyCode.trim() };
      const res = await apiFetch<Admin2FaConfig>('/api/admin/2fa/enable', {
        method: 'POST',
        body: JSON.stringify(body),
      });
      setTwoFa(res);
      setNewPin('');
      setTotpSetup(null);
      setTotpVerifyCode('');
      onToast(`Admin 2FA enabled (${res.method.toUpperCase()}).`, 'ok');
      void loadAudit();
    } catch (err) {
      onToast(sanitizeUiErrorMessage(err), 'err');
    } finally {
      setSaving2Fa(false);
    }
  }

  async function handleDisable2Fa() {
    setSaving2Fa(true);
    try {
      const res = await apiFetch<Admin2FaConfig>('/api/admin/2fa/disable', { method: 'POST' });
      setTwoFa(res);
      onToast('Admin 2FA disabled.', 'ok');
      void loadAudit();
    } catch (err) {
      onToast(sanitizeUiErrorMessage(err), 'err');
    } finally {
      setSaving2Fa(false);
    }
  }

  async function handleAddIpBan(e: FormEvent) {
    e.preventDefault();
    if (!newBanIp.trim()) return;
    try {
      const res = await apiFetch<{ item: IpBanItem }>('/api/admin/ip-bans', {
        method: 'POST',
        body: JSON.stringify({
          ip: newBanIp.trim(),
          reason: newBanIpReason.trim(),
          hours: Number(newBanIpHours) || 0,
        }),
      });
      setIpBans((prev) => [res.item, ...prev]);
      setNewBanIp('');
      setNewBanIpReason('');
      setNewBanIpHours('0');
      onToast(`Banned IP ${res.item.ip}.`, 'ok');
      void loadSessions();
      void loadAudit();
    } catch (err) {
      onToast(sanitizeUiErrorMessage(err), 'err');
    }
  }

  async function handleRemoveIpBan(id: string) {
    try {
      await apiFetch(`/api/admin/ip-bans/${id}`, { method: 'DELETE' });
      setIpBans((prev) => prev.filter((b) => b.id !== id));
      onToast('IP ban removed.', 'ok');
      void loadAudit();
    } catch (err) {
      onToast(sanitizeUiErrorMessage(err), 'err');
    }
  }

  const activeCount = items.filter((i) => i.status === 'active').length;
  const bannedCount = items.filter((i) => i.status === 'banned').length;

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="font-display text-3xl font-extrabold tracking-tight text-[#0F172A]">
            Admin Panel
          </h1>
          <p className="mt-1 text-sm text-[#475569]">
            Manage V-Codes, bans, active sessions, maintenance mode, IP blocks, and security logs.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-3 rounded-xl border border-slate-200/80 bg-white/80 px-3 py-1.5 font-mono text-[11px] tabular-nums shadow-2xs">
            <span className="font-semibold text-emerald-700">{activeCount} active</span>
            <span className="font-semibold text-rose-700">{bannedCount} banned</span>
            <span className="font-semibold text-[#0284C7]">{sessions.length} sessions</span>
          </div>
          <CrystalGlassButton
            variant="secondary"
            onClick={() => {
              void loadVCodes();
              void loadSessions();
              void loadSecurity();
              void loadAudit();
            }}
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </CrystalGlassButton>
        </div>
      </div>

      {/* Admin Sub-tabs */}
      <div className="flex flex-wrap items-center gap-1.5 rounded-2xl border border-slate-200/80 bg-slate-100/85 p-1.5">
        {([
          { id: 'vcodes', label: 'V-Codes', Icon: KeyRound },
          { id: 'sessions', label: `Active Sessions (${sessions.length})`, Icon: MonitorSmartphone },
          { id: 'security', label: 'Security & Maintenance', Icon: Shield },
          { id: 'audit', label: 'Audit Logs', Icon: ScrollText },
        ] as const).map(({ id, label, Icon }) => (
          <CrystalGlassButton
            key={id}
            variant="tab"
            active={tab === id}
            onClick={() => setTab(id)}
            className="px-3.5 py-2 text-xs"
          >
            <Icon className="h-3.5 w-3.5" />
            {label}
          </CrystalGlassButton>
        ))}
      </div>

      {/* === TAB 1: V-CODES & BAN MANAGEMENT === */}
      {tab === 'vcodes' && (
        <div className="space-y-6">
          {lastCreated && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-emerald-200 bg-emerald-50/90 px-5 py-4 text-xs shadow-xs">
              <div className="space-y-0.5">
                <div className="font-semibold text-emerald-800">
                  V-Code created for <span className="font-mono text-[#0F172A]">{lastCreated.vname}</span>
                </div>
                <div className="font-mono text-sm font-bold text-[#0284C7]">{lastCreated.code}</div>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => void handleCopy(lastCreated.code, 'banner')}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-300 bg-white px-3 py-1.5 font-semibold text-emerald-700 hover:bg-emerald-100/70"
                >
                  {copiedId === 'banner' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  Copy Code
                </button>
                <button
                  type="button"
                  onClick={() => setLastCreated(null)}
                  className="rounded-lg p-1 text-[#64748B] hover:text-[#0F172A]"
                  aria-label="Dismiss"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>
          )}

          {/* Create V-Code Form */}
          <form onSubmit={handleCreate} className="crystal-glass rounded-3xl p-6">
            <div className="mb-4 flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-[#0284C7]" />
              <h2 className="font-display text-base font-bold text-[#0F172A]">Create V-Code Access</h2>
            </div>

            <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
              <div>
                <label className="mb-1 block text-[11px] font-semibold text-[#475569]">V-Name</label>
                <input
                  required
                  value={vname}
                  onChange={(e) => setVname(e.target.value)}
                  placeholder="client-alpha"
                  className="crystal-input w-full rounded-xl px-3 py-2 font-mono text-xs"
                />
              </div>

              <div className="md:col-span-1 lg:col-span-2">
                <label className="mb-1 block text-[11px] font-semibold text-[#475569]">
                  V-Code <span className="font-normal text-[#64748B]">(blank = auto)</span>
                </label>
                <div className="flex gap-2">
                  <input
                    value={vcode}
                    onChange={(e) => setVcode(e.target.value)}
                    placeholder="Auto-generate or enter key"
                    className="crystal-input min-w-0 flex-1 rounded-xl px-3 py-2 font-mono text-xs"
                  />
                  <button
                    type="button"
                    onClick={() => setVcode(generateClientCode())}
                    className="inline-flex shrink-0 items-center gap-1 rounded-xl border border-sky-200 bg-sky-50 px-3 py-2 text-xs font-semibold text-[#0284C7] hover:bg-sky-100"
                  >
                    <Sparkles className="h-3.5 w-3.5" />
                    Generate
                  </button>
                </div>
              </div>

              <div>
                <label className="mb-1 block text-[11px] font-semibold text-[#475569]">Validity</label>
                <select
                  value={preset}
                  onChange={(e) => setPreset(e.target.value as typeof preset)}
                  className="crystal-input w-full rounded-xl px-3 py-2 text-xs"
                >
                  <option value="7">7 Days</option>
                  <option value="30">30 Days</option>
                  <option value="90">90 Days</option>
                  <option value="0">Never (Unlimited)</option>
                  <option value="custom">Custom Days...</option>
                </select>
              </div>

              {preset === 'custom' && (
                <div>
                  <label className="mb-1 block text-[11px] font-semibold text-[#475569]">Custom Days</label>
                  <input
                    type="number"
                    min={1}
                    max={3650}
                    value={customDays}
                    onChange={(e) => setCustomDays(e.target.value)}
                    className="crystal-input w-full rounded-xl px-3 py-2 font-mono text-xs"
                  />
                </div>
              )}

              <div>
                <label className="mb-1 block text-[11px] font-semibold text-[#475569]">Max Bots</label>
                <input
                  type="number"
                  min={1}
                  max={1000}
                  value={maxBots}
                  onChange={(e) => setMaxBots(e.target.value)}
                  className="crystal-input w-full rounded-xl px-3 py-2 font-mono text-xs"
                />
              </div>

              <div>
                <label className="mb-1 block text-[11px] font-semibold text-[#475569]">Max RAM (MB)</label>
                <input
                  type="number"
                  min={64}
                  max={65536}
                  value={maxRamMb}
                  onChange={(e) => setMaxRamMb(e.target.value)}
                  className="crystal-input w-full rounded-xl px-3 py-2 font-mono text-xs"
                />
              </div>

              <div>
                <label className="mb-1 block text-[11px] font-semibold text-[#475569]">Max CPU (%)</label>
                <input
                  type="number"
                  min={10}
                  max={1600}
                  value={maxCpuPercent}
                  onChange={(e) => setMaxCpuPercent(e.target.value)}
                  className="crystal-input w-full rounded-xl px-3 py-2 font-mono text-xs"
                />
              </div>

              <div>
                <label className="mb-1 block text-[11px] font-semibold text-[#475569]">Max Disk (MB)</label>
                <input
                  type="number"
                  min={64}
                  max={102400}
                  value={maxDiskMb}
                  onChange={(e) => setMaxDiskMb(e.target.value)}
                  className="crystal-input w-full rounded-xl px-3 py-2 font-mono text-xs"
                />
              </div>

              <div className="md:col-span-2">
                <label className="mb-1 block text-[11px] font-semibold text-[#475569]">Note (optional)</label>
                <input
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                  placeholder="Client plan or purpose..."
                  className="crystal-input w-full rounded-xl px-3 py-2 text-xs"
                />
              </div>
            </div>

            <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-slate-200/75 pt-4">
              <div className="flex flex-wrap items-center gap-4 text-xs text-[#475569]">
                <span>
                  Expires: <strong className="font-mono text-[#0F172A]">{formatExpiryPreview(effectiveDays)}</strong>
                </span>
                <label className="flex cursor-pointer items-center gap-2 text-[#1E293B]">
                  <input
                    type="checkbox"
                    checked={autoStopOnExpiry}
                    onChange={(e) => setAutoStopOnExpiry(e.target.checked)}
                    className="accent-[#0284C7]"
                  />
                  Auto-stop bots on expiry
                </label>
              </div>
              <CrystalGlassButton type="submit" variant="primary" disabled={creating}>
                <Plus className="h-4 w-4" />
                {creating ? 'Creating...' : 'Create V-Code'}
              </CrystalGlassButton>
            </div>
          </form>

          {/* V-Codes Table */}
          <div className="crystal-glass overflow-x-auto rounded-3xl">
            <table className="w-full min-w-[920px] text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200/80 bg-white/60 text-[11px] font-semibold uppercase tracking-wide text-[#64748B]">
                  <th className="px-4 py-3">V-Name</th>
                  <th className="px-3 py-3">V-Code</th>
                  <th className="px-3 py-3">Status</th>
                  <th className="px-3 py-3">Expires</th>
                  <th className="px-3 py-3">Bots / Sessions</th>
                  <th className="px-3 py-3">Limits</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/60 bg-slate-50/75">
                {loading ? (
                  <tr>
                    <td colSpan={7} className="px-6 py-10 text-center text-[#475569]">Loading access codes...</td>
                  </tr>
                ) : items.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="px-6 py-12 text-center text-[#475569]">
                      <KeyRound className="mx-auto mb-2 h-6 w-6 text-[#0284C7]/70" />
                      No V-Codes created yet.
                    </td>
                  </tr>
                ) : (
                  items.map((item) => (
                    <tr key={item.id} className="hover:bg-sky-50/60 transition-colors">
                      <td className="px-4 py-3">
                        <div className="font-mono font-semibold text-[#0F172A]">{item.vname}</div>
                        {item.note && <div className="mt-0.5 text-[10px] text-[#64748B]">{item.note}</div>}
                        {item.banned && item.banReason && (
                          <div className="mt-0.5 text-[10px] font-medium text-rose-700">Ban: {item.banReason}</div>
                        )}
                      </td>
                      <td className="px-3 py-3">
                        <div className="flex items-center gap-1.5 font-mono text-[11px]">
                          <span className="rounded-md border border-slate-200 bg-white px-2 py-0.5 font-semibold text-[#0284C7]">
                            {revealed[item.id] || item.vcodeMasked}
                          </span>
                          <button
                            type="button"
                            onClick={() => void handleRevealToggle(item.id)}
                            className="rounded p-1 text-[#64748B] hover:bg-white hover:text-[#0284C7]"
                            title={revealed[item.id] ? 'Hide' : 'Reveal'}
                          >
                            {revealed[item.id] ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleCopyRowCode(item.id)}
                            className="rounded p-1 text-[#64748B] hover:bg-white hover:text-[#0284C7]"
                            title="Copy V-Code"
                          >
                            {copiedId === item.id ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5" />}
                          </button>
                        </div>
                      </td>
                      <td className="px-3 py-3">
                        <span
                          className={`inline-flex rounded-md border px-2 py-0.5 text-[10px] font-semibold uppercase ${
                            item.status === 'active'
                              ? 'border-emerald-200 bg-emerald-50 text-emerald-700'
                              : item.status === 'banned'
                                ? 'border-rose-200 bg-rose-50 text-rose-700'
                                : item.status === 'expired'
                                  ? 'border-amber-200 bg-amber-50 text-amber-800'
                                  : 'border-slate-200 bg-slate-100 text-[#475569]'
                          }`}
                        >
                          {item.status}
                        </span>
                      </td>
                      <td className="px-3 py-3 font-mono text-[11px] tabular-nums">
                        <div className="text-[#0F172A]">{formatDateTime(item.expiresAt)}</div>
                        <div className="text-[10px] text-[#64748B]">
                          {item.daysRemaining === null ? 'Unlimited' : `${item.daysRemaining}d left`}
                        </div>
                      </td>
                      <td className="px-3 py-3 font-mono text-[11px] tabular-nums">
                        <div className="text-[#0F172A]">
                          {item.botsUsed}/{item.limits.maxBots} bots
                        </div>
                        <div className="text-[10px] font-medium text-[#0284C7]">
                          {item.activeSessionsCount} active session{item.activeSessionsCount === 1 ? '' : 's'}
                        </div>
                      </td>
                      <td className="px-3 py-3 font-mono text-[10px] text-[#475569] tabular-nums">
                        {item.limits.maxRamMb}MB · {item.limits.maxCpuPercent}% · {item.limits.maxDiskMb}MB
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex items-center justify-end gap-1">
                          {item.activeSessionsCount > 0 && (
                            <button
                              type="button"
                              onClick={() => void handleTerminateUserSessions(item.id, item.vname)}
                              className="rounded-lg border border-amber-200 bg-amber-50 p-1.5 text-amber-700 hover:bg-amber-100"
                              title="Terminate all sessions for this user"
                            >
                              <LogOut className="h-3.5 w-3.5" />
                            </button>
                          )}
                          {item.banned ? (
                            <button
                              type="button"
                              onClick={() => void handleUnban(item)}
                              className="inline-flex items-center gap-1 rounded-lg border border-emerald-200 bg-emerald-50 px-2 py-1 text-[10px] font-semibold text-emerald-700 hover:bg-emerald-100"
                              title="Unban user"
                            >
                              Unban
                            </button>
                          ) : (
                            <button
                              type="button"
                              onClick={() => {
                                setBanning(item);
                                setBanReason('');
                                setBanUnit('permanent');
                                setBanValue('24');
                                setBanStopBots(true);
                              }}
                              className="rounded-lg border border-rose-200 bg-rose-50 p-1.5 text-rose-700 hover:bg-rose-100"
                              title="Ban user"
                            >
                              <Ban className="h-3.5 w-3.5" />
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => {
                              setEditing(item);
                              setEditMaxBots(String(item.limits.maxBots));
                              setEditMaxRam(String(item.limits.maxRamMb));
                              setEditMaxCpu(String(item.limits.maxCpuPercent));
                              setEditMaxDisk(String(item.limits.maxDiskMb));
                              setEditNote(item.note);
                              setEditExtendDays('');
                              setEditUnlimited(item.expiresAt === null);
                              setEditAutoStop(item.autoStopOnExpiry);
                            }}
                            className="rounded-lg border border-slate-200 bg-white p-1.5 text-[#475569] hover:text-[#0284C7]"
                            title="Edit limits / Extend"
                          >
                            <Edit3 className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleToggleEnabled(item)}
                            className={`rounded-lg border p-1.5 ${
                              item.enabled
                                ? 'border-amber-200 bg-amber-50 text-amber-700 hover:bg-amber-100'
                                : 'border-emerald-200 bg-emerald-50 text-emerald-700 hover:bg-emerald-100'
                            }`}
                            title={item.enabled ? 'Disable' : 'Enable'}
                          >
                            <Power className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            onClick={() => { setDeleting(item); setDeleteUserBots(false); }}
                            className="rounded-lg border border-slate-200 bg-white p-1.5 text-[#64748B] hover:border-rose-200 hover:bg-rose-50 hover:text-rose-700"
                            title="Delete"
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

      {/* === TAB 2: ACTIVE SESSIONS === */}
      {tab === 'sessions' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="font-display text-lg font-bold text-[#0F172A]">Active Login Sessions</h2>
              <p className="text-xs text-[#475569]">
                Inspect every currently active Admin and V-Code session. Terminating logs out that device immediately.
              </p>
            </div>
            <CrystalGlassButton variant="danger" onClick={() => setConfirmKillAll(true)}>
              <LogOut className="h-3.5 w-3.5" />
              Terminate All V-Code Sessions
            </CrystalGlassButton>
          </div>

          <div className="crystal-glass overflow-x-auto rounded-3xl">
            <table className="w-full min-w-[820px] text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200/80 bg-white/60 text-[11px] font-semibold uppercase tracking-wide text-[#64748B]">
                  <th className="px-4 py-3">User / V-Name</th>
                  <th className="px-3 py-3">Session Code</th>
                  <th className="px-3 py-3">Device / Browser</th>
                  <th className="px-3 py-3">IP Address</th>
                  <th className="px-3 py-3">Login Time</th>
                  <th className="px-3 py-3">Last Active</th>
                  <th className="px-4 py-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/60 bg-slate-50/75">
                {sessions.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="px-6 py-10 text-center text-[#475569]">No active sessions.</td>
                  </tr>
                ) : (
                  sessions.map((s) => (
                    <tr key={s.id} className="hover:bg-sky-50/60 transition-colors">
                      <td className="px-4 py-3">
                        <div className="flex items-center gap-2 font-mono font-semibold text-[#0F172A]">
                          {s.vname}
                          <span
                            className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold ${
                              s.role === 'admin'
                                ? 'border-sky-200 bg-sky-50 text-[#0284C7]'
                                : 'border-indigo-200 bg-indigo-50 text-indigo-700'
                            }`}
                          >
                            {s.role === 'admin' ? 'Admin' : 'V-Code'}
                          </span>
                          {s.current && (
                            <span className="rounded border border-emerald-200 bg-emerald-50 px-1.5 py-0.5 text-[10px] text-emerald-700">
                              You
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="px-3 py-3 font-mono text-[11px] font-semibold text-[#0284C7]">{s.sessionCode}</td>
                      <td className="px-3 py-3 text-[#1E293B]">{s.device}</td>
                      <td className="px-3 py-3 font-mono text-[11px] text-[#475569]">{s.ip}</td>
                      <td className="px-3 py-3 font-mono text-[11px] text-[#475569]">{formatDateTime(s.loginAt)}</td>
                      <td className="px-3 py-3 font-mono text-[11px] font-medium text-emerald-700">{formatDateTime(s.lastActiveAt)}</td>
                      <td className="px-4 py-3 text-right">
                        {!s.current ? (
                          <button
                            type="button"
                            onClick={() => void handleTerminateSession(s.id)}
                            className="inline-flex items-center gap-1 rounded-lg border border-rose-200 bg-rose-50 px-2.5 py-1 text-[11px] font-semibold text-rose-700 hover:bg-rose-100"
                          >
                            <LogOut className="h-3 w-3" />
                            Terminate
                          </button>
                        ) : (
                          <span className="text-[11px] text-[#64748B]">Current</span>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* === TAB 3: SECURITY, MAINTENANCE, ANNOUNCEMENTS & IP BANS === */}
      {tab === 'security' && (
        <div className="grid gap-6 lg:grid-cols-2">
          {/* Maintenance Mode & Global Announcement */}
          <div className="crystal-glass space-y-5 rounded-3xl p-6">
            <div className="flex items-center gap-2">
              <Megaphone className="h-4 w-4 text-[#0284C7]" />
              <h2 className="font-display text-base font-bold text-[#0F172A]">Maintenance & Announcements</h2>
            </div>

            <div className="rounded-2xl border border-slate-200/80 bg-white/75 p-4 space-y-3">
              <div className="flex items-center justify-between">
                <div>
                  <div className="text-sm font-semibold text-[#0F172A]">Maintenance Mode</div>
                  <div className="text-[11px] text-[#475569]">
                    Blocks V-Code logins while keeping Admin access open.
                  </div>
                </div>
                <button
                  type="button"
                  disabled={savingSettings}
                  onClick={() => void handleSaveSettings({ maintenanceMode: !settings.maintenanceMode })}
                  className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                    settings.maintenanceMode
                      ? 'bg-amber-500 text-white shadow-xs'
                      : 'border border-slate-200 bg-slate-100 text-[#475569] hover:text-[#0F172A]'
                  }`}
                >
                  {settings.maintenanceMode ? 'ON' : 'OFF'}
                </button>
              </div>
              <textarea
                rows={2}
                value={settings.maintenanceMessage}
                onChange={(e) => setSettings((s) => ({ ...s, maintenanceMessage: e.target.value }))}
                placeholder="Maintenance notice displayed on login screen..."
                className="crystal-input w-full rounded-xl px-3 py-2 text-xs"
              />
              <CrystalGlassButton
                variant="secondary"
                disabled={savingSettings}
                onClick={() => void handleSaveSettings({ maintenanceMessage: settings.maintenanceMessage })}
              >
                Save Maintenance Message
              </CrystalGlassButton>
            </div>

            <div className="rounded-2xl border border-slate-200/80 bg-white/75 p-4 space-y-3">
              <div className="flex items-center justify-between">
                <div className="text-sm font-semibold text-[#0F172A]">Global Dashboard Banner</div>
                <select
                  value={settings.announcementLevel}
                  onChange={(e) => setSettings((s) => ({ ...s, announcementLevel: e.target.value as SystemSettings['announcementLevel'] }))}
                  className="crystal-input rounded-lg px-2 py-1 text-[11px]"
                >
                  <option value="info">Info (Sky)</option>
                  <option value="warn">Warning (Amber)</option>
                  <option value="critical">Critical (Rose)</option>
                </select>
              </div>
              <textarea
                rows={2}
                value={settings.announcement}
                onChange={(e) => setSettings((s) => ({ ...s, announcement: e.target.value }))}
                placeholder="Leave blank to hide banner..."
                className="crystal-input w-full rounded-xl px-3 py-2 text-xs"
              />
              <div className="flex gap-2">
                <CrystalGlassButton
                  variant="primary"
                  disabled={savingSettings}
                  onClick={() =>
                    void handleSaveSettings({
                      announcement: settings.announcement,
                      announcementLevel: settings.announcementLevel,
                    })
                  }
                >
                  Publish Banner
                </CrystalGlassButton>
                {settings.announcement && (
                  <CrystalGlassButton
                    variant="secondary"
                    onClick={() => void handleSaveSettings({ announcement: '' })}
                  >
                    Clear
                  </CrystalGlassButton>
                )}
              </div>
            </div>
          </div>

          {/* IP Ban List */}
          <div className="crystal-glass space-y-4 rounded-3xl p-6">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <ShieldBan className="h-4 w-4 text-rose-600" />
                <h2 className="font-display text-base font-bold text-[#0F172A]">IP Ban List</h2>
              </div>
              <button
                type="button"
                onClick={() => void handleSaveSettings({ ipBanEnabled: !settings.ipBanEnabled })}
                className={`rounded-lg px-2.5 py-1 text-[11px] font-semibold ${
                  settings.ipBanEnabled
                    ? 'border border-emerald-200 bg-emerald-50 text-emerald-700'
                    : 'border border-slate-200 bg-slate-100 text-[#475569]'
                }`}
              >
                Enforcement: {settings.ipBanEnabled ? 'ON' : 'OFF'}
              </button>
            </div>

            <form onSubmit={handleAddIpBan} className="grid gap-2.5 rounded-2xl border border-slate-200/80 bg-white/75 p-4">
              <div className="grid grid-cols-3 gap-2">
                <input
                  required
                  value={newBanIp}
                  onChange={(e) => setNewBanIp(e.target.value)}
                  placeholder="IP address (e.g. 203.0.113.5)"
                  className="crystal-input col-span-2 rounded-xl px-3 py-2 font-mono text-xs"
                />
                <input
                  type="number"
                  min={0}
                  value={newBanIpHours}
                  onChange={(e) => setNewBanIpHours(e.target.value)}
                  placeholder="Hours (0=perm)"
                  title="0 for permanent ban"
                  className="crystal-input rounded-xl px-3 py-2 font-mono text-xs"
                />
              </div>
              <div className="flex gap-2">
                <input
                  value={newBanIpReason}
                  onChange={(e) => setNewBanIpReason(e.target.value)}
                  placeholder="Reason (optional)"
                  className="crystal-input flex-1 rounded-xl px-3 py-2 text-xs"
                />
                <CrystalGlassButton type="submit" variant="danger">
                  Block IP
                </CrystalGlassButton>
              </div>
            </form>

            <div className="max-h-[260px] space-y-2 overflow-y-auto">
              {ipBans.length === 0 ? (
                <div className="rounded-xl border border-dashed border-slate-300 py-8 text-center text-xs text-[#64748B]">
                  No IP addresses are currently banned.
                </div>
              ) : (
                ipBans.map((b) => (
                  <div
                    key={b.id}
                    className="flex items-center justify-between gap-2 rounded-xl border border-slate-200 bg-white/85 px-3.5 py-2.5 text-xs"
                  >
                    <div className="min-w-0">
                      <div className="font-mono font-semibold text-rose-700">{b.ip}</div>
                      <div className="truncate text-[10px] text-[#475569]">
                        {b.reason || 'No reason'} · {b.expiresAt ? `until ${formatDateTime(b.expiresAt)}` : 'Permanent'}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => void handleRemoveIpBan(b.id)}
                      className="rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-[10px] font-semibold text-[#1E293B] hover:bg-slate-50"
                    >
                      Unban
                    </button>
                  </div>
                ))
              )}
            </div>
          </div>

          {/* Automatic Junk & Cache Cleanup (Storage Saver) */}
          <div className="crystal-glass space-y-4 rounded-3xl p-6 lg:col-span-2">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Sparkles className="h-4 w-4 text-[#0284C7]" />
                <h2 className="font-display text-base font-bold text-[#0F172A]">Storage Auto-Cleanup</h2>
              </div>
              <button
                type="button"
                disabled={savingSettings}
                onClick={() => void handleSaveSettings({ autoCleanupEnabled: !settings.autoCleanupEnabled })}
                className={`rounded-lg px-2.5 py-1 text-[11px] font-semibold transition ${
                  settings.autoCleanupEnabled
                    ? 'border border-emerald-200 bg-emerald-50 text-emerald-700'
                    : 'border border-slate-200 bg-slate-100 text-[#475569]'
                }`}
              >
                {settings.autoCleanupEnabled ? 'Scheduled: ON' : 'Scheduled: OFF'}
              </button>
            </div>

            <p className="text-xs text-[#475569]">
              Deletes rotated console logs, Python <span className="font-mono">__pycache__</span> / <span className="font-mono">.pyc</span> / <span className="font-mono">.tmp</span> files, pip/npm caches, temp ZIP uploads, and expired backups. Bot source files, <span className="font-mono">.env</span>, and sessions are never touched.
            </p>

            <div className="grid grid-cols-1 gap-3 rounded-2xl border border-slate-200/80 bg-white/75 p-4 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-[11px] font-semibold text-[#475569]">Run Interval</label>
                <select
                  value={settings.cleanupIntervalHours}
                  onChange={(e) => setSettings((s) => ({ ...s, cleanupIntervalHours: Number(e.target.value) }))}
                  className="crystal-input w-full rounded-xl px-3 py-2 font-mono text-xs"
                >
                  <option value={6}>Every 6 hours</option>
                  <option value={12}>Every 12 hours</option>
                  <option value={24}>Every 24 hours</option>
                </select>
              </div>
              <div>
                <label className="mb-1 block text-[11px] font-semibold text-[#475569]">Backup Retention (Days)</label>
                <input
                  type="number"
                  min={1}
                  max={365}
                  value={settings.backupRetentionDays}
                  onChange={(e) => setSettings((s) => ({ ...s, backupRetentionDays: Number(e.target.value) }))}
                  className="crystal-input w-full rounded-xl px-3 py-2 font-mono text-xs tabular-nums"
                />
              </div>
            </div>

            {settings.lastCleanupSummary && (
              <div className="rounded-2xl border border-sky-200 bg-sky-50/75 px-3.5 py-2.5 text-xs text-[#0F172A]">
                <div className="font-semibold text-[#0284C7]">{settings.lastCleanupSummary}</div>
                {settings.lastCleanupAt && (
                  <div className="mt-0.5 font-mono text-[10px] text-[#64748B]">
                    Last run: {formatDateTime(settings.lastCleanupAt)}
                  </div>
                )}
              </div>
            )}

            <div className="flex flex-wrap items-center gap-2">
              <CrystalGlassButton
                variant="secondary"
                disabled={savingSettings}
                onClick={() =>
                  void handleSaveSettings({
                    cleanupIntervalHours: settings.cleanupIntervalHours,
                    backupRetentionDays: settings.backupRetentionDays,
                  })
                }
              >
                Save Schedule
              </CrystalGlassButton>
              <CrystalGlassButton
                variant="primary"
                disabled={cleaningNow}
                onClick={() => void handleRunCleanup()}
              >
                <Sparkles className="h-3.5 w-3.5" />
                {cleaningNow ? 'Cleaning...' : 'Clean Now'}
              </CrystalGlassButton>
            </div>
          </div>

          {/* Optional Admin 2-Step Verification (TOTP / Security PIN) */}
          <div className="crystal-glass space-y-4 rounded-3xl p-6 lg:col-span-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-4 w-4 text-[#0284C7]" />
                <h2 className="font-display text-base font-bold text-[#0F172A]">Admin 2-Step Verification (2FA / PIN)</h2>
              </div>
              <span
                className={`rounded-lg border px-2.5 py-1 text-[11px] font-semibold ${
                  twoFa.enabled
                    ? 'border-emerald-200 bg-emerald-50 text-emerald-700'
                    : 'border-slate-200 bg-slate-100 text-[#475569]'
                }`}
              >
                {twoFa.enabled ? `Active (${twoFa.method.toUpperCase()})` : 'Disabled'}
              </span>
            </div>

            <p className="text-xs text-[#475569]">
              Require a second verification step (Authenticator TOTP code or Admin Security PIN) after password check on every Admin login.
            </p>

            <form onSubmit={handleEnable2Fa} className="space-y-3 rounded-2xl border border-slate-200/80 bg-white/75 p-4">
              <div className="inline-flex rounded-xl border border-slate-200 bg-slate-100/90 p-0.5 text-xs">
                <button
                  type="button"
                  onClick={() => setTwoFaMode('pin')}
                  className={`rounded-lg px-3 py-1.5 font-semibold transition ${
                    twoFaMode === 'pin' ? 'bg-white text-[#0284C7] shadow-xs' : 'text-[#475569]'
                  }`}
                >
                  Security PIN
                </button>
                <button
                  type="button"
                  onClick={() => setTwoFaMode('totp')}
                  className={`rounded-lg px-3 py-1.5 font-semibold transition ${
                    twoFaMode === 'totp' ? 'bg-white text-[#0284C7] shadow-xs' : 'text-[#475569]'
                  }`}
                >
                  Authenticator App (TOTP)
                </button>
              </div>

              {twoFaMode === 'pin' ? (
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    type="password"
                    required
                    minLength={4}
                    maxLength={16}
                    value={newPin}
                    onChange={(e) => setNewPin(e.target.value)}
                    placeholder="Enter new 4-16 char Security PIN"
                    className="crystal-input min-w-[220px] flex-1 rounded-xl px-3 py-2 font-mono text-xs"
                  />
                  <CrystalGlassButton type="submit" variant="primary" disabled={saving2Fa}>
                    {twoFa.enabled && twoFa.method === 'pin' ? 'Update & Keep PIN' : 'Enable PIN 2FA'}
                  </CrystalGlassButton>
                  {twoFa.enabled && (
                    <CrystalGlassButton type="button" variant="secondary" disabled={saving2Fa} onClick={() => void handleDisable2Fa()}>
                      Disable 2FA
                    </CrystalGlassButton>
                  )}
                </div>
              ) : (
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <CrystalGlassButton type="button" variant="secondary" disabled={saving2Fa} onClick={() => void handleGenerateTotp()}>
                      Generate New Authenticator Secret
                    </CrystalGlassButton>
                    {twoFa.enabled && (
                      <CrystalGlassButton type="button" variant="secondary" disabled={saving2Fa} onClick={() => void handleDisable2Fa()}>
                        Disable 2FA
                      </CrystalGlassButton>
                    )}
                  </div>
                  {totpSetup && (
                    <div className="space-y-2 rounded-xl border border-sky-200 bg-sky-50/75 p-3 text-xs">
                      <div className="font-semibold text-[#0F172A]">Add this secret to your Authenticator App (Google Authenticator / 1Password / Bitwarden):</div>
                      <div className="flex flex-wrap items-center gap-2">
                        <code className="rounded bg-white px-2.5 py-1 font-mono text-xs font-bold text-[#0284C7] border border-slate-200">
                          {totpSetup.secret}
                        </code>
                        <button
                          type="button"
                          onClick={() => void handleCopy(totpSetup.secret, 'totp-secret')}
                          className="rounded-lg border border-slate-200 bg-white px-2 py-1 text-[11px] font-semibold text-[#475569] hover:text-[#0284C7]"
                        >
                          {copiedId === 'totp-secret' ? 'Copied' : 'Copy Secret'}
                        </button>
                      </div>
                      <div className="flex flex-wrap items-center gap-2 pt-1">
                        <input
                          type="text"
                          inputMode="numeric"
                          required
                          value={totpVerifyCode}
                          onChange={(e) => setTotpVerifyCode(e.target.value)}
                          placeholder="Enter 6-digit code from app to verify"
                          className="crystal-input min-w-[220px] flex-1 rounded-xl px-3 py-2 font-mono text-xs"
                        />
                        <CrystalGlassButton type="submit" variant="primary" disabled={saving2Fa}>
                          Verify & Enable TOTP
                        </CrystalGlassButton>
                      </div>
                    </div>
                  )}
                </div>
              )}
            </form>
          </div>
        </div>
      )}

      {/* === TAB 4: SECURITY & AUDIT LOGS === */}
      {tab === 'audit' && (
        <div className="space-y-4">
          <div className="crystal-glass flex flex-wrap items-center justify-between gap-3 rounded-3xl p-4">
            <div className="relative flex-1 min-w-[200px]">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#64748B]" />
              <input
                value={auditSearch}
                onChange={(e) => setAuditSearch(e.target.value)}
                onKeyDown={(e) => { if (e.key === 'Enter') void loadAudit(); }}
                placeholder="Search actor, IP, or event detail..."
                className="crystal-input w-full rounded-xl py-2 pl-9 pr-3 text-xs"
              />
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              {[
                ['all', 'All'],
                ['login', 'Logins'],
                ['vcode', 'V-Codes'],
                ['session', 'Sessions'],
                ['ip', 'IP Bans'],
                ['bot', 'Bots'],
                ['cleanup', 'Cleanup'],
              ].map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => setAuditFilter(id)}
                  className={`rounded-lg px-2.5 py-1.5 text-[11px] font-semibold transition-colors ${
                    auditFilter === id
                      ? 'border border-sky-200 bg-sky-50 text-[#0284C7]'
                      : 'text-[#475569] hover:bg-white/80 hover:text-[#0F172A]'
                  }`}
                >
                  {label}
                </button>
              ))}
              <CrystalGlassButton variant="secondary" onClick={() => void loadAudit()} className="py-1.5 px-3">
                Filter
              </CrystalGlassButton>
            </div>
          </div>

          <div className="crystal-glass overflow-x-auto rounded-3xl">
            <table className="w-full min-w-[780px] text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200/80 bg-white/60 text-[11px] font-semibold uppercase tracking-wide text-[#64748B]">
                  <th className="px-4 py-3">Timestamp</th>
                  <th className="px-3 py-3">Event</th>
                  <th className="px-3 py-3">Actor</th>
                  <th className="px-3 py-3">IP</th>
                  <th className="px-4 py-3">Detail</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/60 bg-slate-50/75 font-mono text-[11px]">
                {auditLogs.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-6 py-10 text-center font-sans text-xs text-[#475569]">
                      <Activity className="mx-auto mb-2 h-5 w-5 text-[#64748B]" />
                      No matching audit events yet.
                    </td>
                  </tr>
                ) : (
                  auditLogs.map((a) => (
                    <tr key={a.id} className="hover:bg-sky-50/60 transition-colors">
                      <td className="px-4 py-2.5 text-[#64748B] whitespace-nowrap">{a.createdAt}</td>
                      <td className="px-3 py-2.5 whitespace-nowrap">
                        <span
                          className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold ${
                            a.type.includes('banned') || a.type.includes('failed') || a.type.includes('blocked')
                              ? 'border-rose-200 bg-rose-50 text-rose-700'
                              : a.type.includes('terminated')
                                ? 'border-amber-200 bg-amber-50 text-amber-800'
                                : 'border-sky-200 bg-sky-50 text-[#0284C7]'
                          }`}
                        >
                          {a.type}
                        </span>
                      </td>
                      <td className="px-3 py-2.5 font-semibold text-[#0F172A]">{a.actor}</td>
                      <td className="px-3 py-2.5 text-[#475569]">{a.ip}</td>
                      <td className="px-4 py-2.5 font-sans text-xs text-[#1E293B]">{a.detail}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* === BAN MODAL === */}
      {banning && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/25 p-4 backdrop-blur-[2px]"
          onClick={() => setBanning(null)}
        >
          <form
            onSubmit={handleConfirmBan}
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-md space-y-4 rounded-3xl border border-slate-200 bg-white p-6 shadow-[0_24px_64px_-12px_rgba(15,23,42,0.28)]"
          >
            <div className="flex items-center gap-2 text-rose-600">
              <ShieldAlert className="h-5 w-5" />
              <h3 className="font-display text-base font-bold text-[#0F172A]">
                Ban <span className="font-mono text-rose-700">{banning.vname}</span>
              </h3>
            </div>
            <div>
              <label className="mb-1 block text-[11px] font-semibold text-[#475569]">Ban Reason (optional)</label>
              <input
                value={banReason}
                onChange={(e) => setBanReason(e.target.value)}
                placeholder="e.g. Abuse, Terms violation, unpaid invoice..."
                className="crystal-input w-full rounded-xl px-3 py-2 text-xs"
              />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="mb-1 block text-[11px] font-semibold text-[#475569]">Duration Type</label>
                <select
                  value={banUnit}
                  onChange={(e) => setBanUnit(e.target.value as typeof banUnit)}
                  className="crystal-input w-full rounded-xl px-3 py-2 text-xs"
                >
                  <option value="permanent">Permanent Ban</option>
                  <option value="hours">Temporary (Hours)</option>
                  <option value="days">Temporary (Days)</option>
                </select>
              </div>
              {banUnit !== 'permanent' && (
                <div>
                  <label className="mb-1 block text-[11px] font-semibold text-[#475569]">
                    Duration ({banUnit})
                  </label>
                  <input
                    type="number"
                    min={1}
                    max={banUnit === 'hours' ? 8760 : 3650}
                    value={banValue}
                    onChange={(e) => setBanValue(e.target.value)}
                    className="crystal-input w-full rounded-xl px-3 py-2 font-mono text-xs"
                  />
                </div>
              )}
            </div>
            <label className="flex cursor-pointer items-center gap-2 text-xs text-[#1E293B]">
              <input
                type="checkbox"
                checked={banStopBots}
                onChange={(e) => setBanStopBots(e.target.checked)}
                className="accent-rose-600"
              />
              Stop all running bots (files will be preserved)
            </label>
            <div className="flex justify-end gap-2 pt-2">
              <CrystalGlassButton variant="secondary" onClick={() => setBanning(null)}>Cancel</CrystalGlassButton>
              <CrystalGlassButton type="submit" variant="danger">
                <Ban className="h-3.5 w-3.5" />
                Confirm Ban
              </CrystalGlassButton>
            </div>
          </form>
        </div>
      )}

      {/* === EDIT LIMITS MODAL === */}
      {editing && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/25 p-4 backdrop-blur-[2px]"
          onClick={() => setEditing(null)}
        >
          <form
            onSubmit={handleSaveEdit}
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-md space-y-4 rounded-3xl border border-slate-200 bg-white p-6 shadow-[0_24px_64px_-12px_rgba(15,23,42,0.28)]"
          >
            <h3 className="font-display text-base font-bold text-[#0F172A]">
              Edit Limits · <span className="font-mono text-[#0284C7]">{editing.vname}</span>
            </h3>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="mb-1 block text-[11px] font-semibold text-[#475569]">Max Bots</label>
                <input type="number" min={1} value={editMaxBots} onChange={(e) => setEditMaxBots(e.target.value)} className="crystal-input w-full rounded-xl px-3 py-2 font-mono text-xs" />
              </div>
              <div>
                <label className="mb-1 block text-[11px] font-semibold text-[#475569]">Max RAM (MB)</label>
                <input type="number" min={64} value={editMaxRam} onChange={(e) => setEditMaxRam(e.target.value)} className="crystal-input w-full rounded-xl px-3 py-2 font-mono text-xs" />
              </div>
              <div>
                <label className="mb-1 block text-[11px] font-semibold text-[#475569]">Max CPU (%)</label>
                <input type="number" min={10} value={editMaxCpu} onChange={(e) => setEditMaxCpu(e.target.value)} className="crystal-input w-full rounded-xl px-3 py-2 font-mono text-xs" />
              </div>
              <div>
                <label className="mb-1 block text-[11px] font-semibold text-[#475569]">Max Disk (MB)</label>
                <input type="number" min={64} value={editMaxDisk} onChange={(e) => setEditMaxDisk(e.target.value)} className="crystal-input w-full rounded-xl px-3 py-2 font-mono text-xs" />
              </div>
            </div>
            <div>
              <label className="mb-1 block text-[11px] font-semibold text-[#475569]">Extend Validity (days)</label>
              <input type="number" min={1} max={3650} disabled={editUnlimited} value={editExtendDays} onChange={(e) => setEditExtendDays(e.target.value)} placeholder="e.g. 30" className="crystal-input w-full rounded-xl px-3 py-2 font-mono text-xs disabled:opacity-40" />
            </div>
            <div className="space-y-2 text-xs text-[#1E293B]">
              <label className="flex cursor-pointer items-center gap-2">
                <input type="checkbox" checked={editUnlimited} onChange={(e) => setEditUnlimited(e.target.checked)} className="accent-[#0284C7]" />
                Set Unlimited (never expires)
              </label>
              <label className="flex cursor-pointer items-center gap-2">
                <input type="checkbox" checked={editAutoStop} onChange={(e) => setEditAutoStop(e.target.checked)} className="accent-[#0284C7]" />
                Auto-stop bots on expiry
              </label>
            </div>
            <input value={editNote} onChange={(e) => setEditNote(e.target.value)} placeholder="Admin note..." className="crystal-input w-full rounded-xl px-3 py-2 text-xs" />
            <div className="flex justify-end gap-2 pt-2">
              <CrystalGlassButton variant="secondary" onClick={() => setEditing(null)}>Cancel</CrystalGlassButton>
              <CrystalGlassButton type="submit" variant="primary">Save Changes</CrystalGlassButton>
            </div>
          </form>
        </div>
      )}

      {/* === DELETE V-CODE MODAL === */}
      {deleting && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/25 p-4 backdrop-blur-[2px]"
          onClick={() => setDeleting(null)}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-md space-y-4 rounded-3xl border border-slate-200 bg-white p-6 shadow-[0_24px_64px_-12px_rgba(15,23,42,0.28)]"
          >
            <h3 className="font-display text-base font-bold text-[#0F172A]">Delete {deleting.vname}?</h3>
            <p className="text-xs text-[#475569]">
              This revokes the V-Code and terminates all active sessions immediately.
            </p>
            {deleting.botsUsed > 0 && (
              <label className="flex cursor-pointer items-start gap-2 rounded-xl border border-rose-200 bg-rose-50 p-3 text-xs text-rose-800">
                <input type="checkbox" checked={deleteUserBots} onChange={(e) => setDeleteUserBots(e.target.checked)} className="mt-0.5 accent-rose-600" />
                <span>
                  Also permanently delete this user&apos;s {deleting.botsUsed} bot(s) and files (otherwise stopped and transferred to Admin).
                </span>
              </label>
            )}
            <div className="flex justify-end gap-2">
              <CrystalGlassButton variant="secondary" onClick={() => setDeleting(null)}>Cancel</CrystalGlassButton>
              <CrystalGlassButton variant="danger" onClick={() => void handleDeleteConfirmed()}>Delete V-Code</CrystalGlassButton>
            </div>
          </div>
        </div>
      )}

      {/* === TERMINATE ALL SESSIONS MODAL === */}
      {confirmKillAll && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/25 p-4 backdrop-blur-[2px]"
          onClick={() => setConfirmKillAll(false)}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-md space-y-4 rounded-3xl border border-slate-200 bg-white p-6 shadow-[0_24px_64px_-12px_rgba(15,23,42,0.28)]"
          >
            <h3 className="font-display text-base font-bold text-[#0F172A]">Terminate All V-Code Sessions?</h3>
            <p className="text-xs text-[#475569]">
              Every logged-in V-Code user will be disconnected immediately across all devices and browsers. Your Admin session stays active.
            </p>
            <div className="flex justify-end gap-2">
              <CrystalGlassButton variant="secondary" onClick={() => setConfirmKillAll(false)}>Cancel</CrystalGlassButton>
              <CrystalGlassButton variant="danger" onClick={() => void handleTerminateAllVUsers()}>
                Terminate All
              </CrystalGlassButton>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
