import { useEffect, useState, type ChangeEvent, type FormEvent } from 'react';
import { FolderArchive, GitBranch, Layers, Upload, X } from 'lucide-react';
import { apiFetch } from '../api';
import type { Bot, BotRuntime, SessionUser } from '../types';
import { sanitizeUiErrorMessage } from '../utils/security';
import { CrystalGlassButton } from './CrystalGlassButton';

interface CreateBotModalProps {
  open: boolean;
  user?: SessionUser | null;
  onClose: () => void;
  onCreated: (bot: Bot) => void;
}

type SourceMode = 'empty' | 'zip' | 'git';

const RUNTIME_VERSIONS: Record<BotRuntime, string[]> = {
  python: ['3.12', '3.11', '3.10'],
  node: ['22', '20', '18'],
};

export function CreateBotModal({ open, user, onClose, onCreated }: CreateBotModalProps) {
  const limits = user?.role === 'vuser' ? user.limits : null;
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [runtime, setRuntime] = useState<BotRuntime>('python');
  const [runtimeVersion, setRuntimeVersion] = useState('3.12');
  const [entrypoint, setEntrypoint] = useState('main.py');
  const [startCommand, setStartCommand] = useState('python3 main.py');
  const [ramLimit, setRamLimit] = useState(512);
  const [cpuLimit, setCpuLimit] = useState(100);
  const [diskLimitMb, setDiskLimitMb] = useState(1024);
  const [autoInstall, setAutoInstall] = useState(true);
  const [startOnBoot, setStartOnBoot] = useState(false);

  const [sourceMode, setSourceMode] = useState<SourceMode>('empty');
  const [zipFileName, setZipFileName] = useState('');
  const [zipData, setZipData] = useState('');
  const [gitUrl, setGitUrl] = useState('');

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!open || !limits) return;
    setRamLimit((prev) => Math.min(prev, limits.maxRamMb));
    setCpuLimit((prev) => Math.min(prev, limits.maxCpuPercent));
    setDiskLimitMb((prev) => Math.min(prev, limits.maxDiskMb));
  }, [open, limits?.maxRamMb, limits?.maxCpuPercent, limits?.maxDiskMb]);

  if (!open) return null;

  function handleRuntimeChange(nextRuntime: BotRuntime) {
    setRuntime(nextRuntime);
    const ver = RUNTIME_VERSIONS[nextRuntime][0];
    setRuntimeVersion(ver);
    const nextEntry = nextRuntime === 'node' ? 'index.js' : 'main.py';
    setEntrypoint(nextEntry);
    setStartCommand(nextRuntime === 'node' ? `node ${nextEntry}` : `python3 ${nextEntry}`);
  }

  function handleEntrypointChange(nextEntry: string) {
    setEntrypoint(nextEntry);
    const clean = nextEntry.trim() || (runtime === 'node' ? 'index.js' : 'main.py');
    setStartCommand(runtime === 'node' ? `node ${clean}` : `python3 ${clean}`);
  }

  async function handleZipPick(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    if (!file.name.toLowerCase().endsWith('.zip')) {
      setError('Please select a .zip archive.');
      return;
    }
    if (file.size > 15 * 1024 * 1024) {
      setError('ZIP archive must be under 15 MB.');
      return;
    }
    setError('');
    const buffer = await file.arrayBuffer();
    const bytes = new Uint8Array(buffer);
    let binary = '';
    for (let i = 0; i < bytes.length; i += 1) {
      binary += String.fromCharCode(bytes[i]);
    }
    setZipFileName(file.name);
    setZipData(btoa(binary));
  }

  function resetForm() {
    setName('');
    setDescription('');
    setRuntime('python');
    setRuntimeVersion('3.12');
    setEntrypoint('main.py');
    setStartCommand('python3 main.py');
    setRamLimit(512);
    setCpuLimit(100);
    setDiskLimitMb(1024);
    setAutoInstall(true);
    setStartOnBoot(false);
    setSourceMode('empty');
    setZipFileName('');
    setZipData('');
    setGitUrl('');
    setError('');
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError('');
    if (sourceMode === 'git' && gitUrl.trim() && !/^https?:\/\/|^git@/i.test(gitUrl.trim())) {
      setError('Enter a valid https:// or git@ repository URL.');
      return;
    }
    setSubmitting(true);
    try {
      const created = await apiFetch<Bot>('/api/bots', {
        method: 'POST',
        body: JSON.stringify({
          name: name.trim(),
          description: description.trim(),
          runtime,
          runtimeVersion,
          entrypoint: entrypoint.trim() || (runtime === 'node' ? 'index.js' : 'main.py'),
          startCommand: startCommand.trim(),
          ramLimit,
          cpuLimit,
          diskLimitMb,
          autoInstall,
          startOnBoot,
          zipData: sourceMode === 'zip' ? zipData : '',
          gitUrl: sourceMode === 'git' ? gitUrl.trim() : '',
        }),
      });
      resetForm();
      onCreated(created);
    } catch (err) {
      setError(sanitizeUiErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/30 p-4 backdrop-blur-[2px]"
      onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}
    >
      <div className="w-full max-w-2xl max-h-[92vh] overflow-y-auto rounded-3xl border border-slate-200/95 bg-white/[0.99] p-6 shadow-[0_24px_64px_-12px_rgba(15,23,42,0.28)]">
        <div className="flex items-start justify-between gap-4 border-b border-slate-200/80 pb-4">
          <div>
            <h2 className="font-display text-xl font-bold text-[#0F172A]">Create New Bot</h2>
            <p className="mt-1 text-xs text-[#475569]">
              Provisions an isolated workspace directory, dedicated environment, env secrets, port, and logs.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="flex h-8 w-8 items-center justify-center rounded-xl border border-slate-200 bg-white text-[#475569] hover:text-[#0F172A]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} className="mt-5 space-y-5">
          {/* Identity */}
          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label className="block text-xs font-semibold text-[#1E293B]">Bot Name</label>
              <input
                required
                autoFocus
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="music-helper-bot"
                className="crystal-input mt-1.5 w-full rounded-2xl px-3.5 py-2 font-mono text-xs text-[#0F172A]"
              />
            </div>
            <div>
              <label className="block text-xs font-semibold text-[#1E293B]">Description (optional)</label>
              <input
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Moderation, alerts, or slash commands"
                className="crystal-input mt-1.5 w-full rounded-2xl px-3.5 py-2 text-xs text-[#0F172A]"
              />
            </div>
          </div>

          {/* Runtime & Version */}
          <div className="rounded-2xl border border-slate-200/80 bg-slate-50/80 p-4 space-y-3.5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="text-xs font-semibold text-[#0F172A]">Runtime Environment</div>
                <div className="text-[11px] text-[#64748B]">Isolated per bot so dependencies never collide.</div>
              </div>
              <div className="flex items-center gap-1 rounded-xl border border-slate-200 bg-white p-0.5">
                {(['python', 'node'] as const).map((rt) => (
                  <button
                    key={rt}
                    type="button"
                    onClick={() => handleRuntimeChange(rt)}
                    className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition-colors ${
                      runtime === rt ? 'bg-[#0284C7] text-white' : 'text-[#475569] hover:text-[#0F172A]'
                    }`}
                  >
                    {rt === 'python' ? 'Python' : 'Node.js'}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid gap-3 sm:grid-cols-3">
              <div>
                <label className="block text-[11px] font-semibold text-[#475569]">Version</label>
                <select
                  value={runtimeVersion}
                  onChange={(e) => setRuntimeVersion(e.target.value)}
                  className="crystal-input mt-1 w-full rounded-xl px-2.5 py-2 font-mono text-xs text-[#0F172A]"
                >
                  {RUNTIME_VERSIONS[runtime].map((ver) => (
                    <option key={ver} value={ver}>
                      {runtime === 'python' ? `Python ${ver}` : `Node.js ${ver}`}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-[11px] font-semibold text-[#475569]">Entrypoint File</label>
                <input
                  value={entrypoint}
                  onChange={(e) => handleEntrypointChange(e.target.value)}
                  className="crystal-input mt-1 w-full rounded-xl px-2.5 py-2 font-mono text-xs text-[#0F172A]"
                />
              </div>
              <div>
                <label className="block text-[11px] font-semibold text-[#475569]">Start Command</label>
                <input
                  value={startCommand}
                  onChange={(e) => setStartCommand(e.target.value)}
                  className="crystal-input mt-1 w-full rounded-xl px-2.5 py-2 font-mono text-xs text-[#0F172A]"
                />
              </div>
            </div>
          </div>

          {/* Resource Quotas */}
          <div className="grid grid-cols-3 gap-3">
            <div>
              <label className="block text-xs font-semibold text-[#1E293B]">
                RAM (MB) {limits ? <span className="font-mono text-[10px] font-normal text-[#64748B]">max {limits.maxRamMb}</span> : null}
              </label>
              <input
                type="number"
                min={32}
                max={limits ? limits.maxRamMb : undefined}
                value={ramLimit}
                onChange={(e) => setRamLimit(Number(e.target.value))}
                className="crystal-input mt-1 w-full rounded-xl px-3 py-2 font-mono text-xs tabular-nums"
              />
            </div>
            <div>
              <label className="block text-xs font-semibold text-[#1E293B]">
                CPU (%) {limits ? <span className="font-mono text-[10px] font-normal text-[#64748B]">max {limits.maxCpuPercent}</span> : null}
              </label>
              <input
                type="number"
                min={5}
                max={limits ? limits.maxCpuPercent : undefined}
                value={cpuLimit}
                onChange={(e) => setCpuLimit(Number(e.target.value))}
                className="crystal-input mt-1 w-full rounded-xl px-3 py-2 font-mono text-xs tabular-nums"
              />
            </div>
            <div>
              <label className="block text-xs font-semibold text-[#1E293B]">
                Disk (MB) {limits ? <span className="font-mono text-[10px] font-normal text-[#64748B]">max {limits.maxDiskMb}</span> : null}
              </label>
              <input
                type="number"
                min={64}
                max={limits ? limits.maxDiskMb : undefined}
                value={diskLimitMb}
                onChange={(e) => setDiskLimitMb(Number(e.target.value))}
                className="crystal-input mt-1 w-full rounded-xl px-3 py-2 font-mono text-xs tabular-nums"
              />
            </div>
          </div>

          {/* Source Selection */}
          <div className="space-y-3">
            <div className="text-xs font-semibold text-[#1E293B]">Workspace Source</div>
            <div className="grid gap-2 sm:grid-cols-3">
              {[
                { id: 'empty' as const, label: 'Empty Workspace', desc: 'Clean empty folder', Icon: Layers },
                { id: 'zip' as const, label: 'Upload ZIP', desc: 'Extract bot files', Icon: FolderArchive },
                { id: 'git' as const, label: 'Git Repository', desc: 'Link repo URL', Icon: GitBranch },
              ].map(({ id, label, desc, Icon }) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => setSourceMode(id)}
                  className={`flex items-start gap-2.5 rounded-2xl border p-3 text-left transition-colors ${
                    sourceMode === id
                      ? 'border-[#0284C7] bg-sky-50/90 text-[#0F172A]'
                      : 'border-slate-200 bg-white text-[#475569] hover:bg-slate-50'
                  }`}
                >
                  <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${sourceMode === id ? 'text-[#0284C7]' : 'text-[#64748B]'}`} />
                  <span>
                    <span className="block text-xs font-semibold text-[#0F172A]">{label}</span>
                    <span className="block text-[11px] text-[#64748B]">{desc}</span>
                  </span>
                </button>
              ))}
            </div>

            {sourceMode === 'zip' && (
              <label className="flex cursor-pointer items-center justify-between gap-3 rounded-2xl border border-dashed border-sky-300 bg-sky-50/50 px-4 py-3 text-xs text-[#1E293B] hover:bg-sky-50">
                <span className="inline-flex items-center gap-2 font-medium">
                  <Upload className="h-4 w-4 text-[#0284C7]" />
                  {zipFileName || 'Choose a .zip archive to extract into this bot workspace'}
                </span>
                <span className="font-mono text-[11px] font-semibold text-[#0284C7]">Browse</span>
                <input type="file" accept=".zip" onChange={(e) => void handleZipPick(e)} className="hidden" />
              </label>
            )}

            {sourceMode === 'git' && (
              <input
                value={gitUrl}
                onChange={(e) => setGitUrl(e.target.value)}
                placeholder="https://github.com/username/my-bot.git"
                className="crystal-input w-full rounded-2xl px-3.5 py-2.5 font-mono text-xs text-[#0F172A]"
              />
            )}
          </div>

          {/* Toggles */}
          <div className="flex flex-wrap items-center gap-5 border-t border-slate-200/80 pt-3 text-xs text-[#1E293B]">
            <label className="inline-flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                checked={autoInstall}
                onChange={(e) => setAutoInstall(e.target.checked)}
                className="h-4 w-4 rounded accent-[#0284C7]"
              />
              <span>Auto-install dependencies on start</span>
            </label>
            <label className="inline-flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                checked={startOnBoot}
                onChange={(e) => setStartOnBoot(e.target.checked)}
                className="h-4 w-4 rounded accent-[#0284C7]"
              />
              <span>Start automatically on server boot</span>
            </label>
          </div>

          {error && (
            <div className="rounded-2xl border border-rose-200 bg-rose-50 px-3.5 py-2 text-xs font-medium text-rose-700">
              {error}
            </div>
          )}

          <div className="flex justify-end gap-2 pt-2">
            <CrystalGlassButton type="button" variant="secondary" onClick={onClose}>
              Cancel
            </CrystalGlassButton>
            <CrystalGlassButton type="submit" variant="primary" disabled={submitting}>
              {submitting ? 'Provisioning...' : 'Create Isolated Bot'}
            </CrystalGlassButton>
          </div>
        </form>
      </div>
    </div>
  );
}
