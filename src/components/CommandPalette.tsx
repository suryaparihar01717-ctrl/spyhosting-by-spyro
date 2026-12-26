import { useEffect, useState, type FormEvent } from 'react';
import { Command, Play, RotateCw, Square } from 'lucide-react';
import type { Bot } from '../types';
import { audioEngine } from '../utils/audioEngine';

interface CommandPaletteProps {
  open: boolean;
  bots: Bot[];
  isAdmin?: boolean;
  canCreateBot?: boolean;
  onClose: () => void;
  onSelectBot: (
    botId: string,
    tab?: 'console' | 'files' | 'startup' | 'settings' | 'backups' | 'network' | 'schedules' | 'activity'
  ) => void;
  onBotAction: (botId: string, action: 'start' | 'stop' | 'restart') => void;
  onNavigate: (view: 'overview' | 'bots' | 'files' | 'logs' | 'admin') => void;
  onOpenDeploy: () => void;
}

interface PaletteEntry {
  id: string;
  label: string;
  searchKey: string;
  hint: string;
  run: () => void;
  icon?: 'play' | 'stop' | 'restart';
}

export function CommandPalette({
  open,
  bots,
  isAdmin = false,
  canCreateBot = true,
  onClose,
  onSelectBot,
  onBotAction,
  onNavigate,
  onOpenDeploy,
}: CommandPaletteProps) {
  const [query, setQuery] = useState('');

  useEffect(() => {
    if (open) setQuery('');
  }, [open]);

  if (!open) return null;

  const entries: PaletteEntry[] = [
    { id: 'nav-overview', label: 'Go to Home', searchKey: 'home overview dashboard', hint: 'nav', run: () => { onNavigate('overview'); onClose(); } },
    { id: 'nav-bots', label: 'Go to Bots', searchKey: 'bots workspaces list', hint: 'nav', run: () => { onNavigate('bots'); onClose(); } },
    { id: 'nav-files', label: 'Go to File Manager', searchKey: 'files manager editor upload', hint: 'nav', run: () => { onNavigate('files'); onClose(); } },
    { id: 'nav-logs', label: 'Go to Live Logs', searchKey: 'logs console stream', hint: 'nav', run: () => { onNavigate('logs'); onClose(); } },
    ...(isAdmin
      ? [{ id: 'nav-admin', label: 'Go to Admin Panel (V-Codes, Bans, Sessions)', searchKey: 'admin vcodes bans sessions security audit maintenance', hint: 'admin', run: () => { onNavigate('admin'); onClose(); } }]
      : []),
    ...(canCreateBot
      ? [{ id: 'nav-deploy', label: 'Add new bot', searchKey: 'add new create deploy bot', hint: 'action', run: () => { onClose(); onOpenDeploy(); } }]
      : []),
    ...bots.flatMap((bot): PaletteEntry[] => {
      const sk = `${bot.name} ${bot.id} ${bot.runtime} ${bot.ownerName}`.toLowerCase();
      return [
        { id: `open-${bot.id}`, label: `Console: ${bot.name} (${bot.id.slice(0, 8)})`, searchKey: `${sk} console`, hint: bot.status, run: () => { onSelectBot(bot.id, 'console'); onClose(); } },
        { id: `files-${bot.id}`, label: `Files: ${bot.name}`, searchKey: `${sk} files`, hint: 'files', run: () => { onSelectBot(bot.id, 'files'); onClose(); } },
        { id: `settings-${bot.id}`, label: `Settings: ${bot.name}`, searchKey: `${sk} settings limits`, hint: 'settings', run: () => { onSelectBot(bot.id, 'settings'); onClose(); } },
        { id: `start-${bot.id}`, label: `Start ${bot.name}`, searchKey: `${sk} start`, hint: 'start', icon: 'play', run: () => { onBotAction(bot.id, 'start'); onClose(); } },
        { id: `stop-${bot.id}`, label: `Stop ${bot.name}`, searchKey: `${sk} stop`, hint: 'stop', icon: 'stop', run: () => { onBotAction(bot.id, 'stop'); onClose(); } },
        { id: `restart-${bot.id}`, label: `Restart ${bot.name}`, searchKey: `${sk} restart`, hint: 'restart', icon: 'restart', run: () => { onBotAction(bot.id, 'restart'); onClose(); } },
      ];
    }),
  ];

  const needle = query.trim().toLowerCase();
  const visible = entries
    .filter((e) => !needle || e.label.toLowerCase().includes(needle) || e.searchKey.includes(needle))
    .slice(0, 14);

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (visible[0]) {
      audioEngine.playClickSfx();
      visible[0].run();
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-slate-900/25 px-4 pt-[12vh] backdrop-blur-[2px]"
      onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}
    >
      <div className="w-full max-w-lg rounded-3xl border border-slate-200/95 bg-white/[0.99] p-4 shadow-[0_24px_64px_-12px_rgba(15,23,42,0.28)]">
        <form onSubmit={handleSubmit} className="relative">
          <Command className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[#0284C7]" />
          <input
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search bots by name or ID, jump to Console/Files/Settings..."
            className="crystal-input w-full rounded-xl py-2.5 pl-10 pr-3 font-mono text-xs text-[#0F172A]"
          />
        </form>
        <div className="mt-2.5 max-h-80 space-y-1 overflow-y-auto">
          {visible.length === 0 ? (
            <div className="py-6 text-center font-mono text-xs text-[#64748B]">No matching commands</div>
          ) : (
            visible.map((entry) => (
              <button
                key={entry.id}
                type="button"
                onClick={() => {
                  audioEngine.playClickSfx();
                  entry.run();
                }}
                className="flex w-full items-center justify-between rounded-xl px-3 py-2 text-left text-xs text-[#0F172A] hover:bg-sky-50 hover:text-[#0284C7] transition-colors"
              >
                <span className="flex items-center gap-2 font-mono font-medium">
                  {entry.icon === 'play' && <Play className="h-3.5 w-3.5 text-emerald-600" />}
                  {entry.icon === 'stop' && <Square className="h-3.5 w-3.5 text-rose-600" />}
                  {entry.icon === 'restart' && <RotateCw className="h-3.5 w-3.5 text-[#0284C7]" />}
                  {entry.label}
                </span>
                <span className="font-mono text-[10px] text-[#64748B] uppercase">{entry.hint}</span>
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
