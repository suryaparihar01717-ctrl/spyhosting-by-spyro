import { useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from 'react';
import {
  ArrowDown,
  Check,
  ChevronRight,
  Copy,
  Download,
  Maximize2,
  Minimize2,
  Pause,
  Play,
  Search,
  Send,
  Terminal,
  Trash2,
  X,
} from 'lucide-react';
import { apiFetch, formatBytes } from '../api';
import type { Bot, StatPoint } from '../types';
import { parseAnsiLine, parseStructuredLogLine, stripAnsi, type LogLevel } from '../utils/ansi';

interface LogConsoleProps {
  botId: string;
  botName: string;
  bot?: Bot;
  onToast: (text: string, tone?: 'info' | 'ok' | 'err') => void;
  title?: string;
  headerControls?: ReactNode;
  heightClass?: string;
  showStdin?: boolean;
}

const LEVEL_TABS: Array<{ id: 'ALL' | LogLevel; label: string }> = [
  { id: 'ALL', label: 'All' },
  { id: 'INFO', label: 'Info' },
  { id: 'WARN', label: 'Warn' },
  { id: 'ERROR', label: 'Error' },
  { id: 'SYSTEM', label: 'System' },
];

const LEVEL_TEXT_CLASS: Record<LogLevel, string> = {
  INFO: 'text-emerald-700',
  WARN: 'text-amber-700',
  ERROR: 'text-rose-700',
  SYSTEM: 'text-sky-700',
};

const LEVEL_ROW_TINT: Record<LogLevel, string> = {
  INFO: 'hover:bg-sky-50/70',
  WARN: 'bg-amber-50/45 hover:bg-amber-50/80',
  ERROR: 'bg-rose-50/55 hover:bg-rose-50/85',
  SYSTEM: 'hover:bg-sky-50/70',
};

function Sparkline({
  points,
  max,
  stroke,
  fill,
}: {
  points: number[];
  max: number;
  stroke: string;
  fill: string;
}) {
  const width = 92;
  const height = 24;
  const safeMax = Math.max(1, max);
  const data = points.length >= 2 ? points : [0, points[0] ?? 0];
  const coords = data.map((v, idx) => {
    const x = (idx / (data.length - 1)) * width;
    const y = height - Math.min(1, Math.max(0, v / safeMax)) * (height - 4) - 2;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  const area = `0,${height} ${coords.join(' ')} ${width},${height}`;

  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} className="shrink-0 overflow-visible" aria-hidden="true">
      <polygon points={area} fill={fill} />
      <polyline points={coords.join(' ')} fill="none" stroke={stroke} strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export function LogConsole({
  botId,
  botName,
  bot,
  onToast,
  title = 'Live Logs',
  headerControls,
  heightClass = 'h-[520px] max-md:h-[calc(100vh-240px)]',
  showStdin = false,
}: LogConsoleProps) {
  const [lines, setLines] = useState<string[]>([]);
  const [search, setSearch] = useState('');
  const [level, setLevel] = useState<'ALL' | LogLevel>('ALL');
  const [paused, setPaused] = useState(false);
  const [autoScroll, setAutoScroll] = useState(true);
  const [fullscreen, setFullscreen] = useState(false);
  const [connected, setConnected] = useState(false);
  const [reconnecting, setReconnecting] = useState(false);
  const [showJump, setShowJump] = useState(false);
  const [copied, setCopied] = useState(false);

  const [stdinCmd, setStdinCmd] = useState('');
  const [sendingStdin, setSendingStdin] = useState(false);

  const bodyRef = useRef<HTMLDivElement>(null);
  const pausedRef = useRef(paused);
  const autoScrollRef = useRef(autoScroll);
  const bufferedRef = useRef<string[]>([]);

  pausedRef.current = paused;
  autoScrollRef.current = autoScroll;

  useEffect(() => {
    setLines([]);
    bufferedRef.current = [];
    setConnected(false);
    setReconnecting(false);
    let closedByUs = false;
    let backoff = 1000;
    let timer: number | undefined;
    let socket: WebSocket | undefined;

    function connect() {
      if (closedByUs) return;
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const qs = `botId=${encodeURIComponent(botId)}`;
      socket = new WebSocket(`${proto}//${window.location.host}/ws/logs?${qs}`);
      socket.onopen = () => {
        setConnected(true);
        setReconnecting(false);
        backoff = 1000;
      };
      socket.onmessage = (ev) => {
        if (!ev.data) return;
        const msg = String(ev.data);
        if (pausedRef.current) {
          bufferedRef.current.push(msg);
          if (bufferedRef.current.length > 5000) bufferedRef.current.shift();
          return;
        }
        setLines((prev) => (prev.length >= 5000 ? [...prev.slice(-4999), msg] : [...prev, msg]));
      };
      socket.onclose = () => {
        setConnected(false);
        if (closedByUs) return;
        setReconnecting(true);
        timer = window.setTimeout(connect, backoff);
        backoff = Math.min(15000, backoff * 2);
      };
    }

    connect();
    return () => {
      closedByUs = true;
      if (timer) window.clearTimeout(timer);
      socket?.close();
    };
  }, [botId]);

  useEffect(() => {
    if (paused) return;
    if (bufferedRef.current.length > 0) {
      const flushed = bufferedRef.current.splice(0);
      setLines((prev) => [...prev, ...flushed].slice(-5000));
    }
  }, [paused]);

  const parsedRows = useMemo(() => {
    const q = search.trim().toLowerCase();
    return lines
      .map((raw, idx) => ({ idx, raw, plain: stripAnsi(raw), structured: parseStructuredLogLine(raw) }))
      .filter(({ plain, structured }) => {
        if (level !== 'ALL' && structured.level !== level) return false;
        if (q && !plain.toLowerCase().includes(q)) return false;
        return true;
      });
  }, [lines, search, level]);

  useEffect(() => {
    if (!autoScrollRef.current || !bodyRef.current) return;
    bodyRef.current.scrollTop = bodyRef.current.scrollHeight;
  }, [parsedRows.length]);

  function handleScroll() {
    const el = bodyRef.current;
    if (!el) return;
    const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 48;
    setShowJump(!atBottom);
  }

  function jumpToBottom() {
    if (!bodyRef.current) return;
    bodyRef.current.scrollTop = bodyRef.current.scrollHeight;
    setShowJump(false);
  }

  async function copyVisible() {
    try {
      await navigator.clipboard.writeText(parsedRows.map((r) => r.plain).join('\n'));
      setCopied(true);
      onToast(`Copied ${parsedRows.length} log line(s)`, 'ok');
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      onToast('Unable to copy logs to clipboard.', 'err');
    }
  }

  async function downloadLogs() {
    try {
      const res = await fetch(`/api/bots/${botId}/logs/download`, {
        credentials: 'include',
      });
      if (!res.ok) throw new Error('Failed to download log file.');
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${botName}.log.txt`;
      a.click();
      URL.revokeObjectURL(url);
      onToast(`Downloaded ${botName}.log.txt`, 'ok');
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function handleSendStdin(e: FormEvent) {
    e.preventDefault();
    const cmd = stdinCmd.trim();
    if (!cmd) return;
    setSendingStdin(true);
    try {
      await apiFetch(`/api/bots/${botId}/stdin`, {
        method: 'POST',
        body: JSON.stringify({ command: cmd }),
      });
      setStdinCmd('');
    } catch (err) {
      onToast((err as Error).message, 'err');
    } finally {
      setSendingStdin(false);
    }
  }

  const streamLabel = reconnecting ? 'Reconnecting' : paused ? 'Paused' : connected ? 'Live' : 'Connecting';
  const streamDotClass = reconnecting
    ? 'bg-amber-500'
    : paused
      ? 'bg-slate-400'
      : connected
        ? 'bg-emerald-500 animate-pulse'
        : 'bg-sky-500';

  const history: StatPoint[] = bot?.statsHistory ?? [];
  const cpuSeries = history.map((p) => p.cpu);
  const ramSeries = history.map((p) => p.ram);

  return (
    <section
      className={`crystal-glass flex flex-col overflow-hidden rounded-3xl ${
        fullscreen ? 'fixed inset-3 z-50 bg-white/[0.98] shadow-[0_24px_64px_-12px_rgba(15,23,42,0.28)]' : 'relative'
      }`}
    >
      {/* Live Resource Stats Strip with SVG Sparklines (shown when bot telemetry is passed) */}
      {bot && (
        <div className="grid grid-cols-2 gap-3 border-b border-slate-200/80 bg-white/85 px-4 py-3 sm:px-5 lg:grid-cols-4">
          <div className="flex items-center justify-between gap-2 rounded-2xl border border-slate-200/70 bg-slate-50/75 px-3 py-2">
            <div>
              <div className="text-[10px] font-semibold uppercase tracking-wider text-[#64748B]">CPU</div>
              <div className="font-mono text-sm font-bold text-[#0F172A] tabular-nums">
                {bot.cpuPercent.toFixed(1)}%
                <span className="ml-1 text-[10px] font-normal text-[#64748B]">/ {bot.cpuLimit}%</span>
              </div>
            </div>
            <Sparkline points={cpuSeries} max={Math.max(25, bot.cpuLimit)} stroke="#0284C7" fill="rgba(2,132,199,0.12)" />
          </div>

          <div className="flex items-center justify-between gap-2 rounded-2xl border border-slate-200/70 bg-slate-50/75 px-3 py-2">
            <div>
              <div className="text-[10px] font-semibold uppercase tracking-wider text-[#64748B]">Memory</div>
              <div className="font-mono text-sm font-bold text-[#0F172A] tabular-nums">
                {Math.round(bot.ramMb)} MB
                <span className="ml-1 text-[10px] font-normal text-[#64748B]">/ {bot.ramLimit}</span>
              </div>
            </div>
            <Sparkline points={ramSeries} max={Math.max(64, bot.ramLimit)} stroke="#4F46E5" fill="rgba(79,70,229,0.12)" />
          </div>

          <div className="flex flex-col justify-center rounded-2xl border border-slate-200/70 bg-slate-50/75 px-3 py-2">
            <div className="flex items-center justify-between text-[10px] font-semibold uppercase tracking-wider text-[#64748B]">
              <span>Disk Quota</span>
              <span className="font-mono normal-case text-[#0F172A] tabular-nums">
                {Math.min(100, Math.round((bot.diskBytes / Math.max(1, bot.quotaBytes)) * 100))}%
              </span>
            </div>
            <div className="mt-1 font-mono text-xs font-semibold text-[#0F172A] tabular-nums">
              {formatBytes(bot.diskBytes)} <span className="text-[#64748B]">/ {formatBytes(bot.quotaBytes)}</span>
            </div>
            <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-slate-200">
              <div
                className="h-full rounded-full bg-gradient-to-r from-[#0284C7] to-[#4F46E5]"
                style={{ width: `${Math.min(100, Math.max(2, (bot.diskBytes / Math.max(1, bot.quotaBytes)) * 100))}%` }}
              />
            </div>
          </div>

          <div className="flex flex-col justify-center rounded-2xl border border-slate-200/70 bg-slate-50/75 px-3 py-2">
            <div className="text-[10px] font-semibold uppercase tracking-wider text-[#64748B]">Network I/O</div>
            <div className="mt-0.5 flex items-center gap-3 font-mono text-xs font-semibold tabular-nums">
              <span className="text-emerald-700">↓ {formatBytes(bot.netInBytes)}</span>
              <span className="text-[#0284C7]">↑ {formatBytes(bot.netOutBytes)}</span>
            </div>
          </div>
        </div>
      )}

      {/* Top header row: Title, optional bot selector, live connection state, utility actions */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200/80 bg-white/80 px-4 py-3 sm:px-5">
        <div className="flex min-w-0 flex-wrap items-center gap-3">
          <div className="flex items-center gap-2">
            <Terminal className="h-4 w-4 shrink-0 text-[#0284C7]" />
            <h2 className="font-display text-sm font-bold text-[#0F172A] whitespace-nowrap">{title}</h2>
          </div>
          {headerControls}
          <span className="inline-flex items-center gap-1.5 font-mono text-[11px] font-medium text-[#475569] tabular-nums whitespace-nowrap shrink-0">
            <span className={`h-2 w-2 rounded-full ${streamDotClass}`} aria-hidden="true" />
            <span>{streamLabel}</span>
            <span aria-hidden="true" className="text-slate-300">·</span>
            <span>{parsedRows.length} lines</span>
          </span>
        </div>

        <div className="flex items-center gap-1.5 shrink-0">
          <button
            type="button"
            onClick={() => void copyVisible()}
            disabled={parsedRows.length === 0}
            className="inline-flex items-center gap-1 rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 text-[11px] font-semibold text-[#1E293B] transition-colors hover:border-slate-300 hover:bg-slate-50 disabled:opacity-45 whitespace-nowrap shrink-0"
            aria-label="Copy visible logs"
          >
            {copied ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5 text-[#475569]" />}
            <span className="hidden sm:inline">{copied ? 'Copied' : 'Copy'}</span>
          </button>
          <button
            type="button"
            onClick={() => void downloadLogs()}
            className="inline-flex items-center gap-1 rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 text-[11px] font-semibold text-[#1E293B] transition-colors hover:border-slate-300 hover:bg-slate-50 whitespace-nowrap shrink-0"
            aria-label="Download logs"
          >
            <Download className="h-3.5 w-3.5 text-[#475569]" />
            <span className="hidden sm:inline">Download</span>
          </button>
          <button
            type="button"
            onClick={() => setLines([])}
            className="inline-flex items-center gap-1 rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 text-[11px] font-semibold text-[#1E293B] transition-colors hover:border-rose-200 hover:bg-rose-50 hover:text-rose-700 whitespace-nowrap shrink-0"
            aria-label="Clear console"
          >
            <Trash2 className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">Clear</span>
          </button>
          <button
            type="button"
            onClick={() => setFullscreen((f) => !f)}
            className="inline-flex h-8 w-8 items-center justify-center rounded-xl border border-slate-200 bg-white text-[#1E293B] transition-colors hover:border-slate-300 hover:bg-slate-50 shrink-0"
            aria-label={fullscreen ? 'Exit fullscreen' : 'Expand fullscreen'}
          >
            {fullscreen ? <Minimize2 className="h-3.5 w-3.5" /> : <Maximize2 className="h-3.5 w-3.5" />}
          </button>
        </div>
      </div>

      {/* Filter & stream toolbar */}
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-200/75 bg-white/60 px-4 py-2.5 sm:px-5">
        <div className="relative flex-1 min-w-[180px]">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#64748B]" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search log output..."
            aria-label="Search log output"
            className="crystal-input w-full rounded-xl py-1.5 pl-8 pr-8 font-mono text-xs text-[#0F172A] placeholder:text-[#64748B]"
          />
          {search && (
            <button
              type="button"
              onClick={() => setSearch('')}
              className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[#64748B] hover:text-[#0F172A]"
              aria-label="Clear search"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>

        <div className="flex items-center gap-0.5 rounded-xl border border-slate-200/80 bg-slate-100/85 p-0.5">
          {LEVEL_TABS.map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setLevel(tab.id)}
              className={`rounded-lg px-2.5 py-1 text-[11px] font-semibold transition-colors whitespace-nowrap shrink-0 ${
                level === tab.id
                  ? 'bg-white text-[#0284C7] shadow-sm'
                  : 'text-[#475569] hover:text-[#0F172A]'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <button
          type="button"
          onClick={() => setPaused((p) => !p)}
          className={`inline-flex items-center gap-1 rounded-xl border px-2.5 py-1.5 text-[11px] font-semibold transition-colors whitespace-nowrap shrink-0 ${
            paused
              ? 'border-[#0284C7]/40 bg-sky-50 text-[#0284C7]'
              : 'border-slate-200 bg-white text-[#1E293B] hover:bg-slate-50'
          }`}
        >
          {paused ? <Play className="h-3 w-3" /> : <Pause className="h-3 w-3" />}
          {paused ? 'Resume' : 'Pause'}
        </button>

        <button
          type="button"
          onClick={() => setAutoScroll((a) => !a)}
          className={`rounded-xl border px-2.5 py-1.5 text-[11px] font-semibold transition-colors whitespace-nowrap shrink-0 ${
            autoScroll
              ? 'border-[#0284C7]/40 bg-sky-50 text-[#0284C7]'
              : 'border-slate-200 bg-white text-[#475569] hover:bg-slate-50'
          }`}
        >
          Auto-scroll: {autoScroll ? 'On' : 'Off'}
        </button>
      </div>

      {reconnecting && (
        <div className="border-b border-amber-200 bg-amber-50/90 px-4 py-1.5 text-xs font-medium text-amber-800 sm:px-5">
          Connection interrupted. Reconnecting to the live log stream automatically.
        </div>
      )}

      {/* Structured log viewport */}
      <div
        ref={bodyRef}
        onScroll={handleScroll}
        className={`relative overflow-y-auto bg-slate-50/90 font-mono text-[12px] leading-6 text-[#1E293B] ${
          fullscreen ? 'flex-1' : heightClass
        }`}
      >
        {parsedRows.length === 0 ? (
          <div className="flex h-full min-h-[200px] flex-col items-center justify-center px-6 py-10 text-center">
            <div className="flex h-11 w-11 items-center justify-center rounded-2xl border border-slate-200 bg-white text-[#64748B] shadow-sm">
              {search || level !== 'ALL' ? <Search className="h-5 w-5" /> : <Terminal className="h-5 w-5" />}
            </div>
            <p className="mt-3 font-sans text-sm font-semibold text-[#0F172A]">
              {search || level !== 'ALL' ? 'No matching log entries' : 'Waiting for log output'}
            </p>
            <p className="mt-1 font-sans text-xs text-[#475569]">
              {search || level !== 'ALL'
                ? 'Try clearing your search term or switching back to all log levels.'
                : 'Output from this bot will appear here in real time.'}
            </p>
          </div>
        ) : (
          <div className="divide-y divide-slate-200/60">
            {parsedRows.map(({ idx, raw, structured }) => {
              const shortTime = structured.timestamp ? structured.timestamp.slice(11) : '';
              const rowTint = structured.level ? LEVEL_ROW_TINT[structured.level] : 'hover:bg-sky-50/70';
              return (
                <div
                  key={`${idx}-${raw.slice(0, 18)}`}
                  className={`grid grid-cols-[1fr] gap-x-3 px-4 py-1.5 transition-colors sm:grid-cols-[70px_54px_1fr] sm:px-5 ${rowTint}`}
                >
                  {structured.timestamp && structured.level ? (
                    <>
                      <span
                        title={structured.timestamp}
                        className="tabular-nums text-[11px] text-[#64748B] select-none"
                      >
                        {shortTime}
                      </span>
                      <span
                        className={`text-[11px] font-semibold tracking-tight select-none ${LEVEL_TEXT_CLASS[structured.level]}`}
                      >
                        {structured.level}
                      </span>
                    </>
                  ) : null}
                  <div className={`min-w-0 whitespace-pre-wrap break-words ${!structured.timestamp ? 'sm:col-span-3' : ''}`}>
                    {parseAnsiLine(structured.message).map((seg, j) => (
                      <span
                        key={j}
                        style={{
                          color: seg.color,
                          fontWeight: seg.bold ? 600 : undefined,
                        }}
                      >
                        {seg.text}
                      </span>
                    ))}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {showJump && (
        <button
          type="button"
          onClick={jumpToBottom}
          className={`absolute right-4 inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-[#0284C7] to-[#4F46E5] px-3.5 py-2 text-[11px] font-semibold text-white shadow-md transition-transform hover:scale-[1.02] ${
            showStdin ? 'bottom-16' : 'bottom-4'
          }`}
        >
          <ArrowDown className="h-3.5 w-3.5" />
          Jump to latest
        </button>
      )}

      {/* Optional stdin command bar */}
      {showStdin && (
        <form
          onSubmit={(e) => void handleSendStdin(e)}
          className="flex items-center gap-2 border-t border-slate-200/80 bg-white/90 px-4 py-2.5 sm:px-5"
        >
          <ChevronRight className="h-4 w-4 shrink-0 text-[#0284C7]" />
          <input
            value={stdinCmd}
            onChange={(e) => setStdinCmd(e.target.value)}
            placeholder="Send command to process stdin (e.g. status, ping)..."
            aria-label="Send stdin command"
            className="flex-1 bg-transparent font-mono text-xs text-[#0F172A] placeholder:text-[#64748B] focus:outline-none"
          />
          <button
            type="submit"
            disabled={sendingStdin || !stdinCmd.trim()}
            className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-[#0284C7] to-[#4F46E5] px-3 py-1.5 text-[11px] font-semibold text-white shadow-sm hover:opacity-95 disabled:opacity-45 whitespace-nowrap shrink-0"
          >
            <Send className="h-3 w-3" />
            Send
          </button>
        </form>
      )}
    </section>
  );
}
