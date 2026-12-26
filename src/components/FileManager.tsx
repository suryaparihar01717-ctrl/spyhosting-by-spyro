import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type ChangeEvent,
  type DragEvent,
  type FormEvent,
  type ReactNode,
} from 'react';
import {
  Archive,
  ArrowLeft,
  Check,
  ChevronRight,
  Copy,
  Download,
  Edit3,
  FileArchive,
  FileCode2,
  FilePlus2,
  Files,
  Folder,
  FolderPlus,
  FolderUp,
  Package,
  RefreshCw,
  Save,
  Search,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { apiFetch, formatBytes } from '../api';
import type { Bot, BotFile, InstallSummary } from '../types';

interface FileManagerProps {
  botId: string;
  botName: string;
  headerControls?: ReactNode;
  onToast: (text: string, tone?: 'info' | 'ok' | 'err') => void;
  onDiskChange?: (bytes: number) => void;
  onBotUpdated?: (bot: Bot) => void;
}

type ModalState =
  | { kind: 'new-file' }
  | { kind: 'new-folder' }
  | { kind: 'rename'; path: string; type: 'file' | 'folder' }
  | { kind: 'compress'; paths: string[] }
  | { kind: 'delete'; paths: string[] }
  | null;

function formatRelativeDate(iso?: string): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

export function FileManager({
  botId,
  botName,
  headerControls,
  onToast,
  onDiskChange,
  onBotUpdated,
}: FileManagerProps) {
  const [entries, setEntries] = useState<BotFile[]>([]);
  const [diskBytes, setDiskBytes] = useState(0);
  const [quotaBytes, setQuotaBytes] = useState(1024 * 1024 * 1024);
  const [loading, setLoading] = useState(false);
  const [dragging, setDragging] = useState(false);

  const [currentDir, setCurrentDir] = useState('');
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState<Set<string>>(new Set());

  const [activeFile, setActiveFile] = useState<string | null>(null);
  const [editorContent, setEditorContent] = useState('');
  const [savedContent, setSavedContent] = useState('');
  const [saving, setSaving] = useState(false);
  const [copied, setCopied] = useState(false);

  const [modal, setModal] = useState<ModalState>(null);
  const [modalInput, setModalInput] = useState('');

  const gutterRef = useRef<HTMLDivElement>(null);
  const editorRef = useRef<HTMLTextAreaElement>(null);

  async function refresh() {
    setLoading(true);
    try {
      const data = await apiFetch<{ files: BotFile[]; diskBytes: number; quotaBytes?: number }>(
        `/api/bots/${botId}/files`
      );
      setEntries(data.files);
      setDiskBytes(data.diskBytes);
      if (data.quotaBytes) setQuotaBytes(data.quotaBytes);
      onDiskChange?.(data.diskBytes);
    } catch (err) {
      onToast((err as Error).message, 'err');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    setCurrentDir('');
    setSelected(new Set());
    setActiveFile(null);
    setEditorContent('');
    setSavedContent('');
    setSearch('');
    void refresh();
  }, [botId]);

  const isDirty = activeFile !== null && editorContent !== savedContent;

  useEffect(() => {
    if (!activeFile) return;
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
        e.preventDefault();
        void handleSaveFile();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [activeFile, editorContent, botId]);

  const visibleEntries = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (q) {
      return entries.filter((e) => e.path.toLowerCase().includes(q));
    }
    const prefix = currentDir ? `${currentDir}/` : '';
    return entries.filter((e) => {
      if (!e.path.startsWith(prefix)) return false;
      const rest = e.path.slice(prefix.length);
      return rest.length > 0 && !rest.includes('/');
    });
  }, [entries, currentDir, search]);

  const breadcrumbs = currentDir ? currentDir.split('/') : [];
  const allVisibleSelected =
    visibleEntries.length > 0 && visibleEntries.every((e) => selected.has(e.path));

  function toggleSelectAll() {
    if (allVisibleSelected) setSelected(new Set());
    else setSelected(new Set(visibleEntries.map((e) => e.path)));
  }

  function toggleRow(path: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(path)) next.delete(path);
      else next.add(path);
      return next;
    });
  }

  async function openFile(filePath: string) {
    try {
      const data = await apiFetch<{ path: string; content: string }>(
        `/api/bots/${botId}/files?path=${encodeURIComponent(filePath)}`
      );
      setActiveFile(data.path);
      setEditorContent(data.content);
      setSavedContent(data.content);
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function handleSaveFile() {
    if (!activeFile) return;
    setSaving(true);
    try {
      await apiFetch(`/api/bots/${botId}/files`, {
        method: 'POST',
        body: JSON.stringify({ path: activeFile, content: editorContent }),
      });
      setSavedContent(editorContent);
      await refresh();
      onToast(`Saved ${activeFile}`, 'ok');
    } catch (err) {
      onToast((err as Error).message, 'err');
    } finally {
      setSaving(false);
    }
  }

  async function uploadFileObjects(fileList: File[], zipOnly = false) {
    try {
      for (const file of fileList) {
        if (file.name.toLowerCase().endsWith('.zip') || zipOnly) {
          const buffer = await file.arrayBuffer();
          const bytes = new Uint8Array(buffer);
          let binary = '';
          bytes.forEach((b) => { binary += String.fromCharCode(b); });
          const res = await apiFetch<{ count: number }>(`/api/bots/${botId}/files/upload-zip`, {
            method: 'POST',
            body: JSON.stringify({ data: btoa(binary) }),
          });
          onToast(`Extracted ${res.count} file(s) from ${file.name}`, 'ok');
        } else {
          const dest = currentDir ? `${currentDir}/${file.name}` : file.name;
          await apiFetch(`/api/bots/${botId}/files`, {
            method: 'POST',
            body: JSON.stringify({ path: dest, content: await file.text() }),
          });
          onToast(`Uploaded ${dest}`, 'ok');
        }
      }
      await refresh();
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function handleUpload(e: ChangeEvent<HTMLInputElement>, zipOnly = false) {
    const fileList = e.target.files;
    if (!fileList || fileList.length === 0) return;
    await uploadFileObjects(Array.from(fileList), zipOnly);
    e.target.value = '';
  }

  function handleDragOver(e: DragEvent) {
    e.preventDefault();
    e.stopPropagation();
    if (!dragging) setDragging(true);
  }

  function handleDragLeave(e: DragEvent) {
    e.preventDefault();
    e.stopPropagation();
    setDragging(false);
  }

  async function handleDrop(e: DragEvent) {
    e.preventDefault();
    e.stopPropagation();
    setDragging(false);
    const files = Array.from(e.dataTransfer.files);
    if (files.length === 0) return;
    await uploadFileObjects(files, false);
  }

  async function handleDownload(filePath: string, isFolder = false) {
    try {
      const endpoint = isFolder
        ? `/api/bots/${botId}/files/download-zip?path=${encodeURIComponent(filePath)}`
        : `/api/bots/${botId}/files/download?path=${encodeURIComponent(filePath)}`;
      const res = await fetch(endpoint, { credentials: 'include' });
      if (!res.ok) throw new Error('Download failed.');
      const url = URL.createObjectURL(await res.blob());
      const a = document.createElement('a');
      a.href = url;
      const base = filePath.split('/').pop() || 'file';
      a.download = isFolder ? `${base}.zip` : base;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function handleDuplicate(filePath: string) {
    try {
      const res = await apiFetch<{ path: string }>(`/api/bots/${botId}/files/duplicate`, {
        method: 'POST',
        body: JSON.stringify({ path: filePath }),
      });
      await refresh();
      onToast(`Duplicated to ${res.path}`, 'ok');
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function handleExtract(filePath: string) {
    try {
      const res = await apiFetch<{ count: number }>(`/api/bots/${botId}/files/extract`, {
        method: 'POST',
        body: JSON.stringify({ path: filePath }),
      });
      await refresh();
      onToast(`Extracted ${res.count} file(s) from ${filePath}`, 'ok');
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  const hasRequirementsTxt = useMemo(
    () => entries.some((e) => e.type !== 'folder' && e.path === 'requirements.txt'),
    [entries]
  );

  async function handleInstallDeps() {
    try {
      const res = await apiFetch<{ ok: boolean; summary?: InstallSummary; bot?: Bot }>(
        `/api/bots/${botId}/files/install`,
        { method: 'POST' }
      );
      if (res.bot) onBotUpdated?.(res.bot);
      await refresh();
      onToast(res.summary?.badge || `Installed dependencies for ${botName}`, 'ok');
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function handleDownloadOrGenerateReq() {
    try {
      if (!hasRequirementsTxt) {
        const gen = await apiFetch<{ content: string; count: number }>(
          `/api/bots/${botId}/requirements/generate`,
          { method: 'POST', body: JSON.stringify({ save: true }) }
        );
        await refresh();
        if (gen.count === 0) {
          onToast('Generated empty requirements.txt (no packages detected yet).', 'info');
          return;
        }
        onToast(`Generated requirements.txt (${gen.count} packages).`, 'ok');
      }
      const res = await fetch(`/api/bots/${botId}/requirements/download`, {
        credentials: 'include',
      });
      if (!res.ok) throw new Error('Download failed.');
      const url = URL.createObjectURL(await res.blob());
      const a = document.createElement('a');
      a.href = url;
      a.download = `${botName}-requirements.txt`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function submitModal(e: FormEvent) {
    e.preventDefault();
    if (!modal) return;
    try {
      if (modal.kind === 'new-file') {
        const clean = modalInput.trim().replace(/^\/+/, '');
        if (!clean) return;
        const full = currentDir && !clean.includes('/') ? `${currentDir}/${clean}` : clean;
        await apiFetch(`/api/bots/${botId}/files`, {
          method: 'POST',
          body: JSON.stringify({ path: full, content: '' }),
        });
        await refresh();
        setModal(null);
        await openFile(full);
        onToast(`Created ${full}`, 'ok');
      } else if (modal.kind === 'new-folder') {
        const clean = modalInput.trim().replace(/^\/+/, '');
        if (!clean) return;
        const full = currentDir && !clean.includes('/') ? `${currentDir}/${clean}` : clean;
        await apiFetch(`/api/bots/${botId}/files/mkdir`, {
          method: 'POST',
          body: JSON.stringify({ path: full }),
        });
        await refresh();
        setModal(null);
        onToast(`Created folder ${full}`, 'ok');
      } else if (modal.kind === 'rename') {
        const clean = modalInput.trim().replace(/^\/+/, '');
        if (!clean || clean === modal.path) {
          setModal(null);
          return;
        }
        await apiFetch(`/api/bots/${botId}/files/rename`, {
          method: 'POST',
          body: JSON.stringify({ from: modal.path, to: clean }),
        });
        if (activeFile === modal.path) setActiveFile(clean);
        setSelected((prev) => {
          const next = new Set(prev);
          next.delete(modal.path);
          return next;
        });
        await refresh();
        setModal(null);
        onToast(`Moved/renamed to ${clean}`, 'ok');
      } else if (modal.kind === 'compress') {
        const rawName = modalInput.trim() || `archive-${Date.now()}.zip`;
        const archivePath = currentDir && !rawName.includes('/') ? `${currentDir}/${rawName}` : rawName;
        const res = await apiFetch<{ path: string }>(`/api/bots/${botId}/files/compress`, {
          method: 'POST',
          body: JSON.stringify({ paths: modal.paths, archiveName: archivePath }),
        });
        setSelected(new Set());
        setModal(null);
        await refresh();
        onToast(`Created ${res.path}`, 'ok');
      }
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  async function confirmDelete(paths: string[]) {
    try {
      if (paths.length === 1) {
        await apiFetch(`/api/bots/${botId}/files?path=${encodeURIComponent(paths[0])}`, {
          method: 'DELETE',
        });
      } else {
        await apiFetch(`/api/bots/${botId}/files/bulk-delete`, {
          method: 'POST',
          body: JSON.stringify({ paths }),
        });
      }
      if (activeFile && paths.some((p) => activeFile === p || activeFile.startsWith(`${p}/`))) {
        setActiveFile(null);
        setEditorContent('');
        setSavedContent('');
      }
      setSelected(new Set());
      setModal(null);
      await refresh();
      onToast(`Deleted ${paths.length} item${paths.length === 1 ? '' : 's'}.`, 'ok');
    } catch (err) {
      onToast((err as Error).message, 'err');
    }
  }

  const quotaPct = Math.min(100, (diskBytes / Math.max(1, quotaBytes)) * 100);
  const linesArr = editorContent.split('\n');
  const lineCount = linesArr.length;

  function syncGutterScroll() {
    if (gutterRef.current && editorRef.current) {
      gutterRef.current.scrollTop = editorRef.current.scrollTop;
    }
  }

  // Line-numbered code editor view
  if (activeFile) {
    return (
      <section className="crystal-glass overflow-hidden rounded-3xl">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200/80 bg-white/85 px-4 py-3 sm:px-5">
          <div className="flex min-w-0 items-center gap-2.5">
            <button
              type="button"
              onClick={() => setActiveFile(null)}
              className="inline-flex items-center gap-1 rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-semibold text-[#1E293B] hover:bg-slate-50 whitespace-nowrap shrink-0"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              Files
            </button>
            <span className="truncate font-mono text-xs font-semibold text-[#0F172A]">{activeFile}</span>
            {isDirty && (
              <span className="text-[11px] font-semibold text-amber-700 whitespace-nowrap shrink-0">
                Unsaved
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-1.5 shrink-0">
            <span className="hidden sm:inline font-mono text-[11px] text-[#64748B] mr-1 tabular-nums">
              {lineCount} lines
            </span>
            <button
              type="button"
              onClick={() => {
                void navigator.clipboard.writeText(editorContent);
                setCopied(true);
                window.setTimeout(() => setCopied(false), 1500);
              }}
              className="inline-flex items-center gap-1 rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 text-[11px] font-semibold text-[#1E293B] hover:bg-slate-50"
            >
              {copied ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5 text-[#475569]" />}
              {copied ? 'Copied' : 'Copy'}
            </button>
            <button
              type="button"
              onClick={() => void handleDownload(activeFile, false)}
              className="inline-flex items-center gap-1 rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 text-[11px] font-semibold text-[#1E293B] hover:bg-slate-50"
            >
              <Download className="h-3.5 w-3.5 text-[#475569]" />
              Download
            </button>
            <button
              type="button"
              onClick={() => setModal({ kind: 'delete', paths: [activeFile] })}
              className="inline-flex items-center gap-1 rounded-xl border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-[11px] font-semibold text-rose-700 hover:bg-rose-100"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Delete
            </button>
            <button
              type="button"
              onClick={() => void handleSaveFile()}
              disabled={saving}
              className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-[#0284C7] to-[#4F46E5] px-3.5 py-1.5 text-[11px] font-semibold text-white shadow-sm hover:opacity-95 disabled:opacity-60 whitespace-nowrap shrink-0"
            >
              <Save className="h-3.5 w-3.5" />
              {saving ? 'Saving...' : 'Save (Ctrl+S)'}
            </button>
          </div>
        </div>

        <div className="flex h-[500px] bg-slate-50/95 font-mono text-[13px] leading-6">
          <div
            ref={gutterRef}
            aria-hidden="true"
            className="w-12 shrink-0 overflow-hidden border-r border-slate-200/80 bg-slate-100/80 py-3 pr-2.5 text-right text-[11px] leading-6 text-[#64748B] select-none tabular-nums"
          >
            {linesArr.map((_, idx) => (
              <div key={idx}>{idx + 1}</div>
            ))}
          </div>
          <textarea
            ref={editorRef}
            onScroll={syncGutterScroll}
            value={editorContent}
            onChange={(e) => setEditorContent(e.target.value)}
            spellCheck={false}
            className="h-full flex-1 resize-none bg-transparent p-3 font-mono text-[13px] leading-6 text-[#0F172A] focus:outline-none"
          />
        </div>

        {modal?.kind === 'delete' && (
          <ConfirmDeleteModal
            paths={modal.paths}
            onCancel={() => setModal(null)}
            onConfirm={() => void confirmDelete(modal.paths)}
          />
        )}
      </section>
    );
  }

  return (
    <section
      onDragOver={handleDragOver}
      onDragLeave={handleDragLeave}
      onDrop={(e) => void handleDrop(e)}
      className={`crystal-glass relative overflow-hidden rounded-3xl transition-colors ${
        dragging ? 'ring-2 ring-[#0284C7] ring-offset-2' : ''
      }`}
    >
      {/* Drag & drop overlay */}
      {dragging && (
        <div className="pointer-events-none absolute inset-0 z-20 flex flex-col items-center justify-center bg-sky-50/90 backdrop-blur-[2px]">
          <Upload className="h-8 w-8 text-[#0284C7]" />
          <p className="mt-2 font-display text-sm font-bold text-[#0F172A]">
            Drop files or .zip archive to upload to {currentDir ? `/${currentDir}` : '/root'}
          </p>
        </div>
      )}

      {/* Top toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200/80 bg-white/85 px-4 py-3 sm:px-5">
        <div className="flex min-w-0 flex-wrap items-center gap-3">
          {headerControls}
          <div className="flex items-center gap-2 text-xs text-[#475569] tabular-nums">
            <span>{formatBytes(diskBytes)} / {formatBytes(quotaBytes)}</span>
            <div className="h-1.5 w-20 overflow-hidden rounded-full bg-slate-200">
              <div
                className="h-full rounded-full bg-gradient-to-r from-[#0284C7] to-[#4F46E5]"
                style={{ width: `${Math.max(2, quotaPct)}%` }}
              />
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={() => { setModalInput(''); setModal({ kind: 'new-file' }); }}
            className="inline-flex items-center gap-1 rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 text-[11px] font-semibold text-[#1E293B] hover:bg-slate-50 whitespace-nowrap shrink-0"
          >
            <FilePlus2 className="h-3.5 w-3.5 text-[#0284C7]" />
            New File
          </button>
          <button
            type="button"
            onClick={() => { setModalInput(''); setModal({ kind: 'new-folder' }); }}
            className="inline-flex items-center gap-1 rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 text-[11px] font-semibold text-[#1E293B] hover:bg-slate-50 whitespace-nowrap shrink-0"
          >
            <FolderPlus className="h-3.5 w-3.5 text-[#0284C7]" />
            New Folder
          </button>
          <label className="inline-flex cursor-pointer items-center gap-1 rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 text-[11px] font-semibold text-[#1E293B] hover:bg-slate-50 whitespace-nowrap shrink-0">
            <Upload className="h-3.5 w-3.5 text-[#0284C7]" />
            Upload
            <input type="file" multiple onChange={(e) => void handleUpload(e, false)} className="hidden" />
          </label>
          <label className="inline-flex cursor-pointer items-center gap-1 rounded-xl bg-gradient-to-r from-[#0284C7] to-[#4F46E5] px-3 py-1.5 text-[11px] font-semibold text-white shadow-sm hover:opacity-95 whitespace-nowrap shrink-0">
            <FolderUp className="h-3.5 w-3.5" />
            Upload .zip
            <input type="file" accept=".zip" onChange={(e) => void handleUpload(e, true)} className="hidden" />
          </label>
          <button
            type="button"
            onClick={() => void handleInstallDeps()}
            className="inline-flex items-center gap-1 rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 text-[11px] font-semibold text-[#1E293B] hover:bg-slate-50 whitespace-nowrap shrink-0"
          >
            <Package className="h-3.5 w-3.5 text-[#475569]" />
            Install deps
          </button>
          <button
            type="button"
            onClick={() => void handleDownloadOrGenerateReq()}
            className="inline-flex items-center gap-1 rounded-xl border border-sky-200 bg-sky-50 px-2.5 py-1.5 text-[11px] font-semibold text-[#0284C7] hover:bg-sky-100 whitespace-nowrap shrink-0"
            title={hasRequirementsTxt ? 'Download requirements.txt' : 'Generate & download requirements.txt'}
          >
            <Download className="h-3.5 w-3.5" />
            {hasRequirementsTxt ? 'requirements.txt' : 'Generate reqs'}
          </button>
          <button
            type="button"
            onClick={() => void refresh()}
            className="inline-flex h-8 w-8 items-center justify-center rounded-xl border border-slate-200 bg-white text-[#475569] hover:bg-slate-50 hover:text-[#0F172A] shrink-0"
            aria-label="Refresh files"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* Breadcrumbs + Search */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200/75 bg-white/60 px-4 py-2.5 sm:px-5">
        <div className="flex min-w-0 flex-wrap items-center gap-1 font-mono text-xs">
          <button
            type="button"
            onClick={() => { setCurrentDir(''); setSelected(new Set()); }}
            className={`rounded-lg px-2 py-0.5 font-semibold transition-colors ${
              !currentDir ? 'text-[#0284C7] bg-sky-50' : 'text-[#475569] hover:text-[#0F172A]'
            }`}
          >
            /root
          </button>
          {breadcrumbs.map((seg, i) => {
            const target = breadcrumbs.slice(0, i + 1).join('/');
            return (
              <span key={target} className="inline-flex items-center gap-1">
                <ChevronRight className="h-3.5 w-3.5 text-slate-400" />
                <button
                  type="button"
                  onClick={() => { setCurrentDir(target); setSelected(new Set()); }}
                  className={`rounded-lg px-2 py-0.5 font-semibold transition-colors ${
                    target === currentDir ? 'text-[#0284C7] bg-sky-50' : 'text-[#475569] hover:text-[#0F172A]'
                  }`}
                >
                  {seg}
                </button>
              </span>
            );
          })}
        </div>

        <div className="relative w-full sm:w-56">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#64748B]" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter files..."
            aria-label="Filter files"
            className="crystal-input w-full rounded-xl py-1 pl-8 pr-7 font-mono text-xs text-[#0F172A]"
          />
          {search && (
            <button
              type="button"
              onClick={() => setSearch('')}
              className="absolute right-2 top-1/2 -translate-y-1/2 text-[#64748B] hover:text-[#0F172A]"
              aria-label="Clear filter"
            >
              <X className="h-3 w-3" />
            </button>
          )}
        </div>
      </div>

      {/* Bulk selection bar */}
      {selected.size > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-sky-200 bg-sky-50/90 px-4 py-2 sm:px-5">
          <span className="text-xs font-semibold text-[#0F172A] tabular-nums">
            {selected.size} item{selected.size === 1 ? '' : 's'} selected
          </span>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => {
                setModalInput(`archive-${Date.now().toString().slice(-4)}.zip`);
                setModal({ kind: 'compress', paths: Array.from(selected) });
              }}
              className="inline-flex items-center gap-1 rounded-xl border border-sky-300 bg-white px-2.5 py-1 text-[11px] font-semibold text-[#0284C7] hover:bg-sky-50"
            >
              <Archive className="h-3.5 w-3.5" />
              Compress to .zip
            </button>
            <button
              type="button"
              onClick={() => setSelected(new Set())}
              className="rounded-xl border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-semibold text-[#475569] hover:text-[#0F172A]"
            >
              Clear
            </button>
            <button
              type="button"
              onClick={() => setModal({ kind: 'delete', paths: Array.from(selected) })}
              className="inline-flex items-center gap-1 rounded-xl border border-rose-300 bg-rose-600 px-3 py-1 text-[11px] font-semibold text-white hover:bg-rose-700"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Delete Selected
            </button>
          </div>
        </div>
      )}

      {/* File table */}
      <div className="overflow-x-auto bg-slate-50/85">
        <table className="w-full min-w-[680px] text-left text-xs">
          <thead>
            <tr className="border-b border-slate-200/80 bg-white/50 text-[11px] font-semibold text-[#64748B]">
              <th className="w-10 px-4 py-2.5">
                <input
                  type="checkbox"
                  checked={allVisibleSelected}
                  onChange={toggleSelectAll}
                  aria-label="Select all files"
                  className="h-3.5 w-3.5 rounded accent-[#0284C7]"
                />
              </th>
              <th className="px-2 py-2.5">Name</th>
              <th className="w-24 px-3 py-2.5">Size</th>
              <th className="w-28 px-3 py-2.5">Permissions</th>
              <th className="w-36 px-3 py-2.5">Modified</th>
              <th className="w-52 px-4 py-2.5 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200/60">
            {currentDir && !search && (
              <tr
                onClick={() => {
                  const parent = currentDir.split('/').slice(0, -1).join('/');
                  setCurrentDir(parent);
                  setSelected(new Set());
                }}
                className="cursor-pointer hover:bg-sky-50/70 transition-colors"
              >
                <td className="px-4 py-2.5" />
                <td colSpan={5} className="px-2 py-2.5 font-mono text-xs font-medium text-[#475569]">
                  .. (Parent directory)
                </td>
              </tr>
            )}
            {visibleEntries.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-6 py-12 text-center">
                  <div className="mx-auto flex h-10 w-10 items-center justify-center rounded-2xl border border-slate-200 bg-white text-[#64748B]">
                    <Folder className="h-5 w-5" />
                  </div>
                  <p className="mt-2.5 font-semibold text-[#0F172A]">
                    {search ? 'No files match your filter' : 'This folder is empty'}
                  </p>
                  <p className="mt-1 text-xs text-[#475569]">
                    Drag and drop files here, upload a .zip archive, or create a new script.
                  </p>
                </td>
              </tr>
            ) : (
              visibleEntries.map((item) => {
                const isFolder = item.type === 'folder';
                const isZip = !isFolder && item.path.toLowerCase().endsWith('.zip');
                const displayName = search ? item.path : item.path.split('/').pop() || item.path;
                const checked = selected.has(item.path);
                return (
                  <tr
                    key={item.path}
                    className={`transition-colors ${checked ? 'bg-sky-50/90' : 'hover:bg-sky-50/55'}`}
                  >
                    <td className="px-4 py-2.5">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleRow(item.path)}
                        aria-label={`Select ${item.path}`}
                        className="h-3.5 w-3.5 rounded accent-[#0284C7]"
                      />
                    </td>
                    <td className="px-2 py-2.5">
                      <button
                        type="button"
                        onClick={() => {
                          if (isFolder) {
                            setCurrentDir(item.path);
                            setSearch('');
                            setSelected(new Set());
                          } else {
                            void openFile(item.path);
                          }
                        }}
                        className="inline-flex max-w-full items-center gap-2 font-mono text-xs font-medium text-[#0F172A] hover:text-[#0284C7]"
                      >
                        {isFolder ? (
                          <Folder className="h-4 w-4 shrink-0 text-[#0284C7]" />
                        ) : isZip ? (
                          <FileArchive className="h-4 w-4 shrink-0 text-indigo-600" />
                        ) : (
                          <FileCode2 className="h-4 w-4 shrink-0 text-[#64748B]" />
                        )}
                        <span className="truncate">{displayName}</span>
                      </button>
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-[#475569] tabular-nums">
                      {isFolder ? 'Folder' : formatBytes(item.size)}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-[#64748B] tabular-nums">
                      {item.permissions || (isFolder ? 'drwxr-xr-x' : '-rw-r--r--')}
                    </td>
                    <td className="px-3 py-2.5 text-[11px] text-[#64748B] tabular-nums">
                      {formatRelativeDate(item.modifiedAt)}
                    </td>
                    <td className="px-4 py-2.5">
                      <div className="flex items-center justify-end gap-1">
                        {isZip && (
                          <button
                            type="button"
                            onClick={() => void handleExtract(item.path)}
                            title="Extract archive"
                            className="rounded-lg border border-indigo-200 bg-indigo-50 px-2 py-1 text-[11px] font-semibold text-indigo-700 hover:bg-indigo-100"
                          >
                            Extract
                          </button>
                        )}
                        {!isFolder && !isZip && (
                          <button
                            type="button"
                            onClick={() => void openFile(item.path)}
                            title="Edit file"
                            className="rounded-lg p-1.5 text-[#475569] hover:bg-white hover:text-[#0284C7]"
                            aria-label={`Edit ${item.path}`}
                          >
                            <Edit3 className="h-3.5 w-3.5" />
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => void handleDuplicate(item.path)}
                          title="Duplicate"
                          className="rounded-lg p-1.5 text-[#475569] hover:bg-white hover:text-[#0F172A]"
                          aria-label={`Duplicate ${item.path}`}
                        >
                          <Files className="h-3.5 w-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setModalInput(item.path);
                            setModal({ kind: 'rename', path: item.path, type: isFolder ? 'folder' : 'file' });
                          }}
                          title="Rename or move"
                          className="rounded-lg px-2 py-1 text-[11px] font-medium text-[#475569] hover:bg-white hover:text-[#0F172A]"
                        >
                          Move
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleDownload(item.path, isFolder)}
                          title={isFolder ? 'Download folder as .zip' : 'Download file'}
                          className="rounded-lg p-1.5 text-[#475569] hover:bg-white hover:text-[#0F172A]"
                          aria-label={`Download ${item.path}`}
                        >
                          <Download className="h-3.5 w-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => setModal({ kind: 'delete', paths: [item.path] })}
                          title="Delete"
                          className="rounded-lg p-1.5 text-[#475569] hover:bg-rose-50 hover:text-rose-700"
                          aria-label={`Delete ${item.path}`}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {/* Inline Modals */}
      {modal && modal.kind !== 'delete' && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/25 p-4 backdrop-blur-[2px]"
          onClick={() => setModal(null)}
        >
          <form
            onSubmit={(e) => void submitModal(e)}
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-md rounded-3xl border border-slate-200 bg-white p-6 shadow-[0_24px_64px_-12px_rgba(15,23,42,0.25)]"
          >
            <h3 className="font-display text-base font-bold text-[#0F172A]">
              {modal.kind === 'new-file'
                ? 'Create New File'
                : modal.kind === 'new-folder'
                  ? 'Create New Folder'
                  : modal.kind === 'compress'
                    ? 'Compress Selected Items'
                    : `Rename or Move ${modal.type === 'folder' ? 'Folder' : 'File'}`}
            </h3>
            <p className="mt-1 text-xs text-[#475569]">
              {modal.kind === 'rename'
                ? 'Enter the new relative path (e.g. cogs/helper.py) to rename or move.'
                : modal.kind === 'compress'
                  ? `Creating a .zip archive containing ${modal.paths.length} selected item(s).`
                  : `Relative to ${currentDir ? `/${currentDir}` : '/root'}.`}
            </p>
            <input
              autoFocus
              required
              value={modalInput}
              onChange={(e) => setModalInput(e.target.value)}
              placeholder={modal.kind === 'new-folder' ? 'utils' : modal.kind === 'compress' ? 'backup.zip' : 'config.py'}
              className="crystal-input mt-4 w-full rounded-2xl px-3.5 py-2.5 font-mono text-xs text-[#0F172A]"
            />
            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setModal(null)}
                className="rounded-xl border border-slate-200 bg-white px-4 py-2 text-xs font-semibold text-[#475569] hover:text-[#0F172A]"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="rounded-xl bg-gradient-to-r from-[#0284C7] to-[#4F46E5] px-4 py-2 text-xs font-semibold text-white hover:opacity-95"
              >
                {modal.kind === 'rename' ? 'Save Path' : modal.kind === 'compress' ? 'Create Archive' : 'Create'}
              </button>
            </div>
          </form>
        </div>
      )}

      {modal?.kind === 'delete' && (
        <ConfirmDeleteModal
          paths={modal.paths}
          onCancel={() => setModal(null)}
          onConfirm={() => void confirmDelete(modal.paths)}
        />
      )}
    </section>
  );
}

function ConfirmDeleteModal({
  paths,
  onCancel,
  onConfirm,
}: {
  paths: string[];
  onCancel: () => void;
  onConfirm: () => void;
}) {
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/25 p-4 backdrop-blur-[2px]"
      onClick={onCancel}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-md rounded-3xl border border-slate-200 bg-white p-6 shadow-[0_24px_64px_-12px_rgba(15,23,42,0.25)]"
      >
        <h3 className="font-display text-base font-bold text-[#0F172A]">
          Delete {paths.length === 1 ? 'item' : `${paths.length} items`}?
        </h3>
        <p className="mt-1.5 text-xs text-[#475569]">
          This permanently removes the selected file{paths.length === 1 ? '' : 's'} or folder{paths.length === 1 ? '' : 's'} from this bot workspace.
        </p>
        <ul className="mt-3 max-h-32 space-y-1 overflow-y-auto rounded-2xl border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] text-[#0F172A]">
          {paths.map((p) => (
            <li key={p} className="truncate">{p}</li>
          ))}
        </ul>
        <div className="mt-5 flex justify-end gap-2">
          <button
            type="button"
            onClick={onCancel}
            className="rounded-xl border border-slate-200 bg-white px-4 py-2 text-xs font-semibold text-[#475569] hover:text-[#0F172A]"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={onConfirm}
            className="rounded-xl bg-rose-600 px-4 py-2 text-xs font-semibold text-white hover:bg-rose-700"
          >
            Delete permanently
          </button>
        </div>
      </div>
    </div>
  );
}
