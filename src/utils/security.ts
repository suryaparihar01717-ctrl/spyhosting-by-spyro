const CONTROL_CHARS_RE = /[\u0000-\u001F\u007F]/g;
const HTML_TAG_RE = /<[^>]*>/g;
const DANGEROUS_SCHEME_RE = /(javascript|vbscript|data\s*:\s*text\/html)\s*:/gi;
const SAFE_DATA_IMAGE_RE = /^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/i;

export const RETENTION_15_DAYS_MS = 15 * 24 * 60 * 60 * 1000;

export function sanitizeInputText(input: string, maxLength = 240): string {
  return String(input || '')
    .replace(CONTROL_CHARS_RE, '')
    .replace(HTML_TAG_RE, '')
    .replace(/[<>]/g, '')
    .replace(DANGEROUS_SCHEME_RE, '')
    .trim()
    .slice(0, maxLength);
}

export function sanitizeMediaUrl(url: string): string {
  const cleaned = String(url || '').trim();
  if (!cleaned) return '';
  if (cleaned.includes('..') || cleaned.includes('\\')) return '';
  if (/^(javascript|vbscript|blob):/i.test(cleaned)) return '';
  if (/^data:image\/svg\+xml/i.test(cleaned)) return '';
  if (SAFE_DATA_IMAGE_RE.test(cleaned)) return cleaned;
  if (cleaned.startsWith('/') && !cleaned.startsWith('//')) return cleaned;
  try {
    const parsed = new URL(cleaned);
    if (parsed.protocol === 'https:') return parsed.toString();
    if (parsed.protocol === 'http:' && (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1')) {
      return parsed.toString();
    }
    return '';
  } catch {
    return '';
  }
}

export function sanitizeUiErrorMessage(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err || 'Unexpected error occurred.');
  const scrubbed = raw
    .replace(/\/[a-zA-Z0-9._\-/]+/g, '[path]')
    .replace(/Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi, '[redacted]')
    .replace(/at\s+.*:\d+:\d+/g, '')
    .trim();
  return scrubbed.slice(0, 180) || 'Action could not be completed. Please try again.';
}

export function maskEmail(email: string): string {
  const [name, domain] = String(email || '').split('@');
  if (!name || !domain) return '***';
  const visible = name.length <= 2 ? name[0] : name.slice(0, 2);
  return `${visible}***@${domain}`;
}

export function pruneOlderThan15Days<T extends { timestampMs?: number }>(items: T[]): T[] {
  const cutoff = Date.now() - RETENTION_15_DAYS_MS;
  return items.filter((item) => (item.timestampMs ?? Date.now()) >= cutoff);
}

const actionBuckets = new Map<string, number[]>();

export function checkClientRateLimit(actionKey: string, limit: number, windowMs = 60_000): boolean {
  const now = Date.now();
  const recent = (actionBuckets.get(actionKey) || []).filter((ts) => now - ts < windowMs);
  if (recent.length >= limit) {
    actionBuckets.set(actionKey, recent);
    return false;
  }
  recent.push(now);
  actionBuckets.set(actionKey, recent);
  return true;
}

export function readSafeStorage<T>(key: string, fallback: T, sanitize: (raw: unknown) => T): T {
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) return fallback;
    return sanitize(JSON.parse(raw));
  } catch {
    return fallback;
  }
}

export function writeSafeStorage<T>(key: string, value: T, compact?: (v: T) => unknown): void {
  try {
    const payload = compact ? compact(value) : value;
    window.localStorage.setItem(key, JSON.stringify(payload));
  } catch {
    // Ignore storage quota errors
  }
}
