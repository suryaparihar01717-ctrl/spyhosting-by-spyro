import AdmZip from 'adm-zip';
import { spawn, execFile, type ChildProcessWithoutNullStreams } from 'child_process';
import crypto from 'crypto';
import dotenv from 'dotenv';
import express, { type NextFunction, type Request, type Response } from 'express';
import fs from 'fs';
import http from 'http';
import os from 'os';
import path from 'path';
import { WebSocket, WebSocketServer } from 'ws';
import zlib from 'zlib';

dotenv.config();

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '0.0.0.0';
const ROOT_DIR = process.cwd();
const DATA_DIR = process.env.SPYHOSTING_DATA_DIR
  ? path.resolve(process.env.SPYHOSTING_DATA_DIR)
  : process.env.NODE_ENV === 'production'
    ? path.resolve(ROOT_DIR, 'data')
    : path.resolve('/tmp', 'bothost-preview');
const PUBLIC_HOST = (process.env.PUBLIC_HOST || '').trim() || os.hostname() || 'your-server-ip';
const BOTS_ROOT = path.join(DATA_DIR, 'bots');
const BACKUPS_ROOT = path.join(DATA_DIR, 'backups');
const SHARED_PACKAGES_ROOT = path.join(DATA_DIR, 'shared_packages');
const SHARED_PIP_WHEELHOUSE = path.join(SHARED_PACKAGES_ROOT, 'pip_wheelhouse');
const SHARED_NPM_CACHE = path.join(SHARED_PACKAGES_ROOT, 'npm_cache');
const BOTS_STORE_FILE = path.join(DATA_DIR, 'bots.json');
const AUTH_STORE_FILE = path.join(DATA_DIR, 'admin-auth.json');
const VCODES_STORE_FILE = path.join(DATA_DIR, 'vcodes.json');
const VCODES_KEY_FILE = path.join(DATA_DIR, '.vcodes-key');
const SESSION_SECRET_FILE = path.join(DATA_DIR, '.session-secret');
const SESSIONS_STORE_FILE = path.join(DATA_DIR, 'sessions.json');
const IP_BANS_STORE_FILE = path.join(DATA_DIR, 'ip-bans.json');
const SETTINGS_STORE_FILE = path.join(DATA_DIR, 'system-settings.json');
const SECURITY_AUDIT_FILE = path.join(DATA_DIR, 'security-audit.json');
const SESSION_COOKIE_NAME = 'spyhosting_session';
const SETTINGS_2FA_FILE = path.join(DATA_DIR, 'admin-2fa.json');

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(BOTS_ROOT, { recursive: true });
fs.mkdirSync(BACKUPS_ROOT, { recursive: true });
fs.mkdirSync(SHARED_PACKAGES_ROOT, { recursive: true });
fs.mkdirSync(SHARED_PIP_WHEELHOUSE, { recursive: true });
fs.mkdirSync(SHARED_NPM_CACHE, { recursive: true });

function loadOrCreateHexFile(filePath: string, bytes = 32): Buffer {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  if (fs.existsSync(filePath)) {
    const raw = fs.readFileSync(filePath, 'utf8').trim();
    const buf = Buffer.from(raw, 'hex');
    if (buf.length === bytes) return buf;
  }
  const key = crypto.randomBytes(bytes);
  fs.writeFileSync(filePath, key.toString('hex'), { mode: 0o600 });
  return key;
}

function cleanEnvVal(raw: string | undefined): string {
  const v = (raw || '').trim();
  if (!v || /^(none|null|false|off|disabled)$/i.test(v)) return '';
  return v;
}

const SESSION_SECRET = process.env.SESSION_SECRET || loadOrCreateHexFile(SESSION_SECRET_FILE, 32).toString('hex');
const VCODE_ENC_KEY = loadOrCreateHexFile(VCODES_KEY_FILE, 32);
const TURNSTILE_SITE_KEY = cleanEnvVal(process.env.TURNSTILE_SITE_KEY);
const TURNSTILE_SECRET_KEY = cleanEnvVal(process.env.TURNSTILE_SECRET_KEY);
const ENV_ADMIN_PIN = cleanEnvVal(process.env.ADMIN_PIN);
const ENV_ADMIN_TOTP_SECRET = cleanEnvVal(process.env.ADMIN_TOTP_SECRET).toUpperCase();
const ALLOWED_ORIGINS = new Set(
  cleanEnvVal(process.env.ALLOWED_ORIGINS)
    .split(',')
    .map((o) => o.trim().replace(/\/+$/, '').toLowerCase())
    .filter(Boolean)
);

const MAX_DISK_BYTES = 1024 * 1024 * 1024;
const MAX_ZIP_EXTRACT_FILES = 200;
const MAX_ZIP_EXTRACT_BYTES = 64 * 1024 * 1024;
const MAX_ZIP_COMPRESSION_RATIO = 100;
const CRASH_LOOP_THRESHOLD = 5;
const CRASH_LOOP_WINDOW_MS = 10 * 60 * 1000;
const ENV_KEY_RE = /^[A-Z_][A-Z0-9_]{0,127}$/;
const BLOCKED_ENV_KEYS = new Set([
  'PATH',
  'HOME',
  'TMPDIR',
  'TEMP',
  'TMP',
  'LANG',
  'LC_ALL',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'LD_AUDIT',
  'LD_DEBUG_OUTPUT',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'DYLD_FRAMEWORK_PATH',
  'PYTHONSTARTUP',
  'PYTHONPATH',
  'PYTHONHOME',
  'PYTHONUSERBASE',
  'PYTHONINSPECT',
  'PIP_CONFIG_FILE',
  'PIP_CACHE_DIR',
  'PIP_INDEX_URL',
  'PIP_EXTRA_INDEX_URL',
  'UV_INDEX_URL',
  'NODE_OPTIONS',
  'NODE_PATH',
  'NODE_EXTRA_CA_CERTS',
  'NPM_CONFIG_CACHE',
  'NPM_CONFIG_USERCONFIG',
  'NPM_CONFIG_GLOBALCONFIG',
  'NPM_CONFIG_PREFIX',
  'PERL5OPT',
  'PERL5LIB',
  'RUBYOPT',
  'RUBYLIB',
  'BASH_ENV',
  'ENV',
  'SHELL',
  'IFS',
  'CDPATH',
  'GLOBIGNORE',
  'GIT_SSH_COMMAND',
  'GIT_ASKPASS',
  'GIT_EXEC_PATH',
  'GIT_TEMPLATE_DIR',
]);
const CRON_FIELD_RE = /^(\*|[0-9]{1,2}(-[0-9]{1,2})?)(\/[0-9]{1,2})?(,(\*|[0-9]{1,2}(-[0-9]{1,2})?)(\/[0-9]{1,2})?)*$/;
function isValidCronExpression(expr: string): boolean {
  const fields = expr.trim().split(/\s+/);
  if (fields.length !== 5) return false;
  return fields.every((f) => f.length <= 32 && CRON_FIELD_RE.test(f));
}
const BOT_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$/;
const VNAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{1,47}$/;
const NPM_PKG_RE = /^(@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*(@[a-zA-Z0-9._^~<>= -]+)?$/;
const PIP_PKG_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,80}(\[[a-zA-Z0-9._,-]+\])?([=<>!~]{1,2}[a-zA-Z0-9._+!*-]+(,[=<>!~]{1,2}[a-zA-Z0-9._+!*-]+)*)?$/;

interface AdminRecord {
  email: string;
  passwordHash: string;
  salt: string;
}

interface StatPoint {
  ts: number;
  cpu: number;
  ram: number;
  netIn: number;
  netOut: number;
}

interface PortAllocation {
  id: number;
  internal: number;
  external: number;
  protocol: 'TCP' | 'HTTP' | 'WS';
  subdomain: string;
  primary: boolean;
}

interface BackupItem {
  id: string;
  name: string;
  sizeBytes: number;
  createdAt: string;
  status: 'completed';
  sha256: string;
  fileCount: number;
}

interface AuditEntry {
  id: number;
  actor: string;
  action: string;
  detail: string;
  createdAt: string;
}

interface SecurityAuditEntry {
  id: number;
  type:
    | 'login.admin'
    | 'login.vcode'
    | 'login.failed'
    | 'login.blocked'
    | 'vcode.created'
    | 'vcode.updated'
    | 'vcode.revealed'
    | 'vcode.banned'
    | 'vcode.unbanned'
    | 'vcode.deleted'
    | 'env.revealed'
    | 'session.terminated'
    | 'session.terminated_all'
    | 'ip.banned'
    | 'ip.unbanned'
    | 'bot.created'
    | 'bot.deleted'
    | 'settings.maintenance'
    | 'settings.announcement'
    | 'settings.2fa'
    | 'cleanup.run';
  actor: string;
  target?: string;
  ip: string;
  detail: string;
  createdAt: string;
}

interface InstallSummary {
  reusedCount: number;
  installedCount: number;
  reusedPackages: string[];
  installedPackages: string[];
  badge: string;
  timestamp: string;
}

interface ScheduleItem {
  id: number;
  name: string;
  action: 'start' | 'stop' | 'restart' | 'backup' | 'command';
  cron: string;
  command: string;
  enabled: boolean;
  lastRunAt: string | null;
}

interface ActivityItem {
  id: number;
  botId: string;
  botName: string;
  ownerId?: string;
  category?: 'ram' | 'disk' | 'cpu' | 'crash' | 'vcode' | 'cleanup';
  level: 'INFO' | 'WARN' | 'ERROR' | 'SYSTEM';
  message: string;
  createdAt: string;
}

interface UserLimits {
  maxBots: number;
  maxRamMb: number;
  maxCpuPercent: number;
  maxDiskMb: number;
}

interface VCodeRecord {
  id: string;
  vname: string;
  vcodeHash: string;
  vcodeSalt: string;
  vcodeEnc: string;
  note: string;
  enabled: boolean;
  autoStopOnExpiry: boolean;
  createdAt: string;
  expiresAt: string | null;
  maxBots: number;
  maxRamMb: number;
  maxCpuPercent: number;
  maxDiskMb: number;
  lastLoginAt: string | null;
  banned?: boolean;
  banReason?: string;
  bannedAt?: string | null;
  banExpiresAt?: string | null;
}

interface ActiveSessionRecord {
  id: string;
  sessionCode: string;
  userId: string;
  role: 'admin' | 'vuser';
  vname: string;
  email?: string;
  device: string;
  ip: string;
  loginAt: string;
  lastActiveAt: string;
  expiresAt: string;
  remembered: boolean;
}

interface IpBanRecord {
  id: string;
  ip: string;
  reason: string;
  createdAt: string;
  expiresAt: string | null;
}

interface SystemSettings {
  maintenanceMode: boolean;
  maintenanceMessage: string;
  announcement: string;
  announcementLevel: 'info' | 'warn' | 'critical';
  ipBanEnabled: boolean;
  autoCleanupEnabled: boolean;
  cleanupIntervalHours: number;
  backupRetentionDays: number;
  lastCleanupAt: string | null;
  lastCleanupSummary: string | null;
}

interface SessionUser {
  id: string;
  role: 'admin' | 'vuser';
  displayName: string;
  email?: string;
  vname?: string;
  sessionId?: string;
  expiresAt?: string | null;
  limits?: UserLimits | null;
}

interface AuthedRequest extends Request {
  authUser?: SessionUser;
}

interface BotResourceAlert {
  kind: 'ram' | 'cpu' | 'disk' | 'oom';
  severity: 'warn' | 'critical';
  message: string;
}

interface BotRecord {
  id: string;
  ownerId: string;
  ownerName: string;
  name: string;
  description: string;
  runtime: 'python' | 'node';
  runtimeVersion: string;
  entrypoint: string;
  startCommand: string;
  autoInstall: boolean;
  startOnBoot: boolean;
  status: 'stopped' | 'running' | 'crashed' | 'crash_loop';
  createdAt: string;
  startedAt: number | null;
  autoRestart: boolean;
  maxRestarts: number;
  cpuLimit: number;
  ramLimit: number;
  diskLimitMb: number;
  restartCount: number;
  lastExitCode: number | null;
  lastExitReason: string | null;
  crashLoop: boolean;
  cronStart: string;
  cronStop: string;
  cpuPercent: number;
  ramMb: number;
  netInBytes: number;
  netOutBytes: number;
  env: Record<string, string>;
  logs: string[];
  schedules: ScheduleItem[];
  ports: PortAllocation[];
  backups: BackupItem[];
  auditLog: AuditEntry[];
  statsHistory: StatPoint[];
  sftpPassword: string;
  crashTimestamps: number[];
  nextRestartAt: number | null;
  tickCount: number;
  pid: number | null;
  stoppingIntentional: boolean;
  highCpuStreak?: number;
  lastInstallSummary?: InstallSummary | null;
}

// Track live OS child processes separately from serializable BotRecord
const liveProcs = new Map<string, ChildProcessWithoutNullStreams>();
const installInFlight = new Map<string, boolean>();

function nowStamp(): string {
  return new Date().toISOString().replace('T', ' ').slice(0, 19);
}

function hashPassword(password: string, salt = crypto.randomBytes(16).toString('hex')): { hash: string; salt: string } {
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return { hash: derived, salt };
}

function verifyPassword(password: string, salt: string, expectedHash: string): boolean {
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHash, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function encryptVCode(raw: string): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', VCODE_ENC_KEY, iv);
  const enc = Buffer.concat([cipher.update(raw, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('base64url')}.${tag.toString('base64url')}.${enc.toString('base64url')}`;
}

function decryptVCode(blob: string): string {
  const parts = blob.split('.');
  if (parts.length !== 3) return '';
  const [ivB64, tagB64, dataB64] = parts;
  const decipher = crypto.createDecipheriv('aes-256-gcm', VCODE_ENC_KEY, Buffer.from(ivB64, 'base64url'));
  decipher.setAuthTag(Buffer.from(tagB64, 'base64url'));
  const dec = Buffer.concat([decipher.update(Buffer.from(dataB64, 'base64url')), decipher.final()]);
  return dec.toString('utf8');
}

function generateSecureVCode(): string {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const seg = () => Array.from(crypto.randomBytes(4), (b) => chars[b % chars.length]).join('');
  return `SPY-${seg()}-${seg()}-${seg()}`;
}

function generateSessionCode(): string {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const seg = () => Array.from(crypto.randomBytes(4), (b) => chars[b % chars.length]).join('');
  return `SES-${seg()}-${seg()}`;
}

function parseUserAgent(uaRaw: string | undefined): string {
  const ua = String(uaRaw || 'Unknown device');
  let browser = 'Browser';
  if (/Edg\//i.test(ua)) browser = 'Edge';
  else if (/Chrome\//i.test(ua) && !/Chromium/i.test(ua)) browser = 'Chrome';
  else if (/Firefox\//i.test(ua)) browser = 'Firefox';
  else if (/Safari\//i.test(ua) && !/Chrome/i.test(ua)) browser = 'Safari';
  else if (/curl\//i.test(ua)) browser = 'curl';

  let os = 'Unknown OS';
  if (/Windows/i.test(ua)) os = 'Windows';
  else if (/Android/i.test(ua)) os = 'Android';
  else if (/iPhone|iPad|iOS/i.test(ua)) os = 'iOS';
  else if (/Mac OS X|Macintosh/i.test(ua)) os = 'macOS';
  else if (/Linux/i.test(ua)) os = 'Linux';
  return `${browser} · ${os}`;
}

function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) {
      try {
        out[k] = decodeURIComponent(v);
      } catch {
        out[k] = v;
      }
    }
  }
  return out;
}

function normalizeIpAddress(raw: string | undefined): string {
  const cleaned = String(raw || '').trim();
  if (!cleaned) return 'unknown';
  return cleaned.startsWith('::ffff:') ? cleaned.slice(7) : cleaned;
}

function isTrustProxyEnabled(): boolean {
  return process.env.TRUST_PROXY === 'true' || process.env.RENDER === 'true';
}

function getClientIp(req: Request | http.IncomingMessage): string {
  // Only trust X-Forwarded-For when explicitly deployed behind a reverse proxy (TRUST_PROXY=true or RENDER=true).
  // When disabled, ignore forwarded headers completely and use the real TCP peer socket address.
  if (isTrustProxyEnabled()) {
    const expressIp = (req as Request).ip;
    if (expressIp) {
      return normalizeIpAddress(expressIp);
    }
    const fwd = req.headers['x-forwarded-for'];
    if (typeof fwd === 'string' && fwd.trim()) {
      const hops = fwd.split(',').map((s) => s.trim()).filter(Boolean);
      if (hops.length > 0) {
        return normalizeIpAddress(hops[hops.length - 1]);
      }
    }
  }
  return normalizeIpAddress(req.socket?.remoteAddress);
}

function setSessionCookie(res: Response, token: string, maxAgeMs: number, req?: Request): void {
  const maxAgeSec = Math.max(60, Math.floor(maxAgeMs / 1000));
  const fwdProto = isTrustProxyEnabled()
    ? String(req?.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase()
    : '';
  const isHttps =
    process.env.FORCE_SECURE_COOKIE === 'true' ||
    Boolean(req?.secure) ||
    fwdProto === 'https';
  const parts = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Strict',
    `Max-Age=${maxAgeSec}`,
  ];
  if (isHttps) parts.push('Secure');
  res.setHeader('Set-Cookie', parts.join('; '));
}

function clearSessionCookie(res: Response, req?: Request): void {
  const fwdProto = isTrustProxyEnabled()
    ? String(req?.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase()
    : '';
  const isHttps =
    process.env.FORCE_SECURE_COOKIE === 'true' ||
    Boolean(req?.secure) ||
    fwdProto === 'https';
  const parts = [`${SESSION_COOKIE_NAME}=`, 'Path=/', 'HttpOnly', 'SameSite=Strict', 'Max-Age=0'];
  if (isHttps) parts.push('Secure');
  res.setHeader('Set-Cookie', parts.join('; '));
}

function readJsonFile<T>(filePath: string, fallback: T): T {
  try {
    if (fs.existsSync(filePath)) {
      return JSON.parse(fs.readFileSync(filePath, 'utf8')) as T;
    }
  } catch {
    // ignore malformed file
  }
  return fallback;
}

function writeJsonFile(filePath: string, data: unknown): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2), { mode: 0o600 });
}

// Persistent stores
const vcodes = new Map<string, VCodeRecord>();
for (const r of readJsonFile<VCodeRecord[]>(VCODES_STORE_FILE, [])) {
  if (r?.id && r?.vname) vcodes.set(r.id, r);
}
function saveVCodes(): void {
  writeJsonFile(VCODES_STORE_FILE, Array.from(vcodes.values()));
}

const activeSessions = new Map<string, ActiveSessionRecord>();
for (const s of readJsonFile<ActiveSessionRecord[]>(SESSIONS_STORE_FILE, [])) {
  if (s?.id && s?.expiresAt && new Date(s.expiresAt).getTime() > Date.now()) {
    activeSessions.set(s.id, s);
  }
}
function saveSessions(): void {
  writeJsonFile(SESSIONS_STORE_FILE, Array.from(activeSessions.values()));
}

const ipBans = new Map<string, IpBanRecord>();
for (const b of readJsonFile<IpBanRecord[]>(IP_BANS_STORE_FILE, [])) {
  if (b?.id && b?.ip) ipBans.set(b.id, b);
}
function saveIpBans(): void {
  writeJsonFile(IP_BANS_STORE_FILE, Array.from(ipBans.values()));
}

const systemSettings: SystemSettings = {
  maintenanceMode: false,
  maintenanceMessage: 'SpyHosting is undergoing scheduled maintenance. Please check back shortly.',
  announcement: '',
  announcementLevel: 'info',
  ipBanEnabled: true,
  autoCleanupEnabled: true,
  cleanupIntervalHours: 6,
  backupRetentionDays: 14,
  lastCleanupAt: null,
  lastCleanupSummary: null,
  ...readJsonFile<Partial<SystemSettings>>(SETTINGS_STORE_FILE, {}),
};
function saveSettings(): void {
  writeJsonFile(SETTINGS_STORE_FILE, systemSettings);
}

const securityAudit: SecurityAuditEntry[] = readJsonFile<SecurityAuditEntry[]>(SECURITY_AUDIT_FILE, []);
let nextSecurityAuditId = securityAudit.reduce((m, e) => Math.max(m, e.id || 0), 0) + 1;
function addSecurityLog(
  type: SecurityAuditEntry['type'],
  actor: string,
  ip: string,
  detail: string,
  target?: string
): void {
  securityAudit.unshift({
    id: nextSecurityAuditId++,
    type,
    actor,
    target,
    ip,
    detail,
    createdAt: nowStamp(),
  });
  if (securityAudit.length > 500) securityAudit.length = 500;
  writeJsonFile(SECURITY_AUDIT_FILE, securityAudit);
}

function getActiveIpBan(ip: string): IpBanRecord | null {
  if (!systemSettings.ipBanEnabled) return null;
  const now = Date.now();
  for (const ban of Array.from(ipBans.values())) {
    if (ban.expiresAt && new Date(ban.expiresAt).getTime() <= now) {
      ipBans.delete(ban.id);
      saveIpBans();
      continue;
    }
    if (ban.ip === ip) return ban;
  }
  return null;
}

function isVCodeExpired(rec: VCodeRecord): boolean {
  if (!rec.expiresAt) return false;
  return Date.now() >= new Date(rec.expiresAt).getTime();
}

function isVCodeBanned(rec: VCodeRecord): boolean {
  if (!rec.banned) return false;
  if (rec.banExpiresAt && Date.now() >= new Date(rec.banExpiresAt).getTime()) {
    rec.banned = false;
    rec.banReason = '';
    rec.bannedAt = null;
    rec.banExpiresAt = null;
    saveVCodes();
    return false;
  }
  return true;
}

function formatBanMessage(rec: VCodeRecord): string {
  const reason = rec.banReason?.trim() ? ` Reason: ${rec.banReason.trim()}` : '';
  const until = rec.banExpiresAt
    ? ` (until ${new Date(rec.banExpiresAt).toLocaleString()})`
    : ' (permanent)';
  return `Your account has been banned${until}.${reason}`;
}

function getVCodeStatus(rec: VCodeRecord): 'active' | 'expired' | 'disabled' | 'banned' {
  if (isVCodeBanned(rec)) return 'banned';
  if (!rec.enabled) return 'disabled';
  if (isVCodeExpired(rec)) return 'expired';
  return 'active';
}

function createSessionRecord(params: {
  userId: string;
  role: 'admin' | 'vuser';
  vname: string;
  email?: string;
  device: string;
  ip: string;
  remembered: boolean;
}): { session: ActiveSessionRecord; token: string; maxAgeMs: number } {
  const maxAgeMs = params.remembered ? 30 * 24 * 60 * 60 * 1000 : 12 * 60 * 60 * 1000;
  const id = crypto.randomUUID();
  const nowIso = new Date().toISOString();
  const expiresIso = new Date(Date.now() + maxAgeMs).toISOString();
  const session: ActiveSessionRecord = {
    id,
    sessionCode: generateSessionCode(),
    userId: params.userId,
    role: params.role,
    vname: params.vname,
    email: params.email,
    device: params.device,
    ip: params.ip,
    loginAt: nowIso,
    lastActiveAt: nowIso,
    expiresAt: expiresIso,
    remembered: params.remembered,
  };
  activeSessions.set(id, session);
  saveSessions();

  const payload = Buffer.from(
    JSON.stringify({
      sid: id,
      sub: params.userId,
      role: params.role,
      email: params.email,
      vname: params.vname,
      exp: Date.now() + maxAgeMs,
    })
  ).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  return { session, token: `${payload}.${sig}`, maxAgeMs };
}

function terminateUserSessions(userId: string, reason = 'Session terminated'): number {
  let count = 0;
  for (const [sid, rec] of Array.from(activeSessions.entries())) {
    if (rec.userId === userId) {
      activeSessions.delete(sid);
      count += 1;
    }
  }
  if (count > 0) saveSessions();
  for (const set of wsClients.values()) {
    for (const entry of Array.from(set)) {
      if (entry.userId === userId) {
        try {
          entry.ws.close(4003, reason);
        } catch {
          // ignore
        }
        set.delete(entry);
      }
    }
  }
  return count;
}

function terminateSingleSession(sessionId: string, reason = 'Terminated by administrator'): boolean {
  const existed = activeSessions.delete(sessionId);
  if (existed) saveSessions();
  for (const set of wsClients.values()) {
    for (const entry of Array.from(set)) {
      if (entry.sessionId === sessionId) {
        try {
          entry.ws.close(4002, reason);
        } catch {
          // ignore
        }
        set.delete(entry);
      }
    }
  }
  return existed;
}

function extractToken(req: Request | http.IncomingMessage): string {
  const auth = req.headers.authorization || '';
  if (auth.toLowerCase().startsWith('bearer ')) {
    const t = auth.slice(7).trim();
    if (t) return t;
  }
  const cookies = parseCookies(req.headers.cookie);
  return cookies[SESSION_COOKIE_NAME] || '';
}

function verifySession(
  token: string,
  reqIp?: string
): { ok: true; user: SessionUser; session: ActiveSessionRecord } | { ok: false; reason: string; status: number } {
  if (!token) return { ok: false, reason: 'Authentication required.', status: 401 };
  const parts = token.split('.');
  if (parts.length !== 2) return { ok: false, reason: 'Invalid session token.', status: 401 };
  const [payload, sig] = parts;
  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return { ok: false, reason: 'Invalid session token.', status: 401 };
  }
  try {
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as {
      sid?: string;
      sub?: string;
      role?: 'admin' | 'vuser';
      email?: string;
      vname?: string;
      exp?: number;
    };
    if (!parsed.exp || Date.now() > parsed.exp) {
      return { ok: false, reason: 'Your session has expired. Please sign in again.', status: 401 };
    }
    const sess = parsed.sid ? activeSessions.get(parsed.sid) : undefined;
    if (!sess) {
      return { ok: false, reason: 'Your session was terminated. Please sign in again.', status: 401 };
    }
    if (new Date(sess.expiresAt).getTime() <= Date.now()) {
      activeSessions.delete(sess.id);
      saveSessions();
      return { ok: false, reason: 'Your session has expired. Please sign in again.', status: 401 };
    }
    if (parsed.role === 'vuser') {
      if (reqIp) {
        const ipBan = getActiveIpBan(reqIp);
        if (ipBan) {
          return {
            ok: false,
            reason: `Your IP address is blocked.${ipBan.reason ? ` Reason: ${ipBan.reason}` : ''}`,
            status: 403,
          };
        }
      }
      const rec = parsed.sub ? vcodes.get(parsed.sub) : undefined;
      if (!rec) {
        activeSessions.delete(sess.id);
        saveSessions();
        return { ok: false, reason: 'This V-Code account has been removed.', status: 401 };
      }
      if (isVCodeBanned(rec)) {
        return { ok: false, reason: formatBanMessage(rec), status: 403 };
      }
      if (!rec.enabled) {
        return { ok: false, reason: 'This V-Code has been disabled by the administrator.', status: 401 };
      }
      if (isVCodeExpired(rec)) {
        return { ok: false, reason: 'This V-Code has expired. Contact the administrator to extend validity.', status: 401 };
      }
      // Throttled lastActive update (at most once per 15s)
      if (Date.now() - new Date(sess.lastActiveAt).getTime() > 15000) {
        sess.lastActiveAt = new Date().toISOString();
        saveSessions();
      }
      return {
        ok: true,
        session: sess,
        user: {
          id: rec.id,
          role: 'vuser',
          displayName: rec.vname,
          vname: rec.vname,
          sessionId: sess.id,
          expiresAt: rec.expiresAt,
          limits: {
            maxBots: rec.maxBots,
            maxRamMb: rec.maxRamMb,
            maxCpuPercent: rec.maxCpuPercent,
            maxDiskMb: rec.maxDiskMb,
          },
        },
      };
    }

    if (Date.now() - new Date(sess.lastActiveAt).getTime() > 15000) {
      sess.lastActiveAt = new Date().toISOString();
      saveSessions();
    }
    const email = parsed.email || sess.email || 'admin';
    return {
      ok: true,
      session: sess,
      user: {
        id: 'admin',
        role: 'admin',
        displayName: email,
        email,
        sessionId: sess.id,
        expiresAt: null,
        limits: null,
      },
    };
  } catch {
    return { ok: false, reason: 'Invalid session token.', status: 401 };
  }
}

let claimedAdmin: AdminRecord | null = readJsonFile<AdminRecord | null>(AUTH_STORE_FILE, null);

interface Admin2FaStore {
  enabled: boolean;
  method: 'totp' | 'pin';
  totpSecretEnc: string;
  pinHash: string;
  pinSalt: string;
}

const admin2FaStore: Admin2FaStore = {
  enabled: false,
  method: 'pin',
  totpSecretEnc: '',
  pinHash: '',
  pinSalt: '',
  ...readJsonFile<Partial<Admin2FaStore>>(SETTINGS_2FA_FILE, {}),
};

if (!fs.existsSync(SETTINGS_2FA_FILE) && (ENV_ADMIN_PIN || ENV_ADMIN_TOTP_SECRET)) {
  admin2FaStore.enabled = true;
  if (ENV_ADMIN_PIN) {
    const hashed = hashPassword(ENV_ADMIN_PIN);
    admin2FaStore.pinHash = hashed.hash;
    admin2FaStore.pinSalt = hashed.salt;
    admin2FaStore.method = 'pin';
  }
  if (ENV_ADMIN_TOTP_SECRET) {
    admin2FaStore.totpSecretEnc = encryptVCode(ENV_ADMIN_TOTP_SECRET);
    if (!ENV_ADMIN_PIN) admin2FaStore.method = 'totp';
  }
}

function saveAdmin2Fa(): void {
  writeJsonFile(SETTINGS_2FA_FILE, admin2FaStore);
}

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function generateBase32Secret(byteLen = 20): string {
  const bytes = crypto.randomBytes(byteLen);
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return output;
}

function decodeBase32(input: string): Buffer {
  const cleaned = input.toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

function generateTotpForCounter(secretBase32: string, counter: number): string {
  const key = decodeBase32(secretBase32);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter), 0);
  const hmac = crypto.createHmac('sha1', key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(code % 1_000_000).padStart(6, '0');
}

function verifyTotpCode(secretBase32: string, codeRaw: string): boolean {
  const clean = String(codeRaw || '').replace(/\s+/g, '');
  if (!/^\d{6}$/.test(clean) || !secretBase32) return false;
  const step = Math.floor(Date.now() / 30000);
  for (const offset of [-1, 0, 1]) {
    const expected = generateTotpForCounter(secretBase32, step + offset);
    if (crypto.timingSafeEqual(Buffer.from(clean), Buffer.from(expected))) {
      return true;
    }
  }
  return false;
}

function constantTimeHmacEqual(a: string, b: string): boolean {
  const d1 = crypto.createHmac('sha256', SESSION_SECRET).update(a).digest();
  const d2 = crypto.createHmac('sha256', SESSION_SECRET).update(b).digest();
  return crypto.timingSafeEqual(d1, d2);
}

function isAdminConfigured(): boolean {
  return Boolean(process.env.ADMIN_PASSWORD?.trim()) || claimedAdmin !== null;
}

function verifyAdminCredentials(email: string, password: string): boolean {
  const normEmail = email.trim().toLowerCase();
  const envPass = process.env.ADMIN_PASSWORD?.trim();
  const envEmail = (process.env.ADMIN_EMAIL || 'admin@example.com').trim().toLowerCase();
  if (envPass) {
    const emailOk = constantTimeHmacEqual(normEmail, envEmail);
    const passOk = constantTimeHmacEqual(password, envPass);
    return emailOk && passOk;
  }
  if (!claimedAdmin) return false;
  const emailOk = constantTimeHmacEqual(normEmail, claimedAdmin.email);
  const passOk = verifyPassword(password, claimedAdmin.salt, claimedAdmin.passwordHash);
  return emailOk && passOk;
}

// Strict Pre-Auth Rate Limiter: max 5 failed attempts per 15 min + progressive delays (2s -> 5s -> 15s) + lockout
interface AuthThrottleState {
  failures: number[];
  cooldownUntil: number;
  lockedUntil: number;
}
const authThrottleByIp = new Map<string, AuthThrottleState>();
const AUTH_WINDOW_MS = 15 * 60 * 1000;
const AUTH_MAX_FAILS = 5;
const AUTH_LOCKOUT_MS = 15 * 60 * 1000;

function formatWaitDuration(ms: number): string {
  const sec = Math.max(1, Math.ceil(ms / 1000));
  if (sec >= 60) {
    const mins = Math.ceil(sec / 60);
    return `${mins} minute${mins === 1 ? '' : 's'}`;
  }
  return `${sec} second${sec === 1 ? '' : 's'}`;
}

function checkPreAuthThrottle(ip: string): { ok: true } | { ok: false; retryAfterSec: number; message: string; locked: boolean } {
  const now = Date.now();
  const state = authThrottleByIp.get(ip);
  if (!state) return { ok: true };
  state.failures = state.failures.filter((ts) => now - ts < AUTH_WINDOW_MS);
  if (state.lockedUntil > now) {
    const remMs = state.lockedUntil - now;
    return {
      ok: false,
      retryAfterSec: Math.max(1, Math.ceil(remMs / 1000)),
      locked: true,
      message: `Too many attempts. Try again in ${formatWaitDuration(remMs)}.`,
    };
  }
  if (state.cooldownUntil > now) {
    const remMs = state.cooldownUntil - now;
    return {
      ok: false,
      retryAfterSec: Math.max(1, Math.ceil(remMs / 1000)),
      locked: false,
      message: `Please wait ${formatWaitDuration(remMs)} before your next attempt.`,
    };
  }
  if (state.failures.length === 0) authThrottleByIp.delete(ip);
  return { ok: true };
}

function recordPreAuthFailure(ip: string, actorLabel = 'unknown', device = 'Unknown device'): { lockedOut: boolean; retryAfterSec: number } {
  const now = Date.now();
  const state = authThrottleByIp.get(ip) || { failures: [], cooldownUntil: 0, lockedUntil: 0 };
  state.failures = state.failures.filter((ts) => now - ts < AUTH_WINDOW_MS);
  state.failures.push(now);
  const count = state.failures.length;

  if (count >= AUTH_MAX_FAILS) {
    state.lockedUntil = now + AUTH_LOCKOUT_MS;
    state.cooldownUntil = state.lockedUntil;
    authThrottleByIp.set(ip, state);
    addSecurityLog(
      'login.blocked',
      actorLabel,
      ip,
      `Locked out for 15 minutes after ${count} failed attempts (${device}).`
    );
    return { lockedOut: true, retryAfterSec: Math.ceil(AUTH_LOCKOUT_MS / 1000) };
  }

  // Progressive delays: 1st fail -> 2s, 2nd -> 5s, 3rd/4th -> 15s
  const delaySec = count === 1 ? 2 : count === 2 ? 5 : 15;
  state.cooldownUntil = now + delaySec * 1000;
  authThrottleByIp.set(ip, state);
  return { lockedOut: false, retryAfterSec: delaySec };
}

function resetPreAuthThrottle(ip: string): void {
  authThrottleByIp.delete(ip);
}

// Single-use HMAC-signed math challenge store (anti-replay)
const spentChallenges = new Map<string, number>();
const pending2FaJtis = new Map<string, number>();

function cleanupEphemeralNonces(): void {
  const now = Date.now();
  for (const [k, exp] of spentChallenges) if (exp <= now) spentChallenges.delete(k);
  for (const [k, exp] of pending2FaJtis) if (exp <= now) pending2FaJtis.delete(k);
}

function createMathChallenge(ip: string): { challengeId: string; prompt: string; challengeToken: string } {
  cleanupEphemeralNonces();
  const a = crypto.randomInt(3, 19);
  const b = crypto.randomInt(2, 17);
  const useSub = a > b + 2 && crypto.randomInt(0, 2) === 1;
  const prompt = useSub ? `${a} - ${b} = ?` : `${a} + ${b} = ?`;
  const answer = useSub ? a - b : a + b;
  const challengeId = crypto.randomBytes(12).toString('base64url');
  const payload = Buffer.from(
    JSON.stringify({ id: challengeId, ans: answer, ip, exp: Date.now() + 5 * 60 * 1000 })
  ).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(`chg:${payload}`).digest('base64url');
  return { challengeId, prompt, challengeToken: `${payload}.${sig}` };
}

function verifyAndConsumeMathChallenge(token: string, rawAnswer: unknown, ip: string): boolean {
  cleanupEphemeralNonces();
  if (!token || typeof token !== 'string') return false;
  const parts = token.split('.');
  if (parts.length !== 2) return false;
  const [payload, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(`chg:${payload}`).digest('base64url');
  const sBuf = Buffer.from(sig);
  const eBuf = Buffer.from(expectedSig);
  if (sBuf.length !== eBuf.length || !crypto.timingSafeEqual(sBuf, eBuf)) return false;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as {
      id?: string;
      ans?: number;
      ip?: string;
      exp?: number;
    };
    if (!data.id || !data.exp || Date.now() > data.exp) return false;
    if (data.ip !== ip) return false;
    if (spentChallenges.has(data.id)) return false;
    spentChallenges.set(data.id, data.exp);
    const num = Number(String(rawAnswer ?? '').trim());
    return Number.isInteger(num) && num === data.ans;
  } catch {
    return false;
  }
}

async function verifyTurnstileToken(token: string, ip: string): Promise<boolean> {
  if (!TURNSTILE_SECRET_KEY) return true;
  if (!token || typeof token !== 'string' || token.length > 4096) return false;
  try {
    const form = new URLSearchParams({
      secret: TURNSTILE_SECRET_KEY,
      response: token,
      remoteip: ip,
    });
    const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: form.toString(),
    });
    if (!res.ok) return false;
    const body = (await res.json()) as { success?: boolean };
    return body.success === true;
  } catch {
    return false;
  }
}

function createPending2FaToken(email: string, remember: boolean, ip: string): string {
  cleanupEphemeralNonces();
  const jti = crypto.randomBytes(16).toString('base64url');
  const exp = Date.now() + 3 * 60 * 1000;
  const payload = Buffer.from(JSON.stringify({ jti, email, remember, ip, exp })).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(`2fa:${payload}`).digest('base64url');
  return `${payload}.${sig}`;
}

function verifyPending2FaToken(
  token: string,
  ip: string
): { jti: string; exp: number; email: string; remember: boolean } | null {
  cleanupEphemeralNonces();
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(`2fa:${payload}`).digest('base64url');
  const sBuf = Buffer.from(sig);
  const eBuf = Buffer.from(expected);
  if (sBuf.length !== eBuf.length || !crypto.timingSafeEqual(sBuf, eBuf)) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as {
      jti?: string;
      email?: string;
      remember?: boolean;
      ip?: string;
      exp?: number;
    };
    if (!data.jti || !data.email || !data.exp || Date.now() > data.exp) return null;
    if (data.ip !== ip) return null;
    if (pending2FaJtis.has(data.jti)) return null;
    return { jti: data.jti, exp: data.exp, email: data.email, remember: Boolean(data.remember) };
  } catch {
    return null;
  }
}

function consumePending2FaToken(jti: string, exp: number): void {
  pending2FaJtis.set(jti, exp);
}

function isOriginAllowed(originHeader: string | undefined, hostHeader: string | undefined): boolean {
  if (!originHeader) return true;
  const cleanOrigin = originHeader.trim().replace(/\/+$/, '').toLowerCase();
  if (!cleanOrigin || cleanOrigin === 'null') return false;
  if (ALLOWED_ORIGINS.has(cleanOrigin)) return true;
  try {
    const parsed = new URL(cleanOrigin);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    const reqHost = (hostHeader || '').split(',')[0].trim().toLowerCase();
    if (reqHost && parsed.host.toLowerCase() === reqHost) return true;
  } catch {
    return false;
  }
  return false;
}

async function constantResponseFloor(startedAt: number, minMs = 180): Promise<void> {
  const elapsed = Date.now() - startedAt;
  if (elapsed < minMs) {
    await new Promise((r) => setTimeout(r, minMs - elapsed));
  }
}

function getSafePath(baseDir: string, relPath: string): string {
  if (!relPath || relPath.includes('\0')) throw new Error('Invalid path.');
  const normalized = relPath.replace(/\\/g, '/').replace(/^\/+/, '');
  const segments = normalized.split('/').filter((s) => s !== '' && s !== '.');
  if (segments.length === 0 || segments.some((seg) => seg === '..' || seg === '.venv' || seg === '.py_packages')) {
    throw new Error('Path traversal or .venv modification is not allowed.');
  }

  fs.mkdirSync(baseDir, { recursive: true });
  const realBase = fs.realpathSync(baseDir);
  const resolved = path.resolve(realBase, ...segments);
  if (!resolved.startsWith(realBase + path.sep)) {
    throw new Error('Path escapes workspace directory.');
  }

  // Reject any existing symlink along the path and verify nearest existing ancestor via realpath
  let cursor = realBase;
  for (const seg of segments) {
    cursor = path.join(cursor, seg);
    if (fs.existsSync(cursor)) {
      const lstat = fs.lstatSync(cursor);
      if (lstat.isSymbolicLink()) {
        throw new Error('Symbolic links are not allowed in workspace paths.');
      }
      const realCursor = fs.realpathSync(cursor);
      if (realCursor !== realBase && !realCursor.startsWith(realBase + path.sep)) {
        throw new Error('Path resolves outside workspace directory.');
      }
    }
  }
  return resolved;
}

function getDirSize(dir: string): number {
  if (!fs.existsSync(dir)) return 0;
  let total = 0;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) total += getDirSize(full);
    else total += fs.statSync(full).size;
  }
  return total;
}

function listFilesRecursive(
  dir: string,
  base = dir
): Array<{ path: string; size: number; type: 'file' | 'folder'; modifiedAt: string; permissions: string }> {
  if (!fs.existsSync(dir)) return [];
  const results: Array<{ path: string; size: number; type: 'file' | 'folder'; modifiedAt: string; permissions: string }> = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isSymbolicLink()) continue;
    const stat = fs.statSync(full);
    const rel = path.relative(base, full).replace(/\\/g, '/');
    const mode = stat.mode & 0o777;
    const perms = `${mode.toString(8).padStart(3, '0')}`;
    if (entry.isDirectory()) {
      if (['.venv', '.logs', '__pycache__', 'node_modules'].includes(entry.name)) continue;
      results.push({ path: rel, size: 0, type: 'folder', modifiedAt: stat.mtime.toISOString(), permissions: `drwxr-xr-x (${perms})` });
      results.push(...listFilesRecursive(full, base));
    } else {
      results.push({ path: rel, size: stat.size, type: 'file', modifiedAt: stat.mtime.toISOString(), permissions: `-rw-r--r-- (${perms})` });
    }
  }
  return results.sort((a, b) => {
    if (a.type !== b.type) return a.type === 'folder' ? -1 : 1;
    return a.path.localeCompare(b.path);
  });
}

function redactSecrets(line: string, env: Record<string, string>): string {
  let out = line;
  for (const val of Object.values(env)) {
    if (val && val.length >= 4) {
      out = out.split(val).join('[REDACTED]');
    }
  }
  return out;
}

function maskValue(value: string): string {
  if (!value) return '';
  return '••••••••';
}

function scrubError(err: unknown, fallback = 'Request failed.'): string {
  const msg = err instanceof Error ? err.message : String(err || '');
  if (!msg) return fallback;
  if (/(\/app\/|\/tmp\/|\/home\/|\/var\/|C:\\|node_modules|stack|ENOENT|EACCES|EPERM)/i.test(msg)) {
    return fallback;
  }
  return msg.slice(0, 220);
}

function describeExitCode(code: number | null, signal: NodeJS.Signals | null): string {
  if (signal === 'SIGKILL' || code === 137 || code === -9) {
    return 'Exit Code 137 - Killed / Out of Memory (SIGKILL)';
  }
  if (signal === 'SIGTERM' || code === 143) {
    return 'Exit Code 143 - Terminated (SIGTERM)';
  }
  if (code === 0) return 'Exit Code 0 - Stopped cleanly';
  if (code === 127) return 'Exit Code 127 - Command or runtime not found';
  if (code === 2) return 'Exit Code 2 - Usage or missing file error';
  if (code === 1) return 'Exit Code 1 - Runtime exception or error';
  if (code !== null) return `Exit Code ${code}${signal ? ` (${signal})` : ''}`;
  return signal ? `Terminated by signal ${signal}` : 'Process exited';
}

function splitCommandArgs(cmd: string): string[] {
  const args: string[] = [];
  let current = '';
  let quote: '"' | "'" | null = null;
  let escape = false;
  for (const ch of cmd.trim()) {
    if (escape) {
      current += ch;
      escape = false;
      continue;
    }
    if (ch === '\\' && quote !== "'") {
      escape = true;
      continue;
    }
    if (quote) {
      if (ch === quote) quote = null;
      else current += ch;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (current) {
        args.push(current);
        current = '';
      }
      continue;
    }
    current += ch;
  }
  if (current) args.push(current);
  return args;
}

function getSharedPythonPoolRoot(runtimeVersion: string): string {
  const safeVer = runtimeVersion.replace(/[^0-9.]/g, '') || '3.12';
  return path.join(SHARED_PACKAGES_ROOT, `python_${safeVer}`);
}

function getSharedPythonSitePackages(runtimeVersion: string): string {
  return path.join(getSharedPythonPoolRoot(runtimeVersion), 'site-packages');
}

function findVenvSitePackages(botDir: string): string | null {
  const libDir = path.join(botDir, '.venv', 'lib');
  if (!fs.existsSync(libDir)) return null;
  for (const entry of fs.readdirSync(libDir, { withFileTypes: true })) {
    if (entry.isDirectory() && entry.name.startsWith('python')) {
      const sp = path.join(libDir, entry.name, 'site-packages');
      if (fs.existsSync(sp)) return sp;
    }
  }
  return null;
}

function buildIsolatedEnv(bot: BotRecord): NodeJS.ProcessEnv {
  const botDir = path.join(BOTS_ROOT, bot.id);
  const pyLocal = path.join(botDir, '.py_packages');
  const venvSp = findVenvSitePackages(botDir);
  const sharedSp = getSharedPythonSitePackages(bot.runtimeVersion);
  const pyPaths = [pyLocal, ...(venvSp ? [venvSp] : []), sharedSp];

  const safeBotEnv: Record<string, string> = {};
  for (const [k, v] of Object.entries(bot.env)) {
    const upperKey = k.toUpperCase();
    if (!ENV_KEY_RE.test(k) || BLOCKED_ENV_KEYS.has(upperKey) || String(v).includes('\0')) continue;
    safeBotEnv[k] = String(v);
  }

  // Filter dangerous loader/interpreter overrides and ensure sandbox variables cannot be overwritten
  return {
    ...safeBotEnv,
    PATH: process.env.PATH || '/usr/local/bin:/usr/bin:/bin',
    HOME: botDir,
    TMPDIR: botDir,
    TEMP: botDir,
    TMP: botDir,
    LANG: 'C.UTF-8',
    PYTHONUNBUFFERED: '1',
    PYTHONDONTWRITEBYTECODE: '1',
    PIP_CACHE_DIR: SHARED_PIP_WHEELHOUSE,
    npm_config_cache: SHARED_NPM_CACHE,
    PYTHONPATH: pyPaths.join(path.delimiter),
    NODE_ENV: 'production',
    PORT: String(bot.ports.find((p) => p.primary)?.internal || 3000),
  };
}

interface WsClientEntry {
  ws: WebSocket;
  userId: string;
  sessionId: string;
  role: 'admin' | 'vuser';
}

const bots = new Map<string, BotRecord>();
const wsClients = new Map<string, Set<WsClientEntry>>();
const activityFeed: ActivityItem[] = [];
const alertCooldowns = new Map<string, number>();
let nextScheduleId = 1;
let nextActivityId = 1;
let nextPortId = 1;
let nextAuditId = 1;

function saveBots(): void {
  const list = Array.from(bots.values()).map((b) => ({
    ...b,
    logs: b.logs.slice(-500),
    statsHistory: b.statsHistory.slice(-24),
  }));
  writeJsonFile(BOTS_STORE_FILE, list);
}

for (const saved of readJsonFile<BotRecord[]>(BOTS_STORE_FILE, [])) {
  if (!saved?.id || !saved?.name) continue;
  saved.status = 'stopped';
  saved.pid = null;
  saved.startedAt = null;
  saved.cpuPercent = 0;
  saved.ramMb = 0;
  saved.nextRestartAt = null;
  saved.stoppingIntentional = false;
  saved.highCpuStreak = 0;
  bots.set(saved.id, saved);
  for (const s of saved.schedules || []) nextScheduleId = Math.max(nextScheduleId, (s.id || 0) + 1);
  for (const p of saved.ports || []) nextPortId = Math.max(nextPortId, (p.id || 0) + 1);
  for (const a of saved.auditLog || []) nextAuditId = Math.max(nextAuditId, (a.id || 0) + 1);
}

function addAudit(bot: BotRecord, action: string, detail: string, actor = 'admin'): void {
  const safeDetail = redactSecrets(detail, bot.env);
  bot.auditLog.unshift({
    id: nextAuditId++,
    actor,
    action,
    detail: safeDetail,
    createdAt: nowStamp(),
  });
  if (bot.auditLog.length > 150) bot.auditLog.pop();
}

function computeFileSha256(filePath: string): string {
  const hash = crypto.createHash('sha256');
  hash.update(fs.readFileSync(filePath));
  return hash.digest('hex');
}

function createBackupSnapshot(bot: BotRecord, label?: string): BackupItem {
  const botDir = path.join(BOTS_ROOT, bot.id);
  const backupDir = path.join(BACKUPS_ROOT, bot.id);
  fs.mkdirSync(backupDir, { recursive: true });
  const id = crypto.randomBytes(6).toString('hex');
  const safeLabel = (label || `backup-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-')}`).replace(
    /[^a-zA-Z0-9._-]/g,
    '-'
  );
  const zip = new AdmZip();
  let fileCount = 0;
  if (fs.existsSync(botDir)) {
    const entries = listFilesRecursive(botDir);
    for (const item of entries) {
      if (item.type === 'file') {
        const abs = getSafePath(botDir, item.path);
        const lstat = fs.lstatSync(abs);
        if (lstat.isSymbolicLink() || !lstat.isFile()) continue;
        const dirName = path.dirname(item.path);
        zip.addLocalFile(abs, dirName === '.' ? '' : dirName);
        fileCount += 1;
      }
    }
  }
  const dest = path.join(backupDir, `${id}.zip`);
  zip.writeZip(dest);
  const stat = fs.statSync(dest);
  const sha256 = computeFileSha256(dest);
  const record: BackupItem = {
    id,
    name: safeLabel.endsWith('.zip') ? safeLabel : `${safeLabel}.zip`,
    sizeBytes: stat.size,
    createdAt: nowStamp(),
    status: 'completed',
    sha256,
    fileCount,
  };
  bot.backups.unshift(record);
  if (bot.backups.length > 20) {
    const removed = bot.backups.pop();
    if (removed) {
      const oldPath = path.join(backupDir, `${removed.id}.zip`);
      if (fs.existsSync(oldPath)) fs.unlinkSync(oldPath);
    }
  }
  return record;
}

function isZipSymlinkEntry(entry: AdmZip.IZipEntry): boolean {
  const mode = (entry.header.attr >>> 16) & 0o170000;
  return mode === 0o120000;
}

function addLocalDirectorySafeToZip(zip: AdmZip, rootDir: string, currentDir: string, zipBase: string): void {
  if (!fs.existsSync(currentDir)) return;
  for (const entry of fs.readdirSync(currentDir, { withFileTypes: true })) {
    const full = path.join(currentDir, entry.name);
    const lstat = fs.lstatSync(full);
    if (lstat.isSymbolicLink()) continue;
    const rel = path.relative(rootDir, full).replace(/\\/g, '/');
    const relFromCurrent = path.relative(currentDir, full).replace(/\\/g, '/');
    void relFromCurrent;
    if (lstat.isDirectory()) {
      if (['.venv', '.py_packages', '.logs', '__pycache__', 'node_modules'].includes(entry.name)) continue;
      addLocalDirectorySafeToZip(zip, rootDir, full, zipBase);
    } else if (lstat.isFile()) {
      const targetDir = zipBase ? path.posix.join(zipBase, path.posix.dirname(rel)) : path.posix.dirname(rel);
      zip.addLocalFile(full, targetDir === '.' ? '' : targetDir);
    }
  }
}

function readZipEntrySafe(entry: AdmZip.IZipEntry, remainingBytes: number): Buffer {
  const declaredSize = Number(entry.header.size || 0);
  const compressedSize = Number(entry.header.compressedSize || 0);
  if (declaredSize > remainingBytes || declaredSize > MAX_ZIP_EXTRACT_BYTES) {
    throw new Error('Uncompressed archive payload exceeds 64 MB safety limit.');
  }
  if (
    compressedSize > 0 &&
    declaredSize > 1024 * 1024 &&
    declaredSize / compressedSize > MAX_ZIP_COMPRESSION_RATIO
  ) {
    throw new Error('Suspicious compression ratio rejected.');
  }
  const method = entry.header.method;
  const rawCompressed = entry.getCompressedData();
  if (method === 0) {
    if (rawCompressed.length > remainingBytes) {
      throw new Error('Uncompressed archive payload exceeds 64 MB safety limit.');
    }
    return rawCompressed;
  }
  if (method === 8) {
    try {
      const inflated = zlib.inflateRawSync(rawCompressed, { maxOutputLength: Math.max(1, remainingBytes) });
      if (
        rawCompressed.length > 0 &&
        inflated.length > 1024 * 1024 &&
        inflated.length / rawCompressed.length > MAX_ZIP_COMPRESSION_RATIO
      ) {
        throw new Error('Suspicious compression ratio rejected.');
      }
      return inflated;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === 'ERR_BUFFER_TOO_LARGE') {
        throw new Error('Uncompressed archive payload exceeds 64 MB safety limit.');
      }
      throw err;
    }
  }
  throw new Error(`Unsupported ZIP compression method (${method}).`);
}

function extractZipSafe(zip: AdmZip, destDir: string, maxDiskBytes: number, subPrefix = ''): string[] {
  const entries = zip.getEntries();
  if (entries.length > MAX_ZIP_EXTRACT_FILES) {
    throw new Error(`Archive exceeds ${MAX_ZIP_EXTRACT_FILES} entry limit.`);
  }
  const baseUsed = getDirSize(destDir);
  let totalUncompressed = 0;
  const staged: Array<{ target: string; data: Buffer; rel: string }> = [];
  for (const entry of entries) {
    if (isZipSymlinkEntry(entry)) {
      throw new Error('Symbolic links inside ZIP archives are not allowed.');
    }
    if (entry.isDirectory) continue;
    const rel = subPrefix ? `${subPrefix}/${entry.entryName}` : entry.entryName;
    const target = getSafePath(destDir, rel);
    const remainingLimit = Math.min(MAX_ZIP_EXTRACT_BYTES - totalUncompressed, Math.max(0, maxDiskBytes - baseUsed - totalUncompressed));
    const data = readZipEntrySafe(entry, remainingLimit);
    totalUncompressed += data.length;
    if (totalUncompressed > MAX_ZIP_EXTRACT_BYTES) {
      throw new Error('Uncompressed archive payload exceeds 64 MB safety limit.');
    }
    if (baseUsed + totalUncompressed > maxDiskBytes) {
      throw new Error('Extracting archive would exceed bot disk quota.');
    }
    staged.push({ target, data, rel: entry.entryName });
  }
  const extracted: string[] = [];
  for (const item of staged) {
    fs.mkdirSync(path.dirname(item.target), { recursive: true });
    fs.writeFileSync(item.target, item.data);
    extracted.push(item.rel);
  }
  return extracted;
}

function verifyBackupIntegrity(bot: BotRecord, item: BackupItem): { ok: boolean; error?: string; entries: number; sha256?: string } {
  const zipPath = path.join(BACKUPS_ROOT, bot.id, `${item.id}.zip`);
  if (!fs.existsSync(zipPath)) {
    return { ok: false, error: 'Backup archive file is missing on disk.', entries: 0 };
  }
  const actualSha = computeFileSha256(zipPath);
  if (item.sha256 && actualSha !== item.sha256) {
    return { ok: false, error: 'SHA-256 integrity mismatch — archive may be corrupted or modified.', entries: 0, sha256: actualSha };
  }
  try {
    const zip = new AdmZip(zipPath);
    const entries = zip.getEntries();
    if (entries.length > MAX_ZIP_EXTRACT_FILES) {
      return { ok: false, error: `Archive exceeds ${MAX_ZIP_EXTRACT_FILES} entry limit.`, entries: 0, sha256: actualSha };
    }
    let totalBytes = 0;
    for (const entry of entries) {
      if (isZipSymlinkEntry(entry)) {
        return { ok: false, error: 'Symbolic links in backup archive are not allowed.', entries: 0, sha256: actualSha };
      }
      if (entry.isDirectory) continue;
      getSafePath(path.join(BOTS_ROOT, bot.id), entry.entryName);
      const data = readZipEntrySafe(entry, MAX_ZIP_EXTRACT_BYTES - totalBytes);
      totalBytes += data.length;
      if (totalBytes > MAX_ZIP_EXTRACT_BYTES) {
        return { ok: false, error: 'Backup archive exceeds maximum uncompressed safety size.', entries: 0, sha256: actualSha };
      }
    }
    return { ok: true, entries: entries.filter((e) => !e.isDirectory).length, sha256: actualSha };
  } catch (err) {
    return { ok: false, error: `Corrupt ZIP archive: ${scrubError(err, 'Invalid archive')}`, entries: 0, sha256: actualSha };
  }
}

function pushSystemAlert(params: {
  botId: string;
  botName: string;
  ownerId?: string;
  category: NonNullable<ActivityItem['category']>;
  level: 'WARN' | 'ERROR' | 'SYSTEM';
  message: string;
  dedupeKey?: string;
  cooldownMs?: number;
}): boolean {
  if (params.dedupeKey) {
    const cooldown = params.cooldownMs ?? 5 * 60 * 1000;
    const lastTs = alertCooldowns.get(params.dedupeKey) ?? 0;
    if (Date.now() - lastTs < cooldown) return false;
    alertCooldowns.set(params.dedupeKey, Date.now());
  }
  activityFeed.unshift({
    id: nextActivityId++,
    botId: params.botId,
    botName: params.botName,
    ownerId: params.ownerId,
    category: params.category,
    level: params.level,
    message: params.message.replace(/\x1b\[[0-9;]*m/g, ''),
    createdAt: nowStamp().slice(11),
  });
  if (activityFeed.length > 80) activityFeed.pop();
  return true;
}

function pushLog(bot: BotRecord, message: string, level: 'INFO' | 'WARN' | 'ERROR' | 'SYSTEM' = 'INFO'): void {
  const stamp = nowStamp();
  const safe = redactSecrets(message, bot.env);
  const line = `[${stamp}] [${level}] ${safe}`;
  bot.logs.push(line);
  if (bot.logs.length > 5000) bot.logs.splice(0, bot.logs.length - 5000);
  const sockets = wsClients.get(bot.id);
  if (sockets) {
    for (const entry of sockets) {
      if (entry.ws.readyState === WebSocket.OPEN) {
        entry.ws.send(line);
      }
    }
  }
}

function pipeStreamLines(bot: BotRecord, stream: NodeJS.ReadableStream, level: 'INFO' | 'ERROR'): void {
  let buf = '';
  stream.on('data', (chunk: Buffer) => {
    bot.netInBytes += chunk.length;
    buf += chunk.toString('utf8');
    const lines = buf.split(/\r?\n/);
    buf = lines.pop() ?? '';
    for (const line of lines) {
      if (line.length > 0) pushLog(bot, line, level);
    }
  });
  stream.on('end', () => {
    if (buf.length > 0) {
      pushLog(bot, buf, level);
      buf = '';
    }
  });
}

function runCommandInWorkspace(
  bot: BotRecord,
  bin: string,
  args: string[],
  timeoutMs = 120000
): Promise<{ exitCode: number; stdout: string; stderr: string; error?: string }> {
  const botDir = path.join(BOTS_ROOT, bot.id);
  fs.mkdirSync(botDir, { recursive: true });
  return new Promise((resolve) => {
    let stdout = '';
    let stderr = '';
    let finished = false;
    const child = spawn(bin, args, {
      cwd: botDir,
      env: buildIsolatedEnv(bot),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const timer = setTimeout(() => {
      if (!finished) {
        child.kill('SIGKILL');
        pushLog(bot, `Command timed out after ${Math.round(timeoutMs / 1000)}s.`, 'ERROR');
      }
    }, timeoutMs);

    child.stdout.on('data', (chunk: Buffer) => {
      const text = chunk.toString('utf8');
      stdout += text;
      for (const line of text.split(/\r?\n/)) {
        if (line.trim()) pushLog(bot, line, 'INFO');
      }
    });
    child.stderr.on('data', (chunk: Buffer) => {
      const text = chunk.toString('utf8');
      stderr += text;
      for (const line of text.split(/\r?\n/)) {
        if (line.trim()) pushLog(bot, line, 'ERROR');
      }
    });
    child.on('error', (err) => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      pushLog(bot, `Failed to execute \`${bin}\`: ${err.message}`, 'ERROR');
      resolve({ exitCode: 127, stdout, stderr: `${stderr}\n${err.message}`.trim(), error: err.message });
    });
    child.on('close', (code) => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      resolve({ exitCode: code ?? 1, stdout, stderr });
    });
  });
}

interface ParsedRequirement {
  raw: string;
  normalizedName: string;
  rawName: string;
  pinnedVersion: string | null;
  specifier: string;
}

interface SharedPoolEntry {
  normalizedName: string;
  name: string;
  version: string;
  relDir: string;
  files: string[];
  addedAt: string;
}

function normalizePkgName(name: string): string {
  return name.trim().toLowerCase().replace(/[-_.]+/g, '-');
}

function parseRequirementLine(line: string): ParsedRequirement | null {
  const cleaned = line.replace(/#.*$/, '').trim();
  if (!cleaned || cleaned.startsWith('-') || /(:\/\/|git\+|file:|github:|gitlab:|bitbucket:|\.\.|\/|\\|\s-[a-zA-Z])/i.test(cleaned)) {
    return null;
  }
  if (!PIP_PKG_RE.test(cleaned.replace(/\s+/g, ''))) {
    return null;
  }
  const noExtras = cleaned.replace(/\[[^\]]+\]/g, '');
  const eqMatch = noExtras.match(/^([a-zA-Z0-9._-]+)\s*==\s*([a-zA-Z0-9._+!-]+)/);
  if (eqMatch) {
    return {
      raw: cleaned,
      rawName: eqMatch[1],
      normalizedName: normalizePkgName(eqMatch[1]),
      pinnedVersion: eqMatch[2],
      specifier: cleaned,
    };
  }
  const genMatch = noExtras.match(/^([a-zA-Z0-9._-]+)(.*)$/);
  if (!genMatch) return null;
  return {
    raw: cleaned,
    rawName: genMatch[1],
    normalizedName: normalizePkgName(genMatch[1]),
    pinnedVersion: null,
    specifier: cleaned,
  };
}

function readPoolManifest(runtimeVersion: string): Record<string, SharedPoolEntry> {
  const manifestPath = path.join(getSharedPythonPoolRoot(runtimeVersion), 'pool-manifest.json');
  return readJsonFile<Record<string, SharedPoolEntry>>(manifestPath, {});
}

function writePoolManifest(runtimeVersion: string, manifest: Record<string, SharedPoolEntry>): void {
  const poolRoot = getSharedPythonPoolRoot(runtimeVersion);
  fs.mkdirSync(poolRoot, { recursive: true });
  writeJsonFile(path.join(poolRoot, 'pool-manifest.json'), manifest);
}

function listSitePackageDistInfos(siteDir: string): Array<{ name: string; normalizedName: string; version: string }> {
  if (!fs.existsSync(siteDir)) return [];
  const found: Array<{ name: string; normalizedName: string; version: string }> = [];
  for (const entry of fs.readdirSync(siteDir, { withFileTypes: true })) {
    if (!entry.isDirectory() || !entry.name.endsWith('.dist-info')) continue;
    const metaPath = path.join(siteDir, entry.name, 'METADATA');
    if (!fs.existsSync(metaPath)) continue;
    const head = fs.readFileSync(metaPath, 'utf8').slice(0, 2048);
    const nameMatch = head.match(/^Name:\s*(.+)$/m);
    const verMatch = head.match(/^Version:\s*(.+)$/m);
    if (nameMatch && verMatch) {
      found.push({
        name: nameMatch[1].trim(),
        normalizedName: normalizePkgName(nameMatch[1]),
        version: verMatch[1].trim(),
      });
    }
  }
  return found;
}

function scanBotInstalledPackages(bot: BotRecord): Array<{ name: string; version: string }> {
  const botDir = path.join(BOTS_ROOT, bot.id);
  const out = new Map<string, { name: string; version: string }>();
  const dirsToScan = [
    path.join(botDir, '.py_packages'),
    ...(findVenvSitePackages(botDir) ? [findVenvSitePackages(botDir)!] : []),
  ];
  for (const dir of dirsToScan) {
    for (const pkg of listSitePackageDistInfos(dir)) {
      out.set(pkg.normalizedName, { name: pkg.name, version: pkg.version });
    }
  }
  // Include pooled packages symlinked into .py_packages/links
  const linkMetaFile = path.join(botDir, '.py_packages', '.linked-packages.json');
  const linked = readJsonFile<Array<{ name: string; version: string }>>(linkMetaFile, []);
  for (const item of linked) {
    if (item?.name) out.set(normalizePkgName(item.name), item);
  }
  return Array.from(out.values()).sort((a, b) => a.name.localeCompare(b.name));
}

function linkPoolPackageToBot(botDir: string, entry: SharedPoolEntry, runtimeVersion: string): void {
  const pyPackagesDir = path.join(botDir, '.py_packages');
  fs.mkdirSync(pyPackagesDir, { recursive: true });
  const poolSiteDir = path.join(getSharedPythonSitePackages(runtimeVersion), entry.relDir);
  if (fs.existsSync(poolSiteDir)) {
    for (const child of entry.files) {
      const src = path.join(poolSiteDir, child);
      const dst = path.join(pyPackagesDir, child);
      if (!fs.existsSync(src)) continue;
      try {
        if (fs.existsSync(dst) || fs.lstatSync(dst).isSymbolicLink()) {
          fs.rmSync(dst, { recursive: true, force: true });
        }
      } catch {
        // dst doesn't exist
      }
      try {
        fs.symlinkSync(src, dst, fs.statSync(src).isDirectory() ? 'dir' : 'file');
      } catch {
        fs.cpSync(src, dst, { recursive: true });
      }
    }
  }
  const linkMetaFile = path.join(pyPackagesDir, '.linked-packages.json');
  const existing = readJsonFile<Array<{ name: string; version: string }>>(linkMetaFile, []);
  const filtered = existing.filter((x) => normalizePkgName(x.name) !== entry.normalizedName);
  filtered.push({ name: entry.name, version: entry.version });
  writeJsonFile(linkMetaFile, filtered);
}

function syncInstalledPackagesToSharedPool(botDir: string, runtimeVersion: string, specs: ParsedRequirement[]): void {
  const pyLocal = path.join(botDir, '.py_packages');
  const venvSp = findVenvSitePackages(botDir);
  const sourceDir = fs.existsSync(pyLocal) && listSitePackageDistInfos(pyLocal).length > 0 ? pyLocal : venvSp;
  if (!sourceDir || !fs.existsSync(sourceDir)) return;

  const manifest = readPoolManifest(runtimeVersion);
  const dists = listSitePackageDistInfos(sourceDir);
  const sharedSiteBase = getSharedPythonSitePackages(runtimeVersion);
  fs.mkdirSync(sharedSiteBase, { recursive: true });

  for (const dist of dists) {
    const matchedSpec = specs.find((s) => s.normalizedName === dist.normalizedName);
    const poolKey = `${dist.normalizedName}@${dist.version}`;
    if (manifest[poolKey]) continue;

    const relDir = `${dist.normalizedName}_${dist.version}`.replace(/[^a-zA-Z0-9._-]/g, '_');
    const poolTargetDir = path.join(sharedSiteBase, relDir);
    fs.mkdirSync(poolTargetDir, { recursive: true });

    const copiedFiles: string[] = [];
    const safePrefix = dist.name.toLowerCase().replace(/[-.]/g, '_');
    for (const item of fs.readdirSync(sourceDir)) {
      const lower = item.toLowerCase();
      if (
        lower.startsWith(safePrefix) ||
        lower.startsWith(dist.normalizedName.replace(/-/g, '_')) ||
        (matchedSpec && lower.startsWith(matchedSpec.rawName.toLowerCase().replace(/[-.]/g, '_')))
      ) {
        const src = path.join(sourceDir, item);
        const dst = path.join(poolTargetDir, item);
        try {
          if (!fs.existsSync(dst)) fs.cpSync(src, dst, { recursive: true });
          copiedFiles.push(item);
        } catch {
          // ignore individual copy errors
        }
      }
    }
    if (copiedFiles.length > 0) {
      manifest[poolKey] = {
        normalizedName: dist.normalizedName,
        name: dist.name,
        version: dist.version,
        relDir,
        files: copiedFiles,
        addedAt: new Date().toISOString(),
      };
    }
  }
  writePoolManifest(runtimeVersion, manifest);
}

function buildInstallBadge(reusedCount: number, installedCount: number): string {
  if (reusedCount > 0 && installedCount > 0) {
    return `Reused ${reusedCount} package${reusedCount === 1 ? '' : 's'} from server cache, installed ${installedCount} new`;
  }
  if (reusedCount > 0) {
    return `Reused ${reusedCount} package${reusedCount === 1 ? '' : 's'} from server cache (0 new downloads)`;
  }
  if (installedCount > 0) {
    return `Installed ${installedCount} new package${installedCount === 1 ? '' : 's'} & cached in server pool`;
  }
  return 'All dependencies already satisfied';
}

function formatFreedBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function removeJunkRecursively(dir: string, options: { keepLogs?: boolean } = {}): { files: number; bytes: number } {
  if (!fs.existsSync(dir)) return { files: 0, bytes: 0 };
  let files = 0;
  let bytes = 0;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) {
      if (entry.name === '__pycache__' || entry.name === '.tmp' || entry.name === '.pytest_cache' || entry.name === '.mypy_cache') {
        bytes += getDirSize(full);
        files += 1;
        fs.rmSync(full, { recursive: true, force: true });
        continue;
      }
      if (entry.name === '.logs' && !options.keepLogs) {
        bytes += getDirSize(full);
        files += 1;
        fs.rmSync(full, { recursive: true, force: true });
        continue;
      }
      if (entry.name === 'node_modules') {
        const sub = removeJunkRecursively(full, options);
        files += sub.files;
        bytes += sub.bytes;
        continue;
      }
      const sub = removeJunkRecursively(full, options);
      files += sub.files;
      bytes += sub.bytes;
    } else {
      const lower = entry.name.toLowerCase();
      const isRotatedLog = /\.log\.(old|gz|bak|\d+)$/i.test(entry.name);
      const isTemp =
        lower.endsWith('.pyc') ||
        lower.endsWith('.pyo') ||
        lower.endsWith('.tmp') ||
        lower.endsWith('.temp') ||
        lower === '.ds_store' ||
        /^\.upload-tmp-.*\.zip$/i.test(entry.name);
      if (isTemp || isRotatedLog) {
        try {
          bytes += fs.statSync(full).size;
          fs.unlinkSync(full);
          files += 1;
        } catch {
          // ignore
        }
      }
    }
  }
  return { files, bytes };
}

function runStorageCleanup(actor = 'scheduler'): {
  freedBytes: number;
  removedFiles: number;
  trimmedLogs: number;
  removedBackups: number;
  summary: string;
} {
  let freedBytes = 0;
  let removedFiles = 0;
  let trimmedLogs = 0;
  let removedBackups = 0;

  // 1. Clean temporary bytecode, temp zip artifacts, and rotated logs inside bot workspaces (never touching source or .env)
  for (const bot of bots.values()) {
    const botDir = path.join(BOTS_ROOT, bot.id);
    const res = removeJunkRecursively(botDir);
    freedBytes += res.bytes;
    removedFiles += res.files;

    // Trim oversized in-memory console buffer to latest 500 lines
    if (bot.logs.length > 500) {
      const excess = bot.logs.length - 500;
      const droppedBytes = bot.logs.slice(0, excess).reduce((acc, l) => acc + Buffer.byteLength(l, 'utf8'), 0);
      bot.logs.splice(0, excess);
      freedBytes += droppedBytes;
      trimmedLogs += excess;
    }
  }

  // 2. Clean orphaned workspaces in BOTS_ROOT
  if (fs.existsSync(BOTS_ROOT)) {
    for (const entry of fs.readdirSync(BOTS_ROOT, { withFileTypes: true })) {
      if (entry.isDirectory() && !bots.has(entry.name)) {
        const orphanPath = path.join(BOTS_ROOT, entry.name);
        freedBytes += getDirSize(orphanPath);
        fs.rmSync(orphanPath, { recursive: true, force: true });
        removedFiles += 1;
      }
    }
  }

  // 3. Clean unused pip/npm download caches (logs & temporary http cache files > 3 days old)
  const cacheSubDirs = [
    path.join(SHARED_PIP_WHEELHOUSE, 'http-v2'),
    path.join(SHARED_PIP_WHEELHOUSE, 'http'),
    path.join(SHARED_PIP_WHEELHOUSE, 'selfcheck'),
    path.join(SHARED_NPM_CACHE, '_logs'),
  ];
  for (const cDir of cacheSubDirs) {
    if (fs.existsSync(cDir)) {
      freedBytes += getDirSize(cDir);
      fs.rmSync(cDir, { recursive: true, force: true });
      removedFiles += 1;
    }
  }

  // 4. Clean orphaned backup folders & expired backups older than retention limit
  const retentionMs = Math.max(1, systemSettings.backupRetentionDays || 14) * 86400 * 1000;
  const now = Date.now();
  if (fs.existsSync(BACKUPS_ROOT)) {
    for (const entry of fs.readdirSync(BACKUPS_ROOT, { withFileTypes: true })) {
      const bFolder = path.join(BACKUPS_ROOT, entry.name);
      if (entry.isDirectory() && !bots.has(entry.name)) {
        freedBytes += getDirSize(bFolder);
        fs.rmSync(bFolder, { recursive: true, force: true });
        removedBackups += 1;
      }
    }
  }
  for (const bot of bots.values()) {
    const keep: BackupItem[] = [];
    for (const b of bot.backups) {
      const age = now - new Date(b.createdAt.replace(' ', 'T')).getTime();
      if (!Number.isNaN(age) && age > retentionMs) {
        const zipPath = path.join(BACKUPS_ROOT, bot.id, `${b.id}.zip`);
        if (fs.existsSync(zipPath)) {
          freedBytes += fs.statSync(zipPath).size;
          fs.unlinkSync(zipPath);
        }
        removedBackups += 1;
      } else {
        keep.push(b);
      }
    }
    bot.backups = keep;
  }

  const freedLabel = formatFreedBytes(freedBytes);
  const summary = `Cleaned ${freedLabel} of unused cache/logs (${removedFiles} temp item(s), ${trimmedLogs} old log line(s), ${removedBackups} expired backup(s)).`;
  systemSettings.lastCleanupAt = new Date().toISOString();
  systemSettings.lastCleanupSummary = summary;
  saveSettings();
  saveBots();

  addSecurityLog('cleanup.run', actor, '127.0.0.1', summary);
  pushSystemAlert({
    botId: 'system',
    botName: 'Storage Cleanup',
    ownerId: 'admin',
    category: 'cleanup',
    level: 'SYSTEM',
    message: `Cleaned ${freedLabel} of unused cache/logs`,
  });

  return { freedBytes, removedFiles, trimmedLogs, removedBackups, summary };
}

async function installBotDependencies(
  bot: BotRecord
): Promise<{ ok: boolean; exitCode: number; error?: string; summary?: InstallSummary }> {
  if (installInFlight.get(bot.id)) {
    return { ok: false, exitCode: 1, error: 'Dependency installation is already running for this bot.' };
  }
  const botDir = path.join(BOTS_ROOT, bot.id);
  installInFlight.set(bot.id, true);
  try {
    if (bot.runtime === 'node') {
      let pkgJson: string;
      try {
        pkgJson = getSafePath(botDir, 'package.json');
      } catch {
        pushLog(bot, 'Unsafe symlink detected on package.json — skipping npm install.', 'ERROR');
        return { ok: false, exitCode: 1, error: 'Unsafe package.json path.' };
      }
      if (!fs.existsSync(pkgJson)) {
        pushLog(bot, 'No package.json found — skipping npm install.', 'WARN');
        return { ok: false, exitCode: 2, error: 'package.json not found in workspace.' };
      }
      const parsedPkg = readJsonFile<{ dependencies?: Record<string, string> }>(pkgJson, {});
      const deps = Object.entries(parsedPkg.dependencies || {});
      const nodeModulesDir = path.join(botDir, 'node_modules');
      const reused: string[] = [];
      const toInstall: string[] = [];
      const nodePoolDir = path.join(SHARED_PACKAGES_ROOT, `node_${bot.runtimeVersion}`);
      fs.mkdirSync(nodePoolDir, { recursive: true });

      for (const [depName, depVer] of deps) {
        const verStr = String(depVer || '').trim();
        if (
          !NPM_PKG_RE.test(depName) ||
          depName.includes('..') ||
          depName.startsWith('-') ||
          /(:\/\/|git\+|file:|github:|gitlab:|bitbucket:|[;|&`$()<>])/i.test(verStr)
        ) {
          pushLog(bot, `Rejected unsafe npm dependency specifier: ${depName}`, 'ERROR');
          return { ok: false, exitCode: 1, error: `Unsafe dependency specifier blocked: ${depName}` };
        }
        const cleanVer = verStr.replace(/^[\^~]/, '');
        const existingLocal = path.join(nodeModulesDir, depName, 'package.json');
        const pooledPkg = path.join(nodePoolDir, `${depName.replace('/', '__')}@${cleanVer}`);
        if (fs.existsSync(existingLocal) || fs.existsSync(pooledPkg)) {
          reused.push(`${depName}@${cleanVer}`);
          if (!fs.existsSync(existingLocal) && fs.existsSync(pooledPkg)) {
            fs.mkdirSync(path.dirname(path.join(nodeModulesDir, depName)), { recursive: true });
            try {
              fs.symlinkSync(pooledPkg, path.join(nodeModulesDir, depName), 'dir');
            } catch {
              fs.cpSync(pooledPkg, path.join(nodeModulesDir, depName), { recursive: true });
            }
          }
        } else {
          toInstall.push(`${depName}@${depVer}`);
        }
      }

      if (toInstall.length === 0 && deps.length > 0) {
        const badge = buildInstallBadge(reused.length, 0);
        const summary: InstallSummary = {
          reusedCount: reused.length,
          installedCount: 0,
          reusedPackages: reused,
          installedPackages: [],
          badge,
          timestamp: new Date().toISOString(),
        };
        bot.lastInstallSummary = summary;
        saveBots();
        pushLog(bot, `[Package Pool] ${badge}`, 'SYSTEM');
        return { ok: true, exitCode: 0, summary };
      }

      pushLog(bot, 'Running `npm install --prefer-offline --no-audit --no-fund` inside isolated workspace...', 'SYSTEM');
      const res = await runCommandInWorkspace(bot, 'npm', ['install', '--prefer-offline', '--no-audit', '--no-fund']);
      if (res.exitCode === 0) {
        for (const [depName, depVer] of deps) {
          const cleanVer = String(depVer).replace(/^[\^~]/, '');
          const src = path.join(nodeModulesDir, depName);
          const pooledPkg = path.join(nodePoolDir, `${depName.replace('/', '__')}@${cleanVer}`);
          if (fs.existsSync(src) && !fs.existsSync(pooledPkg)) {
            try {
              fs.cpSync(src, pooledPkg, { recursive: true });
            } catch {
              // ignore cache copy failure
            }
          }
        }
        const badge = buildInstallBadge(reused.length, toInstall.length || deps.length);
        const summary: InstallSummary = {
          reusedCount: reused.length,
          installedCount: toInstall.length || deps.length,
          reusedPackages: reused,
          installedPackages: toInstall,
          badge,
          timestamp: new Date().toISOString(),
        };
        bot.lastInstallSummary = summary;
        saveBots();
        pushLog(bot, `npm install completed (${badge}).`, 'SYSTEM');
        return { ok: true, exitCode: 0, summary };
      }
      pushLog(bot, `npm install failed (${describeExitCode(res.exitCode, null)}).`, 'ERROR');
      return { ok: false, exitCode: res.exitCode, error: res.stderr || res.error || 'npm install failed.' };
    }

    let reqTxt: string;
    try {
      reqTxt = getSafePath(botDir, 'requirements.txt');
    } catch {
      pushLog(bot, 'Unsafe symlink detected on requirements.txt — skipping pip install.', 'ERROR');
      return { ok: false, exitCode: 1, error: 'Unsafe requirements.txt path.' };
    }
    if (!fs.existsSync(reqTxt)) {
      pushLog(bot, 'No requirements.txt found — skipping pip install.', 'WARN');
      return { ok: false, exitCode: 2, error: 'requirements.txt not found in workspace.' };
    }

    const rawLines = fs.readFileSync(reqTxt, 'utf8').split(/\r?\n/);
    const specs = rawLines.map(parseRequirementLine).filter((x): x is ParsedRequirement => Boolean(x));
    const manifest = readPoolManifest(bot.runtimeVersion);
    const localDists = listSitePackageDistInfos(path.join(botDir, '.py_packages'));
    const venvSp = findVenvSitePackages(botDir);
    const venvDists = venvSp ? listSitePackageDistInfos(venvSp) : [];

    const reused: string[] = [];
    const missingSpecs: ParsedRequirement[] = [];

    for (const spec of specs) {
      const localMatch = [...localDists, ...venvDists].find(
        (d) => d.normalizedName === spec.normalizedName && (!spec.pinnedVersion || d.version === spec.pinnedVersion)
      );
      if (localMatch) {
        reused.push(`${localMatch.name}==${localMatch.version}`);
        continue;
      }
      const poolMatch = Object.values(manifest).find(
        (m) => m.normalizedName === spec.normalizedName && (!spec.pinnedVersion || m.version === spec.pinnedVersion)
      );
      if (poolMatch) {
        linkPoolPackageToBot(botDir, poolMatch, bot.runtimeVersion);
        reused.push(`${poolMatch.name}==${poolMatch.version}`);
      } else {
        missingSpecs.push(spec);
      }
    }

    if (missingSpecs.length === 0) {
      const badge = buildInstallBadge(reused.length, 0);
      const summary: InstallSummary = {
        reusedCount: reused.length,
        installedCount: 0,
        reusedPackages: reused,
        installedPackages: [],
        badge,
        timestamp: new Date().toISOString(),
      };
      bot.lastInstallSummary = summary;
      saveBots();
      pushLog(bot, `[Shared Package Pool] ${badge}`, 'SYSTEM');
      return { ok: true, exitCode: 0, summary };
    }

    const pyTargetDir = path.join(botDir, '.py_packages');
    fs.mkdirSync(pyTargetDir, { recursive: true });
    const venvPip = path.join(botDir, '.venv', 'bin', 'pip');
    const hasVenvPip = fs.existsSync(venvPip);
    const bin = hasVenvPip ? venvPip : 'python3';
    const pkgArgs = missingSpecs.map((s) => s.specifier);
    const args = hasVenvPip
      ? ['install', '--cache-dir', SHARED_PIP_WHEELHOUSE, '--upgrade', ...pkgArgs]
      : ['-m', 'pip', 'install', '--cache-dir', SHARED_PIP_WHEELHOUSE, '--target', pyTargetDir, '--upgrade', ...pkgArgs];

    if (reused.length > 0) {
      pushLog(bot, `[Shared Package Pool] Reused ${reused.length} cached package(s): ${reused.join(', ')}`, 'SYSTEM');
    }
    pushLog(bot, `Installing ${missingSpecs.length} missing package(s): ${pkgArgs.join(', ')}`, 'SYSTEM');
    const res = await runCommandInWorkspace(bot, bin, args);
    if (res.exitCode === 0) {
      syncInstalledPackagesToSharedPool(botDir, bot.runtimeVersion, missingSpecs);
      const badge = buildInstallBadge(reused.length, missingSpecs.length);
      const summary: InstallSummary = {
        reusedCount: reused.length,
        installedCount: missingSpecs.length,
        reusedPackages: reused,
        installedPackages: pkgArgs,
        badge,
        timestamp: new Date().toISOString(),
      };
      bot.lastInstallSummary = summary;
      saveBots();
      pushLog(bot, `pip install completed (${badge}).`, 'SYSTEM');
      return { ok: true, exitCode: 0, summary };
    }
    pushLog(
      bot,
      `pip install failed (${describeExitCode(res.exitCode, null)}). Check stderr above (ensure pip is installed on the host).`,
      'ERROR'
    );
    return { ok: false, exitCode: res.exitCode, error: res.stderr || res.error || 'pip install failed.' };
  } finally {
    installInFlight.delete(bot.id);
  }
}

function stopLiveProcess(bot: BotRecord, mode: 'stop' | 'kill' = 'stop', reason?: string): void {
  bot.nextRestartAt = null;
  bot.stoppingIntentional = true;
  const proc = liveProcs.get(bot.id);
  if (!proc) {
    bot.status = 'stopped';
    bot.startedAt = null;
    bot.pid = null;
    bot.cpuPercent = 0;
    bot.ramMb = 0;
    if (mode === 'kill') {
      bot.lastExitCode = 137;
      bot.lastExitReason = reason || describeExitCode(137, 'SIGKILL');
      pushLog(bot, reason || 'No live process running; marked killed (exit code 137).', 'WARN');
    } else {
      bot.lastExitCode = 0;
      bot.lastExitReason = reason || 'Exit Code 0 - Stopped';
      pushLog(bot, reason || 'Bot is stopped (no active process).', 'SYSTEM');
    }
    return;
  }

  if (mode === 'kill') {
    pushLog(bot, reason || `Sending SIGKILL to PID ${proc.pid}...`, 'WARN');
    try {
      proc.kill('SIGKILL');
    } catch {
      // ignore already exited
    }
    bot.lastExitCode = 137;
    bot.lastExitReason = reason || describeExitCode(137, 'SIGKILL');
    return;
  }

  pushLog(bot, reason || `Sending SIGTERM to PID ${proc.pid} (5s grace period)...`, 'SYSTEM');
  try {
    proc.kill('SIGTERM');
  } catch {
    // ignore
  }
  const pidRef = proc;
  setTimeout(() => {
    if (liveProcs.get(bot.id) === pidRef && !pidRef.killed && pidRef.exitCode === null) {
      pushLog(bot, `Process did not exit in 5s; escalating to SIGKILL (PID ${pidRef.pid}).`, 'WARN');
      try {
        pidRef.kill('SIGKILL');
      } catch {
        // ignore
      }
    }
  }, 5000);
}

function validateAndBuildStartCommand(
  runtime: 'python' | 'node',
  botDir: string,
  rawCmd: string,
  fallbackEntrypoint: string
): { bin: string; args: string[]; sanitized: string } {
  const trimmed = rawCmd.trim();
  if (!trimmed) {
    throw new Error('Start command cannot be empty.');
  }
  if (/[;|&`$><\r\n]/.test(trimmed)) {
    throw new Error('Shell operators (;, &, |, `, $, >, <) are not permitted in startCommand.');
  }
  const tokens = splitCommandArgs(trimmed);
  if (tokens.length === 0) {
    throw new Error('Start command cannot be empty.');
  }
  const first = tokens[0];
  const rest = tokens.slice(1);
  const forbiddenFlags = new Set(['-c', '-e', '--eval', '-p', '--print', '-i', '--interactive', '-r', '--require', '--import', '--loader', '-m']);

  if (runtime === 'node') {
    if (first !== 'node') {
      throw new Error('Node.js runtime must start with `node <entrypoint.js>`.');
    }
    for (const arg of rest) {
      if (forbiddenFlags.has(arg) || arg.startsWith('--eval=') || arg.startsWith('--require=') || arg.startsWith('--import=')) {
        throw new Error(`Flag "${arg}" is blocked in startCommand for security.`);
      }
    }
    const scriptArg = rest.find((t) => !t.startsWith('-')) || fallbackEntrypoint;
    getSafePath(botDir, scriptArg);
    return { bin: 'node', args: rest.length > 0 ? rest : [scriptArg], sanitized: ['node', ...(rest.length > 0 ? rest : [scriptArg])].join(' ') };
  }

  if (first !== 'python' && first !== 'python3' && first !== '.venv/bin/python') {
    throw new Error('Python runtime must start with `python3 <entrypoint.py>` or `python <entrypoint.py>`.');
  }
  for (const arg of rest) {
    if (forbiddenFlags.has(arg) || arg.startsWith('-c') || arg.startsWith('-m')) {
      throw new Error(`Flag "${arg}" is blocked in startCommand for security.`);
    }
  }
  const scriptArg = rest.find((t) => !t.startsWith('-')) || fallbackEntrypoint;
  getSafePath(botDir, scriptArg);
  const venvPy = path.join(botDir, '.venv', 'bin', 'python');
  const resolvedBin = fs.existsSync(venvPy) ? venvPy : 'python3';
  const finalArgs = rest.length > 0 ? (rest.includes('-u') ? rest : ['-u', ...rest]) : ['-u', scriptArg];
  return { bin: resolvedBin, args: finalArgs, sanitized: ['python3', ...(rest.length > 0 ? rest : [scriptArg])].join(' ') };
}

async function startLiveBot(bot: BotRecord, actor = 'system'): Promise<{ ok: boolean; error?: string }> {
  if (liveProcs.has(bot.id)) {
    return { ok: false, error: 'Bot is already running.' };
  }
  const botDir = path.join(BOTS_ROOT, bot.id);
  fs.mkdirSync(botDir, { recursive: true });

  // Run auto-install on boot when enabled and manifest file exists
  if (bot.autoInstall) {
    const manifest = bot.runtime === 'node' ? path.join(botDir, 'package.json') : path.join(botDir, 'requirements.txt');
    if (fs.existsSync(manifest)) {
      const installRes = await installBotDependencies(bot);
      if (!installRes.ok) {
        pushLog(bot, 'Auto-install reported an error before startup; continuing to launch process...', 'WARN');
      }
    }
  }

  const rawCmd = (bot.startCommand || (bot.runtime === 'node' ? `node ${bot.entrypoint}` : `python3 ${bot.entrypoint}`)).trim();
  let cmdSpec: { bin: string; args: string[]; sanitized: string };
  try {
    cmdSpec = validateAndBuildStartCommand(bot.runtime, botDir, rawCmd, bot.entrypoint);
  } catch (err) {
    const msg = scrubError(err, 'Invalid start command configuration.');
    pushLog(bot, msg, 'ERROR');
    bot.status = 'crashed';
    bot.lastExitCode = 2;
    bot.lastExitReason = msg;
    return { ok: false, error: msg };
  }

  const { bin, args } = cmdSpec;

  // Warn clearly if entrypoint does not exist yet on disk (still execute so real OS error streams!)
  const entryAbs = getSafePath(botDir, bot.entrypoint);
  if (!fs.existsSync(entryAbs) && args.includes(bot.entrypoint)) {
    pushLog(bot, `Warning: Entrypoint "${bot.entrypoint}" was not found in /bots/${bot.id.slice(0, 8)}/. Upload it in File Manager.`, 'WARN');
  }

  bot.stoppingIntentional = false;
  bot.crashLoop = false;
  bot.nextRestartAt = null;
  bot.lastExitReason = null;

  pushLog(bot, `Launching: ${bin} ${args.join(' ')} (cwd=/bots/${bot.id.slice(0, 8)}/)`, 'SYSTEM');

  let child: ChildProcessWithoutNullStreams;
  try {
    child = spawn(bin, args, {
      cwd: botDir,
      env: buildIsolatedEnv(bot),
      stdio: ['pipe', 'pipe', 'pipe'],
      shell: false,
    });
  } catch (err) {
    const msg = scrubError(err, 'Failed to spawn process.');
    bot.status = 'crashed';
    bot.lastExitCode = 127;
    bot.lastExitReason = msg;
    pushLog(bot, msg, 'ERROR');
    return { ok: false, error: msg };
  }

  liveProcs.set(bot.id, child);
  bot.pid = child.pid ?? null;
  bot.status = 'running';
  bot.startedAt = Date.now();
  bot.tickCount = 0;

  pipeStreamLines(bot, child.stdout, 'INFO');
  pipeStreamLines(bot, child.stderr, 'ERROR');

  child.on('error', (err) => {
    liveProcs.delete(bot.id);
    bot.pid = null;
    bot.cpuPercent = 0;
    bot.ramMb = 0;
    bot.startedAt = null;
    const reason = scrubError(err, `Failed to execute "${bin}".`);
    bot.status = 'crashed';
    bot.lastExitCode = 127;
    bot.lastExitReason = reason;
    pushLog(bot, reason, 'ERROR');
    addAudit(bot, 'process.spawn_error', reason, actor);
  });

  child.on('close', (code, signal) => {
    if (liveProcs.get(bot.id) === child) liveProcs.delete(bot.id);
    const wasIntentional = bot.stoppingIntentional;
    const wasOom = bot.lastExitCode === 137 && Boolean(bot.lastExitReason?.includes('Out of Memory'));
    bot.pid = null;
    bot.cpuPercent = 0;
    bot.ramMb = 0;
    bot.startedAt = null;
    bot.stoppingIntentional = false;

    const finalCode = wasOom ? 137 : code ?? (signal === 'SIGKILL' ? 137 : signal === 'SIGTERM' ? 143 : 1);
    const reason = wasOom ? bot.lastExitReason! : describeExitCode(finalCode, signal);
    bot.lastExitCode = finalCode;
    bot.lastExitReason = reason;

    if (wasIntentional && !wasOom) {
      bot.status = 'stopped';
      pushLog(bot, `Process exited (${reason}).`, 'SYSTEM');
      addAudit(bot, 'process.stopped', reason, actor);
      return;
    }

    if (wasOom) {
      pushLog(bot, `OOM Protection: ${reason}`, 'ERROR');
      addAudit(bot, 'process.oom_killed', reason, 'watchdog');
    } else {
      pushLog(bot, `Process exited unexpectedly (${reason}).`, finalCode === 0 ? 'SYSTEM' : 'ERROR');
    }

    if (finalCode === 0 && !wasOom) {
      bot.status = 'stopped';
      return;
    }
    triggerCrash(bot, finalCode, reason);
  });

  addAudit(bot, 'process.started', `Started PID ${child.pid ?? 'unknown'} (${bin}).`, actor);
  return { ok: true };
}

function triggerCrash(bot: BotRecord, exitCode = 1, exitReason?: string): void {
  const now = Date.now();
  bot.status = 'crashed';
  bot.startedAt = null;
  bot.lastExitCode = exitCode;
  bot.lastExitReason = exitReason || describeExitCode(exitCode, null);
  bot.cpuPercent = 0;
  bot.ramMb = 0;
  bot.highCpuStreak = 0;
  bot.crashTimestamps = [...bot.crashTimestamps.filter((ts) => now - ts < CRASH_LOOP_WINDOW_MS), now];

  const isOom = exitCode === 137 || bot.lastExitReason.toLowerCase().includes('memory');
  pushSystemAlert({
    botId: bot.id,
    botName: bot.name,
    ownerId: bot.ownerId,
    category: 'crash',
    level: 'ERROR',
    message: isOom
      ? `OOM Kill (${bot.lastExitReason})`
      : `Bot crashed unexpectedly (${bot.lastExitReason})`,
    dedupeKey: `crash:${bot.id}:${exitCode}`,
    cooldownMs: 10 * 1000,
  });

  if (bot.crashTimestamps.length >= CRASH_LOOP_THRESHOLD) {
    bot.crashLoop = true;
    bot.status = 'crash_loop';
    bot.nextRestartAt = null;
    pushLog(
      bot,
      `Crash loop detected (${bot.crashTimestamps.length} failures in 10m). Auto-restart paused.`,
      'ERROR'
    );
  } else if (bot.autoRestart && bot.restartCount < bot.maxRestarts && !bot.lastExitReason.includes('Command or runtime not found')) {
    const delaySec = Math.min(30, 2 ** bot.crashTimestamps.length);
    bot.restartCount += 1;
    bot.nextRestartAt = now + delaySec * 1000;
    pushLog(
      bot,
      `Scheduling auto-restart in ${delaySec}s (${bot.restartCount}/${bot.maxRestarts}) after: ${bot.lastExitReason}`,
      'WARN'
    );
  } else {
    pushLog(bot, `Auto-restart skipped or limit reached (${bot.lastExitReason}).`, 'ERROR');
  }
}

function computeResourceAlerts(bot: BotRecord, diskBytes: number): BotResourceAlert[] {
  const alerts: BotResourceAlert[] = [];
  if (bot.lastExitCode === 137 && bot.lastExitReason?.toLowerCase().includes('memory')) {
    alerts.push({ kind: 'oom', severity: 'critical', message: bot.lastExitReason });
  }
  if (bot.status === 'running' && bot.ramLimit > 0) {
    const pct = (bot.ramMb / bot.ramLimit) * 100;
    if (pct >= 95) {
      alerts.push({ kind: 'ram', severity: 'critical', message: `RAM critical: ${Math.round(pct)}% (${bot.ramMb.toFixed(0)} / ${bot.ramLimit} MB) — OOM kill risk` });
    } else if (pct >= 85) {
      alerts.push({ kind: 'ram', severity: 'warn', message: `RAM almost full: ${Math.round(pct)}% (${bot.ramMb.toFixed(0)} / ${bot.ramLimit} MB)` });
    }
  }
  if (bot.status === 'running' && bot.cpuLimit > 0) {
    const pct = (bot.cpuPercent / bot.cpuLimit) * 100;
    if (pct >= 95 && (bot.highCpuStreak || 0) >= 4) {
      alerts.push({ kind: 'cpu', severity: 'critical', message: `Sustained CPU spike: ${bot.cpuPercent.toFixed(1)}% / ${bot.cpuLimit}%` });
    } else if (pct >= 85 && (bot.highCpuStreak || 0) >= 4) {
      alerts.push({ kind: 'cpu', severity: 'warn', message: `Sustained high CPU: ${bot.cpuPercent.toFixed(1)}% / ${bot.cpuLimit}%` });
    }
  }
  const quotaBytes = bot.diskLimitMb * 1024 * 1024;
  if (quotaBytes > 0) {
    const diskPct = (diskBytes / quotaBytes) * 100;
    if (diskPct >= 90) {
      alerts.push({ kind: 'disk', severity: 'critical', message: `Storage nearly full (${Math.round(diskPct)}% of ${bot.diskLimitMb} MB)` });
    } else if (diskPct >= 80) {
      alerts.push({ kind: 'disk', severity: 'warn', message: `Low disk storage (${Math.round(diskPct)}% of ${bot.diskLimitMb} MB)` });
    }
  }
  return alerts;
}

function serializeBot(bot: BotRecord) {
  const botDir = path.join(BOTS_ROOT, bot.id);
  const diskBytes = getDirSize(botDir);
  const uptimeSeconds = bot.status === 'running' && bot.startedAt ? Math.floor((Date.now() - bot.startedAt) / 1000) : 0;
  const primaryPortObj = bot.ports.find((p) => p.primary) || bot.ports[0] || null;
  return {
    id: bot.id,
    ownerId: bot.ownerId,
    ownerName: bot.ownerName,
    name: bot.name,
    description: bot.description,
    runtime: bot.runtime,
    runtimeVersion: bot.runtimeVersion,
    entrypoint: bot.entrypoint,
    startCommand: bot.startCommand,
    autoInstall: bot.autoInstall,
    startOnBoot: bot.startOnBoot,
    status: bot.status,
    createdAt: bot.createdAt,
    autoRestart: bot.autoRestart,
    maxRestarts: bot.maxRestarts,
    cpuLimit: bot.cpuLimit,
    ramLimit: bot.ramLimit,
    diskLimitMb: bot.diskLimitMb,
    restartCount: bot.restartCount,
    lastExitCode: bot.lastExitCode,
    lastExitReason: bot.lastExitReason,
    crashLoop: bot.crashLoop,
    cronStart: bot.cronStart,
    cronStop: bot.cronStop,
    cpuPercent: bot.status === 'running' ? bot.cpuPercent : 0,
    ramMb: bot.status === 'running' ? bot.ramMb : 0,
    netInBytes: bot.netInBytes,
    netOutBytes: bot.netOutBytes,
    uptimeSeconds,
    diskBytes,
    quotaBytes: bot.diskLimitMb * 1024 * 1024,
    envCount: Object.keys(bot.env).length,
    nextRestartIn: bot.nextRestartAt ? Math.max(0, Math.ceil((bot.nextRestartAt - Date.now()) / 1000)) : null,
    containerId: `spy-${bot.id.slice(0, 8)}`,
    workspacePath: `/bots/${bot.id}/`,
    sftp: {
      host: PUBLIC_HOST,
      port: 2022,
      username: `bot_${bot.id.slice(0, 8)}`,
      passwordMasked: maskValue(bot.sftpPassword),
    },
    primaryPort: primaryPortObj ? primaryPortObj.external : null,
    portsCount: bot.ports.length,
    backupsCount: bot.backups.length,
    statsHistory: bot.statsHistory.slice(-24),
    pid: bot.pid,
    resourceAlerts: computeResourceAlerts(bot, diskBytes),
    lastInstallSummary: bot.lastInstallSummary || null,
  };
}

function serializeVCode(rec: VCodeRecord) {
  const owned = Array.from(bots.values()).filter((b) => b.ownerId === rec.id);
  const status = getVCodeStatus(rec);
  const daysRemaining = rec.expiresAt
    ? Math.max(0, Math.ceil((new Date(rec.expiresAt).getTime() - Date.now()) / (1000 * 60 * 60 * 24)))
    : null;
  const sessionsCount = Array.from(activeSessions.values()).filter((s) => s.userId === rec.id).length;
  return {
    id: rec.id,
    vname: rec.vname,
    vcodeMasked: maskValue(decryptVCode(rec.vcodeEnc) || '********'),
    status,
    enabled: rec.enabled,
    autoStopOnExpiry: rec.autoStopOnExpiry,
    note: rec.note,
    createdAt: rec.createdAt,
    expiresAt: rec.expiresAt,
    daysRemaining,
    botsUsed: owned.length,
    botsRunning: owned.filter((b) => b.status === 'running').length,
    limits: {
      maxBots: rec.maxBots,
      maxRamMb: rec.maxRamMb,
      maxCpuPercent: rec.maxCpuPercent,
      maxDiskMb: rec.maxDiskMb,
    },
    lastLoginAt: rec.lastLoginAt,
    banned: isVCodeBanned(rec),
    banReason: rec.banReason || '',
    bannedAt: rec.bannedAt || null,
    banExpiresAt: rec.banExpiresAt || null,
    activeSessionsCount: sessionsCount,
  };
}

function sampleProcessStats(pid: number): Promise<{ cpu: number; ramMb: number } | null> {
  return new Promise((resolve) => {
    execFile('ps', ['-o', '%cpu=,rss=', '-p', String(pid)], { timeout: 1500 }, (err, stdout) => {
      if (err || !stdout.trim()) return resolve(null);
      const parts = stdout.trim().split(/\s+/);
      const cpu = Number.parseFloat(parts[0] || '0');
      const rssKb = Number.parseFloat(parts[1] || '0');
      if (Number.isNaN(cpu) || Number.isNaN(rssKb)) return resolve(null);
      resolve({
        cpu: Number(Math.max(0, cpu).toFixed(1)),
        ramMb: Number((rssKb / 1024).toFixed(1)),
      });
    });
  });
}

let watchdogCounter = 0;

// Real watchdog loop: samples real OS CPU/RAM, triggers critical bell alerts, enforces OOM/expiry, runs scheduled cleanup
setInterval(() => {
  const now = Date.now();
  watchdogCounter += 1;

  // Clean expired sessions
  let sessionsDirty = false;
  for (const [sid, s] of Array.from(activeSessions.entries())) {
    if (new Date(s.expiresAt).getTime() <= now) {
      activeSessions.delete(sid);
      sessionsDirty = true;
    }
  }
  if (sessionsDirty) saveSessions();

  // Disconnect any WebSocket belonging to a terminated, banned, expired, or disabled session
  for (const set of wsClients.values()) {
    for (const entry of Array.from(set)) {
      if (!activeSessions.has(entry.sessionId)) {
        try {
          entry.ws.close(4002, 'Session terminated');
        } catch {
          // ignore
        }
        set.delete(entry);
        continue;
      }
      if (entry.role === 'vuser') {
        const rec = vcodes.get(entry.userId);
        if (!rec || getVCodeStatus(rec) !== 'active') {
          try {
            entry.ws.close(4001, 'V-Code banned, expired, or disabled');
          } catch {
            // ignore
          }
          set.delete(entry);
        }
      }
    }
  }

  // Every ~60s (24 ticks), check V-Code <24h expiry warnings + scheduled auto-cleanup + host disk pressure
  if (watchdogCounter % 24 === 0) {
    for (const rec of vcodes.values()) {
      if (!rec.expiresAt || getVCodeStatus(rec) !== 'active') continue;
      const msLeft = new Date(rec.expiresAt).getTime() - now;
      if (msLeft > 0 && msLeft <= 24 * 3600 * 1000) {
        const hrsLeft = Math.max(1, Math.ceil(msLeft / (3600 * 1000)));
        pushSystemAlert({
          botId: 'system',
          botName: rec.vname,
          ownerId: rec.id,
          category: 'vcode',
          level: 'WARN',
          message: `V-Code "${rec.vname}" expires in ${hrsLeft}h — extend soon to prevent interruption`,
          dedupeKey: `vcode-exp:${rec.id}`,
          cooldownMs: 12 * 3600 * 1000,
        });
      }
    }

    if (systemSettings.autoCleanupEnabled) {
      const intervalMs = Math.max(1, systemSettings.cleanupIntervalHours || 6) * 3600 * 1000;
      const lastMs = systemSettings.lastCleanupAt ? new Date(systemSettings.lastCleanupAt).getTime() : 0;
      if (!lastMs || now - lastMs >= intervalMs) {
        runStorageCleanup('scheduler');
      }
    }

    try {
      const stat = fs.statfsSync(DATA_DIR);
      const total = Number(stat.blocks) * Number(stat.bsize);
      const avail = Number(stat.bavail) * Number(stat.bsize);
      if (total > 0) {
        const usedPct = ((total - avail) / total) * 100;
        if (usedPct >= 90) {
          pushSystemAlert({
            botId: 'system',
            botName: 'Host Storage',
            ownerId: 'admin',
            category: 'disk',
            level: 'ERROR',
            message: `Server disk critical: ${Math.round(usedPct)}% used (${formatFreedBytes(avail)} free)`,
            dedupeKey: 'host-disk:crit',
            cooldownMs: 15 * 60 * 1000,
          });
        } else if (usedPct >= 80) {
          pushSystemAlert({
            botId: 'system',
            botName: 'Host Storage',
            ownerId: 'admin',
            category: 'disk',
            level: 'WARN',
            message: `Low server disk storage: ${Math.round(usedPct)}% used (${formatFreedBytes(avail)} free)`,
            dedupeKey: 'host-disk:warn',
            cooldownMs: 30 * 60 * 1000,
          });
        }
      }
    } catch {
      // statfsSync unavailable on older runtimes
    }
  }

  for (const bot of bots.values()) {
    // Auto-stop running bots whose owner V-Code expired, was disabled, or was banned
    if (bot.ownerId !== 'admin') {
      const ownerRec = vcodes.get(bot.ownerId);
      if (ownerRec && getVCodeStatus(ownerRec) !== 'active' && bot.status === 'running') {
        const status = getVCodeStatus(ownerRec);
        if (status === 'banned' || ownerRec.autoStopOnExpiry) {
          const reason =
            status === 'banned'
              ? `Owner banned (${ownerRec.banReason || 'no reason'})`
              : status === 'disabled'
                ? 'Owner V-Code disabled'
                : 'Owner V-Code expired';
          stopLiveProcess(bot, 'stop', `Stopped automatically: ${reason} (files preserved).`);
          addAudit(bot, 'process.policy_stop', reason, 'watchdog');
          continue;
        }
      }
    }

    // Check per-bot disk quota every ~30s (12 ticks)
    if (watchdogCounter % 12 === 0 && bot.diskLimitMb > 0) {
      const diskBytes = getDirSize(path.join(BOTS_ROOT, bot.id));
      const diskPct = (diskBytes / (bot.diskLimitMb * 1024 * 1024)) * 100;
      if (diskPct >= 90) {
        pushSystemAlert({
          botId: bot.id,
          botName: bot.name,
          ownerId: bot.ownerId,
          category: 'disk',
          level: 'ERROR',
          message: `Storage almost full: ${Math.round(diskPct)}% of ${bot.diskLimitMb} MB`,
          dedupeKey: `disk:crit:${bot.id}`,
          cooldownMs: 10 * 60 * 1000,
        });
      } else if (diskPct >= 80) {
        pushSystemAlert({
          botId: bot.id,
          botName: bot.name,
          ownerId: bot.ownerId,
          category: 'disk',
          level: 'WARN',
          message: `Low storage: ${Math.round(diskPct)}% of ${bot.diskLimitMb} MB used`,
          dedupeKey: `disk:warn:${bot.id}`,
          cooldownMs: 15 * 60 * 1000,
        });
      }
    }

    if (bot.status === 'running' && bot.pid) {
      bot.tickCount += 1;
      void sampleProcessStats(bot.pid).then((stats) => {
        if (!stats || bot.status !== 'running') return;
        bot.cpuPercent = stats.cpu;
        bot.ramMb = stats.ramMb;
        bot.statsHistory.push({ ts: Date.now(), cpu: bot.cpuPercent, ram: bot.ramMb, netIn: 0, netOut: 0 });
        if (bot.statsHistory.length > 30) bot.statsHistory.shift();

        // High RAM bell alert (>85% warn, >95% critical)
        if (bot.ramLimit > 0) {
          const ramPct = (bot.ramMb / bot.ramLimit) * 100;
          if (ramPct >= 95) {
            pushSystemAlert({
              botId: bot.id,
              botName: bot.name,
              ownerId: bot.ownerId,
              category: 'ram',
              level: 'ERROR',
              message: `RAM critical at ${Math.round(ramPct)}% (${bot.ramMb.toFixed(0)}/${bot.ramLimit} MB) — OOM kill risk`,
              dedupeKey: `ram:crit:${bot.id}`,
              cooldownMs: 5 * 60 * 1000,
            });
          } else if (ramPct >= 85) {
            pushSystemAlert({
              botId: bot.id,
              botName: bot.name,
              ownerId: bot.ownerId,
              category: 'ram',
              level: 'WARN',
              message: `High RAM usage: ${Math.round(ramPct)}% (${bot.ramMb.toFixed(0)}/${bot.ramLimit} MB)`,
              dedupeKey: `ram:warn:${bot.id}`,
              cooldownMs: 5 * 60 * 1000,
            });
          }
        }

        // Sustained high CPU spike (>85% for >= 4 consecutive samples = ~10s)
        if (bot.cpuLimit > 0) {
          const cpuPct = (bot.cpuPercent / bot.cpuLimit) * 100;
          if (cpuPct >= 85) {
            bot.highCpuStreak = (bot.highCpuStreak || 0) + 1;
            if (bot.highCpuStreak >= 4) {
              pushSystemAlert({
                botId: bot.id,
                botName: bot.name,
                ownerId: bot.ownerId,
                category: 'cpu',
                level: cpuPct >= 95 ? 'ERROR' : 'WARN',
                message: `Sustained high CPU spike (${bot.cpuPercent.toFixed(1)}% / ${bot.cpuLimit}% limit)`,
                dedupeKey: `cpu:${bot.id}`,
                cooldownMs: 5 * 60 * 1000,
              });
            }
          } else {
            bot.highCpuStreak = 0;
          }
        }

        // Enforce OOM protection against configured RAM limit
        if (bot.ramLimit > 0 && bot.ramMb > bot.ramLimit) {
          bot.lastExitCode = 137;
          bot.lastExitReason = `Exit Code 137 - Out of Memory (${bot.ramMb.toFixed(1)} MB exceeded ${bot.ramLimit} MB limit)`;
          stopLiveProcess(bot, 'kill', bot.lastExitReason);
        }
      });
    } else if (bot.nextRestartAt && now >= bot.nextRestartAt) {
      bot.nextRestartAt = null;
      void startLiveBot(bot, 'watchdog');
    } else {
      bot.highCpuStreak = 0;
      bot.statsHistory.push({ ts: now, cpu: 0, ram: 0, netIn: 0, netOut: 0 });
      if (bot.statsHistory.length > 30) bot.statsHistory.shift();
    }
  }
}, 2500);

function requireAuth(req: AuthedRequest, res: Response, next: NextFunction): void {
  const token = extractToken(req);
  if (!token) {
    res.status(401).json({ detail: 'Authentication required.' });
    return;
  }
  const verified = verifySession(token, getClientIp(req));
  if (!verified.ok) {
    if (verified.status === 401) clearSessionCookie(res, req);
    res.status(verified.status).json({ detail: verified.reason });
    return;
  }
  req.authUser = verified.user;
  next();
}

const apiBuckets = new Map<string, number[]>();
const uploadBuckets = new Map<string, number[]>();

function createSlidingRateLimit(
  store: Map<string, number[]>,
  maxRequests: number,
  windowMs: number,
  message: string
) {
  return (req: AuthedRequest, res: Response, next: NextFunction): void => {
    const now = Date.now();
    const actor = req.authUser?.id || getClientIp(req);
    const key = `${actor}:${getClientIp(req)}`;
    const recent = (store.get(key) || []).filter((ts) => now - ts < windowMs);
    if (recent.length >= maxRequests) {
      const retrySec = Math.max(1, Math.ceil((recent[0] + windowMs - now) / 1000));
      res.setHeader('Retry-After', String(retrySec));
      res.status(429).json({ detail: message, retryAfter: retrySec });
      return;
    }
    recent.push(now);
    store.set(key, recent);
    if (store.size > 5000) {
      for (const [k, v] of store.entries()) {
        if (v.length === 0 || now - v[v.length - 1] >= windowMs) store.delete(k);
      }
    }
    next();
  };
}

const apiRateLimit = createSlidingRateLimit(
  apiBuckets,
  240,
  60 * 1000,
  'Too many API requests. Please slow down.'
);
const uploadRateLimit = createSlidingRateLimit(
  uploadBuckets,
  25,
  60 * 1000,
  'Upload and package installation rate limit exceeded. Please wait a minute.'
);

function requireAdmin(req: AuthedRequest, res: Response, next: NextFunction): void {
  if (!req.authUser || req.authUser.role !== 'admin') {
    res.status(403).json({ detail: 'Administrator privileges required.' });
    return;
  }
  next();
}

function getOwnedBot(req: AuthedRequest, res: Response): BotRecord | null {
  const bot = bots.get(req.params.id);
  if (!bot) {
    res.status(404).json({ detail: 'Bot not found.' });
    return null;
  }
  const user = req.authUser;
  if (!user || (user.role !== 'admin' && bot.ownerId !== user.id)) {
    res.status(403).json({ detail: 'Access denied to this bot workspace.' });
    return null;
  }
  return bot;
}

async function startServer() {
  const app = express();
  app.set('trust proxy', isTrustProxyEnabled() ? 1 : false);
  const isProd = process.env.NODE_ENV === 'production';

  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
    const scriptSrc = isProd
      ? "script-src 'self' https://challenges.cloudflare.com"
      : "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://challenges.cloudflare.com";
    res.setHeader(
      'Content-Security-Policy',
      `default-src 'self'; ${scriptSrc}; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: blob:; connect-src 'self' ws: wss: https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`
    );

    const origin = req.headers.origin;
    res.setHeader('Vary', 'Origin');
    if (origin && isOriginAllowed(origin, req.headers.host)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Requested-With');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, PUT, DELETE, OPTIONS');
    }
    if (req.method === 'OPTIONS') {
      if (origin && !isOriginAllowed(origin, req.headers.host)) {
        res.status(403).end();
        return;
      }
      res.status(204).end();
      return;
    }

    if (req.path.startsWith('/api/') && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
      const fetchSite = String(req.headers['sec-fetch-site'] || '').trim().toLowerCase();
      if (fetchSite === 'cross-site') {
        res.status(403).json({ detail: 'CSRF verification failed: cross-site request blocked.' });
        return;
      }
      const checkOrigin = origin || (() => {
        const ref = req.headers.referer;
        if (!ref) return undefined;
        try {
          return new URL(ref).origin;
        } catch {
          return 'invalid-referer';
        }
      })();
      if (checkOrigin && !isOriginAllowed(checkOrigin, req.headers.host)) {
        res.status(403).json({ detail: 'CSRF verification failed: untrusted origin.' });
        return;
      }
      const hasSessionCookie = Boolean(parseCookies(req.headers.cookie)[SESSION_COOKIE_NAME]);
      const hasBearer = String(req.headers.authorization || '').toLowerCase().startsWith('bearer ');
      if (hasSessionCookie && !hasBearer && !checkOrigin && !req.headers['x-requested-with']) {
        res.status(403).json({ detail: 'CSRF verification failed: missing same-origin request header.' });
        return;
      }
    }
    next();
  });
  app.use('/api/', apiRateLimit);
  app.use(express.json({ limit: '20mb' }));

  async function runPreLoginChecks(
    req: Request,
    res: Response,
    mode: 'admin' | 'vcode' | 'setup',
    actorLabel: string
  ): Promise<{ ok: true; ip: string; device: string; startedAt: number } | { ok: false }> {
    const startedAt = Date.now();
    const ip = getClientIp(req);
    const device = parseUserAgent(req.headers['user-agent']);

    // 1. Pre-Auth IP Blocklist Check
    const ipBan = getActiveIpBan(ip);
    if (ipBan) {
      addSecurityLog(
        'login.blocked',
        actorLabel,
        ip,
        `Blocked by IP ban (${device}): ${ipBan.reason || 'no reason'}`
      );
      await constantResponseFloor(startedAt, 180);
      res.status(403).json({
        detail: `Your IP address has been banned.${ipBan.reason ? ` Reason: ${ipBan.reason}` : ''}`,
      });
      return { ok: false };
    }

    // 2. Maintenance Mode Check (V-Code logins)
    if (mode === 'vcode' && systemSettings.maintenanceMode) {
      addSecurityLog('login.blocked', actorLabel, ip, `Blocked by maintenance mode (${device}).`);
      res.status(503).json({
        detail: systemSettings.maintenanceMessage || 'Panel is in maintenance mode. Please try again later.',
      });
      return { ok: false };
    }

    // 3. Honeypot Trap (hidden field filled by automated bots)
    const hp = String(req.body?.hp_field || req.body?.website || req.body?.company || '').trim();
    if (hp) {
      const autoBan: IpBanRecord = {
        id: crypto.randomUUID(),
        ip,
        reason: 'Automated honeypot trigger during pre-login',
        createdAt: new Date().toISOString(),
        expiresAt: new Date(Date.now() + 30 * 60 * 1000).toISOString(),
      };
      ipBans.set(autoBan.id, autoBan);
      saveIpBans();
      addSecurityLog('login.blocked', actorLabel, ip, `Honeypot trap triggered (${device}). IP auto-blocked for 30m.`);
      await constantResponseFloor(startedAt, 220);
      res.status(403).json({ detail: 'Request rejected by pre-login protection.' });
      return { ok: false };
    }

    // 4. Rate Limiting (5 fails / 15m) + Progressive Delays / Lockout
    const throttle = checkPreAuthThrottle(ip);
    if (!throttle.ok) {
      await constantResponseFloor(startedAt, 120);
      res.setHeader('Retry-After', String(throttle.retryAfterSec));
      res.status(429).json({
        detail: throttle.message,
        retryAfter: throttle.retryAfterSec,
        locked: throttle.locked,
      });
      return { ok: false };
    }

    // 5. Human Verification (Cloudflare Turnstile or Server-Signed Single-Use Math Challenge)
    if (TURNSTILE_SITE_KEY && TURNSTILE_SECRET_KEY) {
      const tsToken = String(req.body?.turnstileToken || '').trim();
      const tsOk = await verifyTurnstileToken(tsToken, ip);
      if (!tsOk) {
        const fail = recordPreAuthFailure(ip, actorLabel, device);
        addSecurityLog('login.failed', actorLabel, ip, `Turnstile verification failed (${device}).`);
        await constantResponseFloor(startedAt, 180);
        res.status(fail.lockedOut ? 429 : 400).json({
          detail: fail.lockedOut
            ? 'Too many attempts. Try again in 15 minutes.'
            : 'Security verification failed. Please complete the check and try again.',
          retryAfter: fail.retryAfterSec,
        });
        return { ok: false };
      }
    } else {
      const chToken = String(req.body?.challengeToken || '').trim();
      const chAnswer = req.body?.challengeAnswer;
      const chOk = verifyAndConsumeMathChallenge(chToken, chAnswer, ip);
      if (!chOk) {
        const fail = recordPreAuthFailure(ip, actorLabel, device);
        addSecurityLog('login.failed', actorLabel, ip, `Pre-login challenge failed (${device}).`);
        await constantResponseFloor(startedAt, 180);
        res.status(fail.lockedOut ? 429 : 400).json({
          detail: fail.lockedOut
            ? 'Too many attempts. Try again in 15 minutes.'
            : 'Security verification incorrect or expired. Please solve the new challenge.',
          retryAfter: fail.retryAfterSec,
        });
        return { ok: false };
      }
    }

    return { ok: true, ip, device, startedAt };
  }

  // Public auth status & system banner
  app.get('/api/auth/status', (_req, res) => {
    res.json({
      configured: isAdminConfigured(),
      envManaged: Boolean(process.env.ADMIN_PASSWORD?.trim()),
      maintenanceMode: systemSettings.maintenanceMode,
      maintenanceMessage: systemSettings.maintenanceMessage,
      announcement: systemSettings.announcement,
      announcementLevel: systemSettings.announcementLevel,
      turnstileSiteKey: TURNSTILE_SITE_KEY && TURNSTILE_SECRET_KEY ? TURNSTILE_SITE_KEY : null,
    });
  });

  app.get('/api/auth/challenge', (req, res) => {
    const ip = getClientIp(req);
    const ch = createMathChallenge(ip);
    res.json({
      mode: TURNSTILE_SITE_KEY && TURNSTILE_SECRET_KEY ? 'turnstile' : 'math',
      turnstileSiteKey: TURNSTILE_SITE_KEY || null,
      ...ch,
    });
  });

  app.get('/api/system/banner', requireAuth, (_req, res) => {
    res.json({
      maintenanceMode: systemSettings.maintenanceMode,
      maintenanceMessage: systemSettings.maintenanceMessage,
      announcement: systemSettings.announcement,
      announcementLevel: systemSettings.announcementLevel,
    });
  });

  app.post('/api/auth/setup', async (req, res) => {
    if (isAdminConfigured()) {
      res.status(409).json({ detail: 'Admin account is already configured.' });
      return;
    }
    const email = String(req.body?.email || '').trim().toLowerCase();
    const pre = await runPreLoginChecks(req, res, 'setup', email || 'setup');
    if (!pre.ok) return;

    const password = String(req.body?.password || '');
    const remember = req.body?.remember !== false;
    if (!email.includes('@') || password.length < 8) {
      res.status(400).json({ detail: 'Provide a valid email and a password of at least 8 characters.' });
      return;
    }
    const { hash, salt } = hashPassword(password);
    claimedAdmin = { email, passwordHash: hash, salt };
    writeJsonFile(AUTH_STORE_FILE, claimedAdmin);
    resetPreAuthThrottle(pre.ip);
    const { session, token, maxAgeMs } = createSessionRecord({
      userId: 'admin',
      role: 'admin',
      vname: 'Admin',
      email,
      device: pre.device,
      ip: pre.ip,
      remembered: remember,
    });
    setSessionCookie(res, token, maxAgeMs, req);
    addSecurityLog('login.admin', email, pre.ip, `Initial admin setup completed (${pre.device}).`);
    res.status(201).json({
      ok: true,
      user: {
        id: 'admin',
        role: 'admin',
        displayName: email,
        email,
        sessionId: session.id,
        expiresAt: null,
        limits: null,
      },
    });
  });

  app.post('/api/auth/login', async (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const pre = await runPreLoginChecks(req, res, 'admin', email || 'unknown');
    if (!pre.ok) return;

    const password = String(req.body?.password || '');
    const remember = req.body?.remember !== false;
    const valid = verifyAdminCredentials(email, password);
    await constantResponseFloor(pre.startedAt, 180);

    if (!valid) {
      const fail = recordPreAuthFailure(pre.ip, email || 'unknown', pre.device);
      addSecurityLog('login.failed', email || 'unknown', pre.ip, `Failed admin login attempt (${pre.device}).`);
      res.status(fail.lockedOut ? 429 : 401).json({
        detail: fail.lockedOut ? 'Too many attempts. Try again in 15 minutes.' : 'Invalid credentials.',
        retryAfter: fail.retryAfterSec,
      });
      return;
    }

    resetPreAuthThrottle(pre.ip);
    if (admin2FaStore.enabled && (admin2FaStore.method === 'pin' ? Boolean(admin2FaStore.pinHash) : Boolean(admin2FaStore.totpSecretEnc))) {
      const pendingToken = createPending2FaToken(email, remember, pre.ip);
      addSecurityLog('login.admin', email, pre.ip, `Admin credentials passed; awaiting 2FA (${admin2FaStore.method.toUpperCase()}) (${pre.device}).`);
      res.json({
        ok: true,
        requires2fa: true,
        method: admin2FaStore.method,
        pendingToken,
      });
      return;
    }

    const { session, token, maxAgeMs } = createSessionRecord({
      userId: 'admin',
      role: 'admin',
      vname: 'Admin',
      email,
      device: pre.device,
      ip: pre.ip,
      remembered: remember,
    });
    setSessionCookie(res, token, maxAgeMs, req);
    addSecurityLog('login.admin', email, pre.ip, `Admin signed in (${session.sessionCode} • ${pre.device}).`);
    res.json({
      ok: true,
      user: {
        id: 'admin',
        role: 'admin',
        displayName: email,
        email,
        sessionId: session.id,
        expiresAt: null,
        limits: null,
      },
    });
  });

  app.post('/api/auth/verify-2fa', async (req, res) => {
    const startedAt = Date.now();
    const ip = getClientIp(req);
    const device = parseUserAgent(req.headers['user-agent']);

    const ipBan = getActiveIpBan(ip);
    if (ipBan) {
      await constantResponseFloor(startedAt, 180);
      res.status(403).json({ detail: `Your IP address has been banned.${ipBan.reason ? ` Reason: ${ipBan.reason}` : ''}` });
      return;
    }
    const throttle = checkPreAuthThrottle(ip);
    if (!throttle.ok) {
      await constantResponseFloor(startedAt, 120);
      res.setHeader('Retry-After', String(throttle.retryAfterSec));
      res.status(429).json({ detail: throttle.message, retryAfter: throttle.retryAfterSec, locked: throttle.locked });
      return;
    }

    const pendingToken = String(req.body?.pendingToken || '').trim();
    const code = String(req.body?.code || '').trim();
    const pending = verifyPending2FaToken(pendingToken, ip);
    if (!pending) {
      await constantResponseFloor(startedAt, 180);
      res.status(401).json({ detail: '2FA verification session expired. Please sign in again.' });
      return;
    }

    let ok2fa = false;
    if (admin2FaStore.totpSecretEnc && verifyTotpCode(decryptVCode(admin2FaStore.totpSecretEnc), code)) {
      ok2fa = true;
    } else if (admin2FaStore.pinHash && verifyPassword(code, admin2FaStore.pinSalt, admin2FaStore.pinHash)) {
      ok2fa = true;
    }
    await constantResponseFloor(startedAt, 180);

    if (!ok2fa) {
      const fail = recordPreAuthFailure(ip, pending.email, device);
      addSecurityLog('login.failed', pending.email, ip, `Invalid 2FA verification code (${device}).`);
      res.status(fail.lockedOut ? 429 : 401).json({
        detail: fail.lockedOut ? 'Too many attempts. Try again in 15 minutes.' : 'Invalid verification code.',
        retryAfter: fail.retryAfterSec,
      });
      return;
    }

    consumePending2FaToken(pending.jti, pending.exp);
    resetPreAuthThrottle(ip);
    const { session, token, maxAgeMs } = createSessionRecord({
      userId: 'admin',
      role: 'admin',
      vname: 'Admin',
      email: pending.email,
      device,
      ip,
      remembered: pending.remember,
    });
    setSessionCookie(res, token, maxAgeMs, req);
    addSecurityLog('login.admin', pending.email, ip, `Admin passed 2FA (${admin2FaStore.method.toUpperCase()}) (${session.sessionCode} • ${device}).`);
    res.json({
      ok: true,
      user: {
        id: 'admin',
        role: 'admin',
        displayName: pending.email,
        email: pending.email,
        sessionId: session.id,
        expiresAt: null,
        limits: null,
      },
    });
  });

  app.post('/api/auth/vcode-login', async (req, res) => {
    const vname = String(req.body?.vname || '').trim();
    const pre = await runPreLoginChecks(req, res, 'vcode', vname || 'unknown');
    if (!pre.ok) return;

    const vcode = String(req.body?.vcode || '').trim();
    const remember = req.body?.remember !== false;
    if (!vname || !vcode) {
      res.status(400).json({ detail: 'Enter both V-Name and V-Code.' });
      return;
    }

    const rec = Array.from(vcodes.values()).find((r) => constantTimeHmacEqual(r.vname.toLowerCase(), vname.toLowerCase()));
    // Always run scrypt verify against dummy hash when user not found so timing stays uniform
    const validSecret = rec
      ? verifyPassword(vcode, rec.vcodeSalt, rec.vcodeHash)
      : (() => {
          verifyPassword(vcode, '00112233445566778899aabbccddeeff', '00'.repeat(64));
          return false;
        })();

    await constantResponseFloor(pre.startedAt, 180);

    if (!rec || !validSecret) {
      const fail = recordPreAuthFailure(pre.ip, vname, pre.device);
      addSecurityLog('login.failed', vname, pre.ip, `Invalid V-Code credentials attempt (${pre.device}).`);
      res.status(fail.lockedOut ? 429 : 401).json({
        detail: fail.lockedOut ? 'Too many attempts. Try again in 15 minutes.' : 'Invalid credentials.',
        retryAfter: fail.retryAfterSec,
      });
      return;
    }

    if (isVCodeBanned(rec)) {
      addSecurityLog('login.blocked', rec.vname, pre.ip, `Banned user attempted login (${pre.device}): ${rec.banReason || 'no reason'}`);
      res.status(403).json({ detail: formatBanMessage(rec) });
      return;
    }
    if (!rec.enabled) {
      addSecurityLog('login.blocked', rec.vname, pre.ip, `Disabled V-Code attempted login (${pre.device}).`);
      res.status(403).json({ detail: 'This V-Code has been disabled by the administrator.' });
      return;
    }
    if (isVCodeExpired(rec)) {
      addSecurityLog('login.blocked', rec.vname, pre.ip, `Expired V-Code attempted login (${pre.device}).`);
      res.status(403).json({ detail: 'This V-Code has expired. Contact the administrator to extend validity.' });
      return;
    }

    resetPreAuthThrottle(pre.ip);
    rec.lastLoginAt = nowStamp();
    saveVCodes();
    const { session, token, maxAgeMs } = createSessionRecord({
      userId: rec.id,
      role: 'vuser',
      vname: rec.vname,
      device: pre.device,
      ip: pre.ip,
      remembered: remember,
    });
    setSessionCookie(res, token, maxAgeMs, req);
    addSecurityLog('login.vcode', rec.vname, pre.ip, `V-Code signed in (${session.sessionCode} • ${pre.device}).`, rec.id);
    const botsUsed = Array.from(bots.values()).filter((b) => b.ownerId === rec.id).length;
    res.json({
      ok: true,
      user: {
        id: rec.id,
        role: 'vuser',
        displayName: rec.vname,
        vname: rec.vname,
        sessionId: session.id,
        expiresAt: rec.expiresAt,
        botsUsed,
        limits: {
          maxBots: rec.maxBots,
          maxRamMb: rec.maxRamMb,
          maxCpuPercent: rec.maxCpuPercent,
          maxDiskMb: rec.maxDiskMb,
        },
      },
    });
  });

  app.post('/api/auth/logout', (req, res) => {
    const token = extractToken(req);
    if (token) {
      const verified = verifySession(token);
      if (verified.ok && verified.user.sessionId) {
        terminateSingleSession(verified.user.sessionId, 'User signed out');
      }
    }
    clearSessionCookie(res, req);
    res.json({ ok: true });
  });

  // --- Admin-only 2FA Management ---
  app.get('/api/admin/2fa', requireAuth, requireAdmin, (_req, res) => {
    res.json({
      enabled: admin2FaStore.enabled,
      method: admin2FaStore.method,
      hasTotpSecret: Boolean(admin2FaStore.totpSecretEnc),
      hasPin: Boolean(admin2FaStore.pinHash),
    });
  });

  app.post('/api/admin/2fa/totp/setup', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
    const secret = generateBase32Secret(20);
    const account = encodeURIComponent(req.authUser?.email || 'admin@spyhosting');
    const issuer = 'SpyHosting';
    const otpauthUri = `otpauth://totp/${issuer}:${account}?secret=${secret}&issuer=${issuer}&algorithm=SHA1&digits=6&period=30`;
    res.json({ secret, otpauthUri });
  });

  app.post('/api/admin/2fa/enable', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
    const method = req.body?.method === 'totp' ? 'totp' : 'pin';
    if (method === 'pin') {
      const pin = String(req.body?.pin || '').trim();
      if (!/^[a-zA-Z0-9]{4,16}$/.test(pin)) {
        res.status(400).json({ detail: 'Security PIN must be 4-16 letters or digits.' });
        return;
      }
      const { hash, salt } = hashPassword(pin);
      admin2FaStore.method = 'pin';
      admin2FaStore.pinHash = hash;
      admin2FaStore.pinSalt = salt;
      admin2FaStore.enabled = true;
      saveAdmin2Fa();
      addSecurityLog('settings.2fa', req.authUser!.displayName, getClientIp(req), 'Enabled Admin 2FA (Security PIN).');
      res.json({ enabled: true, method: 'pin', hasTotpSecret: Boolean(admin2FaStore.totpSecretEnc), hasPin: true });
      return;
    }

    const secret = String(req.body?.secret || '').trim().toUpperCase().replace(/[^A-Z2-7]/g, '');
    const code = String(req.body?.code || '').trim();
    const targetSecret = secret || (admin2FaStore.totpSecretEnc ? decryptVCode(admin2FaStore.totpSecretEnc) : '');
    if (!targetSecret || targetSecret.length < 16) {
      res.status(400).json({ detail: 'Generate a TOTP authenticator secret first.' });
      return;
    }
    if (!verifyTotpCode(targetSecret, code)) {
      res.status(400).json({ detail: 'Invalid 6-digit authenticator code. Check your device clock and try again.' });
      return;
    }
    admin2FaStore.method = 'totp';
    admin2FaStore.totpSecretEnc = encryptVCode(targetSecret);
    admin2FaStore.enabled = true;
    saveAdmin2Fa();
    addSecurityLog('settings.2fa', req.authUser!.displayName, getClientIp(req), 'Enabled Admin 2FA (Authenticator TOTP).');
    res.json({ enabled: true, method: 'totp', hasTotpSecret: true, hasPin: Boolean(admin2FaStore.pinHash) });
  });

  app.post('/api/admin/2fa/disable', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
    admin2FaStore.enabled = false;
    saveAdmin2Fa();
    addSecurityLog('settings.2fa', req.authUser!.displayName, getClientIp(req), 'Disabled Admin 2FA.');
    res.json({
      enabled: false,
      method: admin2FaStore.method,
      hasTotpSecret: Boolean(admin2FaStore.totpSecretEnc),
      hasPin: Boolean(admin2FaStore.pinHash),
    });
  });

  app.get('/api/auth/me', requireAuth, (req: AuthedRequest, res) => {
    const user = req.authUser!;
    const botsUsed = Array.from(bots.values()).filter((b) =>
      user.role === 'admin' ? true : b.ownerId === user.id
    ).length;
    res.json({ user: { ...user, botsUsed } });
  });

  // --- Admin-only V-Code management ---
  app.get('/api/admin/vcodes', requireAuth, requireAdmin, (_req, res) => {
    const items = Array.from(vcodes.values())
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map(serializeVCode);
    res.json({ vcodes: items });
  });

  app.post('/api/admin/vcodes', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
    const vname = String(req.body?.vname || '').trim();
    if (!VNAME_RE.test(vname)) {
      res.status(400).json({ detail: 'V-Name must be 2-48 chars: letters, digits, dot, underscore, or hyphen.' });
      return;
    }
    const exists = Array.from(vcodes.values()).some((r) => r.vname.toLowerCase() === vname.toLowerCase());
    if (exists) {
      res.status(409).json({ detail: 'A V-Code with this V-Name already exists.' });
      return;
    }
    const rawCode = String(req.body?.vcode || '').trim() || generateSecureVCode();
    if (rawCode.length < 4 || rawCode.length > 96) {
      res.status(400).json({ detail: 'V-Code must be between 4 and 96 characters.' });
      return;
    }
    const validityDaysRaw = req.body?.validityDays;
    const isUnlimited = validityDaysRaw === null || validityDaysRaw === '' || Number(validityDaysRaw) <= 0;
    const validityDays = isUnlimited ? null : Math.min(3650, Math.max(1, Number(validityDaysRaw)));
    const expiresAt = validityDays ? new Date(Date.now() + validityDays * 86400 * 1000).toISOString() : null;

    const maxBots = Math.min(1000, Math.max(1, Math.floor(Number(req.body?.maxBots ?? 1))));
    const maxRamMb = Math.min(65536, Math.max(64, Math.floor(Number(req.body?.maxRamMb ?? 512))));
    const maxCpuPercent = Math.min(1600, Math.max(10, Math.floor(Number(req.body?.maxCpuPercent ?? 100))));
    const maxDiskMb = Math.min(102400, Math.max(64, Math.floor(Number(req.body?.maxDiskMb ?? 1024))));
    const note = String(req.body?.note || '').trim().slice(0, 200);
    const autoStopOnExpiry = req.body?.autoStopOnExpiry !== false;

    const { hash, salt } = hashPassword(rawCode);
    const rec: VCodeRecord = {
      id: crypto.randomUUID(),
      vname,
      vcodeHash: hash,
      vcodeSalt: salt,
      vcodeEnc: encryptVCode(rawCode),
      note,
      enabled: true,
      autoStopOnExpiry,
      createdAt: new Date().toISOString(),
      expiresAt,
      maxBots,
      maxRamMb,
      maxCpuPercent,
      maxDiskMb,
      lastLoginAt: null,
      banned: false,
      banReason: '',
      bannedAt: null,
      banExpiresAt: null,
    };
    vcodes.set(rec.id, rec);
    saveVCodes();
    addSecurityLog('vcode.created', req.authUser!.displayName, getClientIp(req), `Created V-Code for ${vname}.`, vname);
    res.status(201).json({ item: serializeVCode(rec), plainCode: rawCode });
  });

  app.post('/api/admin/vcodes/:id/reveal', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
    const rec = vcodes.get(req.params.id);
    if (!rec) return void res.status(404).json({ detail: 'V-Code not found.' });
    addSecurityLog('vcode.revealed', req.authUser!.displayName, getClientIp(req), `Revealed V-Code secret for ${rec.vname}.`, rec.vname);
    res.json({ vcode: decryptVCode(rec.vcodeEnc) });
  });

  app.post('/api/admin/vcodes/:id/ban', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
    const rec = vcodes.get(req.params.id);
    if (!rec) return void res.status(404).json({ detail: 'V-Code not found.' });
    const reason = String(req.body?.reason || '').trim().slice(0, 240);
    const durationUnit = String(req.body?.durationUnit || 'permanent');
    const durationValue = Math.max(0, Number(req.body?.durationValue || 0));
    const stopBots = req.body?.stopBots !== false;

    let banExpiresAt: string | null = null;
    if (durationUnit === 'hours' && durationValue > 0) {
      banExpiresAt = new Date(Date.now() + Math.min(8760, durationValue) * 3600 * 1000).toISOString();
    } else if (durationUnit === 'days' && durationValue > 0) {
      banExpiresAt = new Date(Date.now() + Math.min(3650, durationValue) * 86400 * 1000).toISOString();
    }

    rec.banned = true;
    rec.banReason = reason;
    rec.bannedAt = new Date().toISOString();
    rec.banExpiresAt = banExpiresAt;
    saveVCodes();

    const killedSessions = terminateUserSessions(rec.id, formatBanMessage(rec));
    let stoppedBots = 0;
    if (stopBots) {
      for (const bot of bots.values()) {
        if (bot.ownerId === rec.id && bot.status === 'running') {
          stopLiveProcess(bot, 'stop', `Stopped automatically: user banned (${reason || 'no reason'}). Files preserved.`);
          stoppedBots += 1;
        }
      }
    }
    addSecurityLog(
      'vcode.banned',
      req.authUser!.displayName,
      getClientIp(req),
      `Banned ${rec.vname} (${banExpiresAt ? `until ${banExpiresAt}` : 'permanent'}). Killed ${killedSessions} session(s), stopped ${stoppedBots} bot(s).${reason ? ` Reason: ${reason}` : ''}`,
      rec.vname
    );
    res.json({ item: serializeVCode(rec), killedSessions, stoppedBots });
  });

  app.post('/api/admin/vcodes/:id/unban', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
    const rec = vcodes.get(req.params.id);
    if (!rec) return void res.status(404).json({ detail: 'V-Code not found.' });
    rec.banned = false;
    rec.banReason = '';
    rec.bannedAt = null;
    rec.banExpiresAt = null;
    saveVCodes();
    addSecurityLog('vcode.unbanned', req.authUser!.displayName, getClientIp(req), `Unbanned ${rec.vname}.`, rec.vname);
    res.json({ item: serializeVCode(rec) });
  });

  app.patch('/api/admin/vcodes/:id', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
    const rec = vcodes.get(req.params.id);
    if (!rec) return void res.status(404).json({ detail: 'V-Code not found.' });
    if (typeof req.body?.enabled === 'boolean') {
      rec.enabled = req.body.enabled;
      if (!rec.enabled) {
        terminateUserSessions(rec.id, 'This V-Code has been disabled by the administrator.');
        if (rec.autoStopOnExpiry) {
          for (const bot of bots.values()) {
            if (bot.ownerId === rec.id && bot.status === 'running') {
              stopLiveProcess(bot, 'stop', 'Stopped automatically: owner V-Code disabled by admin.');
            }
          }
        }
      }
    }
    if (typeof req.body?.autoStopOnExpiry === 'boolean') rec.autoStopOnExpiry = req.body.autoStopOnExpiry;
    if (typeof req.body?.note === 'string') rec.note = req.body.note.trim().slice(0, 200);
    if (req.body?.maxBots !== undefined) rec.maxBots = Math.min(1000, Math.max(1, Math.floor(Number(req.body.maxBots))));
    if (req.body?.maxRamMb !== undefined) rec.maxRamMb = Math.min(65536, Math.max(64, Math.floor(Number(req.body.maxRamMb))));
    if (req.body?.maxCpuPercent !== undefined) rec.maxCpuPercent = Math.min(1600, Math.max(10, Math.floor(Number(req.body.maxCpuPercent))));
    if (req.body?.maxDiskMb !== undefined) rec.maxDiskMb = Math.min(102400, Math.max(64, Math.floor(Number(req.body.maxDiskMb))));
    if (req.body?.setUnlimited === true) {
      rec.expiresAt = null;
    } else if (req.body?.extendDays !== undefined && Number(req.body.extendDays) > 0) {
      const days = Math.min(3650, Math.floor(Number(req.body.extendDays)));
      const base =
        rec.expiresAt && new Date(rec.expiresAt).getTime() > Date.now()
          ? new Date(rec.expiresAt).getTime()
          : Date.now();
      rec.expiresAt = new Date(base + days * 86400 * 1000).toISOString();
    } else if (req.body?.vcode && typeof req.body.vcode === 'string' && req.body.vcode.trim().length >= 4) {
      const nextCode = req.body.vcode.trim();
      const { hash, salt } = hashPassword(nextCode);
      rec.vcodeHash = hash;
      rec.vcodeSalt = salt;
      rec.vcodeEnc = encryptVCode(nextCode);
    }
    saveVCodes();
    addSecurityLog('vcode.updated', req.authUser!.displayName, getClientIp(req), `Updated V-Code settings for ${rec.vname}.`, rec.vname);
    res.json({ item: serializeVCode(rec) });
  });

  app.delete('/api/admin/vcodes/:id', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
    const rec = vcodes.get(req.params.id);
    if (!rec) return void res.status(404).json({ detail: 'V-Code not found.' });
    const deleteBots = req.query.deleteBots === 'true' || req.body?.deleteBots === true;
    terminateUserSessions(rec.id, 'This V-Code account has been removed.');
    for (const bot of Array.from(bots.values())) {
      if (bot.ownerId !== rec.id) continue;
      if (deleteBots) {
        stopLiveProcess(bot, 'kill');
        bots.delete(bot.id);
        const botDir = path.join(BOTS_ROOT, bot.id);
        const backupDir = path.join(BACKUPS_ROOT, bot.id);
        if (fs.existsSync(botDir)) fs.rmSync(botDir, { recursive: true, force: true });
        if (fs.existsSync(backupDir)) fs.rmSync(backupDir, { recursive: true, force: true });
      } else {
        stopLiveProcess(bot, 'stop', 'Owner V-Code removed; bot stopped and transferred to Admin.');
        bot.ownerId = 'admin';
        bot.ownerName = 'Admin';
      }
    }
    vcodes.delete(rec.id);
    saveVCodes();
    addSecurityLog('vcode.deleted', req.authUser!.displayName, getClientIp(req), `Deleted V-Code ${rec.vname} (deleteBots=${deleteBots}).`, rec.vname);
    res.status(204).end();
  });

  // --- Admin-only Active Sessions ---
  app.get('/api/admin/sessions', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
    const currentSid = req.authUser!.sessionId;
    const list = Array.from(activeSessions.values())
      .filter((s) => new Date(s.expiresAt).getTime() > Date.now())
      .sort((a, b) => b.lastActiveAt.localeCompare(a.lastActiveAt))
      .map((s) => ({
        id: s.id,
        sessionCode: s.sessionCode,
        userId: s.userId,
        role: s.role,
        vname: s.role === 'admin' ? s.email || 'Admin' : s.vname,
        device: s.device,
        ip: s.ip,
        loginAt: s.loginAt,
        lastActiveAt: s.lastActiveAt,
        expiresAt: s.expiresAt,
        remembered: s.remembered,
        current: s.id === currentSid,
      }));
    res.json({ sessions: list });
  });

  app.delete('/api/admin/sessions/:sessionId', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
    const target = activeSessions.get(req.params.sessionId);
    if (!target) return void res.status(404).json({ detail: 'Session not found.' });
    terminateSingleSession(target.id, 'Your session was terminated by the administrator.');
    addSecurityLog(
      'session.terminated',
      req.authUser!.displayName,
      getClientIp(req),
      `Terminated session ${target.sessionCode} for ${target.vname} (${target.ip}).`,
      target.vname
    );
    res.status(204).end();
  });

  app.post('/api/admin/sessions/terminate-user/:userId', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
    const count = terminateUserSessions(req.params.userId, 'All your sessions were terminated by the administrator.');
    addSecurityLog(
      'session.terminated_all',
      req.authUser!.displayName,
      getClientIp(req),
      `Terminated ${count} session(s) for user ${req.params.userId}.`
    );
    res.json({ terminated: count });
  });

  app.post('/api/admin/sessions/terminate-all', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
    const includeAdmins = req.body?.includeAdmins === true;
    const currentSid = req.authUser!.sessionId;
    let count = 0;
    for (const [sid, s] of Array.from(activeSessions.entries())) {
      if (sid === currentSid) continue;
      if (!includeAdmins && s.role === 'admin') continue;
      terminateSingleSession(sid, 'All sessions were terminated by the administrator.');
      count += 1;
    }
    addSecurityLog(
      'session.terminated_all',
      req.authUser!.displayName,
      getClientIp(req),
      `Terminated ${count} active session(s) (includeAdmins=${includeAdmins}).`
    );
    res.json({ terminated: count });
  });

  // --- Admin-only IP Ban List ---
  app.get('/api/admin/ip-bans', requireAuth, requireAdmin, (_req, res) => {
    res.json({ ipBans: Array.from(ipBans.values()).sort((a, b) => b.createdAt.localeCompare(a.createdAt)), enabled: systemSettings.ipBanEnabled });
  });

  app.post('/api/admin/ip-bans', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
    const ip = String(req.body?.ip || '').trim();
    if (!ip || ip.length > 64 || !/^[0-9a-fA-F.:]+$/.test(ip)) {
      res.status(400).json({ detail: 'Enter a valid IPv4 or IPv6 address.' });
      return;
    }
    const reason = String(req.body?.reason || '').trim().slice(0, 200);
    const hours = Number(req.body?.hours || 0);
    const rec: IpBanRecord = {
      id: crypto.randomUUID(),
      ip,
      reason,
      createdAt: new Date().toISOString(),
      expiresAt: hours > 0 ? new Date(Date.now() + hours * 3600 * 1000).toISOString() : null,
    };
    ipBans.set(rec.id, rec);
    saveIpBans();
    // Kick any vuser sessions currently on that IP
    for (const [sid, s] of Array.from(activeSessions.entries())) {
      if (s.role === 'vuser' && s.ip === ip) {
        terminateSingleSession(sid, `Your IP address has been banned.${reason ? ` Reason: ${reason}` : ''}`);
      }
    }
    addSecurityLog('ip.banned', req.authUser!.displayName, getClientIp(req), `Banned IP ${ip}.${reason ? ` Reason: ${reason}` : ''}`, ip);
    res.status(201).json({ item: rec });
  });

  app.delete('/api/admin/ip-bans/:id', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
    const rec = ipBans.get(req.params.id);
    if (!rec) return void res.status(404).json({ detail: 'IP ban not found.' });
    ipBans.delete(rec.id);
    saveIpBans();
    addSecurityLog('ip.unbanned', req.authUser!.displayName, getClientIp(req), `Unbanned IP ${rec.ip}.`, rec.ip);
    res.status(204).end();
  });

  // --- Admin-only System Settings & Storage Cleanup ---
  app.get('/api/admin/settings', requireAuth, requireAdmin, (_req, res) => {
    res.json({ settings: systemSettings });
  });

  app.patch('/api/admin/settings', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
    if (typeof req.body?.maintenanceMode === 'boolean' && req.body.maintenanceMode !== systemSettings.maintenanceMode) {
      systemSettings.maintenanceMode = req.body.maintenanceMode;
      addSecurityLog(
        'settings.maintenance',
        req.authUser!.displayName,
        getClientIp(req),
        `Maintenance mode turned ${systemSettings.maintenanceMode ? 'ON' : 'OFF'}.`
      );
    }
    if (typeof req.body?.maintenanceMessage === 'string') {
      systemSettings.maintenanceMessage = req.body.maintenanceMessage.trim().slice(0, 260);
    }
    if (typeof req.body?.announcement === 'string' && req.body.announcement !== systemSettings.announcement) {
      systemSettings.announcement = req.body.announcement.trim().slice(0, 300);
      addSecurityLog(
        'settings.announcement',
        req.authUser!.displayName,
        getClientIp(req),
        systemSettings.announcement ? `Posted announcement: ${systemSettings.announcement}` : 'Cleared announcement banner.'
      );
    }
    if (['info', 'warn', 'critical'].includes(req.body?.announcementLevel)) {
      systemSettings.announcementLevel = req.body.announcementLevel;
    }
    if (typeof req.body?.ipBanEnabled === 'boolean') {
      systemSettings.ipBanEnabled = req.body.ipBanEnabled;
    }
    if (typeof req.body?.autoCleanupEnabled === 'boolean') {
      systemSettings.autoCleanupEnabled = req.body.autoCleanupEnabled;
    }
    if (req.body?.cleanupIntervalHours !== undefined) {
      systemSettings.cleanupIntervalHours = Math.min(168, Math.max(1, Math.floor(Number(req.body.cleanupIntervalHours) || 6)));
    }
    if (req.body?.backupRetentionDays !== undefined) {
      systemSettings.backupRetentionDays = Math.min(365, Math.max(1, Math.floor(Number(req.body.backupRetentionDays) || 14)));
    }
    saveSettings();
    res.json({ settings: systemSettings });
  });

  app.post('/api/admin/cleanup/run', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
    const result = runStorageCleanup(req.authUser!.displayName);
    res.json({ ...result, settings: systemSettings });
  });

  // --- Admin-only Security Audit Logs ---
  app.get('/api/admin/audit', requireAuth, requireAdmin, (req, res) => {
    const type = String(req.query.type || '').trim();
    const q = String(req.query.q || '').trim().toLowerCase();
    const filtered = securityAudit.filter((entry) => {
      if (type && type !== 'all' && !entry.type.startsWith(type)) return false;
      if (
        q &&
        !entry.actor.toLowerCase().includes(q) &&
        !entry.detail.toLowerCase().includes(q) &&
        !entry.ip.toLowerCase().includes(q) &&
        !(entry.target || '').toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
    res.json({ audit: filtered.slice(0, 250) });
  });

  // --- Protected Bot Hosting Panel API (Alerts only, zero console spam) ---
  app.get('/api/activity', requireAuth, (req: AuthedRequest, res) => {
    const user = req.authUser!;
    if (user.role === 'admin') {
      res.json({ activity: activityFeed });
      return;
    }
    const ownedIds = new Set(Array.from(bots.values()).filter((b) => b.ownerId === user.id).map((b) => b.id));
    res.json({ activity: activityFeed.filter((a) => a.ownerId === user.id || ownedIds.has(a.botId)) });
  });

  app.post('/api/activity/clear', requireAuth, (req: AuthedRequest, res) => {
    const user = req.authUser!;
    if (user.role === 'admin') {
      activityFeed.length = 0;
      res.json({ ok: true });
      return;
    }
    const ownedIds = new Set(Array.from(bots.values()).filter((b) => b.ownerId === user.id).map((b) => b.id));
    for (let i = activityFeed.length - 1; i >= 0; i -= 1) {
      const a = activityFeed[i];
      if (a.ownerId === user.id || ownedIds.has(a.botId)) {
        activityFeed.splice(i, 1);
      }
    }
    res.json({ ok: true });
  });

  app.get('/api/bots', requireAuth, (req: AuthedRequest, res) => {
    const user = req.authUser!;
    const visible = Array.from(bots.values()).filter((b) => user.role === 'admin' || b.ownerId === user.id);
    res.json({ bots: visible.map(serializeBot) });
  });

  app.post('/api/bots', requireAuth, (req: AuthedRequest, res) => {
    const user = req.authUser!;
    const name = String(req.body?.name || '').trim();
    if (!BOT_NAME_RE.test(name)) {
      res.status(400).json({ detail: 'Bot name must be 2-64 chars: letters, digits, dot, underscore, or hyphen.' });
      return;
    }
    const id = crypto.randomUUID();
    const runtime: 'python' | 'node' = req.body?.runtime === 'node' ? 'node' : 'python';
    const defaultVersion = runtime === 'node' ? '20' : '3.12';
    const allowedVersions = runtime === 'node' ? ['18', '20', '22'] : ['3.10', '3.11', '3.12'];
    const reqVer = String(req.body?.runtimeVersion || defaultVersion);
    const runtimeVersion = allowedVersions.includes(reqVer) ? reqVer : defaultVersion;
    const defaultEntry = runtime === 'node' ? 'index.js' : 'main.py';
    const entrypoint = String(req.body?.entrypoint || defaultEntry).trim() || defaultEntry;
    const startCommand = String(req.body?.startCommand || (runtime === 'node' ? `node ${entrypoint}` : `python3 ${entrypoint}`)).trim();

    const cpuLimit = Math.max(5, Math.floor(Number(req.body?.cpuLimit ?? 80)));
    const ramLimit = Math.max(32, Math.floor(Number(req.body?.ramLimit ?? 256)));
    const diskLimitMb = Math.max(64, Math.floor(Number(req.body?.diskLimitMb ?? 1024)));

    if (user.role === 'vuser' && user.limits) {
      const ownedCount = Array.from(bots.values()).filter((b) => b.ownerId === user.id).length;
      if (ownedCount >= user.limits.maxBots) {
        res.status(403).json({ detail: `Bot limit reached (${ownedCount}/${user.limits.maxBots}). Contact Admin to upgrade.` });
        return;
      }
      if (ramLimit > user.limits.maxRamMb) {
        res.status(400).json({ detail: `RAM limit exceeds your allowed maximum (${user.limits.maxRamMb} MB).` });
        return;
      }
      if (cpuLimit > user.limits.maxCpuPercent) {
        res.status(400).json({ detail: `CPU limit exceeds your allowed maximum (${user.limits.maxCpuPercent}%).` });
        return;
      }
      if (diskLimitMb > user.limits.maxDiskMb) {
        res.status(400).json({ detail: `Disk quota exceeds your allowed maximum (${user.limits.maxDiskMb} MB).` });
        return;
      }
    }
    try {
      const botRoot = path.join(BOTS_ROOT, id);
      getSafePath(botRoot, entrypoint);
      const cmdCheck = validateAndBuildStartCommand(runtime, botRoot, startCommand, entrypoint);
      void cmdCheck;
    } catch (err) {
      res.status(400).json({ detail: scrubError(err, 'Invalid entrypoint or start command.') });
      return;
    }
    const gitUrlRaw = typeof req.body?.gitUrl === 'string' ? req.body.gitUrl.trim() : '';
    if (gitUrlRaw && !/^https:\/\/[^\s"'`<>]{3,300}$/i.test(gitUrlRaw)) {
      res.status(400).json({ detail: 'Git repository URL must start with https:// and contain no shell characters.' });
      return;
    }

    const cronStart = String(req.body?.cronStart || '').trim();
    const cronStop = String(req.body?.cronStop || '').trim();
    if ((cronStart && !isValidCronExpression(cronStart)) || (cronStop && !isValidCronExpression(cronStop))) {
      res.status(400).json({ detail: 'Cron expressions must have 5 valid cron fields (e.g. 0 8 * * *).' });
      return;
    }

    const zipData = typeof req.body?.zipData === 'string' ? req.body.zipData : '';
    if (zipData && zipData.length > Math.ceil((MAX_ZIP_EXTRACT_BYTES * 4) / 3) + 64) {
      res.status(413).json({ detail: 'Uploaded ZIP payload exceeds maximum size limit.' });
      return;
    }

    const usedPorts = new Set<number>();
    for (const b of bots.values()) for (const p of b.ports) usedPorts.add(p.external);
    let allocatedPort = 25571;
    while (usedPorts.has(allocatedPort)) allocatedPort += 1;

    const bot: BotRecord = {
      id,
      ownerId: user.id,
      ownerName: user.role === 'admin' ? 'Admin' : user.displayName,
      name,
      description: String(req.body?.description || '').trim().slice(0, 240),
      runtime,
      runtimeVersion,
      entrypoint,
      startCommand,
      autoInstall: req.body?.autoInstall !== false,
      startOnBoot: Boolean(req.body?.startOnBoot),
      status: 'stopped',
      createdAt: new Date().toISOString(),
      startedAt: null,
      autoRestart: req.body?.autoRestart !== false,
      maxRestarts: Math.min(100, Math.max(0, Number(req.body?.maxRestarts ?? 10))),
      cpuLimit,
      ramLimit,
      diskLimitMb,
      restartCount: 0,
      lastExitCode: null,
      lastExitReason: null,
      crashLoop: false,
      cronStart,
      cronStop,
      cpuPercent: 0,
      ramMb: 0,
      netInBytes: 0,
      netOutBytes: 0,
      env: {},
      logs: [],
      schedules: [],
      ports: [{ id: nextPortId++, internal: allocatedPort, external: allocatedPort, protocol: 'HTTP', subdomain: '', primary: true }],
      backups: [],
      auditLog: [],
      statsHistory: [],
      sftpPassword: crypto.randomBytes(9).toString('base64url'),
      crashTimestamps: [],
      nextRestartAt: null,
      tickCount: 0,
      pid: null,
      stoppingIntentional: false,
    };
    bots.set(id, bot);
    const botDir = path.join(BOTS_ROOT, id);
    fs.mkdirSync(botDir, { recursive: true });

    const gitUrl = gitUrlRaw;
    if (zipData) {
      try {
        const zip = new AdmZip(Buffer.from(zipData, 'base64'));
        const limitBytes = Math.min(MAX_DISK_BYTES, diskLimitMb * 1024 * 1024);
        const extracted = extractZipSafe(zip, botDir, limitBytes);
        pushLog(bot, `Extracted ${extracted.length} file(s) from uploaded ZIP archive.`, 'SYSTEM');
      } catch (err) {
        pushLog(bot, `Could not extract uploaded ZIP archive: ${scrubError(err, 'Invalid ZIP archive')}`, 'ERROR');
      }
    }
    if (gitUrl) {
      pushLog(bot, `Configured Git source remote: ${gitUrl}`, 'SYSTEM');
      addAudit(bot, 'source.git_linked', 'Linked Git repository URL.', user.displayName);
    }
    addAudit(bot, 'workspace.created', `Created isolated ${runtime} ${runtimeVersion} workspace on port ${allocatedPort}.`, user.displayName);
    addSecurityLog('bot.created', user.displayName, getClientIp(req), `Created bot "${name}" (${runtime} ${runtimeVersion}).`, name);
    pushLog(bot, `Created isolated workspace /bots/${id}/ (${runtime} ${runtimeVersion})`, 'SYSTEM');
    saveBots();
    res.status(201).json(serializeBot(bot));
  });

  app.get('/api/bots/:id', requireAuth, (req: AuthedRequest, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    res.json(serializeBot(bot));
  });

  app.patch('/api/bots/:id', requireAuth, (req: AuthedRequest, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const user = req.authUser!;
    if (typeof req.body?.name === 'string') {
      const n = req.body.name.trim();
      if (!BOT_NAME_RE.test(n)) {
        res.status(400).json({ detail: 'Invalid bot name.' });
        return;
      }
      bot.name = n;
    }
    if (typeof req.body?.description === 'string') bot.description = req.body.description.trim().slice(0, 240);
    if (req.body?.runtime === 'python' || req.body?.runtime === 'node') bot.runtime = req.body.runtime;
    if (typeof req.body?.runtimeVersion === 'string') {
      const allowed = bot.runtime === 'node' ? ['18', '20', '22'] : ['3.10', '3.11', '3.12'];
      if (allowed.includes(req.body.runtimeVersion)) bot.runtimeVersion = req.body.runtimeVersion;
    }
    if (typeof req.body?.entrypoint === 'string') {
      try {
        getSafePath(path.join(BOTS_ROOT, bot.id), req.body.entrypoint.trim());
        bot.entrypoint = req.body.entrypoint.trim();
      } catch (err) {
        res.status(400).json({ detail: scrubError(err, 'Invalid entrypoint path.') });
        return;
      }
    }
    if (typeof req.body?.startCommand === 'string' && req.body.startCommand.trim()) {
      const candidate = req.body.startCommand.trim().slice(0, 256);
      try {
        validateAndBuildStartCommand(bot.runtime, path.join(BOTS_ROOT, bot.id), candidate, bot.entrypoint);
        bot.startCommand = candidate;
      } catch (err) {
        res.status(400).json({ detail: scrubError(err, 'Invalid start command.') });
        return;
      }
    }
    if (typeof req.body?.autoInstall === 'boolean') bot.autoInstall = req.body.autoInstall;
    if (typeof req.body?.startOnBoot === 'boolean') bot.startOnBoot = req.body.startOnBoot;
    if (typeof req.body?.autoRestart === 'boolean') bot.autoRestart = req.body.autoRestart;
    if (req.body?.maxRestarts !== undefined) bot.maxRestarts = Math.min(100, Math.max(0, Number(req.body.maxRestarts)));
    if (req.body?.cpuLimit !== undefined) {
      const nextCpu = Math.max(5, Math.floor(Number(req.body.cpuLimit)));
      if (user.role === 'vuser' && user.limits && nextCpu > user.limits.maxCpuPercent) {
        return void res.status(400).json({ detail: `CPU limit exceeds your maximum (${user.limits.maxCpuPercent}%).` });
      }
      bot.cpuLimit = nextCpu;
    }
    if (req.body?.ramLimit !== undefined) {
      const nextRam = Math.max(32, Math.floor(Number(req.body.ramLimit)));
      if (user.role === 'vuser' && user.limits && nextRam > user.limits.maxRamMb) {
        return void res.status(400).json({ detail: `RAM limit exceeds your maximum (${user.limits.maxRamMb} MB).` });
      }
      bot.ramLimit = nextRam;
    }
    if (req.body?.diskLimitMb !== undefined) {
      const nextDisk = Math.max(64, Math.floor(Number(req.body.diskLimitMb)));
      if (user.role === 'vuser' && user.limits && nextDisk > user.limits.maxDiskMb) {
        return void res.status(400).json({ detail: `Disk quota exceeds your maximum (${user.limits.maxDiskMb} MB).` });
      }
      bot.diskLimitMb = nextDisk;
    }
    if (typeof req.body?.cronStart === 'string') {
      const nextCronStart = req.body.cronStart.trim();
      if (nextCronStart && !isValidCronExpression(nextCronStart)) {
        return void res.status(400).json({ detail: 'Invalid cronStart expression.' });
      }
      bot.cronStart = nextCronStart;
    }
    if (typeof req.body?.cronStop === 'string') {
      const nextCronStop = req.body.cronStop.trim();
      if (nextCronStop && !isValidCronExpression(nextCronStop)) {
        return void res.status(400).json({ detail: 'Invalid cronStop expression.' });
      }
      bot.cronStop = nextCronStop;
    }
    addAudit(bot, 'settings.updated', `Updated workspace configuration (${bot.runtime} ${bot.runtimeVersion}).`, user.displayName);
    saveBots();
    res.json(serializeBot(bot));
  });

  app.delete('/api/bots/:id', requireAuth, (req: AuthedRequest, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    stopLiveProcess(bot, 'kill');
    bots.delete(bot.id);
    const botDir = path.join(BOTS_ROOT, bot.id);
    const backupDir = path.join(BACKUPS_ROOT, bot.id);
    if (fs.existsSync(botDir)) fs.rmSync(botDir, { recursive: true, force: true });
    if (fs.existsSync(backupDir)) fs.rmSync(backupDir, { recursive: true, force: true });
    addSecurityLog('bot.deleted', req.authUser!.displayName, getClientIp(req), `Deleted bot "${bot.name}".`, bot.name);
    saveBots();
    res.status(204).end();
  });

  app.post('/api/bots/:id/start', requireAuth, async (req: AuthedRequest, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const user = req.authUser!;
    if (liveProcs.has(bot.id)) return void res.status(409).json({ detail: 'Bot is already running.' });
    if (user.role === 'vuser' && user.limits) {
      if (bot.ramLimit > user.limits.maxRamMb || bot.cpuLimit > user.limits.maxCpuPercent || bot.diskLimitMb > user.limits.maxDiskMb) {
        return void res.status(403).json({ detail: 'Bot limits exceed your current V-Code quota. Lower resource settings or contact Admin.' });
      }
    }
    const result = await startLiveBot(bot, user.displayName);
    if (!result.ok) {
      return void res.status(500).json({ detail: result.error || 'Failed to start process.', bot: serializeBot(bot) });
    }
    res.json(serializeBot(bot));
  });

  app.post('/api/bots/:id/stop', requireAuth, (req: AuthedRequest, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    stopLiveProcess(bot, 'stop');
    saveBots();
    res.json(serializeBot(bot));
  });

  app.post('/api/bots/:id/kill', requireAuth, (req: AuthedRequest, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    stopLiveProcess(bot, 'kill');
    saveBots();
    res.json(serializeBot(bot));
  });

  app.post('/api/bots/:id/restart', requireAuth, async (req: AuthedRequest, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const user = req.authUser!;
    if (liveProcs.has(bot.id)) {
      stopLiveProcess(bot, 'stop', 'Restarting bot process...');
      await new Promise((r) => setTimeout(r, 600));
      if (liveProcs.has(bot.id)) stopLiveProcess(bot, 'kill');
      await new Promise((r) => setTimeout(r, 250));
    }
    const result = await startLiveBot(bot, user.displayName);
    if (!result.ok) {
      return void res.status(500).json({ detail: result.error || 'Failed to restart process.' });
    }
    res.json(serializeBot(bot));
  });

  app.post('/api/bots/:id/simulate-crash', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    stopLiveProcess(bot, 'kill', 'Simulated crash triggered (SIGKILL, exit code 137).');
    triggerCrash(bot, 137, 'Exit Code 137 - Out of Memory / Simulated SIGKILL');
    saveBots();
    res.json(serializeBot(bot));
  });

  // Env vars (returns BOTH `env` and `items` for compatibility)
  app.get('/api/bots/:id/env', requireAuth, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const items = Object.entries(bot.env)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([key, value]) => ({ key, maskedValue: maskValue(value) }));
    res.json({ env: items, items });
  });

  app.post('/api/bots/:id/env', requireAuth, (req: AuthedRequest, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const key = String(req.body?.key || '').trim();
    const value = String(req.body?.value ?? '');
    if (!ENV_KEY_RE.test(key)) {
      return void res.status(400).json({ detail: 'Key must match ^[A-Z_][A-Z0-9_]{0,127}$.' });
    }
    if (BLOCKED_ENV_KEYS.has(key.toUpperCase())) {
      return void res.status(400).json({ detail: `Environment key "${key}" is reserved by the runtime sandbox.` });
    }
    if (value.includes('\0') || value.length > 32768) {
      return void res.status(400).json({ detail: 'Invalid environment variable value.' });
    }
    bot.env[key] = value;
    saveBots();
    addAudit(bot, 'env.updated', `Updated env var ${key}.`, req.authUser!.displayName);
    pushLog(bot, `Updated env var ${key} (value hidden). Restart bot to apply.`, 'SYSTEM');
    res.json({ key, maskedValue: maskValue(value) });
  });

  app.get('/api/bots/:id/env/:key/reveal', requireAuth, (req: AuthedRequest, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    if (!(req.params.key in bot.env)) return void res.status(404).json({ detail: 'Env var not found.' });
    addAudit(bot, 'env.revealed', `Revealed env var ${req.params.key}.`, req.authUser!.displayName);
    addSecurityLog('env.revealed', req.authUser!.displayName, getClientIp(req), `Revealed env var ${req.params.key} for bot "${bot.name}".`, bot.name);
    res.json({ key: req.params.key, value: bot.env[req.params.key] });
  });

  app.delete('/api/bots/:id/env/:key', requireAuth, (req: AuthedRequest, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    delete bot.env[req.params.key];
    saveBots();
    addAudit(bot, 'env.deleted', `Deleted env var ${req.params.key}.`, req.authUser!.displayName);
    res.status(204).end();
  });

  app.get('/api/bots/:id/schedules', requireAuth, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    res.json({ schedules: bot.schedules });
  });

  app.post('/api/bots/:id/schedules', requireAuth, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const action = String(req.body?.action || '').toLowerCase();
    const cron = String(req.body?.cron || '').trim();
    const name = String(req.body?.name || `${action} job`).trim().slice(0, 64);
    const command = String(req.body?.command || '').trim().slice(0, 200);
    if (!['start', 'stop', 'restart', 'backup', 'command'].includes(action)) {
      return void res.status(400).json({ detail: 'Action must be start, stop, restart, backup, or command.' });
    }
    if (!isValidCronExpression(cron)) {
      return void res.status(400).json({ detail: 'Cron must have 5 valid fields (e.g. 0 8 * * *).' });
    }
    const item: ScheduleItem = {
      id: nextScheduleId++,
      name,
      action: action as ScheduleItem['action'],
      cron,
      command,
      enabled: true,
      lastRunAt: null,
    };
    bot.schedules.push(item);
    saveBots();
    addAudit(bot, 'schedule.created', `Added schedule "${name}" (${action}, ${cron}).`);
    pushLog(bot, `Added schedule: ${name} (${action}, ${cron})`, 'SYSTEM');
    res.status(201).json(item);
  });

  app.patch('/api/bots/:id/schedules/:scheduleId', requireAuth, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const item = bot.schedules.find((s) => s.id === Number(req.params.scheduleId));
    if (!item) return void res.status(404).json({ detail: 'Schedule not found.' });
    item.enabled = Boolean(req.body?.enabled);
    saveBots();
    res.json(item);
  });

  app.delete('/api/bots/:id/schedules/:scheduleId', requireAuth, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    bot.schedules = bot.schedules.filter((s) => s.id !== Number(req.params.scheduleId));
    saveBots();
    addAudit(bot, 'schedule.deleted', `Removed schedule #${req.params.scheduleId}.`);
    res.status(204).end();
  });

  app.post('/api/bots/:id/schedules/:scheduleId/run', requireAuth, async (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const item = bot.schedules.find((s) => s.id === Number(req.params.scheduleId));
    if (!item) return void res.status(404).json({ detail: 'Schedule not found.' });
    item.lastRunAt = nowStamp();
    if (item.action === 'start') {
      await startLiveBot(bot, `schedule:${item.name}`);
    } else if (item.action === 'stop') {
      stopLiveProcess(bot, 'stop', `[Schedule: ${item.name}] Stopping process.`);
    } else if (item.action === 'restart') {
      stopLiveProcess(bot, 'stop', `[Schedule: ${item.name}] Restarting process.`);
      await new Promise((r) => setTimeout(r, 400));
      await startLiveBot(bot, `schedule:${item.name}`);
    } else if (item.action === 'backup') {
      const snap = createBackupSnapshot(bot, `sched-${item.name}`);
      pushLog(bot, `[Schedule: ${item.name}] Created verified backup ${snap.name} (${snap.fileCount} files).`, 'SYSTEM');
    } else if (item.action === 'command') {
      const proc = liveProcs.get(bot.id);
      if (proc && proc.stdin && !proc.stdin.destroyed && item.command) {
        proc.stdin.write(`${item.command}\n`);
        pushLog(bot, `[Schedule: ${item.name}] Sent stdin: ${item.command}`, 'SYSTEM');
      } else {
        pushLog(bot, `[Schedule: ${item.name}] Cannot send command — bot process is not running.`, 'WARN');
      }
    }
    addAudit(bot, 'schedule.executed', `Triggered task "${item.name}" (${item.action}).`);
    res.json({ schedule: item, bot: serializeBot(bot) });
  });

  // REAL stdin console input forwarded straight to the running child process
  app.post('/api/bots/:id/stdin', requireAuth, (req: AuthedRequest, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const command = String(req.body?.command || '');
    if (!command.trim()) return void res.status(400).json({ detail: 'Command cannot be empty.' });
    pushLog(bot, `> ${command}`, 'SYSTEM');
    const proc = liveProcs.get(bot.id);
    if (!proc || !proc.stdin || proc.stdin.destroyed || proc.exitCode !== null) {
      pushLog(bot, 'Process is not running — cannot send stdin. Start the bot first.', 'ERROR');
      return void res.status(409).json({ detail: 'Bot process is not running. Start the bot first.' });
    }
    try {
      proc.stdin.write(`${command}\n`);
      addAudit(bot, 'console.stdin', 'Dispatched live stdin to process.', req.authUser!.displayName);
      res.json({ ok: true });
    } catch (err) {
      const msg = scrubError(err, 'Failed to write to process stdin.');
      pushLog(bot, msg, 'ERROR');
      res.status(500).json({ detail: msg });
    }
  });

  // Reinstall isolated environment without deleting source files
  app.post('/api/bots/:id/reinstall', requireAuth, async (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    stopLiveProcess(bot, 'stop', 'Stopping bot for environment reinstall...');
    const botDir = path.join(BOTS_ROOT, bot.id);
    const envDir = path.join(botDir, bot.runtime === 'node' ? 'node_modules' : '.venv');
    if (fs.existsSync(envDir)) {
      fs.rmSync(envDir, { recursive: true, force: true });
      pushLog(bot, `Cleared isolated ${bot.runtime === 'node' ? 'node_modules' : '.venv'} (source files preserved).`, 'SYSTEM');
    }
    const resInstall = await installBotDependencies(bot);
    addAudit(bot, 'env.reinstalled', `Reinstall finished (exitCode=${resInstall.exitCode}).`);
    res.json(serializeBot(bot));
  });

  // SFTP credentials rotation
  app.post('/api/bots/:id/sftp/reset', requireAuth, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    bot.sftpPassword = crypto.randomBytes(12).toString('base64url');
    addAudit(bot, 'sftp.password_reset', 'Rotated bot-scoped SFTP password.');
    saveBots();
    res.json({
      host: PUBLIC_HOST,
      port: 2022,
      username: `bot_${bot.id.slice(0, 8)}`,
      password: bot.sftpPassword,
      passwordMasked: maskValue(bot.sftpPassword),
    });
  });

  // requirements.txt status, download & generation (symlink-safe via getSafePath)
  app.get('/api/bots/:id/requirements/status', requireAuth, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    try {
      const reqPath = getSafePath(path.join(BOTS_ROOT, bot.id), 'requirements.txt');
      if (!fs.existsSync(reqPath)) {
        return void res.json({ exists: false, sizeBytes: 0, lineCount: 0, path: 'requirements.txt' });
      }
      const lstat = fs.lstatSync(reqPath);
      if (lstat.isSymbolicLink() || !lstat.isFile()) {
        return void res.status(400).json({ detail: 'Unsafe requirements.txt path.' });
      }
      const content = fs.readFileSync(reqPath, 'utf8');
      const lines = content.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith('#'));
      res.json({
        exists: true,
        sizeBytes: lstat.size,
        lineCount: lines.length,
        path: 'requirements.txt',
      });
    } catch (err) {
      res.status(400).json({ detail: scrubError(err, 'Invalid requirements.txt path.') });
    }
  });

  app.get('/api/bots/:id/requirements/download', requireAuth, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    try {
      const reqPath = getSafePath(path.join(BOTS_ROOT, bot.id), 'requirements.txt');
      if (!fs.existsSync(reqPath)) {
        return void res.status(404).json({ detail: 'requirements.txt does not exist in this bot workspace.' });
      }
      const lstat = fs.lstatSync(reqPath);
      if (lstat.isSymbolicLink() || !lstat.isFile()) {
        return void res.status(400).json({ detail: 'Unsafe requirements.txt path.' });
      }
      res.download(reqPath, `${bot.name}-requirements.txt`);
    } catch (err) {
      res.status(400).json({ detail: scrubError(err, 'Invalid requirements.txt path.') });
    }
  });

  app.post('/api/bots/:id/requirements/generate', requireAuth, async (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const botDir = path.join(BOTS_ROOT, bot.id);
    const saveToFile = req.body?.save !== false;

    let lines: string[] = [];
    const scanned = scanBotInstalledPackages(bot);
    if (scanned.length > 0) {
      lines = scanned.map((p) => `${p.name}==${p.version}`);
    } else {
      // Try venv pip freeze if available
      const venvPip = path.join(botDir, '.venv', 'bin', 'pip');
      if (fs.existsSync(venvPip)) {
        const freezeRes = await runCommandInWorkspace(bot, venvPip, ['freeze']);
        if (freezeRes.exitCode === 0 && freezeRes.stdout.trim()) {
          lines = freezeRes.stdout
            .split(/\r?\n/)
            .map((l) => l.trim())
            .filter(Boolean);
        }
      }
    }

    // Fallback: inspect Python source imports if no installed packages found yet
    if (lines.length === 0) {
      const stdlib = new Set([
        'os', 'sys', 'json', 'time', 'math', 're', 'random', 'datetime', 'pathlib',
        'asyncio', 'logging', 'typing', 'subprocess', 'threading', 'collections',
        'functools', 'itertools', 'hashlib', 'hmac', 'base64', 'urllib', 'http',
        'socket', 'ssl', 'sqlite3', 'csv', 'io', 'shutil', 'tempfile', 'signal',
      ]);
      const detected = new Set<string>();
      for (const f of listFilesRecursive(botDir)) {
        if (f.type === 'file' && f.path.endsWith('.py')) {
          try {
            const safePy = getSafePath(botDir, f.path);
            if (fs.lstatSync(safePy).isSymbolicLink()) continue;
            const src = fs.readFileSync(safePy, 'utf8');
            for (const m of src.matchAll(/^(?:from|import)\s+([a-zA-Z0-9_]+)/gm)) {
              const mod = m[1];
              if (!stdlib.has(mod) && !fs.existsSync(path.join(botDir, `${mod}.py`)) && !fs.existsSync(path.join(botDir, mod))) {
                detected.add(mod);
              }
            }
          } catch {
            // ignore
          }
        }
      }
      lines = Array.from(detected).sort();
    }

    const content = lines.length > 0 ? `${lines.join('\n')}\n` : '';
    if (saveToFile) {
      try {
        const target = getSafePath(botDir, 'requirements.txt');
        fs.writeFileSync(target, content, 'utf8');
        pushLog(bot, `Generated requirements.txt (${lines.length} package(s)).`, 'SYSTEM');
        addAudit(bot, 'requirements.generated', `Generated requirements.txt with ${lines.length} package(s).`);
      } catch (err) {
        return void res.status(400).json({ detail: scrubError(err, 'Unsafe requirements.txt path.') });
      }
    }
    res.json({ content, count: lines.length, saved: saveToFile });
  });

  // REAL single-package installer with Shared Server Package Pool reuse
  app.post('/api/bots/:id/packages/install', requireAuth, uploadRateLimit, async (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const pkg = String(req.body?.packageName || '').trim();
    const pkgClean = pkg.replace(/\s+/g, '');
    if (
      !pkg ||
      pkg.startsWith('-') ||
      pkg.length > 120 ||
      /(:\/\/|git\+|file:|github:|gitlab:|bitbucket:|\.\.|[;|&`$<>])/i.test(pkg) ||
      (bot.runtime === 'node' ? !NPM_PKG_RE.test(pkg) : !PIP_PKG_RE.test(pkgClean))
    ) {
      return void res.status(400).json({ detail: 'Invalid or unsafe package name.' });
    }
    const botDir = path.join(BOTS_ROOT, bot.id);

    if (bot.runtime === 'python') {
      const spec = parseRequirementLine(pkg);
      if (spec) {
        const manifest = readPoolManifest(bot.runtimeVersion);
        const poolMatch = Object.values(manifest).find(
          (m) => m.normalizedName === spec.normalizedName && (!spec.pinnedVersion || m.version === spec.pinnedVersion)
        );
        if (poolMatch) {
          linkPoolPackageToBot(botDir, poolMatch, bot.runtimeVersion);
          const summary: InstallSummary = {
            reusedCount: 1,
            installedCount: 0,
            reusedPackages: [`${poolMatch.name}==${poolMatch.version}`],
            installedPackages: [],
            badge: buildInstallBadge(1, 0),
            timestamp: new Date().toISOString(),
          };
          bot.lastInstallSummary = summary;
          saveBots();
          pushLog(bot, `[Shared Package Pool] Reused ${poolMatch.name}==${poolMatch.version} from server cache.`, 'SYSTEM');
          addAudit(bot, 'package.install', `Reused ${poolMatch.name}==${poolMatch.version} from shared server pool.`);
          return void res.json({ ok: true, packageName: pkg, exitCode: 0, summary, bot: serializeBot(bot) });
        }
      }
    }

    const pyTargetDir = path.join(botDir, '.py_packages');
    fs.mkdirSync(pyTargetDir, { recursive: true });
    const venvPip = path.join(botDir, '.venv', 'bin', 'pip');
    const hasVenvPip = fs.existsSync(venvPip);
    const bin =
      bot.runtime === 'node'
        ? 'npm'
        : hasVenvPip
          ? venvPip
          : 'python3';
    const args =
      bot.runtime === 'node'
        ? ['install', '--prefer-offline', '--no-audit', '--no-fund', pkg]
        : hasVenvPip
          ? ['install', '--cache-dir', SHARED_PIP_WHEELHOUSE, pkg]
          : ['-m', 'pip', 'install', '--cache-dir', SHARED_PIP_WHEELHOUSE, '--target', pyTargetDir, pkg];

    pushLog(bot, `Executing: ${bin} ${args.join(' ')}`, 'SYSTEM');
    const result = await runCommandInWorkspace(bot, bin, args);
    addAudit(bot, 'package.install', `${bin} ${args.join(' ')} (exit=${result.exitCode}).`);
    if (result.exitCode !== 0) {
      return void res.status(500).json({
        ok: false,
        exitCode: result.exitCode,
        detail: result.stderr.trim() || result.error || `Package install exited with code ${result.exitCode}.`,
      });
    }
    if (bot.runtime === 'python') {
      const parsed = parseRequirementLine(pkg);
      if (parsed) syncInstalledPackagesToSharedPool(botDir, bot.runtimeVersion, [parsed]);
    }
    const summary: InstallSummary = {
      reusedCount: 0,
      installedCount: 1,
      reusedPackages: [],
      installedPackages: [pkg],
      badge: buildInstallBadge(0, 1),
      timestamp: new Date().toISOString(),
    };
    bot.lastInstallSummary = summary;
    saveBots();
    pushLog(bot, `Package ${pkg} installed & cached in server pool (exit code 0).`, 'SYSTEM');
    res.json({ ok: true, packageName: pkg, exitCode: 0, summary, bot: serializeBot(bot) });
  });

  // Per-bot Backups with SHA-256 verification
  app.get('/api/bots/:id/backups', requireAuth, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    res.json({ backups: bot.backups });
  });

  app.post('/api/bots/:id/backups', requireAuth, uploadRateLimit, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
    const record = createBackupSnapshot(bot, name || undefined);
    saveBots();
    pushLog(bot, `Created backup ${record.name} (${record.fileCount} files, SHA-256: ${record.sha256.slice(0, 12)}...).`, 'SYSTEM');
    addAudit(bot, 'backup.created', `Created snapshot ${record.name} (${record.fileCount} files).`);
    res.status(201).json(record);
  });

  app.post('/api/bots/:id/backups/:backupId/verify', requireAuth, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const item = bot.backups.find((b) => b.id === req.params.backupId);
    if (!item) return void res.status(404).json({ detail: 'Backup not found.' });
    const check = verifyBackupIntegrity(bot, item);
    if (!check.ok) {
      return void res.status(422).json({ ok: false, detail: check.error });
    }
    res.json({ ok: true, entries: check.entries, sha256: check.sha256 });
  });

  app.post('/api/bots/:id/backups/:backupId/restore', requireAuth, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const item = bot.backups.find((b) => b.id === req.params.backupId);
    if (!item) return void res.status(404).json({ detail: 'Backup not found.' });
    const check = verifyBackupIntegrity(bot, item);
    if (!check.ok) {
      pushLog(bot, `Restore aborted — integrity check failed for ${item.name}: ${check.error}`, 'ERROR');
      return void res.status(422).json({ detail: check.error || 'Backup integrity verification failed.' });
    }
    const zipPath = path.join(BACKUPS_ROOT, bot.id, `${item.id}.zip`);
    const botDir = path.join(BOTS_ROOT, bot.id);
    const limitBytes = Math.min(MAX_DISK_BYTES, bot.diskLimitMb * 1024 * 1024);
    try {
      const zip = new AdmZip(zipPath);
      const restoredFiles = extractZipSafe(zip, botDir, limitBytes);
      pushLog(bot, `Verified (SHA-256 ok) and restored ${restoredFiles.length} file(s) from ${item.name}.`, 'SYSTEM');
      addAudit(bot, 'backup.restored', `Restored verified snapshot ${item.name}.`);
      res.json({ ok: true, restored: item.name, entries: restoredFiles.length });
    } catch (err) {
      res.status(400).json({ detail: scrubError(err, 'Failed to restore backup archive.') });
    }
  });

  app.get('/api/bots/:id/backups/:backupId/download', requireAuth, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const item = bot.backups.find((b) => b.id === req.params.backupId);
    if (!item) return void res.status(404).json({ detail: 'Backup not found.' });
    const zipPath = path.join(BACKUPS_ROOT, bot.id, `${item.id}.zip`);
    if (!fs.existsSync(zipPath)) return void res.status(404).json({ detail: 'Backup archive missing.' });
    res.download(zipPath, item.name);
  });

  app.delete('/api/bots/:id/backups/:backupId', requireAuth, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const item = bot.backups.find((b) => b.id === req.params.backupId);
    if (!item) return void res.status(404).json({ detail: 'Backup not found.' });
    bot.backups = bot.backups.filter((b) => b.id !== item.id);
    saveBots();
    const zipPath = path.join(BACKUPS_ROOT, bot.id, `${item.id}.zip`);
    if (fs.existsSync(zipPath)) fs.unlinkSync(zipPath);
    addAudit(bot, 'backup.deleted', `Deleted snapshot ${item.name}.`);
    res.status(204).end();
  });

  // Per-bot Network / Ports
  app.get('/api/bots/:id/ports', requireAuth, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    res.json({ ports: bot.ports });
  });

  app.post('/api/bots/:id/ports', requireAuth, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const internal = Number(req.body?.internal || req.body?.external || 0);
    const external = Number(req.body?.external || internal || 0);
    if (!Number.isInteger(internal) || internal < 1024 || internal > 65535 || !Number.isInteger(external) || external < 1024 || external > 65535) {
      return void res.status(400).json({ detail: 'Ports must be integers between 1024 and 65535.' });
    }
    for (const other of bots.values()) {
      if (other.ports.some((p) => p.external === external)) {
        return void res.status(409).json({ detail: `External port ${external} is already allocated to ${other.name}.` });
      }
    }
    const proto = req.body?.protocol === 'TCP' || req.body?.protocol === 'WS' ? req.body.protocol : 'HTTP';
    const subdomain = String(req.body?.subdomain || '').trim().toLowerCase().slice(0, 120);
    const entry: PortAllocation = {
      id: nextPortId++,
      internal,
      external,
      protocol: proto,
      subdomain,
      primary: bot.ports.length === 0,
    };
    bot.ports.push(entry);
    saveBots();
    addAudit(bot, 'port.allocated', `Allocated port ${external}->${internal} (${proto}).`);
    res.status(201).json(entry);
  });

  app.patch('/api/bots/:id/ports/:portId', requireAuth, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const item = bot.ports.find((p) => p.id === Number(req.params.portId));
    if (!item) return void res.status(404).json({ detail: 'Port allocation not found.' });
    if (typeof req.body?.subdomain === 'string') item.subdomain = req.body.subdomain.trim().toLowerCase().slice(0, 120);
    if (req.body?.primary === true) {
      for (const p of bot.ports) p.primary = p.id === item.id;
    }
    saveBots();
    res.json(item);
  });

  app.delete('/api/bots/:id/ports/:portId', requireAuth, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    bot.ports = bot.ports.filter((p) => p.id !== Number(req.params.portId));
    if (bot.ports.length > 0 && !bot.ports.some((p) => p.primary)) bot.ports[0].primary = true;
    saveBots();
    addAudit(bot, 'port.removed', `Removed port allocation #${req.params.portId}.`);
    res.status(204).end();
  });

  app.get('/api/bots/:id/activity', requireAuth, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    res.json({ audit: bot.auditLog });
  });

  app.get('/api/bots/:id/files/download', requireAuth, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const relPath = String(req.query.path || '');
    try {
      const target = getSafePath(path.join(BOTS_ROOT, bot.id), relPath);
      if (!fs.existsSync(target) || !fs.statSync(target).isFile()) {
        return void res.status(404).json({ detail: 'File not found.' });
      }
      res.download(target, path.basename(target));
    } catch (err) {
      res.status(400).json({ detail: scrubError(err, 'Invalid file path.') });
    }
  });

  app.get('/api/bots/:id/logs/download', requireAuth, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${bot.name}.log.txt"`);
    res.send(bot.logs.join('\n'));
  });

  app.get('/api/bots/:id/files', requireAuth, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const botDir = path.join(BOTS_ROOT, bot.id);
    const reqPath = typeof req.query.path === 'string' ? req.query.path : '';
    if (reqPath) {
      try {
        const target = getSafePath(botDir, reqPath);
        if (!fs.existsSync(target) || !fs.statSync(target).isFile()) {
          return void res.status(404).json({ detail: 'File not found.' });
        }
        return void res.json({ path: reqPath, content: fs.readFileSync(target, 'utf8') });
      } catch (err) {
        return void res.status(400).json({ detail: scrubError(err, 'Invalid file path.') });
      }
    }
    res.json({
      files: listFilesRecursive(botDir),
      diskBytes: getDirSize(botDir),
      quotaBytes: bot.diskLimitMb * 1024 * 1024,
    });
  });

  app.post('/api/bots/:id/files', requireAuth, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const botDir = path.join(BOTS_ROOT, bot.id);
    const relPath = String(req.body?.path || '').trim();
    const content = String(req.body?.content ?? '');
    try {
      const target = getSafePath(botDir, relPath);
      const size = Buffer.byteLength(content, 'utf8');
      const limitBytes = Math.min(MAX_DISK_BYTES, bot.diskLimitMb * 1024 * 1024);
      if (getDirSize(botDir) + size > limitBytes) {
        return void res.status(413).json({ detail: `Disk quota (${bot.diskLimitMb} MB) exceeded.` });
      }
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, content, 'utf8');
      res.json({ path: relPath, size });
    } catch (err) {
      res.status(400).json({ detail: scrubError(err, 'Failed to write file.') });
    }
  });

  app.post('/api/bots/:id/files/upload-zip', requireAuth, uploadRateLimit, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const base64 = String(req.body?.data || '');
    if (!base64) return void res.status(400).json({ detail: 'Missing zip payload.' });
    if (base64.length > Math.ceil((MAX_ZIP_EXTRACT_BYTES * 4) / 3) + 64) {
      return void res.status(413).json({ detail: 'Uploaded ZIP payload exceeds safety limit.' });
    }
    const botDir = path.join(BOTS_ROOT, bot.id);
    const limitBytes = Math.min(MAX_DISK_BYTES, bot.diskLimitMb * 1024 * 1024);
    try {
      const buffer = Buffer.from(base64, 'base64');
      const zip = new AdmZip(buffer);
      const extracted = extractZipSafe(zip, botDir, limitBytes);
      pushLog(bot, `Extracted ${extracted.length} file(s) from uploaded zip archive.`, 'SYSTEM');
      res.json({ extracted, count: extracted.length });
    } catch (err) {
      res.status(400).json({ detail: scrubError(err, 'Failed to extract uploaded ZIP archive.') });
    }
  });

  app.post('/api/bots/:id/files/mkdir', requireAuth, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const botDir = path.join(BOTS_ROOT, bot.id);
    const relPath = String(req.body?.path || '').trim();
    try {
      const target = getSafePath(botDir, relPath);
      fs.mkdirSync(target, { recursive: true });
      pushLog(bot, `Created folder ${relPath}`, 'SYSTEM');
      res.status(201).json({ path: relPath, type: 'folder' });
    } catch (err) {
      res.status(400).json({ detail: scrubError(err, 'Invalid folder path.') });
    }
  });

  app.post('/api/bots/:id/files/rename', requireAuth, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const botDir = path.join(BOTS_ROOT, bot.id);
    const fromPath = String(req.body?.from || '').trim();
    const toPath = String(req.body?.to || '').trim();
    try {
      const src = getSafePath(botDir, fromPath);
      const dst = getSafePath(botDir, toPath);
      if (!fs.existsSync(src)) return void res.status(404).json({ detail: 'Source item not found.' });
      if (fs.existsSync(dst)) return void res.status(409).json({ detail: 'Destination already exists.' });
      fs.mkdirSync(path.dirname(dst), { recursive: true });
      fs.renameSync(src, dst);
      pushLog(bot, `Renamed ${fromPath} to ${toPath}`, 'SYSTEM');
      res.json({ from: fromPath, to: toPath });
    } catch (err) {
      res.status(400).json({ detail: scrubError(err, 'Failed to rename item.') });
    }
  });

  app.post('/api/bots/:id/files/bulk-delete', requireAuth, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const botDir = path.join(BOTS_ROOT, bot.id);
    const paths = Array.isArray(req.body?.paths) ? req.body.paths.map((p: unknown) => String(p || '').trim()).filter(Boolean) : [];
    if (paths.length === 0) return void res.status(400).json({ detail: 'No paths provided.' });
    try {
      let deleted = 0;
      for (const relPath of paths) {
        const target = getSafePath(botDir, relPath);
        if (!fs.existsSync(target)) continue;
        const stat = fs.lstatSync(target);
        if (stat.isSymbolicLink()) continue;
        if (stat.isDirectory()) fs.rmSync(target, { recursive: true, force: true });
        else fs.unlinkSync(target);
        deleted += 1;
      }
      pushLog(bot, `Deleted ${deleted} item(s) from workspace.`, 'SYSTEM');
      res.json({ deleted });
    } catch (err) {
      res.status(400).json({ detail: scrubError(err, 'Failed to delete selected paths.') });
    }
  });

  app.delete('/api/bots/:id/files', requireAuth, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const botDir = path.join(BOTS_ROOT, bot.id);
    const relPath = String(req.query.path || '');
    try {
      const target = getSafePath(botDir, relPath);
      if (!fs.existsSync(target)) return void res.status(404).json({ detail: 'File or folder not found.' });
      const stat = fs.lstatSync(target);
      if (stat.isSymbolicLink()) return void res.status(400).json({ detail: 'Symbolic links cannot be deleted.' });
      if (stat.isDirectory()) fs.rmSync(target, { recursive: true, force: true });
      else fs.unlinkSync(target);
      pushLog(bot, `Deleted ${relPath}`, 'SYSTEM');
      res.status(204).end();
    } catch (err) {
      res.status(400).json({ detail: scrubError(err, 'Failed to delete file.') });
    }
  });

  app.post('/api/bots/:id/files/duplicate', requireAuth, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const botDir = path.join(BOTS_ROOT, bot.id);
    const fromPath = String(req.body?.path || '').trim();
    try {
      const src = getSafePath(botDir, fromPath);
      if (!fs.existsSync(src)) return void res.status(404).json({ detail: 'Item not found.' });
      const srcStat = fs.lstatSync(src);
      if (srcStat.isSymbolicLink()) return void res.status(400).json({ detail: 'Symbolic links cannot be duplicated.' });
      const addSize = srcStat.isDirectory() ? getDirSize(src) : srcStat.size;
      const limitBytes = Math.min(MAX_DISK_BYTES, bot.diskLimitMb * 1024 * 1024);
      if (getDirSize(botDir) + addSize > limitBytes) {
        return void res.status(413).json({ detail: `Disk quota (${bot.diskLimitMb} MB) exceeded.` });
      }
      const parsed = path.posix.parse(fromPath);
      let copyRel = parsed.dir ? `${parsed.dir}/${parsed.name}-copy${parsed.ext}` : `${parsed.name}-copy${parsed.ext}`;
      let counter = 2;
      while (fs.existsSync(getSafePath(botDir, copyRel))) {
        copyRel = parsed.dir ? `${parsed.dir}/${parsed.name}-copy-${counter}${parsed.ext}` : `${parsed.name}-copy-${counter}${parsed.ext}`;
        counter += 1;
      }
      const dst = getSafePath(botDir, copyRel);
      fs.cpSync(src, dst, { recursive: true, dereference: false });
      addAudit(bot, 'file.duplicated', `Duplicated ${fromPath} to ${copyRel}.`);
      res.status(201).json({ path: copyRel });
    } catch (err) {
      res.status(400).json({ detail: scrubError(err, 'Failed to duplicate item.') });
    }
  });

  app.post('/api/bots/:id/files/compress', requireAuth, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const botDir = path.join(BOTS_ROOT, bot.id);
    const paths = Array.isArray(req.body?.paths) ? req.body.paths.map((p: unknown) => String(p || '').trim()).filter(Boolean) : [];
    const archiveName = String(req.body?.archiveName || `archive-${Date.now()}.zip`).trim();
    if (paths.length === 0) return void res.status(400).json({ detail: 'Select at least one file or folder.' });
    try {
      const safeArchive = archiveName.endsWith('.zip') ? archiveName : `${archiveName}.zip`;
      const dst = getSafePath(botDir, safeArchive);
      const zip = new AdmZip();
      for (const rel of paths) {
        const abs = getSafePath(botDir, rel);
        if (!fs.existsSync(abs)) continue;
        const stat = fs.lstatSync(abs);
        if (stat.isSymbolicLink()) continue;
        if (stat.isDirectory()) addLocalDirectorySafeToZip(zip, abs, abs, rel);
        else zip.addLocalFile(abs, path.posix.dirname(rel) === '.' ? '' : path.posix.dirname(rel));
      }
      const outBuf = zip.toBuffer();
      const limitBytes = Math.min(MAX_DISK_BYTES, bot.diskLimitMb * 1024 * 1024);
      if (getDirSize(botDir) + outBuf.length > limitBytes) {
        return void res.status(413).json({ detail: `Disk quota (${bot.diskLimitMb} MB) exceeded.` });
      }
      fs.writeFileSync(dst, outBuf);
      addAudit(bot, 'file.compressed', `Compressed ${paths.length} item(s) into ${safeArchive}.`);
      res.status(201).json({ path: safeArchive });
    } catch (err) {
      res.status(400).json({ detail: scrubError(err, 'Failed to compress selected files.') });
    }
  });

  app.post('/api/bots/:id/files/extract', requireAuth, uploadRateLimit, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const botDir = path.join(BOTS_ROOT, bot.id);
    const relPath = String(req.body?.path || '').trim();
    const limitBytes = Math.min(MAX_DISK_BYTES, bot.diskLimitMb * 1024 * 1024);
    try {
      const zipPath = getSafePath(botDir, relPath);
      if (!fs.existsSync(zipPath) || !zipPath.toLowerCase().endsWith('.zip')) {
        return void res.status(400).json({ detail: 'Select a valid .zip archive.' });
      }
      const baseDest = path.posix.dirname(relPath);
      const zip = new AdmZip(zipPath);
      const extracted = extractZipSafe(zip, botDir, limitBytes, baseDest === '.' ? '' : baseDest);
      addAudit(bot, 'file.extracted', `Extracted ${extracted.length} file(s) from ${relPath}.`);
      res.json({ count: extracted.length });
    } catch (err) {
      res.status(400).json({ detail: scrubError(err, 'Failed to extract archive.') });
    }
  });

  app.get('/api/bots/:id/files/download-zip', requireAuth, (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const botDir = path.join(BOTS_ROOT, bot.id);
    const relPath = String(req.query.path || '').trim();
    try {
      const target = getSafePath(botDir, relPath);
      if (!fs.existsSync(target) || !fs.statSync(target).isDirectory()) {
        return void res.status(404).json({ detail: 'Folder not found.' });
      }
      const zip = new AdmZip();
      addLocalDirectorySafeToZip(zip, target, target, path.basename(target));
      res.setHeader('Content-Type', 'application/zip');
      res.setHeader('Content-Disposition', `attachment; filename="${path.basename(target)}.zip"`);
      res.send(zip.toBuffer());
    } catch (err) {
      res.status(400).json({ detail: scrubError(err, 'Failed to package folder.') });
    }
  });

  app.post('/api/bots/:id/files/install', requireAuth, uploadRateLimit, async (req, res) => {
    const bot = getOwnedBot(req, res);
    if (!bot) return;
    const result = await installBotDependencies(bot);
    addAudit(bot, 'package.sync', `Dependency sync exitCode=${result.exitCode}.`);
    if (!result.ok) {
      return void res.status(500).json({ ok: false, exitCode: result.exitCode, detail: result.error || 'Dependency install failed.' });
    }
    res.json({ ok: true, exitCode: 0, summary: result.summary || null, bot: serializeBot(bot) });
  });

  const server = http.createServer(app);
  const wss = new WebSocketServer({ server, path: '/ws/logs' });

  wss.on('connection', (ws, req) => {
    const fetchSite = String(req.headers['sec-fetch-site'] || '').trim().toLowerCase();
    if (fetchSite === 'cross-site' || (req.headers.origin && !isOriginAllowed(req.headers.origin, req.headers.host))) {
      ws.close(1008, 'Untrusted origin');
      return;
    }
    const url = new URL(req.url || '/', `http://localhost:${PORT}`);
    if (url.searchParams.has('token')) {
      ws.close(1008, 'Query token authentication is not permitted');
      return;
    }
    const botId = url.searchParams.get('botId') || '';
    const cookies = parseCookies(req.headers.cookie);
    const token = cookies[SESSION_COOKIE_NAME] || '';
    const reqIp = getClientIp(req);
    const verified = verifySession(token, reqIp);
    const bot = bots.get(botId);
    if (!verified.ok || !bot || (verified.user.role !== 'admin' && bot.ownerId !== verified.user.id)) {
      ws.close(1008, 'Unauthorized');
      return;
    }
    const entry: WsClientEntry = {
      ws,
      userId: verified.user.id,
      sessionId: verified.session.id,
      role: verified.user.role,
    };
    if (!wsClients.has(botId)) wsClients.set(botId, new Set());
    wsClients.get(botId)!.add(entry);

    for (const line of bot.logs.slice(-500)) {
      ws.send(line);
    }

    const sessionTimer = setInterval(() => {
      const stillValid = verifySession(token, reqIp);
      if (!stillValid.ok) {
        clearInterval(sessionTimer);
        try {
          ws.close(4001, stillValid.reason);
        } catch {
          // ignore
        }
      }
    }, 30000);

    ws.on('close', () => {
      clearInterval(sessionTimer);
      wsClients.get(botId)?.delete(entry);
    });
  });

  app.all('/api/*', (_req, res) => {
    res.status(404).json({ detail: 'Not found.' });
  });

  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    console.error('Unhandled API error:', err);
    res.status(500).json({ detail: 'Internal server error.' });
  });

  if (process.env.NODE_ENV === 'production') {
    const distDir = path.resolve(ROOT_DIR, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  server.listen(PORT, HOST, () => {
    console.log(`SpyHosting server listening on http://${HOST}:${PORT} (data=${DATA_DIR})`);
    // Auto-start persisted bots configured with startOnBoot=true
    for (const bot of bots.values()) {
      if (bot.startOnBoot) {
        void startLiveBot(bot, 'boot');
      }
    }
  });

  let shuttingDown = false;
  function gracefulShutdown(sig: string) {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`Received ${sig}, shutting down SpyHosting gracefully...`);
    for (const bot of bots.values()) {
      if (liveProcs.has(bot.id)) {
        stopLiveProcess(bot, 'stop', `Server shutdown (${sig})`);
      }
    }
    saveBots();
    saveSessions();
    saveVCodes();
    saveSettings();
    server.close(() => {
      process.exit(0);
    });
    setTimeout(() => process.exit(0), 6000).unref();
  }
  process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
  process.on('SIGINT', () => gracefulShutdown('SIGINT'));
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
