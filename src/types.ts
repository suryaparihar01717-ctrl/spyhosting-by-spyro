export type BotStatus = 'stopped' | 'running' | 'crashed' | 'crash_loop';
export type BotRuntime = 'python' | 'node';

export interface StatPoint {
  ts: number;
  cpu: number;
  ram: number;
  netIn: number;
  netOut: number;
}

export interface PortAllocation {
  id: number;
  internal: number;
  external: number;
  protocol: 'TCP' | 'HTTP' | 'WS';
  subdomain: string;
  primary: boolean;
}

export interface BackupItem {
  id: string;
  name: string;
  sizeBytes: number;
  createdAt: string;
  status: 'completed';
  sha256?: string;
  fileCount?: number;
}

export interface AuditEntry {
  id: number;
  actor: string;
  action: string;
  detail: string;
  createdAt: string;
}

export interface SecurityAuditEntry {
  id: number;
  type:
    | 'login.admin'
    | 'login.vcode'
    | 'login.failed'
    | 'login.blocked'
    | 'vcode.created'
    | 'vcode.updated'
    | 'vcode.banned'
    | 'vcode.unbanned'
    | 'vcode.deleted'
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

export interface InstallSummary {
  reusedCount: number;
  installedCount: number;
  reusedPackages: string[];
  installedPackages: string[];
  badge: string;
  timestamp: string;
}

export interface SftpInfo {
  host: string;
  port: number;
  username: string;
  passwordMasked: string;
}

export type UserRole = 'admin' | 'vuser';

export interface UserLimits {
  maxBots: number;
  maxRamMb: number;
  maxCpuPercent: number;
  maxDiskMb: number;
}

export interface SessionUser {
  id: string;
  role: UserRole;
  displayName: string;
  email?: string;
  vname?: string;
  sessionId?: string;
  expiresAt?: string | null;
  limits?: UserLimits | null;
  botsUsed?: number;
}

export type VCodeStatus = 'active' | 'expired' | 'disabled' | 'banned';

export interface VCodeItem {
  id: string;
  vname: string;
  vcodeMasked: string;
  status: VCodeStatus;
  enabled: boolean;
  autoStopOnExpiry: boolean;
  note: string;
  createdAt: string;
  expiresAt: string | null;
  daysRemaining: number | null;
  botsUsed: number;
  botsRunning: number;
  limits: UserLimits;
  lastLoginAt: string | null;
  banned: boolean;
  banReason: string;
  bannedAt: string | null;
  banExpiresAt: string | null;
  activeSessionsCount: number;
}

export interface ActiveSessionItem {
  id: string;
  sessionCode: string;
  userId: string;
  role: UserRole;
  vname: string;
  device: string;
  ip: string;
  loginAt: string;
  lastActiveAt: string;
  expiresAt: string;
  remembered: boolean;
  current?: boolean;
}

export interface IpBanItem {
  id: string;
  ip: string;
  reason: string;
  createdAt: string;
  expiresAt: string | null;
}

export interface SystemSettings {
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

export interface BotResourceAlert {
  kind: 'ram' | 'cpu' | 'disk' | 'oom';
  severity: 'warn' | 'critical';
  message: string;
}

export interface Bot {
  id: string;
  ownerId: string;
  ownerName: string;
  name: string;
  description: string;
  runtime: BotRuntime;
  runtimeVersion: string;
  entrypoint: string;
  startCommand: string;
  autoInstall: boolean;
  startOnBoot: boolean;
  status: BotStatus;
  createdAt: string;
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
  uptimeSeconds: number;
  diskBytes: number;
  quotaBytes: number;
  envCount: number;
  nextRestartIn: number | null;
  containerId: string;
  workspacePath: string;
  sftp: SftpInfo;
  primaryPort: number | null;
  portsCount: number;
  backupsCount: number;
  statsHistory: StatPoint[];
  pid: number | null;
  resourceAlerts: BotResourceAlert[];
  lastInstallSummary?: InstallSummary | null;
}

export interface BotFile {
  path: string;
  size: number;
  type?: 'file' | 'folder';
  modifiedAt?: string;
  permissions?: string;
}

export interface BotEnvItem {
  key: string;
  maskedValue: string;
}

export type ScheduleAction = 'start' | 'stop' | 'restart' | 'backup' | 'command';

export interface ScheduleItem {
  id: number;
  name: string;
  action: ScheduleAction;
  cron: string;
  command: string;
  enabled: boolean;
  lastRunAt: string | null;
}

export interface ActivityItem {
  id: number;
  botId: string;
  botName: string;
  ownerId?: string;
  category?: 'ram' | 'disk' | 'cpu' | 'crash' | 'vcode' | 'cleanup';
  level: 'INFO' | 'WARN' | 'ERROR' | 'SYSTEM';
  message: string;
  createdAt: string;
}

export interface AuthStatus {
  configured: boolean;
  envManaged: boolean;
  maintenanceMode?: boolean;
  maintenanceMessage?: string;
  announcement?: string;
  announcementLevel?: 'info' | 'warn' | 'critical';
  turnstileSiteKey?: string | null;
}

export interface AuthChallenge {
  mode: 'turnstile' | 'math';
  turnstileSiteKey: string | null;
  challengeId: string;
  prompt: string;
  challengeToken: string;
}

export interface LoginResponse {
  ok?: boolean;
  user?: SessionUser;
  requires2fa?: boolean;
  method?: 'totp' | 'pin';
  pendingToken?: string;
}

export interface Admin2FaConfig {
  enabled: boolean;
  method: 'totp' | 'pin';
  hasTotpSecret: boolean;
  hasPin: boolean;
}

export interface ToastMessage {
  id: number;
  text: string;
  tone: 'info' | 'ok' | 'err';
}
