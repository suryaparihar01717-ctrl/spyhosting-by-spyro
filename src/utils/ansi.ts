export interface AnsiSegment {
  text: string;
  color?: string;
  bold?: boolean;
}

export type LogLevel = 'INFO' | 'WARN' | 'ERROR' | 'SYSTEM';

export interface StructuredLogLine {
  timestamp: string | null;
  level: LogLevel | null;
  message: string;
}

// Calibrated high-contrast semantic palette for light crystal-slate surfaces
const ANSI_COLORS: Record<number, string> = {
  30: '#334155', // Slate 700
  31: '#BE123C', // Rose 700 (Error)
  32: '#047857', // Emerald 700 (OK / Info)
  33: '#B45309', // Amber 700 (Warn)
  34: '#1D4ED8', // Blue 700
  35: '#4338CA', // Indigo 700
  36: '#0369A1', // Sky 700 (System / Accent)
  37: '#1E293B', // Slate 800
  90: '#64748B', // Slate 500
  91: '#E11D48', // Rose 600
  92: '#059669', // Emerald 600
  93: '#D97706', // Amber 600
  94: '#2563EB', // Blue 600
  95: '#4F46E5', // Indigo 600
  96: '#0284C7', // Sky 600
  97: '#0F172A', // Slate 900
};

const ANSI_RE = /\x1b\[([0-9;]*)m/g;
const STRUCTURED_RE = /^\[(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\]\s+\[(INFO|WARN|ERROR|SYSTEM)\]\s+([\s\S]*)$/;

export function parseStructuredLogLine(raw: string): StructuredLogLine {
  const plain = stripAnsi(raw);
  const plainMatch = STRUCTURED_RE.exec(plain);
  if (!plainMatch) {
    return { timestamp: null, level: null, message: raw };
  }
  const timestamp = plainMatch[1];
  const level = plainMatch[2] as LogLevel;
  const rawMatch = STRUCTURED_RE.exec(raw);
  return {
    timestamp,
    level,
    message: rawMatch ? rawMatch[3] : plainMatch[3],
  };
}

export function parseAnsiLine(line: string): AnsiSegment[] {
  const segments: AnsiSegment[] = [];
  let lastIndex = 0;
  let color: string | undefined;
  let bold = false;
  let match: RegExpExecArray | null;
  ANSI_RE.lastIndex = 0;

  while ((match = ANSI_RE.exec(line)) !== null) {
    if (match.index > lastIndex) {
      segments.push({ text: line.slice(lastIndex, match.index), color, bold });
    }
    const codes = (match[1] || '0').split(';').map((n) => Number(n));
    for (const code of codes) {
      if (code === 0) {
        color = undefined;
        bold = false;
      } else if (code === 1) {
        bold = true;
      } else if (ANSI_COLORS[code]) {
        color = ANSI_COLORS[code];
      }
    }
    lastIndex = ANSI_RE.lastIndex;
  }

  if (lastIndex < line.length) {
    segments.push({ text: line.slice(lastIndex), color, bold });
  }
  return segments.length ? segments : [{ text: line }];
}

export function stripAnsi(line: string): string {
  return line.replace(ANSI_RE, '');
}
