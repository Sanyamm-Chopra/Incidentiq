import type { LogFormat, LogLevel, ParsedLogEntry } from '../types/logs';
import type { TimeWindow } from '../types/incident';

const ISO_TS_REGEX =
  /^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?(?:Z|[+-]\d{2}:?\d{2})?)/;
const NGINX_ERR_TS_REGEX = /^(\d{4}\/\d{2}\/\d{2}\s+\d{2}:\d{2}:\d{2})/;
const NGINX_ACCESS_REGEX =
  /^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^"\s]+)[^"]*"\s+(\d{3})\s+(\d+|-)/;
const SYSLOG_TS_REGEX = /^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})/;
const LEVEL_REGEX = /\b(CRITICAL|FATAL|PANIC|ERROR|ERR|WARN|WARNING|INFO|DEBUG|TRACE)\b/i;
const NGINX_LEVEL_REGEX = /\[(emerg|alert|crit|error|warn|notice|info|debug)\]/i;
const REQ_ID_REGEX =
  /\b(?:req(?:uest)?[_-]?id|trace[_-]?id|correlation[_-]?id)[=:\s]+([a-zA-Z0-9_-]{4,64})|\b(req_[a-zA-Z0-9_-]{4,64})|\[(req-[a-zA-Z0-9_-]{4,64})\]/i;
const SERVICE_KV_REGEX = /\b(?:service|svc|app|logger)[=:\s]+([a-zA-Z0-9_.-]{2,48})/i;
const BRACKET_SERVICE_REGEX = /\[([a-zA-Z][a-zA-Z0-9_.-]{2,32})\]/g;
const SOURCE_COMPONENT_REGEX =
  /\b(?:component|module|src)[=:\s]+([a-zA-Z0-9_./:-]+)|\(([a-zA-Z0-9_.-]+\.(?:py|ts|js|go|java|rs):\d+)\)/i;

function normalizeLevel(rawLevel: string): LogLevel {
  const upper = rawLevel.toUpperCase();
  if (upper === 'CRITICAL' || upper === 'FATAL' || upper === 'PANIC' || upper === 'EMERG' || upper === 'ALERT' || upper === 'CRIT') {
    return 'CRITICAL';
  }
  if (upper === 'ERROR' || upper === 'ERR') return 'ERROR';
  if (upper === 'WARN' || upper === 'WARNING' || upper === 'NOTICE') return 'WARN';
  if (upper === 'INFO') return 'INFO';
  if (upper === 'DEBUG' || upper === 'TRACE') return 'DEBUG';
  return 'UNKNOWN';
}

export function parseTimestampToIso(rawTs: string): { iso: string; ms: number | null } {
  if (!rawTs || rawTs === 'unknown') {
    return { iso: 'unknown', ms: null };
  }

  // Handle nginx error format: 2026/12/02 10:40:01
  let candidate = rawTs.trim();
  if (/^\d{4}\/\d{2}\/\d{2}\s+\d{2}:\d{2}:\d{2}$/.test(candidate)) {
    candidate = candidate.replace(/\//g, '-').replace(' ', 'T') + 'Z';
  } else if (/^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:,\d+)?/.test(candidate)) {
    // Handle comma milliseconds (Python/Java style): 2026-12-02 10:40:01,123
    candidate = candidate.replace(',', '.').replace(' ', 'T');
    if (!/[Z+-]\d{0,4}$/.test(candidate)) {
      candidate += 'Z';
    }
  } else if (/^\d{2}\/[A-Za-z]{3}\/\d{4}:\d{2}:\d{2}:\d{2}/.test(candidate)) {
    // Nginx access log format: 02/Dec/2026:10:40:05 +0000
    candidate = candidate.replace(/^(\d{2})\/([A-Za-z]{3})\/(\d{4}):/, '$1 $2 $3 ');
  } else if (/^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}$/.test(candidate)) {
    const year = new Date().getUTCFullYear();
    candidate = `${candidate} ${year} UTC`;
  } else if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?$/.test(candidate)) {
    candidate += 'Z';
  }

  const ms = Date.parse(candidate);
  if (Number.isNaN(ms)) {
    return { iso: rawTs, ms: null };
  }
  return { iso: new Date(ms).toISOString(), ms };
}

function isContinuationLine(line: string): boolean {
  const trimmed = line.trim();
  if (!trimmed) return false;
  if (ISO_TS_REGEX.test(trimmed) || NGINX_ERR_TS_REGEX.test(trimmed) || NGINX_ACCESS_REGEX.test(trimmed)) {
    return false;
  }
  if (/^Traceback \(most recent call last\):/.test(trimmed)) return true;
  if (/^\s+(at |File "|Caused by:|From |in |\.{3} \d+ more)/.test(line)) return true;
  if (/^(DETAIL|HINT|CONTEXT|STATEMENT|QUERY):\s+/i.test(trimmed)) return true;
  // Exception line right after Python "  File ..." frame
  if (/^[A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Warning|Exit|Interrupt):/.test(trimmed)) return true;
  return false;
}

function extractServiceAndComponent(
  text: string,
  defaultService: string,
  format: LogFormat
): { service: string; sourceComponent: string } {
  let service = 'unknown';
  let sourceComponent = 'unknown';

  const kvMatch = text.match(SERVICE_KV_REGEX);
  if (kvMatch?.[1]) {
    service = kvMatch[1];
  } else {
    const brackets = [...text.matchAll(BRACKET_SERVICE_REGEX)].map((m) => m[1]);
    for (const token of brackets) {
      const upper = token.toUpperCase();
      if (
        !['CRITICAL', 'FATAL', 'ERROR', 'ERR', 'WARN', 'WARNING', 'INFO', 'DEBUG', 'TRACE', 'EMERG', 'ALERT', 'CRIT', 'NOTICE'].includes(upper) &&
        !/^req-/i.test(token) &&
        !/^\d+$/.test(token)
      ) {
        service = token;
        break;
      }
    }
  }

  if (service === 'unknown') {
    // Check known service naming patterns like payments-api, checkout-service, auth-worker
    const svcHyphenMatch = text.match(/\b([a-z][a-z0-9]+-(?:api|service|svc|worker|gateway|proxy|db|cache|engine|scheduler))\b/i);
    if (svcHyphenMatch?.[1]) {
      service = svcHyphenMatch[1].toLowerCase();
    } else if (format === 'nginx') {
      service = 'nginx-gateway';
    } else if (format === 'database') {
      service = 'postgres-db';
    } else if (defaultService && defaultService.trim() && defaultService.trim().toLowerCase() !== 'auto-detect') {
      service = defaultService.trim();
    }
  }

  const compMatch = text.match(SOURCE_COMPONENT_REGEX);
  if (compMatch) {
    sourceComponent = compMatch[1] || compMatch[2] || 'unknown';
  }

  return { service, sourceComponent };
}

function tryParseJsonLine(line: string, lineNumber: number, defaultService: string): ParsedLogEntry | null {
  const trimmed = line.trim();
  if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) return null;
  try {
    const obj = JSON.parse(trimmed) as Record<string, unknown>;
    const rawTs = String(obj.timestamp ?? obj.ts ?? obj.time ?? obj['@timestamp'] ?? 'unknown');
    const { iso, ms } = parseTimestampToIso(rawTs);
    const rawLevel = String(obj.level ?? obj.severity ?? obj.lvl ?? 'UNKNOWN');
    const level = normalizeLevel(rawLevel);
    const msg = String(obj.message ?? obj.msg ?? obj.error ?? obj.err ?? trimmed);
    const service = String(obj.service ?? obj.svc ?? obj.app ?? (defaultService || 'unknown'));
    const requestId = String(obj.request_id ?? obj.requestId ?? obj.trace_id ?? 'unknown');
    const sourceComponent = String(obj.component ?? obj.module ?? obj.logger ?? 'unknown');
    const stackTrace = obj.stack || obj.stacktrace || obj.traceback ? String(obj.stack ?? obj.stacktrace ?? obj.traceback) : null;

    return {
      lineNumber,
      raw: line,
      timestamp: iso,
      timestampMs: ms,
      level,
      service,
      message: msg,
      stackTrace,
      requestId,
      sourceComponent,
      format: 'json',
    };
  } catch {
    return null;
  }
}

export function parseSingleLine(
  line: string,
  lineNumber: number,
  defaultService = ''
): ParsedLogEntry {
  const jsonEntry = tryParseJsonLine(line, lineNumber, defaultService);
  if (jsonEntry) return jsonEntry;

  let remaining = line.trim();
  let format: LogFormat = 'standard';
  let timestamp = 'unknown';
  let timestampMs: number | null = null;
  let level: LogLevel = 'UNKNOWN';

  // 1. Nginx access log check
  const nginxAccessMatch = remaining.match(NGINX_ACCESS_REGEX);
  if (nginxAccessMatch) {
    format = 'nginx';
    const [, clientIp, rawTs, method, path, statusStr] = nginxAccessMatch;
    const parsedTs = parseTimestampToIso(rawTs);
    timestamp = parsedTs.iso;
    timestampMs = parsedTs.ms;
    const status = Number(statusStr);
    level = status >= 500 ? 'ERROR' : status >= 400 ? 'WARN' : 'INFO';
    const reqMatch = remaining.match(REQ_ID_REGEX);
    const requestId = reqMatch ? (reqMatch[1] || reqMatch[2] || reqMatch[3] || 'unknown') : 'unknown';
    const { service, sourceComponent } = extractServiceAndComponent(remaining, defaultService, format);
    return {
      lineNumber,
      raw: line,
      timestamp,
      timestampMs,
      level,
      service,
      message: `HTTP ${status} ${method} ${path} (client ${clientIp})`,
      stackTrace: null,
      requestId,
      sourceComponent,
      format,
    };
  }

  // 2. Nginx error log check
  const nginxErrMatch = remaining.match(NGINX_ERR_TS_REGEX);
  if (nginxErrMatch) {
    format = 'nginx';
    const parsedTs = parseTimestampToIso(nginxErrMatch[1]);
    timestamp = parsedTs.iso;
    timestampMs = parsedTs.ms;
    remaining = remaining.slice(nginxErrMatch[0].length).trim();
    const lvlMatch = remaining.match(NGINX_LEVEL_REGEX);
    if (lvlMatch) {
      level = normalizeLevel(lvlMatch[1]);
      remaining = remaining.replace(lvlMatch[0], '').trim();
    }
  } else {
    // 3. ISO or standard timestamp
    const isoMatch = remaining.match(ISO_TS_REGEX);
    if (isoMatch) {
      const parsedTs = parseTimestampToIso(isoMatch[1]);
      timestamp = parsedTs.iso;
      timestampMs = parsedTs.ms;
      remaining = remaining.slice(isoMatch[0].length).trim();
    } else {
      const sysMatch = remaining.match(SYSLOG_TS_REGEX);
      if (sysMatch) {
        const parsedTs = parseTimestampToIso(sysMatch[1]);
        timestamp = parsedTs.iso;
        timestampMs = parsedTs.ms;
        remaining = remaining.slice(sysMatch[0].length).trim();
      }
    }
  }

  // Detect database log flavor
  if (
    format === 'standard' &&
    (/\b(?:postgres|postgresql|mysql|pgbouncer|FATAL:|DETAIL:|connection slots|too many clients|deadlock detected)\b/i.test(line) ||
      /^\s*(?:UTC|GMT)?\s*\[\d+\]\s+(?:ERROR|FATAL|LOG|WARNING):/i.test(remaining))
  ) {
    format = 'database';
  }

  // Detect Python flavor
  if (/Traceback \(most recent call last\):|\b(?:AttributeError|TypeError|KeyError|ValueError|ZeroDivisionError|RuntimeError|IndexError):/i.test(line)) {
    format = 'python';
  }

  // Extract log level
  if (level === 'UNKNOWN') {
    const lvlMatch = remaining.match(LEVEL_REGEX);
    if (lvlMatch) {
      level = normalizeLevel(lvlMatch[1]);
    } else if (/Exception|Traceback|failed|refused|exhausted|timeout|timed out/i.test(remaining)) {
      level = 'ERROR';
    }
  }

  // Clean leading UTC/PID/level prefix from message without losing technical text
  let message = remaining
    .replace(/^(?:UTC|GMT)\s+/i, '')
    .replace(/^\[\d+\]\s*/, '')
    .replace(/^\[?(?:CRITICAL|FATAL|PANIC|ERROR|ERR|WARN|WARNING|INFO|DEBUG|TRACE)\]?:?\s*/i, '')
    .trim();

  if (!message) {
    message = line.trim() || 'empty log line';
    if (format === 'standard') format = 'unknown';
  }

  const reqMatch = line.match(REQ_ID_REGEX);
  const requestId = reqMatch ? (reqMatch[1] || reqMatch[2] || reqMatch[3] || 'unknown') : 'unknown';
  const { service, sourceComponent } = extractServiceAndComponent(line, defaultService, format);

  return {
    lineNumber,
    raw: line,
    timestamp,
    timestampMs,
    level,
    service,
    message,
    stackTrace: null,
    requestId,
    sourceComponent,
    format,
  };
}

export function parseLogs(
  rawText: string,
  defaultService = '',
  timeWindow: TimeWindow = 'all'
): { entries: ParsedLogEntry[]; totalLines: number; malformedLinesCount: number } {
  const rawLines = rawText.split(/\r?\n/);
  const nonEmptyLines = rawLines.filter((l) => l.trim().length > 0);
  const totalLines = nonEmptyLines.length;

  const entries: ParsedLogEntry[] = [];
  let malformedLinesCount = 0;
  let inPythonTraceback = false;

  for (let i = 0; i < rawLines.length; i++) {
    const line = rawLines[i];
    if (!line.trim()) {
      inPythonTraceback = false;
      continue;
    }

    const lineNumber = i + 1;
    const trimmed = line.trim();

    if (/^Traceback \(most recent call last\):/.test(trimmed)) {
      inPythonTraceback = true;
      if (entries.length > 0 && (entries[entries.length - 1].level === 'ERROR' || entries[entries.length - 1].level === 'CRITICAL')) {
        const prev = entries[entries.length - 1];
        prev.raw += '\n' + line;
        prev.stackTrace = prev.stackTrace ? `${prev.stackTrace}\n${line}` : line;
        prev.format = 'python';
        continue;
      }
      const entry = parseSingleLine(line, lineNumber, defaultService);
      entry.format = 'python';
      entry.level = 'ERROR';
      entry.stackTrace = line;
      entries.push(entry);
      continue;
    }

    if (inPythonTraceback) {
      const prev = entries[entries.length - 1];
      if (prev) {
        prev.raw += '\n' + line;
        prev.stackTrace = prev.stackTrace ? `${prev.stackTrace}\n${line}` : line;
        // Exception terminal line (non-indented, ends traceback)
        if (!/^\s+/.test(line) && /^[A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Warning|Exit|Interrupt)?:/.test(trimmed)) {
          prev.message = prev.message && prev.message !== 'Traceback (most recent call last):'
            ? `${prev.message} — ${trimmed}`
            : trimmed;
          inPythonTraceback = false;
        }
        continue;
      }
    }

    if (entries.length > 0 && isContinuationLine(line)) {
      const prev = entries[entries.length - 1];
      prev.raw += '\n' + line;
      prev.stackTrace = prev.stackTrace ? `${prev.stackTrace}\n${line}` : line;
      continue;
    }

    const parsed = parseSingleLine(line, lineNumber, defaultService);
    if (parsed.timestamp === 'unknown' && parsed.level === 'UNKNOWN') {
      malformedLinesCount++;
    }
    entries.push(parsed);
  }

  // Apply time window filter relative to the latest timestamp in the dataset
  if (timeWindow !== 'all') {
    const validMs = entries.map((e) => e.timestampMs).filter((ms): ms is number => ms !== null);
    if (validMs.length > 0) {
      const maxMs = Math.max(...validMs);
      const windowMinutes: Record<Exclude<TimeWindow, 'all'>, number> = {
        '15m': 15,
        '1h': 60,
        '6h': 360,
        '24h': 1440,
      };
      const cutoff = maxMs - windowMinutes[timeWindow] * 60 * 1000;
      const filtered = entries.filter((e) => e.timestampMs === null || e.timestampMs >= cutoff);
      return { entries: filtered, totalLines, malformedLinesCount };
    }
  }

  return { entries, totalLines, malformedLinesCount };
}
