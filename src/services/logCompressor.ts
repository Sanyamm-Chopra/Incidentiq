import type { AnalysisConfig } from '../types/incident';
import type {
  ChronologicalEvent,
  ErrorCluster,
  ErrorGroup,
  LogLevel,
  NormalizedLogEntry,
  PreprocessedLogSummary,
} from '../types/logs';
import { parseLogs } from './logParser';
import { normalizeLogs } from './logNormalizer';
import { deduplicateLogs } from './logDeduplicator';
import { clusterErrors } from './errorCluster';
import { calculateTokenMetrics } from './tokenEstimator';

function buildChronologicalEvents(entries: NormalizedLogEntry[]): ChronologicalEvent[] {
  const sorted = [...entries].sort((a, b) => {
    if (a.timestampMs !== null && b.timestampMs !== null) {
      return a.timestampMs - b.timestampMs;
    }
    if (a.timestampMs !== null) return -1;
    if (b.timestampMs !== null) return 1;
    return a.lineNumber - b.lineNumber;
  });

  // Track first seen occurrence of each signature plus any recovery/restart milestones
  const seenSignatures = new Set<string>();
  const patternTotals = new Map<string, number>();
  for (const entry of sorted) {
    patternTotals.set(entry.signature, (patternTotals.get(entry.signature) ?? 0) + 1);
  }

  const events: ChronologicalEvent[] = [];
  for (const entry of sorted) {
    const isLifecycle = /\b(restart|restarted|booting|exited|recovered|recovery|circuit breaker|crashloop)\b/i.test(
      entry.normalizedMessage
    );
    if (!seenSignatures.has(entry.signature) || isLifecycle) {
      seenSignatures.add(entry.signature);
      events.push({
        timestamp: entry.timestamp,
        timestampMs: entry.timestampMs,
        level: entry.level,
        service: entry.service,
        event: entry.normalizedMessage,
        count: patternTotals.get(entry.signature) ?? 1,
        rawSample: entry.raw.split('\n')[0],
      });
    }
  }

  return events;
}

function detectAnomalies(
  entries: NormalizedLogEntry[],
  groups: ErrorGroup[],
  levelDist: Record<LogLevel, number>,
  duplicateLinesRemoved: number
): string[] {
  const anomalies: string[] = [];
  const total = entries.length;
  if (total === 0) return anomalies;

  const errorCount = levelDist.CRITICAL + levelDist.ERROR;
  const errorRatio = (errorCount / total) * 100;
  if (errorCount > 0 && errorRatio >= 25) {
    anomalies.push(
      `Elevated failure rate: ${errorCount}/${total} (${errorRatio.toFixed(1)}%) of parsed log entries are ERROR or CRITICAL.`
    );
  }

  if (duplicateLinesRemoved > 0 && total > 5) {
    const dupPct = ((duplicateLinesRemoved / total) * 100).toFixed(1);
    anomalies.push(
      `High log repetition: ${duplicateLinesRemoved} duplicate lines collapsed (${dupPct}% redundant entries).`
    );
  }

  // Sliding 60-second burst detector
  const errorTimes = entries
    .filter((e) => (e.level === 'ERROR' || e.level === 'CRITICAL') && e.timestampMs !== null)
    .map((e) => e.timestampMs as number)
    .sort((a, b) => a - b);

  let maxBurst = 0;
  let burstStart: number | null = null;
  let left = 0;
  for (let right = 0; right < errorTimes.length; right++) {
    while (errorTimes[right] - errorTimes[left] > 60_000) {
      left++;
    }
    const windowSize = right - left + 1;
    if (windowSize > maxBurst) {
      maxBurst = windowSize;
      burstStart = errorTimes[left];
    }
  }
  if (maxBurst >= 5 && burstStart !== null) {
    anomalies.push(
      `Error burst detected: ${maxBurst} ERROR/CRITICAL events within 60s starting ${new Date(burstStart).toISOString()}.`
    );
  }

  const hasRestart = groups.some((g) =>
    /\b(restart|restarted|starting|worker exited|booting|crash)\b/i.test(g.normalizedPattern)
  );
  if (hasRestart) {
    anomalies.push('Process restart or worker exit signal observed during the incident window.');
  }

  const hasRecovery = groups.some((g) =>
    /\b(recovered|recovery|healthy|ready|connection restored)\b/i.test(g.normalizedPattern)
  );
  if (hasRecovery) {
    anomalies.push('Recovery/restoration log signal detected later in the timeline.');
  } else if (errorCount > 0) {
    anomalies.push('No explicit service recovery signal detected within the supplied log window.');
  }

  return anomalies;
}

function formatCompressedSummary(params: {
  config: AnalysisConfig;
  totalLines: number;
  parsedEntriesCount: number;
  duplicateLinesRemoved: number;
  uniqueErrorGroups: number;
  levelDist: Record<LogLevel, number>;
  timeRange: { start: string; end: string; durationMs: number | null };
  clusters: ErrorCluster[];
  topPatterns: ErrorGroup[];
  chronologicalEvents: ChronologicalEvent[];
  anomalies: string[];
  affectedServices: string[];
}): string {
  const {
    config,
    totalLines,
    parsedEntriesCount,
    duplicateLinesRemoved,
    uniqueErrorGroups,
    levelDist,
    timeRange,
    clusters,
    topPatterns,
    chronologicalEvents,
    anomalies,
    affectedServices,
  } = params;

  const lines: string[] = [];
  lines.push('=== INCIDENTIQ COMPRESSED SUMMARY ===');
  lines.push(`Svc: ${config.serviceName || 'auto'} | Env: ${config.environment} | Window: ${timeRange.start}..${timeRange.end}`);
  lines.push(
    `Lines: ${totalLines} raw -> ${parsedEntriesCount} parsed -> ${uniqueErrorGroups} unique (${duplicateLinesRemoved} dupes removed)`
  );
  lines.push(
    `Levels: CRIT=${levelDist.CRITICAL} ERR=${levelDist.ERROR} WARN=${levelDist.WARN} INFO=${levelDist.INFO} DBG=${levelDist.DEBUG}`
  );
  lines.push(`Services: ${affectedServices.join(', ')}`);

  lines.push('\nCLUSTERS:');
  for (const c of clusters) {
    lines.push(
      `- [${c.severity}] ${c.label}: ${c.totalOccurrences}x across ${c.uniquePatterns} patterns (${c.affectedServices.join(',')})`
    );
  }

  lines.push(`\nTOP ${topPatterns.length} PATTERNS:`);
  topPatterns.forEach((p, idx) => {
    lines.push(
      `${idx + 1}. [${p.level}] ${p.count}x ${p.normalizedPattern} (${p.firstOccurrence}..${p.lastOccurrence})`
    );
  });

  const stackTraces = topPatterns.filter((p) => Boolean(p.stackTrace)).slice(0, 3);
  if (stackTraces.length > 0) {
    lines.push('\nSTACK TRACES:');
    stackTraces.forEach((p, idx) => {
      const traceLines = (p.stackTrace ?? '').split('\n').slice(0, 8).join('\n');
      lines.push(`Trace#${idx + 1} (${p.count}x):\n${traceLines}`);
    });
  }

  lines.push('\nMILESTONES:');
  const sampledEvents =
    chronologicalEvents.length <= 16
      ? chronologicalEvents
      : [...chronologicalEvents.slice(0, 10), ...chronologicalEvents.slice(-6)];
  for (const ev of sampledEvents) {
    lines.push(`${ev.timestamp} [${ev.level}] ${ev.service}: ${ev.event} (${ev.count}x total)`);
  }

  if (anomalies.length > 0) {
    lines.push('\nANOMALIES:');
    for (const a of anomalies) {
      lines.push(`- ${a}`);
    }
  }

  return lines.join('\n');
}

export function buildCompressedSummary(params: {
  rawLogs: string;
  config: AnalysisConfig;
  totalLines: number;
  malformedLinesCount: number;
  normalized: NormalizedLogEntry[];
  groups: ErrorGroup[];
  duplicateLinesRemoved: number;
  clusters: ErrorCluster[];
}): PreprocessedLogSummary {
  const {
    rawLogs,
    config,
    totalLines,
    malformedLinesCount,
    normalized,
    groups,
    duplicateLinesRemoved,
    clusters,
  } = params;

  const levelDistribution: Record<LogLevel, number> = {
    CRITICAL: 0,
    ERROR: 0,
    WARN: 0,
    INFO: 0,
    DEBUG: 0,
    UNKNOWN: 0,
  };
  for (const entry of normalized) {
    levelDistribution[entry.level] += 1;
  }

  const serviceSet = new Set<string>();
  for (const g of groups) {
    for (const s of g.affectedServices) {
      if (s !== 'unknown') serviceSet.add(s);
    }
  }
  if (serviceSet.size === 0 && config.serviceName && config.serviceName.trim() && config.serviceName !== 'auto-detect') {
    serviceSet.add(config.serviceName.trim());
  }
  const affectedServices = serviceSet.size > 0 ? Array.from(serviceSet) : ['unknown'];

  const validTimestamps = normalized
    .filter((e) => e.timestampMs !== null)
    .sort((a, b) => (a.timestampMs as number) - (b.timestampMs as number));

  const start = validTimestamps.length > 0 ? validTimestamps[0].timestamp : 'unknown';
  const end =
    validTimestamps.length > 0
      ? validTimestamps[validTimestamps.length - 1].timestamp
      : 'unknown';
  const durationMs =
    validTimestamps.length > 1
      ? (validTimestamps[validTimestamps.length - 1].timestampMs as number) -
        (validTimestamps[0].timestampMs as number)
      : null;

  const topN = Math.max(1, Math.min(50, config.topN || 10));
  const topPatterns = groups
    .slice()
    .sort((a, b) => b.count - a.count)
    .slice(0, topN);

  const chronologicalEvents = buildChronologicalEvents(normalized);
  const criticalAnomalies = detectAnomalies(
    normalized,
    groups,
    levelDistribution,
    duplicateLinesRemoved
  );

  const compressedText = formatCompressedSummary({
    config,
    totalLines,
    parsedEntriesCount: normalized.length,
    duplicateLinesRemoved,
    uniqueErrorGroups: groups.length,
    levelDist: levelDistribution,
    timeRange: { start, end, durationMs },
    clusters,
    topPatterns,
    chronologicalEvents,
    anomalies: criticalAnomalies,
    affectedServices,
  });

  const tokenMetrics = calculateTokenMetrics(rawLogs, compressedText);

  return {
    totalLines,
    parsedEntriesCount: normalized.length,
    malformedLinesCount,
    duplicateLinesRemoved,
    uniqueErrorGroups: groups.length,
    errorGroups: groups,
    topPatterns,
    clusters,
    levelDistribution,
    affectedServices,
    timeRange: { start, end, durationMs },
    criticalAnomalies,
    chronologicalEvents,
    compressedText,
    tokenMetrics,
  };
}

export function preprocessAndCompressLogs(
  rawLogs: string,
  config: AnalysisConfig
): PreprocessedLogSummary {
  const { entries, totalLines, malformedLinesCount } = parseLogs(
    rawLogs,
    config.serviceName,
    config.timeWindow
  );
  const normalized = normalizeLogs(entries);
  const { groups, duplicateLinesRemoved } = deduplicateLogs(normalized);
  const clusters = clusterErrors(groups);

  return buildCompressedSummary({
    rawLogs,
    config,
    totalLines,
    malformedLinesCount,
    normalized,
    groups,
    duplicateLinesRemoved,
    clusters,
  });
}
