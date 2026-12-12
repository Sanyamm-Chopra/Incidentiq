import type { ErrorGroup, LogLevel, NormalizedLogEntry } from '../types/logs';

const LEVEL_WEIGHT: Record<LogLevel, number> = {
  CRITICAL: 5,
  ERROR: 4,
  WARN: 3,
  INFO: 2,
  DEBUG: 1,
  UNKNOWN: 0,
};

function compareTimestamps(
  aStr: string,
  aMs: number | null,
  bStr: string,
  bMs: number | null
): number {
  if (aMs !== null && bMs !== null) return aMs - bMs;
  if (aMs !== null) return -1;
  if (bMs !== null) return 1;
  return aStr.localeCompare(bStr);
}

export function deduplicateLogs(entries: NormalizedLogEntry[]): {
  groups: ErrorGroup[];
  duplicateLinesRemoved: number;
} {
  const map = new Map<string, ErrorGroup>();

  for (const entry of entries) {
    const existing = map.get(entry.signature);
    if (!existing) {
      map.set(entry.signature, {
        id: `grp_${map.size + 1}`,
        normalizedPattern: entry.normalizedMessage,
        level: entry.level,
        count: 1,
        firstOccurrence: entry.timestamp,
        lastOccurrence: entry.timestamp,
        firstTimestampMs: entry.timestampMs,
        lastTimestampMs: entry.timestampMs,
        representativeExample: entry.message,
        rawSamples: [entry.raw],
        stackTrace: entry.stackTrace,
        affectedServices: entry.service !== 'unknown' ? [entry.service] : [],
        requestIds: entry.requestId !== 'unknown' ? [entry.requestId] : [],
        sourceComponents: entry.sourceComponent !== 'unknown' ? [entry.sourceComponent] : [],
        clusterId: '',
      });
      continue;
    }

    existing.count += 1;

    if (LEVEL_WEIGHT[entry.level] > LEVEL_WEIGHT[existing.level]) {
      existing.level = entry.level;
    }

    if (
      entry.timestamp !== 'unknown' &&
      (existing.firstOccurrence === 'unknown' ||
        compareTimestamps(entry.timestamp, entry.timestampMs, existing.firstOccurrence, existing.firstTimestampMs) < 0)
    ) {
      existing.firstOccurrence = entry.timestamp;
      existing.firstTimestampMs = entry.timestampMs;
    }

    if (
      entry.timestamp !== 'unknown' &&
      (existing.lastOccurrence === 'unknown' ||
        compareTimestamps(entry.timestamp, entry.timestampMs, existing.lastOccurrence, existing.lastTimestampMs) > 0)
    ) {
      existing.lastOccurrence = entry.timestamp;
      existing.lastTimestampMs = entry.timestampMs;
    }

    if (existing.rawSamples.length < 3 && !existing.rawSamples.includes(entry.raw)) {
      existing.rawSamples.push(entry.raw);
    }

    if (!existing.stackTrace && entry.stackTrace) {
      existing.stackTrace = entry.stackTrace;
    }

    if (entry.service !== 'unknown' && !existing.affectedServices.includes(entry.service)) {
      existing.affectedServices.push(entry.service);
    }

    if (entry.requestId !== 'unknown' && existing.requestIds.length < 10 && !existing.requestIds.includes(entry.requestId)) {
      existing.requestIds.push(entry.requestId);
    }

    if (
      entry.sourceComponent !== 'unknown' &&
      !existing.sourceComponents.includes(entry.sourceComponent)
    ) {
      existing.sourceComponents.push(entry.sourceComponent);
    }
  }

  const groups = Array.from(map.values()).map((g) => ({
    ...g,
    affectedServices: g.affectedServices.length > 0 ? g.affectedServices : ['unknown'],
  }));

  // Sort by severity weight descending, then count descending
  groups.sort((a, b) => {
    const wDiff = LEVEL_WEIGHT[b.level] - LEVEL_WEIGHT[a.level];
    if (wDiff !== 0) return wDiff;
    return b.count - a.count;
  });

  // Reassign clean sequential IDs after sorting
  groups.forEach((g, idx) => {
    g.id = `grp_${idx + 1}`;
  });

  const duplicateLinesRemoved = Math.max(0, entries.length - groups.length);
  return { groups, duplicateLinesRemoved };
}
