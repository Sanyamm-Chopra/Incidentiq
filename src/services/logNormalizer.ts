import type { NormalizedLogEntry, ParsedLogEntry } from '../types/logs';

/**
 * Normalizes dynamic tokens (UUIDs, IPs, request IDs, numeric IDs, timestamps, memory sizes)
 * while preserving meaningful technical identifiers like HTTP status codes (500, 502) and timeout thresholds (30s).
 */
export function normalizeMessage(message: string): string {
  let normalized = message.trim();

  // 1. UUIDs (v4 / general hex-dash UUIDs)
  normalized = normalized.replace(
    /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi,
    '<UUID>'
  );

  // 2. Embedded ISO or slash timestamps
  normalized = normalized.replace(
    /\b\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b/g,
    '<TIMESTAMP>'
  );

  // 3. Request / Trace / Correlation IDs
  normalized = normalized.replace(
    /\b(req(?:uest)?[_-]?id|trace[_-]?id|correlation[_-]?id)([=:\s]+)[a-zA-Z0-9_-]{4,64}\b/gi,
    '$1$2<REQ_ID>'
  );
  normalized = normalized.replace(/\breq[-_][a-zA-Z0-9_-]{4,64}\b/gi, '<REQ_ID>');

  // 4. IPv4 addresses (optionally with :port)
  normalized = normalized.replace(
    /\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b/g,
    '<IP>'
  );

  // 5. Hex memory addresses / pointer values
  normalized = normalized.replace(/\b0x[0-9a-f]{4,}\b/gi, '<ADDR>');

  // 6. Memory / byte values (e.g., 512MB, 1.5GB, 4096 bytes)
  normalized = normalized.replace(
    /\b\d+(?:\.\d+)?\s*(?:KB|MB|GB|TB|KiB|MiB|GiB|bytes)\b/gi,
    '<MEM>'
  );

  // 7. Nginx PID#thread: *conn_id
  normalized = normalized.replace(/\b\d+#\d+:\s*\*\d+/g, '<PID>#0: *<CONN_ID>');

  // 8. Contextual numeric IDs (user 123, order #456, user_id=789, pid:4810, worker 2)
  normalized = normalized.replace(
    /\b(user|account|customer|order|session|pid|worker|thread|pod|node|shard|client|connection|conn|tx|txn|job|task|id)\s*([=:#]|is)?\s*#?\d+\b/gi,
    (_match, label: string, sep?: string) => {
      if (sep && sep.trim()) {
        return `${label}${sep === '#' ? ' #' : sep}<ID>`;
      }
      return `${label} <ID>`;
    }
  );

  // 9. Key=value numeric fields (excluding HTTP status/code)
  normalized = normalized.replace(
    /\b(?!status|code|http_status)([a-z_]+_id|port|fd|socket|offset|seq|row|line|active|waiting|max)=(\d+)\b/gi,
    '$1=<NUM>'
  );

  // 10. Retry counts like "retry 3 of 5" -> "retry <N> of <MAX>"
  normalized = normalized.replace(/\bretry\s+\d+\s+of\s+\d+\b/gi, 'retry <N> of <MAX>');
  normalized = normalized.replace(/\battempt\s+\d+\/\d+\b/gi, 'attempt <N>/<MAX>');

  // 11. Variable millisecond durations (e.g., 42ms, 12450.112 ms) while keeping short thresholds like 30s
  normalized = normalized.replace(/\b\d+(?:\.\d+)?\s*ms\b/gi, '<DURATION_MS>');

  // 12. Collapse multiple spaces
  normalized = normalized.replace(/\s+/g, ' ').trim();

  return normalized;
}

export function normalizeLogs(entries: ParsedLogEntry[]): NormalizedLogEntry[] {
  return entries.map((entry) => {
    const normalizedMessage = normalizeMessage(entry.message);
    const signature = `${entry.level}::${normalizedMessage}`;
    return {
      ...entry,
      normalizedMessage,
      signature,
    };
  });
}
