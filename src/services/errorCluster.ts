import type { ErrorCluster, ErrorGroup, LogLevel } from '../types/logs';

interface ClusterRule {
  category: string;
  label: string;
  keywords: RegExp;
}

const CLUSTER_RULES: ClusterRule[] = [
  {
    category: 'Database & Connection Pool',
    label: 'Database Connectivity & Pool Exhaustion',
    keywords:
      /\b(db|database|postgres|postgresql|mysql|pgbouncer|sql|query|connection pool|pool exhausted|too many clients|connection slots|deadlock|lock wait|psycopg|sqlalchemy|timeout after \d+s)\b/i,
  },
  {
    category: 'Upstream & Network Gateway',
    label: 'Upstream Service & Network Failure',
    keywords:
      /\b(502|503|504|bad gateway|upstream|connection refused|econnrefused|econnreset|etimedout|connect\(\) failed|nginx|gateway|proxy|dns|socket|host unreachable)\b/i,
  },
  {
    category: 'Application Crash & Exceptions',
    label: 'Unhandled Application Exceptions & Restarts',
    keywords:
      /\b(traceback|nonetype|nullpointer|typeerror|attributeerror|keyerror|valueerror|indexerror|runtimeerror|unhandled|exception|crash|worker exited|segfault|panic|500 response|internal server error)\b/i,
  },
  {
    category: 'Authentication & Rate Limiting',
    label: 'Auth Failures & Traffic Throttling',
    keywords:
      /\b(401|403|429|unauthorized|forbidden|rate limit|too many requests|jwt|token expired|invalid signature)\b/i,
  },
  {
    category: 'Resource & Capacity Limits',
    label: 'Memory, CPU & Storage Saturation',
    keywords:
      /\b(oom|out of memory|heap|memory limit|enospc|disk full|cpu|thread pool|queue full|circuit breaker)\b/i,
  },
  {
    category: 'Service Lifecycle & Retries',
    label: 'Retries, Restarts & Service Recovery',
    keywords:
      /\b(retry|retrying|backoff|restart|restarted|starting|listening|recovered|recovery|healthcheck|healthy|ready)\b/i,
  },
];

const LEVEL_WEIGHT: Record<LogLevel, number> = {
  CRITICAL: 5,
  ERROR: 4,
  WARN: 3,
  INFO: 2,
  DEBUG: 1,
  UNKNOWN: 0,
};

function classifyGroup(group: ErrorGroup): { category: string; label: string } {
  const haystack = `${group.normalizedPattern} ${group.stackTrace ?? ''} ${group.affectedServices.join(' ')}`;
  for (const rule of CLUSTER_RULES) {
    if (rule.keywords.test(haystack)) {
      return { category: rule.category, label: rule.label };
    }
  }
  return {
    category: 'General System Events',
    label: 'Other Application & Infrastructure Logs',
  };
}

export function clusterErrors(groups: ErrorGroup[]): ErrorCluster[] {
  const clusterMap = new Map<string, {
    category: string;
    label: string;
    groups: ErrorGroup[];
  }>();

  for (const group of groups) {
    const { category, label } = classifyGroup(group);
    const existing = clusterMap.get(category);
    if (!existing) {
      clusterMap.set(category, { category, label, groups: [group] });
    } else {
      existing.groups.push(group);
    }
  }

  const clusters: ErrorCluster[] = [];
  let idx = 1;

  for (const entry of clusterMap.values()) {
    const clusterId = `cluster_${idx++}`;
    let highestSeverity: LogLevel = 'UNKNOWN';
    let totalOccurrences = 0;
    const services = new Set<string>();
    let firstOccurrence = 'unknown';
    let firstMs: number | null = null;
    let lastOccurrence = 'unknown';
    let lastMs: number | null = null;

    for (const g of entry.groups) {
      g.clusterId = clusterId;
      totalOccurrences += g.count;
      if (LEVEL_WEIGHT[g.level] > LEVEL_WEIGHT[highestSeverity]) {
        highestSeverity = g.level;
      }
      for (const s of g.affectedServices) {
        if (s !== 'unknown') services.add(s);
      }
      if (g.firstOccurrence !== 'unknown') {
        if (firstOccurrence === 'unknown' || (g.firstTimestampMs !== null && (firstMs === null || g.firstTimestampMs < firstMs))) {
          firstOccurrence = g.firstOccurrence;
          firstMs = g.firstTimestampMs;
        }
      }
      if (g.lastOccurrence !== 'unknown') {
        if (lastOccurrence === 'unknown' || (g.lastTimestampMs !== null && (lastMs === null || g.lastTimestampMs > lastMs))) {
          lastOccurrence = g.lastOccurrence;
          lastMs = g.lastTimestampMs;
        }
      }
    }

    const topPatterns = entry.groups
      .slice()
      .sort((a, b) => b.count - a.count)
      .slice(0, 3)
      .map((g) => `"${g.normalizedPattern}" (${g.count}x)`)
      .join('; ');

    clusters.push({
      id: clusterId,
      label: entry.label,
      category: entry.category,
      severity: highestSeverity,
      totalOccurrences,
      uniquePatterns: entry.groups.length,
      firstOccurrence,
      lastOccurrence,
      affectedServices: services.size > 0 ? Array.from(services) : ['unknown'],
      groupIds: entry.groups.map((g) => g.id),
      summary: `${entry.groups.length} pattern(s), ${totalOccurrences} total events. Top: ${topPatterns}`,
    });
  }

  clusters.sort((a, b) => {
    const sevDiff = LEVEL_WEIGHT[b.severity] - LEVEL_WEIGHT[a.severity];
    if (sevDiff !== 0) return sevDiff;
    return b.totalOccurrences - a.totalOccurrences;
  });

  return clusters;
}
