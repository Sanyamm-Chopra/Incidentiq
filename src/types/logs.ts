export type LogLevel = 'CRITICAL' | 'ERROR' | 'WARN' | 'INFO' | 'DEBUG' | 'UNKNOWN';

export type LogFormat = 'standard' | 'nginx' | 'python' | 'database' | 'json' | 'unknown';

export interface ParsedLogEntry {
  lineNumber: number;
  raw: string;
  timestamp: string;
  timestampMs: number | null;
  level: LogLevel;
  service: string;
  message: string;
  stackTrace: string | null;
  requestId: string;
  sourceComponent: string;
  format: LogFormat;
}

export interface NormalizedLogEntry extends ParsedLogEntry {
  normalizedMessage: string;
  signature: string;
}

export interface ErrorGroup {
  id: string;
  normalizedPattern: string;
  level: LogLevel;
  count: number;
  firstOccurrence: string;
  lastOccurrence: string;
  firstTimestampMs: number | null;
  lastTimestampMs: number | null;
  representativeExample: string;
  rawSamples: string[];
  stackTrace: string | null;
  affectedServices: string[];
  requestIds: string[];
  sourceComponents: string[];
  clusterId: string;
}

export interface ErrorCluster {
  id: string;
  label: string;
  category: string;
  severity: LogLevel;
  totalOccurrences: number;
  uniquePatterns: number;
  firstOccurrence: string;
  lastOccurrence: string;
  affectedServices: string[];
  groupIds: string[];
  summary: string;
}

export interface TokenMetrics {
  originalTokens: number;
  compressedTokens: number;
  tokensSaved: number;
  reductionPercentage: number;
  estimationMethod: string;
}

export interface ChronologicalEvent {
  timestamp: string;
  timestampMs: number | null;
  level: LogLevel;
  service: string;
  event: string;
  count: number;
  rawSample: string;
}

export interface PreprocessedLogSummary {
  totalLines: number;
  parsedEntriesCount: number;
  malformedLinesCount: number;
  duplicateLinesRemoved: number;
  uniqueErrorGroups: number;
  errorGroups: ErrorGroup[];
  topPatterns: ErrorGroup[];
  clusters: ErrorCluster[];
  levelDistribution: Record<LogLevel, number>;
  affectedServices: string[];
  timeRange: {
    start: string;
    end: string;
    durationMs: number | null;
  };
  criticalAnomalies: string[];
  chronologicalEvents: ChronologicalEvent[];
  compressedText: string;
  tokenMetrics: TokenMetrics;
}
