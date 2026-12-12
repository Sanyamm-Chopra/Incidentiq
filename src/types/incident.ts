import type { PreprocessedLogSummary } from './logs';

export type Environment = 'Production' | 'Staging' | 'Development';
export type TimeWindow = '15m' | '1h' | '6h' | '24h' | 'all';
export type IncidentSeverity = 'Critical' | 'High' | 'Medium' | 'Low';
export type AnalysisMode = 'ai-live' | 'demo-deterministic';

export interface AnalysisConfig {
  serviceName: string;
  environment: Environment;
  timeWindow: TimeWindow;
  topN: number;
  enableAI: boolean;
  persistRawLogs: boolean;
}

export interface TimelineItem {
  timestamp: string;
  event: string;
  severity: string;
  explanation: string;
  rawSamples?: string[];
}

export interface RootCauseHypothesis {
  rank: number;
  cause: string;
  confidence: number;
  evidence: string[];
  explanation: string;
}

export interface SuggestedStep {
  id?: string;
  priority: 'High' | 'Medium' | 'Low' | string;
  action: string;
  reason: string;
  expected_outcome?: string;
}

export interface AIIncidentAnalysis {
  incident_title: string;
  severity: IncidentSeverity;
  summary: string;
  timeline: TimelineItem[];
  root_causes: RootCauseHypothesis[];
  affected_services: string[];
  suggested_next_steps: SuggestedStep[];
  immediate_mitigation: string[];
  long_term_prevention: string[];
}

export interface IncidentReport {
  id: string;
  createdAt: string;
  config: AnalysisConfig;
  mode: AnalysisMode;
  modelUsed: string;
  fallbackReason?: string;
  processingTimeMs: number;
  preprocessed: PreprocessedLogSummary;
  analysis: AIIncidentAnalysis;
  completedStepIds: string[];
  rawLogs?: string;
}

export type ProcessingStage =
  | 'idle'
  | 'parsing'
  | 'deduplicating'
  | 'grouping'
  | 'compressing'
  | 'analyzing'
  | 'generating'
  | 'complete'
  | 'error';

export interface StageProgress {
  stage: ProcessingStage;
  label: string;
  percent: number;
}

export interface IncidentHistoryRecord {
  id: string;
  created_at: string;
  incident_title: string;
  service_name: string;
  environment: Environment;
  severity: IncidentSeverity;
  total_log_lines: number;
  unique_error_groups: number;
  token_reduction_pct: number;
  top_root_cause: string;
  mode: AnalysisMode;
  report: IncidentReport;
  raw_logs_persisted: boolean;
}
