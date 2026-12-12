import { SAMPLE_SCENARIOS, type SampleScenario } from '../data/sampleScenarios';
import { preprocessAndCompressLogs } from './logCompressor';
import { generateDeterministicAnalysis } from './incidentAnalyzer';
import type { AnalysisConfig } from '../types/incident';

export interface ValidationCaseResult {
  scenarioId: string;
  scenarioTitle: string;
  passed: boolean;
  checks: {
    errorGrouping: boolean;
    occurrenceCountsValid: boolean;
    timestampsExtracted: boolean;
    timelineOrdered: boolean;
    tokenReductionPositive: boolean;
    rootCauseMatched: boolean;
  };
  measured: {
    totalLines: number;
    uniqueErrorGroups: number;
    duplicateLinesRemoved: number;
    originalTokens: number;
    compressedTokens: number;
    tokenReductionPct: number;
    processingTimeMs: number;
    topRootCause: string;
    topRootCauseConfidence: number;
    expectedKeywords: string[];
  };
}

export interface ValidationSuiteReport {
  executedAt: string;
  totalCases: number;
  passedCases: number;
  failedCases: number;
  rootCauseAccuracyPct: number;
  avgTokenReductionPct: number;
  totalProcessingTimeMs: number;
  results: ValidationCaseResult[];
}

export function evaluateScenario(scenario: SampleScenario): ValidationCaseResult {
  const started = performance.now();
  const config: AnalysisConfig = {
    serviceName: scenario.serviceName,
    environment: scenario.environment,
    timeWindow: 'all',
    topN: 10,
    enableAI: false,
    persistRawLogs: false,
  };

  const preprocessed = preprocessAndCompressLogs(scenario.logs, config);
  const analysis = generateDeterministicAnalysis(preprocessed, config);
  const elapsedMs = Math.max(1, Math.round(performance.now() - started));

  const errorGrouping =
    preprocessed.uniqueErrorGroups > 0 &&
    preprocessed.uniqueErrorGroups < preprocessed.totalLines &&
    preprocessed.clusters.length > 0;

  const summedGroupCounts = preprocessed.errorGroups.reduce((sum, g) => sum + g.count, 0);
  const occurrenceCountsValid =
    summedGroupCounts === preprocessed.parsedEntriesCount &&
    preprocessed.errorGroups.some((g) => g.count > 1);

  const timestampsExtracted =
    preprocessed.timeRange.start !== 'unknown' &&
    preprocessed.timeRange.end !== 'unknown' &&
    preprocessed.errorGroups.every(
      (g) => g.firstOccurrence !== 'unknown' && g.lastOccurrence !== 'unknown'
    );

  // Verify chronological events are non-decreasing by timestampMs
  let timelineOrdered = preprocessed.chronologicalEvents.length > 0;
  let prevMs: number | null = null;
  for (const ev of preprocessed.chronologicalEvents) {
    if (ev.timestampMs !== null) {
      if (prevMs !== null && ev.timestampMs < prevMs) {
        timelineOrdered = false;
        break;
      }
      prevMs = ev.timestampMs;
    }
  }

  const tokenReductionPositive =
    preprocessed.tokenMetrics.originalTokens > preprocessed.tokenMetrics.compressedTokens &&
    preprocessed.tokenMetrics.reductionPercentage > 0;

  const topCause = analysis.root_causes[0]?.cause ?? '';
  const causeCorpus = analysis.root_causes
    .slice(0, 2)
    .map((r) => `${r.cause} ${r.explanation}`.toLowerCase())
    .join(' ');
  const rootCauseMatched = scenario.plantedRootCauseKeywords.some((kw) =>
    causeCorpus.includes(kw.toLowerCase())
  );

  const passed =
    errorGrouping &&
    occurrenceCountsValid &&
    timestampsExtracted &&
    timelineOrdered &&
    tokenReductionPositive &&
    rootCauseMatched;

  return {
    scenarioId: scenario.id,
    scenarioTitle: scenario.title,
    passed,
    checks: {
      errorGrouping,
      occurrenceCountsValid,
      timestampsExtracted,
      timelineOrdered,
      tokenReductionPositive,
      rootCauseMatched,
    },
    measured: {
      totalLines: preprocessed.totalLines,
      uniqueErrorGroups: preprocessed.uniqueErrorGroups,
      duplicateLinesRemoved: preprocessed.duplicateLinesRemoved,
      originalTokens: preprocessed.tokenMetrics.originalTokens,
      compressedTokens: preprocessed.tokenMetrics.compressedTokens,
      tokenReductionPct: preprocessed.tokenMetrics.reductionPercentage,
      processingTimeMs: elapsedMs,
      topRootCause: topCause,
      topRootCauseConfidence: analysis.root_causes[0]?.confidence ?? 0,
      expectedKeywords: scenario.plantedRootCauseKeywords,
    },
  };
}

export function runValidationSuite(): ValidationSuiteReport {
  const results = SAMPLE_SCENARIOS.map(evaluateScenario);
  const passedCases = results.filter((r) => r.passed).length;
  const failedCases = results.length - passedCases;
  const rootCauseMatches = results.filter((r) => r.checks.rootCauseMatched).length;
  const avgTokenReductionPct =
    results.length > 0
      ? Number(
          (
            results.reduce((sum, r) => sum + r.measured.tokenReductionPct, 0) / results.length
          ).toFixed(1)
        )
      : 0;
  const totalProcessingTimeMs = results.reduce(
    (sum, r) => sum + r.measured.processingTimeMs,
    0
  );

  return {
    executedAt: new Date().toISOString(),
    totalCases: results.length,
    passedCases,
    failedCases,
    rootCauseAccuracyPct:
      results.length > 0 ? Math.round((rootCauseMatches / results.length) * 100) : 0,
    avgTokenReductionPct,
    totalProcessingTimeMs,
    results,
  };
}
