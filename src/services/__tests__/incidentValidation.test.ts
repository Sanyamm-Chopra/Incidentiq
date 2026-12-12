import { describe, expect, it } from 'vitest';
import { normalizeMessage } from '../logNormalizer';
import { parseLogs } from '../logParser';
import { preprocessAndCompressLogs } from '../logCompressor';
import { runIncidentAnalysis, validateAIAnalysis, type EdgeFunctionInvoker } from '../incidentAnalyzer';
import { SAMPLE_SCENARIOS } from '../../data/sampleScenarios';
import { evaluateScenario } from '../validationRunner';
import type { AnalysisConfig, ProcessingStage } from '../../types/incident';

describe('Log Normalizer & Parser', () => {
  it('normalizes dynamic user IDs while preserving meaningful technical info', () => {
    const a = normalizeMessage('Database timeout for user 123');
    const b = normalizeMessage('Database timeout for user 456');
    expect(a).toBe('Database timeout for user <ID>');
    expect(b).toBe('Database timeout for user <ID>');
    expect(a).toBe(b);
  });

  it('normalizes UUIDs, IPs, request IDs, and memory values', () => {
    const msg =
      'Request req_abc12345 from 10.0.1.25 failed for trace 550e8400-e29b-41d4-a716-446655440000 using 512MB';
    const normalized = normalizeMessage(msg);
    expect(normalized).toContain('<REQ_ID>');
    expect(normalized).toContain('<IP>');
    expect(normalized).toContain('<UUID>');
    expect(normalized).toContain('<MEM>');
  });

  it('handles malformed lines gracefully and marks missing fields unknown', () => {
    const raw = [
      'completely unstructured garbage line without timestamp',
      '2026-12-02 10:40:01 ERROR [payments-api] db timeout after 30s',
    ].join('\n');
    const parsed = parseLogs(raw);
    expect(parsed.entries.length).toBe(2);
    expect(parsed.entries[0].timestamp).toBe('unknown');
    expect(parsed.entries[0].level).toBe('UNKNOWN');
    expect(parsed.entries[1].level).toBe('ERROR');
    expect(parsed.entries[1].service).toBe('payments-api');
  });

  it('assembles multi-line Python tracebacks into single structured entries', () => {
    const raw = [
      '2026-12-02 11:15:02,210 ERROR [billing-worker] Unhandled exception',
      'Traceback (most recent call last):',
      '  File "/app/main.py", line 10, in run',
      '    return obj.value',
      "AttributeError: 'NoneType' object has no attribute 'value'",
    ].join('\n');
    const parsed = parseLogs(raw);
    expect(parsed.entries.length).toBe(1);
    expect(parsed.entries[0].stackTrace).toContain('Traceback (most recent call last):');
    expect(parsed.entries[0].stackTrace).toContain('AttributeError');
  });

  it('respects topN configuration in compressed summary', () => {
    const scenario = SAMPLE_SCENARIOS[0];
    const summary = preprocessAndCompressLogs(scenario.logs, {
      serviceName: scenario.serviceName,
      environment: 'Production',
      timeWindow: 'all',
      topN: 3,
      enableAI: false,
      persistRawLogs: false,
    });
    expect(summary.topPatterns.length).toBeLessThanOrEqual(3);
  });

  it('validates structured AI JSON schema and rejects malformed payloads', () => {
    expect(() => validateAIAnalysis(null)).toThrow();
    expect(() => validateAIAnalysis({ incident_title: 'x' })).toThrow();
    const valid = validateAIAnalysis({
      incident_title: 'DB Outage',
      severity: 'Critical',
      summary: 'Pool exhausted',
      timeline: [{ timestamp: '2026-12-02T10:40:01Z', event: 'timeout', severity: 'ERROR', explanation: 'test' }],
      root_causes: [{ rank: 1, cause: 'Pool exhausted', confidence: 90, evidence: ['log1'], explanation: 'reason' }],
      affected_services: ['payments-api'],
      suggested_next_steps: [{ priority: 'High', action: 'Inspect pool', reason: 'exhausted' }],
      immediate_mitigation: ['Kill idle connections'],
      long_term_prevention: ['Add pool alerts'],
    });
    expect(valid.severity).toBe('Critical');
    expect(valid.root_causes[0].confidence).toBe(90);
  });
});

describe('Planted Incident Validation Suite', () => {
  for (const scenario of SAMPLE_SCENARIOS) {
    it(`passes all pipeline and root-cause checks for ${scenario.title}`, () => {
      const result = evaluateScenario(scenario);
      expect(result.checks.errorGrouping).toBe(true);
      expect(result.checks.occurrenceCountsValid).toBe(true);
      expect(result.checks.timestampsExtracted).toBe(true);
      expect(result.checks.timelineOrdered).toBe(true);
      expect(result.checks.tokenReductionPositive).toBe(true);
      expect(result.checks.rootCauseMatched).toBe(true);
      expect(result.passed).toBe(true);
    });
  }

  it('executes all 6 real processing stages in order and produces a complete report', async () => {
    const observedStages: ProcessingStage[] = [];
    const report = await runIncidentAnalysis(
      SAMPLE_SCENARIOS[0].logs,
      {
        serviceName: SAMPLE_SCENARIOS[0].serviceName,
        environment: 'Production',
        timeWindow: 'all',
        topN: 10,
        enableAI: false,
        persistRawLogs: false,
      },
      (progress) => observedStages.push(progress.stage)
    );

    expect(observedStages).toEqual([
      'parsing',
      'deduplicating',
      'grouping',
      'compressing',
      'analyzing',
      'generating',
      'complete',
    ]);
    expect(report.preprocessed.tokenMetrics.tokensSaved).toBeGreaterThan(0);
    expect(report.analysis.root_causes.length).toBeGreaterThan(0);
    expect(report.analysis.timeline.length).toBeGreaterThan(0);
    expect(report.analysis.suggested_next_steps.length).toBeGreaterThan(0);
  });
});

describe('Gemini Free Tier Integration & Error Handling', () => {
  const baseConfig: AnalysisConfig = {
    serviceName: 'payments-api',
    environment: 'Production',
    timeWindow: 'all',
    topN: 10,
    enableAI: true,
    persistRawLogs: false,
  };

  it('returns live Gemini analysis when Edge Function succeeds with valid structured JSON', async () => {
    let capturedBody: Record<string, unknown> | null = null;
    const mockSupabase: EdgeFunctionInvoker = {
      functions: {
        invoke: async (_fn, { body }) => {
          capturedBody = body;
          return {
            data: {
              mode: 'ai-live',
              modelUsed: 'gemini-4-hydrogen (Gemini Free Tier)',
              analysis: {
                incident_title: 'DB Connection Pool Saturation',
                severity: 'Critical',
                summary: 'Pool exhausted on payments-api causing 30s timeouts.',
                timeline: [
                  {
                    timestamp: '2026-12-02T10:40:01Z',
                    event: 'db timeout after 30s',
                    severity: 'ERROR',
                    explanation: 'Observed timeout spike.',
                  },
                ],
                root_causes: [
                  {
                    rank: 1,
                    cause: 'PostgreSQL connection pool exhausted',
                    confidence: 92,
                    evidence: ['database connection pool exhausted'],
                    explanation: 'Active connections reached max=50.',
                  },
                ],
                affected_services: ['payments-api'],
                suggested_next_steps: [
                  {
                    priority: 'High',
                    action: 'Inspect pg_stat_activity',
                    reason: 'Find long-running transactions',
                  },
                ],
                immediate_mitigation: ['Terminate idle-in-transaction sessions'],
                long_term_prevention: ['Configure statement_timeout'],
              },
            },
            error: null,
          };
        },
      },
    };

    const report = await runIncidentAnalysis(SAMPLE_SCENARIOS[0].logs, baseConfig, undefined, mockSupabase);
    expect(report.mode).toBe('ai-live');
    expect(report.modelUsed).toBe('gemini-4-hydrogen (Gemini Free Tier)');
    expect(report.fallbackReason).toBeUndefined();
    expect(report.analysis.incident_title).toBe('DB Connection Pool Saturation');
    expect(typeof capturedBody?.['compressedSummary']).toBe('string');
  });

  it('extracts invalid API key error and falls back cleanly to Demo Mode', async () => {
    const mockSupabase: EdgeFunctionInvoker = {
      functions: {
        invoke: async () => ({
          data: null,
          error: {
            message: 'Edge Function returned a non-2xx status code',
            context: new Response(
              JSON.stringify({ error: 'Invalid or unauthorized GEMINI_API_KEY in Supabase secrets.' }),
              { status: 401, headers: { 'Content-Type': 'application/json' } }
            ),
          },
        }),
      },
    };

    const report = await runIncidentAnalysis(SAMPLE_SCENARIOS[0].logs, baseConfig, undefined, mockSupabase);
    expect(report.mode).toBe('demo-deterministic');
    expect(report.fallbackReason).toContain('Invalid or unauthorized GEMINI_API_KEY');
    expect(report.analysis.root_causes.length).toBeGreaterThan(0);
  });

  it('handles Free Tier rate limit / quota exhaustion (429) with Demo Mode fallback', async () => {
    const mockSupabase: EdgeFunctionInvoker = {
      functions: {
        invoke: async () => ({
          data: null,
          error: {
            message: 'Edge Function returned a non-2xx status code',
            context: new Response(
              JSON.stringify({ error: 'Gemini Free Tier rate limit or daily quota exhausted.' }),
              { status: 429, headers: { 'Content-Type': 'application/json' } }
            ),
          },
        }),
      },
    };

    const report = await runIncidentAnalysis(SAMPLE_SCENARIOS[0].logs, baseConfig, undefined, mockSupabase);
    expect(report.mode).toBe('demo-deterministic');
    expect(report.fallbackReason).toContain('rate limit or daily quota exhausted');
  });

  it('handles unavailable model (404) with Demo Mode fallback', async () => {
    const mockSupabase: EdgeFunctionInvoker = {
      functions: {
        invoke: async () => ({
          data: null,
          error: {
            message: 'Edge Function returned a non-2xx status code',
            context: new Response(
              JSON.stringify({ error: 'Gemini model "unknown-model" was not found or is unavailable.' }),
              { status: 404, headers: { 'Content-Type': 'application/json' } }
            ),
          },
        }),
      },
    };

    const report = await runIncidentAnalysis(SAMPLE_SCENARIOS[0].logs, baseConfig, undefined, mockSupabase);
    expect(report.mode).toBe('demo-deterministic');
    expect(report.fallbackReason).toContain('was not found or is unavailable');
  });

  it('handles network failures and malformed AI responses with Demo Mode fallback', async () => {
    const networkFailSupabase: EdgeFunctionInvoker = {
      functions: {
        invoke: async () => {
          throw new Error('Failed to fetch');
        },
      },
    };
    const netReport = await runIncidentAnalysis(SAMPLE_SCENARIOS[0].logs, baseConfig, undefined, networkFailSupabase);
    expect(netReport.mode).toBe('demo-deterministic');
    expect(netReport.fallbackReason).toContain('Failed to fetch');

    const malformedSupabase: EdgeFunctionInvoker = {
      functions: {
        invoke: async () => ({
          data: { mode: 'ai-live', analysis: { bad: 'shape' } },
          error: null,
        }),
      },
    };
    const badReport = await runIncidentAnalysis(SAMPLE_SCENARIOS[0].logs, baseConfig, undefined, malformedSupabase);
    expect(badReport.mode).toBe('demo-deterministic');
    expect(badReport.fallbackReason).toContain('Malformed LLM response');
  });
});
