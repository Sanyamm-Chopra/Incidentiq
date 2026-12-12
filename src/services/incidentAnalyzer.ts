import type {
  AIIncidentAnalysis,
  AnalysisConfig,
  AnalysisMode,
  IncidentReport,
  IncidentSeverity,
  RootCauseHypothesis,
  StageProgress,
  SuggestedStep,
  TimelineItem,
} from '../types/incident';
import type { PreprocessedLogSummary } from '../types/logs';
import { parseLogs } from './logParser';
import { normalizeLogs } from './logNormalizer';
import { deduplicateLogs } from './logDeduplicator';
import { clusterErrors } from './errorCluster';
import { buildCompressedSummary } from './logCompressor';
import { getSupabaseClient, isSupabaseConfigured } from './supabaseClient';

export function validateAIAnalysis(payload: unknown): AIIncidentAnalysis {
  if (!payload || typeof payload !== 'object') {
    throw new Error('Malformed LLM response: expected JSON object.');
  }

  const obj = payload as Record<string, unknown>;
  const validSeverities: IncidentSeverity[] = ['Critical', 'High', 'Medium', 'Low'];
  const severity = validSeverities.includes(obj.severity as IncidentSeverity)
    ? (obj.severity as IncidentSeverity)
    : 'High';

  if (typeof obj.incident_title !== 'string' || !obj.incident_title.trim()) {
    throw new Error('Malformed LLM response: missing incident_title.');
  }
  if (typeof obj.summary !== 'string' || !obj.summary.trim()) {
    throw new Error('Malformed LLM response: missing summary.');
  }
  if (!Array.isArray(obj.timeline) || !Array.isArray(obj.root_causes)) {
    throw new Error('Malformed LLM response: timeline and root_causes must be arrays.');
  }

  const timeline: TimelineItem[] = obj.timeline.map((item) => {
    const t = (item ?? {}) as Record<string, unknown>;
    return {
      timestamp: String(t.timestamp ?? 'unknown'),
      event: String(t.event ?? 'Log event'),
      severity: String(t.severity ?? 'INFO'),
      explanation: String(t.explanation ?? ''),
      rawSamples: Array.isArray(t.rawSamples) ? t.rawSamples.map(String) : undefined,
    };
  });

  const root_causes: RootCauseHypothesis[] = obj.root_causes.map((rc, index) => {
    const r = (rc ?? {}) as Record<string, unknown>;
    const rawConf = Number(r.confidence ?? 0);
    return {
      rank: Number(r.rank ?? index + 1),
      cause: String(r.cause ?? 'Unknown root cause'),
      confidence: Number.isFinite(rawConf) ? Math.max(0, Math.min(100, Math.round(rawConf))) : 50,
      evidence: Array.isArray(r.evidence) ? r.evidence.map(String) : [],
      explanation: String(r.explanation ?? ''),
    };
  });

  const suggested_next_steps: SuggestedStep[] = Array.isArray(obj.suggested_next_steps)
    ? obj.suggested_next_steps.map((s, idx) => {
        const step = (s ?? {}) as Record<string, unknown>;
        return {
          id: String(step.id ?? `step_${idx + 1}`),
          priority: String(step.priority ?? 'Medium'),
          action: String(step.action ?? ''),
          reason: String(step.reason ?? ''),
          expected_outcome: step.expected_outcome ? String(step.expected_outcome) : undefined,
        };
      })
    : [];

  return {
    incident_title: obj.incident_title.trim(),
    severity,
    summary: obj.summary.trim(),
    timeline,
    root_causes,
    affected_services: Array.isArray(obj.affected_services)
      ? obj.affected_services.map(String)
      : [],
    suggested_next_steps,
    immediate_mitigation: Array.isArray(obj.immediate_mitigation)
      ? obj.immediate_mitigation.map(String)
      : [],
    long_term_prevention: Array.isArray(obj.long_term_prevention)
      ? obj.long_term_prevention.map(String)
      : [],
  };
}

function inferSeverity(summary: PreprocessedLogSummary): IncidentSeverity {
  const { CRITICAL, ERROR, WARN } = summary.levelDistribution;
  if (CRITICAL > 0 || ERROR >= 15) return 'Critical';
  if (ERROR >= 4) return 'High';
  if (ERROR > 0 || WARN >= 5) return 'Medium';
  return 'Low';
}

/**
 * Deterministic analysis engine built directly from preprocessed clusters, patterns,
 * stack traces, and chronological transitions. Used in Demo Mode or when AI toggle is disabled.
 */
export function generateDeterministicAnalysis(
  summary: PreprocessedLogSummary,
  config: AnalysisConfig
): AIIncidentAnalysis {
  const severity = inferSeverity(summary);
  const errorPatterns = summary.errorGroups.filter(
    (g) => g.level === 'CRITICAL' || g.level === 'ERROR' || g.level === 'WARN'
  );
  const allText = summary.errorGroups
    .map((g) => `${g.normalizedPattern} ${g.stackTrace ?? ''}`)
    .join('\n')
    .toLowerCase();

  const hypotheses: RootCauseHypothesis[] = [];
  let title = `Log Incident Analysis (${config.serviceName || summary.affectedServices[0] || 'System'})`;

  const dbGroups = summary.errorGroups.filter((g) =>
    /\b(db|database|postgres|mysql|pool|too many clients|connection slots|timeout after \d+s|psycopg|sqlalchemy)\b/i.test(
      `${g.normalizedPattern} ${g.stackTrace ?? ''}`
    )
  );
  const pyCrashGroups = summary.errorGroups.filter((g) =>
    /\b(traceback|nonetype|attributeerror|typeerror|keyerror|valueerror|zero|worker exited|exception)\b/i.test(
      `${g.normalizedPattern} ${g.stackTrace ?? ''}`
    )
  );
  const nginxUpstreamGroups = summary.errorGroups.filter((g) =>
    /\b(502|503|504|bad gateway|upstream|connection refused|connect\(\) failed|nginx|econnrefused)\b/i.test(
      `${g.normalizedPattern} ${g.stackTrace ?? ''}`
    )
  );

  // Hypothesis scoring strictly from observed log evidence
  if (dbGroups.length > 0) {
    const dbHits = dbGroups.reduce((acc, g) => acc + g.count, 0);
    const hasPoolExhausted = /pool exhausted|too many clients|connection slots/i.test(allText);
    const confidence = Math.min(94, 58 + dbGroups.length * 8 + (hasPoolExhausted ? 16 : 0));
    title = hasPoolExhausted
      ? 'Database Connection Pool Exhaustion Causing Downstream Timeouts'
      : 'Database Connectivity & Query Timeout Degradation';

    hypotheses.push({
      rank: 1,
      cause: hasPoolExhausted
        ? 'Database connection pool exhaustion causing query timeouts and cascading 500 responses'
        : 'Database connection latency or lock contention causing request timeouts',
      confidence,
      evidence: dbGroups
        .slice(0, 4)
        .map((g) => `[${g.level}] ${g.count}x: "${g.representativeExample}" (First: ${g.firstOccurrence})`),
      explanation: `Observed ${dbHits} database-related failure events across ${dbGroups.length} distinct error pattern(s). ${
        hasPoolExhausted
          ? 'Explicit pool saturation messages coincide with 30s timeouts and retry amplification from downstream APIs.'
          : 'Repeated database timeout patterns precede downstream HTTP 500 errors.'
      }`,
    });
  }

  if (pyCrashGroups.length > 0) {
    const pyHits = pyCrashGroups.reduce((acc, g) => acc + g.count, 0);
    const hasNoneType = /nonetype|attributeerror/i.test(allText);
    const hasTraceback = pyCrashGroups.some((g) => Boolean(g.stackTrace));
    const confidence = Math.min(95, 62 + (hasNoneType ? 15 : 6) + (hasTraceback ? 12 : 0));
    if (hypotheses.length === 0) {
      title = hasNoneType
        ? 'Python Application Crash Due to Unhandled NoneType AttributeError'
        : 'Unhandled Python Application Exception & Worker Restart Loop';
    }

    hypotheses.push({
      rank: hypotheses.length + 1,
      cause: hasNoneType
        ? 'Unhandled NoneType dereference (AttributeError) crashing Python request workers'
        : 'Unhandled runtime exception causing repeated Python worker crashes and restarts',
      confidence,
      evidence: pyCrashGroups.slice(0, 4).map((g) => {
        const traceSnippet = g.stackTrace
          ? ` | Trace: ${g.stackTrace.split('\n').slice(-1)[0]}`
          : '';
        return `[${g.level}] ${g.count}x: "${g.representativeExample}"${traceSnippet}`;
      }),
      explanation: `Detected ${pyHits} crash/exception log entries. ${
        hasTraceback
          ? 'Captured Python traceback confirms an unhandled exception path without defensive null checking, triggering worker termination and restarts.'
          : 'Repeated application failure signatures align with process restart events.'
      }`,
    });
  }

  if (nginxUpstreamGroups.length > 0) {
    const upHits = nginxUpstreamGroups.reduce((acc, g) => acc + g.count, 0);
    const hasConnRefused = /connection refused|111: connection refused|econnrefused/i.test(allText);
    const has502 = /\b502\b|bad gateway/i.test(allText);
    const confidence = Math.min(93, 60 + (hasConnRefused ? 16 : 6) + (has502 ? 12 : 0));
    if (hypotheses.length === 0) {
      title = 'Nginx Upstream Service Connection Refused & 502 Bad Gateway Outage';
    }

    hypotheses.push({
      rank: hypotheses.length + 1,
      cause: hasConnRefused
        ? 'Upstream backend application unavailable (TCP connection refused), causing Nginx 502 Bad Gateway errors'
        : 'Upstream proxy timeout or unhealthy backend pool causing gateway 5xx responses',
      confidence,
      evidence: nginxUpstreamGroups
        .slice(0, 4)
        .map((g) => `[${g.level}] ${g.count}x: "${g.representativeExample}"`),
      explanation: `Found ${upHits} gateway/upstream error events. ${
        hasConnRefused
          ? 'Nginx reports immediate connection refusal (errno 111) to the upstream backend socket rather than slow response latency, pointing to a crashed, stopped, or misrouted upstream process.'
          : 'Gateway timeouts and retries indicate upstream instability.'
      }`,
    });
  }

  // Secondary/fallback hypothesis from top remaining cluster if needed
  if (hypotheses.length === 0 && errorPatterns.length > 0) {
    const top = errorPatterns[0];
    title = `${top.level} Spike in ${top.affectedServices.join(', ')}`;
    hypotheses.push({
      rank: 1,
      cause: `Recurring ${top.level} pattern: ${top.normalizedPattern}`,
      confidence: 65,
      evidence: errorPatterns
        .slice(0, 4)
        .map((g) => `[${g.level}] ${g.count}x: "${g.representativeExample}"`),
      explanation: `Based strictly on log frequency, "${top.normalizedPattern}" accounts for ${top.count} occurrences between ${top.firstOccurrence} and ${top.lastOccurrence}. Additional telemetry (metrics/traces) is recommended to confirm root cause.`,
    });
  } else if (hypotheses.length === 0) {
    title = 'No Critical Incidents Detected in Supplied Logs';
    hypotheses.push({
      rank: 1,
      cause: 'Insufficient error evidence — logs contain primarily informational or debug entries',
      confidence: 35,
      evidence: summary.topPatterns
        .slice(0, 3)
        .map((g) => `[${g.level}] ${g.count}x: "${g.representativeExample}"`),
      explanation: 'No ERROR or CRITICAL log entries were found in the supplied input.',
    });
  }

  // Add secondary hypothesis on retry amplification or cascading impact when multiple groups exist
  const retryGroup = summary.errorGroups.find((g) => /\bretry\b/i.test(g.normalizedPattern));
  if (retryGroup && hypotheses.length < 3) {
    hypotheses.push({
      rank: hypotheses.length + 1,
      cause: 'Retry storm / client retry amplification compounding load on degraded dependency',
      confidence: 54,
      evidence: [
        `[${retryGroup.level}] ${retryGroup.count}x: "${retryGroup.representativeExample}"`,
      ],
      explanation:
        'Observed retry log messages occurring concurrently with primary failures. Unbounded or synchronous retries without jitter/circuit-breaking can prolong recovery.',
    });
  }

  hypotheses.sort((a, b) => b.confidence - a.confidence);
  hypotheses.forEach((h, i) => {
    h.rank = i + 1;
  });

  // Build chronological timeline from compressed events (enriching with rawSamples)
  const timelineEvents = summary.chronologicalEvents
    .filter((ev) => ev.level !== 'DEBUG')
    .slice(0, 18);
  const timeline: TimelineItem[] = timelineEvents.map((ev) => {
    const matchingGroup = summary.errorGroups.find(
      (g) => g.normalizedPattern === ev.event && g.level === ev.level
    );
    const countNote = ev.count > 1 ? ` Repeated ${ev.count} consecutive times.` : '';
    return {
      timestamp: ev.timestamp,
      event: `${ev.service !== 'unknown' ? `[${ev.service}] ` : ''}${ev.event}`,
      severity: ev.level,
      explanation: `Observed ${ev.level} event${ev.service !== 'unknown' ? ` on ${ev.service}` : ''}.${countNote}`,
      rawSamples: matchingGroup ? matchingGroup.rawSamples : [ev.rawSample],
    };
  });

  // Actionable steps tailored to observed evidence
  const suggested_next_steps: SuggestedStep[] = [];
  const immediate_mitigation: string[] = [];
  const long_term_prevention: string[] = [];

  if (dbGroups.length > 0) {
    suggested_next_steps.push(
      {
        id: 'step_db_1',
        priority: 'High',
        action: 'Inspect active database connections and pg_stat_activity / connection pool metrics',
        reason: 'Logs show connection pool exhaustion and 30s database timeouts.',
        expected_outcome: 'Identify leaked transactions, long-running locks, or exhausted pool slots.',
      },
      {
        id: 'step_db_2',
        priority: 'High',
        action: 'Check slow query logs and lock contention during the exact incident window',
        reason: `Errors peaked between ${summary.timeRange.start} and ${summary.timeRange.end}.`,
        expected_outcome: 'Pinpoint blocking queries holding connections beyond timeout thresholds.',
      }
    );
    immediate_mitigation.push(
      'Terminate idle-in-transaction database sessions and temporarily scale PgBouncer / pool max_connections if DB CPU/RAM permits.',
      'Enable or tighten circuit breakers on downstream callers (e.g., payments-api, checkout) to stop retry storms.'
    );
    long_term_prevention.push(
      'Configure explicit statement_timeout, idle_in_transaction_session_timeout, and bounded connection pool sizes per pod.',
      'Add connection pool saturation alerts (warning at 75% utilization) and exponential backoff with jitter on retries.'
    );
  }

  if (pyCrashGroups.length > 0) {
    suggested_next_steps.push(
      {
        id: 'step_py_1',
        priority: 'High',
        action: 'Inspect the failing frame and null-check missing payload fields in the Python traceback',
        reason: 'Unhandled AttributeError/NoneType exception crashed worker processes.',
        expected_outcome: 'Confirm which upstream response or DB query returned None unexpectedly.',
      },
      {
        id: 'step_py_2',
        priority: 'Medium',
        action: 'Review recent deployments or schema changes prior to the first crash timestamp',
        reason: 'Sudden onset of unhandled exceptions often correlates with contract or code changes.',
        expected_outcome: 'Determine whether an immediate rollback restores worker stability.',
      }
    );
    immediate_mitigation.push(
      'Roll back the offending application release or deploy a defensive guard against None/null values on the failing handler.',
      'Increase supervisor/pod readiness probe sensitivity and cap crash-loop restart backoff.'
    );
    long_term_prevention.push(
      'Enforce strict Pydantic/typing validation on external inputs and DB lookups before attribute access.',
      'Add regression unit tests reproducing the exact NoneType payload from the captured traceback.'
    );
  }

  if (nginxUpstreamGroups.length > 0) {
    suggested_next_steps.push(
      {
        id: 'step_ngx_1',
        priority: 'High',
        action: 'Verify upstream backend process health, listening port, and container readiness',
        reason: 'Nginx logged connection refused / 502 Bad Gateway when dialing upstream.',
        expected_outcome: 'Confirm whether upstream crashed, restarted, or shifted endpoints.',
      },
      {
        id: 'step_ngx_2',
        priority: 'Medium',
        action: 'Cross-check Nginx upstream DNS resolution and keepalive/timeout directives',
        reason: 'Stale upstream IPs or abrupt worker shutdowns trigger 502 responses.',
        expected_outcome: 'Ensure proxy_next_upstream and health checks route away from dead instances.',
      }
    );
    immediate_mitigation.push(
      'Restart or scale out the unhealthy upstream backend service and drain failed instances from Nginx upstream.',
      'Verify security groups/network policies and target port bindings on the upstream host.'
    );
    long_term_prevention.push(
      'Implement graceful shutdown (SIGTERM drain) on upstream servers so in-flight connections complete cleanly.',
      'Configure active upstream health checks and dynamic service discovery with short DNS TTLs.'
    );
  }

  if (suggested_next_steps.length === 0) {
    suggested_next_steps.push({
      id: 'step_gen_1',
      priority: 'Medium',
      action: 'Correlate top recurring patterns with infrastructure CPU/memory/latency dashboards',
      reason: 'Verify whether observed warnings or errors align with resource pressure.',
      expected_outcome: 'Establish broader system context beyond the current log slice.',
    });
    immediate_mitigation.push('Monitor error rate trend and validate service health endpoints.');
    long_term_prevention.push('Standardize structured JSON logging with consistent service and request_id fields.');
  }

  const topHyp = hypotheses[0];
  const summaryText = `Analyzed ${summary.totalLines} raw log lines (${summary.uniqueErrorGroups} unique patterns across ${summary.affectedServices.join(', ')}). Compression reduced input by ${summary.tokenMetrics.reductionPercentage}% (${summary.tokenMetrics.tokensSaved} estimated tokens saved). Primary finding (${topHyp.confidence}% evidence confidence): ${topHyp.cause}.`;

  return {
    incident_title: title,
    severity,
    summary: summaryText,
    timeline,
    root_causes: hypotheses,
    affected_services: summary.affectedServices,
    suggested_next_steps,
    immediate_mitigation,
    long_term_prevention,
  };
}

function nextFrame(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

export interface EdgeFunctionInvoker {
  functions: {
    invoke: (
      fnName: string,
      options: { body: Record<string, unknown> }
    ) => Promise<{ data: unknown; error: unknown }>;
  };
}

async function extractEdgeFunctionErrorMessage(error: unknown): Promise<string> {
  if (!error || typeof error !== 'object') {
    return 'Unknown Edge Function error.';
  }
  const errObj = error as { message?: string; context?: Response };
  if (errObj.context && typeof errObj.context.json === 'function') {
    try {
      const cloned = typeof errObj.context.clone === 'function' ? errObj.context.clone() : errObj.context;
      const body = (await cloned.json()) as { error?: string };
      if (body && typeof body.error === 'string' && body.error.trim()) {
        return body.error.trim();
      }
    } catch {
      // Fall back to error.message if response body is not JSON
    }
  }
  return errObj.message || 'Failed to invoke analyze-incident Edge Function.';
}

export async function runIncidentAnalysis(
  rawLogs: string,
  config: AnalysisConfig,
  onProgress?: (progress: StageProgress) => void,
  customSupabase?: EdgeFunctionInvoker | null
): Promise<IncidentReport> {
  const startedAt = performance.now();

  if (!rawLogs || rawLogs.trim().length === 0) {
    throw new Error('No log content provided. Paste logs or upload a .log/.txt file.');
  }

  onProgress?.({ stage: 'parsing', label: 'Parsing logs...', percent: 15 });
  await nextFrame();
  const { entries, totalLines, malformedLinesCount } = parseLogs(
    rawLogs,
    config.serviceName,
    config.timeWindow
  );
  const normalized = normalizeLogs(entries);

  onProgress?.({ stage: 'deduplicating', label: 'Removing duplicates...', percent: 32 });
  await nextFrame();
  const { groups, duplicateLinesRemoved } = deduplicateLogs(normalized);

  onProgress?.({ stage: 'grouping', label: 'Grouping errors...', percent: 48 });
  await nextFrame();
  const clusters = clusterErrors(groups);

  onProgress?.({ stage: 'compressing', label: 'Compressing logs...', percent: 65 });
  await nextFrame();
  const preprocessed = buildCompressedSummary({
    rawLogs,
    config,
    totalLines,
    malformedLinesCount,
    normalized,
    groups,
    duplicateLinesRemoved,
    clusters,
  });

  let analysis: AIIncidentAnalysis;
  let mode: AnalysisMode = 'demo-deterministic';
  let modelUsed = 'IncidentIQ Deterministic Engine (Demo Mode)';
  let fallbackReason: string | undefined;

  const supabaseClient =
    customSupabase !== undefined
      ? customSupabase
      : isSupabaseConfigured()
        ? getSupabaseClient()
        : null;

  onProgress?.({
    stage: 'analyzing',
    label: config.enableAI && supabaseClient
      ? 'Running Gemini AI analysis...'
      : 'Running deterministic analysis (Demo Mode)...',
    percent: 82,
  });
  await nextFrame();

  if (config.enableAI && supabaseClient) {
    try {
      const { data, error } = await supabaseClient.functions.invoke('analyze-incident', {
        body: {
          rawLogs,
          compressedSummary: preprocessed.compressedText,
          config,
          tokenMetrics: preprocessed.tokenMetrics,
        },
      });

      if (error) {
        const detail = await extractEdgeFunctionErrorMessage(error);
        throw new Error(detail);
      }

      if (data && typeof data === 'object' && 'analysis' in data) {
        const resp = data as { analysis: unknown; mode?: AnalysisMode; modelUsed?: string };
        analysis = validateAIAnalysis(resp.analysis);
        mode = resp.mode === 'ai-live' ? 'ai-live' : 'demo-deterministic';
        modelUsed = resp.modelUsed || (mode === 'ai-live' ? 'gemini-4-hydrogen (Gemini Free Tier)' : modelUsed);
      } else {
        throw new Error('Edge Function returned an unexpected payload.');
      }
    } catch (aiError) {
      const reason = aiError instanceof Error ? aiError.message : 'Gemini service unavailable.';
      fallbackReason = `${reason} Using deterministic Demo Mode instead.`;
      mode = 'demo-deterministic';
      modelUsed = 'IncidentIQ Deterministic Engine (Demo Fallback)';
      analysis = generateDeterministicAnalysis(preprocessed, config);
    }
  } else {
    if (config.enableAI && !supabaseClient) {
      fallbackReason = 'Supabase is not configured. Running deterministic Demo Mode.';
    }
    analysis = generateDeterministicAnalysis(preprocessed, config);
  }

  onProgress?.({ stage: 'generating', label: 'Generating report...', percent: 94 });
  await nextFrame();

  // Enrich AI timeline entries with matching rawSamples from preprocessed error groups when omitted
  analysis.timeline = analysis.timeline.map((item) => {
    if (item.rawSamples && item.rawSamples.length > 0) return item;
    const match = preprocessed.errorGroups.find((g) =>
      item.event.toLowerCase().includes(g.normalizedPattern.toLowerCase().slice(0, 24))
    );
    return {
      ...item,
      rawSamples: match ? match.rawSamples : undefined,
    };
  });

  const processingTimeMs = Math.max(1, Math.round(performance.now() - startedAt));
  onProgress?.({ stage: 'complete', label: 'Report ready', percent: 100 });

  return {
    id: crypto.randomUUID ? crypto.randomUUID() : `inc_${Date.now()}`,
    createdAt: new Date().toISOString(),
    config,
    mode,
    modelUsed,
    fallbackReason,
    processingTimeMs,
    preprocessed,
    analysis,
    completedStepIds: [],
    rawLogs: config.persistRawLogs ? rawLogs : undefined,
  };
}
