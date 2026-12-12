import { serve } from 'https://deno.land/std@0.224.0/http/server.ts';

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
};

// Strictly restrict to verified Free Tier Gemini models so paid-only models are never invoked silently.
const DEFAULT_FREE_TIER_MODEL = 'gemini-4-hydrogen';
const ALLOWED_FREE_TIER_MODELS = new Set([
  'gemini-4-hydrogen',
  'gemini-3.5-flash-lite',
]);

const SYSTEM_PROMPT = `You are an experienced Site Reliability Engineer and production incident investigator.

Analyze the supplied compressed application logs.

Your responsibilities:

1. Identify the most likely root cause.
2. Rank possible root causes by confidence.
3. Explain the evidence supporting each hypothesis.
4. Identify the earliest suspicious event.
5. Explain the sequence of events leading to the incident.
6. Identify affected services.
7. Suggest actionable debugging steps.
8. Suggest immediate mitigation.
9. Suggest long-term prevention.

Important rules:
- Base conclusions strictly on the provided logs.
- Never invent events, timestamps, services, or stack traces.
- Distinguish observed facts from hypotheses.
- Confidence must reflect the strength of available evidence (integer 0-100).
- If evidence is insufficient, explicitly say so.
- Do not claim that a correlation proves causation.
- Return valid structured JSON matching the required schema.`;

const INCIDENT_RESPONSE_SCHEMA = {
  type: 'OBJECT',
  properties: {
    incident_title: { type: 'STRING' },
    severity: { type: 'STRING', enum: ['Critical', 'High', 'Medium', 'Low'] },
    summary: { type: 'STRING' },
    timeline: {
      type: 'ARRAY',
      items: {
        type: 'OBJECT',
        properties: {
          timestamp: { type: 'STRING' },
          event: { type: 'STRING' },
          severity: { type: 'STRING' },
          explanation: { type: 'STRING' },
        },
        required: ['timestamp', 'event', 'severity', 'explanation'],
      },
    },
    root_causes: {
      type: 'ARRAY',
      items: {
        type: 'OBJECT',
        properties: {
          rank: { type: 'INTEGER' },
          cause: { type: 'STRING' },
          confidence: { type: 'INTEGER' },
          evidence: { type: 'ARRAY', items: { type: 'STRING' } },
          explanation: { type: 'STRING' },
        },
        required: ['rank', 'cause', 'confidence', 'evidence', 'explanation'],
      },
    },
    affected_services: { type: 'ARRAY', items: { type: 'STRING' } },
    suggested_next_steps: {
      type: 'ARRAY',
      items: {
        type: 'OBJECT',
        properties: {
          priority: { type: 'STRING', enum: ['High', 'Medium', 'Low'] },
          action: { type: 'STRING' },
          reason: { type: 'STRING' },
          expected_outcome: { type: 'STRING' },
        },
        required: ['priority', 'action', 'reason'],
      },
    },
    immediate_mitigation: { type: 'ARRAY', items: { type: 'STRING' } },
    long_term_prevention: { type: 'ARRAY', items: { type: 'STRING' } },
  },
  required: [
    'incident_title',
    'severity',
    'summary',
    'timeline',
    'root_causes',
    'affected_services',
    'suggested_next_steps',
    'immediate_mitigation',
    'long_term_prevention',
  ],
};

interface AnalyzeRequestBody {
  rawLogs?: string;
  compressedSummary?: string;
  config?: {
    serviceName?: string;
    environment?: string;
    timeWindow?: string;
    topN?: number;
  };
}

function jsonResponse(body: Record<string, unknown>, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...CORS_HEADERS, 'Content-Type': 'application/json' },
  });
}

function estimateTokens(text: string): number {
  const matches = text.match(/[A-Za-z0-9_]+|[^\sA-Za-z0-9_]|\n/g);
  if (!matches) return 0;
  let tokens = 0;
  for (const m of matches) {
    if (m === '\n') tokens += 1;
    else if (/^[A-Za-z0-9_]+$/.test(m)) tokens += Math.max(1, Math.ceil(m.length / 4));
    else tokens += 1;
  }
  return tokens;
}

function normalizeLine(line: string): string {
  return line
    .trim()
    .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, '<UUID>')
    .replace(/\b\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b/g, '<TIMESTAMP>')
    .replace(/\b(req(?:uest)?[_-]?id|trace[_-]?id|correlation[_-]?id)([=:\s]+)[a-zA-Z0-9_-]{4,64}\b/gi, '$1$2<REQ_ID>')
    .replace(/\breq[-_][a-zA-Z0-9_-]{4,64}\b/gi, '<REQ_ID>')
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b/g, '<IP>')
    .replace(/\b0x[0-9a-f]{4,}\b/gi, '<ADDR>')
    .replace(/\b\d+(?:\.\d+)?\s*(?:KB|MB|GB|TB|KiB|MiB|GiB|bytes)\b/gi, '<MEM>')
    .replace(/\b(user|account|customer|order|session|pid|worker|id)\s*([=:#]|is)?\s*#?\d+\b/gi, '$1 <ID>')
    .replace(/\s+/g, ' ');
}

function serverCompressLogs(
  rawLogs: string,
  topN = 10,
  serviceName = 'auto-detect',
  environment = 'Production'
): string {
  const lines = rawLogs.split(/\r?\n/).filter((l) => l.trim().length > 0);
  const counts = new Map<string, { count: number; sample: string }>();

  for (const line of lines) {
    const stripped = line.replace(
      /^\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s*/,
      ''
    );
    const norm = normalizeLine(stripped);
    const prev = counts.get(norm);
    if (!prev) {
      counts.set(norm, { count: 1, sample: line.slice(0, 220) });
    } else {
      prev.count += 1;
    }
  }

  const sorted = Array.from(counts.entries())
    .sort((a, b) => b[1].count - a[1].count)
    .slice(0, topN);

  const summaryLines = [
    '=== INCIDENTIQ SERVER COMPRESSED SUMMARY ===',
    `Service: ${serviceName} | Environment: ${environment}`,
    `Total raw lines: ${lines.length} | Unique patterns: ${counts.size}`,
    '',
    `--- TOP ${sorted.length} PATTERNS ---`,
    ...sorted.map(([pattern, info], i) => `${i + 1}. (${info.count}x) ${pattern}\n   Sample: ${info.sample}`),
  ];

  return summaryLines.join('\n');
}

function validateStructuredJson(payload: unknown): Record<string, unknown> {
  if (!payload || typeof payload !== 'object') {
    throw new Error('AI response is not a valid JSON object.');
  }
  const obj = payload as Record<string, unknown>;
  if (typeof obj.incident_title !== 'string' || !obj.incident_title.trim()) {
    throw new Error('AI response missing required incident_title.');
  }
  if (typeof obj.summary !== 'string' || !obj.summary.trim()) {
    throw new Error('AI response missing required summary.');
  }
  if (!Array.isArray(obj.timeline) || !Array.isArray(obj.root_causes)) {
    throw new Error('AI response missing timeline or root_causes arrays.');
  }
  if (!Array.isArray(obj.suggested_next_steps)) {
    throw new Error('AI response missing suggested_next_steps array.');
  }
  return obj;
}

serve(async (req: Request) => {
  if (req.method === 'OPTIONS') {
    return new Response('ok', { headers: CORS_HEADERS });
  }

  if (req.method !== 'POST') {
    return jsonResponse({ error: 'Method not allowed', code: 'METHOD_NOT_ALLOWED' }, 405);
  }

  try {
    const body = (await req.json()) as AnalyzeRequestBody;
    const rawLogs = body.rawLogs ?? '';
    const compressedInput =
      body.compressedSummary && body.compressedSummary.trim().length > 0
        ? body.compressedSummary
        : serverCompressLogs(
            rawLogs,
            body.config?.topN ?? 10,
            body.config?.serviceName ?? 'auto-detect',
            body.config?.environment ?? 'Production'
          );

    if (!compressedInput || compressedInput.trim().length === 0) {
      return jsonResponse(
        { error: 'No log data or compressed summary supplied.', code: 'EMPTY_INPUT' },
        400
      );
    }

    const geminiApiKey = Deno.env.get('GEMINI_API_KEY');
    if (!geminiApiKey || !geminiApiKey.trim()) {
      return jsonResponse(
        {
          error: 'GEMINI_API_KEY is not configured in Supabase Edge Function secrets.',
          code: 'MISSING_API_KEY',
          demoFallback: true,
        },
        503
      );
    }

    const requestedModel = (Deno.env.get('GEMINI_MODEL') || DEFAULT_FREE_TIER_MODEL).trim();
    if (!ALLOWED_FREE_TIER_MODELS.has(requestedModel)) {
      return jsonResponse(
        {
          error: `Model "${requestedModel}" is not in the verified Free Tier allowlist (${Array.from(ALLOWED_FREE_TIER_MODELS).join(', ')}). Refusing to invoke a potentially paid model.`,
          code: 'MODEL_NOT_FREE_TIER',
          demoFallback: true,
        },
        400
      );
    }

    // Strictly send the compressed summary (never thousands of raw lines)
    const compressedTokens = estimateTokens(compressedInput);
    const originalTokens = rawLogs ? estimateTokens(rawLogs) : compressedTokens;

    const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(requestedModel)}:generateContent`;

    let geminiResp: Response;
    try {
      geminiResp = await fetch(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-goog-api-key': geminiApiKey.trim(),
        },
        body: JSON.stringify({
          system_instruction: {
            parts: [{ text: SYSTEM_PROMPT }],
          },
          contents: [
            {
              role: 'user',
              parts: [
                {
                  text: `Analyze the following compressed production incident logs (Service: ${body.config?.serviceName || 'auto-detect'}, Environment: ${body.config?.environment || 'Production'}):\n\n${compressedInput}`,
                },
              ],
            },
          ],
          generationConfig: {
            temperature: 0.15,
            response_mime_type: 'application/json',
            response_schema: INCIDENT_RESPONSE_SCHEMA,
          },
        }),
      });
    } catch (networkErr) {
      const msg = networkErr instanceof Error ? networkErr.message : 'Network error';
      return jsonResponse(
        {
          error: `Network error reaching Gemini API: ${msg}`,
          code: 'NETWORK_ERROR',
          demoFallback: true,
        },
        502
      );
    }

    if (geminiResp.status === 429) {
      return jsonResponse(
        {
          error: 'Gemini Free Tier rate limit or daily quota exhausted. Please wait or use Demo Mode.',
          code: 'QUOTA_EXCEEDED',
          demoFallback: true,
        },
        429
      );
    }

    if (geminiResp.status === 401 || geminiResp.status === 403) {
      return jsonResponse(
        {
          error: 'Invalid or unauthorized GEMINI_API_KEY in Supabase secrets.',
          code: 'INVALID_API_KEY',
          demoFallback: true,
        },
        401
      );
    }

    if (geminiResp.status === 404) {
      return jsonResponse(
        {
          error: `Gemini model "${requestedModel}" was not found or is unavailable.`,
          code: 'MODEL_UNAVAILABLE',
          demoFallback: true,
        },
        404
      );
    }

    if (!geminiResp.ok) {
      const errBody = await geminiResp.text();
      const isApiKeyErr = /API_KEY_INVALID|API key not valid/i.test(errBody);
      if (isApiKeyErr) {
        return jsonResponse(
          {
            error: 'Invalid GEMINI_API_KEY rejected by Google Gemini API.',
            code: 'INVALID_API_KEY',
            demoFallback: true,
          },
          401
        );
      }
      return jsonResponse(
        {
          error: `Gemini API error (${geminiResp.status}): ${errBody.slice(0, 300)}`,
          code: 'GEMINI_API_ERROR',
          demoFallback: true,
        },
        502
      );
    }

    const completion = await geminiResp.json();
    const blockReason = completion?.promptFeedback?.blockReason;
    if (blockReason) {
      return jsonResponse(
        {
          error: `Gemini blocked the request (${String(blockReason)}).`,
          code: 'CONTENT_BLOCKED',
          demoFallback: true,
        },
        422
      );
    }

    const rawContent = completion?.candidates?.[0]?.content?.parts?.[0]?.text;
    if (typeof rawContent !== 'string' || !rawContent.trim()) {
      return jsonResponse(
        {
          error: 'Gemini API returned an empty candidate response.',
          code: 'MALFORMED_RESPONSE',
          demoFallback: true,
        },
        502
      );
    }

    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(rawContent);
    } catch {
      return jsonResponse(
        {
          error: 'Gemini API returned malformed non-JSON content.',
          code: 'MALFORMED_RESPONSE',
          demoFallback: true,
        },
        502
      );
    }

    const validated = validateStructuredJson(parsedJson);

    return jsonResponse({
      mode: 'ai-live',
      modelUsed: `${requestedModel} (Gemini Free Tier)`,
      tokenAudit: {
        originalTokens,
        compressedTokensSentToLLM: compressedTokens,
      },
      analysis: validated,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Unexpected server error';
    return jsonResponse(
      { error: message, code: 'INTERNAL_ERROR', demoFallback: true },
      500
    );
  }
});
