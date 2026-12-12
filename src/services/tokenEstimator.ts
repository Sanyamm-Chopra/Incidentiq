import type { TokenMetrics } from '../types/logs';

export const TOKEN_ESTIMATION_METHOD = 'BPE-calibrated token heuristic (~cl100k split)';

/**
 * Deterministic token estimation used consistently on both raw logs and compressed summaries.
 * Splits alphanumeric runs, punctuation, and newlines, accounting for subword splits on long identifiers.
 */
export function estimateTokens(text: string): number {
  if (!text || text.trim().length === 0) return 0;

  const matches = text.match(/[A-Za-z0-9_]+|[^\sA-Za-z0-9_]|\n/g);
  if (!matches) return 0;

  let tokens = 0;
  for (const m of matches) {
    if (m === '\n') {
      tokens += 1;
    } else if (/^[A-Za-z0-9_]+$/.test(m)) {
      tokens += Math.max(1, Math.ceil(m.length / 4));
    } else {
      tokens += 1;
    }
  }
  return tokens;
}

export function calculateTokenMetrics(rawLogs: string, compressedSummary: string): TokenMetrics {
  const originalTokens = estimateTokens(rawLogs);
  const compressedTokens = estimateTokens(compressedSummary);
  const tokensSaved = Math.max(0, originalTokens - compressedTokens);
  const reductionPercentage =
    originalTokens > 0
      ? Number((((originalTokens - compressedTokens) / originalTokens) * 100).toFixed(1))
      : 0;

  return {
    originalTokens,
    compressedTokens,
    tokensSaved,
    reductionPercentage,
    estimationMethod: TOKEN_ESTIMATION_METHOD,
  };
}
