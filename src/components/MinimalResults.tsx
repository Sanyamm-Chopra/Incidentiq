import { useState } from 'react';
import { Check, ChevronDown, ChevronRight } from 'lucide-react';
import type { IncidentReport } from '@/types/incident';
import { SeverityBadge } from './SeverityBadge';
import { formatNumber, formatTimestampShort } from '@/utils/formatters';

interface MinimalResultsProps {
  report: IncidentReport;
  onToggleStep: (stepId: string) => void;
}

export function MinimalResults({ report, onToggleStep }: MinimalResultsProps) {
  const { analysis, preprocessed } = report;
  const { tokenMetrics } = preprocessed;
  const [expandedTimelineIdx, setExpandedTimelineIdx] = useState<Record<number, boolean>>({});
  const [expandedEvidenceIdx, setExpandedEvidenceIdx] = useState<Record<number, boolean>>({
    0: true,
  });

  const compressedRatio =
    tokenMetrics.originalTokens > 0
      ? Math.max(
          2,
          Math.min(100, Math.round((tokenMetrics.compressedTokens / tokenMetrics.originalTokens) * 100))
        )
      : 0;

  return (
    <div className="space-y-8 border-t border-white/[0.08] pt-8">
      {/* A. INCIDENT SUMMARY */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={analysis.severity} />
            <span className="rounded border border-white/[0.08] bg-[#1B1E25] px-2 py-0.5 text-[11px] text-[#9CA3AF]">
              {report.mode === 'ai-live' ? 'Live Gemini' : 'Demo Mode'}
            </span>
          </div>
          <div className="flex items-center gap-4 font-mono text-xs text-[#9CA3AF]">
            <span>{formatNumber(preprocessed.totalLines)} log lines</span>
            <span>{formatNumber(preprocessed.uniqueErrorGroups)} unique groups</span>
          </div>
        </div>

        {report.fallbackReason && (
          <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
            {report.fallbackReason}
          </div>
        )}

        <h2 className="text-lg font-semibold text-white">{analysis.incident_title}</h2>
        <p className="text-sm leading-relaxed text-[#D1D5DB]">{analysis.summary}</p>
      </section>

      {/* B. INCIDENT TIMELINE */}
      <section className="space-y-3">
        <h3 className="text-xs font-medium uppercase tracking-wider text-[#8B92A0]">
          Incident Timeline
        </h3>

        <div className="relative space-y-2.5 border-l border-white/[0.1] pl-4">
          {analysis.timeline.map((item, idx) => {
            const hasRaw = Boolean(item.rawSamples && item.rawSamples.length > 0);
            const isOpen = Boolean(expandedTimelineIdx[idx]);
            return (
              <div key={`${item.timestamp}-${idx}`} className="relative">
                <span className="absolute -left-[21px] top-1.5 h-2 w-2 rounded-full bg-[#638BFF]" />
                <div className="rounded-lg border border-white/[0.06] bg-[#1B1E25]/60 px-3.5 py-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-[11px] text-[#9CA3AF]">
                        {formatTimestampShort(item.timestamp)}
                      </span>
                      <SeverityBadge severity={item.severity} />
                    </div>
                    {hasRaw && (
                      <button
                        type="button"
                        onClick={() =>
                          setExpandedTimelineIdx((prev) => ({ ...prev, [idx]: !prev[idx] }))
                        }
                        className="inline-flex items-center gap-1 text-[11px] text-[#8B92A0] hover:text-white"
                      >
                        {isOpen ? (
                          <ChevronDown className="h-3 w-3" />
                        ) : (
                          <ChevronRight className="h-3 w-3" />
                        )}
                        Raw log
                      </button>
                    )}
                  </div>
                  <p className="mt-1.5 font-mono text-xs text-white break-words">{item.event}</p>
                  {isOpen && item.rawSamples && (
                    <pre className="mt-2 overflow-x-auto whitespace-pre-wrap rounded border border-white/[0.06] bg-[#111318] p-2.5 font-mono text-[11px] text-[#9CA3AF]">
                      {item.rawSamples[0]}
                    </pre>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </section>

      {/* C. ROOT CAUSE ANALYSIS */}
      <section className="space-y-3">
        <h3 className="text-xs font-medium uppercase tracking-wider text-[#8B92A0]">
          Root Cause Analysis
        </h3>

        <div className="space-y-3">
          {analysis.root_causes.map((rc, idx) => {
            const showEv = Boolean(expandedEvidenceIdx[idx]);
            return (
              <div
                key={`${rc.rank}-${idx}`}
                className={`rounded-xl border p-4 ${
                  idx === 0
                    ? 'border-[#638BFF]/40 bg-[#1B1E25]'
                    : 'border-white/[0.08] bg-[#1B1E25]/60'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs text-[#638BFF]">#{rc.rank}</span>
                    <span className="text-sm font-medium text-white">{rc.cause}</span>
                  </div>
                  <span className="font-mono text-xs font-medium text-[#D1D5DB]">
                    {rc.confidence}% confidence
                  </span>
                </div>

                {rc.explanation && (
                  <p className="mt-2 text-xs leading-relaxed text-[#9CA3AF]">
                    {rc.explanation}
                  </p>
                )}

                {rc.evidence.length > 0 && (
                  <div className="mt-3">
                    <button
                      type="button"
                      onClick={() =>
                        setExpandedEvidenceIdx((prev) => ({ ...prev, [idx]: !prev[idx] }))
                      }
                      className="inline-flex items-center gap-1 text-[11px] font-medium text-[#638BFF] hover:underline"
                    >
                      {showEv ? (
                        <ChevronDown className="h-3 w-3" />
                      ) : (
                        <ChevronRight className="h-3 w-3" />
                      )}
                      Supporting log evidence ({rc.evidence.length})
                    </button>

                    {showEv && (
                      <ul className="mt-2 space-y-1.5">
                        {rc.evidence.map((ev, eIdx) => (
                          <li
                            key={eIdx}
                            className="rounded border border-white/[0.06] bg-[#111318] px-2.5 py-1.5 font-mono text-[11px] text-[#D1D5DB] break-words"
                          >
                            {ev}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </section>

      {/* D. SUGGESTED NEXT STEPS */}
      <section className="space-y-3">
        <h3 className="text-xs font-medium uppercase tracking-wider text-[#8B92A0]">
          Suggested Next Steps
        </h3>

        <ol className="space-y-2">
          {analysis.suggested_next_steps.map((step, idx) => {
            const stepId = step.id || `step_${idx + 1}`;
            const completed = report.completedStepIds.includes(stepId);
            return (
              <li
                key={stepId}
                className="flex items-start gap-3 rounded-lg border border-white/[0.08] bg-[#1B1E25]/70 px-3.5 py-3"
              >
                <button
                  type="button"
                  role="checkbox"
                  aria-checked={completed}
                  onClick={() => onToggleStep(stepId)}
                  className={`mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded border transition-colors ${
                    completed
                      ? 'border-[#638BFF] bg-[#638BFF] text-white'
                      : 'border-white/20 bg-[#111318] hover:border-white/40'
                  }`}
                >
                  {completed && <Check className="h-3 w-3 stroke-[3]" />}
                </button>

                <div className="flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs text-[#8B92A0]">{idx + 1}.</span>
                    <span className="rounded border border-white/[0.08] bg-[#111318] px-1.5 py-0.5 font-mono text-[10px] text-[#D1D5DB]">
                      {step.priority}
                    </span>
                    <span
                      className={`text-xs font-medium ${
                        completed ? 'text-[#6B7280] line-through' : 'text-white'
                      }`}
                    >
                      {step.action}
                    </span>
                  </div>
                  {step.reason && (
                    <p className="text-xs text-[#9CA3AF]">{step.reason}</p>
                  )}
                </div>
              </li>
            );
          })}
        </ol>
      </section>

      {/* E. TOKEN COMPRESSION */}
      <section className="space-y-3">
        <h3 className="text-xs font-medium uppercase tracking-wider text-[#8B92A0]">
          Token Compression
        </h3>

        <div className="rounded-xl border border-white/[0.08] bg-[#1B1E25] p-4 space-y-3">
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div>
              <span className="block text-[11px] text-[#8B92A0]">Original estimate</span>
              <span className="mt-0.5 block font-mono text-sm font-medium text-white">
                {formatNumber(tokenMetrics.originalTokens)}
              </span>
            </div>
            <div>
              <span className="block text-[11px] text-[#8B92A0]">Compressed estimate</span>
              <span className="mt-0.5 block font-mono text-sm font-medium text-white">
                {formatNumber(tokenMetrics.compressedTokens)}
              </span>
            </div>
            <div>
              <span className="block text-[11px] text-[#8B92A0]">Tokens saved</span>
              <span className="mt-0.5 block font-mono text-sm font-medium text-white">
                {formatNumber(tokenMetrics.tokensSaved)}
              </span>
            </div>
            <div>
              <span className="block text-[11px] text-[#8B92A0]">Reduction</span>
              <span className="mt-0.5 block font-mono text-sm font-medium text-[#638BFF]">
                {tokenMetrics.reductionPercentage}%
              </span>
            </div>
          </div>

          {/* Small comparison bar */}
          <div className="space-y-1.5 pt-1">
            <div className="flex items-center justify-between text-[11px] text-[#8B92A0]">
              <span>Compressed vs Original</span>
              <span className="font-mono">{compressedRatio}% of original size</span>
            </div>
            <div className="h-2 w-full overflow-hidden rounded-full bg-[#111318]">
              <div
                className="h-full rounded-full bg-[#638BFF]"
                style={{ width: `${compressedRatio}%` }}
              />
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
