import { Trash2, X } from 'lucide-react';
import type { IncidentHistoryRecord, IncidentReport } from '@/types/incident';
import { SeverityBadge } from './SeverityBadge';
import { formatRelativeDate } from '@/utils/formatters';

interface MinimalHistoryProps {
  records: IncidentHistoryRecord[];
  isLoading: boolean;
  onOpenReport: (report: IncidentReport) => void;
  onDeleteRecord: (id: string) => void;
  onClose: () => void;
}

export function MinimalHistory({
  records,
  isLoading,
  onOpenReport,
  onDeleteRecord,
  onClose,
}: MinimalHistoryProps) {
  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between border-b border-white/[0.08] pb-3">
        <div>
          <h2 className="text-base font-semibold text-white">Analysis History</h2>
          <p className="text-xs text-[#8B92A0]">
            Previous incident analyses. Raw logs are not stored by default.
          </p>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close history"
          className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-white/[0.08] text-[#9CA3AF] hover:border-white/20 hover:text-white"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {isLoading ? (
        <p className="py-8 text-center text-xs text-[#8B92A0]">Loading history...</p>
      ) : records.length === 0 ? (
        <div className="rounded-xl border border-white/[0.08] bg-[#1B1E25] p-8 text-center">
          <p className="text-sm text-[#D1D5DB]">No previous analyses yet.</p>
          <p className="mt-1 text-xs text-[#8B92A0]">
            Analyze a log snippet to see saved reports here.
          </p>
        </div>
      ) : (
        <ul className="divide-y divide-white/[0.06] rounded-xl border border-white/[0.08] bg-[#1B1E25]">
          {records.map((rec) => (
            <li
              key={rec.id}
              className="flex flex-col gap-2 px-4 py-3 sm:flex-row sm:items-center sm:justify-between"
            >
              <button
                type="button"
                onClick={() => onOpenReport(rec.report)}
                className="flex-1 text-left focus:outline-none"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={rec.severity} />
                  <span className="text-xs font-medium text-white hover:text-[#638BFF] transition-colors">
                    {rec.incident_title}
                  </span>
                </div>
                <p className="mt-1 text-[11px] text-[#8B92A0]">
                  {formatRelativeDate(rec.created_at)}
                </p>
              </button>

              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => onOpenReport(rec.report)}
                  className="rounded-md border border-white/[0.08] bg-[#111318] px-2.5 py-1 text-xs text-[#D1D5DB] hover:border-white/20 hover:text-white"
                >
                  Open
                </button>
                <button
                  type="button"
                  onClick={() => onDeleteRecord(rec.id)}
                  aria-label={`Delete ${rec.incident_title}`}
                  className="inline-flex h-7 w-7 items-center justify-center rounded-md border border-white/[0.08] text-[#8B92A0] hover:border-red-500/30 hover:text-red-400"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
