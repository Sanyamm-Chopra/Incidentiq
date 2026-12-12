import { useEffect, useRef, useState } from 'react';
import { History } from 'lucide-react';
import { MinimalLogInput } from '@/components/MinimalLogInput';
import { MinimalResults } from '@/components/MinimalResults';
import { MinimalHistory } from '@/components/MinimalHistory';
import { runIncidentAnalysis } from '@/services/incidentAnalyzer';
import {
  deleteIncidentRecord,
  loadIncidentHistory,
  saveIncidentReport,
  updateCompletedSteps,
} from '@/services/historyService';
import type {
  AnalysisConfig,
  IncidentHistoryRecord,
  IncidentReport,
  StageProgress,
} from '@/types/incident';

export function App() {
  const [rawLogs, setRawLogs] = useState<string>('');
  const [config, setConfig] = useState<AnalysisConfig>({
    serviceName: '',
    environment: 'Production',
    timeWindow: 'all',
    topN: 10,
    enableAI: true,
    persistRawLogs: false,
  });

  const [progress, setProgress] = useState<StageProgress>({
    stage: 'idle',
    label: '',
    percent: 0,
  });
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [currentReport, setCurrentReport] = useState<IncidentReport | null>(null);

  const [showHistory, setShowHistory] = useState(false);
  const [historyRecords, setHistoryRecords] = useState<IncidentHistoryRecord[]>([]);
  const [historyLoading, setHistoryLoading] = useState(false);

  const resultsRef = useRef<HTMLDivElement | null>(null);

  const refreshHistory = async () => {
    setHistoryLoading(true);
    try {
      const { records } = await loadIncidentHistory();
      setHistoryRecords(records);
    } finally {
      setHistoryLoading(false);
    }
  };

  useEffect(() => {
    void refreshHistory();
  }, []);

  const handleAnalyze = async () => {
    setErrorMessage(null);
    setShowHistory(false);
    try {
      const report = await runIncidentAnalysis(rawLogs, config, setProgress);
      setCurrentReport(report);
      await saveIncidentReport(report);
      await refreshHistory();
      setTimeout(() => {
        resultsRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }, 50);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Incident analysis failed.';
      setErrorMessage(message);
      setProgress({ stage: 'error', label: message, percent: 0 });
    }
  };

  const handleToggleStep = async (stepId: string) => {
    if (!currentReport) return;
    const exists = currentReport.completedStepIds.includes(stepId);
    const updatedIds = exists
      ? currentReport.completedStepIds.filter((id) => id !== stepId)
      : [...currentReport.completedStepIds, stepId];

    setCurrentReport({ ...currentReport, completedStepIds: updatedIds });
    await updateCompletedSteps(currentReport.id, updatedIds);
    await refreshHistory();
  };

  const handleOpenHistoryReport = (report: IncidentReport) => {
    setCurrentReport(report);
    setShowHistory(false);
    setTimeout(() => {
      resultsRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }, 50);
  };

  const handleDeleteHistoryRecord = async (id: string) => {
    await deleteIncidentRecord(id);
    if (currentReport?.id === id) {
      setCurrentReport(null);
    }
    await refreshHistory();
  };

  const isEmptyState = !currentReport && !showHistory;

  return (
    <div className="flex min-h-screen flex-col bg-[#111318] text-white">
      {/* Minimal Top Navigation */}
      <header className="border-b border-white/[0.06] bg-[#111318]">
        <div className="mx-auto flex h-14 max-w-4xl items-center justify-between px-4 sm:px-6">
          <button
            type="button"
            onClick={() => setShowHistory(false)}
            className="flex items-baseline gap-2 text-left focus:outline-none"
          >
            <span className="text-sm font-semibold tracking-tight text-white">IncidentIQ</span>
            <span className="text-xs text-[#8B92A0]">AI Log Analyzer</span>
          </button>

          <button
            type="button"
            onClick={() => setShowHistory((v) => !v)}
            className={`inline-flex h-8 items-center gap-1.5 rounded-lg border px-3 text-xs font-medium transition-colors ${
              showHistory
                ? 'border-[#638BFF]/40 bg-[#638BFF]/10 text-[#638BFF]'
                : 'border-white/[0.08] bg-[#1B1E25] text-[#D1D5DB] hover:border-white/20 hover:text-white'
            }`}
          >
            <History className="h-3.5 w-3.5" />
            <span>History</span>
            {historyRecords.length > 0 && (
              <span className="font-mono text-[11px] text-[#8B92A0]">
                ({historyRecords.length})
              </span>
            )}
          </button>
        </div>
      </header>

      {/* Single-Page Centered Content */}
      <main
        className={`mx-auto flex w-full max-w-3xl flex-1 flex-col px-4 sm:px-6 ${
          isEmptyState ? 'justify-center py-10' : 'py-10'
        }`}
      >
        {showHistory ? (
          <MinimalHistory
            records={historyRecords}
            isLoading={historyLoading}
            onOpenReport={handleOpenHistoryReport}
            onDeleteRecord={handleDeleteHistoryRecord}
            onClose={() => setShowHistory(false)}
          />
        ) : (
          <div className="space-y-8">
            <div className="text-center space-y-2">
              <h1 className="text-2xl font-semibold tracking-tight text-white sm:text-3xl">
                Incident Log Analyzer
              </h1>
              <p className="text-sm text-[#8B92A0]">
                Turn raw application logs into actionable debugging insights.
              </p>
            </div>

            <MinimalLogInput
              rawLogs={rawLogs}
              onChangeLogs={setRawLogs}
              config={config}
              onChangeConfig={setConfig}
              onAnalyze={handleAnalyze}
              progress={progress}
              errorMessage={errorMessage}
            />

            {currentReport && (
              <div ref={resultsRef}>
                <MinimalResults report={currentReport} onToggleStep={handleToggleStep} />
              </div>
            )}
          </div>
        )}
      </main>
    </div>
  );
}

export default App;
