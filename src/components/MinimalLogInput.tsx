import { useMemo, useRef, useState, type ChangeEvent, type DragEvent } from 'react';
import { ChevronDown, Upload } from 'lucide-react';
import { SAMPLE_SCENARIOS, type SampleScenario } from '@/data/sampleScenarios';
import type { AnalysisConfig, Environment, StageProgress } from '@/types/incident';
import { formatNumber } from '@/utils/formatters';

interface MinimalLogInputProps {
  rawLogs: string;
  onChangeLogs: (value: string) => void;
  config: AnalysisConfig;
  onChangeConfig: (next: AnalysisConfig) => void;
  onAnalyze: () => void;
  progress: StageProgress;
  errorMessage: string | null;
}

const STAGES: Array<{ key: StageProgress['stage']; label: string }> = [
  { key: 'parsing', label: 'Parsing logs' },
  { key: 'deduplicating', label: 'Removing duplicates' },
  { key: 'grouping', label: 'Grouping errors' },
  { key: 'compressing', label: 'Compressing logs' },
  { key: 'analyzing', label: 'Running AI analysis' },
  { key: 'generating', label: 'Generating report' },
];

export function MinimalLogInput({
  rawLogs,
  onChangeLogs,
  config,
  onChangeConfig,
  onAnalyze,
  progress,
  errorMessage,
}: MinimalLogInputProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);
  const [showSamples, setShowSamples] = useState(false);

  const isRunning =
    progress.stage !== 'idle' &&
    progress.stage !== 'complete' &&
    progress.stage !== 'error';

  const lineCount = useMemo(() => {
    if (!rawLogs) return 0;
    let count = 1;
    for (let i = 0; i < rawLogs.length; i++) {
      if (rawLogs.charCodeAt(i) === 10) count++;
    }
    return count;
  }, [rawLogs]);

  const handleFile = async (file: File) => {
    setLocalError(null);
    const lower = file.name.toLowerCase();
    const isSupportedExt = lower.endsWith('.log') || lower.endsWith('.txt');
    const isPlainText = file.type === 'text/plain';
    if (!isSupportedExt && !isPlainText) {
      setLocalError('Unsupported file type. Please upload a .log or .txt file.');
      return;
    }
    if (file.size === 0) {
      setLocalError('The selected log file is empty.');
      return;
    }
    if (file.size > 10 * 1024 * 1024) {
      setLocalError('File exceeds 10 MB limit.');
      return;
    }
    try {
      const content = await file.text();
      if (!content.trim()) {
        setLocalError('The selected log file contains only whitespace.');
        return;
      }
      onChangeLogs(content);
    } catch {
      setLocalError('Failed to read the selected file.');
    }
  };

  const handleFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) void handleFile(file);
    e.target.value = '';
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) void handleFile(file);
  };

  const handleSelectScenario = (scenario: SampleScenario) => {
    setLocalError(null);
    setShowSamples(false);
    onChangeLogs(scenario.logs);
    onChangeConfig({
      ...config,
      serviceName: scenario.serviceName,
      environment: scenario.environment,
    });
  };

  const activeStageIdx = STAGES.findIndex((s) => s.key === progress.stage);

  return (
    <div className="space-y-3">
      {/* Main Input Container */}
      <div
        onDragOver={(e) => {
          e.preventDefault();
          setIsDragging(true);
        }}
        onDragLeave={() => setIsDragging(false)}
        onDrop={handleDrop}
        className={`rounded-xl border bg-[#1B1E25] transition-colors ${
          isDragging ? 'border-[#638BFF]' : 'border-white/[0.08]'
        }`}
      >
        <textarea
          value={rawLogs}
          onChange={(e) => onChangeLogs(e.target.value)}
          placeholder="Paste your application or server logs here..."
          spellCheck={false}
          autoComplete="off"
          rows={10}
          className="w-full resize-y rounded-t-xl bg-transparent px-4 pt-4 pb-2 font-mono text-xs leading-relaxed text-white placeholder:text-[#6B7280] focus:outline-none"
        />

        {/* Line count & Drag-and-drop hint */}
        <div className="flex items-center justify-between border-t border-white/[0.06] px-4 py-2 text-[11px] text-[#8B92A0]">
          <span className="font-mono">
            {formatNumber(lineCount)} {lineCount === 1 ? 'log line' : 'log lines'}
          </span>
          <span className="hidden sm:inline">Drop .log or .txt files anywhere in this box</span>
        </div>

        {/* Action Toolbar */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-white/[0.06] px-4 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <input
              ref={fileInputRef}
              type="file"
              accept=".log,.txt,text/plain"
              onChange={handleFileChange}
              className="hidden"
              aria-label="Upload Logs"
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              disabled={isRunning}
              className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-white/[0.08] bg-[#111318] px-3 text-xs font-medium text-[#D1D5DB] transition-colors hover:border-white/20 hover:text-white disabled:opacity-50"
            >
              <Upload className="h-3.5 w-3.5" />
              Upload Logs
            </button>

            <div className="relative">
              <button
                type="button"
                onClick={() => setShowSamples((v) => !v)}
                disabled={isRunning}
                className="inline-flex h-8 items-center gap-1 rounded-lg border border-white/[0.08] bg-[#111318] px-3 text-xs font-medium text-[#D1D5DB] transition-colors hover:border-white/20 hover:text-white disabled:opacity-50"
              >
                Sample Logs
                <ChevronDown className="h-3.5 w-3.5 text-[#8B92A0]" />
              </button>

              {showSamples && (
                <div className="absolute left-0 top-9 z-20 w-64 rounded-lg border border-white/[0.1] bg-[#1B1E25] p-1 shadow-xl">
                  {SAMPLE_SCENARIOS.map((s) => (
                    <button
                      key={s.id}
                      type="button"
                      onClick={() => handleSelectScenario(s)}
                      className="block w-full rounded-md px-3 py-2 text-left transition-colors hover:bg-white/[0.06]"
                    >
                      <div className="text-xs font-medium text-white">{s.shortLabel}</div>
                      <div className="text-[11px] text-[#8B92A0] truncate">{s.serviceName}</div>
                    </button>
                  ))}
                </div>
              )}
            </div>

            <button
              type="button"
              onClick={() => {
                setLocalError(null);
                onChangeLogs('');
              }}
              disabled={isRunning || !rawLogs}
              className="inline-flex h-8 items-center rounded-lg px-2.5 text-xs font-medium text-[#8B92A0] transition-colors hover:bg-white/[0.04] hover:text-white disabled:opacity-40"
            >
              Clear
            </button>
          </div>

          <button
            type="button"
            onClick={onAnalyze}
            disabled={isRunning || !rawLogs.trim()}
            className="inline-flex h-8 items-center justify-center rounded-lg bg-[#638BFF] px-4 text-xs font-medium text-white transition-colors hover:bg-[#5278EB] disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isRunning ? 'Analyzing...' : 'Analyze Incident'}
          </button>
        </div>
      </div>

      {/* Simple Optional Settings */}
      <div className="grid grid-cols-1 gap-2.5 rounded-xl border border-white/[0.06] bg-[#1B1E25]/60 p-3 sm:grid-cols-3">
        <label className="space-y-1">
          <span className="block text-[11px] text-[#8B92A0]">Service name</span>
          <input
            type="text"
            value={config.serviceName}
            onChange={(e) => onChangeConfig({ ...config, serviceName: e.target.value })}
            placeholder="auto-detect"
            className="h-8 w-full rounded-lg border border-white/[0.08] bg-[#111318] px-2.5 text-xs text-white placeholder:text-[#6B7280] focus:border-[#638BFF] focus:outline-none"
          />
        </label>

        <label className="space-y-1">
          <span className="block text-[11px] text-[#8B92A0]">Environment</span>
          <select
            value={config.environment}
            onChange={(e) =>
              onChangeConfig({ ...config, environment: e.target.value as Environment })
            }
            className="h-8 w-full rounded-lg border border-white/[0.08] bg-[#111318] px-2.5 text-xs text-white focus:border-[#638BFF] focus:outline-none"
          >
            <option value="Production">Production</option>
            <option value="Staging">Staging</option>
            <option value="Development">Development</option>
          </select>
        </label>

        <label className="space-y-1">
          <span className="block text-[11px] text-[#8B92A0]">Top N error patterns</span>
          <input
            type="number"
            min={1}
            max={50}
            value={config.topN}
            onChange={(e) =>
              onChangeConfig({
                ...config,
                topN: Math.max(1, Math.min(50, Number(e.target.value) || 10)),
              })
            }
            className="h-8 w-full rounded-lg border border-white/[0.08] bg-[#111318] px-2.5 font-mono text-xs text-white focus:border-[#638BFF] focus:outline-none"
          />
        </label>
      </div>

      {/* Loading Experience (real stage tracking) */}
      {isRunning && (
        <div className="space-y-3 rounded-xl border border-white/[0.08] bg-[#1B1E25] p-4">
          <div className="flex items-center justify-between text-xs">
            <span className="font-medium text-white">{progress.label}</span>
            <span className="font-mono text-[#8B92A0]">{progress.percent}%</span>
          </div>

          <div className="h-1 w-full overflow-hidden rounded-full bg-[#111318]">
            <div
              className="h-full bg-[#638BFF] transition-all duration-150"
              style={{ width: `${progress.percent}%` }}
            />
          </div>

          <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-3">
            {STAGES.map((stage, idx) => {
              const isDone = activeStageIdx !== -1 && idx < activeStageIdx;
              const isCurrent = activeStageIdx === idx;
              return (
                <div
                  key={stage.key}
                  className={`flex items-center gap-2 text-[11px] ${
                    isCurrent
                      ? 'font-medium text-[#638BFF]'
                      : isDone
                        ? 'text-[#D1D5DB]'
                        : 'text-[#6B7280]'
                  }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      isCurrent
                        ? 'bg-[#638BFF]'
                        : isDone
                          ? 'bg-emerald-400'
                          : 'bg-[#374151]'
                    }`}
                  />
                  <span>
                    {idx + 1}. {stage.label}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {(localError || errorMessage) && (
        <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-3.5 py-2.5 text-xs text-red-300">
          {localError || errorMessage}
        </div>
      )}
    </div>
  );
}
