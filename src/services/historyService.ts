import type { IncidentHistoryRecord, IncidentReport } from '../types/incident';
import { getSupabaseClient, isSupabaseConfigured } from './supabaseClient';

const LOCAL_STORAGE_KEY = 'incidentiq_analysis_history_v1';

function sanitizeReportForStorage(report: IncidentReport, persistRawLogs: boolean): IncidentReport {
  if (persistRawLogs) return report;
  const { rawLogs: _omitted, ...rest } = report;
  return rest;
}

function readLocalHistory(): IncidentHistoryRecord[] {
  try {
    const raw = localStorage.getItem(LOCAL_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function writeLocalHistory(records: IncidentHistoryRecord[]): void {
  try {
    localStorage.setItem(LOCAL_STORAGE_KEY, JSON.stringify(records.slice(0, 50)));
  } catch {
    // Ignore storage quota errors gracefully
  }
}

export async function saveIncidentReport(report: IncidentReport): Promise<void> {
  const persistRaw = Boolean(report.config.persistRawLogs);
  const sanitizedReport = sanitizeReportForStorage(report, persistRaw);
  const topRootCause = report.analysis.root_causes[0]?.cause ?? 'Undetermined';

  const record: IncidentHistoryRecord = {
    id: report.id,
    created_at: report.createdAt,
    incident_title: report.analysis.incident_title,
    service_name: report.config.serviceName || report.preprocessed.affectedServices[0] || 'unknown',
    environment: report.config.environment,
    severity: report.analysis.severity,
    total_log_lines: report.preprocessed.totalLines,
    unique_error_groups: report.preprocessed.uniqueErrorGroups,
    token_reduction_pct: report.preprocessed.tokenMetrics.reductionPercentage,
    top_root_cause: topRootCause,
    mode: report.mode,
    report: sanitizedReport,
    raw_logs_persisted: persistRaw,
  };

  // Always update local history for instant UX
  const current = readLocalHistory().filter((r) => r.id !== record.id);
  writeLocalHistory([record, ...current]);

  if (isSupabaseConfigured()) {
    const supabase = getSupabaseClient();
    if (supabase) {
      const { error } = await supabase.from('incident_analyses').upsert({
        id: record.id,
        created_at: record.created_at,
        incident_title: record.incident_title,
        service_name: record.service_name,
        environment: record.environment,
        severity: record.severity,
        total_log_lines: record.total_log_lines,
        unique_error_groups: record.unique_error_groups,
        token_reduction_pct: record.token_reduction_pct,
        top_root_cause: record.top_root_cause,
        mode: record.mode,
        report: record.report,
        raw_logs_persisted: record.raw_logs_persisted,
      });
      if (error) {
        console.warn('Supabase history save failed (local cache preserved):', error.message);
      }
    }
  }
}

export async function loadIncidentHistory(): Promise<{
  records: IncidentHistoryRecord[];
  source: 'supabase' | 'local';
}> {
  if (isSupabaseConfigured()) {
    const supabase = getSupabaseClient();
    if (supabase) {
      const { data, error } = await supabase
        .from('incident_analyses')
        .select('*')
        .order('created_at', { ascending: false })
        .limit(50);

      if (!error && Array.isArray(data)) {
        return {
          records: data as IncidentHistoryRecord[],
          source: 'supabase',
        };
      }
    }
  }

  return {
    records: readLocalHistory(),
    source: 'local',
  };
}

export async function deleteIncidentRecord(id: string): Promise<void> {
  const filtered = readLocalHistory().filter((r) => r.id !== id);
  writeLocalHistory(filtered);

  if (isSupabaseConfigured()) {
    const supabase = getSupabaseClient();
    if (supabase) {
      await supabase.from('incident_analyses').delete().eq('id', id);
    }
  }
}

export async function updateCompletedSteps(reportId: string, completedStepIds: string[]): Promise<void> {
  const records = readLocalHistory();
  const target = records.find((r) => r.id === reportId);
  if (target) {
    target.report = { ...target.report, completedStepIds };
    writeLocalHistory(records);

    if (isSupabaseConfigured()) {
      const supabase = getSupabaseClient();
      if (supabase) {
        await supabase
          .from('incident_analyses')
          .update({ report: target.report })
          .eq('id', reportId);
      }
    }
  }
}
