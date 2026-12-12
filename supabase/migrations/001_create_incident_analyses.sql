-- IncidentIQ Supabase Schema
-- Stores structured incident reports. Raw production logs are omitted unless explicitly opted in.

create table if not exists public.incident_analyses (
  id uuid primary key,
  created_at timestamptz not null default now(),
  incident_title text not null,
  service_name text not null,
  environment text not null check (environment in ('Production', 'Staging', 'Development')),
  severity text not null check (severity in ('Critical', 'High', 'Medium', 'Low')),
  total_log_lines integer not null default 0,
  unique_error_groups integer not null default 0,
  token_reduction_pct numeric(5, 1) not null default 0,
  top_root_cause text not null default '',
  mode text not null default 'demo-deterministic',
  raw_logs_persisted boolean not null default false,
  report jsonb not null
);

create index if not exists idx_incident_analyses_created_at
  on public.incident_analyses (created_at desc);

alter table public.incident_analyses enable row level security;

-- For single-workspace / demo deployment; tighten to auth.uid() policies for multi-tenant production use.
create policy "Allow anonymous read/write on incident_analyses"
  on public.incident_analyses
  for all
  using (true)
  with check (true);
