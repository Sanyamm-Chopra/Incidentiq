# IncidentIQ — AI Incident Log Analyzer

IncidentIQ is a full-stack DevOps/SRE incident investigation platform built with React, TypeScript, Tailwind CSS, and Supabase Edge Functions. It parses, normalizes, deduplicates, clusters, and compresses thousands of raw production log lines before sending a concise engineering summary to the **Google Gemini API Free Tier** for structured root-cause analysis.

## Architecture

- **Frontend (`src/`)**:
  - `services/logParser.ts`: Extracts timestamps, log levels, service names, request IDs, source components, and multi-line Python/Java/DB stack traces across standard, Nginx, Python, PostgreSQL, and JSON logs.
  - `services/logNormalizer.ts`: Replaces dynamic UUIDs, IPs, request IDs, memory sizes, hex pointers, and numeric entity IDs with stable placeholders (`<ID>`, `<IP>`, `<UUID>`, `<REQ_ID>`) while preserving meaningful status codes (`500`, `502`) and timeout thresholds (`30s`).
  - `services/logDeduplicator.ts`: Groups identical normalized errors, computes occurrence counts, first/last timestamps, affected services, and representative samples.
  - `services/errorCluster.ts`: Deterministic semantic clustering into operational categories.
  - `services/tokenEstimator.ts` & `services/logCompressor.ts`: Consistent BPE-calibrated token estimator and engineering summary generator.
  - `services/incidentAnalyzer.ts`: Calls the Supabase Edge Function `analyze-incident` with strict JSON validation, and falls back cleanly to **Demo Mode** when Gemini or Supabase is unavailable.
- **Backend (`supabase/`)**:
  - `supabase/functions/analyze-incident/index.ts`: Server-side Edge Function that keeps `GEMINI_API_KEY` secret, enforces a Free Tier model allowlist (`gemini-4-hydrogen`, `gemini-3.5-flash-lite`), sends only the compressed engineering summary to Gemini, and validates the structured JSON output.
  - `supabase/migrations/001_create_incident_analyses.sql`: Schema for Analysis History (raw logs are omitted by default unless opted in).

## Local Development (Demo Mode — ₹0)

```bash
npm install
npm run dev
```

## Running Tests & Planted Incident Validation

```bash
npm test
```

## Connecting Gemini API Free Tier + Supabase Free Tier (₹0)

Without configuration, IncidentIQ runs in **Demo Mode** using the deterministic log-processing and root-cause engine. To enable live Gemini Free Tier synthesis and Supabase persistence:

1. Create a free Gemini API key in **Google AI Studio** (`https://aistudio.google.com/apikey`) without enabling Cloud Billing.
2. Create a free-tier Supabase project and apply `supabase/migrations/001_create_incident_analyses.sql`.
3. Store your Gemini key securely as a Supabase Edge Function secret (never in frontend `.env`):
   ```bash
   supabase secrets set GEMINI_API_KEY=your-gemini-api-key
   supabase functions deploy analyze-incident
   ```
4. Copy `.env.example` to `.env` and set `VITE_SUPABASE_URL` and `VITE_SUPABASE_ANON_KEY`.
