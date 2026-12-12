import type { Environment } from '../types/incident';

export interface SampleScenario {
  id: 'db-pool' | 'python-crash' | 'nginx-upstream';
  title: string;
  shortLabel: string;
  serviceName: string;
  environment: Environment;
  description: string;
  plantedRootCauseKeywords: string[];
  expectedRootCauseSummary: string;
  logs: string;
}

function formatTimeOffset(baseHour: number, baseMin: number, offsetSec: number): string {
  const totalSeconds = baseHour * 3600 + baseMin * 60 + offsetSec;
  const hh = String(Math.floor(totalSeconds / 3600) % 24).padStart(2, '0');
  const mm = String(Math.floor((totalSeconds % 3600) / 60)).padStart(2, '0');
  const ss = String(totalSeconds % 60).padStart(2, '0');
  return `${hh}:${mm}:${ss}`;
}

function buildScenarioALogs(): string {
  const lines: string[] = [
    '2026-12-02 10:39:50 INFO [payments-api] Healthcheck OK: active_db_conns=18/50 p95_query_ms=14',
    '2026-12-02 10:39:54 INFO [checkout-service] Processed order_id=88102 user=1042 status=200 duration=42ms req_id=req_a1001',
    '2026-12-02 10:39:58 WARN [payments-api] DB pool utilization at 92% (46/50 active connections) component=db.pool',
    '2026-12-02 10:40:00 WARN [postgres-db] UTC [4102] LOG: duration: 12450.112 ms statement: SELECT * FROM ledger_entries WHERE account_id = 4410 FOR UPDATE',
  ];

  const userIds = [123, 456, 789, 1024, 2048, 3319, 4490, 5120, 6201, 7734, 8812, 9104];
  for (let i = 0; i < 60; i++) {
    const t = formatTimeOffset(10, 40, i * 2 + 1);
    const uid = userIds[i % userIds.length];
    const reqId = `req_db_${1000 + i}`;

    lines.push(`2026-12-02 ${t} ERROR [payments-api] db timeout after 30s for user ${uid} req_id=${reqId}`);
    if (i % 2 === 0) {
      lines.push(`2026-12-02 ${t} WARN [payments-api] retry ${(i % 5) + 1} of 5 payments-api req_id=${reqId}`);
    }
    if (i % 3 === 0) {
      lines.push(`2026-12-02 ${t} ERROR [checkout-service] checkout 500 response upstream=payments-api user=${uid} req_id=${reqId}`);
    }
    if (i % 4 === 0) {
      lines.push(`2026-12-02 ${t} ERROR [payments-api] database connection pool exhausted (active=50, waiting=${12 + (i % 18)}, max=50)`);
    }
    if (i % 10 === 0) {
      lines.push(`2026-12-02 ${t} CRITICAL [postgres-db] UTC [4102] FATAL: remaining connection slots are reserved for non-replication superuser connections`);
    }
  }

  lines.push(
    '2026-12-02 10:42:12 ERROR [checkout-service] Circuit breaker OPEN for payments-api after 25 consecutive failures',
    '2026-12-02 10:42:28 WARN [payments-api] Idle-in-transaction sessions terminated by DBA intervention',
    '2026-12-02 10:42:45 INFO [payments-api] Connection pool recovered: active=14 waiting=0'
  );

  return lines.join('\n');
}

function buildScenarioBLogs(): string {
  const lines: string[] = [
    '2026-12-02 11:14:52,104 INFO [billing-worker] Started FastAPI/Gunicorn worker pid=4810',
    '2026-12-02 11:14:56,312 INFO [billing-worker] Processing invoice batch for account=7120 req_id=req_py_001',
    '2026-12-02 11:15:01,008 WARN [billing-worker] Customer metadata lookup returned empty payload for user 3011 req_id=req_py_002',
  ];

  const tracebackBlock = [
    'Traceback (most recent call last):',
    '  File "/app/api/routes/invoices.py", line 88, in create_invoice',
    '    tier = invoice_service.resolve_customer_tier(customer_id)',
    '  File "/app/services/invoice_service.py", line 142, in resolve_customer_tier',
    '    return customer_profile.subscription.customer_tier',
    "AttributeError: 'NoneType' object has no attribute 'customer_tier'",
  ].join('\n');

  for (let i = 0; i < 32; i++) {
    const t = formatTimeOffset(11, 15, i * 2 + 2);
    const uid = 3011 + i * 17;
    const reqId = `req_py_${100 + i}`;

    lines.push(
      `2026-12-02 ${t},210 ERROR [billing-worker] Unhandled exception in POST /v1/invoices user=${uid} req_id=${reqId}\n${tracebackBlock}`
    );
    lines.push(
      `2026-12-02 ${t},245 ERROR [api-gateway] Upstream returned HTTP 500 Internal Server Error for POST /v1/invoices req_id=${reqId}`
    );

    if (i % 6 === 5) {
      const deadPid = 4810 + Math.floor(i / 6);
      const newPid = deadPid + 1;
      lines.push(
        `2026-12-02 ${t},500 CRITICAL [gunicorn] Worker (pid:${deadPid}) exited with code 1 after unhandled exception`,
        `2026-12-02 ${t},920 WARN [gunicorn] Application worker restarting: Booting worker with pid ${newPid}`
      );
    }
  }

  lines.push(
    '2026-12-02 11:16:15,400 CRITICAL [billing-worker] CrashLoopBackOff threshold reached: 5 worker restarts in 75s'
  );

  return lines.join('\n');
}

function buildScenarioCLogs(): string {
  const lines: string[] = [
    '2026/12/02 14:11:55 [info] 1042#0: *8901 upstream keepalive pool healthy for 10.0.2.15:8080',
    '10.0.1.18 - - [02/Dec/2026:14:11:58 +0000] "GET /api/v1/catalog HTTP/1.1" 200 4120 "-" "kube-probe/1.29"',
  ];

  const clientIps = ['10.0.1.22', '10.0.1.45', '10.0.1.87', '10.0.1.93', '10.0.1.114'];
  const endpoints = ['/api/v1/orders', '/api/v1/checkout', '/api/v1/cart'];

  for (let i = 0; i < 40; i++) {
    const t = formatTimeOffset(14, 12, i * 2 + 1);
    const slashDate = `2026/12/02 ${t}`;
    const accessDate = `02/Dec/2026:${t} +0000`;
    const ip = clientIps[i % clientIps.length];
    const ep = endpoints[i % endpoints.length];
    const conn = 8910 + i;

    lines.push(
      `${slashDate} [error] 1042#0: *${conn} connect() failed (111: Connection refused) while connecting to upstream, client: ${ip}, server: api.prod.internal, request: "POST ${ep} HTTP/1.1", upstream: "http://10.0.2.15:8080${ep}"`
    );
    lines.push(
      `${ip} - - [${accessDate}] "POST ${ep} HTTP/1.1" 502 157 "-" "EdgeClient/2.4" req_id=req_ngx_${200 + i}`
    );

    if (i % 4 === 0) {
      lines.push(
        `${slashDate} [warn] 1042#0: *${conn} upstream server temporarily disabled while connecting to upstream, client: ${ip}`
      );
      lines.push(
        `2026-12-02 ${t} WARN [edge-proxy] retry ${(i % 3) + 1} of 3 dialing upstream orders-api:8080`
      );
    }
    if (i % 8 === 0) {
      lines.push(
        `${slashDate} [error] 1042#0: *${conn} upstream timed out (110: Connection timed out) while reading response header from upstream, upstream: "http://10.0.2.16:8080${ep}"`
      );
    }
  }

  lines.push(
    '2026-12-02 14:13:30 INFO [orders-api] Service restarted and listening on 0.0.0.0:8080',
    '2026/12/02 14:13:32 [notice] 1042#0: *9102 upstream 10.0.2.15:8080 recovered and passing health checks',
    '10.0.1.22 - - [02/Dec/2026:14:13:35 +0000] "POST /api/v1/orders HTTP/1.1" 200 512 "-" "EdgeClient/2.4"'
  );

  return lines.join('\n');
}

export const SAMPLE_SCENARIOS: SampleScenario[] = [
  {
    id: 'db-pool',
    title: 'Scenario A: Database Connection Pool Exhaustion',
    shortLabel: 'DB Pool Exhaustion',
    serviceName: 'payments-api',
    environment: 'Production',
    description:
      'PostgreSQL connection pool saturation causing 30s DB timeouts, retry storms, and cascading checkout 500 errors.',
    plantedRootCauseKeywords: ['pool', 'database', 'connection', 'exhausted'],
    expectedRootCauseSummary: 'Database connection pool exhaustion causing timeouts and downstream 500 errors',
    logs: buildScenarioALogs(),
  },
  {
    id: 'python-crash',
    title: 'Scenario B: Python Application Crash (NoneType)',
    shortLabel: 'Python App Crash',
    serviceName: 'billing-worker',
    environment: 'Production',
    description:
      'Unhandled AttributeError on NoneType customer profile crashing Gunicorn workers and triggering a CrashLoopBackOff.',
    plantedRootCauseKeywords: ['nonetype', 'attributeerror', 'python', 'exception', 'crash'],
    expectedRootCauseSummary: 'Unhandled NoneType AttributeError crashing Python worker processes',
    logs: buildScenarioBLogs(),
  },
  {
    id: 'nginx-upstream',
    title: 'Scenario C: Nginx Upstream / Network Failure',
    shortLabel: 'Nginx 502 Failure',
    serviceName: 'nginx-gateway',
    environment: 'Production',
    description:
      'Upstream backend refusing TCP connections (errno 111), generating 502 Bad Gateway responses, retries, and eventual recovery.',
    plantedRootCauseKeywords: ['upstream', 'connection refused', '502', 'backend'],
    expectedRootCauseSummary: 'Upstream backend unavailable (connection refused) causing Nginx 502 Bad Gateway',
    logs: buildScenarioCLogs(),
  },
];
