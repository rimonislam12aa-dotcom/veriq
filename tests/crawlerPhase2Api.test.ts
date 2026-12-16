import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { SignJWT } from 'jose';
import { createVeriqApp } from '../server.js';
import { hashAdminPassword, verifyAdminPassword } from '../server/adminAuth.js';
import { validatePublicTargetUrlWithDns } from '../server/crawlerWorkerClient.js';
import { redactSensitiveText, validateSecurityEnvironment } from '../server/security.js';
import { DatabaseSync } from 'node:sqlite';

const TEST_JWT_SECRET = 'veriq-phase2-super-strong-jwt-secret-key-2026-0123456789';
const TEST_ADMIN_PASS = 'VeriqStrongAdminPass!2026';
const TEST_ADMIN_HASH = hashAdminPassword(TEST_ADMIN_PASS);

function makeTestEnv(overrides: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'test',
    ADMIN_USERNAME: 'veriq_admin',
    ADMIN_PASSWORD_HASH: TEST_ADMIN_HASH,
    JWT_SECRET: TEST_JWT_SECRET,
    JWT_EXPIRES_IN_SEC: '900',
    STRICT_ENV_VALIDATION: 'false',
    GEMINI_API_KEY: ['AIza', 'SyTestFakeSecretKeyShouldNeverLeak123456'].join(''),
    ...overrides,
  };
}

async function startTestHttpServer(options?: Parameters<typeof createVeriqApp>[0]) {
  const { app, store } = await createVeriqApp({
    skipFrontendMiddleware: true,
    ...options,
  });
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    baseUrl,
    store,
    async close() {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      store.close();
    },
  };
}

async function issueCustomRoleToken(role: string, expiresOffsetSec = 600): Promise<string> {
  const nowSec = Math.floor(Date.now() / 1000);
  return new SignJWT({ role })
    .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
    .setSubject('non_admin_user')
    .setJti(`test-jti-${Math.random().toString(36).slice(2)}`)
    .setIssuer('veriq-api')
    .setAudience('veriq-admin')
    .setIssuedAt(nowSec)
    .setExpirationTime(nowSec + expiresOffsetSec)
    .sign(new TextEncoder().encode(TEST_JWT_SECRET));
}

test('Password hashing uses salted scrypt and verifies timing-safely', () => {
  const h1 = hashAdminPassword('AnotherStrongPass!99');
  const h2 = hashAdminPassword('AnotherStrongPass!99');
  assert.match(h1, /^scrypt\$[0-9a-f]{32}\$[0-9a-f]{128}$/);
  assert.notEqual(h1, h2);
  assert.equal(verifyAdminPassword('AnotherStrongPass!99', h1), true);
  assert.equal(verifyAdminPassword('WrongPassword!99', h1), false);
});

test('Environment validation fails closed under STRICT_ENV_VALIDATION=true when secrets missing or placeholders', () => {
  assert.throws(
    () =>
      validateSecurityEnvironment({
        STRICT_ENV_VALIDATION: 'true',
        ADMIN_USERNAME: 'admin',
        ADMIN_PASSWORD_HASH: 'not-a-hash',
        JWT_SECRET: 'MY_DEV_SECRET',
      }),
    /STRICT_ENV_VALIDATION_FAILED/
  );

  const permissive = validateSecurityEnvironment({ STRICT_ENV_VALIDATION: 'false' });
  assert.equal(permissive.adminAuthConfigured, false);
});

test('Secret redaction masks API keys, scrypt hashes, PostgreSQL DSNs, Bearer JWTs, and filesystem paths', () => {
  const syntheticApiKey = ['AIza', 'SyDummySecretValue1234567890'].join('');
  const leaked =
    `err ${syntheticApiKey} postgresql://user:pass@db.host/veriq Bearer abc.def.ghi /app/applet/server.ts scrypt$aaaa$bbbb`;
  const clean = redactSensitiveText(leaked);
  assert.doesNotMatch(clean, /AIzaSyDummy|user:pass|abc\.def\.ghi|\/app\/applet|scrypt\$aaaa/);
});

test('DNS-aware URL SSRF validator blocks private hostnames, DNS rebinding IPs, and non-HTTP schemes', async () => {
  const loopbackDns = async () => [{ address: '127.0.0.1', family: 4 }];
  const metadataDns = async () => [{ address: '169.254.169.254', family: 4 }];
  const publicDns = async () => [{ address: '93.184.216.34', family: 4 }];

  const r1 = await validatePublicTargetUrlWithDns('http://127.0.0.1/admin', publicDns);
  assert.equal(r1.valid, false);

  const r2 = await validatePublicTargetUrlWithDns('https://rebind.who.int/page', loopbackDns);
  assert.equal(r2.valid, false);

  const r3 = await validatePublicTargetUrlWithDns('https://meta.who.int/latest', metadataDns);
  assert.equal(r3.valid, false);

  const r4 = await validatePublicTargetUrlWithDns('file:///etc/passwd', publicDns);
  assert.equal(r4.valid, false);

  const r5 = await validatePublicTargetUrlWithDns('https://www.who.int/news', publicDns);
  assert.equal(r5.valid, true);
  assert.equal(r5.hostname, 'who.int');
});

test('Fail-closed 503 when admin secrets are absent, while /api/health and /api/search stay intact', async () => {
  const srv = await startTestHttpServer({
    sqlitePath: ':memory:',
    getEnv: () => ({ NODE_ENV: 'test', STRICT_ENV_VALIDATION: 'false' }),
  });
  try {
    const healthRes = await fetch(`${srv.baseUrl}/api/health`);
    assert.equal(healthRes.status, 200);
    const healthBody = (await healthRes.json()) as { ok: boolean; adminAuthConfigured: boolean };
    assert.equal(healthBody.ok, true);
    assert.equal(healthBody.adminAuthConfigured, false);
    assert.ok(healthRes.headers.get('x-content-type-options') === 'nosniff');
    assert.equal(healthRes.headers.get('x-frame-options'), null); // Must not block AI Studio iframe

    const loginRes = await fetch(`${srv.baseUrl}/api/admin/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'veriq_admin', password: TEST_ADMIN_PASS }),
    });
    assert.equal(loginRes.status, 503);

    const jobsRes = await fetch(`${srv.baseUrl}/api/admin/jobs`);
    assert.equal(jobsRes.status, 503);
  } finally {
    await srv.close();
  }
});

test('Full Admin Auth RBAC, short-lived JWT, logout revocation, lockout, and no registration endpoint', async () => {
  const srv = await startTestHttpServer({
    sqlitePath: ':memory:',
    getEnv: () => makeTestEnv(),
    loginRateLimitMax: 20,
    lockoutMaxAttempts: 4,
    adminRouteOptions: {
      dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
    },
  });

  try {
    // No signup/registration route exists
    const registerRes = await fetch(`${srv.baseUrl}/api/admin/auth/register`, { method: 'POST' });
    assert.equal(registerRes.status, 404);

    // Unauthenticated request rejected with 401
    const unauthRes = await fetch(`${srv.baseUrl}/api/admin/jobs`);
    assert.equal(unauthRes.status, 401);

    // Non-admin role JWT rejected with 403
    const viewerJwt = await issueCustomRoleToken('viewer', 600);
    const forbiddenRes = await fetch(`${srv.baseUrl}/api/admin/jobs`, {
      headers: { Authorization: `Bearer ${viewerJwt}` },
    });
    assert.equal(forbiddenRes.status, 403);

    // Expired JWT rejected with 401
    const expiredJwt = await issueCustomRoleToken('crawler_admin', -60);
    const expiredRes = await fetch(`${srv.baseUrl}/api/admin/jobs`, {
      headers: { Authorization: `Bearer ${expiredJwt}` },
    });
    assert.equal(expiredRes.status, 401);

    // Wrong password returns generic 401 INVALID_CREDENTIALS
    const badLogin = await fetch(`${srv.baseUrl}/api/admin/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'veriq_admin', password: 'WrongPassword123' }),
    });
    assert.equal(badLogin.status, 401);
    const badBody = (await badLogin.json()) as { code: string };
    assert.equal(badBody.code, 'INVALID_CREDENTIALS');

    // Valid login issues short-lived Bearer JWT without exposing hash or secret
    const okLogin = await fetch(`${srv.baseUrl}/api/admin/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'veriq_admin', password: TEST_ADMIN_PASS }),
    });
    assert.equal(okLogin.status, 200);
    const okRaw = await okLogin.text();
    assert.doesNotMatch(okRaw, new RegExp(TEST_JWT_SECRET));
    assert.doesNotMatch(okRaw, /scrypt\$/);
    const okData = JSON.parse(okRaw) as { token: string; expiresInSec: number; admin: { role: string } };
    assert.equal(okData.admin.role, 'crawler_admin');
    assert.equal(okData.expiresInSec, 900);

    // Logout revokes token persistently in DB
    const logoutRes = await fetch(`${srv.baseUrl}/api/admin/auth/logout`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${okData.token}` },
    });
    assert.equal(logoutRes.status, 200);

    const afterLogout = await fetch(`${srv.baseUrl}/api/admin/auth/me`, {
      headers: { Authorization: `Bearer ${okData.token}` },
    });
    assert.equal(afterLogout.status, 401);

    // Brute-force lockout after repeated failures returns 429
    let lockStatus = 0;
    for (let i = 0; i < 4; i++) {
      const r = await fetch(`${srv.baseUrl}/api/admin/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'veriq_admin', password: `Wrong-${i}` }),
      });
      lockStatus = r.status;
    }
    assert.equal(lockStatus, 429);
  } finally {
    await srv.close();
  }
});

test('Job Control API validates SSRF, allowlist, duplicates, concurrency, worker dispatch, cancellation, audit logs, and CORS', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-phase2-api-'));
  const dbPath = path.join(tmpDir, 'phase2_api.sqlite3');

  // Spawn helper Python script that marks job running -> waits briefly -> checks cancel_requested -> finishes
  const srv = await startTestHttpServer({
    sqlitePath: dbPath,
    getEnv: () =>
      makeTestEnv({
        ALLOWED_ORIGIN: 'https://veriq.vercel.app',
      }),
    adminRouteOptions: {
      dnsLookupFn: async (host) =>
        host === 'rebind.who.int'
          ? [{ address: '10.0.0.5', family: 4 }]
          : [{ address: '93.184.216.34', family: 4 }],
    },
  });

  try {
    // CORS rejects unknown origin, permits configured Vercel frontend with Authorization header
    const badCors = await fetch(`${srv.baseUrl}/api/admin/jobs`, {
      headers: { Origin: 'https://evil.example.com' },
    });
    assert.equal(badCors.status, 403);

    const preflight = await fetch(`${srv.baseUrl}/api/admin/jobs`, {
      method: 'OPTIONS',
      headers: { Origin: 'https://veriq.vercel.app' },
    });
    assert.equal(preflight.status, 204);
    assert.match(preflight.headers.get('access-control-allow-headers') ?? '', /Authorization/);

    // Login as admin
    const loginRes = await fetch(`${srv.baseUrl}/api/admin/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'veriq_admin', password: TEST_ADMIN_PASS }),
    });
    const { token } = (await loginRes.json()) as { token: string };
    const authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
    };

    // Rejects invalid/disallowed/SSRF seed URLs
    const ssrfRes = await fetch(`${srv.baseUrl}/api/admin/jobs`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ seedUrls: ['https://rebind.who.int/secret'] }),
    });
    assert.equal(ssrfRes.status, 400);

    const unapprovedDomain = await fetch(`${srv.baseUrl}/api/admin/jobs`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ seedUrls: ['https://example.org/article'] }),
    });
    assert.equal(unapprovedDomain.status, 400);

    // Rejects invalid UUID params
    const badId = await fetch(`${srv.baseUrl}/api/admin/jobs/not-a-uuid`, {
      headers: authHeaders,
    });
    assert.equal(badId.status, 400);

    // Creates valid queued job
    const createRes = await fetch(`${srv.baseUrl}/api/admin/jobs`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        runLabel: 'who-pilot-check',
        seedUrls: ['https://www.who.int/news/air-quality-2025'],
        maxDocuments: 5,
        maxDepth: 0,
        timeoutSec: 60,
      }),
    });
    assert.equal(createRes.status, 201);
    const { job: job1 } = (await createRes.json()) as { job: { id: string; status: string } };
    assert.equal(job1.status, 'queued');

    // Prevents duplicate active job with same URL set
    const dupRes = await fetch(`${srv.baseUrl}/api/admin/jobs`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        runLabel: 'dup-check',
        seedUrls: ['https://www.who.int/news/air-quality-2025'],
      }),
    });
    assert.equal(dupRes.status, 409);

    // Stop queued job transitions immediately to cancelled
    const stopQueuedRes = await fetch(`${srv.baseUrl}/api/admin/jobs/${job1.id}/stop`, {
      method: 'POST',
      headers: authHeaders,
    });
    assert.equal(stopQueuedRes.status, 200);
    const stopQueuedData = (await stopQueuedRes.json()) as {
      outcome: string;
      job: { status: string; errorCode: string };
    };
    assert.equal(stopQueuedData.outcome, 'cancelled_immediately');
    assert.equal(stopQueuedData.job.status, 'cancelled');

    // Create a second job and run real Python worker CLI subprocess against shared SQLite DB (with DNS blocked/offline safe error capture)
    const create2Res = await fetch(`${srv.baseUrl}/api/admin/jobs`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        runLabel: 'real-worker-exec',
        seedUrls: ['https://who.int/robots-check-missing'],
        maxDocuments: 1,
        timeoutSec: 30,
      }),
    });
    assert.equal(create2Res.status, 201);
    const { job: job2 } = (await create2Res.json()) as { job: { id: string } };

    // Real Python worker subprocess executes and persists status & crawl_run_id into SQLite
    const startRes = await fetch(`${srv.baseUrl}/api/admin/jobs/${job2.id}/start`, {
      method: 'POST',
      headers: authHeaders,
    });
    assert.equal(startRes.status, 200);
    const startData = (await startRes.json()) as {
      ok: boolean;
      job: { status: string; workerPid: number | null };
    };
    assert.ok(['running', 'completed'].includes(startData.job.status));
    assert.ok(startData.job.workerPid !== null);

    // Wait briefly until Python run-job subprocess exits cleanly
    const waitDeadline = Date.now() + 8000;
    let finalStatus = startData.job.status;
    while (finalStatus === 'running' && Date.now() < waitDeadline) {
      await new Promise((r) => setTimeout(r, 150));
      const st = await fetch(`${srv.baseUrl}/api/admin/jobs/${job2.id}/status`, {
        headers: authHeaders,
      });
      const stJson = (await st.json()) as { status: string };
      finalStatus = stJson.status;
    }
    assert.equal(finalStatus, 'completed');

    // Audit logs recorded creation, login, stop, start, and job lifecycle without exposing secrets
    const auditRes = await fetch(`${srv.baseUrl}/api/admin/audit-logs?limit=30`, {
      headers: authHeaders,
    });
    assert.equal(auditRes.status, 200);
    const auditRaw = await auditRes.text();
    assert.doesNotMatch(auditRaw, new RegExp(TEST_JWT_SECRET));
    assert.doesNotMatch(auditRaw, /AIzaSyTestFakeSecret/);
    assert.doesNotMatch(auditRaw, /scrypt\$/);
    const { logs } = JSON.parse(auditRaw) as { logs: Array<{ eventType: string }> };
    const eventTypes = new Set(logs.map((l) => l.eventType));
    assert.ok(eventTypes.has('admin_login_success'));
    assert.ok(eventTypes.has('job_created'));
    assert.ok(eventTypes.has('job_cancelled'));
    assert.ok(eventTypes.has('job_started'));
    assert.ok(eventTypes.has('job_completed'));

    // Exceeding 64kb JSON body limit on /api/admin returns 413 PAYLOAD_TOO_LARGE JSON
    const hugePayload = JSON.stringify({ runLabel: 'a'.repeat(70 * 1024) });
    const tooLargeRes = await fetch(`${srv.baseUrl}/api/admin/jobs`, {
      method: 'POST',
      headers: authHeaders,
      body: hugePayload,
    });
    assert.equal(tooLargeRes.status, 413);
  } finally {
    await srv.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Serverless Vercel deployment fails closed (503) on /start unless CRAWLER_WORKER_URL is configured', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-vercel-guard-'));
  const dbPath = path.join(tmpDir, 'vercel_guard.sqlite3');

  const srv = await startTestHttpServer({
    sqlitePath: dbPath,
    getEnv: () => makeTestEnv({ VERCEL: '1' }),
    adminRouteOptions: {
      dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
    },
  });

  try {
    const loginRes = await fetch(`${srv.baseUrl}/api/admin/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'veriq_admin', password: TEST_ADMIN_PASS }),
    });
    const { token } = (await loginRes.json()) as { token: string };

    const createRes = await fetch(`${srv.baseUrl}/api/admin/jobs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ seedUrls: ['https://www.who.int/news'] }),
    });
    assert.equal(createRes.status, 201);
    const { job } = (await createRes.json()) as { job: { id: string } };

    const startRes = await fetch(`${srv.baseUrl}/api/admin/jobs/${job.id}/start`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(startRes.status, 503);
    const startBody = (await startRes.json()) as { code: string; job: { status: string } };
    assert.equal(startBody.code, 'WORKER_UNAVAILABLE_ON_SERVERLESS');
    assert.equal(startBody.job.status, 'queued'); // Never falsely transitions to running
  } finally {
    await srv.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Phase 2 PostgreSQL migration & admin role scripts contain valid SQL and least-privilege grants', () => {
  const mig = fs.readFileSync(path.resolve(process.cwd(), 'db/migrations/002_phase2_jobs_audit.sql'), 'utf8');
  assert.match(mig, /CREATE TABLE IF NOT EXISTS public\.crawl_jobs/i);
  assert.match(mig, /CREATE TABLE IF NOT EXISTS public\.revoked_tokens/i);
  assert.match(mig, /CREATE TABLE IF NOT EXISTS public\.audit_logs/i);

  const roles = fs.readFileSync(path.resolve(process.cwd(), 'db/roles/003_phase2_admin_roles.sql'), 'utf8');
  assert.match(roles, /veriq_api_admin/);
  assert.match(roles, /NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION/);
  assert.doesNotMatch(roles, /GRANT CONNECT ON DATABASE\s+current_database\(\)/i);
  assert.match(
    roles,
    /SELECT format\('GRANT CONNECT ON DATABASE %I TO veriq_api_admin', current_database\(\)\)\s*\r?\n\\gexec/i
  );
  assert.match(roles, /REVOKE ALL ON TABLE public\.crawl_jobs, public\.revoked_tokens, public\.audit_logs FROM veriq_api_ro/);
  assert.match(roles, /REVOKE ALL ON TABLE public\.audit_logs FROM veriq_crawler_rw/);
  assert.match(roles, /GRANT INSERT\s+ON TABLE public\.audit_logs\s+TO veriq_crawler_rw/is);
  assert.doesNotMatch(
    roles,
    /GRANT[^;]*\b(?:SELECT|UPDATE|DELETE)\b[^;]*ON TABLE[^;]*public\.audit_logs[^;]*TO veriq_crawler_rw/is
  );
  assert.match(roles, /REVOKE ALL ON TABLE public\.revoked_tokens FROM veriq_crawler_rw/);
  assert.doesNotMatch(roles, /PASSWORD\s+'[^:]/i);
});

test('Phase2SqliteStore seeds sreda.gov.bd disabled by default while keeping valid domains enabled', async () => {
  const srv = await startTestHttpServer({
    sqlitePath: ':memory:',
    getEnv: () => makeTestEnv(),
  });
  try {
    assert.equal(srv.store.isDomainAllowed('sreda.gov.bd'), false);
    assert.equal(srv.store.isDomainAllowed('who.int'), true);
    assert.equal(srv.store.isDomainAllowed('worldbank.org'), true);
    assert.equal(srv.store.isDomainAllowed('bn.wikipedia.org'), true);
  } finally {
    await srv.close();
  }
});

test('Password hash CLI script generates valid scrypt hash via environment input', () => {
  const out = spawnSync('npx', ['tsx', 'scripts/hash-admin-password.ts'], {
    cwd: process.cwd(),
    env: { ...process.env, VERIQ_ADMIN_PASSWORD_INPUT: 'CliStrongSecretPass!2026' },
    encoding: 'utf8',
  });
  assert.equal(out.status, 0);
  assert.match(out.stdout, /scrypt\$[0-9a-f]{32}\$[0-9a-f]{128}/);
  assert.equal(out.stdout.includes('CliStrongSecretPass!2026'), false);
});

test('PostgreSQL SCRAM-SHA-256 CLI script generates RFC 7677 verifier without echoing password', () => {
  const secretInput = 'PgRoleStrongSecret!2026';
  const out = spawnSync('npx', ['tsx', 'scripts/hash-pg-scram.ts'], {
    cwd: process.cwd(),
    env: { ...process.env, VERIQ_PG_PASSWORD_INPUT: secretInput },
    encoding: 'utf8',
  });
  assert.equal(out.status, 0);
  assert.match(
    out.stdout.trim(),
    /^SCRAM-SHA-256\$4096:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/
  );
  assert.equal(out.stdout.includes(secretInput), false);
  assert.equal(out.stderr.includes(secretInput), false);
});

test('Authorized admin frontier observability endpoints expose safe counts without leaking secrets or paths', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-frontier-obs-'));
  const dbPath = path.join(tmpDir, 'frontier_obs.sqlite3');

  const srv = await startTestHttpServer({
    sqlitePath: dbPath,
    getEnv: () => makeTestEnv(),
  });

  try {
    // Seed SQLite frontier & worker heartbeat rows directly via sqlite connection
    const rawDb = new DatabaseSync(dbPath);
    try {
      rawDb.exec(`
        CREATE TABLE IF NOT EXISTS crawl_urls (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          domain_id INTEGER NOT NULL,
          canonical_url TEXT NOT NULL UNIQUE,
          url_hash TEXT NOT NULL UNIQUE,
          status TEXT NOT NULL,
          last_crawled_at TEXT,
          lease_owner TEXT
        );
        CREATE TABLE IF NOT EXISTS crawler_workers (
          worker_id TEXT PRIMARY KEY,
          pid INTEGER,
          status TEXT NOT NULL,
          active_tasks INTEGER NOT NULL DEFAULT 0,
          max_concurrency INTEGER NOT NULL DEFAULT 2,
          last_heartbeat_at TEXT NOT NULL
        );
      `);
      rawDb
        .prepare(
          "INSERT INTO crawl_urls (domain_id, canonical_url, url_hash, status, last_crawled_at, lease_owner) VALUES (?, ?, ?, ?, ?, ?)"
        )
        .run(1, 'https://who.int/p1', 'a'.repeat(64), 'pending', null, null);
      rawDb
        .prepare(
          "INSERT INTO crawl_urls (domain_id, canonical_url, url_hash, status, last_crawled_at, lease_owner) VALUES (?, ?, ?, ?, ?, ?)"
        )
        .run(1, 'https://who.int/p2', 'b'.repeat(64), 'processing', null, 'worker-alpha');
      rawDb
        .prepare(
          "INSERT INTO crawl_urls (domain_id, canonical_url, url_hash, status, last_crawled_at, lease_owner) VALUES (?, ?, ?, ?, ?, ?)"
        )
        .run(1, 'https://who.int/p3', 'c'.repeat(64), 'retry_scheduled', null, null);
      rawDb
        .prepare(
          "INSERT INTO crawl_urls (domain_id, canonical_url, url_hash, status, last_crawled_at, lease_owner) VALUES (?, ?, ?, ?, ?, ?)"
        )
        .run(1, 'https://who.int/p4', 'd'.repeat(64), 'fetched', '2026-12-16T08:30:00Z', null);
      rawDb
        .prepare(
          "INSERT INTO crawl_urls (domain_id, canonical_url, url_hash, status, last_crawled_at, lease_owner) VALUES (?, ?, ?, ?, ?, ?)"
        )
        .run(1, 'https://who.int/p5', 'e'.repeat(64), 'failed', null, null);
      rawDb
        .prepare(
          "INSERT INTO crawler_workers (worker_id, pid, status, active_tasks, max_concurrency, last_heartbeat_at) VALUES (?, ?, ?, ?, ?, ?)"
        )
        .run('worker-alpha', 4321, 'running', 1, 2, new Date().toISOString());
    } finally {
      rawDb.close();
    }

    // Unauthenticated & non-admin blocked cleanly
    const unauth = await fetch(`${srv.baseUrl}/api/admin/frontier/status`);
    assert.equal(unauth.status, 401);

    const viewerJwt = await issueCustomRoleToken('viewer', 600);
    const nonAdmin = await fetch(`${srv.baseUrl}/api/admin/frontier/status`, {
      headers: { Authorization: `Bearer ${viewerJwt}` },
    });
    assert.equal(nonAdmin.status, 403);

    // Admin login
    const loginRes = await fetch(`${srv.baseUrl}/api/admin/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'veriq_admin', password: TEST_ADMIN_PASS }),
    });
    const { token } = (await loginRes.json()) as { token: string };
    const authHeaders = { Authorization: `Bearer ${token}` };

    const statusRes = await fetch(`${srv.baseUrl}/api/admin/frontier/status`, { headers: authHeaders });
    assert.equal(statusRes.status, 200);
    const statusText = await statusRes.text();
    assert.doesNotMatch(statusText, /sqlite3|frontier_obs|AIza|JWT|scrypt|postgresql:/i);
    const statusJson = JSON.parse(statusText) as {
      frontier: {
        pending: number;
        processing: number;
        completed: number;
        failed: number;
        retryScheduled: number;
        activeWorkers: number;
        activeLeases: number;
        lastSuccessfulProcessingAt: string | null;
      };
    };
    assert.deepEqual(statusJson.frontier, {
      pending: 1,
      processing: 1,
      completed: 1,
      failed: 1,
      retryScheduled: 1,
      activeWorkers: 1,
      activeLeases: 1,
      lastSuccessfulProcessingAt: '2026-12-16T08:30:00Z',
    });

    const jobsRes = await fetch(`${srv.baseUrl}/api/admin/jobs`, { headers: authHeaders });
    assert.equal(jobsRes.status, 200);
    const jobsJson = (await jobsRes.json()) as { frontier: typeof statusJson.frontier };
    assert.deepEqual(jobsJson.frontier, statusJson.frontier);
  } finally {
    await srv.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});


