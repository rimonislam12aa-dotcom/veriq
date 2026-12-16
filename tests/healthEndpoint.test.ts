import test, { describe, it } from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import os from 'os';
import path from 'path';
import { createVeriqApp } from '../server.js';

describe('Operational Database Health Check Endpoint Tests', () => {
  it('returns ok status and sqlite backend when DATABASE_URL is not set', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-health-'));
    const dbPath = path.join(tmpDir, 'health_test.sqlite3');
    const { app } = await createVeriqApp({ sqlitePath: dbPath, skipFrontendMiddleware: true });

    // Start a temporary HTTP server to test fetch
    const http = await import('http');
    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, resolve));
    const addr = server.address() as import('net').AddressInfo;
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      const res = await fetch(`${baseUrl}/api/health`);
      assert.strictEqual(res.status, 200);
      assert.strictEqual(res.headers.get('x-content-type-options'), 'nosniff');
      assert.strictEqual(res.headers.get('x-frame-options'), null);

      const json = (await res.json()) as {
        ok: boolean;
        status: string;
        backend: string;
        message: string;
        timestamp: string;
        searchConfigured: boolean;
        adminAuthConfigured: boolean;
        crawlerWorkerRemoteConfigured: boolean;
        provider: string;
        model: string;
        searchModel: string;
        geminiGroundingEnabled: boolean;
      };
      assert.strictEqual(json.ok, true);
      assert.strictEqual(json.status, 'ok');
      assert.strictEqual(json.backend, 'sqlite');
      assert.strictEqual(typeof json.message, 'string');
      assert.strictEqual(typeof json.timestamp, 'string');
      assert.strictEqual(typeof json.searchConfigured, 'boolean');
      assert.strictEqual(typeof json.adminAuthConfigured, 'boolean');
      assert.strictEqual(typeof json.crawlerWorkerRemoteConfigured, 'boolean');
      assert.strictEqual(typeof json.provider, 'string');
      assert.strictEqual(typeof json.model, 'string');
      assert.strictEqual(typeof json.searchModel, 'string');
      assert.strictEqual(typeof json.geminiGroundingEnabled, 'boolean');

      const corsRejected = await fetch(`${baseUrl}/api/health`, {
        headers: { Origin: 'https://evil.example.com' },
      });
      assert.strictEqual(corsRejected.status, 403);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('returns 503 degraded without exposing secrets when database health check fails', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-health-fail-'));
    const dbPath = path.join(tmpDir, 'health_fail.sqlite3');
    const { app, store } = await createVeriqApp({
      sqlitePath: dbPath,
      skipFrontendMiddleware: true,
      getEnv: () => ({
        NODE_ENV: 'test',
        STRICT_ENV_VALIDATION: 'false',
        GEMINI_API_KEY: ['AIza', 'SyDummyHealthTestKey1234567890'].join(''),
      }),
    });
    store.healthCheck = () => false;

    const http = await import('http');
    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, resolve));
    const addr = server.address() as import('net').AddressInfo;
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      const res = await fetch(`${baseUrl}/api/health`);
      assert.strictEqual(res.status, 503);
      const raw = await res.text();
      assert.strictEqual(raw.includes(['AIza', 'SyDummyHealthTestKey'].join('')), false);
      const json = JSON.parse(raw) as { ok: boolean; status: string; backend: string; message: string };
      assert.strictEqual(json.ok, false);
      assert.strictEqual(json.status, 'degraded');
      assert.strictEqual(json.backend, 'sqlite');
      assert.strictEqual(json.message, 'SQLite health check query failed');
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      store.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
