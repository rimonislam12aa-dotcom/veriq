import test, { describe, it } from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PostgresNodeAdapter, PostgresConfigurationError } from '../server/postgresAdapter.js';

const SYNTHETIC_CA_PEM = [
  '-----BEGIN CERTIFICATE-----',
  'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsyntheticTestCertData',
  '-----END CERTIFICATE-----',
].join('\n');

describe('PostgresNodeAdapter Unit Tests', () => {
  const validDsn = 'postgresql://veriq_admin:secret@127.0.0.1:5432/veriq_hybrid';
  const prodDsn = 'postgresql://veriq_api_ro:secret@db.internal.example.com:5432/veriq_hybrid?sslmode=verify-full';

  it('rejects empty or placeholder DSN configuration', () => {
    assert.throws(() => new PostgresNodeAdapter({ connectionString: '' }), PostgresConfigurationError);
    assert.throws(() => new PostgresNodeAdapter({ connectionString: 'postgresql://user:CHANGE_ME@localhost/db' }), PostgresConfigurationError);
    assert.throws(() => new PostgresNodeAdapter({ connectionString: 'sqlite:///:memory:' }), PostgresConfigurationError);
  });

  it('accepts valid PostgreSQL connection strings and preserves non-TLS local development by default', async () => {
    const adapter = new PostgresNodeAdapter({
      connectionString: validDsn,
      nodeEnv: 'development',
      env: {},
    });
    assert.ok(adapter);
    assert.deepStrictEqual(adapter.getTlsStatus(), {
      tlsEnabled: false,
      rejectUnauthorized: false,
      hasCustomCa: false,
    });
    const pool = adapter.getPool();
    assert.strictEqual((pool as any).options.ssl, undefined);
    await adapter.close();
  });

  it('enforces certificate verification in production and never sets rejectUnauthorized: false', async () => {
    const adapter = new PostgresNodeAdapter({
      connectionString: prodDsn,
      nodeEnv: 'production',
      env: { NODE_ENV: 'production' },
    });
    assert.deepStrictEqual(adapter.getTlsStatus(), {
      tlsEnabled: true,
      rejectUnauthorized: true,
      hasCustomCa: false,
    });
    const pool = adapter.getPool();
    const sslOpts = (pool as any).options.ssl;
    assert.ok(sslOpts && typeof sslOpts === 'object');
    assert.strictEqual(sslOpts.rejectUnauthorized, true);
    await adapter.close();
  });

  it('supports explicit trusted CA configuration in production via inline PEM and CA file', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-pg-ca-'));
    const caPath = path.join(tmpDir, 'ca.pem');
    fs.writeFileSync(caPath, SYNTHETIC_CA_PEM, 'utf8');

    try {
      const inlineAdapter = new PostgresNodeAdapter({
        connectionString: prodDsn,
        nodeEnv: 'production',
        env: { NODE_ENV: 'production', DATABASE_SSL_CA: SYNTHETIC_CA_PEM.replace(/\n/g, '\\n') },
      });
      assert.deepStrictEqual(inlineAdapter.getTlsStatus(), {
        tlsEnabled: true,
        rejectUnauthorized: true,
        hasCustomCa: true,
      });
      const inlineSsl = (inlineAdapter.getPool() as any).options.ssl;
      assert.strictEqual(inlineSsl.rejectUnauthorized, true);
      assert.strictEqual(inlineSsl.ca, SYNTHETIC_CA_PEM);
      await inlineAdapter.close();

      const fileAdapter = new PostgresNodeAdapter({
        connectionString: prodDsn,
        nodeEnv: 'production',
        env: { NODE_ENV: 'production', DATABASE_SSL_CA_FILE: caPath },
      });
      assert.deepStrictEqual(fileAdapter.getTlsStatus(), {
        tlsEnabled: true,
        rejectUnauthorized: true,
        hasCustomCa: true,
      });
      const fileSsl = (fileAdapter.getPool() as any).options.ssl;
      assert.strictEqual(fileSsl.rejectUnauthorized, true);
      assert.strictEqual(fileSsl.ca, SYNTHETIC_CA_PEM);
      await fileAdapter.close();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('fails safely in production when sslmode or CA configuration is insecure or invalid', () => {
    for (const mode of ['disable', 'no-verify', 'allow', 'prefer']) {
      assert.throws(
        () =>
          new PostgresNodeAdapter({
            connectionString: `postgresql://veriq_api_ro:secret@db.internal.example.com:5432/veriq_hybrid?sslmode=${mode}`,
            nodeEnv: 'production',
            env: { NODE_ENV: 'production' },
          }),
        PostgresConfigurationError
      );
    }

    assert.throws(
      () =>
        new PostgresNodeAdapter({
          connectionString: prodDsn,
          nodeEnv: 'production',
          env: { NODE_ENV: 'production', DATABASE_SSL_REJECT_UNAUTHORIZED: 'false' },
        }),
      PostgresConfigurationError
    );

    assert.throws(
      () =>
        new PostgresNodeAdapter({
          connectionString: prodDsn,
          nodeEnv: 'production',
          env: { NODE_ENV: 'production', DATABASE_SSL_CA: 'not-a-valid-pem' },
        }),
      PostgresConfigurationError
    );

    assert.throws(
      () =>
        new PostgresNodeAdapter({
          connectionString: prodDsn,
          nodeEnv: 'production',
          env: { NODE_ENV: 'production', DATABASE_SSL_CA_FILE: '/nonexistent/veriq-missing-ca.pem' },
        }),
      PostgresConfigurationError
    );
  });

  it('initializes pool and handles health check with mocked pool', async () => {
    const adapter = new PostgresNodeAdapter({ connectionString: validDsn });
    const pool = adapter.getPool();

    const originalQuery = pool.query;
    (pool as any).query = async (text: string, params?: any[]) => {
      assert.strictEqual(text, 'SELECT 1 AS health;');
      return { rows: [{ health: 1 }], rowCount: 1 };
    };

    try {
      const isHealthy = await adapter.healthCheck();
      assert.strictEqual(isHealthy, true);
    } finally {
      pool.query = originalQuery;
      await adapter.close();
    }
  });

  it('handles transaction commit successfully', async () => {
    const adapter = new PostgresNodeAdapter({ connectionString: validDsn });
    const pool = adapter.getPool();

    const mockQueries: string[] = [];
    const mockClient = {
      query: async (sql: string, params?: any[]) => {
        mockQueries.push(sql);
        return { rows: [] };
      },
      release: () => {}
    };

    const originalConnect = pool.connect;
    (pool as any).connect = async () => mockClient;

    try {
      const result = await adapter.transaction(async (client) => {
        await client.query('INSERT INTO public.crawl_domains (domain) VALUES ($1)', ['who.int']);
        return 'success';
      });

      assert.strictEqual(result, 'success');
      assert.deepStrictEqual(mockQueries, [
        'BEGIN',
        'INSERT INTO public.crawl_domains (domain) VALUES ($1)',
        'COMMIT'
      ]);
    } finally {
      pool.connect = originalConnect;
      await adapter.close();
    }
  });

  it('handles transaction rollback on error', async () => {
    const adapter = new PostgresNodeAdapter({ connectionString: validDsn });
    const pool = adapter.getPool();

    const mockQueries: string[] = [];
    const mockClient = {
      query: async (sql: string, params?: any[]) => {
        mockQueries.push(sql);
        if (sql.includes('INSERT')) {
          throw new Error('Database constraint violation');
        }
        return { rows: [] };
      },
      release: () => {}
    };

    const originalConnect = pool.connect;
    (pool as any).connect = async () => mockClient;

    try {
      await assert.rejects(
        adapter.transaction(async (client) => {
          await client.query('INSERT INTO public.crawl_domains (domain) VALUES ($1)', ['who.int']);
        }),
        /Database constraint violation/
      );

      assert.deepStrictEqual(mockQueries, [
        'BEGIN',
        'INSERT INTO public.crawl_domains (domain) VALUES ($1)',
        'ROLLBACK'
      ]);
    } finally {
      pool.connect = originalConnect;
      await adapter.close();
    }
  });
});
