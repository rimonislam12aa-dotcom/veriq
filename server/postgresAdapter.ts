import fs from 'node:fs';
import path from 'node:path';
import type { ConnectionOptions } from 'node:tls';
import { Pool, PoolClient, QueryResult, QueryResultRow } from 'pg';
import { URL } from 'url';

export class PostgresConfigurationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PostgresConfigurationError';
  }
}

export interface PostgresAdapterConfig {
  connectionString?: string;
  max?: number;
  idleTimeoutMillis?: number;
  connectionTimeoutMillis?: number;
  nodeEnv?: string;
  sslCa?: string;
  env?: NodeJS.ProcessEnv;
}

const INSECURE_PROD_SSL_MODES = new Set(['disable', 'allow', 'prefer', 'no-verify']);
const PEM_CERT_RE = /-----BEGIN CERTIFICATE-----[\s\S]+-----END CERTIFICATE-----/;

function resolveTrustedCaPem(
  parsedUrl: URL,
  config: PostgresAdapterConfig | undefined,
  env: NodeJS.ProcessEnv
): string | undefined {
  const inlineCaRaw = (config?.sslCa ?? env.DATABASE_SSL_CA ?? '').trim();
  const caFileRaw = (env.DATABASE_SSL_CA_FILE ?? env.PGSSLROOTCERT ?? '').trim();
  const urlRootCert = (parsedUrl.searchParams.get('sslrootcert') ?? '').trim();

  if (inlineCaRaw) {
    const normalizedPem = inlineCaRaw.replace(/\\n/g, '\n').trim();
    if (!PEM_CERT_RE.test(normalizedPem)) {
      throw new PostgresConfigurationError(
        'Invalid DATABASE_SSL_CA PEM certificate format.'
      );
    }
    return normalizedPem;
  }

  const candidatePath = caFileRaw || (urlRootCert && urlRootCert !== 'system' ? urlRootCert : '');
  if (candidatePath) {
    const resolvedPath = path.resolve(candidatePath);
    let pemContent = '';
    try {
      pemContent = fs.readFileSync(resolvedPath, 'utf8').trim();
    } catch {
      throw new PostgresConfigurationError(
        'PostgreSQL trusted CA certificate file could not be read.'
      );
    }
    if (!PEM_CERT_RE.test(pemContent)) {
      throw new PostgresConfigurationError(
        'PostgreSQL trusted CA certificate file does not contain a valid PEM certificate.'
      );
    }
    return pemContent;
  }

  return undefined;
}

function resolvePostgresTlsConfig(
  parsedUrl: URL,
  config: PostgresAdapterConfig | undefined,
  env: NodeJS.ProcessEnv
): ConnectionOptions | undefined {
  const isProd = (config?.nodeEnv ?? env.NODE_ENV) === 'production';
  const sslMode = (parsedUrl.searchParams.get('sslmode') || env.PGSSLMODE || '').trim().toLowerCase();
  const rejectEnv = (env.DATABASE_SSL_REJECT_UNAUTHORIZED ?? '').trim().toLowerCase();
  const ca = resolveTrustedCaPem(parsedUrl, config, env);

  if (isProd) {
    if (sslMode && INSECURE_PROD_SSL_MODES.has(sslMode)) {
      throw new PostgresConfigurationError(
        'Production PostgreSQL connections must enforce TLS certificate verification; insecure sslmode is not permitted.'
      );
    }
    if (rejectEnv === 'false' || rejectEnv === '0' || rejectEnv === 'no') {
      throw new PostgresConfigurationError(
        'Disabling PostgreSQL TLS certificate verification is not permitted in production.'
      );
    }
    return ca ? { rejectUnauthorized: true, ca } : { rejectUnauthorized: true };
  }

  if (ca) {
    return { rejectUnauthorized: true, ca };
  }

  return undefined;
}

export class PostgresNodeAdapter {
  private pool: Pool | null = null;
  private connectionString: string;
  private maxPoolSize: number;
  private idleTimeout: number;
  private connectionTimeout: number;
  private readonly sslConfig: ConnectionOptions | undefined;

  constructor(config?: PostgresAdapterConfig) {
    const env = config?.env ?? process.env;
    const dsn = (config?.connectionString || env.DATABASE_URL || '').trim();

    if (!dsn || dsn.includes('CHANGE_ME')) {
      throw new PostgresConfigurationError(
        'PostgreSQL backend requires a valid DATABASE_URL environment variable.'
      );
    }

    let parsed: URL;
    try {
      parsed = new URL(dsn);
      if (parsed.protocol !== 'postgres:' && parsed.protocol !== 'postgresql:') {
        throw new PostgresConfigurationError(
          'Invalid DATABASE_URL scheme; expected postgresql:// or postgres://.'
        );
      }
    } catch (err) {
      if (err instanceof PostgresConfigurationError) {
        throw err;
      }
      throw new PostgresConfigurationError('Invalid DATABASE_URL format.');
    }

    this.sslConfig = resolvePostgresTlsConfig(parsed, config, env);
    this.connectionString = dsn;
    this.maxPoolSize = config?.max || 10;
    this.idleTimeout = config?.idleTimeoutMillis || 30000;
    this.connectionTimeout = config?.connectionTimeoutMillis || 10000;
  }

  public getTlsStatus(): {
    tlsEnabled: boolean;
    rejectUnauthorized: boolean;
    hasCustomCa: boolean;
  } {
    if (!this.sslConfig) {
      return {
        tlsEnabled: false,
        rejectUnauthorized: false,
        hasCustomCa: false,
      };
    }
    return {
      tlsEnabled: true,
      rejectUnauthorized: this.sslConfig.rejectUnauthorized !== false,
      hasCustomCa: Boolean(this.sslConfig.ca),
    };
  }

  public getPool(): Pool {
    if (!this.pool) {
      this.pool = new Pool({
        connectionString: this.connectionString,
        max: this.maxPoolSize,
        idleTimeoutMillis: this.idleTimeout,
        connectionTimeoutMillis: this.connectionTimeout,
        ssl: this.sslConfig,
      });

      this.pool.on('error', (err) => {
        const sanitizedMsg = err.message.replace(/\/\/[^@]+@/, '//***@');
        console.error('Unexpected error on idle PostgreSQL client:', sanitizedMsg);
      });
    }
    return this.pool;
  }

  public async query<T extends QueryResultRow = any>(
    text: string,
    params?: any[]
  ): Promise<QueryResult<T>> {
    const pool = this.getPool();
    try {
      return await pool.query<T>(text, params);
    } catch (err: any) {
      const sanitizedMsg = err.message ? err.message.replace(/\/\/[^@]+@/, '//***@') : 'Database error';
      const dbErr = new Error(`PostgreSQL Query Error: ${sanitizedMsg}`);
      (dbErr as any).code = err.code;
      throw dbErr;
    }
  }

  public async readOnlyQuery<T extends QueryResultRow = any>(
    text: string,
    params?: any[]
  ): Promise<QueryResult<T>> {
    const pool = this.getPool();
    let client: PoolClient | undefined;
    try {
      client = await pool.connect();
      await client.query('BEGIN READ ONLY');
      const res = await client.query<T>(text, params);
      await client.query('COMMIT');
      return res;
    } catch (err: any) {
      if (client) {
        try {
          await client.query('ROLLBACK');
        } catch {
          // Ignore rollback error if connection dropped
        }
      }
      const sanitizedMsg = err?.message ? String(err.message).replace(/\/\/[^@]+@/, '//***@') : 'Database error';
      const dbErr = new Error(`PostgreSQL Read-Only Query Error: ${sanitizedMsg}`);
      (dbErr as any).code = err?.code;
      throw dbErr;
    } finally {
      client?.release();
    }
  }

  public async transaction<T>(
    callback: (client: PoolClient) => Promise<T>
  ): Promise<T> {
    const pool = this.getPool();
    let client: PoolClient | undefined;
    try {
      client = await pool.connect();
      await client.query('BEGIN');
      const result = await callback(client);
      await client.query('COMMIT');
      return result;
    } catch (err: any) {
      if (client) {
        try {
          await client.query('ROLLBACK');
        } catch {
          // Ignore rollback error if connection dropped
        }
      }
      if (err instanceof Error) {
        const sanitizedMsg = err.message.replace(/\/\/[^@]+@/, '//***@');
        if (sanitizedMsg !== err.message) {
          const sanitizedErr = new Error(sanitizedMsg);
          (sanitizedErr as any).code = (err as any).code;
          throw sanitizedErr;
        }
      }
      throw err;
    } finally {
      client?.release();
    }
  }

  public async getStats(): Promise<Record<string, number>> {
    const tables = ['crawl_domains', 'crawl_urls', 'documents', 'crawl_runs', 'crawl_jobs', 'audit_logs'];
    const counts: Record<string, number> = {};
    for (const table of tables) {
      try {
        const res = await this.query(`SELECT count(*) AS cnt FROM public.${table};`);
        counts[table] = parseInt(res.rows[0]?.cnt || '0', 10);
      } catch {
        counts[table] = 0;
      }
    }
    return counts;
  }

  public async healthCheck(): Promise<boolean> {
    try {
      const res = await this.query('SELECT 1 AS health;');
      return res.rows[0]?.health === 1;
    } catch {
      return false;
    }
  }

  public async close(): Promise<void> {
    if (this.pool) {
      try {
        await this.pool.end();
      } catch {
        // Suppress shutdown errors
      }
      this.pool = null;
    }
  }
}

let globalPostgresAdapter: PostgresNodeAdapter | null = null;

export function getPostgresAdapter(): PostgresNodeAdapter {
  if (!globalPostgresAdapter) {
    globalPostgresAdapter = new PostgresNodeAdapter();
  }
  return globalPostgresAdapter;
}
