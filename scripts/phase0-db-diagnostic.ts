import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type { PoolClient, QueryResult, QueryResultRow } from 'pg';
import {
  PostgresConfigurationError,
  PostgresNodeAdapter,
} from '../server/postgresAdapter.js';
import { redactSensitiveText } from '../server/security.js';

export type CheckStatus = 'PASS' | 'FAIL' | 'PENDING' | 'BLOCKED';

export interface AuditCheck {
  id: string;
  area: string;
  status: CheckStatus;
  summary: string;
  evidence?: string;
}

interface TableRow {
  schema_name: string;
  table_name: string;
  relkind: string;
  owner_role: string;
  rls_enabled: boolean;
  approx_live_tuples: string | number | null;
}

interface ConstraintRow {
  schema_name: string;
  table_name: string;
  constraint_name: string;
  constraint_type: string;
  referenced_table: string | null;
  on_delete_action: string | null;
  on_update_action: string | null;
  is_validated: boolean;
  definition: string;
}

interface ColumnSummaryRow {
  table_name: string;
  column_count: number;
  generated_cols: number;
  identity_cols: number;
}

interface IndexRow {
  schema_name: string;
  table_name: string;
  index_name: string;
  access_method: string;
  is_primary: boolean;
  is_unique: boolean;
  is_valid: boolean;
  is_ready: boolean;
  index_def: string;
}

interface TriggerRow {
  table_name: string;
  trigger_name: string;
  enabled_mode: string;
  trigger_function: string;
  function_owner: string;
  is_security_definer: boolean;
  proconfig: string[] | null;
}

interface FunctionRow {
  schema_name: string;
  function_name: string;
  identity_args: string;
  owner_role: string;
  is_security_definer: boolean;
  proconfig: string[] | null;
  language_name: string;
  public_has_execute: boolean;
  execute_acls: string[];
}

interface ExtensionRow {
  extname: string;
  extversion: string;
  schema_name: string;
}

interface RoleRow {
  rolname: string;
  rolcanlogin: boolean;
  rolsuper: boolean;
  rolinherit: boolean;
  rolcreaterole: boolean;
  rolcreatedb: boolean;
  rolreplication: boolean;
  rolbypassrls: boolean;
  rolconfig: string[] | null;
}

interface RoleMemberRow {
  granted_role: string;
  member_role: string;
  admin_option: boolean;
  inherit_option: boolean;
}

interface AclRow {
  object_name: string;
  owner_role: string;
  grantee: string;
  privileges: string;
}

interface MigrationLedgerRow {
  version: string;
  filename?: string;
  description?: string;
  applied_at?: string;
  applied_by?: string;
}

const EXPECTED_001_005_TABLES = [
  'crawl_domains',
  'crawl_urls',
  'documents',
  'crawl_runs',
  'crawl_jobs',
  'revoked_tokens',
  'audit_logs',
  'crawler_workers',
  'schema_migrations',
] as const;

const EXPECTED_006_TABLES = [
  'metadata_enrichment_workers',
  'metadata_enrichment_jobs',
  'metadata_enrichment_attempts',
  'metadata_conflicts',
  'metadata_change_history',
] as const;

const EXPECTED_006_RPCS = [
  'veriq_register_metadata_worker',
  'veriq_enqueue_metadata_job',
  'veriq_request_cancel_metadata_job',
  'veriq_recover_expired_metadata_jobs',
  'veriq_claim_metadata_job',
  'veriq_heartbeat_metadata_job',
  'veriq_complete_metadata_job',
  'veriq_fail_metadata_job',
  'veriq_resolve_metadata_conflict',
] as const;

const EXPECTED_RUNTIME_ROLES = [
  'veriq_crawler_rw',
  'veriq_api_ro',
  'veriq_api_admin',
] as const;

const EXPECTED_MIGRATION_FILES = [
  '001_init_hybrid_schema.sql',
  '002_phase2_jobs_audit.sql',
  '003_phase1b_hardening_and_fts.sql',
  '004_phase23a_persistent_frontier.sql',
  '005_phase23b_metadata_enrichment.sql',
] as const;

function sanitizeError(err: unknown): string {
  const e = err as { code?: unknown; message?: unknown } | undefined;
  const codePrefix = typeof e?.code === 'string' && e.code ? `[${e.code}] ` : '';
  const raw = e?.message ? String(e.message) : 'Unknown error';
  const maskedDsn = raw.replace(/\/\/[^@\s]+@/g, '//***@');
  return `${codePrefix}${redactSensitiveText(maskedDsn)}`.slice(0, 300);
}

function redactActor(value: unknown): string {
  if (value === null || value === undefined) return 'null';
  const str = String(value);
  const maskedEmails = str.replace(
    /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g,
    '[REDACTED_EMAIL]'
  );
  return redactSensitiveText(maskedEmails);
}

function isLoopbackDsn(dsn: string): boolean {
  try {
    const parsed = new URL(dsn);
    const host = parsed.hostname.toLowerCase();
    return host === '127.0.0.1' || host === 'localhost' || host === '::1' || host === '[::1]';
  } catch {
    return false;
  }
}

async function runReadOnlyBlock<T>(
  adapter: PostgresNodeAdapter,
  fn: (client: PoolClient) => Promise<T>
): Promise<T> {
  const pool = adapter.getPool();
  let client: PoolClient | undefined;
  try {
    client = await pool.connect();
    await client.query('BEGIN READ ONLY');
    await client.query("SET LOCAL statement_timeout = '10000ms'");
    await client.query("SET LOCAL lock_timeout = '2000ms'");
    await client.query("SET LOCAL idle_in_transaction_session_timeout = '15000ms'");
    return await fn(client);
  } finally {
    if (client) {
      try {
        await client.query('ROLLBACK');
      } catch {
        // Ignore rollback failure if connection already closed
      }
      client.release();
    }
  }
}

async function roQuery<T extends QueryResultRow = QueryResultRow>(
  client: PoolClient,
  sql: string,
  params?: unknown[]
): Promise<QueryResult<T>> {
  return client.query<T>(sql, params);
}

function inspectRepoMigrations(rootDir: string): {
  files: string[];
  has001To005: boolean;
  missing001To005: string[];
  has006: boolean;
  matching006: string[];
  renderPlan: string;
} {
  const migDir = path.join(rootDir, 'db', 'migrations');
  const files = fs.existsSync(migDir)
    ? fs
        .readdirSync(migDir)
        .filter((f) => f.endsWith('.sql'))
        .sort()
    : [];
  const missing001To005 = EXPECTED_MIGRATION_FILES.filter((f) => !files.includes(f));
  const matching006 = files.filter((f) => f.startsWith('006'));

  let renderPlan = 'unknown';
  const renderPath = path.join(rootDir, 'render.yaml');
  if (fs.existsSync(renderPath)) {
    const content = fs.readFileSync(renderPath, 'utf8');
    const match = content.match(/^\s*plan:\s*([A-Za-z0-9_-]+)/m);
    renderPlan = match ? match[1] : 'unspecified';
  }

  return {
    files,
    has001To005: missing001To005.length === 0,
    missing001To005,
    has006: matching006.length > 0,
    matching006,
    renderPlan,
  };
}

export async function runPhase0Diagnostic(): Promise<{
  markdown: string;
  goDecision: 'GO' | 'NO-GO';
}> {
  const rootDir = process.cwd();
  const repoState = inspectRepoMigrations(rootDir);
  const checks: AuditCheck[] = [];
  const blockers: string[] = [];
  const securityFindings: string[] = [];
  const discrepancies: string[] = [];

  // Local repository checks (always available, zero DB needed)
  checks.push({
    id: 'REPO-01',
    area: 'Existing Migration Files (001-005)',
    status: repoState.has001To005 ? 'PASS' : 'FAIL',
    summary: repoState.has001To005
      ? 'All 5 baseline migration files (001-005) verified present in db/migrations/.'
      : `Missing baseline migration file(s): ${repoState.missing001To005.join(', ')}`,
    evidence: repoState.files.join(', ') || 'none',
  });

  checks.push({
    id: 'REPO-02',
    area: 'Migration 006 & Phase 2.3C Spec',
    status: repoState.has006 ? 'PENDING' : 'FAIL',
    summary: repoState.has006
      ? `Found 006 file (${repoState.matching006.join(', ')}); static/runtime spec verification still required.`
      : 'db/migrations/006_*.sql does not exist; Phase 2.3C DDL specs remain MISSING per docs/PHASE23C_REMAINING_SPECIFICATION_GAPS.md.',
  });
  if (!repoState.has006) {
    blockers.push(
      'Authoritative Phase 2.3C Migration 006 specification is MISSING (5 tables / 78 cols / 61 constraints, 14 indexes, 4 trigger guard/history bodies + 8 trigger names, 9 SECURITY DEFINER RPC bodies).'
    );
  }

  checks.push({
    id: 'ENV-01',
    area: 'Render Execution Environment',
    status: repoState.renderPlan === 'free' ? 'BLOCKED' : 'PENDING',
    summary:
      repoState.renderPlan === 'free'
        ? 'render.yaml specifies plan: free; Render Dashboard Shell and One-Off Jobs are unavailable on Free tier.'
        : `render.yaml plan=${repoState.renderPlan}; Shell availability depends on Render plan.`,
  });

  // Attempt read-only live PostgreSQL inspection via existing PostgresNodeAdapter
  const rawDsn = (process.env.DATABASE_URL ?? '').trim();
  let adapter: PostgresNodeAdapter | null = null;

  let identity: {
    db: string;
    execUser: string;
    sessionUser: string;
    serverVersion: string;
    serverVersionNum: number;
    searchPath: string;
    activeSchemas: string[];
    isRecovery: boolean;
    txReadOnly: string;
    defaultTxReadOnly: string;
    isSuperuser: string;
  } | null = null;

  let schemas: Array<{ schema_name: string; schema_owner: string }> = [];
  let tables: TableRow[] = [];
  let colSummaries: ColumnSummaryRow[] = [];
  let constraints: ConstraintRow[] = [];
  let fkTypeMismatches: Array<{
    child_table: string;
    fk_name: string;
    child_col: string;
    child_type: string;
    parent_table: string;
    parent_col: string;
    parent_type: string;
  }> = [];
  let workerFkDeps: Array<{
    source_table: string;
    conname: string;
    referenced_table: string;
    definition: string;
  }> = [];
  let indexes: IndexRow[] = [];
  let triggers: TriggerRow[] = [];
  let functions: FunctionRow[] = [];
  let extensions: ExtensionRow[] = [];
  let roles: RoleRow[] = [];
  let roleMembers: RoleMemberRow[] = [];
  let schemaAcls: AclRow[] = [];
  let tableAcls: AclRow[] = [];
  let defaultAclsCount = 0;
  let ledgerColumns: string[] = [];
  let ledgerRows: MigrationLedgerRow[] = [];
  let ledgerRowStatus: CheckStatus = 'BLOCKED';
  let ledgerRowNote = 'Not executed.';

  try {
    const forceTls = rawDsn ? !isLoopbackDsn(rawDsn) : true;
    adapter = new PostgresNodeAdapter({
      nodeEnv: forceTls ? 'production' : process.env.NODE_ENV,
      max: 2,
      connectionTimeoutMillis: 10000,
      idleTimeoutMillis: 5000,
    });

    // Block 1: Identity & Read-Only Safety Verification
    identity = await runReadOnlyBlock(adapter, async (client) => {
      const res = await roQuery<{
        db: string;
        exec_user: string;
        session_user: string;
        server_version: string;
        server_version_num: number;
        search_path: string;
        active_schemas: string[];
        is_recovery: boolean;
        tx_read_only: string;
        default_tx_read_only: string;
        is_superuser: string;
      }>(
        client,
        `SELECT
          pg_catalog.current_database() AS db,
          current_user AS exec_user,
          session_user AS session_user,
          pg_catalog.current_setting('server_version') AS server_version,
          pg_catalog.current_setting('server_version_num')::int AS server_version_num,
          pg_catalog.current_setting('search_path') AS search_path,
          pg_catalog.current_schemas(false) AS active_schemas,
          pg_catalog.pg_is_in_recovery() AS is_recovery,
          pg_catalog.current_setting('transaction_read_only') AS tx_read_only,
          pg_catalog.current_setting('default_transaction_read_only') AS default_tx_read_only,
          pg_catalog.current_setting('is_superuser') AS is_superuser;`
      );
      const r = res.rows[0];
      return {
        db: r.db,
        execUser: r.exec_user,
        sessionUser: r.session_user,
        serverVersion: r.server_version,
        serverVersionNum: Number(r.server_version_num),
        searchPath: r.search_path,
        activeSchemas: r.active_schemas ?? [],
        isRecovery: Boolean(r.is_recovery),
        txReadOnly: r.tx_read_only,
        defaultTxReadOnly: r.default_tx_read_only,
        isSuperuser: r.is_superuser,
      };
    });

    if (identity.txReadOnly !== 'on') {
      throw new Error('Safety stop: transaction_read_only is not active.');
    }

    checks.push({
      id: 'DB-01',
      area: 'Read-Only Transaction Guard',
      status: 'PASS',
      summary: `Confirmed transaction_read_only=${identity.txReadOnly} (role default=${identity.defaultTxReadOnly}, is_superuser=${identity.isSuperuser}).`,
    });

    const isExpectedDb = identity.db === 'neondb';
    const isPg18 = identity.serverVersionNum >= 180000 && identity.serverVersionNum < 190000;
    checks.push({
      id: 'DB-02',
      area: 'Database Identity & PostgreSQL Version',
      status: isExpectedDb && isPg18 ? 'PENDING' : 'FAIL',
      summary: `Connected to db="${identity.db}" as "${redactActor(identity.execUser)}" on PostgreSQL ${identity.serverVersion} (${identity.serverVersionNum}). Neon branch identity (migration-test vs main) cannot be proven via SQL alone.`,
    });
    blockers.push(
      'Confirm in Neon Console that the endpoint used by DATABASE_URL belongs strictly to branch "migration-test" (not "main").'
    );

    // Block 2: Schemas, Tables, Column Summaries, Constraints & Worker Discrepancies
    await runReadOnlyBlock(adapter, async (client) => {
      const schemaRes = await roQuery<{ schema_name: string; schema_owner: string }>(
        client,
        `SELECT n.nspname AS schema_name, pg_catalog.pg_get_userbyid(n.nspowner) AS schema_owner
         FROM pg_catalog.pg_namespace n
         WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
           AND n.nspname NOT LIKE 'pg\\_%' ESCAPE '\\'
         ORDER BY n.nspname;`
      );
      schemas = schemaRes.rows;

      const tblRes = await roQuery<TableRow>(
        client,
        `SELECT
           n.nspname AS schema_name,
           c.relname AS table_name,
           c.relkind::text AS relkind,
           pg_catalog.pg_get_userbyid(c.relowner) AS owner_role,
           c.relrowsecurity AS rls_enabled,
           pg_catalog.pg_stat_get_live_tuples(c.oid) AS approx_live_tuples
         FROM pg_catalog.pg_class c
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
           AND n.nspname NOT LIKE 'pg\\_toast%' ESCAPE '\\'
           AND c.relkind IN ('r', 'p', 'f', 'v', 'm')
         ORDER BY n.nspname, c.relkind, c.relname;`
      );
      tables = tblRes.rows;

      const colRes = await roQuery<ColumnSummaryRow>(
        client,
        `SELECT
           n.nspname || '.' || c.relname AS table_name,
           count(*)::int AS column_count,
           count(*) FILTER (WHERE a.attgenerated <> '')::int AS generated_cols,
           count(*) FILTER (WHERE a.attidentity <> '')::int AS identity_cols
         FROM pg_catalog.pg_attribute a
         JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
           AND n.nspname NOT LIKE 'pg\\_toast%' ESCAPE '\\'
           AND c.relkind IN ('r', 'p', 'f')
           AND a.attnum > 0
           AND NOT a.attisdropped
         GROUP BY 1
         ORDER BY 1;`
      );
      colSummaries = colRes.rows;

      const conRes = await roQuery<ConstraintRow>(
        client,
        `SELECT
           n.nspname AS schema_name,
           c.relname AS table_name,
           con.conname AS constraint_name,
           CASE con.contype
             WHEN 'p' THEN 'PRIMARY KEY'
             WHEN 'u' THEN 'UNIQUE'
             WHEN 'c' THEN 'CHECK'
             WHEN 'f' THEN 'FOREIGN KEY'
             WHEN 'x' THEN 'EXCLUDE'
             ELSE con.contype::text
           END AS constraint_type,
           ref_ns.nspname || '.' || ref_cls.relname AS referenced_table,
           CASE con.confdeltype
             WHEN 'a' THEN 'NO ACTION' WHEN 'r' THEN 'RESTRICT' WHEN 'c' THEN 'CASCADE'
             WHEN 'n' THEN 'SET NULL'  WHEN 'd' THEN 'SET DEFAULT' ELSE NULL
           END AS on_delete_action,
           CASE con.confupdtype
             WHEN 'a' THEN 'NO ACTION' WHEN 'r' THEN 'RESTRICT' WHEN 'c' THEN 'CASCADE'
             WHEN 'n' THEN 'SET NULL'  WHEN 'd' THEN 'SET DEFAULT' ELSE NULL
           END AS on_update_action,
           con.convalidated AS is_validated,
           pg_catalog.pg_get_constraintdef(con.oid, true) AS definition
         FROM pg_catalog.pg_constraint con
         JOIN pg_catalog.pg_class c ON c.oid = con.conrelid
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         LEFT JOIN pg_catalog.pg_class ref_cls ON ref_cls.oid = con.confrelid
         LEFT JOIN pg_catalog.pg_namespace ref_ns ON ref_ns.oid = ref_cls.relnamespace
         WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
         ORDER BY n.nspname, c.relname, con.contype, con.conname;`
      );
      constraints = conRes.rows;

      const fkTypeRes = await roQuery<{
        child_table: string;
        fk_name: string;
        child_col: string;
        child_type: string;
        parent_table: string;
        parent_col: string;
        parent_type: string;
      }>(
        client,
        `SELECT
           n.nspname || '.' || child_cls.relname AS child_table,
           fk.conname AS fk_name,
           a_child.attname AS child_col,
           pg_catalog.format_type(a_child.atttypid, a_child.atttypmod) AS child_type,
           ref_ns.nspname || '.' || parent_cls.relname AS parent_table,
           a_parent.attname AS parent_col,
           pg_catalog.format_type(a_parent.atttypid, a_parent.atttypmod) AS parent_type
         FROM pg_catalog.pg_constraint fk
         JOIN pg_catalog.pg_class child_cls ON child_cls.oid = fk.conrelid
         JOIN pg_catalog.pg_namespace n ON n.oid = child_cls.relnamespace
         JOIN pg_catalog.pg_class parent_cls ON parent_cls.oid = fk.confrelid
         JOIN pg_catalog.pg_namespace ref_ns ON ref_ns.oid = parent_cls.relnamespace
         JOIN LATERAL unnest(fk.conkey, fk.confkey) WITH ORDINALITY AS k(c_att, p_att, ord) ON true
         JOIN pg_catalog.pg_attribute a_child ON a_child.attrelid = fk.conrelid AND a_child.attnum = k.c_att
         JOIN pg_catalog.pg_attribute a_parent ON a_parent.attrelid = fk.confrelid AND a_parent.attnum = k.p_att
         WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
           AND fk.contype = 'f'
           AND (a_child.atttypid <> a_parent.atttypid OR a_child.atttypmod <> a_parent.atttypmod)
         ORDER BY child_table, fk.conname, k.ord;`
      );
      fkTypeMismatches = fkTypeRes.rows;

      const workerDepRes = await roQuery<{
        source_table: string;
        conname: string;
        referenced_table: string;
        definition: string;
      }>(
        client,
        `SELECT
           ns_src.nspname || '.' || cls_src.relname AS source_table,
           con.conname,
           ns_ref.nspname || '.' || cls_ref.relname AS referenced_table,
           pg_catalog.pg_get_constraintdef(con.oid, true) AS definition
         FROM pg_catalog.pg_constraint con
         JOIN pg_catalog.pg_class cls_src ON cls_src.oid = con.conrelid
         JOIN pg_catalog.pg_namespace ns_src ON ns_src.oid = cls_src.relnamespace
         LEFT JOIN pg_catalog.pg_class cls_ref ON cls_ref.oid = con.confrelid
         LEFT JOIN pg_catalog.pg_namespace ns_ref ON ns_ref.oid = cls_ref.relnamespace
         WHERE con.conrelid IN (
           pg_catalog.to_regclass('public.crawl_workers'),
           pg_catalog.to_regclass('public.crawler_workers'),
           pg_catalog.to_regclass('public.metadata_enrichment_workers')
         )
            OR con.confrelid IN (
           pg_catalog.to_regclass('public.crawl_workers'),
           pg_catalog.to_regclass('public.crawler_workers'),
           pg_catalog.to_regclass('public.metadata_enrichment_workers')
         );`
      );
      workerFkDeps = workerDepRes.rows;
    });

    // Block 3: Indexes, Triggers, Functions, Extensions
    await runReadOnlyBlock(adapter, async (client) => {
      const idxRes = await roQuery<IndexRow>(
        client,
        `SELECT
           n.nspname AS schema_name,
           t.relname AS table_name,
           i.relname AS index_name,
           am.amname AS access_method,
           idx.indisprimary AS is_primary,
           idx.indisunique AS is_unique,
           idx.indisvalid AS is_valid,
           idx.indisready AS is_ready,
           pg_catalog.pg_get_indexdef(idx.indexrelid) AS index_def
         FROM pg_catalog.pg_index idx
         JOIN pg_catalog.pg_class t ON t.oid = idx.indrelid
         JOIN pg_catalog.pg_class i ON i.oid = idx.indexrelid
         JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
         JOIN pg_catalog.pg_am am ON am.oid = i.relam
         WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
           AND n.nspname NOT LIKE 'pg\\_toast%' ESCAPE '\\'
         ORDER BY n.nspname, t.relname, i.relname;`
      );
      indexes = idxRes.rows;

      const trigRes = await roQuery<TriggerRow>(
        client,
        `SELECT
           n.nspname || '.' || c.relname AS table_name,
           tg.tgname AS trigger_name,
           tg.tgenabled::text AS enabled_mode,
           pn.nspname || '.' || p.proname AS trigger_function,
           pg_catalog.pg_get_userbyid(p.proowner) AS function_owner,
           p.prosecdef AS is_security_definer,
           p.proconfig AS proconfig
         FROM pg_catalog.pg_trigger tg
         JOIN pg_catalog.pg_class c ON c.oid = tg.tgrelid
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         JOIN pg_catalog.pg_proc p ON p.oid = tg.tgfoid
         JOIN pg_catalog.pg_namespace pn ON pn.oid = p.pronamespace
         WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
           AND NOT tg.tgisinternal
         ORDER BY table_name, tg.tgname;`
      );
      triggers = trigRes.rows;

      const fnRes = await roQuery<FunctionRow>(
        client,
        `SELECT
           n.nspname AS schema_name,
           p.proname AS function_name,
           pg_catalog.pg_get_function_identity_arguments(p.oid) AS identity_args,
           pg_catalog.pg_get_userbyid(p.proowner) AS owner_role,
           p.prosecdef AS is_security_definer,
           p.proconfig AS proconfig,
           l.lanname AS language_name,
           (
             p.proacl IS NULL
             OR EXISTS (SELECT 1 FROM pg_catalog.aclexplode(p.proacl) pa WHERE pa.grantee = 0)
           ) AS public_has_execute,
           ARRAY(
             SELECT
               CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END
               || ':' || a.privilege_type
             FROM pg_catalog.aclexplode(
               coalesce(p.proacl, pg_catalog.acldefault('f', p.proowner))
             ) a
             ORDER BY 1
           ) AS execute_acls
         FROM pg_catalog.pg_proc p
         JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
         JOIN pg_catalog.pg_language l ON l.oid = p.prolang
         LEFT JOIN pg_catalog.pg_depend dep
           ON dep.objid = p.oid
          AND dep.classid = 'pg_catalog.pg_proc'::regclass
          AND dep.deptype = 'e'
         WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
           AND dep.objid IS NULL
           AND l.lanname NOT IN ('internal', 'c')
         ORDER BY n.nspname, p.proname, identity_args;`
      );
      functions = fnRes.rows;

      const extRes = await roQuery<ExtensionRow>(
        client,
        `SELECT e.extname, e.extversion, n.nspname AS schema_name
         FROM pg_catalog.pg_extension e
         JOIN pg_catalog.pg_namespace n ON n.oid = e.extnamespace
         ORDER BY e.extname;`
      );
      extensions = extRes.rows;
    });

    // Block 4: Roles, Memberships, ACLs & Default ACLs
    await runReadOnlyBlock(adapter, async (client) => {
      const roleRes = await roQuery<RoleRow>(
        client,
        `SELECT
           r.rolname, r.rolcanlogin, r.rolsuper, r.rolinherit,
           r.rolcreaterole, r.rolcreatedb, r.rolreplication, r.rolbypassrls,
           r.rolconfig
         FROM pg_catalog.pg_roles r
         WHERE r.rolname NOT LIKE 'pg\\_%' ESCAPE '\\'
         ORDER BY r.rolname;`
      );
      roles = roleRes.rows;

      const memRes = await roQuery<RoleMemberRow>(
        client,
        `SELECT
           g.rolname AS granted_role,
           m.rolname AS member_role,
           am.admin_option,
           am.inherit_option
         FROM pg_catalog.pg_auth_members am
         JOIN pg_catalog.pg_roles g ON g.oid = am.roleid
         JOIN pg_catalog.pg_roles m ON m.oid = am.member
         WHERE g.rolname NOT LIKE 'pg\\_%' ESCAPE '\\'
            OR m.rolname NOT LIKE 'pg\\_%' ESCAPE '\\'
         ORDER BY g.rolname, m.rolname;`
      );
      roleMembers = memRes.rows;

      const schemaAclRes = await roQuery<AclRow>(
        client,
        `SELECT
           n.nspname AS object_name,
           pg_catalog.pg_get_userbyid(n.nspowner) AS owner_role,
           CASE
             WHEN n.nspacl = '{}'::aclitem[] THEN '(EMPTY_ACL_OWNER_ONLY)'
             WHEN a.grantee = 0 THEN 'PUBLIC'
             ELSE pg_catalog.pg_get_userbyid(a.grantee)
           END AS grantee,
           coalesce(string_agg(a.privilege_type, ', ' ORDER BY a.privilege_type), '(NONE)') AS privileges
         FROM pg_catalog.pg_namespace n
         LEFT JOIN LATERAL pg_catalog.aclexplode(
           coalesce(n.nspacl, pg_catalog.acldefault('n', n.nspowner))
         ) a ON true
         WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
           AND n.nspname NOT LIKE 'pg\\_%' ESCAPE '\\'
         GROUP BY 1, n.nspowner, n.nspacl, a.grantee
         ORDER BY 1, 3;`
      );
      schemaAcls = schemaAclRes.rows;

      const tableAclRes = await roQuery<AclRow>(
        client,
        `SELECT
           n.nspname || '.' || c.relname AS object_name,
           pg_catalog.pg_get_userbyid(c.relowner) AS owner_role,
           CASE
             WHEN c.relacl = '{}'::aclitem[] THEN '(EMPTY_ACL_OWNER_ONLY)'
             WHEN a.grantee = 0 THEN 'PUBLIC'
             ELSE pg_catalog.pg_get_userbyid(a.grantee)
           END AS grantee,
           coalesce(string_agg(a.privilege_type, ', ' ORDER BY a.privilege_type), '(NONE)') AS privileges
         FROM pg_catalog.pg_class c
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         LEFT JOIN LATERAL pg_catalog.aclexplode(
           coalesce(c.relacl, pg_catalog.acldefault('r', c.relowner))
         ) a ON true
         WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
           AND n.nspname NOT LIKE 'pg\\_toast%' ESCAPE '\\'
           AND c.relkind IN ('r', 'p', 'f', 'v', 'm')
         GROUP BY 1, c.relowner, c.relacl, a.grantee
         ORDER BY 1, 3;`
      );
      tableAcls = tableAclRes.rows;

      const defAclRes = await roQuery<{ cnt: number }>(
        client,
        `SELECT count(*)::int AS cnt FROM pg_catalog.pg_default_acl;`
      );
      defaultAclsCount = defAclRes.rows[0]?.cnt ?? 0;
    });

    // Block 5A: schema_migrations shape check (safe under any role)
    await runReadOnlyBlock(adapter, async (client) => {
      const colRes = await roQuery<{ column_name: string }>(
        client,
        `SELECT a.attname AS column_name
         FROM pg_catalog.pg_attribute a
         JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'public'
           AND c.relname = 'schema_migrations'
           AND a.attnum > 0
           AND NOT a.attisdropped
         ORDER BY a.attnum;`
      );
      ledgerColumns = colRes.rows.map((r) => r.column_name);
    });

    // Block 5B: schema_migrations rows (isolated tx so 42501 never breaks earlier blocks)
    if (ledgerColumns.length === 0) {
      ledgerRowStatus = 'FAIL';
      ledgerRowNote = 'public.schema_migrations does not exist.';
      discrepancies.push('public.schema_migrations table is missing on target database.');
    } else {
      const allowedCols = ['version', 'filename', 'description', 'applied_at', 'applied_by'];
      const selectCols = allowedCols.filter((c) => ledgerColumns.includes(c));
      if (!selectCols.includes('version')) {
        ledgerRowStatus = 'FAIL';
        ledgerRowNote = `public.schema_migrations exists but lacks "version" column (found: ${ledgerColumns.join(', ')}).`;
      } else {
        try {
          ledgerRows = await runReadOnlyBlock(adapter, async (client) => {
            const sql = `SELECT ${selectCols.join(', ')} FROM public.schema_migrations ORDER BY version;`;
            const res = await roQuery<MigrationLedgerRow>(client, sql);
            return res.rows;
          });
          ledgerRowStatus = 'PASS';
          ledgerRowNote = `Read ${ledgerRows.length} migration record(s).`;
        } catch (err) {
          const code = (err as { code?: string })?.code;
          ledgerRowStatus = 'BLOCKED';
          ledgerRowNote =
            code === '42501'
              ? 'Permission denied (42501) reading public.schema_migrations under current role (expected for veriq_api_ro/runtime roles).'
              : `Failed reading public.schema_migrations: ${sanitizeError(err)}`;
          blockers.push(`schema_migrations row inspection blocked: ${ledgerRowNote}`);
        }
      }
    }

    // Evaluate live catalog findings
    const publicTables = tables.filter(
      (t) => t.schema_name === 'public' && (t.relkind === 'r' || t.relkind === 'p')
    );
    const publicTableNames = publicTables.map((t) => t.table_name);
    const missing005Tables = EXPECTED_001_005_TABLES.filter(
      (name) => !publicTableNames.includes(name)
    );
    const extraTables = publicTableNames.filter(
      (name) => !(EXPECTED_001_005_TABLES as readonly string[]).includes(name)
    );
    const present006Tables = EXPECTED_006_TABLES.filter((name) =>
      publicTableNames.includes(name)
    );

    const tableCountMatch = publicTables.length === EXPECTED_001_005_TABLES.length && missing005Tables.length === 0 && extraTables.length === 0;
    checks.push({
      id: 'DB-03',
      area: 'Public Tables & 13-vs-9 Discrepancy',
      status: tableCountMatch ? 'PASS' : 'FAIL',
      summary: `Found ${publicTables.length} public table(s) (expected ${EXPECTED_001_005_TABLES.length} for 001-005). Missing baseline: [${missing005Tables.join(', ') || 'none'}]. Unexpected/extra: [${extraTables.join(', ') || 'none'}]. Phase 2.3C tables present: [${present006Tables.join(', ') || 'none'}].`,
    });
    if (!tableCountMatch) {
      discrepancies.push(
        `Public table count mismatch: live=${publicTables.length}, expected 001-005=${EXPECTED_001_005_TABLES.length}. Extra=[${extraTables.join(', ') || 'none'}], Missing=[${missing005Tables.join(', ') || 'none'}].`
      );
      blockers.push('Reconcile unexpected or missing public tables before Migration 006.');
    }

    const hasCrawlWorkers = publicTableNames.includes('crawl_workers');
    const hasCrawlerWorkers = publicTableNames.includes('crawler_workers');
    checks.push({
      id: 'DB-04',
      area: 'crawl_workers vs crawler_workers',
      status: !hasCrawlWorkers && hasCrawlerWorkers ? 'PASS' : 'FAIL',
      summary: `crawler_workers=${hasCrawlerWorkers}, crawl_workers=${hasCrawlWorkers}, worker FK dependencies=${workerFkDeps.length}.`,
    });
    if (hasCrawlWorkers || !hasCrawlerWorkers) {
      discrepancies.push(
        `Worker table discrepancy: crawler_workers=${hasCrawlerWorkers}, crawl_workers=${hasCrawlWorkers} (repo expects crawler_workers only).`
      );
      blockers.push('Resolve crawl_workers vs crawler_workers discrepancy.');
    }

    const crawlUrlsJobFks = constraints.filter(
      (c) =>
        c.schema_name === 'public' &&
        c.table_name === 'crawl_urls' &&
        c.constraint_type === 'FOREIGN KEY' &&
        c.definition.includes('(job_id)')
    );
    const unvalidatedConstraints = constraints.filter((c) => !c.is_validated);
    checks.push({
      id: 'DB-05',
      area: 'Columns, Constraints & Foreign Keys',
      status: fkTypeMismatches.length === 0 && unvalidatedConstraints.length === 0 ? 'PASS' : 'FAIL',
      summary: `${colSummaries.length} tables with columns inspected; ${constraints.length} constraints; FK type mismatches=${fkTypeMismatches.length}; unvalidated constraints=${unvalidatedConstraints.length}; crawl_urls.job_id FKs=${crawlUrlsJobFks.length}.`,
    });
    if (fkTypeMismatches.length > 0 || unvalidatedConstraints.length > 0) {
      discrepancies.push(
        `Constraint issues: FK type mismatches=${fkTypeMismatches.length}, unvalidated=${unvalidatedConstraints.length}.`
      );
    }

    const invalidIndexes = indexes.filter((i) => !i.is_valid || !i.is_ready);
    checks.push({
      id: 'DB-06',
      area: 'Indexes Validity & Readiness',
      status: invalidIndexes.length === 0 ? 'PASS' : 'FAIL',
      summary: `${indexes.length} non-system index(es) inspected; invalid=${indexes.filter((i) => !i.is_valid).length}, unready=${indexes.filter((i) => !i.is_ready).length}.`,
    });
    if (invalidIndexes.length > 0) {
      blockers.push(
        `Invalid/unready indexes present: ${invalidIndexes.map((i) => `${i.table_name}.${i.index_name}`).join(', ')}`
      );
    }

    const hasUpdatedAtFn = functions.some(
      (f) => f.schema_name === 'public' && f.function_name === 'veriq_set_updated_at'
    );
    const secDefFns = functions.filter((f) => f.is_security_definer);
    const publicExecSecDef = secDefFns.filter((f) => f.public_has_execute);
    checks.push({
      id: 'DB-07',
      area: 'Triggers & PostgreSQL Functions',
      status: hasUpdatedAtFn && publicExecSecDef.length === 0 ? 'PASS' : 'FAIL',
      summary: `${triggers.length} non-internal trigger(s); veriq_set_updated_at=${hasUpdatedAtFn}; custom functions=${functions.length}; SECURITY DEFINER=${secDefFns.length}; PUBLIC-executable SECURITY DEFINER=${publicExecSecDef.length}.`,
    });
    if (publicExecSecDef.length > 0) {
      securityFindings.push(
        `SECURITY DEFINER function(s) executable by PUBLIC: ${publicExecSecDef.map((f) => f.function_name).join(', ')}`
      );
    }

    const extNames = extensions.map((e) => e.extname);
    const hasCoreExts = extNames.includes('pgcrypto') && extNames.includes('pg_trgm');
    checks.push({
      id: 'DB-08',
      area: 'PostgreSQL Extensions',
      status: hasCoreExts ? 'PASS' : 'FAIL',
      summary: `Installed extensions: ${extensions.map((e) => `${e.extname}@${e.extversion}`).join(', ') || 'none'}.`,
    });
    if (!hasCoreExts) {
      blockers.push('Required extensions pgcrypto and/or pg_trgm are missing.');
    }

    // Roles, Ownership & Permissions
    const docsTable = tables.find(
      (t) => t.schema_name === 'public' && t.table_name === 'documents'
    );
    const docsOwner = docsTable?.owner_role ?? 'MISSING';
    const docsOwnerIsRuntime = (EXPECTED_RUNTIME_ROLES as readonly string[]).includes(docsOwner);
    const presentRuntimeRoles = EXPECTED_RUNTIME_ROLES.filter((r) =>
      roles.some((row) => row.rolname === r)
    );
    const badRuntimeRoleFlags = roles.filter(
      (r) =>
        (EXPECTED_RUNTIME_ROLES as readonly string[]).includes(r.rolname) &&
        (r.rolsuper || r.rolcreatedb || r.rolcreaterole || r.rolreplication || r.rolbypassrls)
    );
    const runtimeMemberships = roleMembers.filter((m) =>
      (EXPECTED_RUNTIME_ROLES as readonly string[]).includes(m.member_role)
    );
    const publicSchemaCreate = schemaAcls.some(
      (a) =>
        a.object_name === 'public' &&
        a.grantee === 'PUBLIC' &&
        a.privileges.includes('CREATE')
    );
    const publicTableGrants = tableAcls.filter((a) => a.grantee === 'PUBLIC');

    const rolePermOk =
      Boolean(docsTable) &&
      !docsOwnerIsRuntime &&
      presentRuntimeRoles.length === EXPECTED_RUNTIME_ROLES.length &&
      badRuntimeRoleFlags.length === 0 &&
      runtimeMemberships.length === 0 &&
      !publicSchemaCreate &&
      publicTableGrants.length === 0;

    checks.push({
      id: 'DB-09',
      area: 'Roles, Ownership & PUBLIC Lockdown',
      status: rolePermOk ? 'PASS' : 'FAIL',
      summary: `public.documents owner="${docsOwner}"; runtime roles=${presentRuntimeRoles.length}/3; elevated runtime flags=${badRuntimeRoleFlags.length}; runtime role memberships=${runtimeMemberships.length}; PUBLIC CREATE on public=${publicSchemaCreate}; PUBLIC table grants=${publicTableGrants.length}.`,
    });
    if (docsOwnerIsRuntime) {
      securityFindings.push(`public.documents is owned by runtime role "${docsOwner}" instead of a non-runtime owner.`);
    }
    if (publicSchemaCreate) {
      securityFindings.push('PUBLIC has CREATE privilege on schema public.');
    }
    if (publicTableGrants.length > 0) {
      securityFindings.push(
        `PUBLIC holds table grants on: ${publicTableGrants.map((g) => `${g.object_name} (${g.privileges})`).join('; ')}`
      );
    }
    if (badRuntimeRoleFlags.length > 0 || runtimeMemberships.length > 0) {
      securityFindings.push('One or more runtime roles hold elevated role flags or role memberships.');
    }
    if (presentRuntimeRoles.length < EXPECTED_RUNTIME_ROLES.length) {
      discrepancies.push(
        `Missing runtime roles: ${EXPECTED_RUNTIME_ROLES.filter((r) => !presentRuntimeRoles.includes(r)).join(', ')}.`
      );
    }

    // schema_migrations ledger check
    const recordedVersions = ledgerRows.map((r) => r.version);
    const missing005Versions = ['001', '002', '003', '004', '005'].filter(
      (v) => !recordedVersions.includes(v)
    );
    let ledgerFinalStatus: CheckStatus = ledgerRowStatus;
    if (ledgerRowStatus === 'PASS' && missing005Versions.length > 0) {
      ledgerFinalStatus = 'FAIL';
      discrepancies.push(`schema_migrations missing versions: ${missing005Versions.join(', ')}.`);
    }
    checks.push({
      id: 'DB-10',
      area: 'schema_migrations Ledger & History',
      status: ledgerFinalStatus,
      summary: `${ledgerRowNote} Columns=[${ledgerColumns.join(', ') || 'none'}]. Versions=[${recordedVersions.join(', ') || 'unreadable'}].`,
    });
  } catch (err) {
    const errMsg =
      err instanceof PostgresConfigurationError
        ? sanitizeError(err)
        : `Live PostgreSQL inspection failed: ${sanitizeError(err)}`;
    checks.push({
      id: 'DB-CONN',
      area: 'Live PostgreSQL Connection & Inspection',
      status: 'BLOCKED',
      summary: errMsg,
    });
    blockers.push(`Live database catalog inspection could not run: ${errMsg}`);
  } finally {
    if (adapter) {
      await adapter.close();
    }
  }

  const counts = {
    PASS: checks.filter((c) => c.status === 'PASS').length,
    FAIL: checks.filter((c) => c.status === 'FAIL').length,
    PENDING: checks.filter((c) => c.status === 'PENDING').length,
    BLOCKED: checks.filter((c) => c.status === 'BLOCKED').length,
  };
  const goDecision: 'GO' | 'NO-GO' =
    counts.FAIL === 0 && counts.BLOCKED === 0 && counts.PENDING === 0 ? 'GO' : 'NO-GO';

  const lines: string[] = [];
  lines.push('# VERIQ — Phase 0 Automated Database Diagnostic Report (Redacted)');
  lines.push(`Generated At: ${new Date().toISOString()}`);
  lines.push('');
  lines.push('## 1. Executive Summary');
  lines.push(
    `- **Summary Counts**: PASS=${counts.PASS} | FAIL=${counts.FAIL} | PENDING=${counts.PENDING} | BLOCKED=${counts.BLOCKED}`
  );
  lines.push(`- **Overall Phase 0 / Migration 006 Readiness**: **${goDecision}**`);
  lines.push('');
  lines.push('| Check ID | Area | Status | Summary |');
  lines.push('|---|---|---|---|');
  for (const c of checks) {
    lines.push(`| ${c.id} | ${c.area} | **${c.status}** | ${c.summary.replace(/\|/g, '/')} |`);
  }

  lines.push('');
  lines.push('## 2. Database Inventory');
  if (!identity) {
    lines.push('- **Live Inventory**: **BLOCKED** (no active database session).');
  } else {
    lines.push(
      `- **Identity**: database=\`${identity.db}\`, exec_user=\`${redactActor(identity.execUser)}\`, pg_version=\`${identity.serverVersion}\` (${identity.serverVersionNum}), search_path=\`${identity.searchPath}\`, is_recovery=${identity.isRecovery}`
    );
    lines.push(
      `- **Extensions (${extensions.length})**: ${extensions.map((e) => `${e.extname}@${e.extversion} (${e.schema_name})`).join(', ') || 'none'}`
    );
    lines.push(
      `- **Schemas (${schemas.length})**: ${schemas.map((s) => `${s.schema_name} (owner=${redactActor(s.schema_owner)})`).join(', ') || 'none'}`
    );
    lines.push(`- **Tables / Views (${tables.length})**:`);
    for (const t of tables) {
      const colInfo = colSummaries.find((c) => c.table_name === `${t.schema_name}.${t.table_name}`);
      lines.push(
        `  - \`${t.schema_name}.${t.table_name}\` (kind=${t.relkind}, owner=${redactActor(t.owner_role)}, cols=${colInfo?.column_count ?? 0}, generated=${colInfo?.generated_cols ?? 0}, approx_rows=${t.approx_live_tuples ?? 0})`
      );
    }
    lines.push(`- **Indexes (${indexes.length})**: invalid=${indexes.filter((i) => !i.is_valid).length}, unready=${indexes.filter((i) => !i.is_ready).length}`);
    lines.push(
      `- **Triggers (${triggers.length})**: ${triggers.map((t) => `${t.table_name}.${t.trigger_name} -> ${t.trigger_function} (secdef=${t.is_security_definer})`).join('; ') || 'none'}`
    );
    lines.push(
      `- **Custom Functions (${functions.length})**: ${functions.map((f) => `${f.schema_name}.${f.function_name}(${f.identity_args}) [secdef=${f.is_security_definer}, public_exec=${f.public_has_execute}]`).join('; ') || 'none'}`
    );
    lines.push(
      `- **Non-System Roles (${roles.length})**: ${roles.map((r) => `${redactActor(r.rolname)} (login=${r.rolcanlogin}, super=${r.rolsuper}, bypassrls=${r.rolbypassrls})`).join('; ') || 'none'}`
    );
    lines.push(`- **pg_default_acl entries**: ${defaultAclsCount}`);
    if (ledgerRows.length > 0) {
      lines.push('- **schema_migrations Rows**:');
      for (const row of ledgerRows) {
        lines.push(
          `  - version=\`${row.version}\`, filename=\`${row.filename ?? ''}\`, applied_by=\`${redactActor(row.applied_by)}\``
        );
      }
    } else {
      lines.push(`- **schema_migrations Rows**: ${ledgerRowStatus} — ${ledgerRowNote}`);
    }
  }

  lines.push('');
  lines.push('## 3. Conflicts and Discrepancies');
  if (discrepancies.length === 0 && identity) {
    lines.push('- No schema/naming/ledger discrepancies detected.');
  } else if (discrepancies.length === 0) {
    lines.push('- **BLOCKED**: Live discrepancies (including 13-vs-9 tables and crawl_workers vs crawler_workers) cannot be verified until connected.');
  } else {
    for (const d of discrepancies) lines.push(`- ${d}`);
  }
  if (workerFkDeps.length > 0) {
    lines.push('- **Worker Table Constraints**:');
    for (const dep of workerFkDeps) {
      lines.push(`  - \`${dep.source_table}\` (${dep.conname}) -> \`${dep.referenced_table}\`: ${dep.definition}`);
    }
  }

  lines.push('');
  lines.push('## 4. Missing Migration Specifications (Phase 2.3C / Migration 006)');
  lines.push('- **006 Migration File**: ' + (repoState.has006 ? repoState.matching006.join(', ') : 'MISSING (`db/migrations/006_*.sql` absent).'));
  lines.push(`- **Target 2.3C Tables (5)**: ${EXPECTED_006_TABLES.join(', ')} (78 columns / 61 constraints DDL MISSING).`);
  lines.push('- **Target 2.3C Indexes (14)**: Exact names, columns, and partial predicates MISSING.');
  lines.push('- **Target 2.3C Triggers (8) & Guard/History Functions (4)**: Exact trigger names and PL/pgSQL bodies MISSING.');
  lines.push(`- **Target 2.3C SECURITY DEFINER RPCs (9)**: ${EXPECTED_006_RPCS.join(', ')} (signatures recovered; parameter names, RETURNS schemas, and SQL bodies MISSING).`);

  lines.push('');
  lines.push('## 5. Security Findings');
  if (securityFindings.length === 0 && identity) {
    lines.push('- No live privilege escalation, PUBLIC grant leak, or runtime ownership violations detected.');
  } else if (securityFindings.length === 0) {
    lines.push('- **BLOCKED**: Live privilege/ACL audit could not run without DATABASE_URL.');
  } else {
    for (const s of securityFindings) lines.push(`- **FAIL**: ${s}`);
  }

  lines.push('');
  lines.push('## 6. Exact Remaining Blockers');
  for (const b of blockers) lines.push(`- ${b}`);

  lines.push('');
  lines.push('## 7. Final GO / NO-GO Recommendation');
  lines.push(`- **Recommendation: ${goDecision}**`);
  lines.push(
    goDecision === 'GO'
      ? '- All Phase 0 checks passed without blockers.'
      : '- Do NOT proceed to Migration 006 authoring or execution until every FAIL, PENDING, and BLOCKED item above is resolved.'
  );

  return { markdown: redactSensitiveText(lines.join('\n')), goDecision };
}

const isEntryPoint =
  typeof process.argv[1] === 'string' &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isEntryPoint) {
  runPhase0Diagnostic()
    .then(({ markdown }) => {
      console.log(markdown);
    })
    .catch((err) => {
      console.error('Phase 0 diagnostic failed:', sanitizeError(err));
      process.exitCode = 1;
    });
}
