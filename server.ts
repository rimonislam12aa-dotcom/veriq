import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { createServer as createViteServer } from 'vite';
import { createAdminAuthRouter } from './server/adminAuth.js';
import {
  createCrawlerAdminRouter,
  type CrawlerAdminRoutesOptions,
} from './server/crawlerAdminRoutes.js';
import {
  classifyGeminiError,
  GEMINI_INVESTIGATION_MODEL,
  GEMINI_SEARCH_MODEL,
  isGeminiConfigured,
} from './server/gemini.js';
import {
  answerAssistantFollowUp,
  runEvidenceInvestigationWithMeta,
  translateInvestigationReport,
} from './server/investigator.js';
import { Phase2SqliteStore } from './server/phase2Db.js';
import { runIntelligentWebSearchWithMeta } from './server/search.js';
import {
  createCorsAndSecurityMiddleware,
  createHelmetMiddleware,
  createRateLimiter,
  validateSecurityEnvironment,
} from './server/security.js';
import type { InvestigationReport, Language } from './src/types/veriq.js';

const PORT = Number(process.env.PORT) || 3000;

function parseLanguage(val: unknown): Language | undefined {
  return val === 'bn' || val === 'en' ? val : undefined;
}

function isValidReportPayload(val: unknown): val is InvestigationReport {
  if (!val || typeof val !== 'object') return false;
  const r = val as Partial<InvestigationReport>;
  return (
    typeof r.query === 'string' &&
    r.query.length > 0 &&
    r.query.length <= 1000 &&
    Boolean(r.sections) &&
    Array.isArray(r.sections?.sourceAnalysis)
  );
}

export interface CreateVeriqAppOptions {
  sqlitePath?: string;
  skipFrontendMiddleware?: boolean;
  getEnv?: () => NodeJS.ProcessEnv;
  adminRouteOptions?: CrawlerAdminRoutesOptions;
  loginRateLimitMax?: number;
  lockoutMaxAttempts?: number;
}

export async function createVeriqApp(options?: CreateVeriqAppOptions): Promise<{
  app: express.Express;
  store: Phase2SqliteStore;
}> {
  const getEnv = options?.getEnv ?? (() => process.env);
  const env = getEnv();
  const secStatus = validateSecurityEnvironment(env);

  const store = new Phase2SqliteStore(options?.sqlitePath);
  store.initialize();

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  app.use(createHelmetMiddleware());

  const apiRateLimiter = createRateLimiter({ windowMs: 60_000, maxRequests: 60 });
  const heavyEndpointLimiter = createRateLimiter({ windowMs: 60_000, maxRequests: 20 });

  app.use('/api', createCorsAndSecurityMiddleware(getEnv));
  app.use('/api', (req, res, next) => apiRateLimiter.middleware(req, res, next));
  app.use('/api/admin', express.json({ limit: '64kb' }));
  app.use(express.json({ limit: '2mb' }));

  // Authoritative operational health & non-secret configuration status endpoint
  app.get('/api/health', async (_req, res) => {
    const liveEnv = getEnv();
    const liveStatus = validateSecurityEnvironment({ ...liveEnv, STRICT_ENV_VALIDATION: 'false' });
    const hasDatabaseUrl = Boolean(liveEnv.DATABASE_URL?.trim());
    const dbType = hasDatabaseUrl ? 'postgres' : 'sqlite';

    let dbHealthy = true;
    let dbMessage = 'Operational';

    try {
      if (hasDatabaseUrl) {
        const { PostgresNodeAdapter, getPostgresAdapter } = await import('./server/postgresAdapter.js');
        const usesProcessEnv = liveEnv === process.env || liveEnv.DATABASE_URL === process.env.DATABASE_URL;
        const pgAdapter = usesProcessEnv
          ? getPostgresAdapter()
          : new PostgresNodeAdapter({ connectionString: liveEnv.DATABASE_URL, env: liveEnv });
        try {
          const healthy = await pgAdapter.healthCheck();
          if (!healthy) {
            dbHealthy = false;
            dbMessage = 'PostgreSQL health check query failed';
          }
        } finally {
          if (!usesProcessEnv) {
            await pgAdapter.close();
          }
        }
      } else {
        const healthy = store.healthCheck();
        if (!healthy) {
          dbHealthy = false;
          dbMessage = 'SQLite health check query failed';
        }
      }
    } catch {
      dbHealthy = false;
      dbMessage = 'Database connection error';
    }

    const searchConfigured =
      liveEnv === process.env
        ? isGeminiConfigured()
        : Boolean(
            liveEnv.GEMINI_API_KEY &&
              liveEnv.GEMINI_API_KEY.trim().length > 0 &&
              liveEnv.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY'
          );

    res.status(dbHealthy ? 200 : 503).json({
      ok: dbHealthy,
      status: dbHealthy ? 'ok' : 'degraded',
      backend: dbType,
      message: dbMessage,
      timestamp: new Date().toISOString(),
      searchConfigured,
      adminAuthConfigured: liveStatus.adminAuthConfigured,
      crawlerWorkerRemoteConfigured: liveStatus.workerRemoteConfigured,
      provider:
        'OpenAlex, CrossRef, World Bank, PubMed, DOAJ, Gov/Institutional RSS, Google News & Wikipedia + Gemini Analysis',
      model: GEMINI_INVESTIGATION_MODEL,
      searchModel: GEMINI_SEARCH_MODEL,
      geminiGroundingEnabled: liveEnv.ENABLE_GEMINI_GROUNDING === 'true',
    });
  });

  // Phase 2: Admin authentication (login, logout, session info) + RBAC crawler job endpoints
  app.use(
    '/api/admin/auth',
    createAdminAuthRouter(store, {
      getEnv,
      loginRateLimitMax: options?.loginRateLimitMax,
      lockoutMaxAttempts: options?.lockoutMaxAttempts,
    })
  );
  app.use(
    '/api/admin',
    createCrawlerAdminRouter(store, {
      getEnv,
      ...options?.adminRouteOptions,
    })
  );

  // Intelligent Web Search mode (uses lighter search model + smart cache)
  app.post('/api/search', (req, res, next) => heavyEndpointLimiter.middleware(req, res, next), async (req, res) => {
    const uiLanguage = parseLanguage(req.body?.uiLanguage) ?? 'bn';
    try {
      const query = typeof req.body?.query === 'string' ? req.body.query.trim() : '';
      const language = parseLanguage(req.body?.language);
      if (!query || query.length > 1000) {
        res.status(400).json({
          code: 'INVALID_QUERY',
          message:
            uiLanguage === 'bn'
              ? 'অনুগ্রহ করে ১ থেকে ১০০০ অক্ষরের মধ্যে একটি প্রশ্ন বা সার্চ শব্দ লিখুন।'
              : 'Please provide a search query between 1 and 1000 characters.',
        });
        return;
      }
      const forceRefresh = req.body?.forceRefresh === true;
      const result = await runIntelligentWebSearchWithMeta(query, language, { forceRefresh });
      res.setHeader('X-VERIQ-Cache', result.cacheHit ? 'HIT' : 'MISS');
      res.setHeader('X-VERIQ-Cache-Age-Sec', String(result.ageSeconds));
      res.setHeader('X-VERIQ-Cache-TTL-Sec', String(result.ttlRemainingSeconds));
      res.setHeader('X-VERIQ-Model-Used', result.modelUsed);
      res.setHeader('X-VERIQ-Fallback-Used', String(result.usedFallback));
      res.json(result.data);
    } catch (err) {
      const formatted = classifyGeminiError(err, uiLanguage);
      res.status(formatted.status).json({ code: formatted.code, message: formatted.message });
    }
  });

  // 8-Step Evidence Investigation & Fact Verification Engine
  app.post('/api/investigate', (req, res, next) => heavyEndpointLimiter.middleware(req, res, next), async (req, res) => {
    const uiLanguage = parseLanguage(req.body?.uiLanguage) ?? 'bn';
    try {
      const query = typeof req.body?.query === 'string' ? req.body.query.trim() : '';
      const language = parseLanguage(req.body?.language);
      if (!query || query.length > 1000) {
        res.status(400).json({
          code: 'INVALID_QUERY',
          message:
            uiLanguage === 'bn'
              ? 'অনুগ্রহ করে ১ থেকে ১০০০ অক্ষরের মধ্যে একটি প্রশ্ন বা দাবি লিখুন।'
              : 'Please provide a question or claim between 1 and 1000 characters.',
        });
        return;
      }
      const forceRefresh = req.body?.forceRefresh === true;
      const report = await runEvidenceInvestigationWithMeta(query, language, { forceRefresh });
      res.setHeader('X-VERIQ-Cache', report.cacheHit ? 'HIT' : 'MISS');
      res.setHeader('X-VERIQ-Cache-Age-Sec', String(report.ageSeconds));
      res.setHeader('X-VERIQ-Cache-TTL-Sec', String(report.ttlRemainingSeconds));
      res.setHeader('X-VERIQ-Model-Used', report.modelUsed);
      res.setHeader('X-VERIQ-Fallback-Used', String(report.usedFallback));
      res.json(report.data);
    } catch (err) {
      const formatted = classifyGeminiError(err, uiLanguage);
      res.status(formatted.status).json({ code: formatted.code, message: formatted.message });
    }
  });

  // Translate existing report while preserving original source titles & URLs
  app.post('/api/investigate/translate', (req, res, next) => heavyEndpointLimiter.middleware(req, res, next), async (req, res) => {
    const uiLanguage = parseLanguage(req.body?.uiLanguage) ?? 'bn';
    try {
      const report = req.body?.report;
      const targetLanguage = parseLanguage(req.body?.targetLanguage);
      if (!isValidReportPayload(report) || !targetLanguage) {
        res.status(400).json({
          code: 'INVALID_REQUEST',
          message:
            uiLanguage === 'bn'
              ? 'অনুবাদের জন্য সঠিক প্রতিবেদন এবং লক্ষ্য ভাষা ("bn" বা "en") প্রয়োজন।'
              : 'Valid report object and targetLanguage ("bn" or "en") are required.',
        });
        return;
      }
      const translated = await translateInvestigationReport(report, targetLanguage);
      res.json(translated);
    } catch (err) {
      const formatted = classifyGeminiError(err, uiLanguage);
      res.status(formatted.status).json({ code: formatted.code, message: formatted.message });
    }
  });

  // Context-grounded AI Investigation Assistant
  app.post('/api/assistant', (req, res, next) => heavyEndpointLimiter.middleware(req, res, next), async (req, res) => {
    const uiLanguage = parseLanguage(req.body?.language) ?? 'bn';
    try {
      const report = req.body?.report;
      const question = typeof req.body?.question === 'string' ? req.body.question.trim() : '';
      const history = Array.isArray(req.body?.history)
        ? (req.body.history as Array<{ role: 'user' | 'assistant'; content: string }>)
            .filter(
              (m) =>
                (m.role === 'user' || m.role === 'assistant') &&
                typeof m.content === 'string' &&
                m.content.length <= 4000
            )
            .slice(-12)
        : [];
      const language = parseLanguage(req.body?.language);

      if (!isValidReportPayload(report) || !question || question.length > 1000) {
        res.status(400).json({
          code: 'INVALID_REQUEST',
          message:
            uiLanguage === 'bn'
              ? 'সক্রিয় প্রতিবেদন এবং ফলো-আপ প্রশ্ন (১-১০০০ অক্ষর) প্রয়োজন।'
              : 'Active report and follow-up question (1-1000 chars) are required.',
        });
        return;
      }

      const reply = await answerAssistantFollowUp(report, question, history, language);
      res.json(reply);
    } catch (err) {
      const formatted = classifyGeminiError(err, uiLanguage);
      res.status(formatted.status).json({ code: formatted.code, message: formatted.message });
    }
  });

  // Guarantee unknown /api/* routes always return JSON instead of falling through to SPA HTML
  app.use('/api', (_req, res) => {
    res.status(404).json({
      code: 'API_NOT_FOUND',
      message: 'The requested API endpoint does not exist.',
    });
  });

  // Guarantee body-parser or unexpected /api middleware errors always emit JSON (never secret leaks)
  app.use('/api', (err: unknown, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    const rawStatus = (err as { status?: unknown })?.status;
    const status = typeof rawStatus === 'number' && rawStatus >= 400 && rawStatus < 600 ? rawStatus : 400;
    const formatted = classifyGeminiError(err, 'en');
    res.status(status).json({
      code:
        status === 413
          ? 'PAYLOAD_TOO_LARGE'
          : status === 400
            ? 'INVALID_JSON_BODY'
            : formatted.code,
      message:
        status === 413
          ? 'Request payload exceeds allowed size limit.'
          : status === 400
            ? 'Invalid JSON request payload.'
            : formatted.message,
    });
  });

  if (!options?.skipFrontendMiddleware) {
    const isProd = env.NODE_ENV === 'production';
    if (!isProd) {
      const vite = await createViteServer({
        server: {
          middlewareMode: true,
          hmr: env.DISABLE_HMR !== 'true',
        },
        appType: 'spa',
      });
      app.use(vite.middlewares);
    } else {
      const distDir = path.resolve(process.cwd(), 'dist');
      app.use(express.static(distDir));
      app.get('*', (_req, res) => {
        const indexFile = path.join(distDir, 'index.html');
        if (fs.existsSync(indexFile)) {
          res.sendFile(indexFile);
        } else {
          res.status(404).send('Build output not found. Run npm run build first.');
        }
      });
    }
  }

  void secStatus;
  return { app, store };
}

async function startServer() {
  const { app } = await createVeriqApp();
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`VERIQ server running on http://0.0.0.0:${PORT}`);
  });
}

const isEntryPoint =
  typeof process.argv[1] === 'string' &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isEntryPoint) {
  startServer();
}
