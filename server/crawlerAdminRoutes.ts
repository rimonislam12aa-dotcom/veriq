import express from 'express';
import { z } from 'zod';
import { createAuthMiddleware, getClientIp } from './adminAuth.js';
import {
  dispatchCrawlJob,
  validatePublicTargetUrlWithDns,
  type DnsLookupFn,
  type WorkerDispatchOptions,
} from './crawlerWorkerClient.js';
import { JobConflictError, type Phase2SqliteStore } from './phase2Db.js';
import { createRateLimiter } from './security.js';

const CreateJobSchema = z
  .object({
    runLabel: z
      .string()
      .trim()
      .min(1)
      .max(80)
      .regex(/^[a-zA-Z0-9._ -]+$/, 'runLabel contains unsupported characters')
      .optional()
      .default('admin-crawl'),
    seedUrls: z.array(z.string().trim().min(8).max(500)).min(1).max(20),
    maxDocuments: z.number().int().min(1).max(1000).optional().default(25),
    maxDepth: z.number().int().min(0).max(2).optional().default(0),
    followLinks: z.boolean().optional().default(false),
    timeoutSec: z.number().int().min(10).max(600).optional().default(120),
  })
  .strict();

const UuidParamSchema = z.string().uuid();

const PaginationQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(100).optional().default(20),
  offset: z.coerce.number().int().min(0).max(10000).optional().default(0),
});

export interface CrawlerAdminRoutesOptions {
  getEnv?: () => NodeJS.ProcessEnv;
  dnsLookupFn?: DnsLookupFn;
  workerOptions?: WorkerDispatchOptions;
  maxPendingJobs?: number;
  adminRateLimitMax?: number;
}

export function createCrawlerAdminRouter(
  store: Phase2SqliteStore,
  options?: CrawlerAdminRoutesOptions
) {
  const router = express.Router();
  const getEnv = options?.getEnv ?? (() => process.env);
  const { authenticateAdmin, requireRole } = createAuthMiddleware(store, getEnv);
  const adminLimiter = createRateLimiter({
    windowMs: 60_000,
    maxRequests: options?.adminRateLimitMax ?? 40,
  });

  router.use(
    (req, res, next) => adminLimiter.middleware(req, res, next),
    authenticateAdmin,
    requireRole('crawler_admin')
  );

  router.post('/jobs', async (req, res) => {
    const parsed = CreateJobSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        code: 'INVALID_JOB_PAYLOAD',
        message: 'Invalid crawl job request parameters.',
        issues: parsed.error.issues.map((i) => i.message),
      });
      return;
    }

    const admin = req.admin!;
    const ip = getClientIp(req);
    const validatedUrls: string[] = [];

    for (const rawUrl of parsed.data.seedUrls) {
      const check = await validatePublicTargetUrlWithDns(rawUrl, options?.dnsLookupFn);
      if (!check.valid || !check.hostname || !check.normalizedUrl) {
        store.appendAuditLog({
          eventType: 'job_create_blocked',
          actor: admin.username,
          role: admin.role,
          ipAddress: ip,
          status: 'blocked',
          detail: `SSRF/URL check failed: ${check.reason ?? 'invalid_url'}`,
        });
        res.status(400).json({
          code: 'SSRF_OR_INVALID_URL',
          message: check.reason ?? 'Target URL failed SSRF safety validation.',
        });
        return;
      }

      if (!store.isDomainAllowed(check.hostname)) {
        store.appendAuditLog({
          eventType: 'job_create_blocked',
          actor: admin.username,
          role: admin.role,
          ipAddress: ip,
          status: 'blocked',
          detail: `Domain not allowlisted or disabled: ${check.hostname}`,
        });
        res.status(400).json({
          code: 'DISALLOWED_CRAWL_DOMAIN',
          message: `Domain "${check.hostname}" is not enabled in the approved crawl allowlist.`,
        });
        return;
      }

      validatedUrls.push(check.normalizedUrl);
    }

    try {
      const job = store.createJob({
        runLabel: parsed.data.runLabel,
        seedUrls: validatedUrls,
        maxDocuments: parsed.data.maxDocuments,
        maxDepth: parsed.data.maxDepth,
        followLinks: parsed.data.followLinks,
        timeoutSec: parsed.data.timeoutSec,
        requestedBy: admin.username,
        maxPendingJobs: options?.maxPendingJobs ?? 5,
      });

      store.appendAuditLog({
        eventType: 'job_created',
        actor: admin.username,
        role: admin.role,
        ipAddress: ip,
        targetType: 'crawl_job',
        targetId: job.id,
        status: 'success',
        detail: `urls=${validatedUrls.length},maxDocs=${job.maxDocuments}`,
      });

      res.status(201).json({ job });
    } catch (err) {
      if (err instanceof JobConflictError) {
        res.status(409).json({
          code: err.code,
          message: err.message,
        });
        return;
      }
      res.status(500).json({
        code: 'JOB_CREATION_FAILED',
        message: 'Failed to create crawl job safely.',
      });
    }
  });

  router.get('/jobs', (req, res) => {
    const parsedQuery = PaginationQuerySchema.safeParse(req.query);
    if (!parsedQuery.success) {
      res.status(400).json({
        code: 'INVALID_PAGINATION',
        message: 'Pagination query parameters limit/offset are invalid.',
      });
      return;
    }

    const jobs = store.listJobs(
      Math.min(parsedQuery.data.limit, 50),
      parsedQuery.data.offset
    );
    res.json({
      jobs,
      activeRunningCount: store.countRunningJobs(),
      frontier: store.getFrontierObservability(),
    });
  });

  router.get('/frontier/status', (_req, res) => {
    res.json({
      frontier: store.getFrontierObservability(),
    });
  });

  router.get('/jobs/:id', (req, res) => {
    const idCheck = UuidParamSchema.safeParse(req.params.id);
    if (!idCheck.success) {
      res.status(400).json({
        code: 'INVALID_JOB_ID',
        message: 'Job ID must be a valid UUID.',
      });
      return;
    }

    const job = store.getJobById(idCheck.data);
    if (!job) {
      res.status(404).json({
        code: 'JOB_NOT_FOUND',
        message: 'Crawl job not found.',
      });
      return;
    }
    res.json({ job });
  });

  router.post('/jobs/:id/start', async (req, res) => {
    const idCheck = UuidParamSchema.safeParse(req.params.id);
    if (!idCheck.success) {
      res.status(400).json({
        code: 'INVALID_JOB_ID',
        message: 'Job ID must be a valid UUID.',
      });
      return;
    }

    const admin = req.admin!;
    const ip = getClientIp(req);
    const result = await dispatchCrawlJob(idCheck.data, store, {
      getEnv,
      ...options?.workerOptions,
    });

    store.appendAuditLog({
      eventType: result.ok ? 'job_start_dispatched' : 'job_start_failed',
      actor: admin.username,
      role: admin.role,
      ipAddress: ip,
      targetType: 'crawl_job',
      targetId: idCheck.data,
      status: result.ok ? 'success' : result.statusCode === 409 ? 'blocked' : 'failure',
      detail: `${result.code}: ${result.message}`,
    });

    res.status(result.statusCode).json({
      ok: result.ok,
      code: result.code,
      message: result.message,
      job: result.job ?? null,
    });
  });

  router.post('/jobs/:id/stop', (req, res) => {
    const idCheck = UuidParamSchema.safeParse(req.params.id);
    if (!idCheck.success) {
      res.status(400).json({
        code: 'INVALID_JOB_ID',
        message: 'Job ID must be a valid UUID.',
      });
      return;
    }

    const admin = req.admin!;
    const ip = getClientIp(req);
    try {
      const result = store.requestStopJob(idCheck.data, admin.username, ip);
      res.json({
        ok: true,
        outcome: result.outcome,
        job: result.job,
      });
    } catch (err) {
      if (err instanceof JobConflictError) {
        const status = err.code === 'JOB_NOT_FOUND' ? 404 : 409;
        res.status(status).json({
          code: err.code,
          message: err.message,
        });
        return;
      }
      res.status(500).json({
        code: 'JOB_STOP_FAILED',
        message: 'Failed to update job stop state.',
      });
    }
  });

  router.get('/jobs/:id/status', (req, res) => {
    const idCheck = UuidParamSchema.safeParse(req.params.id);
    if (!idCheck.success) {
      res.status(400).json({
        code: 'INVALID_JOB_ID',
        message: 'Job ID must be a valid UUID.',
      });
      return;
    }

    const job = store.getJobById(idCheck.data);
    if (!job) {
      res.status(404).json({
        code: 'JOB_NOT_FOUND',
        message: 'Crawl job not found.',
      });
      return;
    }

    res.json({
      id: job.id,
      status: job.status,
      crawlRunId: job.crawlRunId,
      workerPid: job.workerPid,
      errorCode: job.errorCode,
      stats: job.stats,
      startedAt: job.startedAt,
      finishedAt: job.finishedAt,
      updatedAt: job.updatedAt,
    });
  });

  router.get('/audit-logs', (req, res) => {
    const parsedQuery = PaginationQuerySchema.safeParse(req.query);
    if (!parsedQuery.success) {
      res.status(400).json({
        code: 'INVALID_PAGINATION',
        message: 'Pagination query parameters limit/offset are invalid.',
      });
      return;
    }

    const logs = store.listAuditLogs(
      parsedQuery.data.limit,
      parsedQuery.data.offset
    );
    res.json({ logs });
  });

  return router;
}
