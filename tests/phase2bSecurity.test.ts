import test from 'node:test';
import assert from 'node:assert/strict';
import { RequestThrottleQueue, SmartTtlCache } from '../server/cache.js';
import {
  classifyGeminiError,
  isGeminiConfigured,
  isNonRetryableQuotaError,
  isTimeoutError,
} from '../server/gemini.js';
import { planInstitutionalRouting } from '../server/institutionalSources.js';
import {
  buildEvidenceIntegrityBrief,
  calibrateAssessmentLabel,
} from '../server/investigator.js';
import {
  buildQueryProfile,
  detectLikelySyndicationClusters,
  inferSourceCategoryHint,
  verifyPublicationDateAgainstSource,
} from '../server/searchQuality.js';
import {
  createCorsAndSecurityMiddleware,
  createRateLimiter,
  isOriginAllowed,
  resolveAllowedOrigins,
} from '../server/security.js';
import type { GroundedSearchBundle } from '../server/search.js';
import type { VerifiedSource } from '../src/types/veriq.js';
import { ApiClientError, parseJsonResponse, resolveApiBase, sanitizeApiBase } from '../src/utils/api.js';

test('Intelligent institutional routing selects PubMed for health, World Bank for economy, and BD Gov for SREDA/BD', () => {
  const healthProfile = buildQueryProfile(
    'Do microplastics cause cardiovascular inflammation in humans?',
    'en'
  );
  const healthPlan = planInstitutionalRouting(
    healthProfile,
    'microplastics cardiovascular inflammation humans'
  );
  assert.equal(healthPlan.usePubMed, true);
  assert.equal(healthPlan.useDoaj, true);
  assert.equal(healthPlan.useWorldBankWds, false);
  assert.equal(healthPlan.useBdGovRss, false);

  const econProfile = buildQueryProfile(
    'Bangladesh inflation and GDP growth trends 2024 2025',
    'en'
  );
  const econPlan = planInstitutionalRouting(
    econProfile,
    'Bangladesh inflation GDP growth trends 2024 2025'
  );
  assert.equal(econPlan.useWorldBankWds, true);
  assert.equal(econPlan.useWorldBankIndicators, true);
  assert.equal(econPlan.targetCountryIso3, 'BGD');
  assert.equal(econPlan.matchedIndicatorCode, 'FP.CPI.TOTL.ZG');
  assert.equal(econPlan.usePubMed, false);
  assert.equal(econPlan.useBdGovRss, true);

  const sreProfile = buildQueryProfile(
    'Bangladesh government solar energy target 2030 SREDA',
    'en'
  );
  const srePlan = planInstitutionalRouting(
    sreProfile,
    'Bangladesh government solar energy target 2030 SREDA'
  );
  assert.equal(srePlan.useWorldBankWds, true);
  assert.equal(srePlan.useWorldBankIndicators, true);
  assert.equal(srePlan.matchedIndicatorCode, 'EG.FEC.RNEW.ZS');
  assert.equal(srePlan.useBdGovRss, true);
  assert.match(srePlan.bdGovQuery, /sreda\.gov\.bd/i);
  assert.equal(srePlan.usePubMed, false);
});

test('Category inference maps .gov.bd, international agencies, PubMed, and DOAJ accurately', () => {
  assert.equal(
    inferSourceCategoryHint('ndre.sreda.gov.bd', 'BD Government RSS'),
    'Government & Official'
  );
  assert.equal(
    inferSourceCategoryHint('data.worldbank.org', 'World Bank'),
    'International Organization'
  );
  assert.equal(
    inferSourceCategoryHint('pubmed.ncbi.nlm.nih.gov', 'PubMed'),
    'Academic & Scientific'
  );
});

test('Evidence integrity brief detects syndication clusters and prevents fabricated dates or single-source overclaims', () => {
  const bundle: GroundedSearchBundle = {
    searchQueriesExecuted: ['Bangladesh rooftop solar 2030'],
    retrievalChannelsUsed: ['Google News RSS'],
    sources: [
      {
        id: 'S1',
        originalTitle: 'Bangladesh banks on rooftop solar to meet 20% renewable electricity target by 2030 - bdnews24',
        url: 'https://news.google.com/rss/articles/A1',
        domain: 'bdnews24.com',
        categoryHint: 'Reputable Journalism',
        publicationDate: null,
        extractedText: 'Reported by bdnews24. Short summary without year.',
      },
      {
        id: 'S2',
        originalTitle: 'Bangladesh bets on rooftop solar to reach 20pc renewable power by 2030 - The Climate Watch',
        url: 'https://news.google.com/rss/articles/B2',
        domain: 'theclimatewatch.com',
        categoryHint: 'Reputable Journalism',
        publicationDate: '2026-07-08',
        extractedText: 'Reported on 2026-07-08.',
      },
    ],
    institutionalStatus: [
      { channel: 'World Bank', status: 'unavailable', retrievedCount: 0 },
    ],
  };

  const clusters = detectLikelySyndicationClusters(bundle.sources);
  assert.equal(clusters.length, 1);
  assert.deepEqual(clusters[0].sourceIds, ['S1', 'S2']);

  const brief = buildEvidenceIntegrityBrief(bundle);
  assert.match(brief, /Shared-Story Clusters/i);
  assert.match(brief, /Missing Publication Dates.*S1/i);
  assert.match(brief, /World Bank \(unavailable\)/i);

  // Date anti-fabrication: S1 text does NOT contain "2024", so LLM hallucinated "2024-05-01" is rejected
  assert.equal(verifyPublicationDateAgainstSource('2024-05-01', bundle.sources[0]), null);
  // S1 text contains "2030" in title/body only as target, wait — only accept if year literally appears
  assert.equal(verifyPublicationDateAgainstSource('2026-07-08', bundle.sources[1]), '2026-07-08');

  // Calibrate assessment: 2 syndicated news snippets with 0 primary sources must NOT stay Strongly Supported
  const verifiedStubs: VerifiedSource[] = bundle.sources.map((s) => ({
    ...s,
    category: s.categoryHint,
    relevantFinding: s.extractedText,
    authorityAssessment: 'News outlet',
    methodologyNote: 'Snippet only',
    evidenceRole: 'supporting',
  }));

  assert.equal(
    calibrateAssessmentLabel('Strongly Supported', verifiedStubs, bundle),
    'Partially Supported'
  );
  assert.equal(
    calibrateAssessmentLabel('Strongly Supported', [], { ...bundle, sources: [] }),
    'Not Sufficiently Supported'
  );
});

test('Security: CORS policy blocks wildcard and unauthorized origins, allows AI Studio dev/pre siblings & forwarded hosts, and rate limiter enforces 429', () => {
  const allowed = resolveAllowedOrigins({
    ALLOWED_ORIGIN: 'https://veriq-app.github.io, *',
    APP_URL: 'https://ais-dev-example.run.app',
  });
  assert.equal(allowed.has('*'), false);
  assert.equal(allowed.has('https://veriq-app.github.io'), true);
  assert.equal(allowed.has('https://ais-dev-example.run.app'), true);
  assert.equal(allowed.has('https://ais-pre-example.run.app'), true);

  assert.equal(isOriginAllowed('https://veriq-app.github.io', 'api.example.com', allowed), true);
  assert.equal(isOriginAllowed('https://ais-pre-example.run.app', '127.0.0.1:3000', allowed), true);
  assert.equal(
    isOriginAllowed('https://ais-pre-other.run.app', 'ais-pre-other.run.app, proxy.internal', allowed),
    true
  );
  assert.equal(
    isOriginAllowed('http://localhost:3000', '127.0.0.1:3000', allowed, { allowLoopback: true }),
    true
  );
  assert.equal(isOriginAllowed('https://evil-attacker.example', 'api.example.com', allowed), false);
  assert.equal(
    isOriginAllowed('https://evil-attacker.example', '127.0.0.1:3000', allowed, { allowLoopback: true }),
    false
  );
  assert.equal(isOriginAllowed('https://api.example.com', 'api.example.com', allowed), true);

  const limiter = createRateLimiter({ windowMs: 60_000, maxRequests: 2 });
  assert.equal(limiter.check('1.2.3.4', 1000).allowed, true);
  assert.equal(limiter.check('1.2.3.4', 2000).allowed, true);
  const blocked = limiter.check('1.2.3.4', 3000);
  assert.equal(blocked.allowed, false);
  assert.ok(blocked.retryAfterSec >= 1);
});

test('Security & Railway Deployment: CORS middleware supports cors package, Railway environment variables, wildcard domains, and preflight headers', async () => {
  // 1. Verify Railway env var resolution & normalization
  const railwayOrigins = resolveAllowedOrigins({
    CORS_ORIGIN: 'https://veriq-web.up.railway.app',
    FRONTEND_URL: 'https://veriq.vercel.app/',
    CLIENT_URL: 'http://localhost:5173',
    RAILWAY_PUBLIC_DOMAIN: 'veriq-api-production.up.railway.app',
    RAILWAY_STATIC_URL: 'veriq-static.up.railway.app',
  });
  assert.equal(railwayOrigins.has('https://veriq-web.up.railway.app'), true);
  assert.equal(railwayOrigins.has('https://veriq.vercel.app'), true);
  assert.equal(railwayOrigins.has('http://localhost:5173'), true);
  assert.equal(railwayOrigins.has('https://veriq-api-production.up.railway.app'), true);
  assert.equal(railwayOrigins.has('https://veriq-static.up.railway.app'), true);

  // 2. Wildcard domain pattern matching
  const wildcardOrigins = new Set(['https://*.vercel.app', 'https://*.up.railway.app']);
  assert.equal(isOriginAllowed('https://veriq-frontend.vercel.app', 'api.railway.app', wildcardOrigins), true);
  assert.equal(isOriginAllowed('https://veriq-demo.up.railway.app', 'api.railway.app', wildcardOrigins), true);
  assert.equal(isOriginAllowed('https://evil.attacker.org', 'api.railway.app', wildcardOrigins), false);

  // 3. Full wildcard mode (when ALLOWED_ORIGIN="*" or CORS_ALLOW_ALL="true")
  assert.equal(
    isOriginAllowed('https://any-external-domain.example.com', 'api.railway.app', railwayOrigins, {
      allowAnyOrigin: true,
    }),
    true
  );

  // 4. Live Express middleware preflight and header exposure check
  const express = (await import('express')).default;
  const http = await import('node:http');

  const app = express();
  app.use(
    '/api',
    createCorsAndSecurityMiddleware(() => ({
      CORS_ORIGIN: 'https://veriq.vercel.app, https://*.up.railway.app',
    }))
  );
  app.get('/api/test', (_req, res) => {
    res.setHeader('X-VERIQ-Cache', 'HIT');
    res.json({ ok: true });
  });

  const server = http.createServer({allowloopback:true},(app);
  await new Promise<void>((resolve) => server.listen(0, resolve));
  const addr = server.address() as import('net').AddressInfo;
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    // OPTIONS preflight with allowed origin
    const preflight = await fetch(`${baseUrl}/api/test`, {
      method: 'OPTIONS',
      headers: {
        Origin: 'https://veriq.vercel.app',
        'Access-Control-Request-Method': 'GET',
        'Access-Control-Request-Headers': 'Content-Type, Authorization, X-VERIQ-Client',
      },
    });
    assert.equal(preflight.status, 204);
    assert.equal(preflight.headers.get('access-control-allow-origin'), 'https://veriq.vercel.app');
    assert.match(preflight.headers.get('access-control-allow-methods') ?? '', /GET/);
    assert.match(preflight.headers.get('access-control-allow-methods') ?? '', /POST/);
    assert.match(preflight.headers.get('access-control-allow-headers') ?? '', /Authorization/i);
    assert.equal(preflight.headers.get('access-control-allow-credentials'), 'true');
    assert.equal(preflight.headers.get('access-control-max-age'), '86400');

    // OPTIONS preflight with wildcard subdomain matching
    const preflightWildcard = await fetch(`${baseUrl}/api/test`, {
      method: 'OPTIONS',
      headers: {
        Origin: 'https://frontend-preview.up.railway.app',
      },
    });
    assert.equal(preflightWildcard.status, 204);
    assert.equal(
      preflightWildcard.headers.get('access-control-allow-origin'),
      'https://frontend-preview.up.railway.app'
    );

    // Actual GET request exposes custom VERIQ headers
    const getRes = await fetch(`${baseUrl}/api/test`, {
      headers: { Origin: 'https://veriq.vercel.app' },
    });
    assert.equal(getRes.status, 200);
    assert.equal(getRes.headers.get('access-control-allow-origin'), 'https://veriq.vercel.app');
    assert.match(getRes.headers.get('access-control-expose-headers') ?? '', /X-VERIQ-Cache/i);

    // Forbidden origin is blocked with 403
    const blockedRes = await fetch(`${baseUrl}/api/test`, {
      headers: { Origin: 'https://malicious-site.example' },
    });
    assert.equal(blockedRes.status, 403);
    const blockedJson = (await blockedRes.json()) as { code: string };
    assert.equal(blockedJson.code, 'CORS_FORBIDDEN');
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('Security & Error Handling: missing env vars, auth failures, quota flags, secret redaction, and TTL cache expiry', () => {
  const originalKey = process.env.GEMINI_API_KEY;
  try {
    process.env.GEMINI_API_KEY = '';
    assert.equal(isGeminiConfigured(), false);
    process.env.GEMINI_API_KEY = 'MY_GEMINI_API_KEY';
    assert.equal(isGeminiConfigured(), false);
  } finally {
    process.env.GEMINI_API_KEY = originalKey;
  }

  const missingKeyErr = classifyGeminiError(new Error('MISSING_GEMINI_API_KEY'), 'en');
  assert.equal(missingKeyErr.status, 503);
  assert.equal(missingKeyErr.code, 'SEARCH_NOT_CONFIGURED');

  const authErr = classifyGeminiError(new Error('403 PERMISSION_DENIED: API_KEY_INVALID'), 'en');
  assert.equal(authErr.status, 403);
  assert.equal(authErr.code, 'API_KEY_INVALID');

  const syntheticKeyPrefix = ['AIza', 'Sy'].join('');
  const syntheticDummyKey = `${syntheticKeyPrefix}DummySecretValue1234567890abcd`;
  const leakedErr = classifyGeminiError(
    new Error(`Fetch failed at /app/applet/server/gemini.ts with key=${syntheticDummyKey}`),
    'en'
  );
  assert.equal(leakedErr.status, 500);
  assert.doesNotMatch(leakedErr.message, new RegExp(syntheticKeyPrefix));
  assert.doesNotMatch(leakedErr.message, /\/app\/applet\//);

  assert.equal(isNonRetryableQuotaError(new Error('429 RESOURCE_EXHAUSTED limit: 0')), true);
  assert.equal(isNonRetryableQuotaError(new Error('429 GenerateRequestsPerDayPerProjectPerModel-FreeTier')), true);
  assert.equal(isNonRetryableQuotaError(new Error('429 RPM retry in 4s')), false);

  const cache = new SmartTtlCache<string>(2, 20);
  cache.set('k1', 'v1');
  cache.set('k2', 'v2');
  cache.set('k3', 'v3'); // Evicts k1 via LRU
  assert.equal(cache.get('k1'), null);
  assert.equal(cache.get('k3'), 'v3');

  // Redacts NCBI query parameters if ever present in an unexpected exception message
  const ncbiErr = classifyGeminiError(
    new Error('Request failed: https://eutils.ncbi.nlm.nih.gov/esearch.fcgi?api_key=dummy_ncbi_123&email=maintainer@example.org'),
    'en'
  );
  assert.doesNotMatch(ncbiErr.message, /dummy_ncbi_123/);
  assert.doesNotMatch(ncbiErr.message, /maintainer@example\.org/);
});

test('Frontend API parser handles Vercel 404 text and HTML 502 responses cleanly without JSON SyntaxError', async () => {
  const vercelNotFoundRes = new Response('The page could not be found\n\nNOT_FOUND', {
    status: 404,
    headers: { 'content-type': 'text/plain; charset=utf-8' },
  });
  await assert.rejects(
    () => parseJsonResponse(vercelNotFoundRes, 'en'),
    (err: unknown) =>
      err instanceof ApiClientError &&
      err.code === 'BACKEND_UNREACHABLE' &&
      /VITE_API_BASE_URL/i.test(err.message)
  );

  const htmlGatewayRes = new Response('<!doctype html><html><body>502 Bad Gateway</body></html>', {
    status: 502,
    headers: { 'content-type': 'text/html' },
  });
  await assert.rejects(
    () => parseJsonResponse(htmlGatewayRes, 'bn'),
    (err: unknown) =>
      err instanceof ApiClientError &&
      err.code === 'INVALID_API_RESPONSE' &&
      /JSON-এর বদলে/.test(err.message)
  );

  const validJsonRes = new Response(JSON.stringify({ ok: true }), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  });
  const parsed = await parseJsonResponse<{ ok: boolean }>(validJsonRes, 'en');
  assert.equal(parsed.ok, true);
});

test('Frontend API base resolution ignores placeholder/malformed VITE_API_BASE_URL and forces same-origin in AI Studio Preview', () => {
  assert.equal(sanitizeApiBase('https://your-backend.onrender.com।'), '');
  assert.equal(sanitizeApiBase('https://your-backend.onrender.com/'), '');
  assert.equal(sanitizeApiBase('MY_API_BASE_URL'), '');
  assert.equal(sanitizeApiBase('https://example.com'), '');
  assert.equal(sanitizeApiBase('https://veriq-api.example-host.io/'), 'https://veriq-api.example-host.io');

  assert.equal(
    resolveApiBase('https://veriq-api.onrender.com', 'ais-dev-2lxnx7bq65r6cwcopkalv3-1246975096.asia-northeast1.run.app'),
    ''
  );
  assert.equal(
    resolveApiBase('https://veriq-api.onrender.com', 'ais-pre-2lxnx7bq65r6cwcopkalv3-1246975096.asia-northeast1.run.app'),
    ''
  );
  assert.equal(
    resolveApiBase('https://veriq-api.onrender.com/', 'veriq-demo.github.io'),
    'https://veriq-api.onrender.com'
  );
});

test('RequestThrottleQueue spaces launches without blocking fast tasks behind slow ones, and timeouts map to 503', async () => {
  const queue = new RequestThrottleQueue(30);
  let resolveSlow!: () => void;
  const slowDone = new Promise<void>((r) => {
    resolveSlow = r;
  });

  const slowPromise = queue.enqueue(async () => {
    await slowDone;
    return 'slow';
  });

  const fastStart = Date.now();
  const fastResult = await queue.enqueue(async () => 'fast');
  const fastElapsed = Date.now() - fastStart;

  assert.equal(fastResult, 'fast');
  assert.ok(fastElapsed < 500, `Expected fast task not to wait for slow task, took ${fastElapsed}ms`);

  resolveSlow();
  assert.equal(await slowPromise, 'slow');

  const timeoutErr = new Error('MODEL_REQUEST_TIMEOUT:gemini-4-hydrogen:18000ms');
  assert.equal(isTimeoutError(timeoutErr), true);
  const classified = classifyGeminiError(timeoutErr, 'en');
  assert.equal(classified.status, 503);
  assert.equal(classified.code, 'MODEL_UNAVAILABLE');
});
