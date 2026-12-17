import type { NextFunction, Request, Response } from 'express';
import cors from 'cors';
import helmet from 'helmet';

const PLACEHOLDER_RE = /^(?:MY_|CHANGE_ME|REPLACE_|EXAMPLE_|dev-secret|secret123|password|admin123)/i;
const SCRYPT_HASH_RE = /^scrypt\$[0-9a-f]{32,64}\$[0-9a-f]{64,128}$/i;

export interface SecurityEnvStatus {
  adminAuthConfigured: boolean;
  jwtExpiresInSec: number;
  workerRemoteConfigured: boolean;
  issues: string[];
}

export function redactSensitiveText(text: string): string {
  return text
    .replace(/AIza[0-9A-Za-z_-]{20,}/g, '[REDACTED_KEY]')
    .replace(/scrypt\$[0-9a-f]+\$[0-9a-f]+/gi, '[REDACTED_HASH]')
    .replace(/(?:postgresql|postgres):\/\/[^\s"']+/gi, '[REDACTED_DSN]')
    .replace(
      /(?:api[_-]?key|key|token|secret|password|jwt[_-]?secret|admin[_-]?password[_-]?hash|email)=[^&\s"']+/gi,
      '[REDACTED_PARAM]'
    )
    .replace(/Bearer\s+[A-Za-z0-9._-]+/gi, 'Bearer [REDACTED]')
    .replace(/(?:\/app\/applet\/|\/Users\/[^\s:]+|C:\\[^\s:]+)/g, '[INTERNAL_PATH]');
}

export function validateSecurityEnvironment(
  env: NodeJS.ProcessEnv = process.env
): SecurityEnvStatus {
  const issues: string[] = [];

  const adminUser = (env.ADMIN_USERNAME ?? '').trim();
  const adminHash = (env.ADMIN_PASSWORD_HASH ?? '').trim();
  const jwtSecret = (env.JWT_SECRET ?? '').trim();
  const rawExpires = (env.JWT_EXPIRES_IN_SEC ?? '900').trim();
  const workerUrl = (env.CRAWLER_WORKER_URL ?? '').trim();
  const workerHmac = (env.CRAWLER_WORKER_HMAC_SECRET ?? '').trim();

  if (!adminUser || adminUser.length < 3 || PLACEHOLDER_RE.test(adminUser)) {
    issues.push('ADMIN_USERNAME is missing or uses a placeholder value');
  }
  if (!adminHash || !SCRYPT_HASH_RE.test(adminHash)) {
    issues.push('ADMIN_PASSWORD_HASH is missing or not in scrypt$<saltHex>$<hashHex> format');
  }
  if (!jwtSecret || jwtSecret.length < 32 || PLACEHOLDER_RE.test(jwtSecret)) {
    issues.push('JWT_SECRET is missing, uses a placeholder, or is shorter than 32 characters');
  }

  const parsedExpires = Number(rawExpires);
  const jwtExpiresInSec =
    Number.isInteger(parsedExpires) && parsedExpires >= 60 && parsedExpires <= 3600
      ? parsedExpires
      : 900;
  if (rawExpires && (!Number.isInteger(parsedExpires) || parsedExpires < 60 || parsedExpires > 3600)) {
    issues.push('JWT_EXPIRES_IN_SEC must be an integer between 60 and 3600');
  }

  let workerRemoteConfigured = false;
  if (workerUrl) {
    try {
      const parsed = new URL(workerUrl);
      const isLoopback =
        parsed.hostname === '127.0.0.1' ||
        parsed.hostname === 'localhost' ||
        parsed.hostname === '::1';
      const isProd = env.NODE_ENV === 'production';
      if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && !isProd && isLoopback)) {
        issues.push('CRAWLER_WORKER_URL must use https:// (or http://localhost in non-production)');
      } else if (!workerHmac || workerHmac.length < 32 || PLACEHOLDER_RE.test(workerHmac)) {
        issues.push('CRAWLER_WORKER_HMAC_SECRET (>= 32 chars) is required when CRAWLER_WORKER_URL is set');
      } else {
        workerRemoteConfigured = true;
      }
    } catch {
      issues.push('CRAWLER_WORKER_URL is not a valid URL');
    }
  }

  const adminAuthConfigured =
    Boolean(adminUser && adminUser.length >= 3 && !PLACEHOLDER_RE.test(adminUser)) &&
    Boolean(adminHash && SCRYPT_HASH_RE.test(adminHash)) &&
    Boolean(jwtSecret && jwtSecret.length >= 32 && !PLACEHOLDER_RE.test(jwtSecret)) &&
    (!workerUrl || workerRemoteConfigured);

  if (env.STRICT_ENV_VALIDATION === 'true' && !adminAuthConfigured) {
    throw new Error(`STRICT_ENV_VALIDATION_FAILED: ${issues.join('; ')}`);
  }

  return {
    adminAuthConfigured,
    jwtExpiresInSec,
    workerRemoteConfigured,
    issues,
  };
}

export function createHelmetMiddleware() {
  // Keep xFrameOptions & CSP disabled so the AI Studio preview iframe is never blocked.
  return helmet({
    xFrameOptions: false,
    contentSecurityPolicy: false,
    crossOriginEmbedderPolicy: false,
    referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
  });
}

function normalizeOrigin(raw: string): string | null {
  try {
    const trimmed = raw.trim();
    if (!trimmed || trimmed === '*') return null;
    const candidate =
      trimmed.startsWith('http://') || trimmed.startsWith('https://')
        ? trimmed
        : `https://${trimmed}`;
    const u = new URL(candidate);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
    return `${u.protocol}//${u.host}`.toLowerCase();
  } catch {
    return null;
  }
}

function matchesOriginPattern(origin: string, pattern: string): boolean {
  if (pattern === '*' || pattern === origin) return true;
  if (!pattern.includes('*')) return false;
  const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[a-z0-9.-]+');
  return new RegExp(`^${escaped}$`, 'i').test(origin);
}

function deriveAiStudioSiblingOrigin(origin: string): string | null {
  try {
    const u = new URL(origin);
    const match = u.hostname.match(/^ais-(dev|pre)-([a-z0-9.-]+)$/i);
    if (!match) return null;
    const siblingPrefix = match[1].toLowerCase() === 'dev' ? 'pre' : 'dev';
    const portSuffix = u.port ? `:${u.port}` : '';
    return `${u.protocol}//ais-${siblingPrefix}-${match[2].toLowerCase()}${portSuffix}`;
  } catch {
    return null;
  }
}

export function resolveAllowedOrigins(env: NodeJS.ProcessEnv = process.env): Set<string> {
  const allowed = new Set<string>();
  const rawList = [
    env.ALLOWED_ORIGIN,
    env.CORS_ORIGIN,
    env.FRONTEND_URL,
    env.CLIENT_URL,
    env.APP_URL,
    env.RAILWAY_PUBLIC_DOMAIN ? `https://${env.RAILWAY_PUBLIC_DOMAIN}` : undefined,
    env.RAILWAY_STATIC_URL ? `https://${env.RAILWAY_STATIC_URL}` : undefined,
  ]
    .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
    .flatMap((v) => v.split(','));

  for (const item of rawList) {
    const trimmed = item.trim();
    if (!trimmed || trimmed === 'MY_APP_URL' || trimmed === '*') continue;
    const normalized = normalizeOrigin(trimmed);
    if (normalized) {
      allowed.add(normalized);
      const sibling = deriveAiStudioSiblingOrigin(normalized);
      if (sibling) {
        allowed.add(sibling);
      }
    }
  }
  return allowed;
}

function isLoopbackHost(hostnameWithOptionalPort: string): { isLoopback: boolean; port: string } {
  const clean = hostnameWithOptionalPort.trim().toLowerCase();
  const ipv6Match = clean.match(/^\[(::1)\](?::(\d+))?$/);
  if (ipv6Match) {
    return { isLoopback: true, port: ipv6Match[2] ?? '' };
  }
  const hostPortMatch = clean.match(/^(localhost|127\.0\.0\.1|0\.0\.0\.0)(?::(\d+))?$/);
  if (hostPortMatch) {
    return { isLoopback: true, port: hostPortMatch[2] ?? '' };
  }
  return { isLoopback: false, port: '' };
}

function parseCandidateHosts(rawHostHeader: string | undefined): string[] {
  if (!rawHostHeader) return [];
  return rawHostHeader
    .split(',')
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
}

export function isOriginAllowed(
  requestOrigin: string | undefined,
  requestHost: string | undefined,
  allowedOrigins: Set<string>,
  options?: { allowLoopback?: boolean; allowAnyOrigin?: boolean }
): boolean {
  if (!requestOrigin) return true; // Same-origin or non-browser client
  if (options?.allowAnyOrigin || allowedOrigins.has('*')) return true;
  const normOrigin = normalizeOrigin(requestOrigin);
  if (!normOrigin) return false;

  if (allowedOrigins.has(normOrigin)) {
    return true;
  }

  // Support wildcard pattern matching if allowedOrigins contains wildcard domains (e.g. https://*.vercel.app)
  for (const allowed of allowedOrigins) {
    if (allowed.includes('*') && matchesOriginPattern(normOrigin, allowed)) {
      return true;
    }
  }

  const candidateHosts = parseCandidateHosts(requestHost);

  // Allow exact same-host origin (Cloud Run / local preview reverse proxy / Railway)
  for (const cleanHost of candidateHosts) {
    if (normOrigin === `https://${cleanHost}` || normOrigin === `http://${cleanHost}`) {
      return true;
    }
  }

  // Allow loopback symmetry (e.g. browser on http://localhost:3000 -> server Host: 127.0.0.1:3000) in non-prod
  if (options?.allowLoopback) {
    try {
      const originUrl = new URL(normOrigin);
      const originLoopback = isLoopbackHost(originUrl.host);
      if (originLoopback.isLoopback) {
        const hasLoopbackRequestHost =
          candidateHosts.length === 0 ||
          candidateHosts.some((h) => {
            const hl = isLoopbackHost(h);
            return hl.isLoopback && (!hl.port || !originLoopback.port || hl.port === originLoopback.port);
          });
        if (hasLoopbackRequestHost) {
          return true;
        }
      }
    } catch {
      return false;
    }
  }

  return false;
}

export function createCorsAndSecurityMiddleware(
  getEnv: () => NodeJS.ProcessEnv = () => process.env
) {
  const corsHandler = cors({
    origin: true,
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD'],
    allowedHeaders: [
      'Content-Type',
      'Authorization',
      'X-Requested-With',
      'Accept',
      'Origin',
      'Cache-Control',
      'X-VERIQ-Client',
    ],
    exposedHeaders: [
      'X-VERIQ-Cache',
      'X-VERIQ-Cache-Age-Sec',
      'X-VERIQ-Cache-TTL-Sec',
      'X-VERIQ-Model-Used',
      'X-VERIQ-Fallback-Used',
      'Retry-After',
    ],
    maxAge: 86400,
    optionsSuccessStatus: 204,
  });

  return (req: Request, res: Response, next: NextFunction): void => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');

    const env = getEnv();
    const origin = typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
    const forwardedHost =
      typeof req.headers['x-forwarded-host'] === 'string'
        ? req.headers['x-forwarded-host']
        : undefined;
    const rawHost = typeof req.headers.host === 'string' ? req.headers.host : undefined;
    const combinedHost = [forwardedHost, rawHost].filter(Boolean).join(',');

    const allowedOrigins = resolveAllowedOrigins(env);
    const allowLoopback = env.NODE_ENV !== 'production';
    const allowAnyOrigin =
      env.ALLOWED_ORIGIN?.trim() === '*' ||
      env.CORS_ORIGIN?.trim() === '*' ||
      env.CORS_ALLOW_ALL === 'true';

    if (origin) {
      const allowed = isOriginAllowed(origin, combinedHost || undefined, allowedOrigins, {
        allowLoopback,
        allowAnyOrigin,
      });

      if (!allowed) {
        res.status(403).json({
          code: 'CORS_FORBIDDEN',
          message: 'Origin not permitted by server CORS policy.',
        });
        return;
      }
    }

    corsHandler(req, res, (err) => {
      if (err) {
        res.status(403).json({
          code: 'CORS_FORBIDDEN',
          message: 'Origin not permitted by server CORS policy.',
        });
        return;
      }
      if (req.method === 'OPTIONS') {
        res.status(204).end();
        return;
      }
      next();
    });
  };
}

export interface RateLimiterOptions {
  windowMs: number;
  maxRequests: number;
}

export function createRateLimiter(options: RateLimiterOptions) {
  const hits = new Map<string, number[]>();

  return {
    check(clientKey: string, now = Date.now()): { allowed: boolean; retryAfterSec: number; remaining: number } {
      const cutoff = now - options.windowMs;
      const timestamps = (hits.get(clientKey) ?? []).filter((ts) => ts > cutoff);

      if (timestamps.length >= options.maxRequests) {
        hits.set(clientKey, timestamps);
        const oldest = timestamps[0] ?? now;
        const retryAfterSec = Math.max(1, Math.ceil((oldest + options.windowMs - now) / 1000));
        return { allowed: false, retryAfterSec, remaining: 0 };
      }

      timestamps.push(now);
      hits.set(clientKey, timestamps);

      // Bound map growth under adversarial random-IP load
      if (hits.size > 5000) {
        const firstKey = hits.keys().next().value;
        if (firstKey !== undefined) hits.delete(firstKey);
      }

      return {
        allowed: true,
        retryAfterSec: 0,
        remaining: Math.max(0, options.maxRequests - timestamps.length),
      };
    },
    middleware(req: Request, res: Response, next: NextFunction): void {
      const clientIp = req.ip || req.socket.remoteAddress || 'unknown';
      const result = this.check(clientIp);
      if (!result.allowed) {
        res.setHeader('Retry-After', String(result.retryAfterSec));
        res.status(429).json({
          code: 'HTTP_RATE_LIMIT',
          message: 'Too many requests from this client. Please wait briefly and try again.',
        });
        return;
      }
      next();
    },
  };
}
