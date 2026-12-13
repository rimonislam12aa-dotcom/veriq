import type { NextFunction, Request, Response } from 'express';

function normalizeOrigin(raw: string): string | null {
  try {
    const u = new URL(raw.trim());
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
    return `${u.protocol}//${u.host}`.toLowerCase();
  } catch {
    return null;
  }
}

export function resolveAllowedOrigins(env: NodeJS.ProcessEnv = process.env): Set<string> {
  const allowed = new Set<string>();
  const rawList = [env.ALLOWED_ORIGIN, env.APP_URL]
    .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
    .flatMap((v) => v.split(','));

  for (const item of rawList) {
    const trimmed = item.trim();
    if (!trimmed || trimmed === 'MY_APP_URL' || trimmed === '*') continue;
    const normalized = normalizeOrigin(trimmed);
    if (normalized) allowed.add(normalized);
  }
  return allowed;
}

export function isOriginAllowed(
  requestOrigin: string | undefined,
  requestHost: string | undefined,
  allowedOrigins: Set<string>
): boolean {
  if (!requestOrigin) return true; // Same-origin or non-browser client
  const normOrigin = normalizeOrigin(requestOrigin);
  if (!normOrigin) return false;

  if (allowedOrigins.has(normOrigin)) {
    return true;
  }

  // Allow exact same-host origin (Cloud Run / local preview reverse proxy)
  if (requestHost) {
    const cleanHost = requestHost.toLowerCase();
    if (normOrigin === `https://${cleanHost}` || normOrigin === `http://${cleanHost}`) {
      return true;
    }
  }

  return false;
}

export function createCorsAndSecurityMiddleware() {
  return (req: Request, res: Response, next: NextFunction): void => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');

    const origin = typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
    const host =
      typeof req.headers['x-forwarded-host'] === 'string'
        ? req.headers['x-forwarded-host']
        : req.headers.host;

    const allowedOrigins = resolveAllowedOrigins();

    if (origin) {
      if (!isOriginAllowed(origin, host, allowedOrigins)) {
        res.status(403).json({
          code: 'CORS_FORBIDDEN',
          message: 'Origin not permitted by server CORS policy.',
        });
        return;
      }
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    }

    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }

    next();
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
