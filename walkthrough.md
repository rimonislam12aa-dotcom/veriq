# Security Summary

**Reviewed Files**: 26
**Issues Resolved**: 4

### Issues Resolved
| Area | File | Line | What Was Happening | Impact | Status | How It Was Fixed |
|---|---|---|---|---|---|---|
| CORS & Security Headers | `server.ts`, `server/security.ts` | 43 | Cross-origin requests lacked an explicit origin allowlist policy and hardening headers. | Medium | Fixed | Added `createCorsAndSecurityMiddleware()` enforcing exact origin allowlists (`ALLOWED_ORIGIN` / `APP_URL`), blocking wildcard `*`, disabling `X-Powered-By`, and setting `X-Content-Type-Options` & `Referrer-Policy`. |
| Per-IP HTTP Rate Limiting | `server.ts`, `server/security.ts` | 44 | API routes lacked per-IP request throttling against burst traffic. | Medium | Fixed | Added sliding-window `createRateLimiter()` (60 req/min on `/api/*`, 20 req/min on LLM-backed endpoints) returning `429` with `Retry-After`. |
| Error Message Redaction | `server/gemini.ts` | 250 | Unexpected error strings could pass raw parameter strings or internal paths into fallback `500` responses. | Medium | Fixed | Added `redactSensitiveText()` stripping key patterns (`AIza...`), bearer tokens, query secret params, and local filesystem paths before returning JSON errors. |
| IPv4-Mapped IPv6 URL Guard | `server/searchQuality.ts` | 212 | Hex-normalized IPv4-mapped IPv6 hosts (`[::ffff:7f00:1]`) bypassed dotted-quad loopback checks in URL validation. | Medium | Fixed | Added hex-to-IPv4 decoding inside `isPrivateOrUnsafeHost()` to block loopback/private/link-local targets in mapped IPv6 form. |

### Safeguards Verified
| Area | File | How It's Protected |
|---|---|---|
| API Keys & Secrets | `server/gemini.ts`, `.env.example` | `GEMINI_API_KEY` is read exclusively on the server via `process.env`; never prefixed with `VITE_` or returned to browsers. PubMed uses public keyless E-utilities. |
| Client Bundle & Source Maps | `dist/assets/` | Verified zero secrets, zero source maps (`.map`), and zero personal identifiers in production Vite build output. |
| Arbitrary URL Fetching | `server/search.ts`, `server/institutionalSources.ts`, `server/searchQuality.ts` | Backend fetches only verified public API/RSS allowlisted endpoints and never crawls arbitrary URLs from search payloads. |
| Input Validation | `server.ts` | Query length (`1..1000` chars), language enum (`bn`/`en`), assistant history bounds, and report object structure are strictly validated before execution. |
| Dependency Audit | `package-lock.json` | `npm audit --audit-level=high` checked installed dependencies with 0 known vulnerabilities. |

## PoC Verification

### 1. Hex-Normalized IPv4-Mapped IPv6 Loopback Guard
#### Summary
| Field | Value |
|---|---|
| Issue Type | Private Host URL Validation Bypass |
| Impact | Medium |
| Affected File | `server/searchQuality.ts:212` |
| Test Scenario | `isValidPublicHttpUrl('http://[::ffff:127.0.0.1]/')` |

#### How It Was Fixed
Decoded `[::ffff:xxxx:yyyy]` hex segments produced by the standard `URL` parser back into dotted IPv4 and applied RFC1918 / loopback / metadata range checks.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | `new URL('http://[::ffff:127.0.0.1]/')` normalizes hostname to `[::ffff:7f00:1]` | Normalized hostname enters `isPrivateOrUnsafeHost` |
| 2 | `hexMapped` regex extracts `7f00` and `1` and reconstructs `127.0.0.1` | Mapped IPv4 extracted |
| 3 | `isPrivateOrUnsafeIpV4('127.0.0.1')` returns `true` | **Blocked (`false`)** |

#### Conclusion
**Fix Verified** - Verified in `tests/searchQuality.test.ts` (passing).

### 2. Disallowed Cross-Origin CORS Rejection
#### Summary
| Field | Value |
|---|---|
| Issue Type | Cross-Origin Access Control |
| Impact | Medium |
| Affected File | `server/security.ts:39`, `server.ts:43` |
| Test Scenario | `OPTIONS /api/search` with `Origin: https://evil.example` |

#### How It Was Fixed
Implemented explicit origin matching against normalized `ALLOWED_ORIGIN` and `APP_URL` entries without wildcard `*`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Request with `Origin: https://evil.example` arrives at `/api/search` | CORS middleware inspects `Origin` |
| 2 | `isOriginAllowed` checks allowlist and request host | Returns `false` |
| 3 | Middleware responds HTTP `403` (`CORS_FORBIDDEN`) | **Rejected Safely** |

#### Conclusion
**Fix Verified** - Verified via live `curl` check against running Express server and `tests/phase2bSecurity.test.ts`.
