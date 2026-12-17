# Security Summary

**Reviewed Files**: 32
**Issues Resolved**: 6

### Issues Resolved
| Area | File | Line | What Was Happening | Impact | Status | How It Was Fixed |
|---|---|---|---|---|---|---|
| CORS & Security Headers | `server.ts`, `server/security.ts` | 43 | Cross-origin requests lacked an explicit origin allowlist policy and hardening headers. | Medium | Fixed | Added `createCorsAndSecurityMiddleware()` enforcing exact origin allowlists (`ALLOWED_ORIGIN` / `APP_URL`), blocking wildcard `*`, disabling `X-Powered-By`, and setting `X-Content-Type-Options` & `Referrer-Policy`. |
| Per-IP HTTP Rate Limiting | `server.ts`, `server/security.ts` | 44 | API routes lacked per-IP request throttling against burst traffic. | Medium | Fixed | Added sliding-window `createRateLimiter()` (60 req/min on `/api/*`, 20 req/min on LLM-backed endpoints) returning `429` with `Retry-After`. |
| Error Message Redaction | `server/gemini.ts` | 250 | Unexpected error strings could pass raw parameter strings or internal paths into fallback `500` responses. | Medium | Fixed | Added `redactSensitiveText()` stripping key patterns (`AIza...`), bearer tokens, query secret params, and local filesystem paths before returning JSON errors. |
| IPv4-Mapped IPv6 URL Guard | `server/searchQuality.ts` | 212 | Hex-normalized IPv4-mapped IPv6 hosts (`[::ffff:7f00:1]`) bypassed dotted-quad loopback checks in URL validation. | Medium | Fixed | Added hex-to-IPv4 decoding inside `isPrivateOrUnsafeHost()` to block loopback/private/link-local targets in mapped IPv6 form. |
| Outbound Redirect SSRF, Payload Bounds & Robots Compliance | `server/robotsCompliance.ts`, `server/search.ts`, `server/institutionalSources.ts` | 505 | Node retrieval modules used standard `fetch()` which auto-follows `3xx` redirects without re-checking redirect destinations or bounding stream sizes. | High | Fixed | Routed all Node outbound HTTP fetches through `safeServerFetch()` using `redirect: 'manual'`, DNS resolution checks at every hop, 2 MB stream caps, RFC 9309 robots enforcement, and credential-redacted logging. |
| Fail-Closed Crawler Robots.txt Policy | `crawler/robots.py` | 253 | `RobotsPolicyChecker._load_policy` previously returned `allow_all=True` when `robots.txt` returned HTTP `5xx`/`429` or raised network/timeout exceptions, and lacked TTL expiry. | Medium | Fixed | Switched error/timeout/`5xx`/`429`/`401`/`403` handling to conservative fail-closed (`disallow_all=True` with 300s retry TTL), added `Request-rate` parsing, TTL refresh, and secret-free compliance logs while preserving RFC 9309 `404`/`410` allow semantics. |

### Safeguards Verified
| Area | File | How It's Protected |
|---|---|---|
| API Keys & Secrets | `server/gemini.ts`, `server/institutionalSources.ts`, `.env.example` | `GEMINI_API_KEY`, `NCBI_API_KEY`, and `DATABASE_URL` are read exclusively on the server via `process.env`; never prefixed with `VITE_` or exposed in logs/client responses. |
| Client Bundle & Source Maps | `dist/assets/` | Verified zero secrets, zero source maps (`.map`), and zero personal identifiers in production Vite build output. |
| Outbound HTTP & DOI Verification | `server/robotsCompliance.ts`, `server/doiVerifier.ts` | Outbound requests are restricted to validated public URLs, DNS-checked against private ranges across redirects, stream-bounded, and RFC 9309 compliant. |
| Input Validation | `server.ts` | Query length (`1..1000` chars), language enum (`bn`/`en`), assistant history bounds, and report object structure are strictly validated before execution. |
| Dependency Audit | `package-lock.json` | `npm audit --audit-level=moderate` checked installed dependencies with 0 known vulnerabilities. |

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

### 3. Outbound Redirect SSRF & DNS Rebinding Guard (`safeServerFetch`)
#### Summary
| Field | Value |
|---|---|
| Issue Type | Server-Side Request Forgery via Redirect / DNS |
| Impact | High |
| Affected File | `server/robotsCompliance.ts:505` |
| Test Scenario | `302` redirect to `http://127.0.0.1:5432/admin` and DNS resolving to `169.254.169.254` |

#### How It Was Fixed
Replaced implicit redirect-following `fetch()` calls with `safeServerFetch()` using `redirect: 'manual'`, verifying URL syntax, public IP bounds, and DNS A/AAAA resolution before every hop, plus stream byte caps (`maxBytes`).

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Initial request returns `302 Location: http://127.0.0.1:5432/admin` | `executeSafeRedirectFetch` intercepts `3xx` instead of following blindly |
| 2 | Next loop hop calls `verifyPublicUrlAndDns('http://127.0.0.1:5432/admin')` | Loopback IPv4 detected |
| 3 | Returns `{ ok: false, blockedReason: 'invalid_or_private_url' }` without opening socket | **Redirect SSRF Blocked** |

#### Conclusion
**Fix Verified** - Verified in `tests/evidenceIntelligence.test.ts` (passing).

### 4. Crawler Fail-Closed `robots.txt` Compliance
#### Summary
| Field | Value |
|---|---|
| Issue Type | Robots.txt Policy Fail-Open Behavior |
| Impact | Medium |
| Affected File | `crawler/robots.py:253` |
| Test Scenario | `RobotsPolicyChecker.can_fetch()` when `/robots.txt` returns `503` or raises `TimeoutError` |

#### How It Was Fixed
Updated `_load_policy()` to cache `RobotsPolicy(disallow_all=True)` for `fail_closed_ttl_sec=300` on `401`/`403`/`429`/`5xx`/network/SSRF errors while keeping RFC 9309 `404`/`410` allow semantics.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Crawler requests `https://example.org/robots.txt` | Upstream returns `503` or times out |
| 2 | `_load_policy()` creates `RobotsPolicy(disallow_all=True)` with `fail_closed_ttl_sec` | Conservative restriction cached |
| 3 | `can_fetch()` returns `(False, 0.0)` and records redacted compliance log entry | **Fail-Closed Disallowed** |

#### Conclusion
**Fix Verified** - Verified in `tests/robots_compliance_test.py` (passing).

