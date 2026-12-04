# Security Summary

**Reviewed Files**: 11
**Issues Resolved**: 11

### Issues Resolved
| Area | File | Line | What Was Happening | Impact | Status | How It Was Fixed |
|---|---|---|---|---|---|---|
| Rate-Limiter IP Spoofing | `server.ts` | 66 | `getClientIp()` read the leftmost `X-Forwarded-For` header directly, allowing any caller to spoof headers and bypass per-IP rate limits. | High | Fixed | Switched to Express proxy-bounded `req.ip` (respecting `trust proxy: 1`). |
| Unbounded Rate-Limit & SSE Maps | `server.ts` | 508, 761 | `sseClients` and `rateLimitStore` grew without caps during high connection or IP churn. | Medium | Fixed | Added `MAX_SSE_CLIENTS = 64` with error cleanup and `MAX_RATE_LIMIT_KEYS = 5000` stale-bucket eviction. |
| Multi-Encoded URI Traversal | `server.ts` | 813 | Single-pass regex checks on `originalUrl` could miss double-encoded traversal (`%252e%252e`), null bytes, or `vbscript:`/`data:text/html` probes. | High | Fixed | Added `decodeUrlMultiPass()` and expanded URI inspection for double-encoded traversal, null bytes, and dangerous schemes. |
| AI Prompt Injection Boundaries | `server.ts` | 1191, 1364 | User-supplied telemetry strings were interpolated directly into model prompts without data delimiters. | Medium | Fixed | Sanitized fence delimiters in `sanitizeShortString()` and wrapped untrusted fields in explicit XML data tags. |
| API Caching & Production CSP | `server.ts` | 727 | JSON API responses lacked explicit `Cache-Control: no-store` headers and production HTML lacked CSP headers. | Medium | Fixed | Added `Cache-Control: no-store` on `/api/*` JSON routes and strict `Content-Security-Policy` in production mode. |
| `esbuild` Build Advisory | `package.json` | 35 | `esbuild` `^0.28.0` matched an OSV.dev advisory (`GHSA-g7r4-m6w7-qqqr`) during live dependency scanning. | Medium | Fixed | Upgraded `esbuild` to `^0.28.2` and regenerated `package-lock.json` (`0` npm vulnerabilities). |
| Deprecated Model & Masked Errors | `server.ts` | 19 | Previously used an unsupported model name and masked upstream failures. | High | Fixed | Uses `gemini-4-hydrogen` with explicit HTTP `503`/`502`/`429` JSON error reporting. |
| Express 5 Catch-All Route | `server.ts` | 1559 | Used `app.get('*', ...)` which fails under Express 5 `path-to-regexp`. | High | Fixed | Updated production fallback route to `app.get('/{*splat}', ...)`. |
| Unvalidated API Payloads | `server.ts` | 740 | Request bodies previously lacked size caps, operator filtering, and rate limiting. | High | Fixed | Enforced 64KB JSON limits, recursive key-injection filtering, and sliding-window rate limiters. |
| Unsanitized External URLs | `src/components/CryptoAdvisoriesWidget.tsx` | 475 | External links required strict protocol enforcement. | Medium | Fixed | Applied `sanitizeHttpUrl` and `sanitizeSafeExternalUrl` (`http:`/`https:` only). |
| Browser Dialog & Error Isolation | `src/App.tsx` | 289 | Used `window.alert()` and lacked error boundary isolation. | Low | Fixed | Replaced dialogs with inline toast banners and wrapped app in `ErrorBoundary`. |

### Safeguards Verified
| Area | File | How It's Protected |
|---|---|---|
| API Keys & Secrets | `server.ts` | `GEMINI_API_KEY` and `AUDIT_HMAC_SECRET` remain strictly server-side (`process.env` with ephemeral CSPRNG HMAC fallback) and never reach browser code. |
| File & Decoy Vault Confinement | `server.ts` | `resolveSafeProjectFile` and `resolveSafeBifrostPath` enforce `path.resolve` + `path.sep` directory boundaries; Bifrost decoys are isolated per PID inside `os.tmpdir()` and cleaned up on exit. |
| Tamper-Evident Telemetry | `server.ts` | Up to 500 telemetry events are linked in a SHA-256 hash chain and sealed with HMAC-SHA256 verified via `crypto.timingSafeEqual`. |
| Real Cryptographic Self-Tests | `server.ts`, `src/App.tsx` | Live HKDF-SHA512, AES-256-GCM AEAD, Ed25519, SHA3-256, and X25519 self-tests run against Node/OpenSSL; PDF audit exports compute WebCrypto SHA-256 digests. |

## PoC Verification

### Multi-Pass URI Traversal & Null-Byte Probe
#### Summary
| Field | Value |
|---|---|
| Issue Type | Request URI Traversal & Injection |
| Impact | High |
| Affected File | `server.ts:813` |
| Test Scenario | `GET /api/health?file=%252e%252e%252fetc%252fpasswd` and `GET /api/health?q=test%00.bin` |

#### How It Was Fixed
Added `decodeUrlMultiPass(rawUrl)` inside `/api` inspection middleware to decode up to 2 URI layers safely and reject traversal sequences, null bytes, and script URI schemes before any route executes.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Request enters `app.use('/api', ...)` middleware | `rawQuery` captured |
| 2 | `decodeUrlMultiPass()` normalizes `%252e%252e%252f` to `../` and `%00` to null pattern | Matched by `suspiciousUriPattern` |
| 3 | Logs `URI_INSPECTION_WAF` telemetry event and responds immediately | **Handled Safely (`HTTP 400`)** |

#### Conclusion
**Fix Verified** - Double-encoded traversal and null-byte probes are neutralized with HTTP 400 and recorded in the tamper-evident hash chain.

### Rate-Limiter Spoofed Header & Payload Injection
#### Summary
| Field | Value |
|---|---|
| Issue Type | Rate-Limit Bypass & Operator Injection |
| Impact | High |
| Affected File | `server.ts:66, 801` |
| Test Scenario | `POST /api/telemetry/drill` with spoofed `X-Forwarded-For` header and payload `{"drillType":"pqc-sidechannel","nested":{"$gt":""}}` |

#### How It Was Fixed
Removed direct `req.headers['x-forwarded-for']` parsing in `getClientIp()` in favor of Express's `trust proxy`-constrained `req.ip`, while `hasDangerousObjectKeys()` recursively blocks `__proto__`, `constructor`, `prototype`, and `$`-prefixed keys.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | `createRateLimiter()` calls `getClientIp(req)` | Uses verified `req.ip` socket/proxy address |
| 2 | `/api` guard invokes `hasDangerousObjectKeys(req.body)` | Detects `$gt` operator key |
| 3 | Middleware logs `PAYLOAD_SANITIZER` event and aborts request | **Handled Safely (`HTTP 400`)** |

#### Conclusion
**Fix Verified** - Client IP rate-limit buckets cannot be spoofed via arbitrary `X-Forwarded-For` headers, and operator/prototype-pollution keys are rejected with HTTP 400.
