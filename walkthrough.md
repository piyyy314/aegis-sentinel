# Security Summary

**Reviewed Files**: 9
**Issues Resolved**: 6

### Issues Resolved
| Area | File | Line | What Was Happening | Impact | Status | How It Was Fixed |
|---|---|---|---|---|---|---|
| Deprecated Model & Masked Errors | `server.ts` | 217 | Used an unsupported model name and silently returned hardcoded advisory data when the API key was missing or failed. | High | Fixed | Switched to `gemini-4-hydrogen` and returned explicit HTTP `503`/`502`/`429` JSON errors so failures are surfaced honestly. |
| Express 5 Catch-All Route | `server.ts` | 302 | Used `app.get('*', ...)` which is incompatible with Express 5 `path-to-regexp` and crashes in production serving. | High | Fixed | Updated fallback route to Express 5 syntax `app.get('/{*splat}', ...)`. |
| Unvalidated API Payloads | `server.ts` | 139 | Request bodies were accepted without size limits, key-injection checks, or rate limiting. | High | Fixed | Added a 64KB JSON limit, recursive key-injection filtering, URI traversal checks, and per-IP sliding-window rate limiters. |
| Unsanitized External URLs | `src/components/CryptoAdvisoriesWidget.tsx` | 440 | External citation and advisory `href` links were rendered without scheme verification. | Medium | Fixed | Added `sanitizeHttpUrl` on the server and `sanitizeSafeExternalUrl` on the client to permit only `http:` and `https:` URLs. |
| Browser Dialog & Error Isolation | `src/App.tsx` | 1871 | Used `window.alert()` dialogs and lacked a React error boundary. | Low | Fixed | Replaced all `alert()` calls with non-blocking toast notifications and wrapped the app in `ErrorBoundary`. |
| Outdated Dependencies | `package.json` | 14 | `@google/genai`, `express`, and `vite` had pending security and SDK updates flagged by `bun audit`. | Medium | Fixed | Upgraded `@google/genai` (3.7.0), `express` (5.3.0), `vite` (8.4.1), and `jspdf` (4.2.1). |

### Safeguards Verified
| Area | File | How It's Protected |
|---|---|---|
| API Keys & Secrets | `server.ts` | `GEMINI_API_KEY` and `AUDIT_HMAC_SECRET` are accessed only in server-side `process.env` (with CSPRNG fallback for runtime HMAC) and never sent to the browser. |
| File Integrity Confinement | `server.ts` | `resolveSafeProjectFile` normalizes paths with `path.resolve`, enforces `PROJECT_ROOT + path.sep` boundaries, and checks an explicit file allowlist. |
| Tamper-Evident Telemetry | `server.ts` | Every telemetry event is linked with a SHA-256 hash chain and authenticated via HMAC-SHA256 verified with `crypto.timingSafeEqual`. |
| Real Cryptographic Self-Tests | `server.ts`, `src/App.tsx` | Server executes live HKDF-SHA512, AES-256-GCM AEAD, and Ed25519 checks; Executive PDF uses WebCrypto `crypto.subtle.digest('SHA-256')`. |

## PoC Verification

### Unvalidated API Payload & Traversal Probe
#### Summary
| Field | Value |
|---|---|
| Issue Type | Request Payload & URI Injection |
| Impact | High |
| Affected File | `server.ts:441` |
| Test Scenario | `POST /api/sbom/advisories` with body `{"__proto__": {"admin": true}}` or `GET /api/health?q=../../etc/passwd` |

#### How It Was Fixed
Added an `/api` security inspection middleware that checks request bodies with `hasDangerousObjectKeys()` and inspects request URIs against traversal/script patterns before any route handler runs.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Request enters `app.use('/api', ...)` middleware | Body and URI inspected |
| 2 | `hasDangerousObjectKeys(req.body)` detects `__proto__` or `$`-prefixed key; URI check detects `../` | Blocked immediately |
| 3 | Middleware logs a `PAYLOAD_SANITIZER` / `URI_INSPECTION_WAF` telemetry event and returns `HTTP 400` | **Handled Safely** |

#### Conclusion
**Fix Verified** - Disallowed object keys and traversal signatures are rejected with HTTP 400 and recorded in the tamper-evident telemetry stream before reaching route handlers.

### Unsafe External Link Scheme in Advisory Citations
#### Summary
| Field | Value |
|---|---|
| Issue Type | Unsafe URL Rendering |
| Impact | Medium |
| Affected File | `src/types/security.ts:152` |
| Test Scenario | Advisory payload containing `sourceUrl: "javascript:alert(1)"` |

#### How It Was Fixed
Both `sanitizeHttpUrl` (`server.ts`) and `sanitizeSafeExternalUrl` (`src/types/security.ts`) parse URLs with `new URL()` and reject any protocol other than `https:` or `http:`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Advisory or citation URL enters server response mapper or `CryptoAdvisoriesWidget` | Passed to `sanitizeHttpUrl` / `sanitizeSafeExternalUrl` |
| 2 | `new URL(rawUrl).protocol` evaluates to `'javascript:'`, failing the `https:`/`http:` check | Returns `undefined` |
| 3 | Anchor element is omitted when sanitized URL is `undefined` | **Handled Safely** |

#### Conclusion
**Fix Verified** - Non-HTTP(S) URLs cannot be rendered into `href` attributes anywhere in the advisory or citation UI.
