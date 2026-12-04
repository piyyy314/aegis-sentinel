# Defensive Threat Model & Controls

## 1. Trust Boundaries

1. **Browser Client ↔ Express Server (`/api/*`)**: Untrusted network boundary. All JSON payloads, query parameters, and URLs crossing this boundary are validated, size-capped, and sanitized.
2. **Express Server ↔ External APIs (Gemini API, OSV.dev)**: Outbound server-side boundary. API keys (`GEMINI_API_KEY`) never leave the server process, and upstream URLs/citations returned to the UI are strictly scheme-validated.
3. **Express Server ↔ Local Filesystem (`PROJECT_ROOT`)**: Confined read-only FIM hashing restricted to an explicit allowlist of project files inside `PROJECT_ROOT`.

## 2. Mitigated Threats & Security Controls

| Threat Area | Mitigation Implemented | Verification / Location |
| --- | --- | --- |
| API Key Exposure | `GEMINI_API_KEY` read solely from `process.env` on server; never bundled into `vite.config.ts` or client code. | `server.ts`, `vite.config.ts` |
| Prototype Pollution & Operator Injection | Recursive inspection rejects `__proto__`, `constructor`, `prototype`, and `$`-prefixed keys on `/api/*`. | `hasDangerousObjectKeys` in `server.ts` |
| Denial of Service (Payload / Burst) | `express.json({ limit: '64kb' })` plus per-IP sliding-window rate limiters (`120 req/min` general, `20 req/min` AI). | `createRateLimiter` in `server.ts` |
| Unsafe External Links / XSS | `sanitizeHttpUrl` & `sanitizeSafeExternalUrl` enforce `https:`/`http:` protocols only; React text bindings used throughout. | `server.ts`, `src/types/security.ts` |
| Path Traversal | `resolveSafeProjectFile` enforces `path.resolve` + `PROJECT_ROOT + path.sep` prefix verification against an explicit allowlist. | `resolveSafeProjectFile` in `server.ts` |
| Telemetry Tampering | SHA-256 hash-chaining (`prevHash` → `eventHash`) + HMAC-SHA256 verification using `crypto.timingSafeEqual`. | `appendTelemetryEvent` in `server.ts` |
| Silent AI Error Masking | Missing `GEMINI_API_KEY` or upstream API errors return explicit `503`/`502`/`429` JSON errors rather than mock outputs. | `/api/sbom/advisories`, `/api/ai/analyze` |

## 3. Standards Mapping

- **NIST SP 800-53**: AU-9 (Protection of Audit Information), SI-7 (Software, Firmware, and Information Integrity), SC-13 (Cryptographic Protection), SI-10 (Information Input Validation).
- **NIST PQC**: FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA).
