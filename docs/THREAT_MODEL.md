# Defensive Threat Model & Controls

## 1. Trust Boundaries

1. **Browser Client ↔ Express Server (`/api/*`)**: Untrusted network boundary. All JSON payloads, query parameters, and URLs crossing this boundary are validated, size-capped, rate-limited, and sanitized.
2. **Express Server ↔ External APIs (Gemini API, OSV.dev)**: Outbound server-side boundary. API keys (`GEMINI_API_KEY`) never leave the server process, prompt inputs are wrapped in XML data delimiters, and upstream URLs/citations returned to the UI are strictly scheme-validated.
3. **Express Server ↔ Local Filesystem (`PROJECT_ROOT` & Bifrost Vault)**: Confined FIM hashing restricted to an explicit project allowlist, plus PID-isolated temporary decoy files cleaned up cleanly on process shutdown.

## 2. Mitigated Threats & Security Controls

| Threat Area | Mitigation Implemented | Verification / Location |
| --- | --- | --- |
| API Key Exposure | `GEMINI_API_KEY` read solely from `process.env` on server; never bundled into `vite.config.ts` or client code. | `server.ts`, `vite.config.ts` |
| Prototype Pollution & Operator Injection | Recursive inspection rejects `__proto__`, `constructor`, `prototype`, and `$`-prefixed keys on `/api/*`. | `hasDangerousObjectKeys` in `server.ts` |
| Multi-Pass URI Traversal & XSS | `decodeUrlMultiPass` normalizes up to 2 encoding layers to block `../`, null bytes, and dangerous URI schemes. | `decodeUrlMultiPass` in `server.ts` |
| Rate-Limit Header Spoofing & DoS | Uses Express proxy-bounded `req.ip`, bounds `rateLimitStore` (`5,000` keys), caps `sseClients` (`64`), and enforces 64KB JSON caps. | `getClientIp`, `createRateLimiter` in `server.ts` |
| Unsafe External Links / XSS | `sanitizeHttpUrl` & `sanitizeSafeExternalUrl` enforce `https:`/`http:` protocols only; React text bindings and production CSP used. | `server.ts`, `src/types/security.ts` |
| Path Traversal & DecoyTampering | `resolveSafeProjectFile` and `resolveSafeBifrostPath` enforce `path.resolve` + `path.sep` boundaries; Bifrost self-heals tampered decoys. | `server.ts` |
| Telemetry Tampering | SHA-256 hash-chaining (`prevHash` → `eventHash`) + HMAC-SHA256 verification using `crypto.timingSafeEqual`. | `appendTelemetryEvent` in `server.ts` |
| Prompt Injection | User-supplied fields are stripped of code-fence overrides and isolated inside XML data boundaries (`<untrusted_telemetry>`). | `/api/ai/analyze`, `/api/sbom/advisories` |

## 3. Standards Mapping

- **NIST SP 800-53**: AU-9 (Protection of Audit Information), SI-7 (Software, Firmware, and Information Integrity), SC-13 (Cryptographic Protection), SI-10 (Information Input Validation).
- **NIST PQC**: FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA).
