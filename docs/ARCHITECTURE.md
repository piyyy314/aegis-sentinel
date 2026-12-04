# System Architecture

## 1. Full-Stack Runtime Design

Aegis Sentinel runs as a unified Express 5 + Vite TypeScript server (`server.ts`) listening on port `3000`. In development, Vite's middleware serves the React 19 SPA; in production, Express serves static compiled assets from `dist/` and handles all `/api/*` security, integrity, and AI routes.

## 2. Tamper-Evident Telemetry Ledger

Every server-originated telemetry event (startup sealing, FIM verification, cryptographic self-tests, WAF intercepts, OSV scans, Gemini analyses, and operator drills) flows through `appendTelemetryEvent`:

1. Increments a monotonic sequence ID (`EVT-9001`, ...).
2. Serializes the canonical payload along with `prevHash` (initial genesis: `SHA256("AEGIS_SENTINEL_GENESIS_V1")`).
3. Computes `eventHash = SHA256(canonicalPayload)`.
4. Computes `hmacTag = HMAC-SHA256(AUDIT_HMAC_SECRET, eventHash)`.
5. Broadcasts the signed record over `GET /api/telemetry/stream` (SSE) to connected consoles.

`GET /api/telemetry/verify-chain` performs constant-time `crypto.timingSafeEqual` verification across the entire buffered chain.

## 3. Live File Integrity Monitor (FIM Vault)

At boot, `initializeFimBaselines()` computes SHA-256 digests and byte lengths for core server, build, and UI files inside `PROJECT_ROOT` (enforcing `path.resolve` + `path.sep` confinement). `POST /api/fim/verify` recomputes live digests and flags `MATCH`, `MODIFIED`, or `MISSING` drift.

## 4. Cryptographic Runtime Self-Audit

`executeCryptoSelfAudit()` validates Node/OpenSSL cryptographic primitives on live buffers:
- **HKDF-SHA512** key derivation from 256-bit CSPRNG entropy.
- **AES-256-GCM** AEAD encryption and decryption round-trip with Additional Authenticated Data (`AEGIS-AAD-V4`).
- **Ed25519** ephemeral keypair generation, signing, and signature verification.
- **SHA3-256** digest verification and runtime cipher/curve enumeration (`X25519`, `ChaCha20-Poly1305`).

## 5. Dual Threat Intelligence Pipeline

- **OSV.dev Runtime Scan (`POST /api/sbom/osv`)**: Reads `package.json` dependencies and executes a live batch query to `https://api.osv.dev/v1/querybatch`.
- **Google Search Grounding (`POST /api/sbom/advisories`)**: Invokes `@google/genai` (`gemini-4-hydrogen`) with `{ googleSearch: {} }` tools on the server, returning structured advisories and sanitized web citations. Missing keys or upstream failures return explicit HTTP error statuses rather than synthetic fallback outputs.
