# System Architecture

## 1. Full-Stack Runtime Design

Aegis Sentinel runs as a unified Express 5 + Vite TypeScript server (`server.ts`) listening on port `3000`. In development, Vite's middleware serves the React 19 SPA; in production (including the multi-stage `Dockerfile`), Express serves static compiled assets from `dist/` with strict Content Security Policy headers and handles all `/api/*` security, integrity, and AI routes.

## 2. Tamper-Evident Telemetry Ledger

Every server-originated telemetry event (startup sealing, FIM verification, Bifrost alerts, cryptographic self-tests, WAF intercepts, OSV scans, Gemini analyses, and operator drills) flows through `appendTelemetryEvent` (retaining up to 500 sealed records):

1. Increments a monotonic sequence ID (`EVT-9001`, ...).
2. Serializes the canonical payload along with `prevHash` (initial genesis: `SHA256("AEGIS_SENTINEL_GENESIS_V1")`).
3. Computes `eventHash = SHA256(canonicalPayload)`.
4. Computes `hmacTag = HMAC-SHA256(AUDIT_HMAC_SECRET, eventHash)`.
5. Broadcasts the signed record over `GET /api/telemetry/stream` (SSE, capped at 64 concurrent clients) to connected consoles.

`GET /api/telemetry/verify-chain` performs constant-time `crypto.timingSafeEqual` verification across the entire buffered chain.

## 3. Self-Healing FIM & Bifrost Anti-Tamper Vault

At boot, `initializeFimBaselines()` computes SHA-256 digests and byte lengths for core server, build, and UI files inside `PROJECT_ROOT` (enforcing `path.resolve` + `path.sep` confinement). `self_healing_fim()` additionally manages the **Bifrost Anti-Tamper** decoy vault (`os.tmpdir()/aegis-sentinel-bifrost/node-<pid>`), periodically injecting 4,096-byte CSPRNG high-entropy files (`>7.9` bits/byte), checking UID ownership and SHA-256 integrity, emitting critical alerts on unauthorized modification, and regenerating a clean canary automatically.

## 4. Quantum Stealth Ping & Cryptographic Self-Audit

- **Quantum Stealth Ping (`QuantumStealthPing.tsx`)**: Verifies live node presence via sub-noise-floor Low-Probability-of-Intercept (LPI) transport profiles (DSSS, Poisson covert timing, ML-KEM-768 constant-frame padding).
- **`executeCryptoSelfAudit()`**: Validates live HKDF-SHA512 key derivation, AES-256-GCM AEAD encryption/decryption, Ed25519 sign/verify, SHA3-256 digests, X25519 key agreement, and ChaCha20-Poly1305 support.

## 5. Dual Threat Intelligence & Detection Engineering

- **OSV.dev Runtime Scan (`POST /api/sbom/osv`)**: Reads `package.json` dependencies and executes a live batch query to `https://api.osv.dev/v1/querybatch`.
- **Google Search Grounding (`POST /api/sbom/advisories`)**: Invokes `@google/genai` (`gemini-4-hydrogen`) with `{ googleSearch: {} }` tools on the server, returning structured advisories and sanitized web citations.
- **Detection Catalog (`src/data/mitreDetectionRules.ts`)**: Ships 340 Sigma detection blueprints across 11 MITRE ATT&CK Tactics and 16 tracked APT groups.
