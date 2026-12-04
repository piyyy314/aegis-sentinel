# Changelog

All notable changes to the Aegis Sentinel Security Dashboard are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [3.1.0] - 2026-12-03

### Added
- **Bifrost Anti-Tamper Self-Healing FIM (`server.ts`, `QuantumStealthPanel.tsx`)**: Periodic CSPRNG 4,096-byte high-entropy canary injection in a process-isolated vault with UID ownership verification, SHA-256/Shannon entropy tamper alerts, autonomous canary rollback, and `/api/fim/bifrost/rotate` & `/api/fim/bifrost/tamper-test` endpoints.
- **Quantum Stealth Ping (`src/components/QuantumStealthPing.tsx`)**: Low-Probability-of-Intercept (LPI) presence check component in the Quantum & Stealth Ops tab supporting Spread-Spectrum DSSS, Poisson-jittered covert timing, and ML-KEM-768 constant-frame profiles with spectral noise-floor visualization.
- **340-Rule MITRE ATT&CK & APT Detection Catalog (`src/data/mitreDetectionRules.ts`)**: Added 340 Sigma blueprints across 11 Enterprise Tactics, 10 sensor platforms, CVE/RCE defenses, and 16 tracked threat groups with interactive filtering and pagination.
- **Production CI/CD & Live Verification Suite**: Added `.github/workflows/deploy.yml`, `.github/workflows/codeql.yml`, `.github/workflows/release.yml`, `.github/actions/setup-aegis/action.yml`, `.github/dependabot.yml`, `.github/CODEOWNERS`, `Dockerfile`, `.dockerignore`, and `scripts/verify-live.mjs`.

### Fixed & Hardened
- Fixed Vite 8 native config loader compatibility (`import.meta.dirname` in `vite.config.ts`) and synchronized `package-lock.json` (`esbuild@^0.28.2`, `0` npm audit and `0` live OSV.dev advisories).
- Hardened `server.ts` against rate-limiter IP spoofing (`req.ip`), unbounded `rateLimitStore` and `sseClients` growth, double-encoded URI traversal/null-byte probes, AI prompt injection boundaries, and missing API `Cache-Control: no-store` / production CSP headers.
- Expanded the tamper-evident telemetry buffer to 500 sealed events with category, severity, keyword search, and pagination in the dashboard.

## [3.0.0] - 2026-12-03

### Added
- **Live Tamper-Evident Telemetry Bus (`server.ts`)**: Added `/api/telemetry/stream` (SSE), `/api/telemetry/events`, `/api/telemetry/verify-chain`, and `/api/telemetry/drill` with SHA-256 hash chaining and HMAC-SHA256 verification.
- **Real File Integrity Monitor (`/api/fim/verify`)**: Added startup SHA-256 baseline capture and on-demand verification across critical project files.
- **Live Cryptographic Engine Self-Test (`/api/crypto/audit`)**: Added live HKDF-SHA512, AES-256-GCM AEAD, Ed25519 sign/verify, and SHA3-256 runtime self-tests.
- **Live OSV.dev SBOM Vulnerability Scanner (`/api/sbom/osv`)**: Queries `api.osv.dev` against `package.json` dependencies.
- **Quantum & Stealth Operations Panel (`QuantumStealthPanel.tsx`)**: Dedicated UI for live crypto self-tests, FIM inspection, WAF metrics, and AI forensic triage.
- **AI Forensic Triage (`/api/ai/analyze`)**: Server-side `gemini-4-hydrogen` analysis for HNDL risk, stealth evasion, MITRE ATT&CK, and NIST controls.
- **Government/Enterprise GitHub Governance Files**: Added `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md`, and `.github/` templates & CI workflow.
